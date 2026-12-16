"""Shared scan configuration, profiles, deadlines and cooperative cancellation."""
from __future__ import annotations

import math
import threading
import time
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

MAX_SCAN_TIMEOUT = 3600.0
MAX_CONNECT_TIMEOUT = 120.0
MAX_CONCURRENCY = 512
MAX_TARGETS = 65536

SCAN_PROFILES: Dict[str, Dict[str, object]] = {
    "quick": {"ports": "common", "timing": "T4", "threads": 100, "timeout": 0.5, "scan_timeout": 45.0},
    "standard": {"ports": "common", "timing": "T3", "threads": 50, "timeout": 1.0, "scan_timeout": 180.0},
    "deep": {"ports": "1-1024", "timing": "T2", "threads": 64, "timeout": 1.5, "scan_timeout": 600.0},
    "custom": {},
}


class ScanControlError(RuntimeError):
    """Base exception for cooperative scan cancellation and deadlines."""


class ScanCancelled(ScanControlError):
    """Raised when a caller explicitly cancels a scan."""


class ScanTimedOut(ScanControlError):
    """Raised when the scan-wide deadline is reached."""


def validate_scan_target(value: str, allow_cidr: bool = True) -> str:
    """Validate a host, IP, host:port, CIDR, or HTTP(S) URL before scanning."""
    if not isinstance(value, str):
        raise ValueError("target must be a string")
    target = value.strip()
    if not target or len(target) > 2048:
        raise ValueError("target must contain between 1 and 2048 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in target):
        raise ValueError("target contains control characters")
    if any(char.isspace() for char in target):
        raise ValueError("target must not contain whitespace")

    if "://" in target:
        try:
            parsed = urllib.parse.urlsplit(target)
            port = parsed.port
        except ValueError as exc:
            raise ValueError("target URL is malformed") from exc
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("only valid HTTP(S) URLs can be used as scan targets")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("target URL must not contain embedded credentials")
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("target URL port must be between 1 and 65535")
        validate_scan_target(parsed.hostname, allow_cidr=False)
        return target

    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        network = None
    if network is not None and "/" in target:
        if not allow_cidr:
            raise ValueError("this scan mode requires a single host, not a CIDR network")
        return target

    host = target
    if host.startswith("["):
        closing = host.find("]")
        if closing < 0:
            raise ValueError("bracketed IPv6 target is malformed")
        suffix = host[closing + 1:]
        host = host[1:closing]
        if suffix:
            if not suffix.startswith(":") or not suffix[1:].isdigit():
                raise ValueError("target port is malformed")
            port = int(suffix[1:])
            if not 1 <= port <= 65535:
                raise ValueError("target port must be between 1 and 65535")
    elif host.count(":") == 1:
        candidate, suffix = host.rsplit(":", 1)
        if suffix.isdigit():
            port = int(suffix)
            if not 1 <= port <= 65535:
                raise ValueError("target port must be between 1 and 65535")
            host = candidate
    try:
        ipaddress.ip_address(host)
        return target
    except ValueError:
        pass

    hostname = host.rstrip(".")
    if not hostname or len(hostname) > 253:
        raise ValueError("target hostname is invalid")
    try:
        ascii_name = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("target hostname is invalid") from exc
    labels = ascii_name.split(".")
    label_pattern = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("target hostname contains invalid labels")
    return target


@dataclass
class ScanContext:
    """Thread-safe cooperative cancellation context with one global deadline.

    In-flight synchronous operations are bounded by their remaining operation
    timeout. Python threads are never forcibly terminated.
    """

    timeout: Optional[float] = 300.0
    cancel_event: threading.Event = field(default_factory=threading.Event)
    started_at: Optional[float] = None
    deadline: Optional[float] = None
    reason: str = "running"
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.timeout is not None:
            if isinstance(self.timeout, bool):
                raise ValueError("scan timeout must be a finite number")
            try:
                value = float(self.timeout)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError("scan timeout must be a finite number") from exc
            if not math.isfinite(value) or not 0 < value <= MAX_SCAN_TIMEOUT:
                raise ValueError(f"scan timeout must be between 0 and {MAX_SCAN_TIMEOUT:g} seconds")
            self.timeout = value
        if not isinstance(self.cancel_event, threading.Event):
            raise TypeError("cancel_event must be a threading.Event")

    def start(self) -> None:
        with self._lock:
            if self.started_at is None:
                self.started_at = time.monotonic()
                self.deadline = self.started_at + self.timeout if self.timeout is not None else None

    def cancel(self, reason: str = "cancelled") -> None:
        if reason not in {"cancelled", "timed_out"}:
            raise ValueError("reason must be 'cancelled' or 'timed_out'")
        with self._lock:
            if not self.cancel_event.is_set():
                self.reason = reason
                self.cancel_event.set()

    def remaining(self) -> Optional[float]:
        self.start()
        if self.deadline is None:
            return None
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            self.cancel("timed_out")
            return 0.0
        return remaining

    def check(self) -> None:
        remaining = self.remaining()
        if self.cancel_event.is_set() or remaining == 0:
            if self.reason == "timed_out":
                raise ScanTimedOut("Global scan deadline exceeded")
            raise ScanCancelled("Scan cancelled")

    def bounded_timeout(self, operation_timeout: float) -> float:
        if isinstance(operation_timeout, bool):
            raise ValueError("operation timeout must be a finite positive number")
        try:
            requested = float(operation_timeout)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("operation timeout must be a finite positive number") from exc
        if not math.isfinite(requested) or requested <= 0:
            raise ValueError("operation timeout must be a finite positive number")
        self.check()
        remaining = self.remaining()
        return min(requested, remaining) if remaining is not None else requested


@dataclass(frozen=True)
class ScanConfig:
    profile: str
    scan_type: str
    ports: Tuple[int, ...]
    connect_timeout: float
    scan_timeout: float
    concurrency: int
    max_targets: int = 1024

    def __post_init__(self) -> None:
        if self.profile not in SCAN_PROFILES:
            raise ValueError("profile must be quick, standard, deep, or custom")
        if self.scan_type not in {"tcp", "syn", "udp"}:
            raise ValueError("scan_type must be tcp, syn, or udp")
        if not self.ports:
            raise ValueError("at least one port must be selected")
        if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
               for port in self.ports):
            raise ValueError("ports must be integers between 1 and 65535")
        if len(set(self.ports)) != len(self.ports):
            raise ValueError("ports must not contain duplicates")
        for value, label, maximum in (
            (self.connect_timeout, "connection timeout", MAX_CONNECT_TIMEOUT),
            (self.scan_timeout, "scan timeout", MAX_SCAN_TIMEOUT),
        ):
            if isinstance(value, bool):
                raise ValueError(f"{label} must be finite and positive")
            try:
                number = float(value)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f"{label} must be finite and positive") from exc
            if not math.isfinite(number) or not 0 < number <= maximum:
                raise ValueError(f"{label} must be between 0 and {maximum:g} seconds")
        if isinstance(self.concurrency, bool) or not 1 <= int(self.concurrency) <= MAX_CONCURRENCY:
            raise ValueError(f"concurrency must be between 1 and {MAX_CONCURRENCY}")
        if isinstance(self.max_targets, bool) or not 1 <= int(self.max_targets) <= MAX_TARGETS:
            raise ValueError(f"max_targets must be between 1 and {MAX_TARGETS}")


def profile_defaults(profile: str) -> Dict[str, object]:
    try:
        return dict(SCAN_PROFILES[profile])
    except KeyError as exc:
        raise ValueError("profile must be quick, standard, deep, or custom") from exc
