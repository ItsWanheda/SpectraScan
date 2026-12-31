"""Controlled scan orchestration primitives for scalable network discovery.

This module contains policy and coordination primitives only. Network probes remain
provider-driven and must be executed against an explicitly authorized scope.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Sequence


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _finite(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric")
    result = float(value)
    if not math.isfinite(result) or not minimum <= result <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return result


@dataclass(frozen=True)
class ScanProfile:
    """Validated, portable scan policy; scope is always supplied separately."""
    name: str = "balanced"
    ports: tuple[int, ...] = (22, 53, 80, 443, 445, 3389)
    connect_timeout: float = 0.8
    max_concurrency: int = 128
    min_concurrency: int = 8
    rate_per_second: float = 200.0
    burst: int = 32
    max_targets: int = 4096
    scan_timeout: float = 300.0
    adaptive: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip() or len(self.name) > 64:
            raise ValueError("profile name must contain 1..64 characters")
        ports = tuple(sorted(set(self.ports)))
        if not ports or len(ports) > 128:
            raise ValueError("profile must define 1..128 unique ports")
        for port in ports:
            _bounded_int(port, "port", 1, 65535)
        object.__setattr__(self, "ports", ports)
        _finite(self.connect_timeout, "connect_timeout", 0.05, 10.0)
        _bounded_int(self.min_concurrency, "min_concurrency", 1, 512)
        _bounded_int(self.max_concurrency, "max_concurrency", self.min_concurrency, 512)
        _finite(self.rate_per_second, "rate_per_second", 0.1, 100000.0)
        _bounded_int(self.burst, "burst", 1, 4096)
        _bounded_int(self.max_targets, "max_targets", 1, 65536)
        _finite(self.scan_timeout, "scan_timeout", 1.0, 86400.0)
        if not isinstance(self.adaptive, bool):
            raise ValueError("adaptive must be boolean")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["ports"] = list(self.ports)
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ScanProfile":
        if not isinstance(value, Mapping):
            raise ValueError("profile must be an object")
        fields = dict(value)
        if isinstance(fields.get("ports"), list):
            fields["ports"] = tuple(fields["ports"])
        return cls(**fields)


PROFILES: Mapping[str, ScanProfile] = {
    "quiet": ScanProfile("quiet", (22, 80, 443), 1.2, 32, 4, 25.0, 8, 1024, 600.0),
    "balanced": ScanProfile(),
    "fast": ScanProfile("fast", (22, 53, 80, 443, 445, 3389), 0.5, 256, 16, 800.0, 128, 8192, 300.0),
}


class AdaptiveConcurrency:
    """AIMD controller that reacts to measured latency and transport failures."""
    def __init__(self, minimum: int = 8, maximum: int = 128, initial: Optional[int] = None,
                 *, latency_target: float = 0.8, failure_threshold: float = 0.15) -> None:
        self.minimum = _bounded_int(minimum, "minimum", 1, 512)
        self.maximum = _bounded_int(maximum, "maximum", self.minimum, 512)
        self.current = _bounded_int(initial if initial is not None else min(32, maximum),
                                    "initial", self.minimum, self.maximum)
        self.latency_target = _finite(latency_target, "latency_target", 0.01, 30.0)
        self.failure_threshold = _finite(failure_threshold, "failure_threshold", 0.01, 1.0)

    def observe(self, *, latency_seconds: float, failures: int, completed: int) -> int:
        latency = _finite(latency_seconds, "latency_seconds", 0.0, 3600.0)
        _bounded_int(failures, "failures", 0, 1_000_000_000)
        _bounded_int(completed, "completed", 1, 1_000_000_000)
        ratio = failures / completed
        if ratio > self.failure_threshold or latency > self.latency_target * 2:
            self.current = max(self.minimum, self.current // 2)
        elif latency <= self.latency_target and ratio <= self.failure_threshold / 2:
            self.current = min(self.maximum, self.current + max(1, self.current // 8))
        return self.current


class RateLimiter:
    """Thread-safe token bucket; callers await acquire before issuing each probe."""
    def __init__(self, rate: float, capacity: int, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.rate = _finite(rate, "rate", 0.1, 100000.0)
        self.capacity = _bounded_int(capacity, "capacity", 1, 4096)
        self._tokens = float(capacity)
        self._clock = clock
        self._updated = clock()
        self._lock = threading.Lock()

    def delay(self, amount: float = 1.0) -> float:
        amount = _finite(amount, "amount", 0.001, float(self.capacity))
        with self._lock:
            now = self._clock()
            if now < self._updated:
                wait = self._updated - now + amount / self.rate
                self._updated += amount / self.rate
                self._tokens = 0.0
                return wait
            self._tokens = min(float(self.capacity), self._tokens + (now - self._updated) * self.rate)
            self._updated = now
            if self._tokens >= amount:
                self._tokens -= amount
                return 0.0
            wait = (amount - self._tokens) / self.rate
            self._tokens = 0.0
            self._updated = now + wait
            return wait

    async def acquire(self, amount: float = 1.0) -> None:
        while True:
            wait = self.delay(amount)
            if wait <= 0:
                return
            await asyncio.sleep(wait)


class ScanCancelled(RuntimeError):
    """Raised when an operation observes a cancellation request."""


class CancellationToken:
    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason: Optional[str] = None

    def cancel(self, reason: str = "cancelled by operator") -> None:
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 256:
            raise ValueError("cancellation reason must contain 1..256 characters")
        self.reason = reason.strip()
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ScanCancelled(self.reason or "scan cancelled")

    async def wait(self) -> None:
        while not self.cancelled:
            await asyncio.sleep(0.1)


@dataclass(frozen=True)
class ScanCheckpoint:
    scan_id: str
    scope: tuple[str, ...]
    profile: Mapping[str, Any]
    completed_targets: tuple[str, ...]
    observations: tuple[Mapping[str, Any], ...]
    created_at: float
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {"version": self.version, "scan_id": self.scan_id, "scope": list(self.scope),
                "profile": dict(self.profile), "completed_targets": list(self.completed_targets),
                "observations": [dict(x) for x in self.observations], "created_at": self.created_at}


class CheckpointStore:
    """Atomic, bounded checkpoint persistence with strict schema and scope validation."""
    MAX_BYTES = 16 * 1024 * 1024

    def __init__(self, path: os.PathLike[str] | str) -> None:
        self.path = Path(path)

    def save(self, checkpoint: ScanCheckpoint) -> Path:
        if not isinstance(checkpoint, ScanCheckpoint):
            raise ValueError("checkpoint must be a ScanCheckpoint")
        payload = json.dumps(checkpoint.to_dict(), sort_keys=True, ensure_ascii=False,
                             allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(payload) > self.MAX_BYTES:
            raise ValueError("checkpoint exceeds size limit")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("checkpoint destination must not be a symlink")
        fd, temporary = tempfile.mkstemp(prefix=".scan-checkpoint-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return self.path

    def load(self) -> ScanCheckpoint:
        if self.path.is_symlink():
            raise ValueError("checkpoint must not be a symlink")
        raw = self.path.read_bytes()
        if len(raw) > self.MAX_BYTES:
            raise ValueError("checkpoint exceeds size limit")
        try:
            data = json.loads(raw.decode("utf-8"),
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError("checkpoint is not valid UTF-8 JSON") from exc
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("unsupported checkpoint version")
        if not all(key in data for key in ("scan_id", "scope", "profile", "completed_targets", "observations", "created_at")):
            raise ValueError("checkpoint is missing required fields")
        if not isinstance(data["scan_id"], str) or not data["scan_id"] or len(data["scan_id"]) > 128:
            raise ValueError("checkpoint scan ID is invalid")
        scope = validate_scope(data["scope"], max_targets=65536)
        if not isinstance(data["completed_targets"], list) or any(not isinstance(x, str) for x in data["completed_targets"]):
            raise ValueError("checkpoint completed_targets must be a string array")
        completed = tuple(data["completed_targets"])
        expanded = set(_expand_scope(scope, 65536))
        if len(set(completed)) != len(completed) or any(x not in expanded for x in completed):
            raise ValueError("checkpoint contains targets outside its original scope")
        if not isinstance(data["profile"], dict) or not isinstance(data["observations"], list):
            raise ValueError("checkpoint fields are invalid")
        created_at = _finite(data["created_at"], "created_at", 0.0, 1e12)
        if any(not isinstance(x, Mapping) for x in data["observations"]):
            raise ValueError("checkpoint observations must be objects")
        return ScanCheckpoint(data["scan_id"], scope, data["profile"], completed,
                              tuple(data["observations"]), created_at, 1)


def validate_scope(values: Iterable[str], *, max_targets: int = 4096) -> tuple[str, ...]:
    _bounded_int(max_targets, "max_targets", 1, 65536)
    if isinstance(values, (str, bytes)):
        raise ValueError("scope must be an iterable of IP/CIDR entries, not a string")
    networks = set()
    count = 0
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("scope entries must be non-empty IP/CIDR strings")
        network = ipaddress.ip_network(value.strip(), strict=False)
        count += network.num_addresses
        if count > max_targets:
            raise ValueError("scope exceeds configured address limit")
        networks.add(str(network))
    if not networks:
        raise ValueError("an explicit non-empty scope is required")
    return tuple(sorted(networks, key=lambda x: (ipaddress.ip_network(x).version,
                                                  int(ipaddress.ip_network(x).network_address),
                                                  ipaddress.ip_network(x).prefixlen)))


def _expand_scope(scope: Sequence[str], limit: int) -> tuple[str, ...]:
    values = []
    for value in scope:
        network = ipaddress.ip_network(value)
        values.extend((str(network.network_address),) if network.prefixlen == network.max_prefixlen
                      else (str(x) for x in network.hosts()))
        if len(values) > limit:
            raise ValueError("scope expansion exceeds limit")
    return tuple(values)


@dataclass(frozen=True)
class IdentityCandidate:
    address: str
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    dhcp_client_id: Optional[str] = None
    machine_id: Optional[str] = None
    certificate_fingerprint: Optional[str] = None
    agent_id: Optional[str] = None


@dataclass(frozen=True)
class IdentityMatch:
    left: str
    right: str
    confidence: float
    reasons: tuple[str, ...]


def correlate_identities(candidates: Sequence[IdentityCandidate]) -> tuple[IdentityMatch, ...]:
    """Return pairwise matches only for strong, non-conflicting stable identifiers.

    IP and hostname alone are deliberately insufficient: both are routinely reused.
    Conflicting stable identifiers veto a match even when another field agrees.
    """
    matches = []
    for index, left in enumerate(candidates):
        for right in candidates[index + 1:]:
            reasons = []
            conflicts = []
            for name in ("mac_address", "dhcp_client_id", "machine_id",
                         "certificate_fingerprint", "agent_id"):
                a, b = getattr(left, name), getattr(right, name)
                if a and b:
                    normalize = lambda x: x.strip().casefold()
                    if normalize(a) == normalize(b):
                        reasons.append(name)
                    else:
                        conflicts.append(name)
            if conflicts or not reasons:
                continue
            confidence = min(0.99, 0.72 + 0.08 * (len(reasons) - 1))
            matches.append(IdentityMatch(left.address, right.address, confidence, tuple(reasons)))
    return tuple(matches)


@dataclass(frozen=True)
class AgentRegistration:
    agent_id: str
    scopes: tuple[str, ...]
    capabilities: tuple[str, ...]
    secret: bytes
    expires_at: float


class AgentAuthenticator:
    """HMAC-authenticated, expiring agent messages with timestamp and nonce replay defence."""
    def __init__(self, *, clock: Callable[[], float] = time.time, max_skew: float = 60.0) -> None:
        self._clock = clock
        self.max_skew = _finite(max_skew, "max_skew", 1.0, 600.0)
        self._agents: dict[str, AgentRegistration] = {}
        # Retain each accepted nonce until its signed timestamp leaves the
        # complete acceptance window. Never evict live replay entries.
        self._nonces: dict[str, dict[str, int]] = {}
        self._nonce_lock = threading.Lock()
        self._max_nonces_per_agent = 10000

    def register(self, registration: AgentRegistration) -> None:
        if (not isinstance(registration, AgentRegistration) or not isinstance(registration.agent_id, str)
                or not registration.agent_id.strip() or len(registration.agent_id) > 128
                or any(ord(char) < 33 or ord(char) == 127 for char in registration.agent_id)
                or not isinstance(registration.secret, bytes) or len(registration.secret) < 32):
            raise ValueError("agent registration requires a bounded ID and at least 32 secret bytes")
        if not isinstance(registration.scopes, (tuple, list)):
            raise ValueError("agent scopes must be an array")
        scopes = validate_scope(registration.scopes, max_targets=65536)
        if (not isinstance(registration.capabilities, (tuple, list)) or not registration.capabilities
                or len(registration.capabilities) > 32
                or any(not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value)
                       for value in registration.capabilities)):
            raise ValueError("agent capabilities must be a non-empty array of lowercase identifiers")
        capabilities = tuple(sorted(set(registration.capabilities)))
        expires_at = _finite(registration.expires_at, "expires_at", 0.0, 1e12)
        if expires_at <= self._clock():
            raise ValueError("agent registration is already expired")
        registered = AgentRegistration(
            registration.agent_id, scopes, capabilities, bytes(registration.secret), expires_at)
        with self._nonce_lock:
            self._agents[registration.agent_id] = registered

    def sign(self, agent_id: str, timestamp: int, nonce: str, payload: Mapping[str, Any]) -> str:
        if not isinstance(agent_id, str):
            raise ValueError("agent ID must be a string")
        agent = self._agents.get(agent_id)
        if agent is None:
            raise ValueError("unknown agent")
        body = json.dumps({"agent_id": agent_id, "timestamp": timestamp, "nonce": nonce,
                           "payload": payload}, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
        return hmac.new(agent.secret, body, hashlib.sha256).hexdigest()

    def verify(self, agent_id: str, timestamp: int, nonce: str,
               payload: Mapping[str, Any], signature: str) -> bool:
        if not isinstance(agent_id, str):
            return False
        agent = self._agents.get(agent_id)
        now = self._clock()
        if agent is None or now >= agent.expires_at or not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            return False
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or abs(now - timestamp) > self.max_skew:
            return False
        if not isinstance(payload, Mapping) or not isinstance(signature, str):
            return False
        try:
            body = json.dumps(
                {"agent_id": agent_id, "timestamp": timestamp, "nonce": nonce,
                 "payload": payload},
                sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return False
        expected = hmac.new(agent.secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False

        # The check-and-record must be atomic: concurrent deliveries of the
        # same correctly signed message must not both pass verification.
        with self._nonce_lock:
            current = self._clock()
            if (self._agents.get(agent_id) is not agent or current >= agent.expires_at
                    or abs(current - timestamp) > self.max_skew):
                return False
            seen = self._nonces.setdefault(agent_id, {})
            expired = [value for value, signed_at in seen.items()
                       if abs(current - signed_at) > self.max_skew]
            for value in expired:
                del seen[value]
            if nonce in seen or len(seen) >= self._max_nonces_per_agent:
                return False
            seen[nonce] = timestamp
        return True

    def supports(self, agent_id: str, capability: str) -> bool:
        """Return whether a registered, unexpired agent has a named capability."""
        if not isinstance(agent_id, str) or not isinstance(capability, str):
            return False
        agent = self._agents.get(agent_id)
        return bool(agent and agent.expires_at > self._clock() and capability in agent.capabilities)

    def authorize_scope(self, agent_id: str, requested: Iterable[str]) -> tuple[str, ...]:
        if not isinstance(agent_id, str):
            raise PermissionError("agent ID must be a string")
        agent = self._agents.get(agent_id)
        if agent is None or self._clock() > agent.expires_at:
            raise PermissionError("agent registration is missing or expired")
        requested_scope = validate_scope(requested, max_targets=65536)
        allowed = tuple(ipaddress.ip_network(x) for x in agent.scopes)
        for value in requested_scope:
            network = ipaddress.ip_network(value)
            if not any(network.version == parent.version and network.subnet_of(parent) for parent in allowed):
                raise PermissionError(f"agent is not authorized for scope {value}")
        return requested_scope


class RecurringSchedule:
    """Deterministic recurring-run calculator; execution is delegated to the caller."""
    def __init__(self, interval_seconds: int, *, next_run_at: Optional[float] = None) -> None:
        self.interval_seconds = _bounded_int(interval_seconds, "interval_seconds", 60, 31_536_000)
        self.next_run_at = float(next_run_at) if next_run_at is not None else time.time() + self.interval_seconds
        if not math.isfinite(self.next_run_at):
            raise ValueError("next_run_at must be finite")

    def due(self, now: Optional[float] = None) -> bool:
        return (time.time() if now is None else _finite(now, "now", 0.0, 1e12)) >= self.next_run_at

    def advance(self, now: Optional[float] = None) -> float:
        current = time.time() if now is None else _finite(now, "now", 0.0, 1e12)
        if current < self.next_run_at:
            return self.next_run_at
        missed = int((current - self.next_run_at) // self.interval_seconds) + 1
        self.next_run_at += missed * self.interval_seconds
        return self.next_run_at


async def run_bounded(
    targets: Iterable[str],
    probe: Callable[[str], Awaitable[Any]],
    *,
    profile: ScanProfile = PROFILES["balanced"],
    cancellation: Optional[CancellationToken] = None,
    checkpoint_store: Optional[CheckpointStore] = None,
    resume: Optional[ScanCheckpoint] = None,
    progress: Optional[Callable[[int, int], Any]] = None,
) -> tuple[Any, ...]:
    """Run bounded batches; adapt concurrency without creating one task per target."""
    if not isinstance(profile, ScanProfile) or not callable(probe):
        raise ValueError("profile and asynchronous probe are required")
    scope = validate_scope(targets, max_targets=profile.max_targets)
    expanded = _expand_scope(scope, profile.max_targets)
    if resume is not None:
        if resume.scope != scope or dict(resume.profile) != profile.to_dict():
            raise ValueError("resume checkpoint does not match scope and scan profile")
        completed = set(resume.completed_targets)
        results: list[Any] = list(resume.observations)
    else:
        completed, results = set(), []
    if not completed.issubset(set(expanded)):
        raise ValueError("resume checkpoint contains targets outside the scan scope")
    pending = [address for address in expanded if address not in completed]
    token = cancellation or CancellationToken()
    limiter = RateLimiter(profile.rate_per_second, profile.burst)
    controller = AdaptiveConcurrency(
        profile.min_concurrency, profile.max_concurrency,
        min(profile.max_concurrency, max(profile.min_concurrency, 32)),
    )
    concurrency = controller.current
    failures = 0
    attempts: dict[str, int] = {}
    exhausted: list[str] = []
    deadline = time.monotonic() + profile.scan_timeout

    def save_checkpoint() -> None:
        if checkpoint_store:
            checkpoint_store.save(ScanCheckpoint(
                "scan-" + hashlib.sha256("|".join(scope).encode()).hexdigest()[:16],
                scope, profile.to_dict(), tuple(sorted(completed)),
                tuple(x for x in results if isinstance(x, Mapping)), time.time()))

    async def probe_one(address: str) -> Any:
        token.raise_if_cancelled()
        await limiter.acquire()
        token.raise_if_cancelled()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("scan deadline exceeded")
        target_budget = profile.connect_timeout * max(4, len(profile.ports) + 1)
        return await asyncio.wait_for(probe(address), timeout=min(target_budget, remaining))

    try:
        while pending:
            token.raise_if_cancelled()
            if time.monotonic() >= deadline:
                raise asyncio.TimeoutError("scan deadline exceeded")
            batch = pending[:concurrency]
            del pending[:len(batch)]
            batch_started = time.monotonic()
            outcomes = await asyncio.gather(
                *(probe_one(address) for address in batch),
                return_exceptions=True,
            )
            batch_failures = 0
            for address, outcome in zip(batch, outcomes):
                if isinstance(outcome, BaseException):
                    if isinstance(outcome, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                        raise outcome
                    batch_failures += 1
                    attempts[address] = attempts.get(address, 0) + 1
                    if attempts[address] <= 2:
                        pending.append(address)
                    else:
                        exhausted.append(address)
                    continue
                if checkpoint_store is not None and not isinstance(outcome, Mapping):
                    converter = getattr(outcome, "to_dict", None)
                    if not callable(converter):
                        raise ValueError("checkpointed probe results must be mappings or expose to_dict()")
                    outcome = converter()
                    if not isinstance(outcome, Mapping):
                        raise ValueError("checkpointed probe to_dict() must return a mapping")
                results.append(outcome)
                completed.add(address)
            failures += batch_failures
            token.raise_if_cancelled()
            if progress:
                response = progress(len(completed), len(expanded))
                if asyncio.iscoroutine(response):
                    await response
            elapsed = max(0.000001, time.monotonic() - batch_started)
            if profile.adaptive:
                concurrency = controller.observe(
                    latency_seconds=elapsed / max(1, len(batch)),
                    failures=batch_failures, completed=len(batch),
                )
            save_checkpoint()
        save_checkpoint()
        if exhausted:
            raise RuntimeError(f"{len(exhausted)} target probes failed after three attempts")
    except (ScanCancelled, asyncio.CancelledError, asyncio.TimeoutError):
        save_checkpoint()
        raise
    return tuple(results)




def _process_is_alive(pid: int) -> bool:
    """Check a PID without sending a signal (Windows os.kill(pid, 0) is unsafe)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong))
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
        kernel32.CloseHandle.restype = ctypes.c_int
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied means the process may still be alive
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class PersistentScheduleState:
    """Atomic restart-safe schedule state."""
    MAX_BYTES = 4096

    def __init__(self, path: os.PathLike[str] | str) -> None:
        self.path = Path(path)

    def load(self, interval_seconds: int) -> RecurringSchedule:
        if self.path.is_symlink():
            raise ValueError("schedule state must not be a symlink")
        if not self.path.exists():
            return RecurringSchedule(interval_seconds)
        raw = self.path.read_bytes()
        if len(raw) > self.MAX_BYTES:
            raise ValueError("schedule state exceeds size limit")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("schedule state is not valid UTF-8 JSON") from exc
        if not isinstance(value, dict) or value.get("version") != 1:
            raise ValueError("unsupported schedule state")
        if value.get("interval_seconds") != interval_seconds:
            raise ValueError("configured interval does not match persisted schedule")
        return RecurringSchedule(interval_seconds, next_run_at=_finite(
            value.get("next_run_at"), "next_run_at", 0.0, 1e12))

    def save(self, schedule: RecurringSchedule) -> None:
        payload = json.dumps({"version": 1, "interval_seconds": schedule.interval_seconds,
                              "next_run_at": schedule.next_run_at},
                             sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("schedule state must not be a symlink")
        fd, temporary = tempfile.mkstemp(prefix=".schedule-state-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


class PersistentRecurringSnapshotCollector:
    """Restart-safe recurring snapshot service with process-exclusive ownership."""
    def __init__(self, store: Any, state: PersistentScheduleState,
                 schedule: RecurringSchedule, collect: Callable[[], Awaitable[Any]]) -> None:
        from .history import SnapshotStore
        if not isinstance(store, SnapshotStore) or not isinstance(state, PersistentScheduleState):
            raise ValueError("persistent collector requires SnapshotStore and PersistentScheduleState")
        if not isinstance(schedule, RecurringSchedule) or not callable(collect):
            raise ValueError("persistent collector requires a schedule and async collect callback")
        self.store, self.state, self.schedule, self.collect = store, state, schedule, collect
        self.lock_path = state.path.with_suffix(state.path.suffix + ".lock")

    async def run_forever(self, cancellation: Optional[CancellationToken] = None) -> tuple[Path, ...]:
        token = cancellation or CancellationToken()
        archived: list[Path] = []
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.lock_path.is_symlink():
            raise ValueError("schedule lock must not be a symlink")
        try:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if self.lock_path.is_symlink():
                raise ValueError("schedule lock must not be a symlink")
            try:
                owner_pid = int(self.lock_path.read_text(encoding="ascii").strip())
                owner_alive = _process_is_alive(owner_pid)
            except (ValueError, OSError):
                owner_alive = False
            if owner_alive:
                raise RuntimeError("another recurring collector owns the schedule lock")
            with contextlib.suppress(FileNotFoundError):
                self.lock_path.unlink()
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError as exc:
                raise RuntimeError("another recurring collector owns the schedule lock") from exc
        try:
            with os.fdopen(fd, "w", encoding="ascii") as lock:
                lock.write(str(os.getpid()))
                lock.flush()
            self.state.save(self.schedule)
            while not token.cancelled:
                now = time.time()
                if self.schedule.due(now):
                    token.raise_if_cancelled()
                    # Persist the claim before collection: a crash cannot replay
                    # the same interval and silently create duplicate snapshots.
                    self.schedule.advance(now)
                    self.state.save(self.schedule)
                    snapshot = await self.collect()
                    archived.append(self.store.save(snapshot))
                    continue
                await asyncio.sleep(min(1.0, max(0.05, self.schedule.next_run_at - now)))
            return tuple(archived)
        finally:
            with contextlib.suppress(FileNotFoundError):
                self.lock_path.unlink()


class RecurringSnapshotCollector:
    """Archive fresh topology results on a bounded recurring schedule."""
    def __init__(self, store: Any, schedule: RecurringSchedule,
                 collect: Callable[[], Awaitable[Any]]) -> None:
        from .history import SnapshotStore
        if not isinstance(store, SnapshotStore) or not isinstance(schedule, RecurringSchedule) or not callable(collect):
            raise ValueError("collector requires SnapshotStore, RecurringSchedule and async collect callback")
        self.store = store
        self.schedule = schedule
        self.collect = collect

    async def run_once(self) -> Path:
        snapshot = await self.collect()
        return self.store.save(snapshot)

    async def run_forever(self, cancellation: Optional[CancellationToken] = None) -> tuple[Path, ...]:
        token = cancellation or CancellationToken()
        archived: list[Path] = []
        while not token.cancelled:
            now = time.time()
            if self.schedule.due(now):
                token.raise_if_cancelled()
                archived.append(await self.run_once())
                self.schedule.advance(time.time())
                continue
            await asyncio.sleep(min(1.0, max(0.05, self.schedule.next_run_at - now)))
        return tuple(archived)
