"""Versioned Python adapter for the optional SpectraScan Go discovery engine.

Python remains the domain/orchestration layer. This module owns process lifecycle,
authorization translation, report validation, domain-model conversion and replay
into the existing Python event hub. The Go process never writes Python state.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import inspect
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import socket
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Sequence

from .discovery import (
    DiscoveryObservation, DiscoveryResult, InterfaceAddress, NetworkInterface,
    build_topology, derive_networks, discover_local, merge_discovery_results,
    resolve_host_addresses,
)
from .event_stream import MAX_EVENT_BYTES, DiscoveryEventHub
from .intelligence import IntelligenceReport, ServiceObservation, analyze_network
from .models import ObservationEvidence
from .phase_j import AuthorizationScope

BRIDGE_SCHEMA_VERSION = "spectrascan-python-go-bridge/1.0"
GO_DISCOVERY_SCHEMA = "spectrascan-discovery/1.0"
MAX_GO_TARGETS = 4096
MAX_GO_PORTS = 8
MAX_GO_REPORT_BYTES = 64 * 1024 * 1024
MAX_GO_EVENTS = 50_000
MAX_GO_EVIDENCE_PER_HOST = 128
MAX_GO_SERVICES_PER_HOST = 8
_MAX_STDERR_BYTES = 32 * 1024
_SHUTDOWN_GRACE_SECONDS = 5.0


def _graph_event_batches(graph: Any):
    """Yield JSON-size-bounded graph updates, preserving node-before-edge order."""
    nodes = [node.to_dict() for node in graph.nodes]
    edges = [edge.to_dict() for edge in graph.edges]
    combined = {"nodes": nodes, "edges": edges}
    # Reserve room for engine/snapshot metadata added by the caller.
    payload_limit = MAX_EVENT_BYTES - 1024
    if len(json.dumps(combined, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")) <= payload_limit:
        yield nodes, edges
        return

    empty_payload_size = len(json.dumps(
        {"nodes": [], "edges": []}, separators=(",", ":"), allow_nan=False
    ).encode("utf-8"))

    def bounded_chunks(rows: list[dict[str, Any]], field: str):
        encoded_rows = [
            json.dumps(row, ensure_ascii=False, separators=(",", ":"),
                       allow_nan=False).encode("utf-8")
            for row in rows
        ]
        batch: list[dict[str, Any]] = []
        size = empty_payload_size
        for row, encoded in zip(rows, encoded_rows):
            extra = len(encoded) + (1 if batch else 0)
            if size + extra > payload_limit:
                if not batch:
                    raise GoEngineProtocolError(
                        f"single topology {field} record exceeds the event size limit"
                    )
                yield batch
                batch = [row]
                size = empty_payload_size + len(encoded)
            else:
                batch.append(row)
                size += extra
        if batch:
            yield batch

    for batch in bounded_chunks(nodes, "node"):
        yield batch, []
    for batch in bounded_chunks(edges, "edge"):
        yield [], batch


class GoEngineError(RuntimeError):
    """Base class for Go bridge errors."""


class GoEngineUnavailable(GoEngineError):
    """No usable Go engine executable could be resolved."""


class GoEngineExecutionError(GoEngineError):
    """The Go process exited unsuccessfully."""


class GoEngineTimeout(GoEngineError):
    """The Go process did not finish within its scan budget."""


class GoEngineProtocolError(GoEngineError):
    """The Go report violated the versioned interchange contract."""


@dataclass(frozen=True)
class GoEngineConfig:
    """A deliberately bounded subset of the Go engine's currently supported profile."""

    ports: tuple[int, ...] = (443, 80)
    timeout: float = 0.75
    scan_timeout: float = 300.0
    workers: int = 32
    max_targets: int = MAX_GO_TARGETS
    rate_per_second: float = 20.0
    burst: int = 5
    enable_arp: bool = False
    enable_icmp: bool = True
    enable_neighbor_cache: bool = True
    enable_reverse_dns: bool = True
    enable_service_identification: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.ports, (tuple, list)):
            raise ValueError("ports must be a sequence")
        ports = tuple(self.ports)
        if len(ports) > MAX_GO_PORTS:
            raise ValueError(f"the current Go engine supports at most {MAX_GO_PORTS} TCP ports per run")
        if any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports):
            raise ValueError("ports must contain integers in the range 1..65535")
        if len(set(ports)) != len(ports):
            raise ValueError("ports must not contain duplicates")
        object.__setattr__(self, "ports", tuple(sorted(ports)))
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float)):
            raise ValueError("timeout must be numeric")
        if not math.isfinite(float(self.timeout)) or not 0.05 <= float(self.timeout) <= 10.0:
            raise ValueError("timeout must be between 0.05 and 10 seconds")
        if isinstance(self.scan_timeout, bool) or not isinstance(self.scan_timeout, (int, float)):
            raise ValueError("scan_timeout must be numeric")
        if not math.isfinite(float(self.scan_timeout)) or not 1.0 <= float(self.scan_timeout) <= 86400.0:
            raise ValueError("scan_timeout must be between 1 and 86400 seconds")
        for value, name, maximum in (
            (self.workers, "workers", 256),
            (self.max_targets, "max_targets", MAX_GO_TARGETS),
            (self.burst, "burst", 100),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be an integer between 1 and {maximum}")
        if isinstance(self.rate_per_second, bool) or not isinstance(self.rate_per_second, (int, float)):
            raise ValueError("rate_per_second must be numeric")
        if not math.isfinite(float(self.rate_per_second)) or not 0.1 <= float(self.rate_per_second) <= 1000.0:
            raise ValueError("rate_per_second must be between 0.1 and 1000 probes per second")
        for name in (
            "enable_arp", "enable_icmp", "enable_neighbor_cache",
            "enable_reverse_dns", "enable_service_identification",
        ):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be boolean")
        if not self.ports and not any((self.enable_arp, self.enable_icmp, self.enable_neighbor_cache)):
            raise ValueError("at least one discovery signal must be enabled")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["ports"] = list(self.ports)
        return value


@dataclass(frozen=True)
class GoEngineResult:
    """Python-native discovery plus the confirmed Go service observations."""

    discovery: DiscoveryResult
    services: tuple[ServiceObservation, ...]
    snapshot_id: str
    engine_version: str
    status: str
    events: tuple[Mapping[str, Any], ...] = ()
    bridge_schema: str = BRIDGE_SCHEMA_VERSION
    report: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)
    vendor_by_address: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.bridge_schema != BRIDGE_SCHEMA_VERSION:
            raise ValueError("unsupported bridge schema")
        if self.status not in {"completed", "partial"}:
            raise ValueError("unsupported Go discovery status")
        if not isinstance(self.discovery, DiscoveryResult):
            raise TypeError("discovery must be a DiscoveryResult")
        if any(not isinstance(item, ServiceObservation) for item in self.services):
            raise TypeError("services must contain ServiceObservation values")

    def analyze(self, *, snapshot_id: Optional[str] = None) -> IntelligenceReport:
        """Run the existing Python graph/intelligence pipeline over Go evidence."""
        mac_by_address = {
            item.address: item.mac_address
            for item in self.discovery.observations if item.mac_address
        }
        return analyze_network(
            self.discovery, snapshot_id=snapshot_id or self.snapshot_id,
            services=self.services, vendor_by_address=self.vendor_by_address,
            mac_by_address=mac_by_address,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "bridge_schema": self.bridge_schema,
            "engine_version": self.engine_version,
            "snapshot_id": self.snapshot_id,
            "status": self.status,
            "discovery": self.discovery.to_dict(),
            "services": [item.to_dict() for item in self.services],
            "vendor_by_address": dict(self.vendor_by_address),
            "events": [dict(item) for item in self.events],
        }


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON value {value} is not permitted")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _text(value: Any, name: str, limit: int = 512, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise GoEngineProtocolError(f"{name} must be a non-empty string")
    if len(value) > limit or any(ord(char) < 32 and char not in "\t" for char in value):
        raise GoEngineProtocolError(f"{name} is invalid or exceeds {limit} characters")
    return value.strip()


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(k, str) for k in value):
        raise GoEngineProtocolError(f"{name} must be a JSON object")
    return value


def _sequence(value: Any, name: str, maximum: int) -> Sequence[Any]:
    if not isinstance(value, list) or len(value) > maximum:
        raise GoEngineProtocolError(f"{name} must be an array with at most {maximum} entries")
    return value


def _timestamp(value: Any, name: str) -> tuple[str, float]:
    raw = _text(value, name, 80)
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})",
        raw,
    )
    if match is None:
        raise GoEngineProtocolError(f"{name} must be an RFC3339 timestamp with at most nanosecond precision")
    base, fraction, zone = match.groups()
    # datetime stores microseconds. Validate all 1–9 RFC3339 fractional digits,
    # then truncate only the in-memory representation; the original observed_at
    # string remains attached to its evidence record unchanged.
    normalized = base + ((fraction or "")[:7]) + zone.replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise GoEngineProtocolError(f"{name} must be a valid RFC3339 timestamp") from exc
    parsed = parsed.astimezone(dt.timezone.utc)
    return parsed.isoformat().replace("+00:00", "Z"), parsed.timestamp()


def _address(value: Any, name: str) -> str:
    raw = _text(value, name, 64)
    if "%" in raw:
        raise GoEngineProtocolError(f"{name} must not contain an IPv6 zone")
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise GoEngineProtocolError(f"{name} is not an IP address") from exc
    if parsed.is_unspecified or parsed.is_multicast or getattr(parsed, "ipv4_mapped", None):
        raise GoEngineProtocolError(f"{name} is not a supported unicast address")
    return str(parsed)


def _number(value: Any, name: str, minimum: float = 0.0, maximum: float = 1.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GoEngineProtocolError(f"{name} must be numeric")
    result = float(value)
    if not math.isfinite(result) or not minimum <= result <= maximum:
        raise GoEngineProtocolError(f"{name} must be between {minimum} and {maximum}")
    return result


def _parse_tls(value: Any, name: str) -> Mapping[str, Any]:
    row = _mapping(value, name)
    _text(row.get("version"), f"{name}.version", 80)
    _text(row.get("cipher_suite"), f"{name}.cipher_suite", 160)
    for field_name, limit in (
        ("server_name", 253),
        ("certificate_subject", 2048),
        ("certificate_issuer", 2048),
        ("verification_error", 2048),
    ):
        field_value = row.get(field_name)
        if field_value is not None:
            _text(field_value, f"{name}.{field_name}", limit, allow_empty=True)
    not_before = row.get("not_before")
    not_after = row.get("not_after")
    parsed_before = _timestamp(not_before, f"{name}.not_before")[1] if not_before is not None else None
    parsed_after = _timestamp(not_after, f"{name}.not_after")[1] if not_after is not None else None
    if parsed_before is not None and parsed_after is not None and parsed_after < parsed_before:
        raise GoEngineProtocolError(f"{name} certificate validity interval is inverted")
    san_count = row.get("san_count")
    if isinstance(san_count, bool) or not isinstance(san_count, int) or not 0 <= san_count <= 10000:
        raise GoEngineProtocolError(f"{name}.san_count is invalid")
    if not isinstance(row.get("chain_verified"), bool):
        raise GoEngineProtocolError(f"{name}.chain_verified must be boolean")
    findings = _sequence(row.get("findings", []), f"{name}.findings", 64)
    for index, finding in enumerate(findings):
        _text(finding, f"{name}.findings[{index}]", 256)
    return dict(row)


def _sort_networks(values: Iterable[Any]) -> tuple[str, ...]:
    unique = {str(value): value for value in values}
    return tuple(sorted(unique, key=lambda item: (
        unique[item].version, int(unique[item].network_address), unique[item].prefixlen,
    )))


def _collapse_networks(values: Iterable[Any]) -> tuple[Any, ...]:
    v4 = [item for item in values if item.version == 4]
    v6 = [item for item in values if item.version == 6]
    collapsed = tuple(ipaddress.collapse_addresses(v4)) + tuple(ipaddress.collapse_addresses(v6))
    return tuple(sorted(collapsed, key=lambda item: (
        item.version, int(item.network_address), item.prefixlen,
    )))


def _expand_go_scope(network: Any) -> Iterable[str]:
    """Mirror Go ExpandAuthorizedScope host/network/broadcast handling exactly."""
    if network.num_addresses > (1 << 12):
        raise ValueError(f"scope {network} exceeds the Go engine's 4096-address expansion bound")
    first, last = int(network.network_address), int(network.broadcast_address)
    if network.version == 4 and network.prefixlen <= 30:
        first += 1
        last -= 1
    elif network.version == 6 and network.prefixlen < 128:
        first += 1
    if last < first:
        return ()
    address_type = ipaddress.IPv4Address if network.version == 4 else ipaddress.IPv6Address
    return (str(address_type(value)) for value in range(first, last + 1))


def _resolve_approval(value: AuthorizationScope | Mapping[str, Any]) -> AuthorizationScope:
    if isinstance(value, AuthorizationScope):
        # Do not trust callers that bypassed AuthorizationScope.from_mapping.
        raw: Mapping[str, Any] = {
            "authorized": True,
            "authorized_by": value.authorized_by,
            "ticket": value.ticket,
            "purpose": value.purpose,
            "expires_at": value.expires_at.isoformat() if isinstance(value.expires_at, dt.datetime) else value.expires_at,
            "targets": list(value.targets),
            "networks": list(value.networks),
        }
        approval = AuthorizationScope.from_mapping(raw)
    else:
        approval = AuthorizationScope.from_mapping(value)
    for name, field_value, maximum in (
        ("authorized_by", approval.authorized_by, 160),
        ("ticket", approval.ticket, 160),
        ("purpose", approval.purpose, 500),
    ):
        if not field_value.strip() or len(field_value) > maximum or any(ord(char) < 32 or ord(char) == 127 for char in field_value):
            raise ValueError(f"authorization {name} is empty, invalid or exceeds its field limit")
    if len(approval.networks) + len(approval.targets) > 256:
        raise ValueError("authorization exceeds the Go engine's 256-entry source limit")
    if dt.datetime.now(dt.timezone.utc) >= approval.expires_at:
        raise PermissionError("authorization record has expired")
    return approval


async def _prepare_authorized_scope(
    scope: Optional[Iterable[str]],
    approval: AuthorizationScope,
    *,
    max_targets: int,
    resolver: Callable[..., Sequence[Any]],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], Mapping[str, tuple[str, ...]]]:
    """Normalize, authorize and pin hostname answers before the Go process starts."""
    if scope is None:
        requested: tuple[str, ...] = tuple(approval.networks) + tuple(approval.targets)
    else:
        if isinstance(scope, (str, bytes)):
            raise ValueError("scope must be an iterable of explicit IP/CIDR/hostname entries")
        requested = tuple(scope)
    if not requested or len(requested) > 256:
        raise ValueError("provide between 1 and 256 explicit scope entries")

    approved_networks = tuple(ipaddress.ip_network(item, strict=False) for item in approval.networks)
    for network in approved_networks:
        if network.network_address.is_unspecified or network.network_address.is_multicast:
            raise ValueError(f"unsupported authorized network {network}")
    requested_networks: list[Any] = []
    exact_addresses: set[str] = set()
    hostname_map: dict[str, set[str]] = {}

    for raw in requested:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("scope entries must be non-empty strings")
        value = raw.strip()
        if "%" in value:
            raise ValueError("IPv6 zone identifiers are not accepted by the Go bridge")
        if "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid requested network {value!r}") from exc
            if network.network_address.is_unspecified or network.network_address.is_multicast:
                raise ValueError(f"unsupported requested network {network}")
            if not any(parent.version == network.version and network.subnet_of(parent)
                       for parent in approved_networks):
                raise PermissionError(f"requested network {network} is outside the authorization record")
            requested_networks.append(network)
            continue

        try:
            address = ipaddress.ip_address(value.split("%", 1)[0])
        except ValueError:
            try:
                resolved = await asyncio.to_thread(resolve_host_addresses, value, resolver=resolver)
            except (OSError, ValueError) as exc:
                raise ValueError(f"DNS resolution failed for authorized target {value!r}") from exc
            if not resolved or len(resolved) > 64:
                raise ValueError(f"hostname {value!r} returned no addresses or exceeded the 64-address DNS bound")
            approval.check(value, resolved=resolved)
            for item in resolved:
                pinned = _address(item, "resolved address")
                exact_addresses.add(pinned)
                hostname_map.setdefault(pinned, set()).add(value.rstrip(".").lower())
        else:
            pinned = _address(str(address), "requested address")
            approval.check(pinned)
            exact_addresses.add(pinned)

    exact_networks = [
        ipaddress.ip_network(f"{item}/{32 if ipaddress.ip_address(item).version == 4 else 128}")
        for item in exact_addresses
    ]
    requested_scopes = list(_sort_networks(requested_networks))
    requested_scopes.extend(_sort_networks(exact_networks))
    requested_scopes = list(dict.fromkeys(requested_scopes))
    if len(requested_scopes) > 256:
        raise ValueError("normalized Go scan scope exceeds 256 entries; group exact targets into authorized CIDRs")

    # The Go authorization format accepts IP networks only. Exact targets are
    # collapsed to the smallest CIDR set that covers exactly those IPs.
    go_approved = _collapse_networks((*approved_networks, *exact_networks))
    if not go_approved or len(go_approved) > 256:
        raise ValueError("Go authorization must normalize to between 1 and 256 IP/CIDR entries")
    scopes = tuple(requested_scopes)
    expected: set[str] = set()
    for raw_network in scopes:
        for item in _expand_go_scope(ipaddress.ip_network(raw_network, strict=False)):
            expected.add(item)
            if len(expected) > max_targets:
                raise ValueError(f"requested scope expands beyond the configured {max_targets}-target limit")
    if not expected:
        raise ValueError("requested scope contains no usable host addresses")
    ordered_targets = tuple(sorted(expected, key=lambda item: (
        ipaddress.ip_address(item).version, int(ipaddress.ip_address(item)),
    )))
    return (
        scopes, ordered_targets, tuple(str(item) for item in go_approved),
        {address: tuple(sorted(names)) for address, names in hostname_map.items()},
    )


def _parse_evidence(raw: Any, name: str) -> ObservationEvidence:
    row = _mapping(raw, name)
    source = _text(row.get("source"), f"{name}.source", 120)
    method = _text(row.get("method"), f"{name}.method", 120)
    observed_at = row.get("observed_at")
    if observed_at is not None:
        observed_at = _text(observed_at, f"{name}.observed_at", 80)
        _timestamp(observed_at, f"{name}.observed_at")
    details = _mapping(row.get("details", {}), f"{name}.details")
    try:
        return ObservationEvidence(source, method, observed_at, details)
    except (TypeError, ValueError) as exc:
        raise GoEngineProtocolError(f"{name} could not be converted to Python evidence") from exc


def _parse_interfaces(raw: Any) -> tuple[NetworkInterface, ...]:
    interfaces: list[NetworkInterface] = []
    for index, item in enumerate(_sequence(raw, "interfaces", 256)):
        row = _mapping(item, f"interfaces[{index}]")
        name = _text(row.get("name"), f"interfaces[{index}].name", 128)
        if_index, mtu, up = row.get("index", 0), row.get("mtu", 0), row.get("up")
        if isinstance(if_index, bool) or not isinstance(if_index, int) or if_index < 0:
            raise GoEngineProtocolError(f"interfaces[{index}].index is invalid")
        if isinstance(mtu, bool) or not isinstance(mtu, int):
            raise GoEngineProtocolError(f"interfaces[{index}].mtu is invalid")
        # Be tolerant of older/platform-specific Go reports that expose -1
        # for an unknown loopback MTU; the producer now emits the 0 sentinel.
        if mtu < 0:
            mtu = 0
        if not isinstance(up, bool):
            raise GoEngineProtocolError(f"interfaces[{index}].up must be boolean")
        mac = row.get("mac")
        if mac is not None:
            mac = _text(mac, f"interfaces[{index}].mac", 32)
        addresses: list[InterfaceAddress] = []
        for address_index, address_raw in enumerate(_sequence(
            row.get("addresses", []), f"interfaces[{index}].addresses", 128,
        )):
            address_row = _mapping(address_raw, f"interfaces[{index}].addresses[{address_index}]")
            address = _address(address_row.get("address"), "interface address")
            prefix_raw = _text(address_row.get("prefix"), "interface prefix", 64)
            try:
                prefix = ipaddress.ip_network(prefix_raw, strict=False)
                parsed = ipaddress.ip_address(address)
                if prefix.version != parsed.version or parsed not in prefix:
                    raise ValueError("interface address is outside its prefix")
            except ValueError as exc:
                raise GoEngineProtocolError("interface address/prefix pair is invalid") from exc
            scope = (
                "loopback" if parsed.is_loopback else
                "link_local" if parsed.is_link_local else
                "private" if parsed.is_private else "global"
            )
            addresses.append(InterfaceAddress(
                address, prefix.prefixlen,
                socket.AF_INET if parsed.version == 4 else socket.AF_INET6, scope,
            ))
        try:
            interfaces.append(NetworkInterface(
                name, if_index or None, mac, up,
                mtu if 576 <= mtu <= 1_000_000 else None, tuple(addresses),
            ))
        except ValueError as exc:
            raise GoEngineProtocolError(f"interfaces[{index}] is invalid") from exc
    return tuple(interfaces)


def _parse_report(
    report: Mapping[str, Any],
    *,
    expected_scopes: tuple[str, ...],
    expected_targets: tuple[str, ...],
    authorized_by: str,
    ticket: str,
    purpose: str,
    expires_at: dt.datetime,
    approved_networks: tuple[str, ...],
    hostname_map: Mapping[str, tuple[str, ...]],
) -> GoEngineResult:
    if report.get("schema") != GO_DISCOVERY_SCHEMA:
        raise GoEngineProtocolError("unsupported Go discovery report schema")
    status = report.get("status")
    if status not in {"completed", "partial"}:
        raise GoEngineProtocolError("Go discovery report status must be completed or partial")
    snapshot_id = _text(report.get("snapshot_id"), "snapshot_id", 128)
    engine_version = _text(report.get("engine_version"), "engine_version", 80)
    _, started_at = _timestamp(report.get("started_at"), "started_at")
    _, completed_at = _timestamp(report.get("completed_at"), "completed_at")
    if completed_at < started_at:
        raise GoEngineProtocolError("completed_at precedes started_at")

    auth = _mapping(report.get("authorization"), "authorization")
    if _text(auth.get("authorized_by"), "authorization.authorized_by", 160) != authorized_by:
        raise GoEngineProtocolError("Go report authorization owner does not match the submitted authorization")
    if _text(auth.get("ticket"), "authorization.ticket", 160) != ticket:
        raise GoEngineProtocolError("Go report ticket does not match the submitted authorization")
    report_purpose = _text(auth.get("purpose"), "authorization.purpose", 500)
    if report_purpose != purpose:
        raise GoEngineProtocolError("Go report purpose does not match the submitted authorization")
    _, report_expiry = _timestamp(auth.get("expires_at"), "authorization.expires_at")
    if abs(report_expiry - expires_at.timestamp()) > 1.0:
        raise GoEngineProtocolError("Go report expiry does not match the submitted authorization")
    report_networks = _sequence(auth.get("approved_networks"), "authorization.approved_networks", 256)
    normalized_report_networks = tuple(
        _text(item, "authorization.approved_networks entry", 128)
        for item in report_networks
    )
    if len(set(normalized_report_networks)) != len(normalized_report_networks) or set(normalized_report_networks) != set(approved_networks):
        raise GoEngineProtocolError("Go report approved networks do not match the submitted authorization")

    raw_scopes = _sequence(report.get("requested_scopes"), "requested_scopes", 256)
    parsed_scopes = tuple(_text(item, "requested scope", 128) for item in raw_scopes)
    if parsed_scopes != expected_scopes:
        raise GoEngineProtocolError("Go report requested scopes do not match the submitted scopes")

    raw_targets = _sequence(report.get("targets"), "targets", MAX_GO_TARGETS)
    expected_set = set(expected_targets)
    seen_targets: set[str] = set()
    observations: list[DiscoveryObservation] = []
    services: list[ServiceObservation] = []
    service_banners_by_address: dict[str, list[str]] = {}
    vendors: dict[str, str] = {}
    for target_index, raw_target in enumerate(raw_targets):
        row = _mapping(raw_target, f"targets[{target_index}]")
        address = _address(row.get("address"), f"targets[{target_index}].address")
        if address in seen_targets:
            raise GoEngineProtocolError(f"duplicate Go target address {address}")
        if address not in expected_set:
            raise GoEngineProtocolError(f"Go target {address} is outside the normalized request scope")
        seen_targets.add(address)
        host_status = row.get("status")
        if host_status not in {"responsive", "neighbor_cache_only", "no_response_observed", "not_attempted"}:
            raise GoEngineProtocolError(f"unsupported target status for {address}")
        methods = _sequence(row.get("methods", []), f"targets[{target_index}].methods", 32)
        tuple(_text(value, "discovery method", 120) for value in methods)
        raw_evidence = _sequence(row.get("evidence", []), f"targets[{target_index}].evidence", MAX_GO_EVIDENCE_PER_HOST)
        evidence = [_parse_evidence(item, f"targets[{target_index}].evidence[{i}]")
                    for i, item in enumerate(raw_evidence)]

        raw_tcp = _sequence(row.get("tcp_responses", []), f"targets[{target_index}].tcp_responses", MAX_GO_PORTS)
        tcp_states: dict[int, str] = {}
        for port_index, tcp_raw in enumerate(raw_tcp):
            tcp = _mapping(tcp_raw, f"targets[{target_index}].tcp_responses[{port_index}]")
            port, state = tcp.get("port"), tcp.get("state")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise GoEngineProtocolError(f"invalid TCP port for {address}")
            if state not in {"connected", "refused"} or port in tcp_states:
                raise GoEngineProtocolError(f"invalid or duplicate TCP state for {address}:{port}")
            tcp_states[port] = state

        direct_evidence = [
            item for item in evidence
            if item.method in {"arp_reply", "icmp_echo", "tcp_connect_response"}
        ]
        tcp_evidence = {
            (item.details.get("port"), item.details.get("outcome"))
            for item in evidence if item.method == "tcp_connect_response"
        }
        for port, state in tcp_states.items():
            if (port, state) not in tcp_evidence:
                raise GoEngineProtocolError(f"TCP state {address}:{port}/{state} lacks matching response evidence")
        if host_status == "responsive" and not direct_evidence:
            raise GoEngineProtocolError(f"responsive target {address} lacks direct probe-response evidence")
        if host_status == "neighbor_cache_only":
            if direct_evidence or not any(item.method == "neighbor_cache" for item in evidence):
                raise GoEngineProtocolError(f"neighbor-cache-only target {address} has inconsistent reachability evidence")
        if host_status in {"no_response_observed", "not_attempted"} and direct_evidence:
            raise GoEngineProtocolError(f"non-responsive target {address} contains direct response evidence")
        if host_status == "not_attempted" and (tcp_states or row.get("services")):
            raise GoEngineProtocolError(f"not-attempted target {address} contains probe results")

        raw_services = _sequence(row.get("services", []), f"targets[{target_index}].services", MAX_GO_SERVICES_PER_HOST)
        service_ports: set[int] = set()
        for service_index, service_raw in enumerate(raw_services):
            svc = _mapping(service_raw, f"targets[{target_index}].services[{service_index}]")
            port = svc.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise GoEngineProtocolError(f"invalid service port for {address}")
            if port in service_ports:
                raise GoEngineProtocolError(f"duplicate service observation for {address}:{port}")
            service_ports.add(port)
            if svc.get("transport", "tcp") != "tcp":
                raise GoEngineProtocolError("current Go service contract only supports TCP observations")
            confirmed = svc.get("confirmed")
            if not isinstance(confirmed, bool):
                raise GoEngineProtocolError(f"service confirmation state is invalid for {address}:{port}")
            service_name = _text(svc.get("service", "unknown"), "service name", 200, allow_empty=True)
            fingerprint = _text(svc.get("fingerprint", ""), "service fingerprint", 2048, allow_empty=True)
            confidence = _text(svc.get("confidence", "none"), "service confidence", 32)
            exposure_status = svc.get("exposure_status", "not_evaluated")
            if exposure_status not in {"expected", "unexpected", "not_evaluated"}:
                raise GoEngineProtocolError(f"invalid service baseline status for {address}:{port}")
            tls_info = svc.get("tls")
            if tls_info is not None:
                tls_info = _parse_tls(tls_info, f"targets[{target_index}].services[{service_index}].tls")
            service_evidence = [
                item for item in evidence
                if item.method in {"service_fingerprint", "tls_handshake"}
                and item.details.get("port", port) == port
            ]
            if confirmed:
                if tcp_states.get(port) != "connected":
                    raise GoEngineProtocolError(f"confirmed service {address}:{port} lacks connected TCP evidence")
                if not service_evidence or host_status != "responsive":
                    raise GoEngineProtocolError(f"confirmed service {address}:{port} lacks matching fingerprint evidence or responsive host status")
            if exposure_status in {"expected", "unexpected"}:
                service_evidence.append(ObservationEvidence(
                    "spectrascan_go_service_policy", "exact_endpoint_baseline_comparison",
                    service_evidence[0].observed_at if service_evidence else None,
                    {"address": address, "port": port, "baseline_status": exposure_status,
                     "classification": "policy_comparison", "not_a_vulnerability_verdict": True},
                ))
            if tls_info is not None:
                tls_evidence = ObservationEvidence(
                    "spectrascan_go_tls_intelligence", "tls_handshake_result",
                    service_evidence[0].observed_at if service_evidence else None,
                    {"address": address, "port": port, "confirmed_service": confirmed,
                     "confidence": confidence, "tls": dict(tls_info)},
                )
                evidence.append(tls_evidence)
                service_evidence.append(tls_evidence)
            if confirmed:
                banner = (service_name + " " + fingerprint).strip()[:2048]
                try:
                    services.append(ServiceObservation(
                        address, port, "tcp", banner or None,
                        service_evidence[0].observed_at if service_evidence else None,
                        tuple(service_evidence),
                    ))
                    service_banners_by_address.setdefault(address, []).append(
                        f"{address}:{port}/tcp {banner}".strip()
                    )
                except ValueError as exc:
                    raise GoEngineProtocolError(f"invalid service observation {address}:{port}") from exc

        profile = _mapping(row.get("device_profile", {}), f"targets[{target_index}].device_profile")
        _text(profile.get("device_type", "unknown"), "device type", 64)
        if profile.get("classification", "inferred") not in {"inferred", "unidentified"}:
            raise GoEngineProtocolError("Go device profile must remain inferred or unidentified")
        _number(profile.get("confidence", 0.0), "device profile confidence")
        os_family = profile.get("os_family", "unknown")
        if os_family not in {"unknown", "linux_unix", "windows"}:
            raise GoEngineProtocolError("unsupported Go OS family")
        os_confidence = _number(profile.get("os_confidence", 0.0), "OS confidence")
        os_signals = _sequence(profile.get("signals", []), "device profile signals", 64)
        os_signals = tuple(_text(value, "device profile signal", 256) for value in os_signals)
        profile_evidence = _sequence(profile.get("evidence", []), "device profile evidence", 16)
        for i, item in enumerate(profile_evidence):
            evidence.append(_parse_evidence(item, f"targets[{target_index}].device_profile.evidence[{i}]"))
        profile_device_type = profile.get("device_type", "unknown")
        profile_classification = profile.get("classification", "inferred")
        if profile_device_type != "unknown" or os_family != "unknown":
            evidence.append(ObservationEvidence(
                "spectrascan_go_device_intelligence", "device_profile_inferred",
                details={
                    "device_type": profile_device_type,
                    "classification": profile_classification,
                    "confidence": profile.get("confidence", 0.0),
                    "os_family": os_family,
                    "os_confidence": os_confidence,
                    "signals": list(os_signals),
                    "authoritative_identity": False,
                },
            ))

        mac = row.get("mac_address")
        if mac is not None:
            mac = _text(mac, "MAC address", 32)
            if not re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                raise GoEngineProtocolError(f"invalid MAC address for {address}")
        vendor = row.get("vendor")
        if vendor is not None:
            vendor = _text(vendor, "vendor", 120)
            vendors[address] = vendor
            if mac:
                evidence.append(ObservationEvidence(
                    "spectrascan_go_oui_database", "oui_vendor_lookup",
                    details={"mac_address": mac, "vendor": vendor, "authoritative_device_identity": False},
                ))
        hostname = row.get("hostname")
        if hostname is not None:
            hostname = _text(hostname, "hostname", 253)
        requested_names = hostname_map.get(address, ())
        if requested_names:
            evidence.append(ObservationEvidence(
                "Python authorization resolver", "pinned_forward_dns",
                details={"requested_hostnames": list(requested_names),
                         "resolved_address": address, "scope_checked_before_go_execution": True},
            ))
            hostname = hostname or requested_names[0]

        open_ports = tuple(sorted(port for port, state in tcp_states.items() if state == "connected"))
        banners = tuple(service_banners_by_address.get(address, ()))
        python_status = "responsive" if host_status == "responsive" else "unknown"
        if python_status == "responsive" and not evidence:
            raise GoEngineProtocolError(f"responsive target {address} has no evidence provenance")
        observations.append(DiscoveryObservation(
            address=address, status=python_status, method="go-engine-discovery",
            confidence=0.98 if python_status == "responsive" else 0.0,
            hostname=hostname, evidence=tuple(evidence), open_ports=open_ports,
            service_banners=banners, os_family=os_family, os_confidence=os_confidence,
            os_evidence=os_signals, mac_address=mac,
        ))

    if seen_targets != expected_set:
        raise GoEngineProtocolError(f"Go report omitted {len(expected_set - seen_targets)} requested targets")

    interfaces = _parse_interfaces(report.get("interfaces", []))
    interface_networks = tuple(
        ipaddress.ip_network(value, strict=False)
        for value in derive_networks(interfaces)
    )
    requested_networks = tuple(
        ipaddress.ip_network(value, strict=False) for value in expected_scopes
    )
    networks = _sort_networks((*interface_networks, *requested_networks))
    warnings = _sequence(report.get("warnings", []), "warnings", 256)
    errors = tuple(_text(item, "Go warning", 2048) for item in warnings)
    if status == "partial":
        errors += ("Go discovery returned a partial report",)
    if not isinstance(report.get("events_truncated"), bool):
        raise GoEngineProtocolError("events_truncated must be boolean")
    if report["events_truncated"]:
        errors += ("Go event timeline was truncated by its configured bound",)

    raw_events = _sequence(report.get("events", []), "events", MAX_GO_EVENTS)
    events: list[Mapping[str, Any]] = []
    seen_event_ids: set[str] = set()
    for index, raw_event in enumerate(raw_events):
        event = _mapping(raw_event, f"events[{index}]")
        if event.get("snapshot_id") != snapshot_id:
            raise GoEngineProtocolError(f"events[{index}] belongs to another snapshot")
        target = _address(event.get("target"), f"events[{index}].target")
        if target not in expected_set:
            raise GoEngineProtocolError(f"events[{index}] references a target outside the request scope")
        event_id = _text(event.get("event_id"), f"events[{index}].event_id", 128)
        if event_id in seen_event_ids:
            raise GoEngineProtocolError(f"events[{index}] duplicates an earlier event ID")
        seen_event_ids.add(event_id)
        _text(event.get("event_type"), f"events[{index}].event_type", 80)
        _text(event.get("source"), f"events[{index}].source", 120)
        _text(event.get("method"), f"events[{index}].method", 120)
        _mapping(event.get("details", {}), f"events[{index}].details")
        if event.get("classification") not in {"observed", "inferred", "unidentified"}:
            raise GoEngineProtocolError(f"events[{index}] has an invalid evidence classification")
        _timestamp(event.get("observed_at"), f"events[{index}].observed_at")
        sequence = event.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence != index + 1:
            raise GoEngineProtocolError(f"events[{index}] has a non-contiguous sequence number")
        if event.get("confidence") is not None:
            _number(event.get("confidence"), f"events[{index}].confidence")
        raw_event_evidence = _sequence(event.get("evidence", []), f"events[{index}].evidence", 16)
        for evidence_index, evidence in enumerate(raw_event_evidence):
            _parse_evidence(evidence, f"events[{index}].evidence[{evidence_index}]")
        events.append(event)

    discovery = DiscoveryResult(
        interfaces=interfaces, networks=networks,
        observations=tuple(sorted(observations, key=lambda item: (
            ipaddress.ip_address(item.address).version, int(ipaddress.ip_address(item.address)),
        ))),
        errors=errors, started_at=started_at, completed_at=completed_at,
    )
    return GoEngineResult(
        discovery, tuple(sorted(services, key=lambda item: (
            ipaddress.ip_address(item.address).version, int(ipaddress.ip_address(item.address)), item.port,
        ))),
        snapshot_id, engine_version, status, tuple(events), report=report,
        vendor_by_address=vendors,
    )


class GoEngineAdapter:
    """Run the Go engine as a bounded child process and return Python domain types.

    The adapter uses an installed/built executable. It does not invoke go run
    or download/build software at scan time.
    """

    def __init__(
        self,
        executable: Optional[str | os.PathLike[str]] = None,
        *,
        config: GoEngineConfig = GoEngineConfig(),
        process_factory: Callable[..., Awaitable[Any]] = asyncio.create_subprocess_exec,
        shutdown_grace: float = _SHUTDOWN_GRACE_SECONDS,
    ) -> None:
        if not isinstance(config, GoEngineConfig):
            raise TypeError("config must be a GoEngineConfig")
        if not callable(process_factory):
            raise TypeError("process_factory must be callable")
        if isinstance(shutdown_grace, bool) or not isinstance(shutdown_grace, (int, float)):
            raise ValueError("shutdown_grace must be numeric")
        if not math.isfinite(float(shutdown_grace)) or not 0.1 <= float(shutdown_grace) <= 30.0:
            raise ValueError("shutdown_grace must be between 0.1 and 30 seconds")
        self.executable = str(executable) if executable is not None else None
        self.config = config
        self.process_factory = process_factory
        self.shutdown_grace = float(shutdown_grace)

    def _resolve_executable(self) -> str:
        configured = self.executable or os.environ.get("SPECTRASCAN_GO_ENGINE")
        if configured:
            path = Path(configured).expanduser()
            if path.parent != Path(".") or path.is_absolute():
                if not path.is_file():
                    raise GoEngineUnavailable(f"configured Go engine executable does not exist: {path}")
                return str(path.resolve())
            found = shutil.which(configured)
            if found:
                return found
            raise GoEngineUnavailable(f"Go engine executable was not found on PATH: {configured}")
        found = shutil.which("spectrascan-engine")
        if not found:
            raise GoEngineUnavailable(
                "Go engine is not installed; build engine/go/cmd/spectrascan-engine "
                "or set SPECTRASCAN_GO_ENGINE to its executable path"
            )
        return found

    def _command(self, executable: str, authorization_path: Path,
                 report_path: Path, scopes: Sequence[str]) -> list[str]:
        config = self.config
        command = [
            executable, "discover",
            "--authorization", str(authorization_path),
            "--output", str(report_path),
            "--timeout", f"{config.timeout:g}s",
            "--workers", str(config.workers),
            "--max-targets", str(config.max_targets),
            "--rate", f"{config.rate_per_second:g}",
            "--burst", str(config.burst),
            "--overwrite",
        ]
        for scope in scopes:
            command.extend(("--scope", scope))
        if config.ports:
            command.extend(("--tcp-ports", ",".join(str(port) for port in config.ports)))
        else:
            command.append("--no-tcp")
        for option, enabled in (
            ("--no-arp", config.enable_arp),
            ("--no-icmp", config.enable_icmp),
            ("--no-neighbor-cache", config.enable_neighbor_cache),
            ("--no-reverse-dns", config.enable_reverse_dns),
            ("--no-service-identification", config.enable_service_identification),
        ):
            if not enabled:
                command.append(option)
        return command

    async def version(self) -> str:
        executable = self._resolve_executable()
        try:
            process = await self.process_factory(
                executable, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10.0)
        except (OSError, asyncio.TimeoutError) as exc:
            raise GoEngineUnavailable(f"could not query Go engine version: {type(exc).__name__}") from exc
        if process.returncode != 0:
            raise GoEngineExecutionError(
                f"Go engine version check failed (exit {process.returncode}): "
                f"{(stderr or b'').decode('utf-8', 'replace')[-2048:]}"
            )
        value = (stdout or b"").decode("utf-8", "replace").strip()
        if not value.startswith("SpectraScan Go Engine "):
            raise GoEngineProtocolError("Go engine --version returned an unexpected response")
        return value.rsplit(" ", 1)[-1]

    async def discover(
        self,
        scope: Optional[Iterable[str]],
        authorization: AuthorizationScope | Mapping[str, Any],
        *,
        local_discovery: bool = True,
        local_result: Optional[DiscoveryResult] = None,
        resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
        event_hub: Optional[DiscoveryEventHub] = None,
        event_callback: Optional[Callable[[str, Mapping[str, Any]], Any]] = None,
    ) -> GoEngineResult:
        """Execute an authorized Go scan and adapt its report to Python types.

        Go currently returns a completed/partial report rather than a live
        stream. The Python event hub is updated with a post-scan graph replay;
        this is not represented as live packet/per-probe telemetry.
        """
        if local_result is not None and not isinstance(local_result, DiscoveryResult):
            raise TypeError("local_result must be a DiscoveryResult")
        if local_result is not None and local_discovery:
            raise ValueError("provide local_result or enable local_discovery, not both")
        if not callable(resolver):
            raise TypeError("resolver must be callable")
        approval = _resolve_approval(authorization)
        scopes, targets, approved_networks, hostname_map = await _prepare_authorized_scope(
            scope, approval, max_targets=self.config.max_targets, resolver=resolver,
        )
        executable = self._resolve_executable()
        if local_result is None:
            local = await asyncio.to_thread(discover_local) if local_discovery else DiscoveryResult()
        else:
            local = local_result

        callback_errors: list[str] = []

        async def emit(event: str, payload: Mapping[str, Any]) -> None:
            try:
                if event_hub is not None:
                    event_hub.publish(event, payload)
                if event_callback is not None:
                    value = event_callback(event, payload)
                    if inspect.isawaitable(value):
                        await value
            except Exception as exc:
                callback_errors.append(f"event_callback: {type(exc).__name__}")

        total = len(targets)
        await emit("progress", {
            "status": "running", "engine": "go",
            "progress": {"completed": 0, "total": total, "percent": 0},
        })

        with tempfile.TemporaryDirectory(prefix="spectrascan-go-bridge-") as temporary:
            directory = Path(temporary)
            authorization_path = directory / "authorization.json"
            report_path = directory / "discovery.json"
            authorization_document = {
                "authorized": True,
                "authorized_by": approval.authorized_by,
                "ticket": approval.ticket,
                "purpose": approval.purpose,
                "expires_at": approval.expires_at.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "networks": list(approved_networks),
            }
            encoded = json.dumps(authorization_document, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False).encode("utf-8")
            with authorization_path.open("xb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.chmod(authorization_path, 0o600)
            except OSError:
                # Windows ACLs govern access there; the temp directory is private
                # to the current account and the authorization file is ephemeral.
                pass

            command = self._command(executable, authorization_path, report_path, scopes)
            try:
                process = await self.process_factory(
                    *command,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                )
            except OSError as exc:
                raise GoEngineUnavailable(f"could not start Go engine: {type(exc).__name__}") from exc

            communication = asyncio.create_task(process.communicate())
            timed_out = False
            try:
                try:
                    _stdout, stderr = await asyncio.wait_for(
                        asyncio.shield(communication), timeout=self.config.scan_timeout,
                    )
                except asyncio.TimeoutError:
                    timed_out = True
                    await self._stop_process(process, communication)
                    stderr = b""
            except asyncio.CancelledError:
                await self._stop_process(process, communication)
                raise

            return_code = process.returncode
            if return_code is None:
                return_code = await process.wait()
            stderr_text = (stderr or b"").decode("utf-8", "replace")[-_MAX_STDERR_BYTES:]
            if not report_path.is_file() or report_path.is_symlink():
                if timed_out:
                    raise GoEngineTimeout("Go scan exceeded scan_timeout and produced no partial report")
                raise GoEngineExecutionError(
                    f"Go engine exited with code {return_code} without a discovery report: {stderr_text}"
                )
            try:
                report_size = report_path.stat().st_size
                if report_size <= 0 or report_size > MAX_GO_REPORT_BYTES:
                    raise GoEngineProtocolError(
                        f"Go report size must be between 1 and {MAX_GO_REPORT_BYTES} bytes"
                    )
                report = json.loads(
                    report_path.read_bytes().decode("utf-8"),
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_constant,
                )
            except GoEngineProtocolError:
                raise
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                raise GoEngineProtocolError(
                    f"Go discovery report is not valid bounded JSON: {type(exc).__name__}"
                ) from exc
            if not isinstance(report, Mapping):
                raise GoEngineProtocolError("Go discovery report root must be an object")
            result = _parse_report(
                report, expected_scopes=scopes, expected_targets=targets,
                authorized_by=approval.authorized_by, ticket=approval.ticket,
                purpose=approval.purpose, expires_at=approval.expires_at,
                approved_networks=approved_networks, hostname_map=hostname_map,
            )
            if return_code not in {0, 130}:
                raise GoEngineExecutionError(f"Go engine exited with code {return_code}: {stderr_text}")
            if return_code == 130 and result.status != "partial":
                raise GoEngineProtocolError("Go exit code 130 must carry a partial report")
            if timed_out and result.status != "partial":
                raise GoEngineTimeout("Go scan timed out without returning a partial report")

        combined = merge_discovery_results(local, result.discovery)
        if callback_errors:
            combined = DiscoveryResult(
                combined.interfaces, combined.gateways, combined.networks, combined.observations,
                combined.errors + tuple(callback_errors), combined.started_at, combined.completed_at,
            )
        result = GoEngineResult(
            combined, result.services, result.snapshot_id, result.engine_version,
            result.status, result.events, report=result.report,
            vendor_by_address=result.vendor_by_address,
        )
        before_replay_errors = len(callback_errors)
        await self._replay_events(result, emit, total)
        if len(callback_errors) > before_replay_errors:
            updated_discovery = DiscoveryResult(
                result.discovery.interfaces, result.discovery.gateways, result.discovery.networks,
                result.discovery.observations,
                result.discovery.errors + tuple(callback_errors[before_replay_errors:]),
                result.discovery.started_at, result.discovery.completed_at,
            )
            result = GoEngineResult(
                updated_discovery, result.services, result.snapshot_id, result.engine_version,
                result.status, result.events, report=result.report,
                vendor_by_address=result.vendor_by_address,
            )
        return result

    async def _stop_process(self, process: Any, communication: "asyncio.Task[Any]") -> None:
        if process.returncode is None:
            try:
                if os.name != "nt" and hasattr(process, "send_signal"):
                    process.send_signal(signal.SIGINT)
                else:
                    process.terminate()
            except (OSError, ProcessLookupError):
                pass
        try:
            await asyncio.wait_for(asyncio.shield(communication), timeout=self.shutdown_grace)
        except (asyncio.TimeoutError, OSError):
            if process.returncode is None:
                try:
                    process.kill()
                except (OSError, ProcessLookupError):
                    pass
            try:
                await asyncio.wait_for(process.wait(), timeout=self.shutdown_grace)
            except (asyncio.TimeoutError, OSError):
                pass
            if not communication.done():
                communication.cancel()
                with __import__("contextlib").suppress(asyncio.CancelledError):
                    await communication

    async def _replay_events(
        self,
        result: GoEngineResult,
        emit: Callable[[str, Mapping[str, Any]], Awaitable[None]],
        total: int,
    ) -> None:
        responsive = [item for item in result.discovery.observations if item.status == "responsive"]
        if responsive:
            graph = build_topology(result.discovery, snapshot_id=result.snapshot_id)
            for node_batch, edge_batch in _graph_event_batches(graph):
                await emit("asset", {
                    "engine": "go", "snapshot_id": result.snapshot_id,
                    "nodes": node_batch, "edges": edge_batch,
                })
        await emit("progress", {
            "status": result.status, "engine": "go",
            "progress": {"completed": total, "total": total, "percent": 100,
                         "discovered": len(responsive)},
        })
        await emit("complete", {
            "status": result.status, "engine": "go", "snapshot_id": result.snapshot_id,
            "discovered": len(responsive), "targets": total, "events": len(result.events),
            "started_at": result.discovery.started_at, "completed_at": result.discovery.completed_at,
        })


async def discover_with_go_engine(
    scope: Optional[Iterable[str]],
    authorization: AuthorizationScope | Mapping[str, Any],
    *,
    executable: Optional[str | os.PathLike[str]] = None,
    config: GoEngineConfig = GoEngineConfig(),
    local_discovery: bool = True,
    local_result: Optional[DiscoveryResult] = None,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    event_hub: Optional[DiscoveryEventHub] = None,
    event_callback: Optional[Callable[[str, Mapping[str, Any]], Any]] = None,
) -> GoEngineResult:
    """Convenience entry point for the versioned Python/Go discovery bridge."""
    adapter = GoEngineAdapter(executable, config=config)
    return await adapter.discover(
        scope, authorization, local_discovery=local_discovery, local_result=local_result,
        resolver=resolver, event_hub=event_hub, event_callback=event_callback,
    )


__all__ = [
    "BRIDGE_SCHEMA_VERSION", "GO_DISCOVERY_SCHEMA", "GoEngineConfig",
    "GoEngineResult", "GoEngineError", "GoEngineUnavailable",
    "GoEngineExecutionError", "GoEngineTimeout", "GoEngineProtocolError",
    "GoEngineAdapter", "discover_with_go_engine",
]
