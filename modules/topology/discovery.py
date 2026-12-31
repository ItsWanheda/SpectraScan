"""Evidence-backed, bounded local network discovery primitives.

The discovery layer is deliberately provider-driven: operating-system facts are
collected when available, while parsers and normalization remain deterministic
and independently testable. It never silently expands a user-supplied scope.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import platform
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from .models import (
    NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id,
)

MAX_DISCOVERY_TARGETS = 4096
MAX_ADDRESSES_PER_INTERFACE = 128
_DEVICE_RULES = (
    ("router", re.compile(r"\b(router|gateway|firewall|switch)\b", re.I)),
    ("server", re.compile(r"\b(server|domain controller|hypervisor)\b", re.I)),
    ("printer", re.compile(r"\b(printer|print server)\b", re.I)),
    ("workstation", re.compile(r"\b(workstation|desktop|laptop|pc)\b", re.I)),
    ("mobile", re.compile(r"\b(iphone|ipad|android|mobile)\b", re.I)),
    ("iot", re.compile(r"\b(camera|sensor|iot|smart[- ]?(tv|device))\b", re.I)),
)


def _text(value: Any, field_name: str, limit: int = 256) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    value = value.strip()
    if len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{field_name} is invalid")
    return value


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str) or not value:
        raise ValueError("IP address must be a non-empty string")
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value}") from exc


@dataclass(frozen=True)
class InterfaceAddress:
    address: str
    prefix_length: int
    family: int
    scope: str = "global"

    def __post_init__(self) -> None:
        parsed = _ip(self.address)
        maximum = 32 if parsed.version == 4 else 128
        if isinstance(self.prefix_length, bool) or not isinstance(self.prefix_length, int):
            raise ValueError("prefix_length must be an integer")
        if not 0 <= self.prefix_length <= maximum:
            raise ValueError("prefix_length is outside the address family range")
        expected = socket.AF_INET if parsed.version == 4 else socket.AF_INET6
        if self.family != expected:
            raise ValueError("address family does not match address")
        if self.scope not in {"global", "private", "link_local", "loopback", "unspecified", "multicast"}:
            raise ValueError("unsupported address scope")

    @property
    def network(self) -> str:
        return str(ipaddress.ip_interface(f"{self.address}/{self.prefix_length}").network)


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    index: Optional[int] = None
    mac_address: Optional[str] = None
    is_up: Optional[bool] = None
    mtu: Optional[int] = None
    addresses: tuple[InterfaceAddress, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _text(self.name, "interface name", 128))
        if self.index is not None and (isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0):
            raise ValueError("interface index must be a non-negative integer")
        if self.mac_address is not None and not re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", self.mac_address):
            raise ValueError("invalid MAC address")
        if self.is_up is not None and not isinstance(self.is_up, bool):
            raise ValueError("is_up must be boolean or None")
        if self.mtu is not None and (isinstance(self.mtu, bool) or not isinstance(self.mtu, int) or not 576 <= self.mtu <= 1_000_000):
            raise ValueError("invalid MTU")
        if len(self.addresses) > MAX_ADDRESSES_PER_INTERFACE:
            raise ValueError("too many addresses on interface")
        if any(not isinstance(item, InterfaceAddress) for item in self.addresses):
            raise ValueError("addresses must contain InterfaceAddress values")
        object.__setattr__(self, "addresses", tuple(self.addresses))


@dataclass(frozen=True)
class GatewayRoute:
    gateway: str
    family: int
    interface: Optional[str] = None
    destination: str = "default"
    metric: Optional[int] = None

    def __post_init__(self) -> None:
        parsed = _ip(self.gateway)
        if self.family != (socket.AF_INET if parsed.version == 4 else socket.AF_INET6):
            raise ValueError("gateway family mismatch")
        if self.metric is not None and (isinstance(self.metric, bool) or not isinstance(self.metric, int) or self.metric < 0):
            raise ValueError("route metric must be a non-negative integer")
        if self.interface is not None:
            _text(self.interface, "route interface", 128)


@dataclass(frozen=True)
class DiscoveryObservation:
    address: str
    status: str
    method: str
    confidence: float
    hostname: Optional[str] = None
    evidence: tuple[ObservationEvidence, ...] = ()
    open_ports: tuple[int, ...] = ()
    service_banners: tuple[str, ...] = ()
    os_family: str = "unknown"
    os_confidence: float = 0.0
    os_evidence: tuple[str, ...] = ()
    mac_address: Optional[str] = None
    machine_id: Optional[str] = None
    certificate_fingerprint: Optional[str] = None
    agent_id: Optional[str] = None
    dhcp_client_id: Optional[str] = None

    def __post_init__(self) -> None:
        _ip(self.address)
        if not isinstance(self.status, str) or self.status not in {"responsive", "unresponsive", "unresolved", "unknown"}:
            raise ValueError("unsupported discovery status")
        _text(self.method, "discovery method", 120)
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise ValueError("confidence must be numeric")
        if not math.isfinite(float(self.confidence)) or not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be finite and between 0 and 1")
        if self.hostname is not None:
            _text(self.hostname, "hostname", 253)
        if any(not isinstance(item, ObservationEvidence) for item in self.evidence):
            raise ValueError("evidence must contain ObservationEvidence values")
        if not isinstance(self.open_ports, (tuple, list)) or any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in self.open_ports
        ):
            raise ValueError("open_ports must contain integers in the range 1..65535")
        if not isinstance(self.service_banners, (tuple, list)) or any(not isinstance(x, str) or len(x) > 1024 for x in self.service_banners):
            raise ValueError("service_banners must contain bounded strings")
        if self.os_family not in {"unknown", "linux_unix", "windows", "network_appliance_or_unix"}:
            raise ValueError("unsupported OS family")
        if not isinstance(self.os_evidence, (tuple, list)) or any(not isinstance(x, str) or len(x) > 256 for x in self.os_evidence):
            raise ValueError("os_evidence must contain bounded strings")
        if isinstance(self.os_confidence, bool) or not isinstance(self.os_confidence, (int, float)) or not math.isfinite(float(self.os_confidence)) or not 0 <= self.os_confidence <= 1:
            raise ValueError("os_confidence must be between 0 and 1")
        for field_name in ("mac_address", "machine_id", "certificate_fingerprint", "agent_id", "dhcp_client_id"):
            value = getattr(self, field_name)
            if value is not None:
                _text(value, field_name, 256)
        if self.mac_address is not None and not re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", self.mac_address):
            raise ValueError("mac_address is invalid")
        object.__setattr__(self, "open_ports", tuple(sorted(set(self.open_ports))))
        object.__setattr__(self, "service_banners", tuple(self.service_banners))
        object.__setattr__(self, "os_evidence", tuple(self.os_evidence))
        object.__setattr__(self, "evidence", tuple(self.evidence))


@dataclass(frozen=True)
class DiscoveryResult:
    interfaces: tuple[NetworkInterface, ...] = ()
    gateways: tuple[GatewayRoute, ...] = ()
    networks: tuple[str, ...] = ()
    observations: tuple[DiscoveryObservation, ...] = ()
    errors: tuple[str, ...] = ()
    started_at: float = 0.0
    completed_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "interfaces": [
                {"name": item.name, "index": item.index, "mac_address": item.mac_address,
                 "is_up": item.is_up, "mtu": item.mtu,
                 "addresses": [{"address": a.address, "prefix_length": a.prefix_length,
                                "family": a.family, "scope": a.scope, "network": a.network}
                               for a in item.addresses]}
                for item in self.interfaces
            ],
            "gateways": [{"gateway": g.gateway, "family": g.family, "interface": g.interface,
                          "destination": g.destination, "metric": g.metric} for g in self.gateways],
            "networks": list(self.networks),
            "observations": [{"address": o.address, "status": o.status, "method": o.method,
                              "confidence": o.confidence, "hostname": o.hostname,
                              "open_ports": list(o.open_ports), "service_banners": list(o.service_banners),
                              "os_family": o.os_family, "os_confidence": o.os_confidence,
                              "os_evidence": list(o.os_evidence), "mac_address": o.mac_address,
                              "machine_id": o.machine_id, "certificate_fingerprint": o.certificate_fingerprint,
                              "agent_id": o.agent_id, "dhcp_client_id": o.dhcp_client_id,
                              "evidence": [e.to_dict() for e in o.evidence]} for o in self.observations],
            "errors": list(self.errors), "started_at": self.started_at, "completed_at": self.completed_at,
        }


def classify_device(*, hostname: Optional[str] = None, vendor: Optional[str] = None,
                    open_ports: Iterable[int] = ()) -> tuple[str, float, str]:
    """Conservative explainable classification; unknown is preferred to guessing."""
    text = " ".join(x for x in (hostname, vendor) if isinstance(x, str))
    for label, pattern in _DEVICE_RULES:
        if pattern.search(text):
            return label, 0.82 if hostname else 0.68, "hostname_or_vendor_rule"
    try:
        ports = set(open_ports)
    except TypeError as exc:
        raise ValueError("open_ports must be an iterable of port integers") from exc
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
           for port in ports):
        raise ValueError("open_ports must contain integers in the range 1..65535")
    if 22 in ports and ({80, 443, 8080} & ports):
        return "server", 0.58, "service_port_heuristic"
    if 9100 in ports or 631 in ports:
        return "printer", 0.76, "printing_service_ports"
    if 554 in ports and ({80, 443, 8000} & ports):
        return "iot", 0.62, "camera_service_port_heuristic"
    return "unknown", 0.0, "insufficient_evidence"


def parse_linux_ipv4_routes(text: str) -> tuple[GatewayRoute, ...]:
    """Parse /proc/net/route without assuming host byte order."""
    routes: list[GatewayRoute] = []
    lines = text.splitlines()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        iface, destination, gateway, flags, _ref, _use, metric, _mask = fields[:8]
        with contextlib.suppress(ValueError, OverflowError):
            if int(flags, 16) & 0x1 == 0 or int(destination, 16) != 0:
                continue
            raw = bytes.fromhex(gateway)
            if len(raw) != 4:
                continue
            address = str(ipaddress.IPv4Address(raw[::-1]))
            if address != "0.0.0.0":  # nosec B104 - route-table address check, not a bind operation
                routes.append(GatewayRoute(address, socket.AF_INET, iface, metric=int(metric)))
    return tuple(sorted(routes, key=lambda route: (route.metric or 0, route.gateway, route.interface or "")))


def parse_linux_ipv6_routes(text: str) -> tuple[GatewayRoute, ...]:
    """Parse /proc/net/ipv6_route default routes (prefix length 00)."""
    routes: list[GatewayRoute] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 10:
            continue
        destination, prefix, source, _source_prefix, next_hop, metric, refcnt, use, flags, iface = fields[:10]
        with contextlib.suppress(ValueError, OverflowError):
            if prefix.lower() != "00" or int(flags, 16) & 0x1 == 0:
                continue
            gateway = str(ipaddress.IPv6Address(bytes.fromhex(next_hop)))
            if gateway != "::":
                routes.append(GatewayRoute(gateway, socket.AF_INET6, iface, metric=int(metric, 16)))
    return tuple(sorted(routes, key=lambda route: (route.metric or 0, route.gateway, route.interface or "")))



def _scapy_ipv4_prefix(mask: Any) -> int:
    """Convert Scapy's integer IPv4 route mask into a validated prefix length."""
    if isinstance(mask, bool):
        raise ValueError("invalid Scapy IPv4 netmask")
    try:
        mask_value = int(mask)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("invalid Scapy IPv4 netmask") from exc
    if not 0 <= mask_value <= 0xFFFFFFFF:
        raise ValueError("Scapy IPv4 netmask is outside the 32-bit range")
    # A valid network mask has contiguous one bits followed by zero bits.
    # Checking the inverted mask avoids constructing a network with the
    # unspecified address (which static security scanners interpret as a bind).
    inverted = mask_value ^ 0xFFFFFFFF
    if inverted & (inverted + 1):
        raise ValueError("Scapy IPv4 netmask is not contiguous")
    return 32 - inverted.bit_count()


def derive_networks(interfaces: Iterable[NetworkInterface], *, include_link_local: bool = False) -> tuple[str, ...]:
    networks: set[str] = set()
    for interface in interfaces:
        for address in interface.addresses:
            parsed = _ip(address.address)
            if parsed.is_unspecified or parsed.is_loopback or parsed.is_multicast:
                continue
            if parsed.is_link_local and not include_link_local:
                continue
            networks.add(address.network)
    return tuple(sorted(networks, key=lambda value: (ipaddress.ip_network(value).version,
                                                      int(ipaddress.ip_network(value).network_address),
                                                      ipaddress.ip_network(value).prefixlen)))


def normalize_scope(targets: Iterable[str], *, max_targets: int = MAX_DISCOVERY_TARGETS) -> tuple[str, ...]:
    """Validate and bound explicit CIDR/IP scope; never widen the requested scope."""
    if isinstance(max_targets, bool) or not isinstance(max_targets, int) or not 1 <= max_targets <= 65536:
        raise ValueError("max_targets must be between 1 and 65536")
    normalized: set[str] = set()
    count = 0
    for raw in targets:
        value = _text(raw, "target", 128)
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid discovery target: {value}") from exc
        count += network.num_addresses
        if count > max_targets:
            raise ValueError(f"discovery scope exceeds the {max_targets}-address safety limit")
        normalized.add(str(network))
    if not normalized:
        raise ValueError("at least one explicit discovery target is required")
    return tuple(sorted(normalized, key=lambda value: (ipaddress.ip_network(value).version,
                                                        int(ipaddress.ip_network(value).network_address),
                                                        ipaddress.ip_network(value).prefixlen)))


def resolve_host_addresses(hostname: str, *, resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo) -> tuple[str, ...]:
    """Resolve A and AAAA records, retaining deterministic unique results."""
    name = _text(hostname, "hostname", 253)
    literal = None
    with contextlib.suppress(ValueError):
        literal = ipaddress.ip_address(name)
    if literal is not None:
        return (str(literal),)
    results = resolver(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    addresses = set()
    for item in results:
        with contextlib.suppress(ValueError, IndexError, TypeError):
            addresses.add(str(_ip(item[4][0])))
    return tuple(sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version,
                                                       int(ipaddress.ip_address(value)))))


def collect_interfaces(provider: Optional[Callable[[], Iterable[Mapping[str, Any]]]] = None) -> tuple[NetworkInterface, ...]:
    """Collect interfaces through an injected provider or optional psutil adapter."""
    if provider is None:
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            try:
                from scapy.all import conf, get_if_addr, get_if_hwaddr, get_if_list
            except ImportError:
                names = socket.if_nameindex()
                return tuple(NetworkInterface(name=name, index=index) for index, name in names)
            records = []
            ipv4_routes = list(getattr(conf.route, "routes", ()))
            ipv6_routes = list(getattr(conf.route6, "routes", ()))
            for index, name in enumerate(get_if_list(), 1):
                addresses = []
                with contextlib.suppress(OSError, ValueError, TypeError):
                    address = get_if_addr(name)
                    parsed = _ip(address)
                    if not parsed.is_unspecified and not parsed.is_loopback:
                        prefix = 24
                        for route in ipv4_routes:
                            if len(route) >= 5 and route[3] == name and route[4] == address:
                                prefix = _scapy_ipv4_prefix(route[1])
                                break
                        scope = "link_local" if parsed.is_link_local else "private" if parsed.is_private else "global"
                        addresses.append(InterfaceAddress(str(parsed), prefix, socket.AF_INET, scope))
                for route in ipv6_routes:
                    if len(route) >= 5 and route[3] == name:
                        with contextlib.suppress(ValueError, TypeError):
                            parsed = _ip(str(route[4]))
                            if parsed.is_unspecified or parsed.is_loopback or parsed.is_multicast:
                                continue
                            prefix = int(route[1])
                            if not any(item.address == str(parsed) for item in addresses):
                                scope = "link_local" if parsed.is_link_local else "private" if parsed.is_private else "global"
                                addresses.append(InterfaceAddress(str(parsed), prefix, socket.AF_INET6, scope))
                try:
                    mac = get_if_hwaddr(name)
                    if not re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                        mac = None
                except (OSError, ValueError):
                    mac = None
                records.append({"name": name, "index": index, "mac_address": mac,
                                "is_up": None, "addresses": tuple(addresses)})
            return tuple(NetworkInterface(**record) for record in records)
        def provider() -> Iterable[Mapping[str, Any]]:
            records = []
            stats = psutil.net_if_stats()
            for name, entries in psutil.net_if_addrs().items():
                stat = stats.get(name)
                addresses = []
                mac = None
                for entry in entries:
                    if entry.family == socket.AF_INET:
                        parsed = _ip(entry.address)
                        prefix = sum(bin(int(octet)).count("1") for octet in entry.netmask.split(".")) if entry.netmask else 32
                        addresses.append(InterfaceAddress(str(parsed), prefix, socket.AF_INET,
                                                          "loopback" if parsed.is_loopback else "link_local" if parsed.is_link_local else "private" if parsed.is_private else "global"))
                    elif entry.family == socket.AF_INET6:
                        parsed = _ip(entry.address)
                        if entry.netmask:
                            mask_text = entry.netmask.split("/", 1)[-1]
                            try:
                                if mask_text.isdigit():
                                    prefix = int(mask_text)
                                else:
                                    mask_value = int(ipaddress.IPv6Address(mask_text))
                                    prefix = mask_value.bit_count()
                                    expected = ((1 << prefix) - 1) << (128 - prefix) if prefix else 0
                                    if mask_value != expected:
                                        raise ValueError("non-contiguous IPv6 netmask")
                            except (ValueError, ipaddress.AddressValueError):
                                prefix = 128
                        else:
                            prefix = 128
                        addresses.append(InterfaceAddress(str(parsed), prefix, socket.AF_INET6,
                                                          "loopback" if parsed.is_loopback else "link_local" if parsed.is_link_local else "private" if parsed.is_private else "global"))
                    elif getattr(psutil, "AF_LINK", object()) == entry.family:
                        mac = entry.address or None
                records.append({"name": name, "mac_address": mac,
                                "is_up": stat.isup if stat else None,
                                "mtu": stat.mtu if stat and stat.mtu else None,
                                "addresses": addresses})
            return records
    result = []
    for raw in provider():
        name = _text(str(raw.get("name", "")), "interface name", 128)
        addresses = tuple(raw.get("addresses", ()))
        if any(not isinstance(item, InterfaceAddress) for item in addresses):
            raise ValueError("provider addresses must be InterfaceAddress values")
        result.append(NetworkInterface(name=name, index=raw.get("index"),
                                       mac_address=raw.get("mac_address"), is_up=raw.get("is_up"),
                                       mtu=raw.get("mtu"), addresses=addresses))
    return tuple(sorted(result, key=lambda item: (item.index is None, item.index or 0, item.name.casefold())))


def collect_gateways(*, system: Optional[str] = None,
                     read_text: Callable[[str], str] = lambda path: open(path, encoding="ascii").read()) -> tuple[GatewayRoute, ...]:
    """Collect default gateways from OS route tables without inventing routes."""
    os_name = (system or platform.system()).lower()
    routes: list[GatewayRoute] = []
    if os_name == "linux":
        for path, parser in (("/proc/net/route", parse_linux_ipv4_routes),
                             ("/proc/net/ipv6_route", parse_linux_ipv6_routes)):
            route_text = None
            with contextlib.suppress(OSError, UnicodeError):
                route_text = read_text(path)
            if route_text is not None:
                routes.extend(parser(route_text))
    if not routes:
        # Scapy exposes platform routing tables on Windows, macOS and BSD.
        scapy_conf = None
        try:
            from scapy.all import conf as scapy_conf  # type: ignore[import-not-found]
        except (ImportError, OSError, RuntimeError, AttributeError):
            scapy_conf = None
        if scapy_conf is not None:
            for row in getattr(scapy_conf.route, "routes", ()):
                if len(row) < 5:
                    continue
                network, mask, gateway, interface = row[:4]
                with contextlib.suppress(ValueError, TypeError):
                    if int(network) == 0 and int(mask) == 0 and gateway and gateway != "0.0.0.0":  # nosec B104 - route-table address check, not a bind operation
                        metric = int(row[5]) if len(row) > 5 else None
                        routes.append(GatewayRoute(str(gateway), socket.AF_INET,
                                                   str(interface), metric=metric))
            route6 = getattr(scapy_conf, "route6", None)
            for row in getattr(route6, "routes", ()):
                if len(row) < 5:
                    continue
                destination, prefix, gateway, interface = row[:4]
                with contextlib.suppress(ValueError, TypeError):
                    if str(destination) in {"::", "::/0"} and int(prefix) == 0 and gateway and gateway != "::":
                        metric = int(row[5]) if len(row) > 5 else None
                        routes.append(GatewayRoute(str(gateway), socket.AF_INET6,
                                                   str(interface), metric=metric))
    unique = {(r.gateway, r.family, r.interface): r for r in routes}
    return tuple(sorted(unique.values(), key=lambda r: (r.family, r.metric or 0, r.gateway)))


async def discover_hosts(
    targets: Iterable[str],
    *,
    ports: Iterable[int] = (22, 80, 443),
    timeout: float = 0.6,
    concurrency: int = 128,
    min_concurrency: int = 1,
    max_targets: int = MAX_DISCOVERY_TARGETS,
    scan_timeout: float = 120.0,
    rate_per_second: float = 200.0,
    adaptive: bool = True,
    shared_rate_limiter: Any = None,
    event_callback: Optional[Callable[[str, Mapping[str, Any]], Any]] = None,
) -> DiscoveryResult:
    """Perform bounded TCP-connect host discovery inside an explicit IP/CIDR scope.

    A successful connection is positive reachability evidence. Failure to
    connect is reported as unknown, not as proof that a host is offline.
    """
    import asyncio
    from .device_fingerprints import classify_os_fingerprint

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite number between 0.05 and 10 seconds")
    timeout = float(timeout)
    if not math.isfinite(timeout) or not 0.05 <= timeout <= 10.0:
        raise ValueError("timeout must be between 0.05 and 10 seconds")
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) or not 1 <= concurrency <= 512:
        raise ValueError("concurrency must be an integer between 1 and 512")
    if isinstance(min_concurrency, bool) or not isinstance(min_concurrency, int) or not 1 <= min_concurrency <= concurrency:
        raise ValueError("min_concurrency must be between 1 and concurrency")
    if isinstance(scan_timeout, bool) or not isinstance(scan_timeout, (int, float)):
        raise ValueError("scan_timeout must be a finite number between 1 and 3600 seconds")
    scan_timeout = float(scan_timeout)
    if not math.isfinite(scan_timeout) or not 1.0 <= scan_timeout <= 3600.0:
        raise ValueError("scan_timeout must be between 1 and 3600 seconds")
    if isinstance(rate_per_second, bool) or not isinstance(rate_per_second, (int, float)):
        raise ValueError("rate_per_second must be between 0.1 and 100000")
    rate_per_second = float(rate_per_second)
    if not math.isfinite(rate_per_second) or not 0.1 <= rate_per_second <= 100000:
        raise ValueError("rate_per_second must be between 0.1 and 100000")
    if not isinstance(adaptive, bool):
        raise ValueError("adaptive must be boolean")
    from .scan_engine import AdaptiveConcurrency, RateLimiter
    rate_limiter = shared_rate_limiter or RateLimiter(rate_per_second, max(1, min(4096, concurrency)))
    controller = AdaptiveConcurrency(min_concurrency, concurrency, min(concurrency, max(min_concurrency, 32)))
    try:
        selected_ports = tuple(sorted(set(ports)))
    except TypeError as exc:
        raise ValueError("ports must be an iterable of integers") from exc
    if not selected_ports or len(selected_ports) > 64:
        raise ValueError("ports must contain between 1 and 64 unique values")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
           for port in selected_ports):
        raise ValueError("ports must be integers in the range 1..65535")

    scope = normalize_scope(targets, max_targets=max_targets)
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for value in scope:
        network = ipaddress.ip_network(value)
        addresses.extend((network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts())
    addresses = sorted(set(addresses), key=lambda address: (address.version, int(address)))
    if not addresses:
        raise ValueError("discovery scope contains no usable host addresses")
    if len(addresses) * len(selected_ports) > 65536:
        raise ValueError("discovery scope and port selection exceed the 65536-probe budget")

    started = time.time()
    completed = 0
    host_latencies: dict[str, float] = {}
    callback_errors: list[str] = []

    async def emit(event: str, payload: Mapping[str, Any]) -> None:
        if event_callback is None:
            return
        try:
            result = event_callback(event, payload)
            if asyncio.iscoroutine(result):
                await result
        except Exception as exc:
            callback_errors.append(f"event_callback: {type(exc).__name__}: {exc}")

    await emit("progress", {"status": "running", "progress": {"completed": 0,
                "total": len(addresses), "percent": 0}})

    async def probe(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> DiscoveryObservation:
        open_ports: list[int] = []
        banners: list[str] = []
        attempted = 0
        probe_latency = 0.0
        for port in selected_ports:
            await rate_limiter.acquire()
            attempted += 1
            writer: Optional[asyncio.StreamWriter] = None
            connect_started = time.monotonic()
            try:
                with contextlib.suppress(OSError, asyncio.TimeoutError):
                    _reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(
                            str(address), port,
                            family=socket.AF_INET6 if address.version == 6 else socket.AF_INET,
                        ),
                        timeout=timeout,
                    )
                    open_ports.append(port)
                    if port in {80, 8000, 8080, 8888}:
                        with contextlib.suppress(OSError, asyncio.TimeoutError):
                            writer.write(b"HEAD / HTTP/1.0\\r\\nConnection: close\\r\\n\\r\\n")
                            await writer.drain()
                            banner = (await asyncio.wait_for(_reader.read(1024), timeout=min(0.35, timeout))).decode("utf-8", "replace").strip()
                            if banner:
                                banners.append(f"{port}/tcp {banner[:512]}")
                    else:
                        # Passive, bounded banner read on every other open port;
                        # service implementations need not be in a static port list.
                        with contextlib.suppress(OSError, asyncio.TimeoutError):
                            banner = (await asyncio.wait_for(_reader.read(1024), timeout=min(0.25, timeout))).decode("utf-8", "replace").strip()
                            if banner:
                                banners.append(f"{port}/tcp {banner[:512]}")
            finally:
                if writer is not None:
                    writer.close()
                    with contextlib.suppress(AttributeError, OSError, asyncio.CancelledError):
                        await writer.wait_closed()
                probe_latency += time.monotonic() - connect_started
        host_latencies[str(address)] = probe_latency
        responsive = bool(open_ports)
        evidence = ObservationEvidence(
            "active TCP connect discovery", "tcp-connect",
            details={"ports_checked": attempted, "responsive_ports": open_ports,
                     "scope_explicit": True},
        )
        os_family, os_confidence, os_evidence = classify_os_fingerprint(service_banners=tuple(banners))
        if banners:
            evidence = ObservationEvidence("active TCP service probes", "bounded-service-banner",
                details={"service_banners": banners, "os_family": os_family,
                         "os_confidence": os_confidence, "os_evidence": list(os_evidence)})
        observation = DiscoveryObservation(
            str(address), "responsive" if responsive else "unknown", "tcp-connect",
            0.98 if responsive else 0.25, evidence=(evidence,), open_ports=tuple(open_ports),
            service_banners=tuple(banners), os_family=os_family,
            os_confidence=os_confidence, os_evidence=os_evidence,
        )
        nonlocal completed
        completed += 1
        if responsive:
            incremental = build_topology(
                DiscoveryResult(observations=(observation,), networks=scope),
                snapshot_id="live-discovery",
            ).to_dict()
            await emit("asset", {"nodes": incremental["nodes"], "edges": incremental["edges"]})
        await emit("progress", {"status": "running", "progress": {
            "completed": completed, "total": len(addresses),
            "percent": round(completed * 100 / len(addresses), 1)}})
        return observation

    async def scan_batches() -> list[DiscoveryObservation]:
        pending = list(addresses)
        collected: list[DiscoveryObservation] = []
        current_concurrency = controller.current if adaptive else concurrency
        while pending:
            batch = pending[:current_concurrency]
            del pending[:len(batch)]
            collected.extend(await asyncio.gather(*(probe(address) for address in batch)))
            mean_probe_latency = sum(host_latencies[str(address)] for address in batch) / max(1, len(batch))
            if adaptive:
                current_concurrency = controller.observe(
                    latency_seconds=mean_probe_latency, failures=0, completed=len(batch))
        return collected

    observations = await asyncio.wait_for(scan_batches(), timeout=scan_timeout)
    observations.sort(key=lambda item: (ipaddress.ip_address(item.address).version,
                                        int(ipaddress.ip_address(item.address))))
    completed_at = time.time()
    result = DiscoveryResult(observations=tuple(observations),
                             errors=tuple(callback_errors), started_at=started,
                             completed_at=completed_at)
    await emit("complete", {"status": "completed", "progress": {
        "completed": len(addresses), "total": len(addresses), "percent": 100},
        "discovered": sum(item.status == "responsive" for item in observations),
        "started_at": started, "completed_at": completed_at})
    return result


def merge_discovery_results(*results: DiscoveryResult) -> DiscoveryResult:
    """Merge local and active discovery facts without discarding provenance."""
    if any(not isinstance(result, DiscoveryResult) for result in results):
        raise ValueError("all inputs must be DiscoveryResult values")
    interfaces: dict[str, NetworkInterface] = {}
    for result in results:
        for item in result.interfaces:
            previous = interfaces.get(item.name)
            if previous is None:
                interfaces[item.name] = item
                continue
            addresses = {(address.address, address.prefix_length, address.family): address
                         for address in previous.addresses + item.addresses}
            interfaces[item.name] = NetworkInterface(
                item.name, item.index if item.index is not None else previous.index,
                item.mac_address or previous.mac_address,
                item.is_up if item.is_up is not None else previous.is_up,
                item.mtu if item.mtu is not None else previous.mtu,
                tuple(addresses.values()),
            )
    gateways = {(item.gateway, item.family, item.interface): item
                for result in results for item in result.gateways}
    networks = {network for result in results for network in result.networks}
    observations: dict[tuple[str, str], DiscoveryObservation] = {}
    for result in results:
        for item in result.observations:
            key = (item.address, item.method)
            previous = observations.get(key)
            if previous is None:
                observations[key] = item
                continue
            evidence_by_key = {
                json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":")): entry
                for entry in previous.evidence + item.evidence
            }
            observations[key] = DiscoveryObservation(
                item.address,
                "responsive" if "responsive" in {previous.status, item.status}
                else previous.status if previous.status != "unknown" else item.status,
                item.method, max(previous.confidence, item.confidence),
                item.hostname or previous.hostname,
                tuple(evidence_by_key.values()),
                tuple(sorted(set(previous.open_ports) | set(item.open_ports))),
                tuple(dict.fromkeys(previous.service_banners + item.service_banners)),
                item.os_family if item.os_confidence >= previous.os_confidence else previous.os_family,
                max(previous.os_confidence, item.os_confidence),
                tuple(dict.fromkeys(previous.os_evidence + item.os_evidence)),
                item.mac_address or previous.mac_address, item.machine_id or previous.machine_id,
                item.certificate_fingerprint or previous.certificate_fingerprint,
                item.agent_id or previous.agent_id,
                item.dhcp_client_id or previous.dhcp_client_id,
            )
    errors = tuple(error for result in results for error in result.errors)
    starts = [result.started_at for result in results if result.started_at > 0]
    ends = [result.completed_at for result in results if result.completed_at > 0]
    return DiscoveryResult(
        tuple(sorted(interfaces.values(), key=lambda item: item.name.casefold())),
        tuple(sorted(gateways.values(), key=lambda item: (item.family, item.gateway))),
        tuple(sorted(networks)),
        tuple(sorted(observations.values(), key=lambda item: (item.address, item.method))),
        errors, min(starts) if starts else 0.0, max(ends) if ends else 0.0,
    )


def build_topology(result: DiscoveryResult, *, snapshot_id: str) -> NetworkGraph:
    """Convert discovery facts into canonical evidence-backed topology entities."""
    nodes: dict[str, NetworkNode] = {}
    edges: dict[str, NetworkEdge] = {}
    def add_node(kind: str, identity: str, label: str, evidence: ObservationEvidence,
                 attributes: Mapping[str, Any], confidence: float = 1.0,
                 classification: str = "observed") -> str:
        identifier = stable_entity_id(kind, identity)
        if identifier not in nodes:
            nodes[identifier] = NetworkNode(identifier, kind, label, classification, confidence,
                                            identity, (evidence,), attributes)
        else:
            previous = nodes[identifier]
            evidence_by_key = {
                json.dumps(item.to_dict(), sort_keys=True, separators=(",", ":")): item
                for item in previous.evidence + (evidence,)
            }
            merged_attributes = dict(previous.attributes)
            for key, value in attributes.items():
                if value not in (None, "", [], {}):
                    if key == "addresses" and isinstance(value, list):
                        merged_attributes[key] = sorted(set(merged_attributes.get(key, [])) | set(value))
                    else:
                        merged_attributes.setdefault(key, value)
            preferred_label = label if previous.label == identity and label != identity else previous.label
            merged_classification = "observed" if "observed" in {previous.classification, classification} else previous.classification
            nodes[identifier] = NetworkNode(
                identifier, kind, preferred_label, merged_classification,
                max(previous.confidence or 0.0, confidence), identity,
                tuple(evidence_by_key.values()), merged_attributes,
            )
        return identifier
    def add_edge(edge: NetworkEdge) -> None:
        previous = edges.get(edge.id)
        if previous is None:
            edges[edge.id] = edge
            return
        evidence_by_key = {
            json.dumps(item.to_dict(), sort_keys=True, separators=(",", ":")): item
            for item in previous.evidence + edge.evidence
        }
        merged_attributes = dict(previous.attributes)
        for key, value in edge.attributes.items():
            merged_attributes.setdefault(key, value)
        classification = "observed" if "observed" in {previous.classification, edge.classification} else "inferred"
        edges[edge.id] = NetworkEdge(
            edge.id, edge.source, edge.target, edge.relationship, classification,
            max(previous.confidence or 0.0, edge.confidence or 0.0),
            tuple(evidence_by_key.values()), merged_attributes,
        )
    for interface in result.interfaces:
        evidence = ObservationEvidence("local operating system", "interface enumeration",
                                       details={"interface": interface.name})
        interface_id = add_node("interface", interface.name, interface.name, evidence,
                                {"index": interface.index, "mac_address": interface.mac_address,
                                 "is_up": interface.is_up, "mtu": interface.mtu})
        for address in interface.addresses:
            net = ipaddress.ip_interface(f"{address.address}/{address.prefix_length}").network
            network_id = add_node("subnet", str(net), str(net), evidence,
                                  {"ip_version": net.version, "prefix_length": net.prefixlen})
            local_identity = ("mac:" + interface.mac_address.casefold()
                              if interface.mac_address else "ip:" + address.address)
            address_id = add_node("host", local_identity, address.address, evidence,
                                  {"ip_version": net.version, "interface": interface.name,
                                   "prefix_length": address.prefix_length,
                                   "mac_address": interface.mac_address,
                                   "addresses": [address.address]}, 1.0)
            edge_id = stable_entity_id("connected", f"{interface_id}:{network_id}")
            add_edge(NetworkEdge(edge_id, interface_id, network_id, "attached_to",
                                         evidence=(evidence,)))
            edge_id = stable_entity_id("address", f"{interface_id}:{address_id}")
            add_edge(NetworkEdge(edge_id, interface_id, address_id, "has_address",
                                         evidence=(evidence,)))
    for gateway in result.gateways:
        evidence = ObservationEvidence("local operating system routing table", "default route",
                                       details={"interface": gateway.interface, "metric": gateway.metric})
        gateway_id = add_node("gateway", gateway.gateway, gateway.gateway, evidence,
                              {"ip_version": _ip(gateway.gateway).version, "interface": gateway.interface,
                               "metric": gateway.metric})
        for interface in result.interfaces:
            if gateway.interface and interface.name == gateway.interface:
                interface_id = stable_entity_id("interface", interface.name)
                edge_id = stable_entity_id("route", f"{interface_id}:{gateway_id}")
                add_edge(NetworkEdge(edge_id, interface_id, gateway_id, "default_gateway",
                                             evidence=(evidence,)))
    from .scan_engine import IdentityCandidate, correlate_identities
    local_mac_by_address = {
        address.address: interface.mac_address
        for interface in result.interfaces if interface.mac_address
        for address in interface.addresses
    }
    candidates = tuple(IdentityCandidate(
        item.address, item.mac_address or local_mac_by_address.get(item.address), item.hostname,
        dhcp_client_id=item.dhcp_client_id,
        machine_id=item.machine_id,
        certificate_fingerprint=item.certificate_fingerprint,
        agent_id=item.agent_id)
        for item in result.observations if item.status == "responsive")
    matches = correlate_identities(candidates)
    candidate_by_address = {item.address: item for item in candidates}
    parent = {item.address: item.address for item in candidates}
    def find_root(value):
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value
    def merge_roots(left, right):
        a, b = find_root(left), find_root(right)
        if a == b:
            return
        members = [candidate_by_address[x] for x in parent if find_root(x) in {a, b}]
        for field_name in ("mac_address", "dhcp_client_id", "machine_id",
                           "certificate_fingerprint", "agent_id"):
            values = {getattr(item, field_name).strip().casefold()
                      for item in members if getattr(item, field_name)}
            if len(values) > 1:
                return
        parent[max(a, b)] = min(a, b)
    for match in matches:
        merge_roots(match.left, match.right)
    groups = {}
    for address in parent:
        groups.setdefault(find_root(address), []).append(candidate_by_address[address])
    identity_by_address = {}
    for members in groups.values():
        identity_key = None
        for field_name in ("machine_id", "certificate_fingerprint", "agent_id", "mac_address", "dhcp_client_id"):
            values = {getattr(item, field_name).strip().casefold()
                      for item in members if getattr(item, field_name)}
            if len(values) == 1 and len(members) > 1 and all(getattr(item, field_name) for item in members):
                identity_key = field_name + ":" + next(iter(values))
                break
        for item in members:
            identity_by_address[item.address] = identity_key or (
                ("machine:" + item.machine_id.casefold()) if item.machine_id else
                ("certificate:" + item.certificate_fingerprint.casefold()) if item.certificate_fingerprint else
                ("agent:" + item.agent_id) if item.agent_id else
                ("mac:" + item.mac_address.casefold()) if item.mac_address else
                ("dhcp:" + item.dhcp_client_id.casefold()) if item.dhcp_client_id else
                ("ip:" + item.address))
    for observation in result.observations:
        if observation.status != "responsive":
            continue
        evidence = observation.evidence or (ObservationEvidence("active discovery", observation.method,
                                                                 details={"status": observation.status}),)
        from .device_fingerprints import classify_device_fingerprint
        service_names = {
            21: "ftp", 22: "openssh", 25: "smtp", 53: "dns", 80: "http",
            110: "pop3", 143: "imap", 443: "https", 445: "smb",
            554: "rtsp", 631: "ipp printer", 9100: "jetdirect printer",
            3389: "rdp", 5432: "postgresql", 3306: "mysql",
            6379: "redis", 8080: "http proxy", 8443: "https",
        }
        classification, score, fingerprint_evidence = classify_device_fingerprint(
            hostname=observation.hostname,
            services=tuple(f"{service_names.get(port, 'tcp')} {port}/tcp"
                           for port in observation.open_ports),
            banners=observation.service_banners,
        )
        reason = "; ".join(fingerprint_evidence)
        stable_identity = identity_by_address.get(observation.address, "ip:" + observation.address)
        host_id = add_node("host", stable_identity, observation.hostname or observation.address,
                           evidence[0], {"hostname": observation.hostname, "addresses": [observation.address],
                                         "mac_address": observation.mac_address,
                                         "dhcp_client_id": observation.dhcp_client_id,
                                         "os_family": observation.os_family,
                                         "os_confidence": observation.os_confidence,
                                         "os_evidence": list(observation.os_evidence),
                                         "service_banners": list(observation.service_banners),
                                         "classification": classification,
                                         "classification_reason": reason, "discovery_method": observation.method},
                           observation.confidence)
        if classification != "unknown":
            device_id = add_node("device", f"{host_id}:{classification}",
                                 observation.hostname or classification, evidence[0],
                                 {"device_type": classification, "classification_confidence": score,
                                  "addresses": [observation.address]}, score,
                                 classification="inferred")
            edge_id = stable_entity_id("deviceof", f"{host_id}:{device_id}")
            add_edge(NetworkEdge(edge_id, host_id, device_id, "classified_as",
                                         classification="inferred", confidence=score))
        address = _ip(observation.address)
        for network_value in result.networks:
            network = None
            with contextlib.suppress(ValueError):
                network = ipaddress.ip_network(network_value, strict=False)
            if network is None or address.version != network.version or address not in network:
                continue
            membership_evidence = ObservationEvidence(
                "network address calculation", "CIDR membership",
                details={"address": str(address), "network": str(network)},
            )
            subnet_id = add_node("subnet", str(network), str(network), membership_evidence,
                                 {"ip_version": network.version, "prefix_length": network.prefixlen},
                                 0.99, classification="inferred")
            edge_id = stable_entity_id("member", f"{host_id}:{subnet_id}")
            add_edge(NetworkEdge(
                edge_id, host_id, subnet_id, "member_of",
                classification="inferred", confidence=0.99,
                evidence=(membership_evidence,),
            ))
    return NetworkGraph(snapshot_id, tuple(nodes.values()), tuple(edges.values()),
                        {"discovery_errors": list(result.errors), "network_count": len(result.networks),
                         "discovery_started_at": result.started_at,
                         "discovery_completed_at": result.completed_at,
                         "identity_correlations": [{"left": item.left, "right": item.right,
                             "confidence": item.confidence, "reasons": list(item.reasons)}
                             for item in matches]})


def discover_local(*, interface_provider: Optional[Callable[[], Iterable[Mapping[str, Any]]]] = None,
                   gateway_reader: Callable[[str], str] = lambda path: open(path, encoding="ascii").read()) -> DiscoveryResult:
    """Collect local interface, subnet and gateway facts without probing hosts."""
    started = time.time()
    errors: list[str] = []
    try:
        interfaces = collect_interfaces(interface_provider)
    except (OSError, ValueError, RuntimeError) as exc:
        interfaces = ()
        errors.append(f"interface_enumeration: {type(exc).__name__}: {exc}")
    try:
        gateways = collect_gateways(read_text=gateway_reader)
    except (OSError, ValueError, RuntimeError) as exc:
        gateways = ()
        errors.append(f"gateway_enumeration: {type(exc).__name__}: {exc}")
    networks = derive_networks(interfaces)
    return DiscoveryResult(interfaces, gateways, networks, (), tuple(errors), started, time.time())


__all__ = [
    "MAX_DISCOVERY_TARGETS", "InterfaceAddress", "NetworkInterface", "GatewayRoute",
    "DiscoveryObservation", "DiscoveryResult", "classify_device", "parse_linux_ipv4_routes",
    "parse_linux_ipv6_routes", "derive_networks", "normalize_scope", "resolve_host_addresses",
    "collect_interfaces", "collect_gateways", "build_topology", "discover_local", "discover_hosts", "merge_discovery_results",
]
