"""Bounded, metadata-only network flow collection and normalization.

Capture is opt-in, requires explicit interface and CIDR scope, and never stores
packet payloads. Scapy is imported lazily so offline/report-only workflows work.
"""
from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional


@dataclass(frozen=True)
class TrafficFlow:
    source: str
    destination: str
    protocol: str
    source_port: Optional[int]
    destination_port: Optional[int]
    packets: int
    bytes: int
    first_seen: float
    last_seen: float
    classification: str = "observed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source, "destination": self.destination,
            "protocol": self.protocol, "source_port": self.source_port,
            "destination_port": self.destination_port, "packets": self.packets,
            "bytes": self.bytes, "first_seen": self.first_seen,
            "last_seen": self.last_seen, "classification": self.classification,
        }


def normalize_flow(value: Mapping[str, Any]) -> TrafficFlow:
    """Validate common flow-log/packet metadata into a canonical flow record."""
    if not isinstance(value, Mapping):
        raise ValueError("flow record must be an object")
    try:
        source = str(ipaddress.ip_address(value.get("source", value.get("src"))))
        destination = str(ipaddress.ip_address(value.get("destination", value.get("dst"))))
    except (ValueError, TypeError) as exc:
        raise ValueError("flow source and destination must be valid IP addresses") from exc
    if ipaddress.ip_address(source).version != ipaddress.ip_address(destination).version:
        raise ValueError("flow endpoints must use the same IP version")
    protocol_value = value.get("protocol", value.get("proto", "unknown"))
    if isinstance(protocol_value, int) and not isinstance(protocol_value, bool):
        protocol = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}.get(protocol_value, str(protocol_value))
    else:
        protocol = str(protocol_value).strip().lower()
    if not protocol or len(protocol) > 24:
        raise ValueError("flow protocol is invalid")
    def optional_port(*keys: str) -> Optional[int]:
        raw = next((value[k] for k in keys if k in value), None)
        if raw is None:
            return None
        if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 65535:
            raise ValueError("flow ports must be integers in the range 1..65535")
        return raw
    def counter(key: str, alias: str) -> int:
        raw = value.get(key, value.get(alias, 0))
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > 2**63 - 1:
            raise ValueError(f"flow {key} must be a non-negative integer")
        return raw
    now = time.time()
    first = value.get("first_seen", value.get("timestamp", now))
    last = value.get("last_seen", first)
    for label, stamp in (("first_seen", first), ("last_seen", last)):
        if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(stamp) or stamp < 0:
            raise ValueError(f"flow {label} must be a finite non-negative timestamp")
    if last < first:
        raise ValueError("flow last_seen cannot precede first_seen")
    return TrafficFlow(source, destination, protocol,
                       optional_port("source_port", "sport"),
                       optional_port("destination_port", "dport"),
                       counter("packets", "packet_count"),
                       counter("bytes", "byte_count"), float(first), float(last))


class FlowCollector:
    """Opt-in bounded packet metadata collector for an explicitly scoped network.

    The collector aggregates 5-tuples and discards packet payloads. It does not
    decrypt, reassemble, or persist packet contents.
    """
    def __init__(self, *, interface: str, scope: Iterable[str],
                 duration: float = 30.0, max_packets: int = 100_000,
                 on_flow: Optional[Callable[[dict[str, Any]], None]] = None):
        if not isinstance(interface, str) or not interface.strip() or len(interface) > 128:
            raise ValueError("an explicit capture interface is required")
        if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not 1 <= duration <= 300:
            raise ValueError("capture duration must be between 1 and 300 seconds")
        if isinstance(max_packets, bool) or not isinstance(max_packets, int) or not 1 <= max_packets <= 1_000_000:
            raise ValueError("max_packets must be between 1 and 1000000")
        try:
            networks = tuple(ipaddress.ip_network(item, strict=False) for item in scope)
        except (TypeError, ValueError) as exc:
            raise ValueError("explicit capture scope must contain valid CIDRs") from exc
        if not networks:
            raise ValueError("at least one explicit capture CIDR is required")
        self.interface = interface.strip()
        self.scope = networks
        self.duration = float(duration)
        self.max_packets = max_packets
        self.on_flow = on_flow
        self._stop = threading.Event()
        self._flows: dict[tuple[Any, ...], dict[str, Any]] = {}

    def stop(self) -> None:
        self._stop.set()

    def _in_scope(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip.version == network.version and ip in network for network in self.scope)

    def collect(self) -> list[dict[str, Any]]:
        try:
            from scapy.all import IP, IPv6, TCP, UDP, ICMP, sniff
        except ImportError as exc:
            raise RuntimeError("Scapy is required for packet capture; install project dependencies") from exc

        def observe(packet: Any) -> None:
            if self._stop.is_set():
                return
            layer = packet.getlayer(IP) or packet.getlayer(IPv6)
            if layer is None:
                return
            source, destination = str(layer.src), str(layer.dst)
            if not (self._in_scope(source) and self._in_scope(destination)):
                return
            transport = packet.getlayer(TCP) or packet.getlayer(UDP)
            if packet.haslayer(TCP):
                protocol = "tcp"
            elif packet.haslayer(UDP):
                protocol = "udp"
            elif packet.haslayer(ICMP):
                protocol = "icmp"
            else:
                protocol = str(getattr(layer, "nh", getattr(layer, "proto", "unknown")))
            sport = int(transport.sport) if transport is not None else None
            dport = int(transport.dport) if transport is not None else None
            key = (source, destination, protocol, sport, dport)
            stamp = float(getattr(packet, "time", time.time()))
            row = self._flows.get(key)
            if row is None:
                row = {"source": source, "destination": destination, "protocol": protocol,
                       "source_port": sport, "destination_port": dport,
                       "packets": 0, "bytes": 0, "first_seen": stamp, "last_seen": stamp}
                self._flows[key] = row
            row["packets"] += 1
            row["bytes"] += int(len(packet))
            row["last_seen"] = stamp
            if self.on_flow is not None:
                self.on_flow(dict(row))

        # A BPF filter narrows capture to the explicitly authorized CIDRs.
        # Python-side checks remain authoritative for IPv4 and IPv6.
        bpf_parts = [f"net {network}" for network in self.scope]
        sniff(iface=self.interface, filter=" or ".join(bpf_parts),
              prn=observe, store=False, timeout=self.duration,
              count=self.max_packets, stop_filter=lambda _packet: self._stop.is_set())
        return [normalize_flow(row).to_dict() for row in self._flows.values()]


def normalize_flows(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(records, (str, bytes, Mapping)):
        raise ValueError("flow records must be an iterable of objects")
    normalized: dict[tuple[Any, ...], dict[str, Any]] = {}
    for record in records:
        flow = normalize_flow(record)
        key = (flow.source, flow.destination, flow.protocol, flow.source_port, flow.destination_port)
        current = normalized.get(key)
        if current is None:
            normalized[key] = flow.to_dict()
        else:
            current["packets"] += flow.packets
            current["bytes"] += flow.bytes
            current["first_seen"] = min(current["first_seen"], flow.first_seen)
            current["last_seen"] = max(current["last_seen"], flow.last_seen)
    return sorted(normalized.values(), key=lambda row: (row["source"], row["destination"], row["protocol"],
                                                         row["source_port"] or 0, row["destination_port"] or 0))


__all__ = ["TrafficFlow", "FlowCollector", "normalize_flow", "normalize_flows"]
