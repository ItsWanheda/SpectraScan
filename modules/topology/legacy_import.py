"""Evidence-preserving ingestion of legacy SpectraScan scan reports."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Mapping, Sequence
from typing import Any, Iterable

from .models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from .device_fingerprints import classify_device_fingerprint


def _records(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return list(value)
    return []


def _evidence(source: str, method: str, details: Mapping[str, Any]) -> ObservationEvidence:
    encoded = json.dumps(dict(details), ensure_ascii=False, sort_keys=True, default=str)
    if len(encoded) > 16_384:
        details = {"truncated": True, "sha256": hashlib.sha256(encoded.encode()).hexdigest(),
                   "preview": encoded[:2048]}
    return ObservationEvidence(source, method, details=dict(details))


def import_legacy_reports(reports: Iterable[Mapping[str, Any]], *,
                          snapshot_id: str = "legacy-import",
                          oui_vendors: Mapping[str, str] | None = None) -> NetworkGraph:
    """Merge host/service/relationship facts without discarding report provenance."""
    if isinstance(reports, (str, bytes, Mapping)):
        raise ValueError("reports must be an iterable of report objects")
    report_list = list(reports)
    if any(not isinstance(report, Mapping) for report in report_list):
        raise ValueError("each legacy report must be an object")
    nodes: dict[str, NetworkNode] = {}
    edges: dict[str, NetworkEdge] = {}
    node_evidence: dict[str, list[ObservationEvidence]] = {}
    edge_evidence: dict[str, list[ObservationEvidence]] = {}

    def add_node(kind: str, identity: str, label: str, evidence: ObservationEvidence,
                 attributes: Mapping[str, Any], confidence: float = 0.75) -> str:
        identifier = stable_entity_id(kind, identity)
        if identifier in nodes:
            node_evidence[identifier].append(evidence)
            old = nodes[identifier]
            merged = dict(old.attributes)
            for key, value in attributes.items():
                if value not in (None, "", [], {}):
                    merged.setdefault(key, value)
            nodes[identifier] = NetworkNode(identifier, old.kind, old.label, old.classification,
                                            max(old.confidence or 0, confidence), old.identity,
                                            tuple(node_evidence[identifier]), merged)
        else:
            node_evidence[identifier] = [evidence]
            nodes[identifier] = NetworkNode(identifier, kind, label, "observed", confidence,
                                            identity, (evidence,), dict(attributes))
        return identifier

    def add_edge(source: str, target: str, relationship: str,
                 evidence: ObservationEvidence, attributes: Mapping[str, Any] | None = None,
                 classification: str = "observed", confidence: float = 0.75) -> None:
        if source == target or source not in nodes or target not in nodes:
            return
        if classification not in {"observed", "inferred"}:
            classification = "inferred"
        identifier = stable_entity_id("legacyrel", f"{source}:{target}:{relationship}")
        if identifier in edges:
            edge_evidence[identifier].append(evidence)
            old = edges[identifier]
            edges[identifier] = NetworkEdge(old.id, old.source, old.target, old.relationship,
                                            old.classification, max(old.confidence or 0, confidence),
                                            tuple(edge_evidence[identifier]), old.attributes)
        else:
            edge_evidence[identifier] = [evidence]
            edges[identifier] = NetworkEdge(identifier, source, target, relationship,
                                             classification=classification, confidence=confidence,
                                             evidence=(evidence,), attributes=attributes or {})

    for report_index, report in enumerate(report_list):
        source_name = str(report.get("module") or report.get("scan_type") or report.get("tool") or "legacy scan report")[:120]
        inventory = report.get("network_inventory")
        inventory_hosts = _records(inventory.get("hosts")) if isinstance(inventory, Mapping) else []
        inventory_nodes = _records(inventory.get("nodes")) if isinstance(inventory, Mapping) else []
        inventory_host_nodes = [row for row in inventory_nodes if isinstance(row, Mapping)
                                and str(row.get("kind") or row.get("type") or "").lower() == "host"]
        # Native report-v1 may provide either a normalized hosts inventory or
        # topology node records. Import both, then deduplicate by canonical IP.
        host_rows = (_records(report.get("hosts")) + _records(report.get("results"))
                     + _records(report.get("devices")) + inventory_hosts + inventory_host_nodes)
        if not host_rows and any(key in report for key in ("target", "ip", "address", "host")):
            host_rows = [report]
        for host_index, host in enumerate(host_rows):
            if not isinstance(host, Mapping):
                continue
            raw_address = host.get("address", host.get("ip", host.get("host", host.get("target"))))
            if not isinstance(raw_address, str):
                continue
            try:
                address = str(ipaddress.ip_address(raw_address.strip()))
            except ValueError:
                continue
            evidence = _evidence(source_name, "legacy-report-import",
                                 {"report_index": report_index, "host_index": host_index,
                                  "record": dict(host)})
            hostname = host.get("hostname") or host.get("host_name")
            host_id = add_node("host", address, str(hostname or address)[:300], evidence,
                               {"address": address, "hostname": hostname,
                                "legacy_source": source_name, "report_index": report_index})
            mac = host.get("mac") or host.get("mac_address")
            if isinstance(mac, str) and mac.strip():
                mac_id = add_node("interface", f"{address}:{mac.lower()}", f"{mac} · {address}",
                                  evidence, {"mac_address": mac, "address": address})
                add_edge(host_id, mac_id, "has_interface", evidence)

            service_rows = _records(host.get("services")) + _records(host.get("open_ports")) + _records(host.get("ports"))
            if "port" in host and not service_rows:
                service_rows.append(host)
            for port_index, service in enumerate(service_rows):
                raw_port = service.get("port") if isinstance(service, Mapping) else service
                if isinstance(raw_port, str) and raw_port.isdigit():
                    raw_port = int(raw_port)
                if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not 1 <= raw_port <= 65535:
                    continue
                protocol = str(service.get("protocol", "tcp")).lower() if isinstance(service, Mapping) else "tcp"
                if protocol not in {"tcp", "udp", "sctp"}:
                    protocol = "unknown"
                name = str(service.get("name") or service.get("service") or "unknown") if isinstance(service, Mapping) else "unknown"
                service_id = add_node("service", f"{address}:{protocol}:{raw_port}",
                                      f"{name} ({raw_port}/{protocol})",
                                      _evidence(source_name, "legacy-service-record",
                                                {"report_index": report_index, "host_index": host_index,
                                                 "service_index": port_index,
                                                 "record": dict(service) if isinstance(service, Mapping) else {"port": raw_port}}),
                                      {"address": address, "port": raw_port, "transport": protocol,
                                       "name": name, "legacy_import": True})
                add_edge(host_id, service_id, "provides_service", evidence,
                         {"port": raw_port, "protocol": protocol})
            service_names = [str(item.get("name") or item.get("service") or item.get("port", "")) if isinstance(item, Mapping) else str(item) for item in service_rows]
            banner_values = [str(host.get(key)) for key in ("banner", "service_banner", "os_fingerprint", "protocol_fingerprint") if host.get(key)]
            device_kind, device_confidence, fingerprint_reasons = classify_device_fingerprint(
                hostname=str(hostname) if hostname else None,
                vendor=str(host.get("vendor") or host.get("manufacturer") or "") or None,
                mac_address=mac if isinstance(mac, str) else None,
                services=service_names, banners=banner_values,
                protocols=[str(host.get("protocol") or "")], oui_vendors=oui_vendors,
            )
            if device_kind != "unknown":
                device_identity = f"{address}:{device_kind}"
                device_id = stable_entity_id("device", device_identity)
                device_evidence = _evidence(source_name, "multi-signal-device-fingerprint", {
                    "report_index": report_index, "host_index": host_index,
                    "rules": list(fingerprint_reasons), "confidence": device_confidence,
                })
                nodes.setdefault(device_id, NetworkNode(
                    device_id, "device", str(hostname or device_kind)[:300], "inferred",
                    device_confidence, device_identity, (device_evidence,),
                    {"device_type": device_kind, "classification_method": "multi-signal-fingerprint",
                     "fingerprint_reasons": list(fingerprint_reasons), "address": address},
                ))
                class_edge_id = stable_entity_id("classifies", f"{host_id}:{device_id}")
                edges.setdefault(class_edge_id, NetworkEdge(
                    class_edge_id, host_id, device_id, "classified_as",
                    classification="inferred", confidence=device_confidence,
                    evidence=(device_evidence,),
                ))

    # Preserve explicit topology relationships from native report-v1 payloads.
    # Report node IDs are aliases only; the graph uses SpectraScan canonical IDs.
    for report_index, report in enumerate(report_list):
        inventory = report.get("network_inventory")
        topology = report.get("network_topology")
        raw_nodes = (_records(inventory.get("nodes")) if isinstance(inventory, Mapping) else [])
        raw_edges = (_records(inventory.get("edges")) if isinstance(inventory, Mapping) else [])
        if isinstance(topology, Mapping):
            raw_nodes += _records(topology.get("nodes"))
            raw_edges += _records(topology.get("edges"))
        aliases: dict[str, str] = {}
        for node_index, row in enumerate(raw_nodes):
            if not isinstance(row, Mapping):
                continue
            raw_id = row.get("id")
            kind = str(row.get("kind") or row.get("type") or "").strip().lower()
            attrs = row.get("attributes") if isinstance(row.get("attributes"), Mapping) else {}
            if kind not in {"host", "device", "gateway", "network", "subnet", "interface", "domain"}:
                continue
            raw_identity = (row.get("identity") or attrs.get("address") or attrs.get("ip")
                            or row.get("address") or row.get("ip") or raw_id)
            if not isinstance(raw_identity, str) or not raw_identity.strip():
                continue
            identity = raw_identity.strip()
            if kind == "host":
                try:
                    identity = str(ipaddress.ip_address(identity))
                except ValueError:
                    continue
            evidence = _evidence(source_name, "report-topology-node-import",
                                 {"report_index": report_index, "node_index": node_index,
                                  "record": dict(row)})
            node_id = add_node(kind, identity, str(row.get("label") or identity)[:300],
                               evidence, dict(attrs))
            if isinstance(raw_id, str) and raw_id:
                aliases[raw_id] = node_id
            aliases[identity] = node_id
        for edge_index, row in enumerate(raw_edges):
            if not isinstance(row, Mapping):
                continue
            source_raw = row.get("source") or row.get("src")
            target_raw = row.get("target") or row.get("destination") or row.get("dst")
            source_id = aliases.get(source_raw) if isinstance(source_raw, str) else None
            target_id = aliases.get(target_raw) if isinstance(target_raw, str) else None
            if source_id is None and isinstance(source_raw, str):
                try:
                    source_id = stable_entity_id("host", str(ipaddress.ip_address(source_raw)))
                except ValueError:
                    source_id = None
            if target_id is None and isinstance(target_raw, str):
                try:
                    target_id = stable_entity_id("host", str(ipaddress.ip_address(target_raw)))
                except ValueError:
                    target_id = None
            if source_id not in nodes or target_id not in nodes:
                continue
            relationship = str(row.get("relationship") or row.get("type") or "observed_communication").strip()[:80]
            if not relationship:
                continue
            classification = str(row.get("classification") or "observed").lower()
            confidence = row.get("confidence", 0.75)
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
                confidence = 0.75
            evidence = _evidence(source_name, "report-topology-edge-import",
                                 {"report_index": report_index, "edge_index": edge_index,
                                  "record": dict(row)})
            attributes = row.get("attributes") if isinstance(row.get("attributes"), Mapping) else {}
            add_edge(source_id, target_id, relationship, evidence, dict(attributes),
                     classification=classification, confidence=float(confidence))

    # Import explicitly declared network segments and connect only hosts whose
    # addresses are actually members of the supplied CIDR. Do not infer a subnet
    # from an address alone.
    for report_index, report in enumerate(report_list):
        inventory = report.get("network_inventory")
        topology = report.get("network_topology")
        segment_rows = _records(report.get("segments"))
        if isinstance(inventory, Mapping):
            segment_rows += _records(inventory.get("segments"))
        if isinstance(topology, Mapping):
            segment_rows += _records(topology.get("segments"))
        for segment_index, segment in enumerate(segment_rows):
            if not isinstance(segment, Mapping):
                continue
            raw_network = segment.get("cidr") or segment.get("network") or segment.get("subnet")
            if not isinstance(raw_network, str):
                continue
            try:
                network = ipaddress.ip_network(raw_network.strip(), strict=False)
            except ValueError:
                continue
            network_text = str(network)
            evidence = _evidence(
                str(report.get("module") or report.get("tool") or "legacy network inventory"),
                "explicit-network-segment-import",
                {"report_index": report_index, "segment_index": segment_index,
                 "record": dict(segment)},
            )
            label = str(segment.get("name") or segment.get("label") or network_text)[:300]
            segment_id = add_node(
                "subnet", network_text, label, evidence,
                {"cidr": network_text, "vlan": segment.get("vlan", segment.get("vlan_id")),
                 "gateway": segment.get("gateway"), "legacy_segment": True},
            )
            for node in tuple(nodes.values()):
                if node.kind != "host":
                    continue
                try:
                    address = ipaddress.ip_address(node.identity or "")
                except ValueError:
                    continue
                if address.version == network.version and address in network:
                    add_edge(segment_id, node.id, "contains", evidence,
                             {"cidr": network_text})

    for report_index, report in enumerate(report_list):
        for index, row in enumerate(_records(report.get("relationships")) + _records(report.get("connections"))):
            if not isinstance(row, Mapping):
                continue
            source_raw = row.get("source") or row.get("src")
            target_raw = row.get("destination") or row.get("target") or row.get("dst")
            try:
                source_ip, target_ip = str(ipaddress.ip_address(source_raw)), str(ipaddress.ip_address(target_raw))
            except (ValueError, TypeError):
                continue
            source_id, target_id = stable_entity_id("host", source_ip), stable_entity_id("host", target_ip)
            if source_id not in nodes or target_id not in nodes:
                continue
            evidence = _evidence(str(report.get("module") or "legacy relationship report"),
                                 "legacy-relationship-import",
                                 {"report_index": report_index, "relationship_index": index,
                                  "record": dict(row)})
            add_edge(source_id, target_id, "observed_communication", evidence,
                     {"protocol": row.get("protocol"), "port": row.get("port")})

    return NetworkGraph(snapshot_id, tuple(nodes.values()), tuple(edges.values()),
                        {"imported_legacy_reports": True, "report_count": len(report_list)})


__all__ = ["import_legacy_reports"]
