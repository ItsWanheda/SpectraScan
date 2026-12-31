"""Evidence-backed attack-surface and security-intelligence correlation.

This module deliberately separates observed reachability from inferred topology,
version-based vulnerability leads, and analyst-reviewed conclusions.
"""
from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from .models import NetworkGraph, NetworkNode, stable_entity_id
from .threat import (
    CommunicationObservation, ThreatIndicator, ThreatReport, analyze_threats,
)

MAX_ITEMS = 100_000
MAX_REPORT_BYTES = 32 * 1024 * 1024
_CONFIG_KEYS = (
    "tls_version", "tls_versions", "tls_min_version", "tls_max_version",
    "tls_legacy_protocols_enabled", "certificate_valid", "certificate_expiry",
    "certificate_fingerprint", "certificate_subject", "tls_cipher",
    "cipher", "authentication", "encryption_enabled", "externally_exposed",
    "firewall_policy", "management_exposed", "anonymous_access",
)
_SEVERITY = {"critical": 1.0, "high": .8, "medium": .55, "low": .3, "unknown": .2}
_KIND_CRITICALITY = {"database": .9, "directory": .95, "gateway": .8,
                     "server": .75, "device": .5, "host": .4, "service": .45}


def _utc(value: Optional[str], name: str) -> Optional[datetime]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be an ISO-8601 timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if result.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return result.astimezone(timezone.utc)


def _bounded_text(value: Any, name: str, limit: int = 1000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise ValueError(f"{name} must be bounded non-empty text")
    if any(ord(c) < 32 and c not in "\t" for c in value):
        raise ValueError(f"{name} contains control characters")
    return value.strip()


def _address_values(node: NetworkNode) -> set[str]:
    values = {node.identity, node.label}
    for key in ("ip", "address", "ip_address"):
        values.add(node.attributes.get(key))
    rows = node.attributes.get("addresses", ())
    if isinstance(rows, (tuple, list)):
        values.update(rows)
    result = set()
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            result.add(str(ipaddress.ip_address(value.split("%", 1)[0])))
        except ValueError:
            continue
    return result


def _node_criticality(node: NetworkNode, degree: int) -> tuple[float, tuple[str, ...]]:
    explicit = node.attributes.get("criticality_score")
    reasons = []
    if isinstance(explicit, (int, float)) and not isinstance(explicit, bool) and math.isfinite(float(explicit)):
        if not 0 <= explicit <= 1:
            raise ValueError(f"asset {node.id} criticality_score must be between 0 and 1")
        score = float(explicit)
        reasons.append(f"Explicit asset criticality: {score:.2f}")
    elif node.attributes.get("critical") is True or node.attributes.get("sensitive") is True:
        score = 1.0
        reasons.append("Asset is explicitly marked critical or sensitive")
    else:
        score = _KIND_CRITICALITY.get(str(node.attributes.get("role", node.kind)).lower(), .3)
        reasons.append(f"Role-based baseline criticality for {node.kind}: {score:.2f}")
    if degree:
        centrality = min(1.0, math.log1p(degree) / math.log(17))
        score = min(1.0, score * .8 + centrality * .2)
        reasons.append(f"Relationship centrality contribution: {centrality:.2f} from {degree} adjacent relationships")
    return round(score, 4), tuple(reasons)


@dataclass(frozen=True)
class SuppressionRule:
    """An auditable, expiring suppression for one exact finding or code/asset pair."""
    rule_id: str
    reason: str
    analyst: str
    ticket: str
    expires_at: str
    finding_id: Optional[str] = None
    finding_code: Optional[str] = None
    asset_id: Optional[str] = None

    def __post_init__(self):
        object.__setattr__(self, "rule_id", _bounded_text(self.rule_id, "suppression rule_id", 128))
        object.__setattr__(self, "reason", _bounded_text(self.reason, "suppression reason", 2000))
        object.__setattr__(self, "analyst", _bounded_text(self.analyst, "suppression analyst", 200))
        object.__setattr__(self, "ticket", _bounded_text(self.ticket, "suppression ticket", 200))
        expiry = _utc(self.expires_at, "suppression expires_at")
        if not self.finding_id and not (self.finding_code and self.asset_id):
            raise ValueError("suppression must target finding_id or finding_code plus asset_id")
        if self.finding_id is not None:
            object.__setattr__(self, "finding_id", _bounded_text(self.finding_id, "finding_id", 128))
        if self.finding_code is not None:
            object.__setattr__(self, "finding_code", _bounded_text(self.finding_code, "finding_code", 128))
        if self.asset_id is not None:
            object.__setattr__(self, "asset_id", _bounded_text(self.asset_id, "asset_id", 128))
        object.__setattr__(self, "_expiry", expiry)

    def matches(self, finding: Mapping[str, Any], now: datetime) -> bool:
        if self._expiry <= now:
            return False
        if self.finding_id:
            return finding.get("id") == self.finding_id
        return finding.get("code") == self.finding_code and self.asset_id in finding.get("asset_ids", [])

    def to_dict(self):
        return {"rule_id": self.rule_id, "reason": self.reason, "analyst": self.analyst,
                "ticket": self.ticket, "expires_at": self.expires_at,
                "finding_id": self.finding_id, "finding_code": self.finding_code,
                "asset_id": self.asset_id}


@dataclass(frozen=True)
class SecurityIntelligenceReport:
    snapshot_id: str
    assets: tuple[Mapping[str, Any], ...]
    relationships: tuple[Mapping[str, Any], ...]
    findings: tuple[Mapping[str, Any], ...]
    suppressed_findings: tuple[Mapping[str, Any], ...]
    drift: tuple[Mapping[str, Any], ...]
    vulnerability_exposures: tuple[Mapping[str, Any], ...]
    suspicious_communications: tuple[Mapping[str, Any], ...]
    threat_report: Mapping[str, Any]
    scoring: Mapping[str, Any]
    metadata: Mapping[str, Any]

    def to_dict(self):
        return {"schema": "spectrascan-security-intelligence/1.0",
                "snapshot_id": self.snapshot_id, "assets": [dict(x) for x in self.assets],
                "relationships": [dict(x) for x in self.relationships],
                "findings": [dict(x) for x in self.findings],
                "suppressed_findings": [dict(x) for x in self.suppressed_findings],
                "drift": [dict(x) for x in self.drift],
                "vulnerability_exposures": [dict(x) for x in self.vulnerability_exposures],
                "suspicious_communications": [dict(x) for x in self.suspicious_communications],
                "threat_report": dict(self.threat_report), "scoring": dict(self.scoring),
                "metadata": dict(self.metadata)}

    def to_json(self, indent: int = 2):
        data = json.dumps(self.to_dict(), sort_keys=True, indent=indent,
                          ensure_ascii=False, allow_nan=False)
        if len(data.encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("security intelligence report exceeds size limit")
        return data + "\n"

    def to_html(self):
        data = json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        if len(data.encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("security intelligence report exceeds size limit")
        return _HTML.replace("__REPORT__", data)


def _normalize_scope_target(value: Any) -> str:
    text = _bounded_text(value, "authorization scope target", 253)
    candidate = text
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        raise ValueError("IPv6 zone identifiers are not supported in validation reports")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    try:
        host = candidate.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("authorization scope target is not valid IDNA text") from exc
    labels = host.split(".")
    if (not host or len(host) > 253 or
            any(not label or len(label) > 63 or not label[0].isalnum() or
                not label[-1].isalnum() or
                any(not (char.isalnum() or char == "-") for char in label)
                for label in labels)):
        raise ValueError("authorization scope target is not a valid hostname")
    return host


def _validation_rows(validation: Any) -> tuple[
    list[Mapping[str, Any]], list[Mapping[str, Any]], set[str], tuple[Any, ...],
    Optional[datetime], Optional[datetime]
]:
    if validation is None:
        return [], [], set(), (), None, None
    payload = validation.to_dict() if hasattr(validation, "to_dict") else validation
    if not isinstance(payload, Mapping):
        raise ValueError("validation must be a validation report or mapping")
    if payload.get("schema") != "spectrascan-active-validation/1.0":
        raise ValueError("a versioned SpectraScan active-validation report is required")
    try:
        encoded_payload = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("active validation report must contain JSON-safe values") from exc
    if len(encoded_payload) > MAX_REPORT_BYTES:
        raise ValueError("active validation report exceeds the size limit")
    authorization = payload.get("authorization")
    audit = payload.get("audit")
    if (not isinstance(authorization, Mapping) or
            not all(isinstance(authorization.get(key), str) and authorization.get(key).strip()
                    for key in ("authorized_by", "ticket", "purpose", "expires_at"))):
        raise ValueError("active validation report is missing authorization provenance")
    _bounded_text(authorization["authorized_by"], "validation authorized_by", 120)
    _bounded_text(authorization["ticket"], "validation authorization ticket", 120)
    _bounded_text(authorization["purpose"], "validation authorization purpose", 300)

    started_at = _utc(payload.get("started_at"), "validation started_at")
    completed_at = _utc(payload.get("completed_at"), "validation completed_at")
    expires_at = _utc(authorization["expires_at"], "validation authorization expires_at")
    if started_at is None or completed_at is None or completed_at < started_at:
        raise ValueError("active validation report has an invalid time window")
    if expires_at is None or completed_at > expires_at:
        raise ValueError("active validation completed outside its authorization window")

    services = payload.get("services", [])
    vulnerabilities = payload.get("vulnerabilities", [])
    segmentation = payload.get("segmentation", [])
    if (not isinstance(services, list) or not isinstance(vulnerabilities, list)
            or not isinstance(segmentation, list)):
        raise ValueError("validation services, vulnerabilities and segmentation must be arrays")
    if len(services) > MAX_ITEMS or len(vulnerabilities) > MAX_ITEMS or len(segmentation) > MAX_ITEMS:
        raise ValueError("validation input exceeds security analysis limits")
    if any(not isinstance(x, Mapping) for x in services + vulnerabilities):
        raise ValueError("validation entries must be objects")

    if not isinstance(audit, list) or not audit or len(audit) > MAX_ITEMS:
        raise ValueError("active validation report is missing required audit events")
    if any(not isinstance(item, Mapping) for item in audit):
        raise ValueError("active validation audit entries must be objects")
    authorization_events = [item for item in audit if item.get("event") == "authorization_validated"]
    completion_events = [item for item in audit if item.get("event") == "validation_completed"]
    if (len(authorization_events) != 1 or len(completion_events) != 1
            or audit[0] is not authorization_events[0]
            or audit[-1] is not completion_events[0]):
        raise ValueError("active validation audit events are missing, duplicated or out of order")
    authorization_event = authorization_events[0]
    completion_event = completion_events[0]
    status = payload.get("status", "completed")
    stop_reason = payload.get("stop_reason")
    if not isinstance(status, str) or status not in {"completed", "partial"}:
        raise ValueError("active validation report has an invalid completion status")
    if (status == "completed" and stop_reason is not None) or (
        status == "partial" and (
            not isinstance(stop_reason, str) or
            stop_reason not in {"scan_timeout", "user_cancelled"}
        )
    ):
        raise ValueError("active validation report has an invalid partial stop reason")
    if (completion_event.get("status", status) != status
            or completion_event.get("stop_reason", stop_reason) != stop_reason):
        raise ValueError("active validation completion audit does not match report status")
    if (authorization_event.get("authorized_by") != authorization["authorized_by"]
            or authorization_event.get("ticket") != authorization["ticket"]
            or _utc(authorization_event.get("expires_at"), "audit authorization expires_at") != expires_at):
        raise ValueError("active validation audit does not match its authorization record")

    raw_targets = authorization_event.get("scope_targets")
    raw_networks = authorization_event.get("scope_networks")
    if (not isinstance(raw_targets, list) or not isinstance(raw_networks, list)
            or len(raw_targets) > MAX_ITEMS or len(raw_networks) > MAX_ITEMS):
        raise ValueError("active validation audit is missing a bounded authorization scope")
    scope_targets = {_normalize_scope_target(value) for value in raw_targets}
    scope_networks = []
    for value in raw_networks:
        text = _bounded_text(value, "authorization scope network", 128)
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError("active validation audit contains an invalid scope network") from exc
        if network.network_address.is_unspecified or network.network_address.is_multicast:
            raise ValueError("active validation audit contains a non-routable scope network")
        scope_networks.append(network)
    if not scope_targets and not scope_networks:
        raise ValueError("active validation report has an empty authorization scope")

    service_count = completion_event.get("service_probes")
    segmentation_count = completion_event.get("segmentation_tests")
    if (isinstance(service_count, bool) or not isinstance(service_count, int)
            or service_count != len(services)
            or isinstance(segmentation_count, bool) or not isinstance(segmentation_count, int)
            or segmentation_count != len(segmentation)):
        raise ValueError("active validation completion audit does not match report contents")
    return (list(services), list(vulnerabilities), scope_targets, tuple(scope_networks),
            started_at, completed_at)


def _reachable_services(
    services: list[Mapping[str, Any]], scope_targets: set[str], scope_networks: tuple[Any, ...],
    started_at: Optional[datetime], completed_at: Optional[datetime],
) -> set[tuple[str, int]]:
    reachable = set()
    if started_at is None or completed_at is None:
        return reachable
    for row in services:
        if row.get("state") != "open":
            continue
        try:
            address_text = str(row.get("address"))
            if "%" in address_text:
                continue
            address_ip = ipaddress.ip_address(address_text)
            target = _normalize_scope_target(row.get("target"))
        except (ValueError, TypeError):
            continue
        address = str(address_ip)
        port = row.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        try:
            target_ip = ipaddress.ip_address(target)
        except ValueError:
            target_ip = None
        if target_ip is not None and str(target_ip) != address:
            continue
        in_scope = target in scope_targets or any(
            network.version == address_ip.version and address_ip in network
            for network in scope_networks
        )
        if not in_scope:
            continue

        evidence = row.get("evidence")
        if not isinstance(evidence, (list, tuple)):
            continue
        for item in evidence:
            if not isinstance(item, Mapping) or item.get("method") != "tcp_connect":
                continue
            try:
                evidence_address_text = str(item.get("address"))
                if "%" in evidence_address_text:
                    continue
                evidence_address = str(ipaddress.ip_address(evidence_address_text))
                evidence_port = item.get("port")
                observed_at = _utc(item.get("observed_at"), "TCP evidence observed_at")
                latency = item.get("latency_ms")
            except (ValueError, TypeError):
                continue
            if (evidence_address != address or isinstance(evidence_port, bool)
                    or not isinstance(evidence_port, int) or evidence_port != port
                    or observed_at is None or not started_at <= observed_at <= completed_at
                    or isinstance(latency, bool) or not isinstance(latency, (int, float))
                    or not math.isfinite(float(latency)) or latency < 0):
                continue
            reachable.add((address, port))
            break
    return reachable

def _configuration_drift(current: NetworkGraph, previous: Optional[NetworkGraph]) -> tuple[Mapping[str, Any], ...]:
    if previous is None:
        return ()
    old = {node.id: node for node in previous.nodes}
    changes = []
    for node in current.nodes:
        prior = old.get(node.id)
        if prior is None:
            continue
        delta = {key: {"before": prior.attributes.get(key), "after": node.attributes.get(key)}
                 for key in _CONFIG_KEYS
                 if prior.attributes.get(key) != node.attributes.get(key)
                 and (key in prior.attributes or key in node.attributes)}
        if delta:
            changes.append({"id": stable_entity_id("security_drift", node.id),
                            "code": "security_configuration_drift", "asset_id": node.id,
                            "label": node.label, "classification": "observed_change",
                            "before_snapshot": previous.snapshot_id,
                            "after_snapshot": current.snapshot_id, "changes": delta,
                            "evidence": [{"source": "topology snapshot comparison",
                                          "method": "security configuration attribute diff",
                                          "before_snapshot": previous.snapshot_id,
                                          "after_snapshot": current.snapshot_id}]})
    return tuple(sorted(changes, key=lambda x: (x["asset_id"], x["id"])))


def analyze_security_surface(
    graph: NetworkGraph, *, validation: Any = None,
    vulnerability_intelligence: Iterable[Mapping[str, Any]] = (),
    indicators: Iterable[ThreatIndicator] = (),
    communications: Iterable[CommunicationObservation] = (),
    communication_baseline: Optional[Mapping[str, Any]] = None,
    previous_graph: Optional[NetworkGraph] = None,
    suppressions: Iterable[SuppressionRule] = (),
    now: Optional[str] = None,
) -> SecurityIntelligenceReport:
    """Correlate graph, validated reachability, vulnerability leads and threat evidence."""
    if not isinstance(graph, NetworkGraph):
        raise ValueError("graph must be a validated NetworkGraph")
    if previous_graph is not None and not isinstance(previous_graph, NetworkGraph):
        raise ValueError("previous_graph must be a validated NetworkGraph")
    current_time = _utc(now, "now") if now else datetime.now(timezone.utc)
    services, report_vulnerabilities, scope_targets, scope_networks, validation_started, validation_completed = _validation_rows(validation)
    reachable = _reachable_services(
        services, scope_targets, scope_networks, validation_started, validation_completed
    )
    feed = tuple(vulnerability_intelligence)
    indicators, communications = tuple(indicators), tuple(communications)
    rules = tuple(suppressions)
    if any(not isinstance(x, Mapping) for x in feed) or len(feed) > MAX_ITEMS:
        raise ValueError("vulnerability intelligence must be a bounded sequence of objects")
    if any(not isinstance(x, ThreatIndicator) for x in indicators):
        raise ValueError("indicators must contain ThreatIndicator values")
    if any(not isinstance(x, CommunicationObservation) for x in communications):
        raise ValueError("communications must contain CommunicationObservation values")
    if any(not isinstance(x, SuppressionRule) for x in rules):
        raise ValueError("suppressions must contain SuppressionRule values")
    if len(rules) > 20_000:
        raise ValueError("suppression rule count exceeds limit")

    nodes = {node.id: node for node in graph.nodes}
    address_nodes: dict[str, list[NetworkNode]] = {}
    degree = {node.id: 0 for node in graph.nodes}
    for node in graph.nodes:
        for address in _address_values(node):
            address_nodes.setdefault(address, []).append(node)
    for edge in graph.edges:
        degree[edge.source] = degree.get(edge.source, 0) + 1
        degree[edge.target] = degree.get(edge.target, 0) + 1

    assets = []
    for node in graph.nodes:
        criticality, reasons = _node_criticality(node, degree.get(node.id, 0))
        addresses = sorted(_address_values(node))
        exposed_ports = sorted({port for address, port in reachable if address in addresses})
        external = any(ipaddress.ip_address(address).is_global for address in addresses)
        assets.append({"id": node.id, "label": node.label, "kind": node.kind,
                       "classification": node.classification, "confidence": node.confidence,
                       "addresses": addresses, "criticality": criticality,
                       "criticality_reasons": list(reasons),
                       "verified_reachable_ports": exposed_ports,
                       "externally_addressed": external,
                       "relationship_degree": degree.get(node.id, 0)})

    relationships = []
    for edge in graph.edges:
        relationships.append({"id": edge.id, "source": edge.source, "target": edge.target,
                              "relationship": edge.relationship, "classification": edge.classification,
                              "confidence": edge.confidence, "evidence": [x.to_dict() for x in edge.evidence],
                              "reachability": "topology_relationship_not_active_validation"})
    # Add only actual successful TCP connection observations as verified reachability.
    for address, port in sorted(reachable):
        hosts = address_nodes.get(address, [])
        service_nodes = [node for node in graph.nodes
                         if node.kind in {"service", "port"} and
                         node.attributes.get("port") == port and address in _address_values(node)]
        for host in hosts:
            for service in service_nodes:
                ident = stable_entity_id("verified_path", f"{address}:{port}:{host.id}:{service.id}")
                relationships.append({"id": ident, "source": host.id, "target": service.id,
                                      "relationship": "verified_tcp_reachability",
                                      "classification": "observed", "confidence": 1.0,
                                      "reachability": "verified_from_validation_runner",
                                      "evidence": [{"source": "active validation report",
                                                    "method": "successful TCP connection",
                                                    "address": address, "port": port}]})

    # Correlate explicitly supplied product/version intelligence with the
    # service banners from active validation. Port-only matches are excluded by
    # the existing phase-J matcher, and the output remains a suspected lead.
    if feed and services:
        from .phase_j import ProbeResult, correlate_vulnerability_intelligence
        probes = tuple(ProbeResult(
            str(row.get("target", row.get("address", ""))),
            str(row.get("address", "")), row.get("port", 0),
            str(row.get("state", "unknown")), str(row.get("service", "unknown")),
            str(row.get("fingerprint", "")), str(row.get("banner", "")),
            row.get("latency_ms"), row.get("tls", {}) if isinstance(row.get("tls"), Mapping) else {},
            row.get("error"), tuple(row.get("evidence", ())) if isinstance(row.get("evidence", ()), (list, tuple)) else (),
        ) for row in services)
        matched = correlate_vulnerability_intelligence(probes, feed)
        report_vulnerabilities.extend(matched)

    # Communication records are first-class observed relationships. Missing
    # endpoint nodes are represented as observed addresses, not inferred devices.
    known_asset_ids = {item["id"] for item in assets}
    for row in communications:
        endpoint_ids = []
        for address in (row.source, row.destination):
            candidates = [node for node in address_nodes.get(address, [])
                          if node.kind in {"host", "device", "gateway"}]
            ident = candidates[0].id if candidates else stable_entity_id("host", address)
            endpoint_ids.append(ident)
            if ident not in known_asset_ids:
                assets.append({"id": ident, "label": address, "kind": "host",
                               "classification": "observed", "confidence": .6,
                               "addresses": [address], "criticality": .3,
                               "criticality_reasons": ["Endpoint address observed in communication telemetry; device role is unknown."],
                               "verified_reachable_ports": [], "externally_addressed": ipaddress.ip_address(address).is_global,
                               "relationship_degree": 0})
                known_asset_ids.add(ident)
        source_id, target_id = endpoint_ids
        relationships.append({"id": stable_entity_id("observed_flow", f"{row.source}:{row.destination}:{row.protocol}:{row.destination_port}:{row.timestamp}"),
                              "source": source_id, "target": target_id,
                              "relationship": "observed_communication",
                              "classification": "observed", "confidence": .85,
                              "reachability": "observed_flow_not_active_validation",
                              "evidence": [{"source": "communication telemetry",
                                            "method": "flow observation", "timestamp": row.timestamp,
                                            "source_address": row.source, "destination_address": row.destination,
                                            "protocol": row.protocol, "destination_port": row.destination_port,
                                            "bytes_sent": row.bytes_sent}]})

    vulnerabilities = []
    # Vulnerability reports are accepted only when their exact endpoint/port was
    # independently observed open by the supplied active-validation report.
    for item in report_vulnerabilities:
        address = item.get("address")
        port = item.get("port")
        try:
            normalized_address = str(ipaddress.ip_address(str(address).split("%", 1)[0]))
        except ValueError:
            continue
        if (normalized_address, port) not in reachable:
            continue
        matched_nodes = address_nodes.get(normalized_address, [])
        asset_ids = sorted({node.id for node in matched_nodes
                            if node.kind in {"host", "device", "gateway", "service", "port"}})
        if not asset_ids:
            asset_ids = [stable_entity_id("host", normalized_address)]
        severity = str(item.get("severity", "unknown")).lower()
        if severity not in _SEVERITY:
            severity = "unknown"
        confidence_label = str(item.get("confidence", "suspected")).lower()
        confidence = {"confirmed": 1.0, "suspected": .65, "potential": .4}.get(confidence_label, .4)
        cvss = item.get("cvss_score")
        if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) and math.isfinite(float(cvss)) and 0 <= cvss <= 10:
            vulnerability_factor = float(cvss) / 10
        else:
            vulnerability_factor = _SEVERITY[severity]
        criticality = max((_node_criticality(nodes[x], degree.get(x, 0))[0]
                           for x in asset_ids if x in nodes), default=.3)
        reachability_factor = 1.0
        score = round(100 * (.40 * vulnerability_factor + .30 * reachability_factor +
                             .20 * criticality + .10 * confidence), 2)
        evidence = {"source": "active validation vulnerability correlation",
                    "method": "exact endpoint and port matched to successful TCP validation",
                    "address": normalized_address, "port": port,
                    "service_fingerprint": item.get("evidence", {}).get("service_fingerprint")
                    if isinstance(item.get("evidence"), Mapping) else None,
                    "vulnerability_source": item.get("evidence", {}).get("source")
                    if isinstance(item.get("evidence"), Mapping) else "imported intelligence",
                    "reachability": "verified"}
        vulnerabilities.append({"id": stable_entity_id("vulnerability_exposure",
                                  f"{item.get('cve', 'unreferenced')}:{normalized_address}:{port}"),
                                "code": "reachable_vulnerability_lead",
                                "cve": str(item.get("cve", "unreferenced")),
                                "severity": severity, "asset_ids": asset_ids,
                                "address": normalized_address, "port": port,
                                "classification": "suspected_version_correlation",
                                "confidence": confidence, "risk_score": score,
                                "risk_components": {"vulnerability_severity": round(vulnerability_factor, 4),
                                                    "verified_reachability": reachability_factor,
                                                    "asset_criticality": criticality,
                                                    "correlation_confidence": confidence},
                                "reasons": ["A successful TCP connection was recorded for this exact address and port.",
                                            f"Vulnerability source severity: {severity}.",
                                            "Version/banner correlation is not proof of vulnerable patch state or exploitability."],
                                "evidence": [evidence]})
    unique_vulnerabilities = {}
    for item in vulnerabilities:
        unique_vulnerabilities.setdefault(item["id"], item)
    vulnerabilities = list(unique_vulnerabilities.values())

    for item in feed:
        # External feeds without a matching active-validation vulnerability row
        # are retained as unverified intelligence, never promoted to exposure.
        cve = item.get("cve") or item.get("id")
        if not isinstance(cve, str) or not cve.strip():
            continue
        if any(x["cve"] == cve for x in vulnerabilities):
            continue
        vulnerabilities.append({"id": stable_entity_id("vulnerability_intel", cve),
                                "code": "unverified_vulnerability_intelligence",
                                "cve": cve, "severity": str(item.get("severity", "unknown")).lower(),
                                "asset_ids": [], "classification": "unverified_intelligence",
                                "confidence": 0.0, "risk_score": 0.0,
                                "risk_components": {"verified_reachability": 0.0},
                                "reasons": ["No exact open endpoint/port validation was supplied; this record is not an exposure finding."],
                                "evidence": [{"source": str(item.get("source", "imported feed"))[:200],
                                              "method": "unmatched vulnerability intelligence"}]})

    threat_report: ThreatReport = analyze_threats(
        graph, indicators=indicators, observations=communications,
        baseline=communication_baseline, previous_graph=previous_graph, now=now)
    drift = _configuration_drift(graph, previous_graph)
    findings = []
    for vulnerability in vulnerabilities:
        if vulnerability["risk_score"] <= 0:
            continue
        findings.append({"id": vulnerability["id"], "code": vulnerability["code"],
                         "title": f"Reachable vulnerability lead: {vulnerability['cve']}",
                         "severity": vulnerability["severity"], "asset_ids": vulnerability["asset_ids"],
                         "classification": vulnerability["classification"],
                         "confidence": vulnerability["confidence"], "risk_score": vulnerability["risk_score"],
                         "risk_components": dict(vulnerability["risk_components"]),
                         "reasons": list(vulnerability["reasons"]), "evidence": list(vulnerability["evidence"])})
    for finding in threat_report.findings:
        findings.append({"id": finding.id, "code": finding.code, "title": finding.title,
                         "severity": finding.severity, "asset_ids": list(finding.entities),
                         "classification": finding.classification, "confidence": finding.confidence,
                         "risk_score": finding.risk_score,
                         "risk_components": {"threat_engine_score": finding.risk_score},
                         "reasons": list(finding.reasons), "evidence": list(finding.evidence)})
    for change in drift:
        node = nodes[change["asset_id"]]
        criticality, why = _node_criticality(node, degree.get(node.id, 0))
        score = round(100 * (.45 * .65 + .35 * criticality + .20 * .5), 2)
        findings.append({"id": change["id"], "code": change["code"],
                         "title": f"Security configuration changed: {change['label']}",
                         "severity": "high" if score >= 65 else "medium",
                         "asset_ids": [node.id], "classification": "observed_change",
                         "confidence": 1.0, "risk_score": score,
                         "risk_components": {"configuration_change": .65, "asset_criticality": criticality,
                                             "change_context_uncertainty": .5},
                         "reasons": list(why) + ["A security-relevant attribute changed between supplied snapshots.",
                                                 "Drift is not automatically a policy violation."],
                         "evidence": list(change["evidence"])})
    findings.sort(key=lambda x: (-x["risk_score"], x["code"], x["id"]))
    risk_by_asset = {}
    for finding in findings:
        for asset_id in finding["asset_ids"]:
            risk_by_asset[asset_id] = max(risk_by_asset.get(asset_id, 0.0), finding["risk_score"])
    assets = [{**asset, "risk_score": round(risk_by_asset.get(asset["id"], 0.0), 2)}
              for asset in assets]
    suppressed, active = [], []
    for finding in findings:
        matched = next((rule for rule in rules if rule.matches(finding, current_time)), None)
        if matched:
            item = {**finding, "status": "suppressed", "suppression": matched.to_dict()}
            suppressed.append(item)
        else:
            active.append({**finding, "status": "open"})
    suppression_by_id = {item["id"]: item["suppression"] for item in suppressed}
    vulnerabilities = [{**item, "status": "suppressed" if item["id"] in suppression_by_id else "open",
                       **({"suppression": suppression_by_id[item["id"]]} if item["id"] in suppression_by_id else {})}
                      for item in vulnerabilities]
    suspicious_codes = {"new_communication_peer", "new_service_communication",
                        "new_dns_relationship", "external_communication",
                        "cross_segment_communication", "host_activity_surge",
                        "host_traffic_volume_surge", "potentially_compromised_infrastructure"}
    suspicious = tuple({"finding_id": f.id, "code": f.code, "entities": list(f.entities),
                        "classification": f.classification, "risk_score": f.risk_score,
                        "confidence": f.confidence, "reasons": list(f.reasons),
                        "evidence": list(f.evidence)}
                       for f in threat_report.findings if f.code in suspicious_codes)
    return SecurityIntelligenceReport(
        graph.snapshot_id, tuple(assets), tuple(relationships), tuple(active), tuple(suppressed),
        drift, tuple(vulnerabilities), suspicious, threat_report.to_dict(),
        {"formula": "0.40*vulnerability_severity + 0.30*verified_reachability + "
                    "0.20*asset_criticality + 0.10*correlation_confidence",
         "scale": "0-100", "threat_score_formula": "0.35*confidence + 0.25*anomaly + 0.20*exposure + 0.20*asset_importance",
         "threat_findings": "existing threat engine scores retained with their own reasons",
         "unknown_reachability": "never promoted to verified exposure",
         "criticality": "explicit asset metadata, role baseline and relationship centrality"},
        {"analysis_mode": "offline_correlation", "topology_snapshot_id": graph.snapshot_id,
         "previous_snapshot_id": previous_graph.snapshot_id if previous_graph else None,
         "validated_open_tcp_endpoints": len(reachable),
         "validation_supplied": validation is not None,
         "indicator_count": len(indicators), "communication_observation_count": len(communications),
         "suppression_rules_evaluated": len(rules),
         "interpretation": "Risk findings are evidence-backed leads, not proof of exploitability or compromise."})


def export_security_intelligence_report(report: SecurityIntelligenceReport, destination: str | Path) -> Path:
    if not isinstance(report, SecurityIntelligenceReport):
        raise ValueError("report must be a SecurityIntelligenceReport")
    target = Path(destination)
    if target.exists() or target.is_symlink():
        raise FileExistsError(str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    data = report.to_html()
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(data)
    return target


_HTML = r"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SpectraScan Security Intelligence</title><style>
:root{color-scheme:dark;font:15px/1.5 system-ui;background:#101820;color:#e8eef4}body{margin:0;padding:24px;max-width:1500px;margin-inline:auto}header{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}.card,section{background:#1b2935;border:1px solid #34495c;border-radius:10px;padding:16px}.metric{font-size:1.8rem;font-weight:700}.layout{display:grid;grid-template-columns:1.2fr 1fr;gap:16px}article{border-top:1px solid #34495c;padding:12px 0}.pill{border-radius:16px;background:#34495c;padding:2px 8px}small{color:#aab8c5}input,button{padding:9px;border-radius:7px;border:1px solid #52677e;background:#24384a;color:inherit}svg{width:100%;height:auto;min-height:260px;background:#121e29;border-radius:8px}.node{cursor:pointer;fill:#6ca9cf;stroke:#d6e4ee;stroke-width:1.5}.edge{stroke:#71879a;stroke-width:1.5}.risk{fill:#d28b68}@media(max-width:850px){.layout{grid-template-columns:1fr}body{padding:12px}}
</style><main><header><div><h1>Attack Surface &amp; Security Intelligence</h1><small id="snapshot"></small></div><button id="export">Export JSON</button></header><div class="grid" id="metrics"></div><div class="layout"><section><h2>Attack surface relationship graph</h2><svg id="graph" viewBox="0 0 900 440" role="img" aria-label="Asset relationship graph"></svg><small>Observed relationships and verified TCP reachability are distinguished from inferred relationships.</small></section><section><h2>Risk scoring model</h2><pre id="scoring"></pre><h2>Critical assets</h2><div id="assets"></div></section></div><section><h2>Security findings</h2><input id="filter" type="search" placeholder="Filter findings"><div id="findings"></div></section><div class="layout"><section><h2>Vulnerability exposure</h2><div id="vulns"></div></section><section><h2>Configuration drift</h2><div id="drift"></div></section></div><section><h2>Suspicious communications</h2><div id="communications"></div></section><section><h2>Analyst suppressions</h2><div id="suppressed"></div></section></main><script type="application/json" id="payload">__REPORT__</script><script>
"use strict";const d=JSON.parse(document.getElementById("payload").textContent),e=id=>document.getElementById(id),esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
e("snapshot").textContent="Snapshot "+d.snapshot_id;e("metrics").innerHTML=[["Assets",d.assets.length],["Relationships",d.relationships.length],["Open findings",d.findings.length],["Suppressed",d.suppressed_findings.length],["Verified endpoints",d.metadata.validated_open_tcp_endpoints],["Vulnerability leads",d.vulnerability_exposures.filter(x=>x.risk_score>0).length]].map(x=>'<div class="card"><small>'+x[0]+'</small><div class="metric">'+x[1]+'</div></div>').join("");
e("scoring").textContent=d.scoring.formula+"\n\n"+d.scoring.criticality+"\n\n"+d.scoring.unknown_reachability;
e("assets").innerHTML=d.assets.slice().sort((a,b)=>b.criticality-a.criticality).slice(0,20).map(a=>'<p><b>'+esc(a.label)+'</b> · '+a.kind+' · criticality '+a.criticality+'<br><small>'+esc(a.criticality_reasons.join("; "))+'</small></p>').join("");
const width=900,height=440,svg=e("graph"),ns=d.assets.slice(0,100),positions=new Map(ns.map((n,i)=>[n.id,{x:450+Math.cos(i*2*Math.PI/Math.max(1,ns.length))*Math.min(350,ns.length*13),y:220+Math.sin(i*2*Math.PI/Math.max(1,ns.length))*170}]));
let graph="";for(const r of d.relationships){const a=positions.get(r.source),b=positions.get(r.target);if(a&&b)graph+='<line class="edge" x1="'+a.x+'" y1="'+a.y+'" x2="'+b.x+'" y2="'+b.y+'" opacity="'+(r.classification==="observed"?1:.4)+'"><title>'+esc(r.relationship)+" · "+esc(r.classification)+'</title></line>'}
for(const n of ns){const p=positions.get(n.id);graph+='<circle class="node '+(n.risk_score>=70?"risk":"")+'" cx="'+p.x+'" cy="'+p.y+'" r="'+(7+n.criticality*7)+'"><title>'+esc(n.label)+" · "+esc(n.kind)+" · criticality "+n.criticality+'</title></circle><text x="'+(p.x+10)+'" y="'+(p.y+4)+'" fill="#e8eef4" font-size="11">'+esc(n.label.slice(0,22))+'</text>'}svg.innerHTML=graph;
function render(q=""){e("findings").innerHTML=d.findings.filter(f=>(f.title+" "+f.code+" "+f.reasons.join(" ")).toLowerCase().includes(q.toLowerCase())).map(f=>'<article><b>'+esc(f.title)+'</b> <span class="pill">'+esc(f.severity)+'</span><p>Risk '+f.risk_score+' / 100 · confidence '+f.confidence+' · '+esc(f.classification)+'</p><p>'+f.reasons.map(esc).join("<br>")+'</p><small>'+f.evidence.map(x=>esc(x.method||x.source||"evidence")).join(" · ")+'</small></article>').join("")||"<p>No active findings.</p>"}render();e("filter").oninput=x=>render(x.target.value);
e("vulns").innerHTML=d.vulnerability_exposures.map(v=>'<article><b>'+esc(v.cve)+'</b> · '+esc(v.severity)+' · '+esc(v.classification)+' · '+esc(v.status||"open")+'<p>Risk '+v.risk_score+' · '+esc(v.address||"No endpoint")+(v.port?":"+v.port:"")+'</p>'+v.reasons.map(esc).join("<br>")+'</article>').join("")||"<p>No vulnerability intelligence.</p>";
e("drift").innerHTML=d.drift.map(x=>'<article><b>'+esc(x.label)+'</b><pre>'+esc(JSON.stringify(x.changes,null,2))+'</pre></article>').join("")||"<p>No security-relevant configuration changes.</p>";
e("communications").innerHTML=d.suspicious_communications.map(x=>'<article><b>'+esc(x.code)+'</b> · '+esc(x.classification)+'<p>Risk '+x.risk_score+' · '+x.reasons.map(esc).join("; ")+'</p></article>').join("")||"<p>No suspicious communication leads.</p>";
e("suppressed").innerHTML=d.suppressed_findings.map(x=>'<article><b>'+esc(x.title)+'</b><p>'+esc(x.suppression.reason)+' · '+esc(x.suppression.ticket)+' · expires '+esc(x.suppression.expires_at)+'</p></article>').join("")||"<p>No findings suppressed.</p>";
e("export").onclick=()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:"application/json"})),a=document.createElement("a");a.href=u;a.download="spectrascan-security-intelligence.json";a.click();URL.revokeObjectURL(u)};
</script></main></html>"""


__all__ = ["SuppressionRule", "SecurityIntelligenceReport", "analyze_security_surface",
           "export_security_intelligence_report"]
