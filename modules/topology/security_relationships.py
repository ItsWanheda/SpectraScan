"""Evidence-qualified graph joining topology assets with security intelligence records.

All cross-domain edges require an explicit stable entity reference or an exact
normalized indicator match emitted by the threat-intelligence engine.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Iterable, Mapping, Optional

from .history import _graph
from .models import NetworkGraph, ObservationEvidence, stable_entity_id
from .threat import _node_values

SECURITY_GRAPH_SCHEMA = "spectrascan-security-relationship-graph"
SECURITY_GRAPH_VERSION = "1.0.0"
MAX_SECURITY_GRAPH_NODES = 50_000
MAX_SECURITY_GRAPH_EDGES = 100_000
MAX_SECURITY_GRAPH_ITEMS = 50_000

_IDENTITY_FIELDS = {
    "identity_id": "associated_with_identity",
    "principal_id": "associated_with_identity",
    "user_id": "associated_with_identity",
    "account_id": "associated_with_identity",
    "service_account_id": "associated_with_identity",
    "owner_id": "owned_by_identity",
    "managed_by_id": "managed_by_identity",
    "created_by_id": "created_by_identity",
}
_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}:[a-f0-9]{24}$")


def _payload(value: Any) -> Mapping[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "to_dict") and callable(value.to_dict):
        value = value.to_dict()
    if not isinstance(value, Mapping):
        raise ValueError("security_intelligence must be a report or mapping")
    result = dict(value)
    schema = result.get("schema")
    if schema is not None and schema != "spectrascan-security-intelligence/1.0":
        raise ValueError("security_intelligence schema is not supported")
    if len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")) > 16 * 1024 * 1024:
        raise ValueError("security intelligence input exceeds 16 MiB")
    return result


def _json_value(value: Any, name: str) -> Any:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise ValueError(f"{name} exceeds 64 KiB")
        return json.loads(encoded)
    except (TypeError, OverflowError) as exc:
        raise ValueError(f"{name} must contain finite JSON-compatible values") from exc


def _rows(payload: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    rows = payload.get(key, [])
    if not isinstance(rows, list) or len(rows) > MAX_SECURITY_GRAPH_ITEMS:
        raise ValueError(f"{key} must be an array of at most {MAX_SECURITY_GRAPH_ITEMS} records")
    if any(not isinstance(row, Mapping) for row in rows):
        raise ValueError(f"{key} entries must be objects")
    return rows


def _confidence(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if 0 <= number <= 1 else None


def _classification(value: Any, evidence_count: int = 0) -> str:
    normalized = str(value or "").strip().lower()
    if normalized in {"observed", "confirmed", "validated", "confirmed_indicator_match"} and evidence_count:
        return "observed"
    return "inferred"


def _evidence(
    raw: Any,
    *,
    fallback_source: str,
    fallback_method: str,
    fallback_details: Optional[Mapping[str, Any]] = None,
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    if isinstance(raw, (list, tuple)):
        for index, item in enumerate(raw[:32]):
            if not isinstance(item, Mapping):
                continue
            source = item.get("source") if isinstance(item.get("source"), str) and item.get("source") else fallback_source
            method = item.get("method") if isinstance(item.get("method"), str) and item.get("method") else fallback_method
            observed_at = item.get("observed_at", item.get("timestamp"))
            details = item.get("details") if isinstance(item.get("details"), Mapping) else {
                key: value for key, value in item.items() if key not in {"source", "method", "observed_at", "timestamp"}
            }
            try:
                evidence = ObservationEvidence(
                    str(source)[:120], str(method)[:120],
                    str(observed_at)[:80] if isinstance(observed_at, (str, int, float)) and not isinstance(observed_at, bool) else None,
                    dict(details),
                )
                result.append(evidence.to_dict())
            except (TypeError, ValueError):
                continue
    if not result:
        result.append(ObservationEvidence(
            fallback_source, fallback_method, None, dict(fallback_details or {})
        ).to_dict())
    return result


def _new_node(
    identifier: str,
    record_type: str,
    label: str,
    *,
    classification: str = "inferred",
    confidence: Any = None,
    attributes: Optional[Mapping[str, Any]] = None,
    evidence: Optional[list[dict[str, Any]]] = None,
    source_record_id: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "id": identifier,
        "record_type": record_type,
        "label": str(label)[:300] or identifier,
        "classification": classification if classification in {"observed", "inferred", "unidentified"} else "inferred",
        "confidence": _confidence(confidence),
        "attributes": _json_value(dict(attributes or {}), f"{record_type} attributes"),
        "evidence": list(evidence or []),
        "source_record_id": source_record_id,
    }


def build_security_relationship_graph(
    topology: NetworkGraph | Mapping[str, Any],
    *,
    security_intelligence: Any = None,
    identity_records: Iterable[Mapping[str, Any]] = (),
    max_nodes: int = MAX_SECURITY_GRAPH_NODES,
    max_edges: int = MAX_SECURITY_GRAPH_EDGES,
) -> dict[str, Any]:
    """Build a bounded multi-domain graph without heuristic cross-record joins.

    Cross-domain edges use explicit asset/entity ID references, explicit identity
    reference fields, or exact normalized indicator matches from the threat engine.
    """
    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or not 1 <= max_nodes <= MAX_SECURITY_GRAPH_NODES:
        raise ValueError(f"max_nodes must be between 1 and {MAX_SECURITY_GRAPH_NODES}")
    if isinstance(max_edges, bool) or not isinstance(max_edges, int) or not 1 <= max_edges <= MAX_SECURITY_GRAPH_EDGES:
        raise ValueError(f"max_edges must be between 1 and {MAX_SECURITY_GRAPH_EDGES}")
    graph = _graph(topology)
    report = _payload(security_intelligence)
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    unresolved: Counter[str] = Counter()

    def add_node(node: dict[str, Any]) -> None:
        identifier = node["id"]
        if identifier in nodes:
            existing = nodes[identifier]
            if existing["record_type"] != node["record_type"]:
                raise ValueError(f"security graph ID collision for {identifier!r}")
            if not existing["evidence"] and node["evidence"]:
                existing["evidence"] = node["evidence"]
            existing["attributes"].update(node["attributes"])
            if existing.get("source_record_id") is None:
                existing["source_record_id"] = node.get("source_record_id")
            return
        if len(nodes) >= max_nodes:
            raise ValueError(f"security relationship graph node limit reached ({max_nodes})")
        nodes[identifier] = node

    def add_edge(
        source: str,
        target: str,
        relationship: str,
        *,
        classification: str,
        confidence: Any,
        evidence: list[dict[str, Any]],
        attributes: Optional[Mapping[str, Any]] = None,
    ) -> None:
        if source not in nodes or target not in nodes or source == target:
            return
        key = (source, relationship, target)
        if key in edges:
            existing = edges[key]
            seen = {json.dumps(row, sort_keys=True, ensure_ascii=False) for row in existing["evidence"]}
            for row in evidence:
                token = json.dumps(row, sort_keys=True, ensure_ascii=False)
                if token not in seen and len(existing["evidence"]) < 32:
                    existing["evidence"].append(row)
                    seen.add(token)
            return
        if len(edges) >= max_edges:
            raise ValueError(f"security relationship graph edge limit reached ({max_edges})")
        edge_id = stable_entity_id("security_relationship", f"{source}|{relationship}|{target}")
        edges[key] = {
            "id": edge_id, "source": source, "target": target,
            "relationship": relationship,
            "classification": classification if classification in {"observed", "inferred"} else "inferred",
            "confidence": _confidence(confidence),
            "evidence": evidence[:32],
            "attributes": _json_value(dict(attributes or {}), "relationship attributes"),
        }

    # The base topology is the identity authority for assets and services.
    for item in graph.nodes:
        record_type = "service" if item.kind in {"service", "port"} else "asset"
        add_node(_new_node(
            item.id, record_type, item.label,
            classification=item.classification, confidence=item.confidence,
            attributes={"kind": item.kind, "identity": item.identity, **dict(item.attributes)},
            evidence=[e.to_dict() for e in item.evidence],
            source_record_id=item.id,
        ))
    for item in graph.edges:
        add_edge(item.source, item.target, item.relationship,
                 classification=item.classification, confidence=item.confidence,
                 evidence=[e.to_dict() for e in item.evidence],
                 attributes={"origin": "topology", **dict(item.attributes)})

    # Enrich asset rows from the report; they do not create new identity joins.
    for row in _rows(report, "assets"):
        identifier = row.get("id")
        if not isinstance(identifier, str) or not _ID_RE.fullmatch(identifier):
            unresolved["asset_records"] += 1
            continue
        if identifier not in nodes:
            kind = str(row.get("kind", "unknown"))
            record_type = "service" if kind in {"service", "port"} else "asset"
            evidence = _evidence(row.get("evidence"), fallback_source="security intelligence report",
                                 fallback_method="explicit asset record", fallback_details={"asset_id": identifier})
            add_node(_new_node(identifier, record_type, str(row.get("label") or identifier),
                               classification=_classification(row.get("classification"), len(row.get("evidence", [])) if isinstance(row.get("evidence"), list) else 0),
                               confidence=row.get("confidence"), attributes=dict(row), evidence=evidence,
                               source_record_id=identifier))
        elif isinstance(row.get("addresses"), list):
            nodes[identifier]["attributes"]["addresses"] = _json_value(row["addresses"], "asset addresses")

    # Preserve explicit cross-asset relationships from the security report.
    for row in _rows(report, "relationships"):
        source, target = row.get("source"), row.get("target")
        if not isinstance(source, str) or not isinstance(target, str) or source not in nodes or target not in nodes:
            unresolved["relationships"] += 1
            continue
        rel = str(row.get("relationship") or "security_relationship").strip()[:80] or "security_relationship"
        evidence = _evidence(row.get("evidence"), fallback_source="security intelligence report",
                             fallback_method="explicit relationship endpoint references",
                             fallback_details={"source": source, "target": target, "relationship": rel})
        add_edge(source, target, rel, classification=_classification(row.get("classification"), len(row.get("evidence", [])) if isinstance(row.get("evidence"), list) else 0),
                 confidence=row.get("confidence"), evidence=evidence,
                 attributes={"origin": "security_intelligence", **{k: v for k, v in row.items() if k not in {"id", "source", "target", "relationship", "classification", "confidence", "evidence"}}})

    # Explicit identity references embedded in topology attributes. Keep an
    # exact-value index so an identity record can reuse that same identity node.
    identity_ids_by_reference: dict[str, str] = {}
    for asset in graph.nodes:
        for field, relationship in _IDENTITY_FIELDS.items():
            value = asset.attributes.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                continue
            identity_reference = value.strip()
            identity_id = identity_ids_by_reference.get(identity_reference) or stable_entity_id("identity", f"{field}:{identity_reference}")
            identity_ids_by_reference.setdefault(identity_reference, identity_id)
            evidence = _evidence(
                [e.to_dict() for e in asset.evidence],
                fallback_source="topology snapshot",
                fallback_method="explicit identity reference attribute",
                fallback_details={"asset_id": asset.id, "attribute": field, "identity_reference": value.strip(), "snapshot_id": graph.snapshot_id},
            )
            evidence.append(ObservationEvidence(
                "topology snapshot", "explicit identity reference attribute", None,
                {"asset_id": asset.id, "attribute": field, "identity_reference": value.strip(), "snapshot_id": graph.snapshot_id}
            ).to_dict())
            classification = asset.classification if asset.classification in {"observed", "inferred"} else "inferred"
            add_node(_new_node(identity_id, "identity", str(asset.attributes.get(field.replace("_id", "_name")) or value.strip()),
                               classification=classification, confidence=asset.confidence,
                               attributes={"reference_field": field, "reference_value": value.strip()},
                               evidence=evidence))
            add_edge(asset.id, identity_id, relationship, classification=classification,
                     confidence=asset.confidence, evidence=evidence,
                     attributes={"reference_field": field, "reference_value": value.strip(), "origin": "explicit_identity_attribute"})

    # External identity records may link only by their explicit asset_ids list.
    if isinstance(identity_records, (str, bytes, Mapping, set, frozenset)):
        raise ValueError("identity_records must be an ordered iterable of objects")
    identity_rows: list[Mapping[str, Any]] = []
    try:
        for identity_row in identity_records:
            if len(identity_rows) >= MAX_SECURITY_GRAPH_ITEMS:
                raise ValueError("identity_records exceed the bounded item limit")
            if not isinstance(identity_row, Mapping):
                raise ValueError("identity_records entries must be objects")
            identity_rows.append(identity_row)
    except TypeError as exc:
        raise ValueError("identity_records must be an ordered iterable of objects") from exc
    for row in identity_rows:
        external_id = row.get("id", row.get("identity_id"))
        if not isinstance(external_id, str) or not external_id.strip() or len(external_id) > 512:
            unresolved["identity_records"] += 1
            continue
        identifier = identity_ids_by_reference.get(external_id.strip()) or stable_entity_id("identity", external_id.strip())
        identity_ids_by_reference.setdefault(external_id.strip(), identifier)
        evidence = _evidence(row.get("evidence"), fallback_source="identity record",
                             fallback_method="explicit identity record",
                             fallback_details={"identity_reference": external_id.strip()})
        add_node(_new_node(identifier, "identity", str(row.get("label") or row.get("name") or external_id),
                           classification=_classification(row.get("classification"), len(row.get("evidence", [])) if isinstance(row.get("evidence"), list) else 0),
                           confidence=row.get("confidence"), attributes={k: v for k, v in row.items() if k not in {"evidence", "asset_ids"}},
                           evidence=evidence, source_record_id=external_id.strip()))
        asset_ids = row.get("asset_ids", [])
        if not isinstance(asset_ids, list):
            unresolved["identity_references"] += 1
            continue
        for asset_id in asset_ids[:MAX_SECURITY_GRAPH_ITEMS]:
            if isinstance(asset_id, str) and asset_id in nodes and nodes[asset_id]["record_type"] in {"asset", "service"}:
                link_evidence = evidence + [ObservationEvidence(
                    "identity record", "explicit asset_ids identity correlation", None,
                    {"identity_record_id": external_id.strip(), "asset_id": asset_id}
                ).to_dict()]
                add_edge(asset_id, identifier, "associated_with_identity",
                         classification=_classification(row.get("classification"), len(row.get("evidence", [])) if isinstance(row.get("evidence"), list) else 0),
                         confidence=row.get("confidence"), evidence=link_evidence,
                         attributes={"origin": "explicit_identity_asset_ids"})
            else:
                unresolved["identity_references"] += 1

    def add_record_node(row: Mapping[str, Any], record_type: str, namespace: str, label: str) -> Optional[str]:
        source_id = row.get("id")
        identity = str(source_id) if isinstance(source_id, str) and source_id.strip() else json.dumps(dict(row), sort_keys=True, ensure_ascii=False, allow_nan=False)[:1000]
        identifier = stable_entity_id(namespace, identity)
        raw_evidence = row.get("evidence", [])
        evidence = _evidence(raw_evidence, fallback_source="security intelligence report",
                             fallback_method=f"explicit {record_type} record",
                             fallback_details={"source_record_id": source_id})
        classification = _classification(row.get("classification"), len(raw_evidence) if isinstance(raw_evidence, list) else 0)
        add_node(_new_node(identifier, record_type, str(row.get(label) or row.get("title") or source_id or identifier),
                           classification=classification, confidence=row.get("confidence"),
                           attributes={k: v for k, v in row.items() if k not in {"evidence", "asset_ids", "entities"}},
                           evidence=evidence, source_record_id=str(source_id) if source_id is not None else None))
        return identifier

    def attach_explicit_refs(record_id: str, refs: Any, relationship: str, row: Mapping[str, Any], reference_key: str) -> None:
        if not isinstance(refs, list):
            unresolved[reference_key] += 1
            return
        evidence = _evidence(row.get("evidence"), fallback_source="security intelligence report",
                             fallback_method=f"explicit {reference_key} reference",
                             fallback_details={"source_record_id": row.get("id"), "reference_field": reference_key})
        classification = _classification(row.get("classification"), len(row.get("evidence", [])) if isinstance(row.get("evidence"), list) else 0)
        for ref in refs[:MAX_SECURITY_GRAPH_ITEMS]:
            if isinstance(ref, str) and ref in nodes and nodes[ref]["record_type"] in {"asset", "service"}:
                link_evidence = evidence + [ObservationEvidence(
                    "security intelligence report", f"explicit {reference_key} relationship", None,
                    {"source_record_id": row.get("id"), "target_asset_id": ref, "reference_field": reference_key}
                ).to_dict()]
                add_edge(ref, record_id, relationship, classification=classification,
                         confidence=row.get("confidence"), evidence=link_evidence,
                         attributes={"origin": "explicit_record_reference", "reference_field": reference_key})
            else:
                unresolved[reference_key] += 1

    for row in _rows(report, "vulnerability_exposures"):
        identifier = add_record_node(row, "vulnerability", "security_vulnerability", "cve")
        if identifier:
            attach_explicit_refs(identifier, row.get("asset_ids", []), "has_vulnerability_lead", row, "asset_ids")

    for key, status in (("findings", "open"), ("suppressed_findings", "suppressed")):
        for row in _rows(report, key):
            record = dict(row)
            record.setdefault("status", status)
            identifier = add_record_node(record, "finding", "security_finding", "title")
            if identifier:
                refs = row.get("asset_ids", row.get("entities", []))
                attach_explicit_refs(identifier, refs, "has_security_finding", row, "asset_ids")

    threat = report.get("threat_report", {})
    if threat is None:
        threat = {}
    if not isinstance(threat, Mapping):
        raise ValueError("threat_report must be an object")
    for row in _rows(threat, "findings"):
        identifier = add_record_node(row, "finding", "threat_finding", "title")
        if identifier:
            attach_explicit_refs(identifier, row.get("entities", []), "has_threat_finding", row, "entities")

    indicator_matches = _rows(threat, "indicator_matches")
    for row in indicator_matches:
        indicator = row.get("indicator")
        entity_id = row.get("entity_id")
        if not isinstance(indicator, Mapping):
            unresolved["indicator_matches"] += 1
            continue
        kind, value = indicator.get("indicator_type"), indicator.get("value")
        if not isinstance(kind, str) or not isinstance(value, str) or not value:
            unresolved["indicator_matches"] += 1
            continue
        topology_node = next((item for item in graph.nodes if item.id == entity_id), None) if isinstance(entity_id, str) else None
        exact_match = (
            topology_node is not None
            and row.get("match_type") == "exact_normalized_value"
            and value in _node_values(topology_node, kind)
        )
        indicator_id = stable_entity_id("threat_indicator", f"{kind}:{value}")
        freshness = str(row.get("freshness") or "unknown")
        status = row.get("classification")
        current_confirmed = exact_match and freshness == "current" and status == "confirmed_indicator_match"
        if indicator_id not in nodes:
            evidence = _evidence(
                row.get("evidence", indicator.get("evidence", [])),
                fallback_source=str(indicator.get("source") or "threat intelligence"),
                fallback_method="indicator supplied by threat intelligence",
                fallback_details={"indicator_type": kind, "indicator_value": value,
                                  "claimed_match_type": row.get("match_type"),
                                  "exact_topology_value_verified": bool(exact_match)},
            )
            add_node(_new_node(
                indicator_id, "threat_indicator", f"{kind}:{value}",
                classification="observed" if current_confirmed else "inferred",
                confidence=row.get("confidence", indicator.get("confidence")),
                attributes={"indicator_type": kind, "value": value, "source": indicator.get("source"),
                            "freshness": freshness, "claimed_match_type": row.get("match_type"),
                            "exact_topology_value_verified": bool(exact_match)},
                evidence=evidence, source_record_id=f"{kind}:{value}",
            ))
        if exact_match and entity_id in nodes and nodes[entity_id]["record_type"] in {"asset", "service"}:
            classification = "observed" if current_confirmed else "inferred"
            evidence = _evidence(
                row.get("evidence", indicator.get("evidence", [])),
                fallback_source=str(indicator.get("source") or "threat intelligence"),
                fallback_method="indicator report correlation evidence",
                fallback_details={"entity_id": entity_id, "indicator_type": kind, "indicator_value": value,
                                  "freshness": freshness, "match_type": row.get("match_type")},
            )
            evidence.append(ObservationEvidence(
                "topology snapshot", "independent exact normalized indicator value verification", None,
                {"entity_id": entity_id, "indicator_type": kind, "indicator_value": value,
                 "freshness": freshness, "verified": True}
            ).to_dict())
            add_edge(entity_id, indicator_id, "matched_threat_indicator", classification=classification,
                     confidence=row.get("confidence", indicator.get("confidence")), evidence=evidence,
                     attributes={"freshness": freshness, "match_type": row.get("match_type"),
                                 "indicator_status": status, "exact_topology_value_verified": True})
        else:
            unresolved["indicator_entity_references"] += 1
            if topology_node is not None and row.get("match_type") == "exact_normalized_value":
                unresolved["indicator_value_mismatches"] += 1

    node_rows = sorted(nodes.values(), key=lambda item: (item["record_type"], item["label"].casefold(), item["id"]))
    edge_rows = sorted(edges.values(), key=lambda item: (item["relationship"], item["source"], item["target"]))
    node_counts = Counter(item["record_type"] for item in node_rows)
    edge_counts = Counter(item["relationship"] for item in edge_rows)
    edge_classes = Counter(item["classification"] for item in edge_rows)
    return {
        "schema": SECURITY_GRAPH_SCHEMA,
        "version": SECURITY_GRAPH_VERSION,
        "snapshot_id": graph.snapshot_id,
        "nodes": node_rows,
        "edges": edge_rows,
        "summary": {
            "node_count": len(node_rows),
            "edge_count": len(edge_rows),
            "node_types": dict(sorted(node_counts.items())),
            "relationship_types": dict(sorted(edge_counts.items())),
            "edge_classifications": dict(sorted(edge_classes.items())),
            "evidence_backed_edges": sum(bool(edge["evidence"]) for edge in edge_rows),
            "inferred_edges": edge_classes.get("inferred", 0),
            "unresolved_references": dict(sorted(unresolved.items())),
            "unsupported_edges_created": 0,
        },
        "semantics": {
            "correlation_keys": ["stable topology entity ID", "explicit asset_ids/entities", "explicit identity reference attributes", "exact normalized threat indicator match"],
            "name_or_label_matching": False,
            "ip_similarity_matching": False,
            "port_only_vulnerability_matching": False,
            "absence_means_deletion": False,
        },
    }
