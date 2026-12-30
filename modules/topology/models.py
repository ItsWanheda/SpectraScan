"""Versioned, evidence-preserving network topology domain models."""
from __future__ import annotations
import hashlib, json, math, re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Tuple
TOPOLOGY_SCHEMA_NAME = "spectrascan-network-topology"
TOPOLOGY_SCHEMA_VERSION = "1.0.0"
_NODE_KINDS = {"network", "subnet", "host", "interface", "service", "port", "domain", "gateway", "device", "finding", "unknown"}
_NODE_CLASSIFICATIONS = {"observed", "inferred", "unidentified"}
_EDGE_CLASSIFICATIONS = {"observed", "inferred"}
_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}:[a-f0-9]{24}$")
def _required_text(value: Any, name: str, limit: int = 500) -> str:
    if not isinstance(value, str) or not value.strip(): raise ValueError(f"{name} must be a non-empty string")
    value = value.strip()
    if len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value): raise ValueError(f"{name} is too long or contains control characters")
    return value
def _json_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping): raise ValueError(f"{name} must be a mapping")
    try: decoded = json.loads(json.dumps(dict(value), sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (TypeError, ValueError, OverflowError) as exc: raise ValueError(f"{name} must contain finite JSON-compatible values") from exc
    if not isinstance(decoded, dict): raise ValueError(f"{name} must be an object")
    return decoded
def _confidence(value: Any) -> Optional[float]:
    if value is None: return None
    if isinstance(value, bool) or not isinstance(value, (int, float)): raise ValueError("confidence must be a number between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 1: raise ValueError("confidence must be a finite number between 0 and 1")
    return number
def stable_entity_id(kind: str, identity: str) -> str:
    """Return a stable opaque ID derived from a type and canonical identity."""
    kind = _required_text(kind, "kind", 32).lower(); identity = _required_text(identity, "identity", 2000)
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", kind): raise ValueError("kind must be a lowercase identifier")
    digest = hashlib.sha256(f"{kind}\0{identity.casefold()}".encode("utf-8")).hexdigest()[:24]
    return f"{kind}:{digest}"
@dataclass(frozen=True)
class ObservationEvidence:
    """Traceable observation supporting a node or relationship."""
    source: str
    method: str
    observed_at: Optional[str] = None
    details: Mapping[str, Any] = field(default_factory=dict)
    def __post_init__(self):
        object.__setattr__(self, "source", _required_text(self.source, "evidence source", 120)); object.__setattr__(self, "method", _required_text(self.method, "evidence method", 120))
        if self.observed_at is not None: object.__setattr__(self, "observed_at", _required_text(self.observed_at, "observed_at", 80))
        object.__setattr__(self, "details", _json_mapping(self.details, "evidence details"))
    def to_dict(self):
        result = {"source": self.source, "method": self.method, "details": dict(self.details)}
        if self.observed_at is not None: result["observed_at"] = self.observed_at
        return result
@dataclass(frozen=True)
class NetworkNode:
    """A discovered or explicitly inferred network entity."""
    id: str; kind: str; label: str
    classification: str = "observed"
    confidence: Optional[float] = None
    identity: Optional[str] = None
    evidence: Tuple[ObservationEvidence, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)
    def __post_init__(self):
        identifier = _required_text(self.id, "node id", 64)
        if not _ID_RE.fullmatch(identifier): raise ValueError("node id must use stable_entity_id() format")
        kind = _required_text(self.kind, "node kind", 32).lower()
        if kind not in _NODE_KINDS: raise ValueError(f"unsupported node kind: {kind}")
        classification = _required_text(self.classification, "classification", 24).lower()
        if classification not in _NODE_CLASSIFICATIONS: raise ValueError("invalid node classification")
        if not isinstance(self.evidence, (tuple, list)) or any(not isinstance(x, ObservationEvidence) for x in self.evidence): raise ValueError("node evidence must contain ObservationEvidence values")
        if classification == "observed" and not self.evidence: raise ValueError("observed nodes require at least one evidence record")
        object.__setattr__(self, "id", identifier); object.__setattr__(self, "kind", kind); object.__setattr__(self, "label", _required_text(self.label, "node label", 300))
        object.__setattr__(self, "classification", classification); object.__setattr__(self, "confidence", _confidence(self.confidence))
        if self.identity is not None: object.__setattr__(self, "identity", _required_text(self.identity, "node identity", 2000))
        object.__setattr__(self, "evidence", tuple(self.evidence)); object.__setattr__(self, "attributes", _json_mapping(self.attributes, "node attributes"))
    def to_dict(self):
        return {"id": self.id, "kind": self.kind, "label": self.label, "classification": self.classification, "confidence": self.confidence, "identity": self.identity, "evidence": [x.to_dict() for x in self.evidence], "attributes": dict(self.attributes)}
@dataclass(frozen=True)
class NetworkEdge:
    """A relationship between two known nodes, with explicit provenance."""
    id: str; source: str; target: str; relationship: str
    classification: str = "observed"
    confidence: Optional[float] = None
    evidence: Tuple[ObservationEvidence, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)
    def __post_init__(self):
        identifier = _required_text(self.id, "edge id", 64)
        if not _ID_RE.fullmatch(identifier): raise ValueError("edge id must use stable_entity_id() format")
        object.__setattr__(self, "id", identifier); object.__setattr__(self, "source", _required_text(self.source, "edge source", 64)); object.__setattr__(self, "target", _required_text(self.target, "edge target", 64))
        if self.source == self.target: raise ValueError("self-referencing edges are not supported")
        object.__setattr__(self, "relationship", _required_text(self.relationship, "relationship", 80).lower())
        classification = _required_text(self.classification, "classification", 24).lower()
        if classification not in _EDGE_CLASSIFICATIONS: raise ValueError("invalid edge classification")
        if not isinstance(self.evidence, (tuple, list)) or any(not isinstance(x, ObservationEvidence) for x in self.evidence): raise ValueError("edge evidence must contain ObservationEvidence values")
        if classification == "observed" and not self.evidence: raise ValueError("observed edges require at least one evidence record")
        object.__setattr__(self, "classification", classification); object.__setattr__(self, "confidence", _confidence(self.confidence)); object.__setattr__(self, "evidence", tuple(self.evidence)); object.__setattr__(self, "attributes", _json_mapping(self.attributes, "edge attributes"))
    def to_dict(self):
        return {"id": self.id, "source": self.source, "target": self.target, "relationship": self.relationship, "classification": self.classification, "confidence": self.confidence, "evidence": [x.to_dict() for x in self.evidence], "attributes": dict(self.attributes)}
@dataclass(frozen=True)
class NetworkGraph:
    """Validated topology snapshot with deterministic serialization."""
    snapshot_id: str
    nodes: Tuple[NetworkNode, ...] = ()
    edges: Tuple[NetworkEdge, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)
    def __post_init__(self):
        object.__setattr__(self, "snapshot_id", _required_text(self.snapshot_id, "snapshot_id", 128))
        if not isinstance(self.nodes, (tuple, list)) or any(not isinstance(x, NetworkNode) for x in self.nodes): raise ValueError("nodes must contain NetworkNode values")
        if not isinstance(self.edges, (tuple, list)) or any(not isinstance(x, NetworkEdge) for x in self.edges): raise ValueError("edges must contain NetworkEdge values")
        node_ids = [x.id for x in self.nodes]; edge_ids = [x.id for x in self.edges]
        if len(node_ids) != len(set(node_ids)): raise ValueError("node IDs must be unique")
        if len(edge_ids) != len(set(edge_ids)): raise ValueError("edge IDs must be unique")
        known = set(node_ids)
        for edge in self.edges:
            if edge.source not in known or edge.target not in known: raise ValueError(f"edge {edge.id} references an unknown node")
        object.__setattr__(self, "nodes", tuple(sorted(self.nodes, key=lambda x: x.id))); object.__setattr__(self, "edges", tuple(sorted(self.edges, key=lambda x: x.id)))
        object.__setattr__(self, "metadata", _json_mapping(self.metadata, "graph metadata"))
    def to_dict(self):
        return {"topology_schema": {"name": TOPOLOGY_SCHEMA_NAME, "version": TOPOLOGY_SCHEMA_VERSION}, "snapshot_id": self.snapshot_id, "nodes": [x.to_dict() for x in self.nodes], "edges": [x.to_dict() for x in self.edges], "metadata": dict(self.metadata)}
    def to_json(self, *, indent: Optional[int] = 2):
        """Serialize deterministically and reject non-finite numbers."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=False, allow_nan=False) + "\n"
