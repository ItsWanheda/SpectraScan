"""Phase F offline network investigation: attack paths, segmentation, graph analytics and risk correlation.

The engine never probes hosts. It analyses only supplied topology and intelligence evidence.
Observed connectivity and inferred relationships remain explicitly distinguishable.
"""
from __future__ import annotations

import html
import json
import math
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from .history import SnapshotDiff, compare_snapshots, find_paths
from .models import NetworkGraph, NetworkNode, NetworkEdge

MANAGEMENT_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC",
                    5985: "WinRM", 5986: "WinRM-TLS", 161: "SNMP",
                    2375: "Docker API", 2376: "Docker API TLS"}
SENSITIVE_KINDS = {"server", "database", "directory", "gateway", "device"}
MAX_ANALYSIS_NODES = 50000
MAX_REPORT_BYTES = 16 * 1024 * 1024


def _bounded_int(value: int, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in {low}..{high}")
    return value


def _adjacency(graph: NetworkGraph, *, include_inferred: bool = True):
    nodes = {n.id: n for n in graph.nodes}
    if len(nodes) > MAX_ANALYSIS_NODES:
        raise ValueError("graph exceeds analysis node limit")
    adj = {n: [] for n in nodes}
    reverse = {n: [] for n in nodes}
    for edge in graph.edges:
        if edge.classification == "inferred" and not include_inferred:
            continue
        adj[edge.source].append((edge.target, edge))
        reverse[edge.target].append((edge.source, edge))
        if edge.attributes.get("bidirectional") is True:
            adj[edge.target].append((edge.source, edge))
            reverse[edge.source].append((edge.target, edge))
    for values in adj.values():
        values.sort(key=lambda item: (item[0], item[1].id))
    for values in reverse.values():
        values.sort(key=lambda item: (item[0], item[1].id))
    return nodes, adj, reverse


@dataclass(frozen=True)
class AttackPath:
    source: str
    target: str
    nodes: tuple[str, ...]
    edges: tuple[str, ...]
    classification: str
    confidence: float
    evidence_score: float
    impact_score: float
    priority_score: float
    trust_boundary_crossings: tuple[Mapping[str, str], ...]

    def to_dict(self):
        return {"source": self.source, "target": self.target, "nodes": list(self.nodes),
                "edges": list(self.edges), "classification": self.classification,
                "confidence": self.confidence, "evidence_score": self.evidence_score,
                "impact_score": self.impact_score, "priority_score": self.priority_score,
                "trust_boundary_crossings": [dict(x) for x in self.trust_boundary_crossings]}


@dataclass(frozen=True)
class Segment:
    id: str
    members: tuple[str, ...]
    isolated: bool
    gateways: tuple[str, ...]
    cross_segment_edges: tuple[str, ...]

    def to_dict(self):
        return {"id": self.id, "members": list(self.members), "isolated": self.isolated,
                "gateways": list(self.gateways), "cross_segment_edges": list(self.cross_segment_edges)}


@dataclass(frozen=True)
class SegmentationAssessment:
    observed_cross_segment_edges: tuple[str, ...]
    unexpected_cross_segment_edges: tuple[str, ...]
    expected_but_unobserved_pairs: tuple[tuple[str, str], ...]
    intended_allowed_pairs: tuple[tuple[str, str], ...]

    def to_dict(self):
        return {"observed_cross_segment_edges": list(self.observed_cross_segment_edges),
                "unexpected_cross_segment_edges": list(self.unexpected_cross_segment_edges),
                "expected_but_unobserved_pairs": [list(x) for x in self.expected_but_unobserved_pairs],
                "intended_allowed_pairs": [list(x) for x in self.intended_allowed_pairs],
                "interpretation": "An expected pair absent from supplied observations is not proof that policy blocks it."}


@dataclass(frozen=True)
class GraphMetrics:
    degree: Mapping[str, int]
    betweenness: Mapping[str, float]
    articulation_points: tuple[str, ...]
    bridges: tuple[str, ...]
    components: tuple[tuple[str, ...], ...]
    critical_nodes: tuple[str, ...]

    def to_dict(self):
        return {"degree": dict(self.degree), "betweenness": dict(self.betweenness),
                "articulation_points": list(self.articulation_points), "bridges": list(self.bridges),
                "components": [list(x) for x in self.components], "critical_nodes": list(self.critical_nodes)}


@dataclass(frozen=True)
class RiskFinding:
    id: str
    code: str
    severity: str
    title: str
    description: str
    entities: tuple[str, ...]
    evidence: tuple[str, ...]
    confidence: float
    classification: str
    reasons: tuple[str, ...]

    def to_dict(self):
        return {"id": self.id, "code": self.code, "severity": self.severity, "title": self.title,
                "description": self.description, "entities": list(self.entities),
                "evidence": list(self.evidence), "confidence": self.confidence,
                "classification": self.classification, "reasons": list(self.reasons)}


@dataclass(frozen=True)
class InvestigationReport:
    snapshot_id: str
    attack_paths: tuple[AttackPath, ...]
    segments: tuple[Segment, ...]
    metrics: GraphMetrics
    risks: tuple[RiskFinding, ...]
    history: tuple[Mapping[str, Any], ...] = ()
    topology_nodes: tuple[Mapping[str, Any], ...] = ()
    topology_edges: tuple[Mapping[str, Any], ...] = ()
    segmentation_assessment: Optional[Mapping[str, Any]] = None

    def to_dict(self):
        return {"schema": {"name": "spectrascan-investigation", "version": "1.0.0"},
                "snapshot_id": self.snapshot_id, "attack_paths": [x.to_dict() for x in self.attack_paths],
                "segments": [x.to_dict() for x in self.segments], "graph_metrics": self.metrics.to_dict(),
                "risks": [x.to_dict() for x in self.risks], "history": [dict(x) for x in self.history],
                "topology_nodes": [dict(x) for x in self.topology_nodes],
                "topology_edges": [dict(x) for x in self.topology_edges],
                "segmentation_assessment": dict(self.segmentation_assessment) if self.segmentation_assessment else None}

    def to_json(self, *, indent: int = 2):
        payload = json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=False, allow_nan=False)
        if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("investigation report exceeds output size limit")
        return payload + "\n"

    def to_html(self):
        data = json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(data.encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("investigation report exceeds output size limit")
        safe = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        return _WORKBENCH.replace("__REPORT_DATA__", safe)


def analyze_graph(graph: NetworkGraph, *, include_inferred: bool = True) -> GraphMetrics:
    """Calculate degree, normalized Brandes betweenness, components, bridges and articulation points."""
    nodes = {n.id: n for n in graph.nodes}
    if len(nodes) > MAX_ANALYSIS_NODES:
        raise ValueError("graph exceeds analysis node limit")
    ids = sorted(nodes)
    undirected = {n: set() for n in ids}
    for edge in graph.edges:
        if edge.classification == "inferred" and not include_inferred:
            continue
        undirected[edge.source].add(edge.target)
        undirected[edge.target].add(edge.source)
    degree = {n: len(undirected[n]) for n in ids}
    centrality = {n: 0.0 for n in ids}
    # Brandes algorithm on an unweighted, undirected projection.
    # Exact Brandes is used for small graphs; larger graphs use a deterministic,
    # evenly spaced source sample to keep work bounded and reproducible.
    source_limit = 256
    sources = ids if len(ids) <= source_limit else [ids[(i * len(ids)) // source_limit] for i in range(source_limit)]
    for source in sources:
        stack, pred = [], {v: [] for v in ids}
        sigma, dist = {v: 0.0 for v in ids}, {v: -1 for v in ids}
        sigma[source], dist[source] = 1.0, 0
        queue = deque([source])
        while queue:
            v = queue.popleft()
            stack.append(v)
            for w in sorted(undirected[v]):
                if dist[w] < 0:
                    queue.append(w); dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]; pred[w].append(v)
        delta = {v: 0.0 for v in ids}
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w]:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != source:
                centrality[w] += delta[w]
    if len(ids) > 2:
        scale = (len(ids) / len(sources)) / ((len(ids) - 1) * (len(ids) - 2))
        centrality = {n: value * scale for n, value in centrality.items()}
    else:
        centrality = {n: 0.0 for n in ids}
    components, seen = [], set()
    for start in ids:
        if start in seen: continue
        group, queue = [], [start]; seen.add(start)
        while queue:
            cur = queue.pop(); group.append(cur)
            for nxt in sorted(undirected[cur]):
                if nxt not in seen: seen.add(nxt); queue.append(nxt)
        components.append(tuple(sorted(group)))
    # Tarjan low-link analysis.
    discovery, low, parent, articulation, bridges = {}, {}, {}, set(), set()
    clock = 0
    # Iterative Tarjan traversal avoids Python recursion limits on large topologies.
    for root in ids:
        if root in discovery:
            continue
        clock += 1
        discovery[root] = low[root] = clock
        children = {root: 0}
        frames = [(root, iter(sorted(undirected[root])))]
        while frames:
            vertex, neighbors = frames[-1]
            try:
                neighbor = next(neighbors)
            except StopIteration:
                frames.pop()
                if vertex in parent:
                    ancestor = parent[vertex]
                    low[ancestor] = min(low[ancestor], low[vertex])
                    if ancestor in parent and low[vertex] >= discovery[ancestor]:
                        articulation.add(ancestor)
                    if low[vertex] > discovery[ancestor]:
                        bridges.add(tuple(sorted((ancestor, vertex))))
                elif children.get(vertex, 0) > 1:
                    articulation.add(vertex)
                continue
            if neighbor not in discovery:
                parent[neighbor] = vertex
                children[vertex] = children.get(vertex, 0) + 1
                clock += 1
                discovery[neighbor] = low[neighbor] = clock
                children[neighbor] = 0
                frames.append((neighbor, iter(sorted(undirected[neighbor]))))
            elif parent.get(vertex) != neighbor:
                low[vertex] = min(low[vertex], discovery[neighbor])
    bridge_ids = []
    for left, right in sorted(bridges):
        matches = [e.id for e in graph.edges if {e.source, e.target} == {left, right}
                   and (include_inferred or e.classification == "observed")]
        # Parallel relationships mean no individual edge is a graph bridge.
        if len(matches) == 1:
            bridge_ids.append(matches[0])
    # Criticality is transparent: articulation membership or top-decile betweenness/degree.
    ranked = sorted(ids, key=lambda n: (-centrality[n], -degree[n], n))
    cutoff = max(1, math.ceil(len(ids) * 0.1)) if ids else 0
    critical = set(articulation)
    critical.update(ranked[:cutoff])
    return GraphMetrics(degree, centrality, tuple(sorted(articulation)), tuple(sorted(bridge_ids)),
                        tuple(sorted(components)), tuple(sorted(critical)))


def compare_segmentation(graph: NetworkGraph, intended_allowed_pairs: Iterable[tuple[str, str]],
                        *, include_inferred: bool = False) -> SegmentationAssessment:
    """Compare observed cross-segment relationships with caller-supplied allowed segment pairs."""
    segment_by_node = {}
    known_segments = set()
    for node in graph.nodes:
        value = node.attributes.get("segment_id") or node.attributes.get("subnet") or node.attributes.get("network")
        if isinstance(value, str) and value.strip():
            segment_by_node[node.id] = value.strip()
            known_segments.add(value.strip())
    allowed = set()
    for pair in intended_allowed_pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2 or any(not isinstance(x, str) or not x.strip() for x in pair):
            raise ValueError("intended segment pairs must contain two non-empty segment IDs")
        left, right = sorted((pair[0].strip(), pair[1].strip()))
        if left == right or left not in known_segments or right not in known_segments:
            raise ValueError("intended segment pairs must reference two distinct known segments")
        allowed.add((left, right))
    observed = set()
    observed_edge_ids = []
    for edge in graph.edges:
        if edge.classification == "inferred" and not include_inferred:
            continue
        left, right = segment_by_node.get(edge.source), segment_by_node.get(edge.target)
        if left is None or right is None or left == right:
            continue
        observed.add(tuple(sorted((left, right))))
        observed_edge_ids.append(edge.id)
    unexpected_pairs = observed - allowed
    unexpected_edges = tuple(sorted(edge.id for edge in graph.edges
        if edge.id in observed_edge_ids and tuple(sorted((segment_by_node.get(edge.source, ""),
                                                          segment_by_node.get(edge.target, "")))) in unexpected_pairs))
    return SegmentationAssessment(tuple(sorted(observed_edge_ids)), unexpected_edges,
                                  tuple(sorted(allowed - observed)), tuple(sorted(allowed)))


def analyze_segmentation(graph: NetworkGraph, *, include_inferred: bool = True) -> tuple[Segment, ...]:
    """Group nodes by explicit segment metadata; never infer subnet isolation from missing edges."""
    nodes, adj, _ = _adjacency(graph, include_inferred=include_inferred)
    groups = defaultdict(list)
    for node in nodes.values():
        segment = node.attributes.get("segment_id") or node.attributes.get("subnet") or node.attributes.get("network")
        if isinstance(segment, str) and segment.strip():
            key = segment.strip()
        else:
            key = "unassigned:" + node.id
        groups[key].append(node.id)
    owner = {node: key for key, members in groups.items() for node in members}
    cross = defaultdict(list)
    for edge in graph.edges:
        if edge.classification == "inferred" and not include_inferred: continue
        a, b = owner[edge.source], owner[edge.target]
        if a != b:
            cross[a].append(edge.id); cross[b].append(edge.id)
    result = []
    for key in sorted(groups):
        members = tuple(sorted(groups[key]))
        gateways = tuple(n for n in members if nodes[n].kind == "gateway" or nodes[n].attributes.get("role") == "gateway")
        # A segment is isolated only when explicitly represented and has no observed/included cross-boundary edge.
        isolated = key.startswith("unassigned:") is False and not cross[key]
        result.append(Segment(key, members, isolated, gateways, tuple(sorted(set(cross[key])))))
    return tuple(result)


def _node_confidence(node: NetworkNode) -> float:
    return float(node.confidence if node.confidence is not None else (1.0 if node.classification == "observed" else 0.5))


def _management_ports(node: NetworkNode) -> list[int]:
    # Phase C models services as first-class service nodes; Phase B host
    # observations may instead carry a list of open ports on the host node.
    ports = node.attributes.get("open_ports", node.attributes.get("ports", []))
    result = []
    if isinstance(node.attributes.get("port"), int):
        ports = list(ports) if isinstance(ports, (list, tuple)) else []
        ports.append(node.attributes["port"])
    if not isinstance(ports, (list, tuple)): return []
    for item in ports:
        port = item.get("port") if isinstance(item, Mapping) else item
        if isinstance(port, int) and not isinstance(port, bool) and port in MANAGEMENT_PORTS:
            result.append(port)
    return sorted(set(result))


def _is_sensitive(node: NetworkNode) -> bool:
    return (node.kind in SENSITIVE_KINDS or node.attributes.get("sensitive") is True
            or (node.kind == "service" and node.attributes.get("category") in {"database", "directory"}))


def _risk_id(code: str, entities: Iterable[str]) -> str:
    import hashlib
    digest = hashlib.sha256((code + "\0" + "\0".join(sorted(entities))).encode()).hexdigest()[:24]
    return "risk:" + digest


def correlate_risks(graph: NetworkGraph, *, findings: Iterable[Any] = ()) -> tuple[RiskFinding, ...]:
    """Correlate concrete management exposure, sensitive assets and weakly supported paths."""
    nodes, adj, _ = _adjacency(graph)
    risks = []
    for node in nodes.values():
        ports = _management_ports(node)
        if not ports: continue
        evidence_ids = tuple(e.source + ":" + e.method for e in node.evidence)
        # An open management port is an exposure lead, not a vulnerability verdict.
        risks.append(RiskFinding(_risk_id("management_service_exposure", [node.id]),
            "management_service_exposure", "medium", "Management service observed",
            "A management-oriented service is recorded on this asset. Validate bind address, authentication, reachability and intended administrative scope.",
            (node.id,), evidence_ids, _node_confidence(node), node.classification,
            tuple(f"{MANAGEMENT_PORTS[p]} (port {p}) is listed in supplied node attributes" for p in ports) +
            ("Port presence alone does not establish a vulnerability or external exposure.",)))
    # Correlate an exposed management service with a sensitive target reachable through supplied edges.
    management_sources = [key for key, value in nodes.items() if _management_ports(value)]
    sensitive_targets = [key for key, value in nodes.items() if _is_sensitive(value)]
    if len(management_sources) * len(sensitive_targets) > 256:
        raise ValueError("management-to-sensitive correlation exceeds the 256-pair analysis budget")
    for source in sorted(management_sources):
        if not _management_ports(nodes[source]): continue
        paths_seen = set()
        for target in sorted(sensitive_targets):
            if source == target: continue
            paths = find_paths(graph, source, target, max_hops=8, max_paths=1, max_expansions=5000)
            if not paths: continue
            path = paths[0]
            key = (source, target)
            if key in paths_seen: continue
            paths_seen.add(key)
            classifications = [next(e.classification for e in graph.edges if e.id == eid) for eid in path.edges]
            cls = "observed" if all(x == "observed" for x in classifications) else "inferred"
            confidence = path.confidence * _node_confidence(nodes[source]) * _node_confidence(nodes[target])
            risks.append(RiskFinding(_risk_id("management_to_sensitive_asset_path", [source, target]),
                "management_to_sensitive_asset_path", "high" if cls == "observed" else "medium",
                "Management-to-sensitive-asset relationship path",
                "A supplied topology path links an asset with a management service to a sensitive or infrastructure-classified asset. This is a relationship lead, not proof of an exploitable route.",
                (source, target), tuple(e.source + ":" + e.method for e in nodes[source].evidence),
                confidence, cls, (f"Path contains {len(path.edges)} relationship(s).",
                "Observed-only" if cls == "observed" else "At least one relationship is inferred; validate before treating the path as reachable.")))
    for finding in findings:
        if hasattr(finding, "to_dict"):
            finding = finding.to_dict()
        if not isinstance(finding, Mapping): continue
        entities = tuple(sorted(x for x in finding.get("entities", []) if isinstance(x, str) and x in nodes))
        if not entities: continue
        confidence = finding.get("confidence", 0.5)
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1: continue
        severity = str(finding.get("severity", "informational")).lower()
        if severity not in {"critical", "high", "medium", "low", "informational"}:
            severity = "informational"
        evidence_items = finding.get("evidence", [])
        evidence_refs = tuple(
            (str(item.get("source", "evidence")) + ":" + str(item.get("method", "unknown")))
            if isinstance(item, Mapping) else str(item)
            for item in evidence_items if isinstance(item, (Mapping, str))
        ) if isinstance(evidence_items, (list, tuple)) else ()
        risks.append(RiskFinding(_risk_id(str(finding.get("code", "external_finding")), entities),
            str(finding.get("code", "external_finding")), severity,
            str(finding.get("title", "Correlated intelligence finding")),
            str(finding.get("description", "Finding correlated with known topology entities.")),
            entities, evidence_refs,
            float(confidence), str(finding.get("classification", "inferred")),
            ("Correlated from supplied intelligence finding.",)))
    return tuple(sorted(risks, key=lambda r: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(r.severity, 4), -r.confidence, r.id)))


def analyze_attack_paths(graph: NetworkGraph, entry_points: Iterable[str], sensitive_assets: Iterable[str],
                         *, max_hops: int = 12, max_paths_per_pair: int = 3,
                         include_inferred: bool = True) -> tuple[AttackPath, ...]:
    """Rank evidence-labelled paths between caller-designated entry points and assets."""
    _bounded_int(max_hops, "max_hops", 1, 128)
    _bounded_int(max_paths_per_pair, "max_paths_per_pair", 1, 20)
    nodes, _, _ = _adjacency(graph, include_inferred=include_inferred)
    entries, targets = sorted(set(entry_points)), sorted(set(sensitive_assets))
    if any(x not in nodes for x in entries + targets): raise ValueError("all entry points and sensitive assets must exist in graph")
    if len(entries) * len(targets) > 256:
        raise ValueError("entry-point/asset pair count exceeds the 256-pair analysis budget")
    result = []
    for source in entries:
        for target in targets:
            if source == target: continue
            paths = find_paths(graph, source, target, max_hops=max_hops, max_paths=max_paths_per_pair,
                               max_expansions=5000,
                               classifications=("observed", "inferred") if include_inferred else ("observed",))
            for path in paths:
                edge_map = {e.id: e for e in graph.edges}
                edges = [edge_map[x] for x in path.edges]
                cls = "observed" if all(e.classification == "observed" for e in edges) else "inferred"
                confidences = [_node_confidence(nodes[x]) for x in path.nodes]
                confidence = path.confidence * math.prod(confidences) ** (1 / len(confidences))
                evidence_score = sum(1.0 if e.evidence else 0.0 for e in edges) / len(edges)
                impact = 1.0 if nodes[target].attributes.get("critical") or nodes[target].attributes.get("sensitive") else (0.85 if _is_sensitive(nodes[target]) else 0.55)
                crossings = []
                for left, right in zip(path.nodes, path.nodes[1:]):
                    a = nodes[left].attributes.get("segment_id") or nodes[left].attributes.get("subnet")
                    b = nodes[right].attributes.get("segment_id") or nodes[right].attributes.get("subnet")
                    if a and b and a != b: crossings.append({"from": str(a), "to": str(b)})
                priority = confidence * (0.5 + 0.5 * evidence_score) * impact
                result.append(AttackPath(source, target, path.nodes, path.edges, cls, confidence,
                                         evidence_score, impact, priority, tuple(crossings)))
    return tuple(sorted(result, key=lambda p: (-p.priority_score, -p.confidence, len(p.edges), p.nodes)))


def investigate(graph: NetworkGraph, *, entry_points: Iterable[str] = (),
                sensitive_assets: Iterable[str] = (), findings: Iterable[Any] = (),
                history: Iterable[Mapping[str, Any]] = (),
                intended_allowed_pairs: Optional[Iterable[tuple[str, str]]] = None) -> InvestigationReport:
    assessment = (compare_segmentation(graph, intended_allowed_pairs).to_dict()
                  if intended_allowed_pairs is not None else None)
    return InvestigationReport(graph.snapshot_id,
        analyze_attack_paths(graph, entry_points, sensitive_assets),
        analyze_segmentation(graph), analyze_graph(graph),
        correlate_risks(graph, findings=findings), tuple(dict(x) for x in history),
        tuple(n.to_dict() for n in graph.nodes), tuple(e.to_dict() for e in graph.edges), assessment)


def compare_investigations(baseline: NetworkGraph, current: NetworkGraph,
                           baseline_report: Optional[InvestigationReport] = None,
                           current_report: Optional[InvestigationReport] = None) -> Mapping[str, Any]:
    """Compare exposure-relevant changes and critical-path shifts between snapshots."""
    diff = compare_snapshots(baseline, current)
    old = baseline_report or investigate(baseline)
    new = current_report or investigate(current)
    old_paths = {(p.source, p.target, p.nodes): p for p in old.attack_paths}
    new_paths = {(p.source, p.target, p.nodes): p for p in new.attack_paths}
    old_risks = {r.id for r in old.risks}; new_risks = {r.id for r in new.risks}
    return {"snapshot_diff": diff.to_dict(),
            "new_attack_paths": [p.to_dict() for k, p in sorted(new_paths.items()) if k not in old_paths],
            "removed_attack_paths": [p.to_dict() for k, p in sorted(old_paths.items()) if k not in new_paths],
            "new_risks": sorted(new_risks - old_risks),
            "recurring_risks": sorted(new_risks & old_risks),
            "no_longer_correlated_risks": sorted(old_risks - new_risks),
            "interpretation": "A removed path or risk means it is absent from the current supplied evidence; it does not prove a control was fixed or an asset was decommissioned."}


def export_workbench(report: InvestigationReport, destination: str | Path, *, overwrite: bool = False) -> Path:
    """Atomically publish a standalone interactive HTML investigation workbench."""
    path = Path(destination)
    if path.suffix.lower() != ".html": raise ValueError("workbench destination must use .html")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = report.to_html().encode("utf-8")
    if len(payload) > MAX_REPORT_BYTES * 2: raise ValueError("workbench exceeds output size limit")
    if path.exists() and not overwrite: raise FileExistsError(path)
    import os, tempfile
    fd, temporary = tempfile.mkstemp(prefix=".spectrascan-workbench-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload); stream.flush(); os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            # Hard-link publication is atomic and refuses to replace an existing destination.
            os.link(temporary, path)
            os.unlink(temporary)
    finally:
        try: os.unlink(temporary)
        except FileNotFoundError: pass
    return path


_WORKBENCH = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SpectraScan Investigation Workbench</title>
<style>
:root{color-scheme:dark;font:15px/1.5 system-ui,sans-serif;background:#10151d;color:#e8edf5}body{margin:0}header{padding:22px 4vw;background:#182231;border-bottom:1px solid #344256}h1{margin:0;font-size:1.55rem}header p{margin:5px 0;color:#aab8ca}.layout{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(300px,.8fr);gap:16px;padding:18px 4vw}.panel{background:#182231;border:1px solid #344256;border-radius:12px;padding:16px;min-width:0}h2{font-size:1.1rem;margin:0 0 12px}.stats{display:flex;gap:8px;flex-wrap:wrap}.stat{background:#222f40;padding:10px 14px;border-radius:8px}.stat b{display:block;font-size:1.4rem}.path{border-left:3px solid #d6aa54;padding:8px 12px;margin:9px 0;background:#202c3b}.inferred{border-left-color:#8b9bb1;border-left-style:dashed}.muted{color:#aab8ca}.risk{padding:10px;border-bottom:1px solid #344256}.high{color:#ff9a83}.medium{color:#f2ca78}button,input{font:inherit;background:#243348;color:#fff;border:1px solid #50647e;border-radius:7px;padding:7px}button{cursor:pointer}button:focus,input:focus{outline:2px solid #e1b45f}svg{width:100%;height:440px;background:#111923;border-radius:8px}circle{cursor:pointer;stroke:#e6edf7;stroke-width:1.5}line{stroke:#77879a;stroke-width:1.6}line.inferred{stroke-dasharray:6 5}text{fill:#eaf0f7;font-size:11px;pointer-events:none}.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}@media(max-width:850px){.layout{grid-template-columns:1fr}svg{height:360px}}
</style></head><body><header><h1>SpectraScan — Investigation Workbench</h1><p>Offline evidence analysis · Snapshot <span id="snapshot"></span></p></header><main class="layout"><section class="panel"><h2>Topology & path intelligence</h2><div class="toolbar"><input id="filter" placeholder="Filter node labels" aria-label="Filter node labels"><button id="reset">Reset view</button><button id="download">Export investigation JSON</button></div><svg id="map" role="img" aria-label="Interactive topology graph"></svg><div id="selected" class="muted" aria-live="polite">Select a node to inspect its evidence context.</div><h2 style="margin-top:18px">Attack paths</h2><div id="paths"></div></section><aside><section class="panel"><h2>Investigation overview</h2><div id="stats" class="stats"></div></section><section class="panel" style="margin-top:16px"><h2>Critical nodes & segmentation</h2><div id="segments"></div></section><section class="panel" style="margin-top:16px"><h2>Correlated risks</h2><div id="risks"></div></section><section class="panel" style="margin-top:16px"><h2>Historical changes</h2><div id="history" class="muted"></div></section></aside></main>
<script>
const report=__REPORT_DATA__;const $=id=>document.getElementById(id);const esc=v=>String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));$('snapshot').textContent=report.snapshot_id;
const nodes=report.topology_nodes||[];const nodeMap=Object.fromEntries(nodes.map(n=>[n.id,n]));const allIds=nodes.map(n=>n.id).sort();const segmentOf={};const palette=['#438ab8','#9b78c7','#4caa91','#c18b53','#6f9cba','#b56b7a'];const segmentColors={};report.segments.forEach((s,i)=>{segmentColors[s.id]=palette[i%palette.length];s.members.forEach(id=>segmentOf[id]=s.id)});
$('stats').innerHTML=[['Paths',report.attack_paths.length],['Segments',report.segments.length],['Critical nodes',report.graph_metrics.critical_nodes.length],['Risks',report.risks.length]].map(x=>'<div class="stat"><b>'+x[1]+'</b>'+x[0]+'</div>').join('');
$('paths').innerHTML=report.attack_paths.map(p=>'<div class="path '+(p.classification==='inferred'?'inferred':'')+'"><b>'+p.classification.toUpperCase()+'</b> · '+p.nodes.length+' nodes · confidence '+p.confidence.toFixed(2)+' · priority '+p.priority_score.toFixed(2)+'<div>'+p.nodes.map(x=>esc(x.slice(0,18))).join(' → ')+'</div></div>').join('')||'<p class="muted">No paths were supplied or identified.</p>';
$('segments').innerHTML=report.segments.map(s=>'<div class="risk"><b>'+esc(s.id)+'</b><div>'+s.members.length+' members · '+(s.isolated?'No cross-segment relationships in supplied evidence':'Cross-segment or unassigned')+'</div><small>'+s.gateways.length+' gateway(s) · '+s.cross_segment_edges.length+' boundary relationship(s)</small></div>').join('')+(report.segmentation_assessment?'<div class="risk"><b>Intended-policy comparison</b><div>'+report.segmentation_assessment.unexpected_cross_segment_edges.length+' unexpected observed relationship(s)</div><div>'+report.segmentation_assessment.expected_but_unobserved_pairs.length+' intended pair(s) absent from observations</div><small>Absence is not proof of an enforced block.</small></div>':'');
$('risks').innerHTML=report.risks.map(r=>'<div class="risk"><b class="'+esc(r.severity)+'">'+esc(r.severity.toUpperCase())+' · '+esc(r.title)+'</b><div>'+esc(r.description)+'</div><small>'+esc(r.classification)+' · confidence '+r.confidence.toFixed(2)+'</small><ul>'+r.reasons.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></div>').join('')||'<p class="muted">No correlated risks.</p>';
$('history').textContent=report.history.length?JSON.stringify(report.history,null,2):'No historical comparison supplied.';
const svg=$('map'),ns='http://www.w3.org/2000/svg';let selected=null;
function el(tag,attrs){const e=document.createElementNS(ns,tag);Object.entries(attrs).forEach(([k,v])=>e.setAttribute(k,v));return e}
function draw(){svg.innerHTML='';const ids=allIds.filter(id=>{const f=$('filter').value.toLowerCase();return !f||id.toLowerCase().includes(f)});const pos={};ids.forEach((id,i)=>{const a=2*Math.PI*i/Math.max(1,ids.length);pos[id]=[300+220*Math.cos(a),210+160*Math.sin(a)]});
(report.topology_edges||[]).forEach(edge=>{const a=pos[edge.source],b=pos[edge.target];if(a&&b){const l=el('line',{x1:a[0],y1:a[1],x2:b[0],y2:b[1],class:edge.classification==='inferred'?'inferred':''});svg.append(l)}});
ids.forEach(id=>{const [x,y]=pos[id],critical=report.graph_metrics.critical_nodes.includes(id),c=el('circle',{cx:x,cy:y,r:critical?10:7,fill:critical?'#d6aa54':(segmentOf[id]?segmentColors[segmentOf[id]]:'#77879a')});c.addEventListener('click',()=>{const n=nodeMap[id]||{};$('selected').textContent='Node '+(n.label||id)+' · '+(n.kind||'unknown')+' · '+(n.classification||'unknown')+' · confidence '+(n.confidence??'n/a')+' · degree '+(report.graph_metrics.degree[id]||0)+' · betweenness '+(report.graph_metrics.betweenness[id]||0).toFixed(3)+' · evidence '+JSON.stringify(n.evidence||[]);selected=id});svg.append(c);const t=el('text',{x:x+12,y:y+4});t.textContent=id.slice(0,19);svg.append(t)})}
$('filter').addEventListener('input',draw);$('reset').addEventListener('click',()=>{$('filter').value='';draw()});$('download').addEventListener('click',()=>{const blob=new Blob([JSON.stringify(report,null,2)],{type:'application/json'}),a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='spectrascan-investigation-'+report.snapshot_id+'.json';a.click();URL.revokeObjectURL(a.href)});draw();
</script></body></html>'''
