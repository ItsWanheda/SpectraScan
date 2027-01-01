# attack-surface analysis — Network Investigation Intelligence

attack-surface analysis adds a deterministic, offline investigation layer over the topology data model topology model and Phases B–E discovery, intelligence, visualization, and history APIs. It does not initiate network traffic.

## Capabilities

- **F1 Attack paths:** caller-designated entry points and sensitive assets; bounded path enumeration; observed-only or observed-plus-inferred traversal; confidence, evidence, impact and priority scores; explicit trust-boundary crossings when segment metadata exists.
- **F2 Segmentation:** grouping by explicit `segment_id`, `subnet`, or `network` metadata; gateway identification; cross-segment relationship inventory; comparison against caller-supplied intended allowed segment pairs via `compare_segmentation`. Missing edges are not treated as proof of isolation. Unassigned nodes are not labelled isolated.
- **F3 Graph algorithms:** degree, normalized undirected Brandes betweenness, connected components, articulation points, bridges, and a transparent critical-node set. Betweenness uses deterministic source sampling above 256 nodes. Critical nodes are articulation points plus the top decile by betweenness/degree ordering.
- **F4 Risk correlation:** management-service exposure leads and management-to-sensitive-asset relationship paths; optional correlation of supplied intelligence findings. A port number alone is never reported as a confirmed vulnerability.
- **F5 Historical investigation:** historical comparison snapshot comparison plus new/removed attack paths and risk identifiers. Absence from a later snapshot is not interpreted as proof of remediation, offline status, or decommissioning.
- **F6 Workbench:** standalone HTML export with topology/path overview, critical-node and segmentation panels, risk evidence/reason panels, historical comparison data, node filtering, and JSON export.

## API

```python
from modules.topology import investigate, analyze_attack_paths, analyze_segmentation, analyze_graph
from modules.topology import correlate_risks, compare_investigations, compare_segmentation, export_workbench

report = investigate(graph, entry_points=[entry_node_id], sensitive_assets=[database_node_id], findings=phase_c_findings)
assessment = compare_segmentation(graph, intended_allowed_pairs=[("users", "core")])
print(assessment.to_dict())
print(report.to_json())
export_workbench(report, "investigation.html")
```

For historical comparison, call `compare_investigations(previous_graph, current_graph)`. Optional precomputed reports can be supplied to compare their attack-path and risk sets.

## Evidence and interpretation rules

1. Observed and inferred edges are never silently merged. A path is marked observed only when every relationship in it is observed.
2. Confidence is a ranking aid, not a probability of successful compromise.
3. Impact is a transparent target-asset heuristic based on explicit critical/sensitive metadata and asset kind.
4. Segment isolation is only reported for explicitly named segments with no cross-segment relationship in the supplied graph. It is not proof of network ACL isolation.
5. Management ports are investigation leads. Validate bind address, authentication, reachability, and intended administrative scope separately.
6. A missing node, edge, path, or risk in a later snapshot is a change in supplied evidence, not proof of remediation or decommissioning.

## Limits

Path enumeration inherits historical comparison bounds. Analysis rejects graphs above 50,000 nodes; JSON report output is capped at 16 MiB. The HTML workbench is self-contained and makes no network requests. It is an evidence review surface, not a live network console or a substitute for validating reachability.

## Validation

The dedicated `.github/workflows/phase-f.yml` workflow compiles topology modules and runs the independent attack-surface analysis suite on Python 3.10, 3.11, and 3.12 on Ubuntu and Windows, with Bandit on Ubuntu/Python 3.12.
