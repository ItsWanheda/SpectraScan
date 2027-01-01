# historical comparison — Historical topology and graph investigation

historical comparison adds offline snapshot history and graph analysis on top of the topology data model topology schema. It does not initiate network traffic.

## Snapshot comparison

`compare_snapshots(baseline, current)` compares stable node and edge IDs and reports:
- Added and removed nodes.
- Material changes to shared nodes: kind, label, classification, confidence, identity and attributes.
- Added and removed relationships.
- A count summary suitable for timeline/report integrations.

A removed entity means only that it was not present in the later input. It is not proof that the device is offline, decommissioned, or unreachable. Evidence changes are intentionally not treated as entity changes in this initial comparison contract; provenance remains available on each original snapshot.

## Graph path analysis

`find_paths(graph, source, target, ...)` returns deterministic, lowest-cost simple paths. Options:
- `max_hops` and `max_paths` are bounded.
- `directed=True` respects edge direction; the default treats relationships as traversable in either direction.
- Filter by relationship names and observed/inferred edge classification.
- Edge cost is inverse confidence, with a conservative floor; missing confidence receives neutral cost.
- Returned path confidence is the product of known edge confidences. Unknown confidence does not imply certainty.

The algorithm enumerates simple paths in best-first cost order and avoids cycles. It is intended for bounded investigation, not exhaustive enumeration of arbitrarily large graphs.

## Local snapshot archive

`SnapshotStore(directory)` provides immutable local JSON snapshots:
- `save(graph)` validates, serializes and atomically publishes a no-overwrite snapshot file.
- `load(snapshot_id)`, `list()`, `compare(old_id, new_id)`, and `timeline()`.
- Rejects unsafe IDs, symlink destinations, invalid schema/JSON, oversized inputs and excessive archive counts.
- Snapshot IDs are ordered lexically by `timeline()`; use sortable UTC timestamp IDs (for example `2026-12-29T120000Z`) if chronological ordering is required.

The archive is local and intentionally has no database, network sync, automatic retention deletion, or background watcher. Snapshot capture and retention remain explicit user-controlled actions.

## Python API

```python
from modules.topology import SnapshotStore, compare_snapshots, find_paths

store = SnapshotStore("reports/topology-history")
store.save(network_graph)
previous = store.load("scan-2026-12-28T120000Z")
diff = compare_snapshots(previous, network_graph)
paths = find_paths(
    network_graph,
    source_host_id,
    destination_service_id,
    max_hops=8,
    max_paths=5,
    classifications={"observed", "inferred"},
)
```

All inputs use `spectrascan-network-topology` schema `1.0.0`. historical comparison preserves the original 2.6.0 snapshot and does not change its report schema.
