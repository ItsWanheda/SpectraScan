# Interactive 3D Network Visualization & Investigation Workbench

topology visualization turns topology data model–C topology and intelligence data into a self-contained, interactive investigation surface. The viewer is an offline report consumer: it does not scan, probe, resolve names, fetch external assets, or execute content supplied by a topology file.

## What is included

- A dependency-free, self-contained HTML workbench with a perspective 3D topology scene. No CDN, external font, JavaScript package, WebGL driver, or network connection is required.
- Interactive camera rotation, zoom, pan, reset, label visibility, and relationship visibility.
- Four deterministic layout modes: hierarchical (tiered network layers), radial, network-clustered, and force-directed. Force-directed layout uses recorded graph relationships; above 1,200 entities it safely falls back to the scalable clustered layout to avoid quadratic browser work.
- Perspective node rendering with stable deterministic placement across reloads.
- Observed versus inferred visual semantics, type-aware node colors, relationship lines, selection highlighting, and depth cues.
- Evidence-linked risk rings on affected assets, weighted by supplied numeric risk scores when present and otherwise by finding severity. Risk is not inferred for assets without linked findings.
- Searchable inventory with entity-type, evidence-classification, network-zone/VLAN, risk, service-port, and protocol filters.
- Collapsible inventory groups organized by network zone and entity type.
- A top-down minimap with click-to-center navigation.
- Node and relationship inspection, including stable IDs, confidence, attributes, adjacent entities, and complete evidence provenance.
- Findings review queue with severity and confidence, plus an overview of entities, services, relationships, and findings.
- Evidence observation timelines in the asset inspector, preserving supplied observation timestamps, source, method, and details.
- Directional playback of imported flow observations, with protocol-aware styling and source-to-destination animated pulses. Playback is based on captured records, not a live packet stream.
- Historical snapshot navigation when an archive is supplied: previous/next controls, a timeline slider, snapshot loading, and per-snapshot comparison summaries.
- Export of the exact source intelligence/topology JSON and a PNG capture of the current scene.
- Responsive mobile inventory drawer and evidence inspector, keyboard shortcuts, focus states, and screen-reader selection announcements.

## Python API

```python
from modules.topology import (
    DiscoveryResult,
    DiscoveryObservation,
    ServiceObservation,
    analyze_network,
    write_topology_html,
)

discovery = DiscoveryResult(
    networks=("192.0.2.0/24",),
    observations=(
        DiscoveryObservation(
            "192.0.2.20", "responsive", "tcp-connect", 0.98,
            hostname="lab-server-01",
        ),
    ),
)
report = analyze_network(
    discovery,
    snapshot_id="authorized-lab",
    services=(
        ServiceObservation("192.0.2.20", 22, banner="OpenSSH_9.6p1"),
        ServiceObservation("192.0.2.20", 443, banner="nginx/1.24.0"),
    ),
)
write_topology_html(report, "artifacts/network-workbench.html")
```

The output is one portable HTML file. Open it locally in a modern browser. It contains the supplied data; treat it as sensitive if the topology includes internal addresses, hostnames, banners, or infrastructure details.

## CLI

Generate a workbench from an existing topology data model topology JSON or network intelligence intelligence-report JSON:

```bash
python -m modules.topology.viewer topology-report.json --output network-workbench.html
```

Use `--overwrite` only when intentionally replacing an existing file:

```bash
python -m modules.topology.viewer topology-report.json -o network-workbench.html --overwrite
```

The CLI accepts the canonical `spectrascan-network-topology` schema version 1.0.0, either as the root object or nested under a `topology` key.

## Historical archive and timeline

Save each validated topology snapshot into an immutable local archive:

```bash
python -m modules.topology.cli archive \
  --topology reports/topology-2026-12-29.json \
  --history-dir reports/topology-history
```

Generate a workbench with the archive attached:

```bash
python -m modules.topology.cli 3d \
  --topology reports/topology-current.json \
  --history-dir reports/topology-history \
  --output reports/network-workbench.html
```

The embedded timeline is bounded to the latest 49 archived snapshots plus the current snapshot, and the historical payload is capped at 16 MiB so a large archive cannot create an unbounded HTML file. Snapshot IDs are ordered lexically; use sortable UTC timestamp IDs for chronological navigation. The current snapshot is not duplicated in the archive payload. Selecting a timeline point replaces the scene's topology and rebuilds the inventory, graph relationships, filters, minimap, and overview for that snapshot.

## Interaction

| Action | Control |
|---|---|
| Rotate scene | Drag on the 3D canvas |
| Pan scene | Shift + drag |
| Zoom | Mouse wheel or +/- keys |
| Inspect entity | Click a node or inventory entry |
| Inspect relationship | Click a relationship line |
| Search | Press `/` or use the inventory search |
| Reset camera | Click Reset view or press `R` |
| Fullscreen | Click Fullscreen or press `F` |
| Change layout | Select Hierarchical, Radial, Network clusters, or Force-directed |
| Navigate history | Open History, then use Previous/Next or the snapshot slider |
| Minimap navigation | Click the top-right minimap to recenter the main scene |
| Collapse inventory groups | Click a network-zone or entity-group heading |
| Filter by network | Select a VLAN/network zone in the zone filter |
| Filter exposure | Combine risk, port, protocol, and evidence filters |
| Review evidence timeline | Select an entity and inspect Evidence observation timeline |
| Clear selection | Press `Escape` |

On narrow screens, use the Inventory control to open the entity drawer. Selecting an entity opens the evidence inspector.

## Data and security boundaries

- The viewer validates the topology schema name/version, entity counts, unique node/edge IDs, and edge references before rendering.
- The input limit is 32 MiB, with limits of 50,000 nodes and 100,000 edges.
- Supplied labels, banners, attributes, and evidence are inserted as escaped text or JSON data; input is never evaluated as HTML or JavaScript.
- The workbench is generated without external dependencies or remote requests.
- Historical snapshots are read from the explicit local archive path only. The viewer itself does not access the filesystem or load external data.
- File output is written through a same-directory temporary file and atomic replacement/link operation. Existing files are not overwritten unless `overwrite=True` or `--overwrite` is explicitly supplied; symlink destinations are rejected.
- Exported PNG captures the visible canvas only. The JSON export retains the full normalized source payload, including network intelligence findings and fingerprints.
- Inferred relationships remain visually and textually distinct from observed relationships. The 3D layout is a spatial visualization, not a physical floor plan or measured network path.

## Validation

The viewer regression suite is `tests/test_topology_viewer.py`. Real Chromium viewport and interaction coverage is in `tests/test_topology_viewer_browser.py`:

```bash
python -m unittest discover -s tests -p "test_topology_viewer.py" -v
python -m pytest -q tests/test_topology_viewer_browser.py
```

The topology visualization GitHub Actions workflow runs only the topology visualization viewer regression suite on Python 3.10–3.12 and Linux/Windows, compiles the viewer module, checks embedded JavaScript syntax, and runs Bandit. It does not use the network discovery or network intelligence suites as the topology visualization acceptance suite.
