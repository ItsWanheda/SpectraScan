# UI-09 — 3D Workbench Redesign

**Status: implementation committed; CI/browser acceptance pending.**

UI-09 improves the 3D investigation scene's first-run, import and diagnostic experience without changing the canonical topology schema or promoting inferred evidence into observed facts.

## Scene entry and empty state

- An empty topology now displays an explicit scene state instead of leaving the user with a blank canvas.
- The empty state explains which report data can populate the scene and offers direct actions to import a scan report or open the inventory.
- The scene HUD reports loaded entity, relationship and recorded-flow counts, plus the active renderer state.
- When WebGL is unavailable, the HUD identifies the 2D fallback and exposes the renderer's reason instead of implying that the 3D renderer is active.
- The empty state disappears as soon as imported topology data is installed.

## Browser import support

The Investigation workspace's **Import scan report** action accepts:

1. Native SpectraScan report-v1 JSON.
2. Native SpectraScan topology snapshots using `spectrascan-network-topology/1.0.0`, either as a top-level topology object or nested under `topology` (including the Workbench's exported JSON payload).

Topology snapshot imports validate the schema version, collection types, browser entity limits, unique node and edge IDs, edge endpoints, evidence arrays, classifications and confidence ranges before replacing the active scene. Invalid snapshots are rejected with a visible status message; they do not silently create an empty scene.

## Evidence and visualization boundaries

- Hosts, devices, services, subnet segments, relationships, findings and traffic flows are shown only when supplied by the imported data.
- IPv4 and IPv6 subnet membership can be constructed from explicit segment CIDRs and host addresses.
- A traffic-flow visualization requires actual flow records. Packet-level activity is not reconstructed from host/service inventory.
- Inferred relationships remain visually distinct from observed relationships.
- The browser importer remains limited to the native SpectraScan report-v1 and topology-v1 schemas; arbitrary third-party report formats are not claimed as supported.

## Regression coverage

Chromium browser tests cover:
- Empty-scene guidance and recovery after report import.
- Native topology snapshot import and scene population.
- Native report-v1 import, including IPv6 host-to-segment membership.
- Inventory, findings, traffic and renderer error behavior through the existing Workbench browser suites.

The CI and browser workflow results must pass on the final commit before UI-09 is considered accepted.
