# UI-10 — 3D Interaction and Inspector

**Status: implementation committed; browser and cross-platform acceptance pending.**

UI-10 turns the UI-09 3D scene into an interactive investigation surface while preserving evidence provenance and the observed/inferred distinction.

## Scene interaction

- Hovering a node or relationship opens a compact, non-interactive information card with its label, type, classification, endpoints and evidence count.
- Single-click selects a node or relationship and opens its inspector without unexpectedly moving the camera.
- Double-click focuses the selected node or relationship.
- Right-click opens a keyboard-accessible context menu with inspect, focus, path source, path target and copy-identifier actions.
- Selecting a relationship highlights the relationship and both endpoint entities.
- Selecting a finding highlights the referenced entities and their incident relationships. Findings without resolvable topology entity IDs remain inspectable without fabricating a mapping.
- Inventory and search-result selection focus the matching scene object. Pressing Enter in the scene search focuses the first visible match.

## Inspector

The existing device inspector is retained and integrated with scene selection. It exposes identity and confidence, network placement, hardware/platform properties, matched service records, linked findings, connected entities and evidence provenance. Relationship selection shows source, target, classification, confidence and supporting evidence.

## Layer visibility

The scene toolbar now provides independent controls for:
- Devices and hosts
- Network segments
- Subnets
- Relationships
- Recorded traffic flows
- Finding risk rings and finding highlights
- Attack paths and investigation traces
- Historical markers
- Network boundaries

Layer changes apply to the scene and inventory without modifying imported records. Traffic visibility does not delete or alter the underlying flow data.

## Evidence handling

- Observed and inferred relationships retain their separate visual treatment.
- A finding highlights only topology entities explicitly referenced by its entity IDs; incident edges are emphasized as related context, not reclassified as confirmed paths.
- Selecting an edge highlights its two endpoints but does not assert reachability beyond the imported relationship evidence.
- Service and finding details are sourced from imported report records. Missing attributes are shown as not supplied.

## Regression coverage

Chromium browser coverage verifies hover details, context-menu inspection, double-click camera focus, relationship selection, finding-to-topology highlighting, layer visibility and search-to-scene focus. Cross-platform CI and the release validation workflow must pass on the final commit before UI-10 is accepted.
