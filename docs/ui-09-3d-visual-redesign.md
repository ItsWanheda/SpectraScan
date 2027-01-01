# UI-09 — 3D scene visual redesign

The workbench provides nine renderer-backed visibility layers: devices, network segments, subnets, relationships, recorded traffic, findings, attack paths, history and boundaries. A single shared layer-state model controls the WebGL renderer, Canvas fallback, inventory, minimap and scene hit testing. Controls are keyboard-operable and expose state through `aria-pressed`.

Evidence styling remains explicit: inferred nodes and edges are visually distinct from observed records; findings and history overlays are independently switchable; traffic playback uses imported flow records only; boundary groupings are visualization aids and do not establish network reachability. An empty scene remains explicitly empty and is never presented as a clean network.
