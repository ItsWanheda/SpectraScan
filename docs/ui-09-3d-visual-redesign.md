# UI-09 — 3D Visual Redesign

- Adds responsive scene-layer controls for devices, relationships, recorded flows, and labels, mapped to existing workbench controls.
- Adds scene status chrome without replacing the existing Three.js renderer or changing topology data.
- Empty data remains explicitly empty; it is not represented as a clean network.

# UI-10 — 3D Interaction and Inspector

- Adds entity hover cards with stable identity, entity kind, and supplied evidence classification.
- Adds context actions for inspect, focus, and copy identifier.
- Escape and outside-pointer close the context menu. Existing selection and focus functions remain authoritative.
- Relationship association does not establish verified reachability; inferred exposure is not confirmed exposure; internal observations do not imply public exposure; suspected fingerprints do not establish CVEs.

# UI-11 — Animation and Effects

- Adds a single selection-pulse motion token with a reduced-motion override and live preference tracking.
- Effects are presentation-only and do not mutate topology, evidence, findings, or traffic.
- Injected UI and media-query listeners are disposed with the workbench lifecycle.
