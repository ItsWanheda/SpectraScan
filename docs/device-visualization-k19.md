# K19 — 3D Device Visualization

K19 adds evidence-aware, device-specific schematic models to the K18 Three.js scene. The viewer remains a self-contained offline HTML document.

## Device catalogue

The local catalogue provides distinct model geometry for:

- Routers and gateways
- Ethernet switches
- Firewalls
- Server appliances
- Workstations
- Phones and mobile devices
- Wireless access points
- Printers
- Cameras

A generic device and an unidentified fallback remain available. Models are assembled from Three.js primitive geometries rather than remote GLTF/GLB assets. This keeps the feature offline, avoids asset licensing/download dependencies, and allows geometry reuse.

## Classification and evidence

Resolution order:

1. Explicit `device_type`, `deviceType` or `device_class` values that match a supported catalogue entry.
2. Existing descriptive device-type heuristic using the already supplied node attributes and label.
3. Generic/unknown model when no supported classification can be resolved.

Explicit metadata is distinguished from heuristic classification. Heuristic results receive a restrained neutral tint; they are not written back into topology data and are not promoted to confirmed inventory facts. A host without a recognized device type is rendered as a generic device rather than assumed to be a workstation.

The renderer respects the current topology classification. Observed nodes retain their kind color, inferred nodes are amber-tinted, and historical/unidentified states are neutral. The current schema does not accept validated as a node classification; K19 does not add or manufacture that evidence state.

Selection is shown through increased model scale and brightness. Existing 2D overlays continue to render labels, risk rings, history annotations and minimap marks. Risk is not used as a proxy for device health.

## Level of detail and batching

Three LOD levels are selected from projected model size:

- **Low:** primary silhouette only.
- **Medium:** primary silhouette plus selected structural details.
- **High:** full schematic model details.

Secondary parts such as antennas, switch ports, server bays, screens, camera lenses and mounting details are omitted at lower LOD levels. Models are grouped by model type and LOD and rendered with InstancedMesh. Geometry is shared per catalogue part; per-instance transforms and evidence colors are updated without creating one scene object per device.

Renderer diagnostics expose visible device count, model counts, draw calls and LOD distribution. The device/LOD totals are based on currently visible nodes, not all records in the source report.

## Lifecycle and fallback

- No runtime network fetch or external model asset is required.
- Shared model geometries are owned by the catalogue and disposed once.
- Instance materials are disposed when batches are rebuilt or the engine is torn down.
- The engine retains its WebGL-unavailable 2D marker fallback.
- Context-loss handling and the K18 lifecycle owner remain in place.
- The model catalogue is disposed with the engine and does not outlive its WebGL scene.

## Validation

K19 adds architecture assertions for the 18-module offline bundle and browser checks for device counts, model classification diagnostics and LOD accounting. The dedicated Chromium and Linux/Windows CI results must pass before K19 is closed; implementation presence alone is not a phase-gate result.

## Explicit limitations

These are schematic symbols, not manufacturer-accurate CAD models. The current data does not guarantee exact make/model, dimensions, component layout, operating-system identity, or hardware SKU. Heuristic model selection is a presentation aid only. More detailed assets, asset provenance, picking refinements and camera interaction belong to later phases and must not be inferred from this implementation.
