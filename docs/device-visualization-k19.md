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

A generic device and an unidentified fallback remain available. The procedural models now use higher-poly geometry and a denser physical layout: multi-port panels, rack ears, fasteners, cooling vents, drive bays, fan details, antenna assemblies, monitor/tower/keyboard components, glass screens and camera lens assemblies. They remain assembled from local Three.js geometry rather than remote GLTF/GLB assets, keeping the workbench offline and avoiding model-download or licensing dependencies.\n\nThe catalogue also generates a **2048×2048 brushed-metal surface texture locally** at runtime. It is shared across metallic parts and uses mipmaps; dark polymer, rubber, glass and status-light surfaces use separate physically based materials. The viewer renders the WebGL scene at up to **2× device-pixel density**, with a 4096-pixel maximum buffer dimension to limit oversized framebuffers. The PNG export composites the WebGL device scene with the 2D labels, risk and history overlay.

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

Renderer diagnostics expose visible device count, model counts, model-part count, texture resolution, framebuffer dimensions, render scale, draw calls and LOD distribution. The device/LOD totals are based on currently visible nodes, not all records in the source report.

## Live network-traffic effects\n\nWhen aggregated traffic-flow metadata is present and the Signals control is enabled, the WebGL scene renders directional packet markers between mapped source and destination devices. TCP, UDP, ICMP/ICMPv6 and selected application protocols use distinct colors. Packet markers have short luminous trails; source and destination devices receive pulsing endpoint rings. Flow counters influence visual cadence and intensity, while the renderer bounds the effect to 64 mapped flows and 128 simultaneous packet markers. This is a visualization of **aggregated flow records**, not a one-marker-per-captured-packet animation. Unmapped endpoints are not guessed or placed. The existing 2D flow overlay remains available as a fallback.\n\n## Lifecycle and fallback

- No runtime network fetch or external model asset is required.
- Shared model geometries are owned by the catalogue and disposed once.
- Shared surface materials are cached across instance-batch rebuilds and disposed with the engine; model geometries and generated textures are disposed with the catalogue.
- The engine retains its WebGL-unavailable 2D marker fallback.
- Context-loss handling and the K18 lifecycle owner remain in place.
- The model catalogue is disposed with the engine and does not outlive its WebGL scene.

## Validation

The offline bundle retains its strict-IIFE delivery and local Three.js runtime. Browser checks cover device counts, classification diagnostics, LOD accounting, 2048×2048 material texture metadata, 2× framebuffer density, mapped traffic flows and instanced packet effects. The dedicated Chromium and Linux/Windows CI results must pass before this visual upgrade is considered validated.

## Explicit limitations

These are schematic symbols, not manufacturer-accurate CAD models. The current data does not guarantee exact make/model, dimensions, component layout, operating-system identity, or hardware SKU. Heuristic model selection is a presentation aid only. More detailed assets, asset provenance, picking refinements and camera interaction belong to later phases and must not be inferred from this implementation.
