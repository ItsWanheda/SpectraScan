# K18 — Three.js Engine

K18 introduces a real Three.js WebGL rendering foundation while preserving the offline, single-file viewer contract.

## Implementation

- Vendored the official Three.js r160 minified UMD build in `modules/topology/frontend/three-vendor.js`. The browser does not load a CDN, remote script, module import, or runtime asset.
- Added `three-engine.js`, which owns a WebGLRenderer, transparent scene, perspective camera, hemisphere and directional lighting, grouped node instances, relationship line geometry, viewport sizing, and renderer diagnostics.
- The renderer caps device pixel ratio at 2, shares sphere geometry, batches nodes by kind with InstancedMesh, updates instance transforms, and uses one line-segment object for relationships.
- Integrated engine redraw and resize with the existing topology lifecycle. Layout, filter, selection and camera changes update the WebGL scene.
- Added graceful fallback when WebGL is unavailable, context-loss/restoration state handling, and idempotent disposal of geometries, materials, renderer resources and the inserted canvas.
- Retained the existing 2D overlay for minimap, evidence/risk/selection annotations, labels and traffic overlays while WebGL supplies the depth-rendered scene foundation. K19 will replace generic node instances with device-specific 3D models; K21 will further refine camera and picking behavior.

## Data and evidence boundaries

Only loaded topology nodes, relationships and layout positions are rendered. The engine does not infer device models, OS, reachability, traffic, security state or relationship semantics. Existing evidence classifications remain owned by the topology model and existing UI.

## Validation

The frontend architecture test verifies deterministic inclusion of the vendor and engine modules. Chromium coverage checks renderer diagnostics, WebGL readiness or explicit fallback, scene counts when WebGL is available, and lifecycle disposal. Linux/Windows CI results are recorded separately after the implementation commit.

## Upstream license

Three.js is distributed under the MIT License. The vendored source retains its upstream copyright and license header. Upstream source: https://github.com/mrdoob/three.js/tree/r160
