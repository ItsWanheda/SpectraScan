# K14 — Frontend Architecture

**Status: closed.** Implementation commit: `c0d8dc11e227865a0a779990e87dc4aeb6e9f4ef`.

The workbench remains a self-contained HTML deliverable. Source modules live in `modules/topology/frontend/` and are assembled deterministically into one strict IIFE. This preserves offline `file://` use without external imports, runtime module loading or network assets.

The manifest defines module IDs, paths, dependencies, order and entrypoint. The builder rejects duplicate IDs, invalid dependency order, traversal paths, symlinked/non-regular files, oversized or invalid UTF-8 modules, inline script termination and runtime ES module imports/exports.

| Module | Responsibility |
|---|---|
| contracts | Browser bootstrap structure/version; Python remains full schema authority |
| state | Immutable state snapshots and typed selection/panel/snapshot/stream/lifecycle actions |
| router | Allowlisted inspector hash routes and back/forward |
| lifecycle | Listener, EventSource and animation-frame ownership with idempotent teardown |
| dom | Required shell checks, nullable lookup, HTML escaping |
| bootstrap | Data/token/state/router/lifecycle composition |
| topology | Domain helpers, filtering, indexes and layout calculations |
| renderer | Canvas/minimap rendering and projection |
| panels | Inventory, inspector, findings, traffic, history, reports and overview |
| streams | Discovery/traffic EventSource handling |
| interactions | Pointer/keyboard events, initialization and exports |

Python `_normalize_payload` remains the authoritative validator. Browser checks are defensive and do not change evidence classifications. Routes are restricted to Details, Security, Traffic, History, Reports and Overview. State is separate from imported report data.

A lifecycle owner tracks window listeners, animation frames and EventSource handles; page teardown removes listeners, cancels frames and closes streams. Python tests cover manifest ordering, deterministic output and source safety. Chromium tests cover route history, state reflection, selection/snapshot transitions and teardown across the existing responsive tests.

## K14 validation record

Main CI passed all six required Ubuntu/Windows Python 3.10/3.11/3.12 jobs. The dedicated Chromium viewport, routing, state and lifecycle suite passed, as did all six Phase D viewer jobs and the existing Phase C through Phase J regression gates. macOS jobs were queued at closure and are non-blocking under the roadmap policy. See `docs/ROADMAP-K1-K38.md` for the run links and phase-gate record.
