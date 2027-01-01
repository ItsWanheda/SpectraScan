# UI-12–UI-15 implementation record

## UI-12 — Advanced 3D visualization and scene intelligence
- Added overview, top, front, side and fit-visible camera presets to the existing settings surface.
- Exposed live renderer, model-evidence, level-of-detail, draw-call and relationship diagnostics.
- Kept explicit, heuristic and unidentified model evidence counts separate. Draw calls are not presented as an FPS benchmark.
- Reuses the offline Three.js device catalogue, shared geometry/material cache, deterministic layout engine and disposal lifecycle.

## UI-13 — Advanced topology intelligence
- Added deterministic structural metrics for entities, relationships, isolated entities, undirected components, explicit direction, observed/inferred classifications and confidence coverage.
- Connected components are explicitly described as structural grouping only; they do not establish reachability, traffic direction or attack paths.
- Direction counts require supplied direction metadata; confidence metrics include only valid numeric values in [0, 1].

## UI-14 — Investigation and evidence workflows
- Added a snapshot-wide provenance coverage ledger across entities, relationships and findings.
- Reports missing source, method and timestamp fields as missing rather than filling them with inferred values.
- Added selection-aware bookmark-current-selection and active-case export actions using the existing bounded, local-first investigation store; the settings ledger refreshes on route, selection and snapshot state changes. Case packages contain references and notes, not raw scan artifacts.

## UI-15 — Accessibility and responsive refinement
- Added keyboard focus trapping and focus restoration for mobile inventory/inspector drawers, with aria-modal state while open.
- Added high-contrast, density, focus-mode and reduced-motion controls in the settings surface; the reduced-motion override governs JavaScript camera transitions as well as CSS animation.
- Added a polite live announcement region for scene camera changes and responsive layouts for the new diagnostics.
- Accessibility diagnostics are descriptive and are not represented as a formal WCAG conformance certification.

## Verification
Browser tests cover scene presets, topology evidence semantics, missing provenance disclosure, case-action disabled states, responsive overflow, preference toggles, mobile drawer focus trapping and focus restoration. GitHub Actions results for the implementation commit are the authoritative CI record.

## UI-16 / UI-17 — hardening and final release acceptance
- Added a 512 KiB serialized saved-view storage ceiling on both load and persistence paths; oversized or unavailable storage is reported without crashing the workbench.
- Added live topology, finding, saved-view storage and active-animation diagnostics, with explicit thresholds and no FPS claims.
- Added a release acceptance panel that distinguishes local preflight from external CI and publication; it explicitly requires Ubuntu, Windows and macOS results for the exact commit.
- Expanded the K36 and release-candidate Python/Go host matrices to include macOS. The standard CI matrix already includes all three operating systems and Python 3.10, 3.11 and 3.12.
