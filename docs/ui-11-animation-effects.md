# UI-11 — Animation and Effects System

## Scope

UI-11 centralizes motion policy for the offline topology workbench and applies restrained interaction feedback across the 2D and WebGL experiences.

## Implementation

- Added `frontend/motion.js` as the single source for named durations, easing curves, animation scheduling, and live `prefers-reduced-motion` preference tracking.
- Registered the motion module in the validated frontend manifest before bootstrap.
- Replaced the camera-focus animation's private timing loop with the shared motion scheduler. The same path drives fit and reset camera transitions.
- Added a subtle 2D selection-ring pulse in the Canvas fallback. Inventory and finding cards also use token-backed hover/selection transitions.
- Added consistent button, card, toast, and scene-context-menu transitions using semantic motion/easing tokens.
- Continuous camera inertia and observed-signal animation do not start when reduced motion is enabled.
- Exposed read-only motion state through `SpectraScanWorkbench.getMotionState()` for browser regression tests and diagnostics.

## Accessibility and evidence semantics

- The browser's reduced-motion preference is read at startup and updated when the operating-system/browser preference changes.
- Reduced motion sets all named animation durations to zero and the CSS layer suppresses transitions and keyframe effects.
- Motion is presentation only. It does not create, remove, reorder, or strengthen topology evidence, relationships, findings, or traffic records.
- Traffic animation remains limited to imported observed-flow records and existing signal semantics.

## Validation

The UI-11 browser regression verifies both `reduce` and `no-preference` modes, the exposed duration contract, and absence of browser JavaScript errors. Full CI and existing workbench browser regressions remain separate acceptance gates.
