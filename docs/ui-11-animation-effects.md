# UI-11 — Motion and animation system

All workbench motion is scheduled through the lifecycle-owned motion system in `frontend/lifecycle.js`. It provides named durations (`instant`, `fast`, `normal`, `slow`, `camera`), named easing curves, cancellation, completion and a live `prefers-reduced-motion` subscription.

Camera focus, fit/reset transitions and selection feedback use the shared scheduler. Pointer inertia and animated relationship/traffic signals are suppressed under reduced motion. A preference change to reduced motion completes active transitions immediately; disposal removes the media listener and cancels outstanding animation frames. Motion state is exposed read-only for diagnostics and browser regression tests.
