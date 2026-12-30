# K21 — Advanced 3D Camera and Interaction

K21 improves navigation and selection in the topology investigation workbench. It builds on the existing shared camera state so the Three.js renderer and 2D fallback respond to the same controls.

## Camera navigation

- Drag with the primary pointer to orbit the topology.
- Shift-drag or middle-drag to pan.
- Wheel zoom uses normalized wheel units and exponential scaling, with bounded zoom limits.
- Pointer release applies damped rotational inertia; a new pointer gesture cancels the previous inertia.
- Arrow keys orbit; Shift+Arrow pans; Page Up/Down zoom; + and - remain supported.
- Home fits the currently visible topology. Reset returns to the default orientation, zoom and pan.
- Fit and reset transitions use eased animation rather than abrupt camera jumps.

## Focus and picking

- Selecting a node from the inventory smoothly frames it in the stage.
- Selecting a relationship frames the midpoint of its visible endpoints.
- Double-clicking a visible node or relationship selects and focuses it.
- Right-click opens the browser context gesture and selects/focuses the item under the pointer; no unsupported destructive action is introduced.
- Existing node and relationship hit testing, evidence inspector, relationship filtering and hover highlighting remain in place.
- Pointer cancellation and lost capture clear drag state to prevent a stuck navigation gesture.

## Accessibility

The topology canvas exposes keyboard instructions in its accessible label and remains keyboard-focusable. Arrow keys, Shift+Arrow, Home, Page Up/Down, + and - provide camera controls without a pointer. Escape retains its existing selection-clear behavior. Selection continues to announce through the existing live region and inspector.

## Evidence and fallback behavior

Camera operations change only presentation state. They do not alter topology records, evidence, confidence, classifications or relationship direction. The existing 2D renderer uses the same camera state and interaction controls when WebGL is unavailable.

## Validation

The K21 browser regression checks keyboard orbit, selection-driven camera focus, animated reset, camera bounds and browser console errors. K21 remains open until the dedicated Chromium test and required Linux/Windows regression gates pass.
