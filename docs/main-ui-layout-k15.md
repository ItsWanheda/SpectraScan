# K15 — Main UI Layout

**Status: implemented; awaiting CI phase-gate confirmation.**

K15 establishes the workbench shell around the existing offline 3D topology experience. It does not introduce a framework, remote assets, or a runtime dependency.

## Shell structure

- A persistent application header contains product identity, current snapshot context, and global export/fullscreen actions.
- The workspace uses a three-region desktop grid: network inventory, topology canvas, and investigation inspector. Sidebars have bounded widths; the canvas owns remaining space and cannot force horizontal page overflow.
- A skip link provides direct keyboard access to the topology workspace.
- The mobile/tablet shell keeps the topology canvas as the primary surface and presents inventory/inspector as mutually exclusive drawers with a scrim.
- On narrow phones, the inspector becomes a bottom sheet while inventory remains a side drawer.
- Breakpoint transitions restore the desktop panel model and clear transient drawer state.

## Global interaction model

The new frontend layout module owns responsive panel state, scrim dismissal, Escape handling, viewport synchronization, and aria-expanded reflection. Existing domain interactions, routing, canvas selection, and inspector tabs remain in their respective modules. Drawer transitions do not alter topology data or the selected entity.

The header panel toggles expose aria-controls and aria-expanded. The scrim closes the active drawer; Escape closes it and restores focus to its invoking control. The skip link is visible on keyboard focus. Reduced-motion and forced-colors modes are respected.

## Layout boundaries

K15 is a layout and shell phase, not the later dashboard or command-palette phases. The 3D canvas remains the existing canvas renderer; Three.js is still K18. Existing inspector routes and evidence semantics are unchanged.

## Validation

- Static architecture tests verify the new module is included in the deterministic 12-module offline bundle.
- Chromium coverage exercises mobile/tablet drawer exclusivity, scrim dismissal, Escape/focus behavior, desktop panel visibility, workspace dimensions, and browser errors at 360, 768, 1024 and 1440 CSS-pixel widths.
- Existing viewport, topology, inspector, routing, lifecycle and Python/report compatibility suites remain required.
