# UI-10 — Selection, inspection and scene interaction

The 3D workbench uses one selection model across the scene, inventory, search results and inspector. Entity selection highlights its connected relationships and focuses the camera. Relationship selection highlights both endpoints and exposes explicit source/target inspection actions. Finding selection highlights only the entity IDs referenced by the selected finding and retains the finding as an evidence-qualified selection context.

Scene hover cards show supplied labels, identity, classification, confidence and evidence counts. The context menu supports inspection, camera focus, path source/target actions and stable-identifier copying. Keyboard interaction retains camera controls, adds Enter/Space inspection and Shift+Arrow cycling through visible entities, and closes transient menus with Escape.

Inferred topology is never represented as confirmed reachability. Missing evidence remains missing, and observed relationships are not described as proof of end-to-end connectivity.
