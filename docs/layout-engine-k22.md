# K22 — Layout Engine

## Scope

K22 supplies deterministic 3D topology placement strategies. Layout is a presentation transform only: selecting a layout does not modify topology data, relationship direction, evidence classification, confidence, or identity.

## Layout modes

- **Type layers:** groups entities by canonical kind tier.
- **Directed hierarchy:** derives depth only from relationships explicitly marked directed. Unknown direction remains non-directional. Cyclic inputs are bounded to the number of nodes and processed in stable order.
- **Radial:** groups nodes by canonical kind tier on concentric radii.
- **Relationship-degree concentric:** positions nodes in rings by graph degree. Degree describes connectivity count only; it is not a risk, trust, or importance score.
- **Subnet:** groups by available VLAN, subnet, gateway, or linked network context.
- **Network clusters:** groups by the same available network context with compact placement.
- **Force-directed:** applies bounded attraction and spatially bucketed repulsion with deterministic initial positions and stable ordering.

## Evidence and safety constraints

- A source/target pair does not imply direction. Directed hierarchy consumes only explicit direction metadata.
- Missing subnet/VLAN/network context remains in the unassigned group; no subnet is inferred from IP addresses here.
- Layout modes do not promote inferred edges to observed facts or alter relationship category/provenance.
- Layout calculation is local and offline; it does not probe targets or access external services.

## Validation

The browser regression suite cycles through all layout modes at mobile, tablet, and desktop viewport sizes. Final acceptance remains dependent on the repository's JavaScript/bundle checks and Linux/Windows CI gates.
