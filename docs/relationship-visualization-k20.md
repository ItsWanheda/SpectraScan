# K20 — Relationship Visualization

K20 extends the K18 Three.js scene with typed, evidence-aware relationship rendering and interaction. It does not change the topology schema or rewrite relationship evidence.

## Relationship categories

The local presentation classifier uses the supplied `relationship` label and, when present, `attributes.relationship_type` or `attributes.category`. It maps recognized labels to:

- **Physical:** cable, Ethernet/wireless link, physical connection labels.
- **Logical:** communication, reachability, peer, membership, containment and related logical labels.
- **Routing:** route, next-hop and forwarding labels.
- **Service:** service, exposure, listening, hosting and provision labels.
- **Dependency:** dependency, requirement, prerequisite, invocation and call labels.
- **Other / unclassified:** labels that do not match a supported mapping.

This is a display grouping, not a claim that the underlying relationship was independently validated. Unrecognized labels remain visible as Other rather than being silently discarded. Existing advanced relationship filters continue to apply.

## Rendering semantics

Relationship lines are batched by category, evidence classification, confidence bucket and interaction state.

- Observed relationships use continuous lines.
- Inferred relationships use segmented/dashed lines and reduced opacity.
- Category colors distinguish physical, logical, routing, service, dependency and unclassified relationships.
- Confidence affects opacity only when the edge contains a finite numeric confidence value in the schema's 0–1 range. Missing confidence is not defaulted to a fabricated score.
- Direction arrows are drawn only when edge attributes explicitly provide `directed: true`, `directionality: "directed"`, `directionality: "source_to_target"`, `direction: "directed"` or `direction: "outbound"`. Source and target fields alone do not establish directed semantics.
- Relationship traffic animation remains a separate traffic-flow visualization and is not substituted for topology evidence.

## Interaction and filtering

The stage selector filters All, Physical, Logical, Routing, Service, Dependency and Other relationships. Filtering is presentation-only and leaves source topology unchanged.

Selecting a node highlights its connected relationships. Hovering a node highlights its connected relationships temporarily. Selecting or hovering an edge highlights that relationship. Other relationships are dimmed during an active focus so connected structure remains legible. Existing edge hit-testing and inspector selection are retained.

The existing 2D canvas relationship renderer remains available when WebGL initialization fails. It uses the same category, evidence and confidence semantics for fallback consistency.

## Performance and lifecycle

- Line segments are grouped into a bounded number of category/evidence/confidence/interaction batches.
- Inferred dashed lines are expanded into a fixed small number of line segments; they do not create a separate scene object per edge.
- Direction markers use a shared cone geometry and InstancedMesh batches.
- Dynamic line buffers grow in chunks and are reused while capacity remains sufficient.
- Stale batches and their materials are disposed when filters or focus state change; shared arrow geometry is disposed once during engine teardown.
- Diagnostics report rendered relationship count, category counts, directed-edge count and relationship draw-call groups.

## Validation

The K20 browser fixture includes observed and inferred relationships, distinct category labels, explicit direction metadata and confidence values. Chromium coverage checks category totals, direction marker diagnostics and live category filtering. The deterministic offline bundle includes 19 modules and no runtime CDN/model dependency.

K20 is not closed until the dedicated Chromium suite and required Linux/Windows regression gates pass.

## Explicit limitations

Categories are heuristic display groupings over supplied labels/attributes, not protocol-level discovery. The current schema does not encode a complete physical cable map, routing table, dependency graph or service-call graph by itself. Direction is not inferred from edge order. Confidence is not inferred from evidence count. Unclassified edges remain visible in the Other category. This phase does not add packet-level traffic capture, live network probing, or new topology evidence.
