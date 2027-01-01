# UI-07 — Asset Inventory and Finding Interfaces

**Scope:** Upgrade the existing asset inventory and security finding review queue into structured, searchable, evidence-aware investigation interfaces.

## Asset inventory

- Search across supplied asset labels, identities, canonical IDs, entity kinds, classifications and recorded attributes.
- Sort by name, entity type, evidence count or supplied confidence.
- Preserve network grouping, active selection, investigation-path highlighting and existing inventory filters.
- Show stable identity and evidence classification in each row; absent attributes remain absent rather than being synthesized.
- Empty and filtered-empty states distinguish a genuinely empty snapshot from a query with no matches.

## Finding review

- Search supplied finding titles, descriptions, IDs, classifications and reasoning.
- Filter by severity and sort by severity, supplied confidence, title or evidence count.
- Display severity, classification, evidence count, confidence and referenced-asset count as separate fields.
- Open a dedicated finding detail view with supplied reasoning, referenced assets and evidence provenance.
- Selecting a referenced asset opens its existing inspector.

## Integrity and accessibility

- Finding severity is presentation of the supplied record, not a validation verdict.
- Missing evidence, confidence or asset references are disclosed; no missing data is inferred.
- No vulnerability confirmation, exposure, reachability or remediation claim is added.
- Search and sort controls have accessible names; asset and finding rows are keyboard-operable buttons.
- Layout adapts to narrow viewports without introducing horizontal overflow.
- Rendering uses DOM text nodes for report-supplied values; evidence provenance continues through the existing safe evidence renderer.

## Validation

Chromium regression coverage exercises mobile asset search, severity filtering, finding detail navigation, provenance visibility and browser-console error collection. The full Workbench browser workflow and cross-platform Python CI remain release gates.
