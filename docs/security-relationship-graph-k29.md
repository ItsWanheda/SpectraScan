# K29 — Security Relationship Graph

## Scope

K29 builds a typed, provenance-preserving graph across the validated topology and imported security intelligence. The graph includes:

- Network assets and service/port records from the topology.
- Explicit identity references from supported asset attributes and optional identity records.
- Vulnerability exposure leads and unverified vulnerability-feed records.
- Security findings and threat-analysis findings.
- Threat indicators that the existing threat engine matched to topology records.

The domain entry point is `build_security_relationship_graph` in `modules.topology.security_relationships`. The function is exported from `modules.topology` and the generated viewer payload carries a versioned graph.

## Correlation rules

Cross-domain edges are created only from:

1. Existing topology relationships with their original source and target IDs.
2. Explicit `asset_ids` or `entities` references in security findings and vulnerability records.
3. Explicit identity reference attributes (`identity_id`, `principal_id`, `user_id`, `account_id`, `service_account_id`, `owner_id`, `managed_by_id`, and `created_by_id`), or explicit `identity_records[].asset_ids` references.
4. Threat-engine indicator matches whose `entity_id` resolves to a topology asset and whose indicator value is independently rechecked against that topology node using exact normalized-value semantics.

The builder does not join by display name, label, fuzzy text, shared port, similar address, or inferred ownership. Missing or unresolved references are counted and shown separately. Unmatched vulnerability intelligence remains a standalone graph node and does not become an asset exposure.

## Evidence and classification

Every relationship carries source evidence or an explicit-reference provenance record describing the exact reference key and target record. Existing topology evidence is retained. Confirmed/current exact indicator matches may be observed; stale indicators and heuristic or suspected leads remain inferred. The original finding, vulnerability, and indicator attributes are preserved as node data.

The summary reports node and relationship types, observed/inferred edge counts, evidence-backed edge counts, and unresolved reference counts. Unsupported cross-domain edges are counted as zero by construction.

## Browser workspace

The bookmarkable `#security-graph` route provides a layered node-link view for assets, services, identities, vulnerabilities, findings and threat indicators. It includes search, record-type, classification and relationship filters; selectable nodes and edges; source/evidence inspection; unresolved-reference summaries; and a direct action to open a topology asset in the existing inspector.

The route is linked from desktop navigation, the dashboard (including mobile) and the command palette. The SVG view is bounded to 120 visible nodes and 240 visible relationships per render while retaining the complete graph summary.

## Limits and safety

- The graph is capped at 50,000 nodes and 100,000 edges. Reaching a cap fails closed rather than silently presenting an incomplete graph.
- Security-intelligence input is capped at 16 MiB.
- The generated viewer bootstrap remains subject to the 64 MiB output ceiling.
- The graph is a correlation and evidence-navigation model. It does not prove vulnerability exploitability, identity ownership, compromise, live reachability or malicious activity.
- It performs no probing, network mutation, remediation or automatic enrichment from external services.

## Validation

Python coverage exercises direct topology links, explicit identity references, finding and vulnerability links, exact indicator matching, stale indicator classification, mismatch rejection, unresolved references, graph limits and viewer payload integration.

Chromium coverage exercises route navigation, node selection, provenance inspection, search focus, mobile/tablet/desktop navigation and horizontal overflow. The deterministic frontend manifest now contains 25 modules.

Formal acceptance still depends on deterministic bundle validation, Python and Chromium suites, and required Linux/Windows CI gates.
