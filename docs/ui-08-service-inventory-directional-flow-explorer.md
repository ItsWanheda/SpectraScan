# UI-08 — Service Inventory and Directional-Flow Explorer

**Scope:** Upgrade the existing traffic panel into a unified, searchable explorer for supplied service observations and directional flow records.

## Service inventory

- Search target identity, service name, port, protocol, state, exposure label, vantage and fingerprint.
- Filter by the recorded service state and exposure label; sort by port, service name, target or evidence count.
- Preserve active advanced-investigation filters.
- Open an inspection view with supplied service attributes, provenance and a link to a matching asset when its identity is present in the active snapshot.
- Display collection vantage and exposure as source fields rather than verification results.

## Directional-flow explorer

- Search source/destination identities, protocol, ports, counters and supplied start timestamps.
- Filter by protocol and sort by supplied timestamp, byte count or packet count.
- Display source-to-destination direction, counters and time fields only when present.
- Open flow details with endpoint asset navigation and attached evidence provenance.
- Large result sets are bounded in the view with a visible truncation disclosure.

## Integrity and responsive behavior

- No current reachability, throughput, utilization or live-capture claim is derived from imported flow records.
- An "open" service state and an exposure label are displayed as supplied and do not independently prove public exposure.
- Missing endpoints, evidence, timestamps and counters are not synthesized.
- All search/filter controls have accessible names and the record cards are keyboard-operable buttons.
- The service and flow interfaces adapt to narrow inspector widths without horizontal overflow.
- Supplied values use text nodes; evidence retains the Workbench provenance renderer.

## Validation

Chromium browser coverage exercises mobile service search, record details, provenance disclaimers, flow search, endpoint metadata, missing-field disclosure and horizontal-overflow checks. The full cross-platform CI and 3D Workbench browser workflow remain release gates.
