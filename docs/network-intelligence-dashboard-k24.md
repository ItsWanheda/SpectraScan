# K24 — Network Intelligence Dashboard

**Status: implementation committed; CI validation pending.**

K24 expands the existing K16 operational landing page into a network-intelligence dashboard. Its evidence-grounded intelligence panels are retained in the UI-06 dashboard redesign, with the same source-data and uncertainty constraints. It retains the existing route, baseline metric cards, priority findings, collection-state reporting, recent evidence activity, and navigation to the investigation workbench.

## Intelligence panels

- Entity composition by normalized entity kind.
- Evidence classification distribution across filtered entities and relationships.
- Relationship-type distribution.
- Supplied subnet/CIDR and VLAN labels.
- Traffic protocol counts from imported or streamed flow records.
- Reported open-service summaries grouped by service name.

## Evidence coverage and limits

The dashboard counts entities and relationships without attached evidence, entities without a supplied identity, unidentified entities, and service records whose supplied state is open.

All calculations use the active snapshot and current advanced filters. Values are descriptive counts, not new discoveries. A subnet label does not prove isolation or segmentation enforcement. A reported open service does not prove current reachability. Flow counts do not establish throughput or utilization. No missing values are filled with guesses.

## Responsive behavior and safety

The intelligence panels use responsive grids for desktop, tablet, and mobile layouts. Imported values are inserted as text through DOM text nodes; no report-provided HTML is executed. Existing offline bundle architecture, routes, report schemas, and 3D workbench remain unchanged.

## Validation

Added Chromium coverage for the new dashboard panels, missing subnet data, and explicit disclosure of analytical limits. The implementation still requires frontend bundle/syntax validation, Chromium browser tests, and Linux/Windows regression CI before K24 can be formally closed.
