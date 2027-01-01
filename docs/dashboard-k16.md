# K16 — Dashboard

**Status: implementation committed; CI validation pending.**

K16 adds an operational landing dashboard to the self-contained offline investigation workbench. The dashboard's visual presentation is subsequently refreshed by UI-06; the original K16 data and navigation contracts remain in force. It is generated exclusively from the normalized topology/report payload and existing live discovery/traffic stream state.

## Operational metrics

The dashboard reports entity and relationship counts, service and reported-open-service counts, security finding and critical/high severity counts, evidence records attached to graph entities and relationships, imported/streamed directional flow counts, available historical snapshots, and additional analysis reports.

Metric cards navigate to existing investigation views. The dashboard does not create or infer missing entities, services, findings, traffic, or scan results.

## Collection health and activity

The health panel distinguishes report status, current stream state, snapshot identity, and reported completion time. It does not treat an imported snapshot as a running scan.

Recent activity is built from supplied evidence timestamps and finding timestamps. Records without timestamps are not assigned fabricated dates. When no timestamped evidence exists, the dashboard states that activity timing is unavailable.

## Architecture and interaction

- Added a separate dashboard frontend module in the deterministic offline bundle.
- Added an allowlisted dashboard route and made it the landing view. Existing topology, findings, traffic, history, reports and overview routes remain available.
- Added top-level Dashboard and Topology navigation. The dashboard occupies the main workspace rather than the narrow inspector.
- Dashboard metrics link to existing views; findings can be opened from the priority list.
- Dashboard content refreshes when discovery, asset, traffic or completion events update workbench data.
- Existing report schema, Python normalization, evidence semantics, CLI output and offline file-based operation are unchanged.

## Validation

Chromium tests cover dashboard route/bootstrap, metric population from the synthetic fixture, priority finding rendering, navigation to findings and back to the dashboard. Existing responsive layout, router, lifecycle, topology and Python compatibility tests remain required.
