# UI-06 — Dashboard Redesign

**Scope:** Visual and information-architecture redesign of the K16/K24 operational and network-intelligence dashboard.

## Design goals

UI-06 makes the dashboard a readable investigation landing page rather than a collection of visually equal panels. The design retains the existing offline Workbench and all dashboard route contracts, adds no remote assets or runtime dependencies, and keeps the dashboard usable at phone, tablet and desktop widths.

## Information architecture

1. **Snapshot hero:** identifies the loaded snapshot and topology schema, and distinguishes snapshot-only, connecting, live, completed and interrupted stream states. An imported snapshot is not represented as an active scan.
2. **Operational metrics:** eight navigable cards for entities, relationships, services, findings, evidence records, directional flows, historical snapshots and analysis reports. Values use the active investigation filters where those filters apply.
3. **Finding triage:** a severity-ordered shortlist of supplied findings. Classification, confidence and evidence counts remain separately visible; no new severity or validation claims are created.
4. **Collection context:** report status, stream state, snapshot ID, schema version and supplied completion time. This is collection provenance, not a network-health score.
5. **Evidence timeline:** activity rows are generated only from supplied evidence/finding timestamps. Missing timestamps are not replaced with the current time or estimated dates.
6. **Network intelligence:** seven compact, accessible count charts for entity composition, evidence classification, relationship type, subnet labels, VLAN labels, traffic protocols and reported open services. Bars are relative within each individual chart and are not percentages of network capacity.
7. **Evidence coverage:** counts for records without attached evidence, entities without a supplied identity, unidentified entities and reported open service records, followed by explicit data-limit disclosures.

## Visual system and responsive behavior

- A snapshot-focused hero establishes context, with workspace shortcuts retained for the mobile navigation model.
- Operational metric cards use tabular numerals, restrained iconography and consistent interaction states.
- Finding rows use a severity-specific label plus text classification and confidence, rather than relying on color alone.
- Intelligence panels use bounded horizontal count bars with accessible meter names and values.
- Desktop uses a multi-column dashboard grid; tablet reduces the chart density; mobile stacks panels and preserves two-column KPI cards without horizontal scrolling.
- Mobile dashboard links to inspector destinations (details, findings, traffic, history, reports and overview) open the Inspector drawer automatically; canvas/workspace destinations remain in the main surface.
- Reduced-motion and forced-colors preferences are respected.
- Dynamic report values are inserted as text nodes. The module does not use HTML injection, remote requests, or external assets.

## Data integrity constraints

UI-06 is presentation and navigation work. It does not create a composite health/risk score, infer a scan result, manufacture trends, generate timestamps, infer subnet/VLAN membership, promote suspected exposures to confirmed ones, or treat flow counts as throughput. Reported open services do not establish current reachability; subnet/VLAN labels do not establish segmentation enforcement.

## Validation

Chromium coverage verifies:
- dashboard hierarchy and all eight metric cards;
- all seven intelligence panels and accessible count meters;
- explicit empty and missing-timestamp states;
- the dashboard's collection-state disclosure;
- mobile, tablet and desktop overflow boundaries;
- all existing dashboard workspace shortcuts and metric navigation.

The complete Python cross-platform CI matrix and dedicated Workbench browser workflow remain required.
