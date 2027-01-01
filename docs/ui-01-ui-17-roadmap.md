# SpectraScan Workbench UI Roadmap — UI-01 through UI-17

## Delivery contract

The active integration branch is `feat/ui-01-ui-05-workbench-foundation`. Complete and validate the full UI sequence on this branch before opening one final pull request into `release/v3.0.0`. Do not merge intermediate UI pull requests directly into the release branch.

Each milestone must preserve the offline, self-contained Workbench; deterministic frontend bundling; report evidence and provenance; and the distinction between observed, validated, inferred and historical data. No UI may upgrade a suspicion into a confirmed vulnerability, exposure, reachability or remediation claim.

## Milestone sequence

| Milestone | Scope | Current integration status |
|---|---|---|
| UI-01 | Design tokens and semantic interaction states | Implemented on active branch |
| UI-02 | Application shell and navigation | Implemented on active branch |
| UI-03 | Loading, empty, error, partial and import lifecycle states | Implemented on active branch |
| UI-04 | IPv4/IPv6 CIDR membership and canonical address handling | Implemented on active branch |
| UI-05 | Modular native, Nmap XML, Masscan JSON and structured CSV importers | Implemented on active branch |
| UI-06 | Operational and network-intelligence dashboard | Implemented on active branch |
| UI-07 | Asset inventory and evidence-aware finding review | Implemented on active branch |
| UI-08 | Service inventory and directional-flow explorer | Implemented on active branch |
| UI-09 | 3D scene visual redesign and real-report scene integration | Implemented on release branch; integration/acceptance pending |
| UI-10 | 3D interaction, selection, context actions, layers and inspector | Implemented on release branch; integration/acceptance pending |
| UI-11 | Centralized animation/effects system and reduced-motion behavior | Implemented on `feat/ui-11-animation-effects`; integration/acceptance pending |
| UI-12 | Traffic and attack-path investigation experience | Pending |
| UI-13 | Investigation workspace and historical timeline experience | Pending |
| UI-14 | Report review, export and evidence-preserving output experience | Pending |
| UI-15 | Responsive behavior and accessibility hardening | Pending |
| UI-16 | Frontend performance, rendering efficiency and lifecycle optimization | Pending |
| UI-17 | Full regression, cross-platform CI and release acceptance | Pending |

## Acceptance gates

Every milestone must include:

1. Functional tests for its user-visible behavior and negative/error cases.
2. Browser tests at desktop, tablet and narrow mobile widths, including keyboard interaction where relevant.
3. No browser-console errors, uncaught exceptions, or broken controls.
4. Evidence integrity checks: no invented timestamps, relationships, packet details, reachability, exposure or finding confidence.
5. Deterministic offline bundle checks, manifest dependency validation and size-budget checks.
6. Python regression suite and required Ubuntu + Windows CI. macOS is not a release acceptance gate.
7. Updated milestone documentation describing implemented behavior, limits and validation evidence.

## Integration and release sequence

- Keep active UI development on `feat/ui-01-ui-05-workbench-foundation`.
- Integrate UI-09 through UI-11 into that branch without losing UI-01 through UI-08 importer, dashboard, inventory or flow work.
- Complete UI-12 through UI-16 in order, updating this status table as each milestone is implemented and validated.
- UI-17 is the final release-quality gate. Fix every required Ubuntu and Windows failure; do not waive regressions by weakening assertions.
- Only after UI-01 through UI-17 pass their acceptance gates, open the final pull request from `feat/ui-01-ui-05-workbench-foundation` to `release/v3.0.0`.
