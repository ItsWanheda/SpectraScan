# SpectraScan Workbench UI Roadmap — UI-01 through UI-17

## Delivery contract

The active integration branch is `feat/ui-01-ui-05-workbench-foundation`. UI-01 through UI-17 are implemented on this branch. Preserve the offline, self-contained Workbench, deterministic frontend bundling and report provenance. Keep observed, validated, inferred and historical data distinct. No UI may upgrade suspicion into confirmed vulnerability, exposure, reachability or remediation.

## Milestone status

| Milestone | Scope | Status |
|---|---|---|
| UI-01 | Design tokens and semantic interaction states | Implemented |
| UI-02 | Application shell and navigation | Implemented |
| UI-03 | Loading, empty, error, partial and import lifecycle states | Implemented |
| UI-04 | IPv4/IPv6 CIDR membership and canonical address handling | Implemented |
| UI-05 | Modular native, Nmap XML, Masscan JSON and structured CSV importers | Implemented |
| UI-06 | Operational and network-intelligence dashboard | Implemented |
| UI-07 | Asset inventory and evidence-aware finding review | Implemented |
| UI-08 | Service inventory and directional-flow explorer | Implemented |
| UI-09 | 3D scene redesign and real-report scene integration | Implemented on active branch |
| UI-10 | 3D interaction, selection, context actions, layers and inspector | Implemented on active branch |
| UI-11 | Centralized animation/effects and reduced-motion behavior | Implemented on active branch |
| UI-12 | Advanced 3D scene intelligence and camera presets | Implemented |
| UI-13 | Evidence-qualified topology intelligence and structural metrics | Implemented |
| UI-14 | Investigation evidence ledger, bookmarks and case export | Implemented |
| UI-15 | Responsive and accessibility refinement | Implemented |
| UI-16 | Performance, storage bounds, lifecycle and security hardening | Implemented |
| UI-17 | Full regression, cross-platform CI and release acceptance | Implemented; final CI gate required |

## UI-16 acceptance

- Saved-view persistence validates schema and enforces a 512 KiB serialized-storage ceiling.
- Local workspace data remains same-origin and local; no new remote transport or dynamic HTML execution is introduced.
- Performance diagnostics disclose topology size, local storage size and active motion count without claiming device FPS.
- Motion remains lifecycle-managed and respects OS and user reduced-motion preferences.
- Existing frontend bundle determinism, module count and 3 MiB size budget remain enforced.

## UI-17 acceptance

- Run locked dependency verification, compile/import/CLI smoke tests and the complete Python regression suite.
- Run Ubuntu, Windows and macOS across Python 3.10, 3.11 and 3.12.
- Run Chromium browser tests at desktop, tablet and mobile widths.
- Run Bandit, pip-audit, Go unit/vet/race checks and authorization regressions.
- Run deterministic offline frontend and release-readiness checks on the exact candidate commit.
- Review compatibility, support policy, evidence semantics and release notes.
- No cancelled, skipped, queued, stale-commit or partial workflow result counts as a pass.

## Integration and release sequence

All UI work stays on `feat/ui-01-ui-05-workbench-foundation`. After UI-01 through UI-17 pass on the same commit, open one final pull request into `release/v3.0.0`. Do not merge intermediate work or publish a release from this branch. Official publication remains tag-gated by the separate release workflow.
