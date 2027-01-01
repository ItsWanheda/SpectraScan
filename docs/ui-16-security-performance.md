# K36 / UI-16 — Security and regression hardening

## Scope

This gate covers the complete workbench and the Python/Go application contracts. It complements, rather than replaces, manual security review.

## Required controls

- Deterministic offline frontend manifest, dependency ordering, UTF-8 validation and a 3 MiB bundle ceiling.
- No dynamic code execution, dynamic HTML injection sinks or remote browser transports in local workspace modules.
- Saved-view data schema validation, 50-view / 20-condition bounds and a 512 KiB serialized-storage ceiling. Storage failures are surfaced without crashing the workbench.
- Reduced-motion changes finish active animations and are observed by camera/selection transitions; scheduled work is lifecycle-disposed.
- Evidence provenance and observed/inferred classifications remain unchanged by visualization, bookmarks and export.
- Existing remediation remains planning-only and requires distinct named reviewer approval; collaboration roles remain local metadata, not authentication.
- Go discovery authorization, input limits, race and cross-platform behavior remain in regression.

## Required CI

1. Python 3.10, 3.11 and 3.12 on Ubuntu, Windows and macOS.
2. Bandit and pip-audit on Ubuntu.
3. Go module verification, tests and vet on Ubuntu, Windows and macOS; race detector on Ubuntu.
4. Chromium workbench regression on desktop, tablet and narrow mobile widths.
5. Frontend security/bundle checks and complete Python regression on the same commit.

## Acceptance

Every required job must pass on the exact candidate commit. Cancelled, skipped, stale, queued or partially successful jobs do not pass. This gate is not a formal penetration test, WCAG certification or guarantee about external deployment environments.
