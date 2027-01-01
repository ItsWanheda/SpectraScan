# K36 — Security & Regression

## Review scope

K36 adds a dedicated cross-platform gate for the K32–K35 workbench changes and keeps the existing application and Go engine contracts in the regression path.

## Security controls checked

- The deterministic frontend manifest and offline bundle are validated and size-bounded.
- New K32–K35 workspace modules are checked for untrusted HTML injection sinks and dynamic code execution constructs.
- The local workspaces are checked for accidental remote transport APIs. K33 BroadcastChannel and browser storage remain same-origin local mechanisms, not server communications.
- K32 imports must retain the planning_only invariant, bounded source evidence, bounded audit/notes, valid status/approval records and bounded JSON packages.
- K33 participant names and role labels remain unauthenticated metadata; the local role UI is not authorization.
- K35 worker and animation-frame resources are required to have synchronous fallback or lifecycle cleanup.
- Existing Go discovery authorization tests run as part of the Go test matrix.

## Required CI jobs

1. Python full regression on Ubuntu, Windows and macOS with Python 3.10, 3.11 and 3.12, locked dependencies and CLI smoke tests.
2. Bandit and pip-audit on Ubuntu/Python 3.12.
3. Go module verification, unit tests, authorization tests and vet on Ubuntu, Windows and macOS; race detector on Ubuntu.
4. Chromium workbench regression, including responsive viewer behavior, K32 remediation approvals, K33 case comments/roles, K34 saved views/accessibility and K35 pagination/performance route.

## Acceptance rule

K36 is accepted only when every required Python, security, Go and Chromium job passes for the same commit. Queued, skipped, cancelled, partially successful or stale commit runs do not count as a passing gate. This workflow does not certify untested external deployments or replace a human security review.
