# UI-17 — Full roadmap completion and release acceptance

## Acceptance scope

UI-17 is the final acceptance milestone for UI-01 through UI-17. It consolidates the earlier work; it does not introduce a release tag, merge a release branch, or publish a GitHub Release.

## Required exact-commit checks

1. **Cross-platform Python:** Python 3.10, 3.11 and 3.12 on Ubuntu, Windows and macOS.
2. **Browser:** Chromium tests for desktop, tablet and narrow mobile; fail on uncaught page errors, broken interactions or horizontal overflow.
3. **Security:** Bandit, pip-audit, offline frontend security checks, safe manifest/bundle validation and bounded local storage.
4. **Go:** module verification, tests and vet on Ubuntu, Windows and macOS; race detector on Ubuntu.
5. **Compatibility:** CLI version/help, report-v1 schema, importer behavior, backward compatibility and release package reproducibility.
6. **Release preflight:** SemVer, docs, stable/development messaging, candidate workflow non-publication and tag-gated official release.

## Acceptance rules

- All required checks must run against the same commit SHA.
- All required jobs must complete with success. Queued, cancelled, skipped, stale or partial results are not passes.
- Do not weaken assertions or skip a failing platform to manufacture a green result.
- Fix defects, commit the correction and rerun the full affected matrix.
- A release-readiness report is not a substitute for human review.

## Release boundary

After every UI milestone and exact-commit CI gate passes, the final PR may be opened from `feat/ui-01-ui-05-workbench-foundation` to `release/v3.0.0`. Actual publication remains controlled by the separate `v*` tag workflow.
