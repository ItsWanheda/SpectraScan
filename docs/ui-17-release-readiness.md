# K37 / UI-17 — Release preparation and final acceptance

## Purpose

Prepare a reviewable SpectraScan 3.0.0 candidate without publishing it or creating a version tag.

## Deterministic preflight

Run from the repository root:

```bash
python scripts/check_workbench_quality.py
python scripts/release_readiness.py
python scripts/release_readiness.py --json
python scripts/release_readiness.py --run-tests
```

The preflight checks required UI/K milestones, SemVer agreement, stable/development messaging, the offline frontend manifest and bundle, local-workspace security constraints, the 512 KiB saved-view storage bound, and the non-publishing candidate / tag-gated release separation.

## Required exact-commit CI

- Python full regression and smoke tests: Ubuntu, Windows and macOS; Python 3.10, 3.11 and 3.12.
- Chromium browser regression: desktop, tablet and narrow mobile.
- Bandit and pip-audit.
- Go module verification, unit tests and vet on Ubuntu, Windows and macOS; race detector on Ubuntu.
- Frontend deterministic bundle and security regression.
- CLI version, topology command help, report schema and backward-compatibility checks.

A green result from another commit does not satisfy this gate. A workflow still running, cancelled, skipped or partially successful is not green.

## Release boundaries

The candidate workflow is branch/manual, read-only and non-publishing. It may create review artifacts only. The official workflow remains separately gated by a `v*` tag and validates the stable `release/v3.0.0` branch. UI-17 does not create the tag, open/merge the release PR, or publish a GitHub Release.

## Final checklist

- UI-01 through UI-17 documentation and regression coverage are present.
- Python 3.10/3.11/3.12 pass on Ubuntu, Windows and macOS.
- Browser, Go, security and dependency gates pass on the exact candidate.
- Release readiness reports every check PASS.
- Human review confirms the 3.0.x stable / 2.6.x legacy-supported policy and release notes.
- Final PR is opened from `feat/ui-01-ui-05-workbench-foundation` to `release/v3.0.0` only after all gates pass.
