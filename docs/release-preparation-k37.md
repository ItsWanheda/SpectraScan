# K37 — Release Preparation

## Purpose

K37 prepares a reviewable SpectraScan 3.0.0 release candidate. It does not create a version tag, publish a GitHub Release, or grant the candidate workflow write permissions.

## Readiness checker

Run from the repository root:

    python scripts/release_readiness.py
    python scripts/release_readiness.py --json
    python scripts/release_readiness.py --run-tests

Optional local finalization check:

    python scripts/release_readiness.py --strict-git

The checker verifies SemVer agreement between VERSION and pyproject.toml, mandatory project files and K32–K37 docs, frontend manifest/bundle safety and the 3 MiB budget, branch-appropriate README/changelog status, the tag-gated release workflow and the non-publishing candidate workflow. It expects development wording on feat/network-intelligence-3.0.0 and stable release wording on release/v3.0.0. --run-tests adds the full unittest discovery run; --strict-git accepts either canonical branch and requires a clean worktree.

## Candidate workflow

The release-candidate workflow runs on the development branch or by manual dispatch. It validates Python 3.10/3.12 on Ubuntu/Windows, runs the full Python suite and CLI/report compatibility checks, then creates six reproducible Go engine packages (Linux, Windows and macOS; amd64 and arm64) with SHA-256 sidecars. A source archive and checksum manifest are also uploaded as short-lived workflow artifacts. The separate release workflow validates release/v3.0.0 and rebuilds all release assets; actual publication remains tag-triggered.

These artifacts are CI review outputs, not a public release or signed attestation. The existing .github/workflows/release.yml remains the separate v* tag-triggered publication workflow.

## Acceptance checklist

- K32–K36 gates all pass for the exact release-candidate commit.
- Python package metadata and VERSION match the intended release.
- The development branch keeps development status; the stable release branch has versioned release notes and is validated before tagging.
- Frontend bundle assembly and offline browser tests pass.
- Python 3.10/3.12 and Go cross-platform regression jobs pass.
- All six Go package artifacts and checksums are available and reproducible.
- Source archive and checksum manifest match the validated commit.
- Human review of compatibility, security boundaries, support policy and release notes is complete.

K37 prepares the V3.0.0 candidate and release assets. K38 and the expanded platform roadmap are reserved for V4, after V3.0.0 is published.
