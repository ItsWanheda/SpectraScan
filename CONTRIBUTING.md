# Contributing to SpectraScan

Thank you for helping improve SpectraScan, a Python-based network reconnaissance and security-assessment toolkit. Contributions should preserve the project's focus on authorized testing, bounded operations, evidence-based results, and cross-platform reliability.

By contributing, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before opening an issue

- Search existing issues and discussions for duplicates.
- Use the issue templates where applicable.
- Include the affected commit/version, Python version, operating system, relevant command/module, expected behavior, actual behavior, and concise reproduction steps.
- Remove API keys, passwords, tokens, personal information, and sensitive target details from logs.

## Development environment

- Python **3.10 or newer**.
- Work in a virtual environment.
- Install project dependencies with `python -m pip install -r requirements.txt`.
- For locked development dependencies, use the repository's `uv.lock` and the documented `uv` workflow.

Example setup:

```bash
python -m venv .venv
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

## Development expectations

- Keep changes focused and avoid unrelated refactors.
- Preserve the existing public CLI and module interfaces unless a change is intentional and documented.
- Validate targets, configuration, numeric limits, file paths, and remote protocol data at trust boundaries.
- Bound socket, subprocess, HTTP, parser, collection, and output operations.
- Propagate finite timeouts and shared cancellation context where supported.
- Close sockets, responses, files, sessions, and subprocess resources reliably.
- Return structured errors; do not silently turn failures into successful or complete scan results.
- Keep service observations separate from vulnerability findings. A port, banner, or version match alone is not proof of a vulnerability.
- Do not add secrets, live credentials, or real target data to the repository.
- Keep active testing limited to systems you own or are explicitly authorized to assess.

## Tests and quality checks

Run the complete regression suite before submitting a pull request:

```bash
python -m compileall -q SpectraScan.py modules tests
python -m unittest discover -s tests -p "test_*.py"
```

Run the focused tests relevant to your change as well. For security-sensitive changes, run the available Bandit and dependency-audit checks used by CI. Do not claim cross-platform compatibility based only on a local run; CI must validate the supported operating-system/Python matrix.

Tests should be deterministic and should not require public internet access or third-party services. Use fake sockets, local loopback services, fixtures, and mocked provider responses where practical.

## Protocol and scanner changes

For protocol adapters and parsers, add tests for:

- Valid frames and representative server responses
- Truncated, malformed, oversized, and inconsistent messages
- Invalid lengths, identifiers, and response correlation
- Timeouts, interrupted connections, cancellation, and cleanup
- Bounded resource use and structured failure results

Adapters should use supplied finite timeouts for every network operation and should check shared cancellation context between operations when supported.

## Pull requests

- Explain the problem, implementation, compatibility impact, and security considerations.
- List the tests and checks actually run, including any checks not run.
- Update README, CHANGELOG, SECURITY, or the technical documentation when behavior, support policy, CLI usage, or security assumptions change.
- Keep release metadata consistent. Do not update `VERSION`, package metadata, tags, or release claims before the release gates are approved.
- Keep changes on the appropriate feature/release branch. Do not push development work directly to `main` unless explicitly authorized by the maintainers.

## Commit messages

Use clear Conventional Commit prefixes where practical:

- `feat:` for user-facing capabilities
- `fix:` for bug fixes
- `docs:` for documentation changes
- `refactor:` for behavior-preserving code restructuring
- `test:` for tests
- `chore:` for maintenance and tooling

## License

By submitting a contribution, you agree that it may be distributed under the project's MIT License.
