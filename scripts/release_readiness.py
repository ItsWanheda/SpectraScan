"""Deterministic release-readiness checks for SpectraScan 3.0.0.

The checker understands both the non-publishing development branch and the
stable release branch. It never creates tags, publishes releases, uploads
artifacts, or changes repository files.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z-]+)?$"
)
REQUIRED_FILES = (
    "README.md", "CHANGELOG.md", "LICENSE", "SECURITY.md", "VERSION",
    "pyproject.toml", "requirements.txt", "uv.lock", "SpectraScan.py",
    "engine/go/go.mod", "engine/go/tools/package.py",
    ".github/workflows/ci.yml", ".github/workflows/go-packaging.yml",
    ".github/workflows/release.yml",
    ".github/workflows/phase-k36-security-regression.yml",
    ".github/workflows/release-candidate.yml",
)
REQUIRED_DOCS = (
    "docs/remediation-workspace-k32.md", "docs/collaboration-k33.md",
    "docs/ui-advanced-k34.md", "docs/performance-optimization-k35.md",
    "docs/security-regression-k36.md", "docs/release-preparation-k37.md",
)


def _project_version(pyproject: str) -> str | None:
    section = re.search(r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", pyproject)
    if not section:
        return None
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', section.group(1))
    return match.group(1) if match else None


def _git_branch(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "branch", "--show-current"],
            cwd=root,
            text=True,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return ""
    return result.stdout.strip()


def check_release_readiness(root: Path = ROOT) -> dict:
    checks: list[dict] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    branch = _git_branch(root)
    missing = [name for name in REQUIRED_FILES + REQUIRED_DOCS if not (root / name).is_file()]
    record(
        "required release files and milestone documentation",
        not missing,
        "All required files present." if not missing else "Missing: " + ", ".join(missing),
    )

    try:
        version = (root / "VERSION").read_text(encoding="utf-8").strip()
        project = _project_version((root / "pyproject.toml").read_text(encoding="utf-8"))
        valid = bool(SEMVER.fullmatch(version)) and version == project
        record("SemVer and package metadata consistency", valid, f"VERSION={version}; pyproject={project!r}.")
    except OSError as exc:
        version = ""
        record("SemVer and package metadata consistency", False, str(exc))

    try:
        changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        roadmap = (root / "docs" / "ROADMAP-K1-K38.md").read_text(encoding="utf-8")
        changelog_head = changelog[:5000].casefold()
        readme_head = readme[:5000].casefold()
        roadmap_sections = all(f"## K{phase} " in roadmap for phase in range(32, 38))

        development_marked = (
            "development" in changelog_head
            and "not an official release" in changelog_head
            and "development" in readme_head
            and ("not an official release" in readme_head or "not yet an official release" in readme.casefold())
        )
        stable_marked = (
            "Version-3.0.0" in readme
            and "| 🏷️ Release version | `3.0.0` |" in readme
            and changelog.lstrip().startswith("## [3.0.0]")
            and "> **Release:**" in changelog[:1000]
            and "(development)" not in changelog[:160]
        )

        if branch == "feat/network-intelligence-3.0.0":
            messaging_ok = development_marked and roadmap_sections
            detail = "README/changelog identify a development build; K32–K37 roadmap records exist."
            check_name = "development-only release messaging"
        elif branch == "release/v3.0.0" or (not branch and stable_marked):
            messaging_ok = stable_marked and roadmap_sections
            detail = "README/changelog identify the stable 3.0.0 release; K32–K37 roadmap records exist."
            check_name = "stable release messaging"
        else:
            messaging_ok = False
            detail = f"Unsupported branch context {branch!r}; expected the 3.0.0 development or stable release branch."
            check_name = "version-appropriate release messaging"
        record(check_name, messaging_ok, detail)
    except OSError as exc:
        record("version-appropriate release messaging", False, str(exc))

    try:
        from modules.topology.frontend.build import build_frontend_bundle, read_frontend_manifest

        manifest = read_frontend_manifest()
        modules = manifest["modules"]
        bundle = build_frontend_bundle()
        size = len(bundle.encode("utf-8"))
        safe = (
            len(modules) == 31
            and modules[-1]["id"] == "interactions"
            and size <= 3 * 1024 * 1024
            and "</script" not in bundle.casefold()
        )
        record(
            "offline frontend assembly and size budget",
            safe,
            f"{len(modules)} modules; {size} UTF-8 bytes; 3 MiB maximum.",
        )
    except Exception as exc:
        record("offline frontend assembly and size budget", False, f"{type(exc).__name__}: {exc}")

    try:
        candidate = (root / ".github" / "workflows" / "release-candidate.yml").read_text(encoding="utf-8")
        publishing = (
            "createRelease" in candidate
            or "gh release" in candidate
            or "contents: write" in candidate
            or re.search(r"(?m)^\s+tags\s*:", candidate)
        )
        branch_only = "feat/network-intelligence-3.0.0" in candidate and "workflow_dispatch" in candidate
        record(
            "candidate workflow cannot publish",
            branch_only and not publishing,
            "Candidate workflow remains branch/manual only, read-only, and non-publishing.",
        )
    except OSError as exc:
        record("candidate workflow cannot publish", False, str(exc))

    try:
        release = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        has_tag_trigger = 'tags: ["v*"]' in release or '      - "v*"' in release
        tag_gated_publish = "if: startsWith(github.ref, 'refs/tags/v')" in release
        stable_branch_validation = 'branches: ["release/v3.0.0"]' in release
        publication_ok = has_tag_trigger and tag_gated_publish
        if branch == "release/v3.0.0":
            publication_ok = publication_ok and stable_branch_validation
        record(
            "official publishing remains tag-gated",
            bool(publication_ok),
            "Stable branch validation is separate; GitHub Release publication runs only for v* tags."
            if publication_ok
            else "Release workflow must validate the stable branch and publish only from v* tags.",
        )
    except OSError as exc:
        record("official publishing remains tag-gated", False, str(exc))

    return {"version": version, "ready": all(item["ok"] for item in checks), "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--run-tests", action="store_true", help="Run the full unittest suite after readiness checks.")
    parser.add_argument("--strict-git", action="store_true", help="Require a canonical 3.0.0 branch and a clean worktree.")
    args = parser.parse_args()
    report = check_release_readiness()

    if args.strict_git:
        try:
            branch = _git_branch(ROOT)
            dirty = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
            canonical = branch in {"feat/network-intelligence-3.0.0", "release/v3.0.0"}
            ok = canonical and not dirty
            report["checks"].append({
                "name": "canonical development/release branch and clean worktree",
                "ok": ok,
                "detail": f"branch={branch!r}; dirty={bool(dirty)}",
            })
        except (OSError, subprocess.CalledProcessError) as exc:
            report["checks"].append({
                "name": "canonical development/release branch and clean worktree",
                "ok": False,
                "detail": str(exc),
            })

    if args.run_tests:
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
            cwd=ROOT,
        )
        report["checks"].append({
            "name": "full unittest suite",
            "ok": result.returncode == 0,
            "detail": f"exit code {result.returncode}",
        })

    report["ready"] = all(item["ok"] for item in report["checks"])
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["checks"]:
            print(f"{'PASS' if item['ok'] else 'FAIL'}  {item['name']}: {item['detail']}")
        print()
        print(f"Release preparation: {'READY FOR REVIEW' if report['ready'] else 'NOT READY'} (version {report['version']})")
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
, section.group(1))
    return match.group(1) if match else None


def _git_branch(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "branch", "--show-current"],
            cwd=root,
            text=True,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return ""
    return result.stdout.strip()


def check_release_readiness(root: Path = ROOT) -> dict:
    checks: list[dict] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    branch = _git_branch(root)
    missing = [name for name in REQUIRED_FILES + REQUIRED_DOCS if not (root / name).is_file()]
    record(
        "required release files and milestone documentation",
        not missing,
        "All required files present." if not missing else "Missing: " + ", ".join(missing),
    )

    try:
        version = (root / "VERSION").read_text(encoding="utf-8").strip()
        project = _project_version((root / "pyproject.toml").read_text(encoding="utf-8"))
        valid = bool(SEMVER.fullmatch(version)) and version == project
        record("SemVer and package metadata consistency", valid, f"VERSION={version}; pyproject={project!r}.")
    except OSError as exc:
        version = ""
        record("SemVer and package metadata consistency", False, str(exc))

    try:
        changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        roadmap = (root / "docs" / "ROADMAP-K1-K38.md").read_text(encoding="utf-8")
        changelog_head = changelog[:5000].casefold()
        readme_head = readme[:5000].casefold()
        roadmap_sections = all(f"## K{phase} " in roadmap for phase in range(32, 38))

        development_marked = (
            "development" in changelog_head
            and "not an official release" in changelog_head
            and "development" in readme_head
            and ("not an official release" in readme_head or "not yet an official release" in readme.casefold())
        )
        stable_marked = (
            "Version-3.0.0" in readme
            and "| 🏷️ Release version | `3.0.0` |" in readme
            and changelog.lstrip().startswith("## [3.0.0]")
            and "> **Release:**" in changelog[:1000]
            and "(development)" not in changelog[:160]
        )

        if branch == "feat/network-intelligence-3.0.0":
            messaging_ok = development_marked and roadmap_sections
            detail = "README/changelog identify a development build; K32–K37 roadmap records exist."
            check_name = "development-only release messaging"
        elif branch == "release/v3.0.0" or (not branch and stable_marked):
            messaging_ok = stable_marked and roadmap_sections
            detail = "README/changelog identify the stable 3.0.0 release; K32–K37 roadmap records exist."
            check_name = "stable release messaging"
        else:
            messaging_ok = False
            detail = f"Unsupported branch context {branch!r}; expected the 3.0.0 development or stable release branch."
            check_name = "version-appropriate release messaging"
        record(check_name, messaging_ok, detail)
    except OSError as exc:
        record("version-appropriate release messaging", False, str(exc))

    try:
        from modules.topology.frontend.build import build_frontend_bundle, read_frontend_manifest

        manifest = read_frontend_manifest()
        modules = manifest["modules"]
        bundle = build_frontend_bundle()
        size = len(bundle.encode("utf-8"))
        safe = (
            len(modules) == 31
            and modules[-1]["id"] == "interactions"
            and size <= 3 * 1024 * 1024
            and "</script" not in bundle.casefold()
        )
        record(
            "offline frontend assembly and size budget",
            safe,
            f"{len(modules)} modules; {size} UTF-8 bytes; 3 MiB maximum.",
        )
    except Exception as exc:
        record("offline frontend assembly and size budget", False, f"{type(exc).__name__}: {exc}")

    try:
        candidate = (root / ".github" / "workflows" / "release-candidate.yml").read_text(encoding="utf-8")
        publishing = (
            "createRelease" in candidate
            or "gh release" in candidate
            or "contents: write" in candidate
            or re.search(r"(?m)^\\s+tags\\s*:", candidate)
        )
        branch_only = "feat/network-intelligence-3.0.0" in candidate and "workflow_dispatch" in candidate
        record(
            "candidate workflow cannot publish",
            branch_only and not publishing,
            "Candidate workflow remains branch/manual only, read-only, and non-publishing.",
        )
    except OSError as exc:
        record("candidate workflow cannot publish", False, str(exc))

    try:
        release = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        has_tag_trigger = 'tags: ["v*"]' in release or '      - "v*"' in release
        tag_gated_publish = "if: startsWith(github.ref, 'refs/tags/v')" in release
        stable_branch_validation = 'branches: ["release/v3.0.0"]' in release
        publication_ok = has_tag_trigger and tag_gated_publish
        if branch == "release/v3.0.0":
            publication_ok = publication_ok and stable_branch_validation
        record(
            "official publishing remains tag-gated",
            bool(publication_ok),
            "Stable branch validation is separate; GitHub Release publication runs only for v* tags."
            if publication_ok
            else "Release workflow must validate the stable branch and publish only from v* tags.",
        )
    except OSError as exc:
        record("official publishing remains tag-gated", False, str(exc))

    return {"version": version, "ready": all(item["ok"] for item in checks), "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--run-tests", action="store_true", help="Run the full unittest suite after readiness checks.")
    parser.add_argument("--strict-git", action="store_true", help="Require a canonical 3.0.0 branch and a clean worktree.")
    args = parser.parse_args()
    report = check_release_readiness()

    if args.strict_git:
        try:
            branch = _git_branch(ROOT)
            dirty = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
            canonical = branch in {"feat/network-intelligence-3.0.0", "release/v3.0.0"}
            ok = canonical and not dirty
            report["checks"].append({
                "name": "canonical development/release branch and clean worktree",
                "ok": ok,
                "detail": f"branch={branch!r}; dirty={bool(dirty)}",
            })
        except (OSError, subprocess.CalledProcessError) as exc:
            report["checks"].append({
                "name": "canonical development/release branch and clean worktree",
                "ok": False,
                "detail": str(exc),
            })

    if args.run_tests:
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
            cwd=ROOT,
        )
        report["checks"].append({
            "name": "full unittest suite",
            "ok": result.returncode == 0,
            "detail": f"exit code {result.returncode}",
        })

    report["ready"] = all(item["ok"] for item in report["checks"])
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["checks"]:
            print(f"{'PASS' if item['ok'] else 'FAIL'}  {item['name']}: {item['detail']}")
        print(f"\\nRelease preparation: {'READY FOR REVIEW' if report['ready'] else 'NOT READY'} (version {report['version']})")
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
