"""Deterministic UI-16/UI-17 frontend security and release preflight."""
from __future__ import annotations

import json
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.topology.frontend.build import build_frontend_bundle, read_frontend_manifest
LOCAL_MODULES = ("remediation-workspace.js", "collaboration.js", "ui-advanced.js", "performance.js")
FORBIDDEN = (
    "fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "navigator.sendBeacon",
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write(", "eval(", "new Function(",
)


def check_workbench_quality(root: Path = ROOT) -> dict:
    checks = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    frontend = root / "modules" / "topology" / "frontend"
    try:
        manifest = read_frontend_manifest(frontend)
        bundle = build_frontend_bundle(frontend)
        module_count = len(manifest["modules"])
        size = len(bundle.encode("utf-8"))
        record("deterministic offline bundle", module_count == 32 and size <= 3 * 1024 * 1024 and "</script" not in bundle.casefold(),
               f"{module_count} modules; {size} bytes; 3 MiB ceiling.")
    except Exception as exc:
        record("deterministic offline bundle", False, f"{type(exc).__name__}: {exc}")

    findings = []
    for filename in LOCAL_MODULES:
        try:
            source = (frontend / filename).read_text(encoding="utf-8")
        except OSError as exc:
            findings.append(f"{filename}: {exc}")
            continue
        for token in FORBIDDEN:
            if token.casefold() in source.casefold():
                findings.append(f"{filename}: forbidden construct {token}")
    record("local workspace transport and HTML execution boundary", not findings,
           "No forbidden transport or dynamic HTML/code sink in audited local modules." if not findings else "; ".join(findings))

    try:
        ui = (frontend / "ui-advanced.js").read_text(encoding="utf-8")
        bounded = "UI_ADVANCED_MAX_STORAGE_BYTES=512*1024" in ui and "Saved workspace data exceeds the 512 KiB limit." in ui
        record("saved-view storage bound", bounded, "Schema-validated local storage is capped at 512 KiB." if bounded else "512 KiB load/persist guard is missing.")
    except OSError as exc:
        record("saved-view storage bound", False, str(exc))

    workflows = (
        root / ".github" / "workflows" / "ci.yml",
        root / ".github" / "workflows" / "phase-k36-security-regression.yml",
        root / ".github" / "workflows" / "release-candidate.yml",
    )
    missing_os = []
    for path in workflows:
        try:
            content = path.read_text(encoding="utf-8")
            for os_name in ("ubuntu-latest", "windows-latest", "macos-latest"):
                if os_name not in content:
                    missing_os.append(f"{path.name}: {os_name}")
        except OSError as exc:
            missing_os.append(f"{path.name}: {exc}")
    record("three-platform release matrix", not missing_os,
           "Ubuntu, Windows and macOS are present in CI and candidate workflows." if not missing_os else "; ".join(missing_os))

    ready = all(item["ok"] for item in checks)
    summary = " | ".join(("PASS" if item["ok"] else "FAIL") + " " + item["name"] for item in checks)
    return {"ready": ready, "checks": checks, "summary": summary}


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = check_workbench_quality()
    print(json.dumps(report, indent=2) if args.json else report["summary"])
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
