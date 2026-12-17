#!/usr/bin/env python3
"""Build a reproducible SpectraScan source release archive."""
from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROOT_FILES = (
    "README.md", "LICENSE", "CHANGELOG.md", "VERSION", "SpectraScan.py",
    "pyproject.toml", "requirements.txt", "uv.lock", "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md", "SECURITY.md",
)
SOURCE_DIRS = ("modules", "docs", "examples", "benchmarks", "schemas")
ZIP_TIMESTAMP = (2020, 1, 1, 0, 0, 0)


def _collect_files(root: Path) -> list[Path]:
    files: set[Path] = set()
    for name in ROOT_FILES:
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"required release file is missing or unsafe: {name}")
        files.add(path)

    for directory in SOURCE_DIRS:
        base = root / directory
        if not base.is_dir() or base.is_symlink():
            raise FileNotFoundError(f"required release directory is missing or unsafe: {directory}")
        for path in base.rglob("*"):
            if path.is_symlink():
                raise ValueError(f"symlinks are not allowed in source archives: {path.relative_to(root)}")
            if path.is_file() and path.suffix not in {".pyc", ".pyo"} and "__pycache__" not in path.parts:
                files.add(path)
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


def build_source_archive(output_dir: Path, root: Path = ROOT) -> Path:
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z0-9.-]+)?", version):
        raise ValueError("VERSION must contain a valid release version")
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject)
    if not match or match.group(1) != version:
        raise ValueError("VERSION and pyproject.toml project.version must match")

    files = _collect_files(root)
    prefix = f"SpectraScan-{version}"
    payloads = [
        (f"{prefix}/{path.relative_to(root).as_posix()}", path.read_bytes())
        for path in files
    ]
    manifest = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name.removeprefix(prefix + '/')}\n"
        for name, data in payloads
    ).encode("utf-8")
    payloads.append((f"{prefix}/MANIFEST.sha256", manifest))

    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{prefix}-source.zip"
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in payloads:
            info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            info.create_system = 3
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return output_path


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args(argv)
    try:
        archive = build_source_archive(args.output_dir)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(archive)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
