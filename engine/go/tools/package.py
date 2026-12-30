#!/usr/bin/env python3
"""Create deterministic, installable SpectraScan Go Engine release archives."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
PACKAGER_VERSION = "1.0.0"
SOURCE_DATE_EPOCH = 0
IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION_PATTERN = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(" + IDENTIFIER + r"(?:\." + IDENTIFIER + r")*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SUPPORTED_TARGETS = {
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
}


class PackageError(ValueError):
    """Raised when release inputs are invalid or unsafe."""


def validate_version(version: str) -> str:
    if not VERSION_PATTERN.fullmatch(version):
        raise PackageError(f"version must be SemVer without a leading v: {version!r}")
    return version


def validate_target(goos: str, goarch: str) -> tuple[str, str]:
    target = (goos, goarch)
    if target not in SUPPORTED_TARGETS:
        supported = ", ".join(f"{os_name}/{arch}" for os_name, arch in sorted(SUPPORTED_TARGETS))
        raise PackageError(f"unsupported target {goos}/{goarch}; supported: {supported}")
    return target


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_regular_file(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise PackageError(f"{label} must be a regular non-symlink file: {path}")
    return path.read_bytes()


def build_metadata(
    version: str,
    commit: str,
    goos: str,
    goarch: str,
    go_version: str,
    executable_name: str,
    archive_format: str,
) -> bytes:
    document = {
        "archive_format": archive_format,
        "build": {
            "commit": commit,
            "go_version": go_version,
            "packager_version": PACKAGER_VERSION,
            "reproducible": True,
            "source_date_epoch": SOURCE_DATE_EPOCH,
        },
        "engine": "spectrascan-engine",
        "executable": executable_name,
        "license": "MIT",
        "schema": "spectrascan-go-engine-package/1.0",
        "target": {"arch": goarch, "os": goos},
        "version": version,
    }
    return (json.dumps(document, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_tar_gz(destination: Path, members: Iterable[tuple[str, bytes, int]]) -> None:
    with destination.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=SOURCE_DATE_EPOCH, compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name, payload, mode in sorted(members, key=lambda item: item[0]):
                    info = tarfile.TarInfo(name=name)
                    info.size = len(payload)
                    info.mode = mode
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = SOURCE_DATE_EPOCH
                    archive.addfile(info, io.BytesIO(payload))


def write_zip(destination: Path, members: Iterable[tuple[str, bytes, int]]) -> None:
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload, mode in sorted(members, key=lambda item: item[0]):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.flag_bits = 0
            archive.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def build_package(
    binary: Path,
    version: str,
    commit: str,
    goos: str,
    goarch: str,
    output_dir: Path,
    go_version: str = "unknown",
    repository_root: Path = REPOSITORY_ROOT,
) -> tuple[Path, Path]:
    version = validate_version(version)
    validate_target(goos, goarch)
    if not COMMIT_PATTERN.fullmatch(commit):
        raise PackageError("commit must be a full 40-character lowercase Git SHA")
    if not go_version or any(character.isspace() for character in go_version):
        raise PackageError("go_version must be a non-empty token without whitespace")

    executable_name = "spectrascan-engine.exe" if goos == "windows" else "spectrascan-engine"
    binary_bytes = read_regular_file(binary, "build output")
    if not binary_bytes:
        raise PackageError("build output is empty")
    expected_extension = ".exe" if goos == "windows" else ""
    if binary.suffix.lower() != expected_extension:
        raise PackageError(f"{goos} build output must use extension {expected_extension or '(none)'}")

    readme = read_regular_file(repository_root / "engine" / "go" / "README.md", "engine README")
    license_text = read_regular_file(repository_root / "LICENSE", "license")
    installer_name = "install.ps1" if goos == "windows" else "install.sh"
    installer_path = repository_root / "engine" / "go" / "packaging" / installer_name
    installer = read_regular_file(installer_path, "installer")

    archive_format = "zip" if goos == "windows" else "tar.gz"
    archive_name = f"spectrascan-engine_{version}_{goos}_{goarch}.{archive_format}"
    output_dir.mkdir(parents=True, exist_ok=True)
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise PackageError(f"output directory must be a real directory: {output_dir}")

    metadata = build_metadata(version, commit, goos, goarch, go_version, executable_name, archive_format)
    members = [
        (executable_name, binary_bytes, 0o755),
        ("README.md", readme, 0o644),
        ("LICENSE", license_text, 0o644),
        ("VERSION", (version + "\n").encode("ascii"), 0o644),
        ("BUILD-METADATA.json", metadata, 0o644),
        (installer_name, installer, 0o755 if goos != "windows" else 0o644),
    ]

    destination = output_dir / archive_name
    if destination.is_symlink():
        raise PackageError(f"refusing to replace a symlink: {destination}")
    temporary = output_dir / (archive_name + ".tmp")
    if temporary.exists() or temporary.is_symlink():
        temporary.unlink()
    try:
        if archive_format == "zip":
            write_zip(temporary, members)
        else:
            write_tar_gz(temporary, members)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()

    digest = sha256_file(destination)
    checksum_path = output_dir / (archive_name + ".sha256")
    if checksum_path.is_symlink():
        raise PackageError(f"refusing to replace a symlink: {checksum_path}")
    checksum_path.write_text(f"{digest}  {archive_name}\n", encoding="ascii")
    return destination, checksum_path


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--binary", required=True, type=Path, help="cross-compiled engine executable")
    result.add_argument("--version", required=True, help="SemVer without a leading v")
    result.add_argument("--commit", required=True, help="full 40-character commit SHA")
    result.add_argument("--os", required=True, choices=sorted({target[0] for target in SUPPORTED_TARGETS}))
    result.add_argument("--arch", required=True, choices=sorted({target[1] for target in SUPPORTED_TARGETS}))
    result.add_argument("--go-version", default="unknown", help="exact Go toolchain version used")
    result.add_argument("--output-dir", required=True, type=Path)
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        archive, checksum = build_package(
            binary=args.binary,
            version=args.version,
            commit=args.commit,
            goos=args.os,
            goarch=args.arch,
            output_dir=args.output_dir,
            go_version=args.go_version,
        )
    except (OSError, PackageError) as error:
        raise SystemExit(f"package failed: {error}") from error
    print(f"Package: {archive}")
    print(f"SHA-256: {checksum}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
