from __future__ import annotations

import hashlib
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import package as package_tool


class PackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "engine/go/packaging").mkdir(parents=True)
        (self.root / "LICENSE").write_text("MIT license fixture\n", encoding="utf-8")
        (self.root / "engine/go/README.md").write_text("Engine package fixture\n", encoding="utf-8")
        (self.root / "engine/go/packaging/install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.root / "engine/go/packaging/install.ps1").write_text("Write-Output 'install'\n", encoding="utf-8")
        self.commit = "0123456789abcdef0123456789abcdef01234567"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def binary(self, name: str = "spectrascan-engine") -> Path:
        path = self.root / name
        path.write_bytes(b"deterministic fixture executable\x00\x01")
        if os.name != "nt":
            path.chmod(0o755)
        return path

    def test_tar_package_is_byte_for_byte_reproducible(self) -> None:
        binary = self.binary()
        first, checksum_a = package_tool.build_package(
            binary, "3.0.0-rc.1", self.commit, "linux", "amd64", self.root / "first",
            go_version="go1.27.5", repository_root=self.root,
        )
        second, checksum_b = package_tool.build_package(
            binary, "3.0.0-rc.1", self.commit, "linux", "amd64", self.root / "second",
            go_version="go1.27.5", repository_root=self.root,
        )
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(hashlib.sha256(first.read_bytes()).hexdigest(), checksum_a.read_text().split()[0])
        self.assertEqual(checksum_a.read_text().split()[0], checksum_b.read_text().split()[0])
        with tarfile.open(first, "r:gz") as archive:
            self.assertEqual(
                set(archive.getnames()),
                {"spectrascan-engine", "README.md", "LICENSE", "VERSION", "BUILD-METADATA.json", "install.sh"},
            )
            self.assertEqual(archive.getmember("spectrascan-engine").mode & 0o777, 0o755)
            metadata = json.load(archive.extractfile("BUILD-METADATA.json"))
            self.assertEqual(metadata["version"], "3.0.0-rc.1")
            self.assertEqual(metadata["target"], {"arch": "amd64", "os": "linux"})
            self.assertEqual(metadata["build"]["commit"], self.commit)
            self.assertTrue(metadata["build"]["reproducible"])

    def test_windows_package_is_zip_with_windows_installer(self) -> None:
        archive_path, checksum_path = package_tool.build_package(
            self.binary("spectrascan-engine.exe"), "3.0.0", self.commit, "windows", "arm64",
            self.root / "windows", go_version="go1.27.5", repository_root=self.root,
        )
        self.assertTrue(archive_path.name.endswith(".zip"))
        self.assertTrue(checksum_path.is_file())
        with zipfile.ZipFile(archive_path) as archive:
            names = set(archive.namelist())
            self.assertIn("spectrascan-engine.exe", names)
            self.assertIn("install.ps1", names)
            self.assertNotIn("install.sh", names)
            self.assertIn("BUILD-METADATA.json", names)

    def test_rejects_invalid_version_target_and_commit(self) -> None:
        binary = self.binary()
        with self.assertRaises(package_tool.PackageError):
            package_tool.build_package(binary, "v3.0.0", self.commit, "linux", "amd64", self.root / "out", repository_root=self.root)
        with self.assertRaises(package_tool.PackageError):
            package_tool.build_package(binary, "3.0.0", self.commit, "freebsd", "amd64", self.root / "out", repository_root=self.root)
        with self.assertRaises(package_tool.PackageError):
            package_tool.build_package(binary, "3.0.0", "bad", "linux", "amd64", self.root / "out", repository_root=self.root)

    def test_rejects_symlinked_binary(self) -> None:
        binary = self.binary()
        link = self.root / "linked-engine"
        try:
            link.symlink_to(binary)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with self.assertRaises(package_tool.PackageError):
            package_tool.build_package(link, "3.0.0", self.commit, "linux", "amd64", self.root / "out", repository_root=self.root)


if __name__ == "__main__":
    unittest.main()
