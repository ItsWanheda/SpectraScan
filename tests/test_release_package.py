"""Build, verify and smoke-test the distributable source archive."""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestReleasePackage(unittest.TestCase):
    def test_source_bundle_is_reproducible_and_runnable(self):
        with tempfile.TemporaryDirectory() as temp:
            output_dir = Path(temp)
            command = [
                sys.executable,
                str(ROOT / "scripts" / "build_release.py"),
                "--output-dir",
                str(output_dir),
            ]
            first = subprocess.run(
                command, cwd=ROOT, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            archive_path = Path(first.stdout.strip())
            self.assertTrue(archive_path.is_file())
            first_bytes = archive_path.read_bytes()

            second = subprocess.run(
                command, cwd=ROOT, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(archive_path.read_bytes(), first_bytes)

            with zipfile.ZipFile(archive_path) as archive:
                names = archive.namelist()
                roots = {name.split("/", 1)[0] for name in names}
                self.assertEqual(len(roots), 1)
                root = next(iter(roots))
                self.assertIn(f"{root}/SpectraScan.py", names)
                self.assertIn(f"{root}/modules/resource_limits.py", names)
                self.assertIn(f"{root}/modules/brute_forcer.py", names)
                manifest = archive.read(f"{root}/MANIFEST.sha256").decode("utf-8")
                for line in manifest.splitlines():
                    digest, relative = line.split("  ", 1)
                    self.assertRegex(digest, r"^[0-9a-f]{64}$")
                    data = archive.read(f"{root}/{relative}")
                    self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                archive.extractall(output_dir / "extracted")

            extracted_root = output_dir / "extracted" / root
            smoke = subprocess.run(
                [sys.executable, "SpectraScan.py", "--version"],
                cwd=extracted_root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
            self.assertEqual(smoke.returncode, 0, smoke.stderr)
            self.assertEqual(smoke.stdout.strip(), f"SpectraScan {version}")


if __name__ == "__main__":
    unittest.main()
