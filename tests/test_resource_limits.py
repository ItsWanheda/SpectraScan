"""Validation and configuration tests for process memory limits."""
import json
import tempfile
import unittest
from pathlib import Path

from modules.resource_limits import (
    MAX_MEMORY_LIMIT_MB,
    MIN_MEMORY_LIMIT_MB,
    validate_memory_limit_mb,
)
from modules.scan_config import load_scan_config_file


class TestProcessMemoryLimitValidation(unittest.TestCase):
    def test_valid_bounds_are_accepted(self):
        self.assertEqual(validate_memory_limit_mb(MIN_MEMORY_LIMIT_MB), MIN_MEMORY_LIMIT_MB)
        self.assertEqual(validate_memory_limit_mb(MAX_MEMORY_LIMIT_MB), MAX_MEMORY_LIMIT_MB)

    def test_invalid_values_are_rejected(self):
        for value in (True, False, 127, 65537, 1.5, "512", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_memory_limit_mb(value)

    def test_posix_limit_is_installed_in_a_child_process(self):
        import subprocess
        import sys

        if sys.platform == "win32":
            self.skipTest("POSIX RLIMIT_AS is unavailable on Windows")
        try:
            import resource
        except ImportError:
            self.skipTest("resource module is unavailable on this POSIX platform")
        if not hasattr(resource, "RLIMIT_AS"):
            self.skipTest("this POSIX platform does not expose RLIMIT_AS")
        script = (
            "import json, resource, sys\n"
            "from modules.resource_limits import apply_process_memory_limit, MemoryLimitError\n"
            "if sys.platform == 'darwin':\n"
            "    try:\n"
            "        apply_process_memory_limit(4096)\n"
            "    except MemoryLimitError as exc:\n"
            "        print(json.dumps({'unsupported': True, 'reason': str(exc)}))\n"
            "    else:\n"
            "        raise SystemExit('macOS memory limit unexpectedly reported as supported')\n"
            "else:\n"
            "    original_hard = resource.getrlimit(resource.RLIMIT_AS)[1]\n"
            "    result = apply_process_memory_limit(4096)\n"
            "    soft, hard = resource.getrlimit(resource.RLIMIT_AS)\n"
            "    unlimited = (resource.RLIM_INFINITY, -1)\n"
            "    hard_unchanged = hard == original_hard or (hard in unlimited and original_hard in unlimited)\n"
            "    print(json.dumps({'result': result, 'soft': soft, 'hard': hard, "
            "'hard_unchanged': hard_unchanged}))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        if sys.platform == "darwin":
            self.assertTrue(result["unsupported"])
            self.assertIn("macOS", result["reason"])
            self.assertIn("omit memory_limit_mb", result["reason"])
            return
        self.assertEqual(result["result"]["backend"], "RLIMIT_AS")
        self.assertEqual(result["result"]["resource"], "RLIMIT_AS")
        self.assertEqual(result["result"]["enforcement_scope"], "address_space")
        self.assertTrue(result["hard_unchanged"])
        self.assertIn('"hard":', completed.stdout)

    def test_windows_job_object_limit_is_installed_in_a_child_process(self):
        import subprocess
        import sys

        if sys.platform != "win32":
            self.skipTest("Windows Job Object behavior is verified on Windows hosts")
        script = (
            "import json; "
            "from modules.resource_limits import apply_process_memory_limit; "
            "print(json.dumps(apply_process_memory_limit(512)))"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn('"backend": "Windows Job Object"', completed.stdout)

    def test_scan_config_accepts_and_validates_memory_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scan.json"
            path.write_text(json.dumps({"memory_limit_mb": 512}), encoding="utf-8")
            self.assertEqual(load_scan_config_file(str(path))["memory_limit_mb"], 512)

            path.write_text(json.dumps({"memory_limit_mb": 64}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_scan_config_file(str(path))


if __name__ == "__main__":
    unittest.main()
