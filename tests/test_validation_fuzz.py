"""Deterministic malformed-input fuzz regressions for shared validators."""
import random
import string
import tempfile
import unittest
from pathlib import Path

from SpectraScan import parse_ports
from modules.reporting import validate_output_destination
from modules.scan_config import validate_scan_target


class TestValidationFuzzRegression(unittest.TestCase):
    def test_target_validator_handles_generated_untrusted_strings(self):
        rng = random.Random(20261219)
        alphabet = string.ascii_letters + string.digits + ".:-_/[]?#@% " + "\r\n\x00"
        payloads = ["http://[", "https://user:pass@example.test", "host:99999", "bad..name"]
        payloads.extend(
            "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 256)))
            for _ in range(500)
        )
        for value in payloads:
            with self.subTest(value=value[:32]):
                try:
                    validated = validate_scan_target(value)
                except ValueError:
                    continue
                self.assertEqual(validated, value.strip())
                self.assertNotIn("\x00", validated)

    def test_port_parser_handles_generated_expressions(self):
        rng = random.Random(20261220)
        alphabet = string.ascii_letters + string.digits + ",- +_"
        payloads = ["", "0", "65536", "1--2", "1-65535", "1,2,2", "common", "all"]
        payloads.extend(
            "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80)))
            for _ in range(1000)
        )
        for value in payloads:
            with self.subTest(value=value[:32]):
                result = parse_ports(value)
                if result is None:
                    continue
                self.assertIsInstance(result, list)
                self.assertTrue(all(isinstance(port, int) and 1 <= port <= 65535 for port in result))
                self.assertEqual(result, sorted(set(result)))

    def test_report_path_validator_handles_generated_names(self):
        rng = random.Random(20261221)
        alphabet = string.ascii_letters + string.digits + "._-/\\\\"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "output directory must already exist"):
                validate_output_destination(root / "missing" / "report.json")
            candidates = [
                "../report.json",
                "report.json",
                "report.html",
                "report.md",
                "report.csv",
                "bad\x00name.json",
            ]
            candidates.extend(
                "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80)))
                for _ in range(500)
            )
            for name in candidates:
                with self.subTest(name=name[:32]):
                    try:
                        path, fmt = validate_output_destination(root / name)
                    except (ValueError, OSError):
                        continue
                    self.assertIn(fmt, {"json", "html", "markdown", "csv"})
                    self.assertTrue(path.parent.exists())
                    self.assertTrue(path.parent.is_dir())
                    self.assertFalse(path.is_symlink())


if __name__ == "__main__":
    unittest.main()
