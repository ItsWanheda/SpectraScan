"""Validation, scan-deadline and configuration regression tests."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from modules.scan_config import (
    ScanCancelled,
    ScanConfig,
    ScanContext,
    ScanTimedOut,
    profile_defaults,
    validate_scan_target,
    MAX_CONFIG_BYTES,
    load_scan_config_file,
)


class TestScanTargetValidation(unittest.TestCase):
    def test_accepts_supported_targets(self):
        for target in (
            "127.0.0.1",
            "127.0.0.1:8080",
            "::1",
            "[::1]:443",
            "example.test",
            "example.test.",
            "192.168.1.0/24",
            "https://example.test:8443/path?q=1",
        ):
            with self.subTest(target=target):
                self.assertEqual(validate_scan_target(target), target)

    def test_rejects_unsafe_or_malformed_targets(self):
        for target in (
            "",
            "ftp://example.test",
            "http://user:password@example.test",
            "http://example.test:99999",
            "example.test:99999",
            "bad..hostname",
            "http://",
            "host name",
            "127.0.0.1\n--bad",
            "[2001:db8::1",
        ):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    validate_scan_target(target)

    def test_single_host_mode_accepts_plain_ips_and_rejects_cidrs(self):
        self.assertEqual(validate_scan_target("127.0.0.1", allow_cidr=False), "127.0.0.1")
        self.assertEqual(validate_scan_target("2001:db8::1", allow_cidr=False), "2001:db8::1")
        with self.assertRaisesRegex(ValueError, "single host"):
            validate_scan_target("192.168.1.0/24", allow_cidr=False)
        with self.assertRaisesRegex(ValueError, "single host"):
            validate_scan_target("192.168.1.8/32", allow_cidr=False)


class TestScanConfigFile(unittest.TestCase):
    def test_valid_config_is_loaded_as_a_typed_object(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scan.json"
            path.write_text(
                json.dumps({"profile": "quick", "scan_type": "tcp", "threads": 8, "web_enum": True}),
                encoding="utf-8",
            )
            self.assertEqual(
                load_scan_config_file(str(path)),
                {"profile": "quick", "scan_type": "tcp", "threads": 8, "web_enum": True},
            )

    def test_malformed_or_ambiguous_configurations_are_rejected(self):
        invalid_documents = (
            "{",
            "[]",
            '{"threads": 4, "threads": 8}',
            '{"unexpected": true}',
            '{"threads": true}',
            '{"scan_timeout": NaN}',
            '{"profile": []}',
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scan.json"
            for document in invalid_documents:
                with self.subTest(document=document):
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_scan_config_file(str(path))
            path.write_bytes(b'{"profile":"quick"}\xff')
            with self.assertRaises(ValueError):
                load_scan_config_file(str(path))

    def test_oversized_and_symlink_configs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scan.json"
            path.write_bytes(b" " * (MAX_CONFIG_BYTES + 1))
            with self.assertRaises(ValueError):
                load_scan_config_file(str(path))
            target = Path(temp) / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(temp) / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks are not available in this environment")
            with self.assertRaises(ValueError):
                load_scan_config_file(str(link))


class TestScanContext(unittest.TestCase):
    def test_operation_timeout_is_clamped_to_global_deadline(self):
        context = ScanContext(timeout=5.0)
        context.start()
        self.assertGreater(context.bounded_timeout(30), 0)
        self.assertLessEqual(context.bounded_timeout(30), 5.0)

    def test_expired_global_deadline_raises_timeout(self):
        context = ScanContext(timeout=0.02)
        context.start()
        time.sleep(0.04)
        with self.assertRaises(ScanTimedOut):
            context.check()
        self.assertEqual(context.reason, "timed_out")

    def test_explicit_cancellation_is_cooperative(self):
        context = ScanContext(timeout=5.0)
        context.start()
        context.cancel()
        with self.assertRaises(ScanCancelled):
            context.check()
        self.assertEqual(context.reason, "cancelled")

    def test_invalid_deadlines_are_rejected(self):
        for value in (0, -1, float("nan"), float("inf"), True, "bad", "5", 3601):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    ScanContext(timeout=value)

    def test_invalid_operation_timeout_is_rejected(self):
        context = ScanContext(timeout=5)
        for value in (0, -1, float("nan"), float("inf"), True, "bad", "1.5"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    context.bounded_timeout(value)


class TestScanConfig(unittest.TestCase):
    def test_named_profiles_are_independent_copies(self):
        defaults = profile_defaults("quick")
        defaults["threads"] = 1
        self.assertEqual(profile_defaults("quick")["threads"], 100)
        self.assertEqual(profile_defaults("standard")["ports"], "common")
        self.assertEqual(profile_defaults("deep")["ports"], "1-1024")

    def test_valid_config(self):
        config = ScanConfig(
            profile="standard",
            scan_type="tcp",
            ports=(22, 80, 443),
            connect_timeout=1.0,
            scan_timeout=180,
            concurrency=32,
        )
        self.assertEqual(config.ports, (22, 80, 443))

    def test_invalid_config_values_are_rejected(self):
        base = {
            "profile": "custom",
            "scan_type": "tcp",
            "ports": (80,),
            "connect_timeout": 1.0,
            "scan_timeout": 30,
            "concurrency": 4,
        }
        invalid = (
            {"profile": "unknown"},
            {"scan_type": "icmp"},
            {"ports": ()},
            {"ports": (0,)},
            {"ports": (80, 80)},
            {"connect_timeout": float("nan")},
            {"scan_timeout": float("inf")},
            {"concurrency": 0},
            {"concurrency": 513},
            {"max_targets": 0},
            {"concurrency": 2.5},
            {"concurrency": "4"},
            {"concurrency": True},
            {"max_targets": 2.5},
            {"max_targets": "10"},
            {"profile": []},
            {"scan_type": []},
            {"ports": None},
            {"connect_timeout": "1.0"},
            {"scan_timeout": float("nan")},
        )
        for changes in invalid:
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    ScanConfig(**{**base, **changes})


if __name__ == "__main__":
    unittest.main()
