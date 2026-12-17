"""Protocol dispatcher lifecycle, bounded execution and adapter regression tests."""
import time
import unittest
from unittest.mock import patch

from modules import network_services
from modules.scan_config import ScanContext


class TestProtocolServiceOrchestration(unittest.TestCase):
    def test_supported_protocol_ports_resolve_to_real_adapters(self):
        required = (
            25, 139, 161, 389, 445, 554, 636, 1433, 2049, 3306,
            3389, 5060, 5432, 5900, 6379, 27017,
        )
        for port in required:
            with self.subTest(port=port):
                self.assertTrue(callable(network_services.SERVICE_MAP[port][1]))

    def test_adapter_receives_bounded_timeout_and_shared_context(self):
        calls = []

        def adapter(target, port, timeout=0, scan_context=None):
            calls.append((target, port, timeout, scan_context))
            return {"observations": ["mock protocol response"]}

        with patch.dict(network_services.SERVICE_MAP, {65000: ("mock", adapter)}):
            context = ScanContext(timeout=2.0)
            report = network_services.deep_scan(
                "127.0.0.1", [65000], max_workers=1,
                timeout=0.5, scan_context=context,
            )

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0:2], ("127.0.0.1", 65000))
        self.assertGreater(calls[0][2], 0)
        self.assertLessEqual(calls[0][2], 0.5)
        self.assertIs(calls[0][3], context)
        self.assertEqual(report["scans"]["mock:65000"]["status"], "completed")

    def test_unknown_and_unimplemented_services_are_explicitly_skipped(self):
        report = network_services.deep_scan(
            "127.0.0.1", [21, 65001], max_workers=1, scan_timeout=2.0
        )
        self.assertEqual(report["scans"]["ftp_banner:21"]["status"], "skipped")
        self.assertEqual(report["scans"]["unknown:65001"]["status"], "skipped")
        self.assertEqual(report["summary"]["skipped"], 2)

    def test_protocol_exceptions_become_structured_failed_results(self):
        def broken_adapter(target, port, timeout=1.0):
            raise OSError("mock connection reset")

        with patch.dict(network_services.SERVICE_MAP, {65002: ("broken", broken_adapter)}):
            report = network_services.deep_scan(
                "127.0.0.1", [65002], max_workers=1, scan_timeout=2.0
            )

        row = report["scans"]["broken:65002"]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["errors"][0]["category"], "protocol_exception")
        self.assertEqual(report["status"], "completed_with_errors")

    def test_expired_global_deadline_marks_unstarted_modules_timed_out(self):
        def bounded_adapter(target, port, timeout=1.0, scan_context=None):
            time.sleep(0.03)
            scan_context.check()
            return {"observations": []}

        with patch.dict(network_services.SERVICE_MAP, {
            65003: ("slow_one", bounded_adapter),
            65004: ("slow_two", bounded_adapter),
        }):
            report = network_services.deep_scan(
                "127.0.0.1", [65003, 65004], max_workers=1,
                timeout=0.5, scan_timeout=0.01,
            )

        self.assertEqual(report["status"], "timed_out")
        statuses = {row["status"] for row in report["scans"].values()}
        self.assertIn("timed_out", statuses)
        self.assertEqual(report["summary"]["timed_out"], 2)


if __name__ == "__main__":
    unittest.main()
