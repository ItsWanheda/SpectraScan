"""Legacy scanner cancellation, error and vulnerability-regression tests."""
import threading
import time
import unittest
from unittest.mock import patch

import SpectraScan
from modules.scan_config import ScanContext


class TestPortScannerHardening(unittest.TestCase):
    def _scanner(self, **kwargs):
        target = kwargs.pop("target", "127.0.0.1")
        return SpectraScan.PortScanner(
            target,
            ports=kwargs.pop("ports", list(range(1, 80))),
            timing="custom",
            threads=kwargs.pop("threads", 2),
            scan_context=kwargs.pop("scan_context", None),
            **kwargs,
        )


    def test_web_base_url_preserves_ports_and_ipv6(self):
        self.assertEqual(
            SpectraScan.build_web_base_url("http://127.0.0.1:8080/admin"),
            "http://127.0.0.1:8080/admin",
        )
        self.assertEqual(
            SpectraScan.build_web_base_url("127.0.0.1:8080"),
            "http://127.0.0.1:8080",
        )
        self.assertEqual(
            SpectraScan.build_web_base_url("[::1]:8443"),
            "http://[::1]:8443",
        )
        self.assertEqual(
            SpectraScan.build_web_base_url("2001:db8::1"),
            "http://[2001:db8::1]",
        )

    def test_port_only_vulnerability_heuristics_are_disabled(self):
        for port, service in ((21, "FTP"), (22, "SSH"), (445, "SMB"), (3389, "RDP")):
            with self.subTest(port=port):
                self.assertEqual(
                    SpectraScan.check_vulnerabilities(port, service, "unverified banner"),
                    [],
                )

    def test_constructor_rejects_non_finite_and_invalid_limits(self):
        for timeout in (0, -1, float("nan"), float("inf"), True, "bad"):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    self._scanner(timeout=timeout)
        for threads in (0, -1, 129, True, "bad", 2.5, "2"):
            with self.subTest(threads=threads):
                with self.assertRaises(ValueError):
                    self._scanner(threads=threads)
        with self.assertRaises(ValueError):
            self._scanner(ports=[0])
        with self.assertRaises(ValueError):
            self._scanner(target="http://user:pass@example.test")
        with self.assertRaises(ValueError):
            self._scanner(timeout="1.0")
        with self.assertRaises(ValueError):
            self._scanner(rate_limit="10")
        with self.assertRaises(ValueError):
            self._scanner(target=123)
        with self.assertRaises(ValueError):
            self._scanner(scan_type=[])
        for flag in ("check_vulns", "http_enum", "tls_scan", "show_progress"):
            with self.subTest(flag=flag):
                with self.assertRaises(ValueError):
                    self._scanner(**{flag: "true"})

    def test_global_deadline_stops_queued_work_and_returns_partial_status(self):
        scanner = self._scanner(
            ports=list(range(1, 101)),
            threads=2,
            scan_context=ScanContext(timeout=0.06),
        )

        def slow_probe(instance, port):
            instance.scan_context.check()
            time.sleep(0.015)
            return {
                "port": port, "protocol": "tcp", "state": "closed",
                "service": "unknown", "banner": "", "vulnerabilities": [],
            }

        with patch.object(SpectraScan.PortScanner, "scan_port", slow_probe):
            scanner.scan()

        self.assertEqual(scanner.status, "timed_out")
        self.assertTrue(any(error["category"] == "scan_timeout" for error in scanner.errors))
        self.assertLess(len(scanner.results), len(scanner.ports))

    def test_explicit_cancellation_stops_queued_work(self):
        scanner = self._scanner(ports=list(range(1, 1001)), threads=2)
        started = threading.Event()

        def slow_probe(instance, port):
            started.set()
            instance.scan_context.check()
            time.sleep(0.005)
            return {
                "port": port, "protocol": "tcp", "state": "closed",
                "service": "unknown", "banner": "", "vulnerabilities": [],
            }

        with patch.object(SpectraScan.PortScanner, "scan_port", slow_probe):
            thread = threading.Thread(target=scanner.scan)
            thread.start()
            self.assertTrue(started.wait(1))
            scanner.cancel()
            thread.join(3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(scanner.status, "cancelled")
        self.assertTrue(any(error["category"] == "scan_cancelled" for error in scanner.errors))

    def test_unexpected_probe_errors_are_structured(self):
        scanner = self._scanner(ports=[80], threads=1)
        with patch.object(SpectraScan.PortScanner, "scan_port", side_effect=OSError("test failure")):
            scanner.scan()
        self.assertEqual(scanner.status, "completed_with_errors")
        self.assertEqual(scanner.errors[0]["category"], "port_probe_error")
        self.assertEqual(scanner.errors[0]["port"], 80)
        self.assertIn("test failure", scanner.errors[0]["message"])

    def test_network_sweep_respects_cancelled_shared_context_before_queueing_hosts(self):
        context = ScanContext(timeout=5.0)
        context.cancel("cancelled")
        with patch.object(SpectraScan, "PortScanner") as scanner_class:
            result = SpectraScan.run_network_port_scan(
                "192.0.2.0/30",
                {"ports": [80], "threads": 1, "scan_context": context},
                host_workers=1,
                return_errors=True,
            )
        self.assertEqual(result["hosts"], [])
        self.assertTrue(any(
            error.get("category") == "scan_control"
            for error in result["errors"]
            if isinstance(error, dict)
        ))
        scanner_class.assert_not_called()

    def test_legacy_print_respects_quiet_mode(self):
        with patch.object(SpectraScan, "_QUIET_MODE", True), patch("builtins.print") as output:
            SpectraScan.print("hidden output")
        output.assert_not_called()

        with patch.object(SpectraScan, "_QUIET_MODE", False), patch("builtins.print") as output:
            SpectraScan.print("visible output")
        output.assert_called_once_with("visible output")

    def test_result_contract_contains_scan_identity_observations_and_errors(self):
        scanner = self._scanner(ports=[80], threads=1)
        with patch.object(
            SpectraScan.PortScanner,
            "scan_port",
            return_value={
                "port": 80, "protocol": "tcp", "state": "open",
                "service": "HTTP", "banner": "HTTP/1.1 test",
                "version_info": {"type": "HTTP", "version": "unknown"},
                "vulnerabilities": [],
            },
        ):
            scanner.scan()
        report = scanner.get_results()
        self.assertTrue(report["scan_id"])
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["open_ports"][0]["port"], 80)
        self.assertEqual(report["observations"][0]["classification"], "Informational")
        self.assertFalse(report["observations"][0]["vulnerability_asserted"])
        self.assertEqual(report["errors"], [])


if __name__ == "__main__":
    unittest.main()
