"""Shared-model contracts and serialization regression tests."""
import math
import unittest

from modules.models import (
    FindingClassification,
    ScanError,
    ScanResult,
    ScanStatus,
    ServiceObservation,
    VulnerabilityFinding,
)


class TestSharedScanModels(unittest.TestCase):
    def test_scan_error_serialization_is_stable_and_bounded(self):
        error = ScanError(
            "port_probe_error",
            "x" * 800,
            target="192.0.2.1",
            port=443,
        ).to_dict()
        self.assertEqual(error["category"], "port_probe_error")
        self.assertEqual(len(error["message"]), 500)
        self.assertEqual(error["target"], "192.0.2.1")
        self.assertEqual(error["port"], 443)
        with self.assertRaises(ValueError):
            ScanError("", "missing category")
        with self.assertRaises(ValueError):
            ScanError("probe", "bad port", port=True)

    def test_service_observation_never_asserts_vulnerability(self):
        first = ServiceObservation(
            target="192.0.2.10",
            port=443,
            protocol="TCP",
            service_hint="HTTPS",
            banner="HTTP/1.1 200 OK",
        ).to_dict()
        second = ServiceObservation(
            target="192.0.2.10",
            port=443,
            protocol="tcp",
            service_hint="https",
            banner="HTTP/1.1 200 OK",
        ).to_dict()
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["classification"], FindingClassification.INFORMATIONAL.value)
        self.assertFalse(first["vulnerability_asserted"])
        self.assertTrue(first["evidence"])
        with self.assertRaises(ValueError):
            ServiceObservation("192.0.2.10", 65536)
        with self.assertRaises(ValueError):
            ServiceObservation("192.0.2.10", 443, protocol=6)

    def test_finding_model_preserves_extension_metadata(self):
        model = VulnerabilityFinding.from_mapping({
            "id": "finding-1",
            "title": "Certificate hostname mismatch",
            "target": "example.test",
            "port": 443,
            "service": "HTTPS",
            "severity": "HIGH",
            "classification": "Likely",
            "confidence": "medium",
            "evidence": ["SAN did not match requested hostname"],
            "remediation": "Install a certificate with the correct SAN.",
            "source": "tls",
            "ports": [443],
            "vendor_extension": {"origin": "test"},
        })
        serialized = model.to_dict()
        self.assertEqual(serialized["vendor_extension"], {"origin": "test"})
        self.assertEqual(serialized["classification"], "Likely")
        self.assertEqual(serialized["ports"], [443])

    def test_scan_result_keeps_legacy_report_contract(self):
        report = ScanResult(
            target="127.0.0.1",
            resolved_ip="127.0.0.1",
            scan_type="async-tcp",
            scan_id="scan-123",
            status=ScanStatus.COMPLETED,
            timestamp=1.0,
            duration=float("nan"),
            errors=[],
            open_ports=[{"port": 443, "state": "open"}],
            vulnerabilities=[],
        ).to_dict()
        self.assertEqual(
            set(report),
            {
                "target", "resolved_ip", "scan_type", "timestamp", "duration",
                "scan_id", "status", "errors", "open_ports", "vulnerabilities",
            },
        )
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["duration"], 0.0)
        self.assertTrue(math.isfinite(report["duration"]))


if __name__ == "__main__":
    unittest.main()
