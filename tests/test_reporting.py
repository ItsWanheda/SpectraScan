"""Versioned report, finding-normalization and export regression tests."""
import csv
import json
import os
import tempfile
import unittest
from pathlib import Path

from modules.reporting import (
    compare_reports,
    prepare_report,
    validate_output_destination,
    write_report,
)


class TestFindingsAndSummary(unittest.TestCase):
    def test_port_only_claim_is_downgraded_to_informational(self):
        report = prepare_report({
            "target": "192.0.2.10",
            "open_ports": [],
            "vulnerabilities": [{
                "port": 445,
                "service": "SMB",
                "vulnerability": "EternalBlue may be possible",
                "severity": "HIGH",
                "cve": "CVE-2017-0144",
            }],
        })
        finding = report["findings"][0]
        self.assertEqual(finding["classification"], "Informational")
        self.assertEqual(finding["severity"], "INFO")
        self.assertEqual(finding["confidence"], "low")
        self.assertTrue(finding["evidence"])
        self.assertTrue(finding["remediation"])

    def test_evidence_backed_finding_preserves_likely_classification(self):
        report = prepare_report({
            "target": "192.0.2.10",
            "vulnerabilities": [{
                "port": 22,
                "service": "SSH",
                "title": "Potential affected OpenSSH version",
                "severity": "MEDIUM",
                "classification": "potential",
                "evidence": ["NVD CPE version range matched the observed banner."],
            }],
        })
        finding = report["findings"][0]
        self.assertEqual(finding["classification"], "Likely")
        self.assertEqual(finding["confidence"], "medium")

    def test_duplicate_findings_merge_evidence(self):
        report = prepare_report({
            "target": "192.0.2.10",
            "vulnerabilities": [{
                "port": 443,
                "title": "TLS configuration requires review",
                "severity": "LOW",
                "classification": "potential",
                "evidence": ["Protocol module observed the condition."],
            }],
            "modules": {
                "tls": {
                    "findings": [{
                        "port": 443,
                        "title": "TLS configuration requires review",
                        "severity": "LOW",
                        "classification": "potential",
                        "evidence": ["TLS inspection provided independent evidence."],
                    }]
                }
            },
        })
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(len(report["findings"][0]["evidence"]), 2)
        self.assertEqual(report["findings"][0]["ports"], [443])

    def test_schema_metadata_summary_and_status_are_stable(self):
        report = prepare_report({
            "target": "192.0.2.10",
            "duration": "NaN",
            "errors": [{"category": "probe_error", "message": "probe failed"}],
            "open_ports": [{
                "port": 443, "protocol": "tcp", "state": "open",
                "service": "HTTPS", "version_info": {"version": "1.2.3"},
            }],
        })
        self.assertEqual(report["report_schema"]["name"], "spectrascan-report")
        self.assertEqual(report["report_schema"]["version"], "1.0.0")
        self.assertTrue(report["scan_id"])
        self.assertEqual(report["status"], "completed_with_errors")
        self.assertEqual(report["executive_summary"]["duration_seconds"], 0.0)
        self.assertEqual(report["executive_summary"]["services_observed"], 1)



    def test_confirmed_requires_explicit_verification_and_merges_affected_ports(self):
        report = prepare_report({
            "target": "192.0.2.10",
            "vulnerabilities": [
                {
                    "port": 443, "cve": "CVE-2099-0001",
                    "title": "Verified issue", "severity": "HIGH",
                    "classification": "confirmed",
                    "verified": True,
                    "evidence": [{"verified": True, "detail": "Vendor advisory and patch state verified."}],
                },
                {
                    "port": 8443, "cve": "CVE-2099-0001",
                    "title": "Verified issue", "severity": "HIGH",
                    "classification": "confirmed",
                    "verified": True,
                    "evidence": [{"verified": True, "detail": "Same verified issue on another service port."}],
                },
                {
                    "port": 22, "title": "Unverified issue", "severity": "HIGH",
                    "classification": "confirmed",
                    "evidence": ["Only a text banner was observed."],
                },
            ],
        })
        rows = {row["title"]: row for row in report["findings"]}
        self.assertEqual(rows["Verified issue"]["classification"], "Confirmed")
        self.assertEqual(rows["Verified issue"]["ports"], [443, 8443])
        self.assertEqual(rows["Unverified issue"]["classification"], "Likely")

class TestNetworkIntelligence(unittest.TestCase):
    def test_inventory_contains_ipv4_ipv6_and_os_confidence(self):
        report = prepare_report({
            "target": "scan.example.test",
            "os_fingerprint": {
                "os": "Linux/Unix/macOS (heuristic)",
                "confidence": 45,
                "method": "icmp-ttl-heuristic",
            },
            "hosts": [
                {"ip": "192.0.2.10", "ports": [{
                    "port": 22, "protocol": "tcp", "state": "open",
                    "service": "SSH", "version_info": {"version": "9.1"},
                }]},
            ],
        })
        hosts = {row["ip"]: row for row in report["network_inventory"]["hosts"]}
        ipv6_report = prepare_report({
            "hosts": [{"ip": "2001:db8::10", "ports": []}],
        })
        ipv6_hosts = {
            row["ip"]: row for row in ipv6_report["network_inventory"]["hosts"]
        }
        self.assertEqual(hosts["192.0.2.10"]["address_family"], "IPv4")
        self.assertEqual(ipv6_hosts["2001:db8::10"]["address_family"], "IPv6")
        self.assertEqual(hosts["192.0.2.10"]["os_confidence"], 45)
        self.assertTrue(hosts["192.0.2.10"]["os_is_heuristic"])
        self.assertEqual(len(report["network_topology"]["edges"]), 1)

    def test_dns_relationships_include_mx_ns_and_srv_targets(self):
        report = prepare_report({
            "module": "Domain Intelligence",
            "domain": "example.test",
            "dns": {"records": {
                "A": ["192.0.2.15"],
                "MX": ["mail.example.test. (pref: 10)"],
                "NS": ["ns1.example.test."],
                "SRV": ["10 5 443 service.example.test."],
            }},
        })
        rows = report["network_inventory"]["dns_relationships"]
        targets = {row["target"] for row in rows}
        self.assertEqual(targets, {
            "192.0.2.15", "mail.example.test", "ns1.example.test", "service.example.test"
        })
        self.assertEqual(report["network_topology"]["dns_relationships"], rows)
        self.assertGreaterEqual(len(report["network_topology"]["edges"]), 4)


class TestReportExports(unittest.TestCase):
    def _report(self):
        return {
            "target": "192.0.2.10",
            "resolved_ip": "192.0.2.10",
            "scan_type": "tcp",
            "timestamp": "2026-12-16T08:00:00+01:00",
            "duration": 1.25,
            "open_ports": [{
                "port": 443,
                "protocol": "tcp",
                "state": "open",
                "service": "HTTPS",
                "banner": "<script>alert(1)</script>",
                "version_info": {"version": "1.2.3"},
            }],
            "vulnerabilities": [{
                "port": 443,
                "service": "HTTPS",
                "title": "Certificate identity mismatch",
                "severity": "HIGH",
                "classification": "confirmed",
                "verified": True,
                "evidence": [{"verified": True, "detail": "The certificate SAN did not match the requested host."}],
                "remediation": "Install a certificate with the correct SAN.",
            }],
        }

    def test_all_supported_exports_write_valid_content(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = {}
            for fmt, suffix in (("json", ".json"), ("html", ".html"), ("markdown", ".md"), ("csv", ".csv")):
                path = Path(temp) / ("report" + suffix)
                paths[fmt] = write_report(self._report(), path, fmt)
                self.assertTrue(path.is_file())
                self.assertGreater(path.stat().st_size, 0)

            payload = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(payload["report_schema"]["version"], "1.0.0")
            self.assertEqual(payload["findings"][0]["classification"], "Confirmed")

            page = Path(paths["html"]).read_text(encoding="utf-8")
            self.assertIn("<!doctype html>", page.lower())
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertIn("&lt;script&gt;", page)

            markdown = Path(paths["markdown"]).read_text(encoding="utf-8")
            self.assertIn("# SpectraScan Security Assessment", markdown)
            self.assertIn("Certificate identity mismatch", markdown)

            with Path(paths["csv"]).open(encoding="utf-8", newline="") as stream:
                rows = list(csv.reader(stream))
            self.assertEqual(len(rows[0]), 11)
            self.assertTrue(all(len(row) == len(rows[0]) for row in rows[1:]))

    def test_existing_reports_are_not_replaced_without_explicit_opt_in(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "protected.json"
            path.write_text('{"keep": true}', encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_report(self._report(), path, "json")
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"keep": True})
            write_report(self._report(), path, "json", overwrite=True)
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(written["target"], "192.0.2.10")

    def test_severity_filter_is_consistent_across_all_export_formats(self):
        report = {
            "target": "192.0.2.10",
            "vulnerabilities": [
                {
                    "title": "High-priority finding", "severity": "HIGH",
                    "classification": "potential", "evidence": ["Verified service evidence."],
                },
                {
                    "title": "Low-priority finding", "severity": "LOW",
                    "classification": "potential", "evidence": ["Separate evidence."],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as temp:
            paths = {}
            for fmt, suffix in (("json", ".json"), ("html", ".html"),
                                ("markdown", ".md"), ("csv", ".csv")):
                path = Path(temp) / ("filtered" + suffix)
                paths[fmt] = write_report(report, path, fmt, severities=("HIGH",))
            payload = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual([row["title"] for row in payload["findings"]], ["High-priority finding"])
            self.assertEqual([row["title"] for row in payload["vulnerabilities"]], ["High-priority finding"])
            self.assertEqual(payload["executive_summary"]["findings_total"], 1)
            for fmt in ("html", "markdown", "csv"):
                exported = Path(paths[fmt]).read_text(encoding="utf-8")
                self.assertIn("High-priority finding", exported)
                self.assertNotIn("Low-priority finding", exported)

    def test_markdown_extension_is_inferred(self):
        path, fmt = validate_output_destination("report.md")
        self.assertEqual(path.suffix, ".md")
        self.assertEqual(fmt, "markdown")

    def test_path_traversal_and_extension_mismatch_are_rejected(self):
        with self.assertRaises(ValueError):
            validate_output_destination("../report.json")
        with self.assertRaises(ValueError):
            validate_output_destination("report.json", "html")
        with self.assertRaises(ValueError):
            validate_output_destination("report.txt", "csv")

    def test_non_portable_report_filenames_are_rejected(self):
        for name in ("CON.json", "bad:name.json", "bad\\\\name.json", "trailing.json."):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_output_destination(name, "json")

    def test_symlink_output_is_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(temp) / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks are not available in this environment")
            with self.assertRaises(ValueError):
                validate_output_destination(link, "json")

    def test_symlink_output_directory_is_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target"
            target.mkdir()
            link = Path(temp) / "linked"
            try:
                link.symlink_to(target, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Directory symlinks are not available in this environment")
            with self.assertRaises(ValueError):
                validate_output_destination(link / "report.json", "json")


class TestReportComparison(unittest.TestCase):
    def test_scan_comparison_tracks_service_add_remove_and_version_change(self):
        previous = {
            "target": "192.0.2.10",
            "open_ports": [
                {"port": 22, "protocol": "tcp", "state": "open", "service": "SSH",
                 "version_info": {"version": "8.9"}},
                {"port": 80, "protocol": "tcp", "state": "open", "service": "HTTP",
                 "version_info": {"version": "1.0"}},
            ],
        }
        current = {
            "target": "192.0.2.10",
            "open_ports": [
                {"port": 22, "protocol": "tcp", "state": "open", "service": "SSH",
                 "version_info": {"version": "9.1"}},
                {"port": 443, "protocol": "tcp", "state": "open", "service": "HTTPS",
                 "version_info": {"version": "1.2"}},
            ],
        }
        diff = compare_reports(previous, current)
        self.assertEqual([row["port"] for row in diff["added_services"]], [443])
        self.assertEqual([row["port"] for row in diff["removed_services"]], [80])
        self.assertEqual(diff["changed_services"][0]["changed_fields"], ["version"])


if __name__ == "__main__":
    unittest.main()
