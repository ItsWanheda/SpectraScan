import unittest
from modules.topology import (
    CommunicationObservation, NetworkEdge, NetworkGraph, NetworkNode,
    ObservationEvidence, SuppressionRule, ThreatIndicator,
    analyze_security_surface, stable_entity_id,
)


def evidence():
    return (ObservationEvidence("security-fixture", "independent test observation",
                                "2026-12-29T10:00:00Z"),)


def node(kind, label, **attributes):
    return NetworkNode(stable_entity_id(kind, label), kind, label,
                       evidence=evidence(), attributes=attributes)


def topology(snapshot="current", tls="TLSv1.2"):
    host = node("host", "192.0.2.10", ip="192.0.2.10",
                hostname="edge.example", criticality_score=.8)
    service = node("service", "192.0.2.10:443", ip="192.0.2.10",
                   port=443, tls_version=tls, externally_exposed=True)
    edge = NetworkEdge(stable_entity_id("edge", "host-service"),
                       host.id, service.id, "provides_service", evidence=evidence())
    return NetworkGraph(snapshot, (host, service), (edge,)), host, service


def validation(state="open"):
    evidence = [{"method": "tcp_connect", "address": "192.0.2.10", "port": 443,
                 "latency_ms": 1.2, "observed_at": "2026-12-29T09:59:30Z"}]
    return {"schema": "spectrascan-active-validation/1.0",
            "started_at": "2026-12-29T09:59:00Z",
            "completed_at": "2026-12-29T10:00:00Z",
            "authorization": {"authorized_by": "unit-test", "ticket": "TEST-1",
                              "purpose": "unit test active validation",
                              "expires_at": "2027-01-30T00:00:00Z"},
            "audit": [{"event": "authorization_validated", "authorized_by": "unit-test",
                       "ticket": "TEST-1", "expires_at": "2027-01-30T00:00:00Z",
                       "scope_targets": ["192.0.2.10"], "scope_networks": []},
                      {"event": "validation_completed", "service_probes": 1,
                       "segmentation_tests": 0}],
            "services": [{"target": "192.0.2.10", "address": "192.0.2.10",
                          "port": 443, "state": state, "service": "https",
                          "fingerprint": "nginx 1.24.0", "banner": "nginx/1.24.0",
                          "evidence": evidence}],
            "segmentation": [],
            "vulnerabilities": [{"target": "192.0.2.10", "address": "192.0.2.10",
                                 "port": 443, "cve": "CVE-2099-0001",
                                 "severity": "high", "confidence": "suspected",
                                 "evidence": {"source": "fixture",
                                              "service_fingerprint": "nginx 1.24.0"}}]}


class SecurityIntelligenceTests(unittest.TestCase):
    def test_verified_reachability_and_vulnerability_correlation(self):
        graph, host, service = topology()
        report = analyze_security_surface(graph, validation=validation())
        self.assertEqual(report.metadata["validated_open_tcp_endpoints"], 1)
        self.assertTrue(any(x["relationship"] == "verified_tcp_reachability"
                            for x in report.relationships))
        exposure, = report.vulnerability_exposures
        self.assertEqual(exposure["classification"], "suspected_version_correlation")
        self.assertIn(host.id, exposure["asset_ids"])
        self.assertGreater(exposure["risk_score"], 0)

    def test_open_service_without_tcp_evidence_is_not_verified(self):
        graph, _, _ = topology()
        report_data = validation()
        report_data["services"][0].pop("evidence")
        report = analyze_security_surface(graph, validation=report_data)
        self.assertEqual(report.metadata["validated_open_tcp_endpoints"], 0)
        self.assertFalse(any(x["relationship"] == "verified_tcp_reachability"
                             for x in report.relationships))

    def test_out_of_scope_open_service_is_not_verified(self):
        graph, _, _ = topology()
        report_data = validation()
        row = report_data["services"][0]
        row["target"] = row["address"] = "203.0.113.7"
        row["evidence"][0]["address"] = "203.0.113.7"
        report = analyze_security_surface(graph, validation=report_data)
        self.assertEqual(report.metadata["validated_open_tcp_endpoints"], 0)
        self.assertFalse(any(x["relationship"] == "verified_tcp_reachability"
                             for x in report.relationships))

    def test_validation_audit_scope_and_counts_are_required(self):
        graph, _, _ = topology()
        report_data = validation()
        report_data["audit"][0]["scope_targets"] = []
        with self.assertRaises(ValueError):
            analyze_security_surface(graph, validation=report_data)
        report_data = validation()
        report_data["audit"][1]["service_probes"] = 0
        with self.assertRaises(ValueError):
            analyze_security_surface(graph, validation=report_data)

    def test_validation_cannot_complete_after_authorization_expiry(self):
        graph, _, _ = topology()
        report_data = validation()
        report_data["authorization"]["expires_at"] = "2026-12-29T09:59:30Z"
        report_data["audit"][0]["expires_at"] = "2026-12-29T09:59:30Z"
        with self.assertRaises(ValueError):
            analyze_security_surface(graph, validation=report_data)

    def test_unattributed_validation_report_is_rejected(self):
        graph, _, _ = topology()
        invalid = validation()
        invalid.pop("authorization")
        with self.assertRaises(ValueError):
            analyze_security_surface(graph, validation=invalid)

    def test_closed_port_never_becomes_reachable_vulnerability(self):
        graph, _, _ = topology()
        report = analyze_security_surface(graph, validation=validation("closed"))
        self.assertFalse(any(x["code"] == "reachable_vulnerability_lead"
                             for x in report.findings))
        self.assertEqual(report.metadata["validated_open_tcp_endpoints"], 0)

    def test_imported_cve_requires_exact_open_service_version(self):
        graph, host, service = topology()
        validation_report = validation()
        validation_report["services"] = [
            {"target": "192.0.2.10", "address": "192.0.2.10", "port": 443,
             "state": "open", "service": "https", "fingerprint": "nginx 1.24.0",
             "banner": "nginx/1.24.0",
             "evidence": [{"method": "tcp_connect", "address": "192.0.2.10", "port": 443,
                           "latency_ms": 1.2, "observed_at": "2026-12-29T09:59:30Z"}]}]
        validation_report["vulnerabilities"] = []
        report = analyze_security_surface(
            graph, validation=validation_report,
            vulnerability_intelligence=[{"product": "nginx", "detected_version": "1.24.0",
                                         "id": "CVE-2099-0003", "severity": "high",
                                         "ports": [443], "cvss_score": 8.1}])
        row = next(x for x in report.vulnerability_exposures if x["cve"] == "CVE-2099-0003")
        self.assertEqual(row["classification"], "suspected_version_correlation")
        self.assertIn(host.id, row["asset_ids"])
        self.assertEqual(sum(x["cve"] == "CVE-2099-0003"
                             for x in report.vulnerability_exposures), 1)

    def test_flow_records_are_rendered_as_observed_graph_relationships(self):
        graph, host, _ = topology()
        flow = CommunicationObservation("192.0.2.10", "203.0.113.8",
                                        "2026-12-29T10:00:00Z", destination_port=443)
        report = analyze_security_surface(graph, communications=[flow])
        edge = next(x for x in report.relationships
                    if x["relationship"] == "observed_communication")
        self.assertEqual(edge["classification"], "observed")
        self.assertEqual(edge["reachability"], "observed_flow_not_active_validation")
        self.assertIn(host.id, {edge["source"], edge["target"]})

    def test_unknown_reachability_does_not_promote_external_asset(self):
        graph, _, _ = topology()
        report = analyze_security_surface(graph)
        self.assertFalse(any(x["relationship"] == "verified_tcp_reachability"
                             for x in report.relationships))
        self.assertFalse(any(x["code"] == "reachable_vulnerability_lead"
                             for x in report.findings))

    def test_security_configuration_drift(self):
        current, host, service = topology("new", "TLSv1.0")
        previous, _, _ = topology("old", "TLSv1.2")
        report = analyze_security_surface(current, previous_graph=previous)
        change, = report.drift
        self.assertEqual(change["asset_id"], service.id)
        self.assertEqual(change["changes"]["tls_version"]["before"], "TLSv1.2")
        self.assertEqual(change["changes"]["tls_version"]["after"], "TLSv1.0")
        self.assertIn("security_configuration_drift", {x["code"] for x in report.findings})

    def test_indicator_and_suspicious_communication_are_correlated(self):
        graph, host, _ = topology()
        flow = CommunicationObservation("192.0.2.10", "8.8.8.8",
                                        "2026-12-29T10:00:00Z",
                                        destination_port=443)
        indicator = ThreatIndicator("ip", "192.0.2.10", "fixture-feed", .9)
        report = analyze_security_surface(graph, indicators=[indicator],
                                          communications=[flow],
                                          communication_baseline={"known_peers": [],
                                                                  "known_services": [],
                                                                  "known_dns": []})
        codes = {x["code"] for x in report.suspicious_communications}
        self.assertIn("external_communication", codes)
        self.assertTrue(any(x["code"] == "threat_indicator_match"
                            for x in report.findings))

    def test_suppression_is_expiring_auditable_and_does_not_delete_finding(self):
        graph, host, _ = topology()
        base = analyze_security_surface(graph, validation=validation())
        finding = next(x for x in base.findings if x["code"] == "reachable_vulnerability_lead")
        rule = SuppressionRule("SUP-1", "Accepted risk until maintenance",
                               "analyst", "CHANGE-10", "2027-01-30T00:00:00Z",
                               finding_id=finding["id"])
        report = analyze_security_surface(graph, validation=validation(),
                                          suppressions=[rule], now="2026-12-30T00:00:00Z")
        self.assertFalse(any(x["id"] == finding["id"] for x in report.findings))
        suppressed, = report.suppressed_findings
        self.assertEqual(suppressed["status"], "suppressed")
        self.assertEqual(suppressed["suppression"]["ticket"], "CHANGE-10")
        self.assertEqual(report.vulnerability_exposures[0]["status"], "suppressed")

    def test_expired_suppression_does_not_hide_finding(self):
        graph, _, _ = topology()
        finding = next(x for x in analyze_security_surface(
            graph, validation=validation()).findings
            if x["code"] == "reachable_vulnerability_lead")
        rule = SuppressionRule("SUP-2", "Expired", "analyst", "CHANGE-11",
                               "2026-01-01T00:00:00Z", finding_id=finding["id"])
        report = analyze_security_surface(graph, validation=validation(),
                                          suppressions=[rule], now="2026-12-30T00:00:00Z")
        self.assertTrue(any(x["id"] == finding["id"] for x in report.findings))

    def test_asset_criticality_is_explainable_and_bounded(self):
        graph, host, _ = topology()
        report = analyze_security_surface(graph)
        asset = next(x for x in report.assets if x["id"] == host.id)
        self.assertGreater(asset["criticality"], .6)
        self.assertLessEqual(asset["criticality"], .8)
        self.assertTrue(asset["criticality_reasons"])
        self.assertTrue(all(0 <= x["criticality"] <= 1 for x in report.assets))

    def test_unmatched_cve_is_retained_as_unverified_not_exposure(self):
        graph, _, _ = topology()
        report = analyze_security_surface(graph, vulnerability_intelligence=[
            {"cve": "CVE-2099-0002", "severity": "critical", "source": "feed"}])
        row = next(x for x in report.vulnerability_exposures
                   if x["cve"] == "CVE-2099-0002")
        self.assertEqual(row["classification"], "unverified_intelligence")
        self.assertEqual(row["risk_score"], 0)

    def test_snapshot_mismatch_not_silently_merged(self):
        graph, _, _ = topology("current")
        previous, _, _ = topology("previous")
        report = analyze_security_surface(graph, previous_graph=previous)
        self.assertEqual(report.snapshot_id, "current")
        self.assertEqual(report.metadata["previous_snapshot_id"], "previous")

    def test_json_and_html_exports_are_versioned_and_safe(self):
        graph, _, _ = topology()
        report = analyze_security_surface(graph, validation=validation())
        self.assertIn("spectrascan-security-intelligence/1.0", report.to_json())
        self.assertIn("Attack Surface &amp; Security Intelligence", report.to_html())
        self.assertIn("verified_tcp_reachability", report.to_json())

    def test_invalid_suppression_requires_a_precise_target(self):
        with self.assertRaises(ValueError):
            SuppressionRule("bad", "reason", "analyst", "ticket",
                            "2027-01-01T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
