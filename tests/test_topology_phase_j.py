import socket
import threading
import time
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from modules.topology.phase_j import (
    AuthorizationScope, ProbeResult, validate_services, test_segmentation_paths,
    correlate_vulnerability_intelligence, build_validation_report,
)

def scope():
    return AuthorizationScope("SpectraScan test","LAB-123",datetime.now(timezone.utc)+timedelta(hours=1),("127.0.0.1",),())

class PhaseJTests(unittest.TestCase):
    def listener(self,banner=b""):
        server=socket.socket()
        server.bind(("127.0.0.1",0));server.listen()
        def serve():
            conn,_=server.accept()
            with conn:
                if banner: conn.sendall(banner)
        thread=threading.Thread(target=serve,daemon=True)
        thread.start()
        return server,server.getsockname()[1],thread

    def test_authorization_expiry_and_scope(self):
        expired=AuthorizationScope("tester","LAB",datetime.now(timezone.utc)-timedelta(seconds=1),("127.0.0.1",),())
        with self.assertRaises(PermissionError): expired.check("127.0.0.1")
        with self.assertRaises(PermissionError): scope().check("192.0.2.1")

    def test_authorization_scope_bounds_dns_expansion_and_rejects_empty_results(self):
        authorization = AuthorizationScope(
            "SpectraScan test", "LAB-DNS-BOUND",
            datetime.now(timezone.utc) + timedelta(hours=1),
            ("example.com",), (),
        )
        addresses = tuple(f"10.0.{index // 256}.{index % 256}" for index in range(1, 258))
        with self.assertRaises(PermissionError):
            authorization.check("example.com", resolved=addresses)
        with patch("modules.topology.phase_j.socket.getaddrinfo", return_value=[]):
            with self.assertRaises(ValueError):
                authorization.check("example.com")
        with self.assertRaises(ValueError):
            authorization.check("fe80::1%eth0")
        with self.assertRaises(ValueError):
            authorization.check("example.com", resolved=("fe80::1%eth0",))

    def test_service_probes_stop_at_authorization_expiry(self):
        authorization = AuthorizationScope(
            "SpectraScan test", "LAB-EXPIRY",
            datetime.now(timezone.utc) + timedelta(seconds=0.3),
            ("127.0.0.1",), (),
        )
        started = []

        def fake_probe(host, address, port, timeout, tls, cancel, deadline=None):
            started.append(port)
            time.sleep(0.05)
            return ProbeResult(host, address, port, "open", "http", "http", "",
                               1.0, {}, None,
                               ({"method": "tcp_connect", "address": address,
                                 "port": port, "latency_ms": 1.0,
                                 "observed_at": datetime.now(timezone.utc).isoformat()},))

        with patch("modules.topology.phase_j._probe_one", side_effect=fake_probe):
            with self.assertRaises(PermissionError):
                validate_services(
                    ["127.0.0.1"], [8001, 8002], authorization,
                    timeout=1.0, concurrency=1, rate=0.1, tls=False,
                )
        self.assertEqual(started, [8001])

    def test_service_probes_respect_total_scan_deadline_and_keep_completed_results(self):
        authorization = AuthorizationScope(
            "SpectraScan test", "LAB-SCAN-DEADLINE",
            datetime.now(timezone.utc) + timedelta(hours=1),
            ("127.0.0.1",), (),
        )
        started = []

        def fake_probe(host, address, port, timeout, tls, cancel, deadline=None):
            started.append(port)
            time.sleep(0.05)
            return ProbeResult(host, address, port, "open", "http", "http", "",
                               1.0, {}, None,
                               ({"method": "tcp_connect", "address": address,
                                 "port": port, "latency_ms": 1.0,
                                 "observed_at": datetime.now(timezone.utc).isoformat()},))

        scan_deadline = time.monotonic() + 0.2
        with patch("modules.topology.phase_j._probe_one", side_effect=fake_probe):
            results = validate_services(
                ["127.0.0.1"], [8001, 8002], authorization,
                timeout=1.0, concurrency=1, rate=0.1, tls=False,
                scan_deadline=scan_deadline,
            )
        self.assertEqual(started, [8001])
        self.assertEqual([result.port for result in results], [8001])

    def test_segmentation_probe_respects_total_scan_deadline_with_partial_result(self):
        authorization = AuthorizationScope(
            "SpectraScan test", "LAB-SEGMENT-DEADLINE",
            datetime.now(timezone.utc) + timedelta(hours=1),
            ("127.0.0.1",), (),
        )
        observed_timeouts = []

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False

        def fake_connect(_address, timeout):
            observed_timeouts.append(timeout)
            time.sleep(timeout + 0.03)
            return FakeConnection()

        scan_deadline = time.monotonic() + 0.15
        with patch("modules.topology.phase_j.socket.create_connection", side_effect=fake_connect):
            results = test_segmentation_paths(
                [{"source": "127.0.0.1", "destination": "127.0.0.1",
                  "port": 443, "expected": "allowed"}],
                authorization, timeout=5.0, scan_deadline=scan_deadline,
            )
        self.assertEqual(results, ())
        self.assertEqual(len(observed_timeouts), 1)
        self.assertLessEqual(observed_timeouts[0], 0.15 + 1e-9)  # allow IEEE-754 subtraction noise

    def test_segmentation_probe_is_bounded_by_authorization_expiry(self):
        authorization = AuthorizationScope(
            "SpectraScan test", "LAB-SEGMENT-EXPIRY",
            datetime.now(timezone.utc) + timedelta(seconds=0.15),
            ("127.0.0.1",), (),
        )
        observed_timeouts = []

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False

        def fake_connect(_address, timeout):
            observed_timeouts.append(timeout)
            time.sleep(timeout + 0.03)
            return FakeConnection()

        with patch("modules.topology.phase_j.socket.create_connection", side_effect=fake_connect):
            with self.assertRaises(PermissionError):
                test_segmentation_paths(
                    [{"source": "127.0.0.1", "destination": "127.0.0.1",
                      "port": 443, "expected": "allowed"}],
                    authorization, timeout=5.0,
                )
        self.assertEqual(len(observed_timeouts), 1)
        self.assertLessEqual(observed_timeouts[0], 0.15 + 1e-9)  # allow IEEE-754 subtraction noise

    def test_active_tcp_reachability_loopback(self):
        server,port,thread=self.listener()
        try:
            rows=validate_services(["127.0.0.1"],[port],scope(),timeout=0.5,concurrency=1,rate=100,tls=False)
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0].state,"open")
            self.assertEqual(rows[0].address,"127.0.0.1")
            self.assertTrue(rows[0].evidence)
        finally:
            server.close();thread.join(0.2)

    def test_ssh_banner_is_not_sent_through_tls(self):
        server,port,thread=self.listener(b"SSH-2.0-OpenSSH_9.2\r\n")
        try:
            rows=validate_services(["127.0.0.1"],[port],scope(),timeout=0.5,concurrency=1,rate=100,tls=True)
            self.assertIn("OpenSSH_9.2",rows[0].banner)
            self.assertFalse(rows[0].tls)
        finally:
            server.close();thread.join(0.2)

    def test_segmentation_violation_is_evidence_backed(self):
        server,port,thread=self.listener()
        try:
            rows=test_segmentation_paths([{"source":"127.0.0.1","destination":"127.0.0.1","port":port,"expected":"blocked"}],scope(),timeout=0.5)
            self.assertTrue(rows[0].violation)
            self.assertEqual(rows[0].observed,"allowed")
            self.assertIn("not proof",rows[0].evidence["interpretation"])
        finally:
            server.close();thread.join(0.2)

    def test_vulnerability_requires_exact_version_and_open_port(self):
        open_service=ProbeResult("127.0.0.1","127.0.0.1",22,"open","ssh","OpenSSH 9.2","SSH-2.0-OpenSSH_9.2",1)
        closed_service=ProbeResult("127.0.0.1","127.0.0.1",23,"closed","telnet","","",None)
        feed=[{"product":"openssh","version":"9.2","cve":"CVE-2099-0001","severity":"high"}]
        findings=correlate_vulnerability_intelligence([open_service,closed_service],feed)
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]["confidence"],"suspected")

    def test_nvd_report_detected_version_and_ports_are_correlated_exactly(self):
        service = ProbeResult("127.0.0.1", "127.0.0.1", 22, "open", "ssh",
                              "openssh 9.2", "SSH-2.0-OpenSSH_9.2", 1)
        wrong_port = ProbeResult("127.0.0.1", "127.0.0.1", 2222, "open", "ssh",
                                 "openssh 9.2", "SSH-2.0-OpenSSH_9.2", 1)
        feed = [{"product": "openssh", "detected_version": "9.2",
                 "id": "CVE-2099-0002", "severity": "HIGH",
                 "cvss_score": 8.1, "ports": [22]}]
        findings = correlate_vulnerability_intelligence([service, wrong_port], feed)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve"], "CVE-2099-0002")
        self.assertEqual(findings[0]["cvss_score"], 8.1)

    def test_report_and_audit(self):
        auth=scope()
        report=build_validation_report(auth,[])
        self.assertEqual(report.schema,"spectrascan-active-validation/1.0")
        self.assertEqual(report.audit[1]["service_probes"],0)
        self.assertEqual(report.status,"completed")
        self.assertIsNone(report.stop_reason)
        self.assertEqual(report.audit[1]["status"],"completed")
        self.assertIn("authorization",report.to_json())

    def test_partial_validation_report_records_stop_reason(self):
        report=build_validation_report(scope(),[],status="partial",stop_reason="scan_timeout")
        data=report.to_dict()
        self.assertEqual(data["status"],"partial")
        self.assertEqual(data["stop_reason"],"scan_timeout")
        self.assertEqual(data["audit"][-1]["status"],"partial")
        self.assertEqual(data["audit"][-1]["stop_reason"],"scan_timeout")
        self.assertIn("reportStatus",report.to_html())

    def test_partial_validation_report_requires_a_supported_reason(self):
        with self.assertRaises(ValueError):
            build_validation_report(scope(),[],status="partial")
        with self.assertRaises(ValueError):
            build_validation_report(scope(),[],status="completed",stop_reason="scan_timeout")

    def test_configured_firewall_rules_are_analyzed(self):
        report=build_validation_report(scope(),[],firewall_rules=[{"id":"allow-anywhere","action":"allow"}])
        self.assertTrue(any(x.get("source")=="configured_rule_analysis" for x in report.firewall))

    def test_probe_budgets_and_ports(self):
        with self.assertRaises(ValueError): validate_services(["127.0.0.1"],[0],scope())
        with self.assertRaises(ValueError): validate_services([f"host{i}.example" for i in range(257)],[80],scope())

if __name__=="__main__": unittest.main()
