import socket
import threading
import unittest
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
        self.assertIn("authorization",report.to_json())

    def test_configured_firewall_rules_are_analyzed(self):
        report=build_validation_report(scope(),[],firewall_rules=[{"id":"allow-anywhere","action":"allow"}])
        self.assertTrue(any(x.get("source")=="configured_rule_analysis" for x in report.firewall))

    def test_probe_budgets_and_ports(self):
        with self.assertRaises(ValueError): validate_services(["127.0.0.1"],[0],scope())
        with self.assertRaises(ValueError): validate_services([f"host{i}.example" for i in range(257)],[80],scope())

if __name__=="__main__": unittest.main()
