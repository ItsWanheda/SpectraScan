import json
import tempfile
import unittest
from pathlib import Path

from modules.topology.cli import main
from modules.topology.models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id


def graph():
    evidence = [ObservationEvidence("cli-fixture", "test").to_dict()]
    host = NetworkNode(stable_entity_id("host", "192.0.2.10"), "host", "192.0.2.10",
                       evidence=tuple(ObservationEvidence(**x) for x in evidence),
                       attributes={"ip": "192.0.2.10"})
    service = NetworkNode(stable_entity_id("service", "192.0.2.10:443"), "service",
                          "192.0.2.10:443",
                          evidence=tuple(ObservationEvidence(**x) for x in evidence),
                          attributes={"ip": "192.0.2.10", "port": 443})
    edge = NetworkEdge(stable_entity_id("edge", "cli-service"), host.id, service.id,
                       "provides_service", evidence=tuple(ObservationEvidence(**x) for x in evidence))
    return NetworkGraph("cli-security", (host, service), (edge,))


class SecurityCommandTests(unittest.TestCase):
    def test_security_command_exports_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "topology.json").write_text(graph().to_json(), encoding="utf-8")
            (root / "validation.json").write_text(json.dumps({
                "schema": "spectrascan-active-validation/1.0",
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
                              "port": 443, "state": "open",
                              "evidence": [{"method": "tcp_connect", "address": "192.0.2.10",
                                            "port": 443, "latency_ms": 1.2,
                                            "observed_at": "2026-12-29T09:59:30Z"}]}],
                "segmentation": [],
                "vulnerabilities": [],
            }), encoding="utf-8")
            result = main(["security", "--topology", str(root / "topology.json"),
                           "--validation", str(root / "validation.json"),
                           "--format", "json", "-o", str(root / "security.json")])
            self.assertEqual(result, 0)
            report = json.loads((root / "security.json").read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "spectrascan-security-intelligence/1.0")
            self.assertEqual(report["metadata"]["validated_open_tcp_endpoints"], 1)

    def test_security_command_refuses_overwrite_without_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "topology.json").write_text(graph().to_json(), encoding="utf-8")
            destination = root / "security.json"
            destination.write_text("existing", encoding="utf-8")
            result = main(["security", "--topology", str(root / "topology.json"),
                           "--format", "json", "-o", str(destination)])
            self.assertEqual(result, 2)
            self.assertEqual(destination.read_text(encoding="utf-8"), "existing")


if __name__ == "__main__":
    unittest.main()
