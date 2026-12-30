"""Canonical network-topology model contract tests."""
import json, unittest
from modules.topology import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
class TestTopologyModels(unittest.TestCase):
    def setUp(self):
        self.evidence = ObservationEvidence("local-network-discovery", "arp-response", "2026-12-29T12:00:00Z", {"interface": "eth0"})
        self.host_id = stable_entity_id("host", "192.0.2.10"); self.service_id = stable_entity_id("service", "192.0.2.10/tcp/443")
    def test_stable_ids_are_case_normalized_and_type_scoped(self):
        self.assertEqual(stable_entity_id("host", "EXAMPLE.test"), stable_entity_id("host", "example.test"))
        self.assertNotEqual(stable_entity_id("host", "example.test"), stable_entity_id("service", "example.test"))
    def test_observed_entities_require_evidence(self):
        with self.assertRaises(ValueError): NetworkNode(self.host_id, "host", "192.0.2.10")
        self.assertEqual(NetworkNode(self.host_id, "host", "192.0.2.10", evidence=(self.evidence,)).classification, "observed")
    def test_inferred_entities_are_explicit(self):
        node = NetworkNode(stable_entity_id("device", "candidate-router"), "device", "Possible router", classification="inferred", confidence=0.4)
        self.assertEqual(node.classification, "inferred"); self.assertEqual(node.confidence, 0.4)
    def test_graph_rejects_dangling_and_duplicate_relationships(self):
        host = NetworkNode(self.host_id, "host", "192.0.2.10", evidence=(self.evidence,))
        edge = NetworkEdge(stable_entity_id("edge", "host-service"), self.host_id, self.service_id, "exposes", evidence=(self.evidence,))
        with self.assertRaisesRegex(ValueError, "unknown node"): NetworkGraph("snapshot-1", nodes=(host,), edges=(edge,))
        with self.assertRaisesRegex(ValueError, "unique"): NetworkGraph("snapshot-1", nodes=(host, host))
        service = NetworkNode(self.service_id, "service", "tcp/443", evidence=(self.evidence,))
        graph = NetworkGraph("snapshot-1", nodes=(service, host), edges=(edge,))
        self.assertEqual([x.id for x in graph.nodes], sorted([self.host_id, self.service_id]))
    def test_serialization_is_deterministic_and_versioned(self):
        host = NetworkNode(self.host_id, "host", "192.0.2.10", evidence=(self.evidence,)); service = NetworkNode(self.service_id, "service", "tcp/443", evidence=(self.evidence,))
        edge = NetworkEdge(stable_entity_id("edge", "host-service"), self.host_id, self.service_id, "exposes", evidence=(self.evidence,))
        first = NetworkGraph("snapshot-1", nodes=(service, host), edges=(edge,)).to_json(); second = NetworkGraph("snapshot-1", nodes=(host, service), edges=(edge,)).to_json()
        self.assertEqual(first, second); payload = json.loads(first)
        self.assertEqual(payload["topology_schema"], {"name": "spectrascan-network-topology", "version": "1.0.0"})
        self.assertEqual(len(payload["nodes"]), 2); self.assertEqual(payload["edges"][0]["classification"], "observed")
    def test_invalid_confidence_and_non_json_attributes_are_rejected(self):
        with self.assertRaises(ValueError): NetworkNode(self.host_id, "host", "host", classification="inferred", confidence=float("nan"))
        with self.assertRaises(ValueError): NetworkNode(self.host_id, "host", "host", classification="inferred", attributes={"bad": object()})
    def test_published_json_schema_matches_model_identity(self):
        from pathlib import Path
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "network-topology-v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["topology_schema"]["properties"]["name"]["const"], "spectrascan-network-topology")
        self.assertEqual(schema["properties"]["topology_schema"]["properties"]["version"]["const"], "1.0.0")
        self.assertEqual(set(schema["required"]), {"topology_schema", "snapshot_id", "nodes", "edges", "metadata"})

if __name__ == "__main__": unittest.main()
