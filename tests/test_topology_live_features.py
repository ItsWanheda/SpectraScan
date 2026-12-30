"""Regression coverage for live discovery, legacy ingestion and flow telemetry."""
import unittest

from modules.topology.event_stream import DiscoveryEventHub
from modules.topology.legacy_import import import_legacy_reports
from modules.topology.telemetry import normalize_flow, normalize_flows
from modules.topology.device_fingerprints import classify_device_fingerprint


class LiveTopologyFeatureTests(unittest.TestCase):
    def test_legacy_reports_become_canonical_entities_with_provenance(self):
        reports = [
            {"module": "tcp-scan", "hosts": [
                {"ip": "192.0.2.10", "hostname": "lab-server",
                 "open_ports": [22, {"port": 443, "name": "https"}]},
                {"ip": "192.0.2.11", "services": [{"port": 445, "name": "smb"}]},
            ], "connections": [{"source": "192.0.2.10", "destination": "192.0.2.11", "protocol": "tcp"}]}
        ]
        graph = import_legacy_reports(reports, snapshot_id="legacy-test")
        hosts = [node for node in graph.nodes if node.kind == "host"]
        services = [node for node in graph.nodes if node.kind == "service"]
        self.assertEqual(len(hosts), 2)
        self.assertEqual({node.attributes["port"] for node in services}, {22, 443, 445})
        self.assertTrue(all(node.evidence[0].source == "tcp-scan" for node in hosts))
        self.assertTrue(any(edge.relationship == "observed_communication" for edge in graph.edges))
        self.assertTrue(all(edge.evidence for edge in graph.edges))

    def test_flow_normalization_merges_5_tuple_counters(self):
        rows = normalize_flows([
            {"src": "192.0.2.1", "dst": "192.0.2.2", "proto": 6, "sport": 1234, "dport": 443,
             "packets": 2, "bytes": 200, "timestamp": 10},
            {"source": "192.0.2.1", "destination": "192.0.2.2", "protocol": "tcp",
             "source_port": 1234, "destination_port": 443, "packets": 3, "bytes": 300,
             "first_seen": 11, "last_seen": 12},
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["packets"], 5)
        self.assertEqual(rows[0]["bytes"], 500)
        self.assertEqual(rows[0]["first_seen"], 10)
        self.assertEqual(rows[0]["last_seen"], 12)

    def test_flow_normalizer_rejects_invalid_endpoints_and_counters(self):
        with self.assertRaises(ValueError):
            normalize_flow({"source": "not-an-ip", "destination": "192.0.2.2"})
        with self.assertRaises(ValueError):
            normalize_flow({"source": "192.0.2.1", "destination": "192.0.2.2", "packets": -1})

    def test_event_hub_publishes_and_unsubscribes_without_blocking(self):
        hub = DiscoveryEventHub(queue_size=8)
        channel = hub.subscribe()
        hub.publish("progress", {"status": "running", "progress": {"percent": 50}})
        self.assertEqual(channel.get_nowait(), ("progress", {"status": "running", "progress": {"percent": 50}}))
        hub.publish("traffic", {"source": "192.0.2.1", "destination": "192.0.2.2",
                                "protocol": "tcp", "packets": 1, "bytes": 64})
        self.assertEqual(channel.get_nowait()[0], "traffic")
        hub.unsubscribe(channel)
        hub.publish("complete", {"status": "completed"})
        self.assertEqual(channel.qsize(), 0)
        hub.close()

    def test_device_classification_uses_trusted_mac_vendor_mapping(self):
        kind, confidence, reasons = classify_device_fingerprint(
            mac_address="aa:bb:cc:11:22:33",
            services=["unifi-controller", "https"],
            oui_vendors={"AA:BB:CC": "Ubiquiti Networks"},
        )
        self.assertEqual(kind, "access_point")
        self.assertGreaterEqual(confidence, 0.62)
        self.assertTrue(any("MAC OUI vendor" in reason for reason in reasons))

    def test_device_classification_uses_multiple_fingerprints(self):
        kind, confidence, reasons = classify_device_fingerprint(
            hostname="edge-fw-01", vendor="Example Networks",
            services=["https", "ssh"], banners=["Fortinet FortiGate"],
            protocols=["tcp", "https"],
        )
        self.assertEqual(kind, "firewall")
        self.assertGreaterEqual(confidence, 0.62)
        self.assertTrue(reasons)


if __name__ == "__main__":
    unittest.main()
