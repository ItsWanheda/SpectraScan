"""Phase D fixtures for the offline 3D topology investigation workbench."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from modules.topology.models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from modules.topology.viewer import (
    MAX_VIEWER_EDGES, MAX_VIEWER_NODES, main, render_topology_html, write_topology_html,
)
from modules.topology.discovery import DiscoveryResult
from modules.topology.intelligence import ServiceObservation, analyze_network


class TopologyViewerTests(unittest.TestCase):
    def graph(self, label="lab-host-01"):
        evidence = ObservationEvidence("independent-fixture", "synthetic topology")
        host_id = stable_entity_id("host", "192.0.2.10")
        service_id = stable_entity_id("service", "192.0.2.10:tcp:443")
        host = NetworkNode(host_id, "host", label, "observed", 0.99,
                           "192.0.2.10", (evidence,), {"address": "192.0.2.10"})
        service = NetworkNode(service_id, "service", "https (443/tcp)", "observed",
                              0.98, "192.0.2.10:tcp:443", (evidence,),
                              {"port": 443, "transport": "tcp", "name": "https"})
        edge = NetworkEdge(stable_entity_id("provides", host_id + service_id),
                           host_id, service_id, "provides_service", "observed",
                           0.98, (evidence,))
        return NetworkGraph("phase-d-fixture", (host, service), (edge,),
                            {"intelligence_version": "1.0.0"})

    def test_frontend_defines_shared_deterministic_hash_for_layout_and_edges(self):
        html = render_topology_html(self.graph())
        self.assertEqual(html.count("function hash(value)"), 1)
        self.assertIn("Math.imul(result,16777619)", html)
        self.assertIn("return result>>>0", html)
        self.assertIn("hash(String(node.id))", html)
        self.assertIn("hash(e.id)", html)

    def test_workbench_exposes_network_security_traffic_history_and_responsive_surfaces(self):
        payload = {
            "topology": self.graph().to_dict(),
            "traffic_flows": [{"source": "192.0.2.10", "destination": "192.0.2.11", "protocol": "tcp", "bytes": 1200}],
            "history": {"added_nodes": ["host:" + "a" * 24], "changed_nodes": [{"id": "host:" + "b" * 24}]},
            "discovery_status": {"status": "completed", "progress": {"percent": 100}},
        }
        html = render_topology_html(payload)
        for expected in ("data-tab=\"traffic\"", "data-tab=\"history\"", "trafficFlows",
                         "renderTraffic", "renderHistory", "drawTrafficFlows",
                         "deviceType", "drawDeviceMark", "layerFilter", "showZones",
                         "pathSource", "shortestPath", "discovery_status", "inspectorToggle",
                         "connectDiscoveryStream", "new EventSource", "addEventListener(\"asset\""):
            self.assertIn(expected, html)

    def test_workbench_rejects_malformed_traffic_and_status_data(self):
        payload = {"topology": self.graph().to_dict(), "traffic_flows": ["not-an-object"]}
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = {"topology": self.graph().to_dict(), "discovery_status": []}
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_workbench_exposes_structured_layout_and_signal_controls(self):
        html = render_topology_html(self.graph())
        self.assertIn('id="layoutMode"', html)
        self.assertIn('Hierarchical layout', html)
        self.assertIn('Radial layout', html)
        self.assertIn('Network clusters', html)
        self.assertIn('Force-directed layout', html)
        self.assertIn('mode==="clustered"', html)
        self.assertIn('mode==="force"', html)
        self.assertIn('id="fitView"', html)
        self.assertIn('id="signalToggle"', html)
        self.assertIn('function makePositions', html)
        self.assertIn('function kv(key,value)', html)
        self.assertIn('function riskForNode', html)
        self.assertIn('stream.addEventListener("traffic"', html)
        self.assertIn('Live traffic', html)
        self.assertIn('function drawMinimap', html)
        self.assertIn('function activateSnapshot', html)
        self.assertIn('Historical topology timeline', html)
        self.assertIn('Evidence observation timeline', html)
        self.assertIn('function evidenceHtml(records)', html)
        self.assertEqual(html.count('function select(item)'), 1)
        self.assertIn('Directional traffic playback', html)
        self.assertIn('zoneFilter', html)
        self.assertIn('protocolFilter', html)
        self.assertIn('inventory-group', html)
        self.assertIn('risk_score', html)
        self.assertIn('High risk', html)
        self.assertIn('classification==="observed"', html)
        self.assertIn('function animateSignals', html)
        self.assertIn("Evidence records", html)
        self.assertIn("Observed links", html)
        self.assertIn("parentLabel", html)
        self.assertIn("not live packet capture", html)

    def test_renders_self_contained_offline_html(self):
        html = render_topology_html(self.graph())
        self.assertIn("Network investigation workbench", html)
        self.assertIn("canvas", html)
        self.assertIn("Drag to rotate", html)
        self.assertIn("phase-d-fixture", html)
        self.assertNotIn("<script src=", html)
        self.assertNotIn("<link rel=\"stylesheet\"", html)

    def test_renders_real_phase_c_intelligence_report(self):
        report = analyze_network(
            DiscoveryResult(),
            snapshot_id="phase-d-phase-c-integration",
            services=(ServiceObservation("192.0.2.30", 23),),
        )
        html = render_topology_html(report)
        self.assertIn("cleartext_remote_access", html)
        self.assertIn("telnet", html)
        self.assertIn("network-reachable", html)

    def test_cli_generates_viewer_from_topology_json(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            target = Path(directory) / "workbench.html"
            source.write_text(json.dumps(self.graph().to_dict()), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                result = main([str(source), "--output", str(target)])
            self.assertEqual(result, 0)
            self.assertTrue(target.is_file())
            self.assertIn("phase-d-fixture", target.read_text(encoding="utf-8"))

    def test_embeds_phase_c_findings_and_services(self):
        payload = {
            "topology": self.graph().to_dict(),
            "services": [{"address": "192.0.2.10", "port": 443, "name": "https"}],
            "findings": [{"id": "finding:fixture", "title": "Review service exposure",
                          "severity": "medium", "confidence": 0.7,
                          "description": "Check intended exposure.", "entities": []}],
        }
        html = render_topology_html(payload)
        self.assertIn("Review service exposure", html)
        self.assertIn("services", html)
        self.assertIn("findings", html)

    def test_untrusted_labels_cannot_terminate_script_element(self):
        html = render_topology_html(self.graph("</script><script>alert(1)</script>"))
        self.assertNotIn("</script><script>alert(1)</script>", html)
        self.assertIn("\\u003c/script\\u003e", html)

    def test_rejects_wrong_schema_and_version(self):
        payload = self.graph().to_dict()
        payload["topology_schema"]["name"] = "other-schema"
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload["topology_schema"]["name"] = "spectrascan-network-topology"
        payload["topology_schema"]["version"] = "2.0.0"
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_rejects_invalid_node_classification_and_confidence(self):
        payload = self.graph().to_dict()
        payload["nodes"][0]["classification"] = "verified-by-ai"
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = self.graph().to_dict()
        payload["nodes"][0]["confidence"] = 1.01
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload["nodes"][0]["confidence"] = 10 ** 10000
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_rejects_malformed_evidence_records(self):
        payload = self.graph().to_dict()
        payload["nodes"][0]["evidence"] = [{"source": "fixture"}]
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = self.graph().to_dict()
        payload["edges"][0]["evidence"] = []
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_rejects_duplicate_node_ids_and_dangling_edges(self):
        payload = self.graph().to_dict()
        payload["nodes"].append(dict(payload["nodes"][0]))
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = self.graph().to_dict()
        payload["edges"][0]["target"] = "host:" + "0" * 24
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_rejects_invalid_report_collections_and_non_finite_json(self):
        payload = {"topology": self.graph().to_dict(), "findings": {}}
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = self.graph().to_dict()
        payload["metadata"]["invalid"] = float("nan")
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_rejects_entity_count_limits(self):
        payload = self.graph().to_dict()
        payload["nodes"] = payload["nodes"] * (MAX_VIEWER_NODES // 2 + 1)
        with self.assertRaises(ValueError):
            render_topology_html(payload)
        payload = self.graph().to_dict()
        payload["edges"] = payload["edges"] * (MAX_VIEWER_EDGES // 2 + 1)
        with self.assertRaises(ValueError):
            render_topology_html(payload)

    def test_writes_atomically_and_refuses_overwrite_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "network.html"
            result = write_topology_html(self.graph(), target)
            self.assertEqual(result, target)
            self.assertTrue(target.is_file())
            self.assertIn("phase-d-fixture", target.read_text(encoding="utf-8"))
            with self.assertRaises(FileExistsError):
                write_topology_html(self.graph(), target)
            write_topology_html(self.graph("updated-host"), target, overwrite=True)
            self.assertIn("updated-host", target.read_text(encoding="utf-8"))

    def test_refuses_symlink_destination(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual = root / "actual.html"
            actual.write_text("keep", encoding="utf-8")
            link = root / "link.html"
            try:
                link.symlink_to(actual)
            except OSError:
                self.skipTest("symlink creation is not permitted")
            with self.assertRaises(ValueError):
                write_topology_html(self.graph(), link, overwrite=True)
            self.assertEqual(actual.read_text(encoding="utf-8"), "keep")

    def test_custom_title_is_escaped(self):
        html = render_topology_html(self.graph(), title='Topology "Review" <Lab>')
        self.assertIn("Topology &quot;Review&quot; &lt;Lab&gt;", html)

    def test_json_export_is_preserved_in_workbench_payload(self):
        payload = {"topology": self.graph().to_dict(), "device_fingerprints": {
            "192.0.2.10": {"device_type": "server", "confidence": 0.8}}}
        html = render_topology_html(payload)
        self.assertIn("device_fingerprints", html)
        self.assertIn("server", html)


if __name__ == "__main__":
    unittest.main()
