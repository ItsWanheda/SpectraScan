import tempfile
import unittest
from pathlib import Path

from modules.topology import (
    NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence,
    analyze_attack_paths, analyze_graph, analyze_segmentation,
    compare_investigations, compare_segmentation, correlate_risks, export_workbench, investigate,
    stable_entity_id,
)


def evidence():
    return (ObservationEvidence("fixture", "independent-test"),)


def node(kind, label, **attributes):
    return NetworkNode(stable_entity_id(kind, label), kind, label,
                       evidence=evidence(), attributes=attributes)


def edge(source, target, relationship="connects", classification="observed"):
    return NetworkEdge(stable_entity_id("edge", source.id + target.id + relationship),
                       source.id, target.id, relationship, classification=classification,
                       confidence=0.9 if classification == "observed" else 0.55,
                       evidence=evidence() if classification == "observed" else ())


def fixture(snapshot="2026-12-29T120000Z", extra=False):
    entry = node("host", "workstation", segment_id="users", open_ports=[22])
    gateway = node("gateway", "edge-router", segment_id="dmz", role="gateway")
    server = node("server", "sensitive-server", segment_id="core", sensitive=True)
    nodes = [entry, gateway, server]
    edges = [edge(entry, gateway), edge(gateway, server, classification="inferred")]
    if extra:
        extra_node = node("host", "new-host", segment_id="users")
        nodes.append(extra_node)
        edges.append(edge(entry, extra_node))
    return NetworkGraph(snapshot, tuple(nodes), tuple(edges)), entry, gateway, server


class PhaseFTests(unittest.TestCase):
    def test_attack_paths_preserve_observed_and_inferred_classification(self):
        graph, entry, _, server = fixture()
        paths = analyze_attack_paths(graph, [entry.id], [server.id])
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].classification, "inferred")
        self.assertEqual(paths[0].nodes[0], entry.id)
        self.assertEqual(paths[0].nodes[-1], server.id)
        self.assertGreater(paths[0].priority_score, 0)

    def test_observed_only_paths_exclude_inferred_relationships(self):
        graph, entry, _, server = fixture()
        self.assertEqual(analyze_attack_paths(graph, [entry.id], [server.id], include_inferred=False), ())

    def test_graph_metrics_find_articulation_and_bridge(self):
        graph, entry, gateway, server = fixture()
        metrics = analyze_graph(graph)
        self.assertIn(gateway.id, metrics.articulation_points)
        self.assertEqual(len(metrics.bridges), 2)
        self.assertEqual(len(metrics.components), 1)
        self.assertIn(gateway.id, metrics.critical_nodes)

    def test_segmentation_uses_explicit_metadata_and_marks_boundary(self):
        graph, _, gateway, _ = fixture()
        segments = {x.id: x for x in analyze_segmentation(graph)}
        self.assertEqual(set(segments), {"users", "dmz", "core"})
        self.assertTrue(segments["users"].cross_segment_edges)
        self.assertEqual(segments["dmz"].gateways, (gateway.id,))

    def test_unassigned_nodes_are_not_claimed_as_isolated_segments(self):
        a = node("host", "a")
        graph = NetworkGraph("unassigned", (a,), ())
        segment, = analyze_segmentation(graph)
        self.assertFalse(segment.isolated)

    def test_intended_segmentation_comparison_flags_unexpected_edges(self):
        graph, _, _, _ = fixture()
        assessment = compare_segmentation(graph, [("users", "core")])
        self.assertEqual(len(assessment.observed_cross_segment_edges), 1)
        self.assertEqual(len(assessment.unexpected_cross_segment_edges), 1)
        self.assertEqual(assessment.expected_but_unobserved_pairs, (("core", "users"),))
        self.assertIn("not proof", assessment.to_dict()["interpretation"])

    def test_segmentation_comparison_rejects_unknown_segment_pairs(self):
        graph, _, _, _ = fixture()
        with self.assertRaises(ValueError):
            compare_segmentation(graph, [("users", "unknown")])

    def test_management_port_is_lead_not_vulnerability(self):
        graph, entry, _, _ = fixture()
        risks = correlate_risks(graph)
        risk = next(item for item in risks if item.code == "management_service_exposure")
        self.assertEqual(risk.code, "management_service_exposure")
        self.assertIn("Port presence alone", risk.reasons[-1])
        self.assertEqual(risk.severity, "medium")

    def test_sensitive_asset_path_correlates_management_exposure(self):
        graph, entry, _, server = fixture()
        risks = correlate_risks(graph)
        self.assertTrue(any(x.code == "management_to_sensitive_asset_path" and
                            x.entities == (entry.id, server.id) for x in risks))

    def test_report_json_and_html_are_exportable(self):
        graph, entry, _, server = fixture()
        report = investigate(graph, entry_points=[entry.id], sensitive_assets=[server.id], intended_allowed_pairs=[("users", "core")])
        self.assertIn('"attack_paths"', report.to_json())
        self.assertIsNotNone(report.segmentation_assessment)
        self.assertEqual(len(report.topology_nodes), 3)
        html = report.to_html()
        self.assertIn("SpectraScan — Investigation Workbench", html)
        self.assertNotIn("__REPORT_DATA__", html)
        with tempfile.TemporaryDirectory() as directory:
            path = export_workbench(report, Path(directory) / "workbench.html")
            self.assertTrue(path.is_file())
            with self.assertRaises(FileExistsError):
                export_workbench(report, path)

    def test_historical_comparison_tracks_new_paths_and_risks(self):
        old, entry, _, server = fixture("2026-12-29T120000Z")
        current, _, _, _ = fixture("2026-12-29T130000Z", extra=True)
        old_report = investigate(old, entry_points=[entry.id], sensitive_assets=[server.id])
        new_report = investigate(current, entry_points=[entry.id], sensitive_assets=[server.id])
        comparison = compare_investigations(old, current, old_report, new_report)
        self.assertEqual(comparison["snapshot_diff"]["summary"]["nodes_added"], 1)
        self.assertIn("interpretation", comparison)

    def test_invalid_entry_point_fails_closed(self):
        graph, _, _, server = fixture()
        with self.assertRaises(ValueError):
            analyze_attack_paths(graph, ["host:" + "0" * 24], [server.id])

    def test_management_ports_are_validated_from_integer_attributes(self):
        a = node("host", "invalid-port", open_ports=[True, 70000, "22"])
        graph = NetworkGraph("invalid-ports", (a,), ())
        self.assertEqual(correlate_risks(graph), ())


    def test_phase_c_service_nodes_are_management_exposure_sources(self):
        host = node("host", "admin-host")
        service = node("service", "ssh-service", port=22, category="remote_access")
        graph = NetworkGraph("service-node", (host, service), (edge(host, service, "provides_service"),))
        risks = correlate_risks(graph)
        self.assertEqual(len(risks), 1)
        self.assertEqual(risks[0].entities, (service.id,))

    def test_parallel_relationships_are_not_reported_as_bridges(self):
        a, b = node("host", "parallel-a"), node("host", "parallel-b")
        first = edge(a, b, "relationship-one")
        second = edge(a, b, "relationship-two")
        graph = NetworkGraph("parallel", (a, b), (first, second))
        self.assertEqual(analyze_graph(graph).bridges, ())

    def test_attack_path_pair_budget_is_enforced(self):
        entries = [node("host", "entry-" + str(i)) for i in range(17)]
        targets = [node("server", "target-" + str(i)) for i in range(16)]
        graph = NetworkGraph("pair-budget", tuple(entries + targets), ())
        with self.assertRaises(ValueError):
            analyze_attack_paths(graph, [x.id for x in entries], [x.id for x in targets])


if __name__ == "__main__":
    unittest.main()
