"""K13 UI design token and evidence-state contract tests."""
import unittest

from modules.topology.models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence
from modules.topology.viewer import render_topology_html


class UIDesignFoundationTests(unittest.TestCase):
    def graph(self):
        evidence = ObservationEvidence("ui-foundation-fixture", "synthetic test evidence")
        host = NetworkNode("host:" + "a" * 24, "host", "design-fixture-host", "observed",
                           0.99, "192.0.2.44", (evidence,), {"address": "192.0.2.44"})
        service = NetworkNode("service:" + "b" * 24, "service", "https", "inferred",
                              0.55, "192.0.2.44:tcp:443", (), {"port": 443, "transport": "tcp"})
        edge = NetworkEdge("link:" + "c" * 24, host.id, service.id, "may_provide",
                           "inferred", 0.55, (evidence,))
        return NetworkGraph("k13-design-foundation", (host, service), (edge,), {})

    def test_generated_workbench_exposes_canonical_design_tokens(self):
        html = render_topology_html(self.graph())
        for token in ("--ss-color-canvas","--ss-color-surface","--ss-color-border",
                      "--ss-color-text","--ss-color-focus","--ss-evidence-observed",
                      "--ss-evidence-validated","--ss-evidence-inferred","--ss-evidence-historical",
                      "--ss-evidence-unidentified","--ss-font-sans","--ss-font-mono",
                      "--ss-type-body","--ss-space-6","--ss-radius-card","--ss-focus-ring",
                      "prefers-reduced-motion","forced-colors"):
            with self.subTest(token=token):
                self.assertIn(token, html)

    def test_evidence_states_have_non_color_visual_distinctions(self):
        html = render_topology_html(self.graph())
        for selector in (".pill.observed",".pill.validated",".pill.inferred",
                         ".pill.historical",".pill.unidentified"):
            self.assertIn(selector, html)
        self.assertIn("border-style:double", html)
        self.assertIn("border-style:dashed", html)
        self.assertIn("border-style:dotted", html)
        self.assertIn(".pill:before", html)
        self.assertIn("class=\"pill '+esc(n.classification)+'\"", html)

    def test_validated_is_reserved_not_an_inferred_data_state(self):
        payload = self.graph().to_dict()
        payload["nodes"][0]["classification"] = "validated"
        with self.assertRaisesRegex(ValueError, "classification is invalid"):
            render_topology_html(payload)

    def test_archived_snapshots_are_visually_marked_as_historical(self):
        graph = self.graph()
        latest = graph.to_dict()
        latest["snapshot_id"] = "k13-latest"
        html = render_topology_html({"topology": graph.to_dict(),
                                     "history_snapshots":[{"topology":graph.to_dict()},
                                                          {"topology":latest}]})
        self.assertIn('class="pill historical">Historical snapshot</span>', html)
        self.assertIn('class="pill current">Latest snapshot</span>', html)
        self.assertIn(".pill.current", html)


if __name__ == "__main__":
    unittest.main()
