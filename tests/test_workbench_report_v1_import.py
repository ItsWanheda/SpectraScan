"""Regression coverage for native SpectraScan report-v1 Workbench imports."""
import contextlib
import io
import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from modules.topology.legacy_import import import_legacy_reports
from modules.topology.cli import _workbench
from modules.topology.models import NetworkGraph, stable_entity_id


FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "workbench-report-v1-fixture.json"


class WorkbenchReportV1ImportTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_native_report_inventory_becomes_host_and_service_nodes(self):
        graph = import_legacy_reports([self.report], snapshot_id="report-v1-fixture")
        hosts = [node for node in graph.nodes if node.kind == "host"]
        services = [node for node in graph.nodes if node.kind == "service"]
        segments = [node for node in graph.nodes if node.kind == "subnet"]

        self.assertEqual(len(hosts), 3)
        self.assertEqual(len(services), 4)
        self.assertEqual(len(segments), 1)
        self.assertEqual(segments[0].attributes["cidr"], "192.0.2.0/24")
        self.assertTrue(any(node.attributes.get("port") == 443 for node in services))
        self.assertTrue(any(node.attributes.get("port") == 5432 for node in services))
        self.assertTrue(any(edge.relationship == "provides_service" for edge in graph.edges))
        self.assertTrue(any(edge.relationship == "communicates_with" for edge in graph.edges))
        self.assertTrue(any(edge.relationship == "contains" for edge in graph.edges))
        self.assertTrue(all(node.evidence for node in hosts + services))

    def test_cli_workbench_embeds_report_v1_inventory_and_traffic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            topology_path = root / "empty-topology.json"
            output_path = root / "workbench.html"
            topology_path.write_text(NetworkGraph("empty-fixture").to_json(), encoding="utf-8")
            args = Namespace(
                topology=str(topology_path),
                reports=[str(FIXTURE)],
                oui_database=None,
                history_dir=None,
                output=str(output_path),
                overwrite=False,
            )
            with contextlib.redirect_stdout(io.StringIO()):
                result = _workbench(args)

            self.assertEqual(result, 0)
            html = output_path.read_text(encoding="utf-8")
            self.assertIn("192.0.2.10", html)
            self.assertIn("192.0.2.20", html)
            self.assertIn("192.0.2.30", html)
            self.assertIn("SSH service exposed on lab server", html)
            self.assertIn("spectrascan-report/1.0.0", html)
            self.assertIn('"packets":42', html)
            self.assertIn('"destination_port":443', html)
            expected_host_id = stable_entity_id("host", "192.0.2.20")
            self.assertIn('"entities":["' + expected_host_id + '"]', html)


if __name__ == "__main__":
    unittest.main()
