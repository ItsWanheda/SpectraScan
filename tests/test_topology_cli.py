import json
import tempfile
import unittest
from pathlib import Path
from argparse import Namespace
from modules.topology import NetworkGraph,NetworkNode,ObservationEvidence,stable_entity_id
from modules.topology.cli import _ports,_workbench,_archive,build_parser

class TopologyCliTests(unittest.TestCase):
    def test_port_parser(self):
        self.assertEqual(_ports("22,80,443,8000-8002"),(22,80,443,8000,8001,8002))
        with self.assertRaises(ValueError): _ports("0")
        with self.assertRaises(ValueError): _ports("1-300")

    def test_capture_cli_exposes_live_flow_workbench_options(self):
        args=build_parser().parse_args([
            "capture","--interface","Ethernet","--scope","192.0.2.0/24",
            "--topology","topology.json","--workbench","live.html",
        ])
        self.assertEqual(args.topology,"topology.json")
        self.assertEqual(args.workbench,"live.html")
        self.assertEqual(args.events_port,8766)

    def test_archive_command_and_interactive_snapshot_timeline(self):
        evidence=(ObservationEvidence("archive-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","198.51.100.10"),"host","archive-host",
                         evidence=evidence,attributes={"address":"198.51.100.10"})
        graph=NetworkGraph("archive-cli-snapshot",(host,),())
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            output=Path(directory)/"workbench.html"
            archive=Path(directory)/"archive"
            topology.write_text(graph.to_json(),encoding="utf-8")
            self.assertEqual(_archive(Namespace(topology=str(topology),history_dir=str(archive))),0)
            with self.assertRaises(FileExistsError):
                _archive(Namespace(topology=str(topology),history_dir=str(archive)))
            result=_workbench(Namespace(topology=str(topology),reports=[],output=str(output),
                                        overwrite=False,history_dir=str(archive),oui_database=None))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("history_snapshots",rendered)
            self.assertIn("Historical topology timeline",rendered)
            self.assertIn("snapshotSlider",rendered)

    def test_unified_3d_imports_phase_findings(self):
        evidence=(ObservationEvidence("cli-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","127.0.0.1"),"host","127.0.0.1",evidence=evidence,attributes={"ip":"127.0.0.1"})
        graph=NetworkGraph("cli-snapshot",(host,),())
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            report=Path(directory)/"phase-j.json"
            output=Path(directory)/"workbench.html"
            topology.write_text(graph.to_json(),encoding="utf-8")
            report.write_text(json.dumps({"schema":"spectrascan-active-validation/1.0","services":[{"target":"127.0.0.1","address":"127.0.0.1","port":8080,"state":"open","service":"http","fingerprint":"http","evidence":[{"method":"exposure_policy","unexpected":True}]}],"segmentation":[],"vulnerabilities":[]}),encoding="utf-8")
            result=_workbench(Namespace(topology=str(topology),reports=[str(report)],output=str(output),overwrite=False,history_dir=None,oui_database=None))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("Unexpected service exposure",rendered)
            self.assertIn("cli-snapshot",rendered)
            self.assertIn("spectrascan-active-validation/1.0",rendered)
            self.assertIn("phase-j.json",rendered)

if __name__=="__main__":unittest.main()
