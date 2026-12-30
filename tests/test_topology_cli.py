import json
import tempfile
import unittest
from pathlib import Path
from argparse import Namespace
from modules.topology import NetworkGraph,NetworkNode,ObservationEvidence,stable_entity_id
from modules.topology.cli import _ports,_workbench

class TopologyCliTests(unittest.TestCase):
    def test_port_parser(self):
        self.assertEqual(_ports("22,80,443,8000-8002"),(22,80,443,8000,8001,8002))
        with self.assertRaises(ValueError): _ports("0")
        with self.assertRaises(ValueError): _ports("1-300")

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
            result=_workbench(Namespace(topology=str(topology),reports=[str(report)],output=str(output),overwrite=False))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("Unexpected service exposure",rendered)
            self.assertIn("cli-snapshot",rendered)
            self.assertIn("spectrascan-active-validation/1.0",rendered)
            self.assertIn("phase-j.json",rendered)

if __name__=="__main__":unittest.main()
