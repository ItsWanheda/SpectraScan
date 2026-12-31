"""K31 evidence-grounded assistant contract and uncertainty tests."""
import unittest
from pathlib import Path

from modules.topology.frontend.build import read_frontend_manifest

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "modules" / "topology" / "frontend"


class InvestigationAssistantContractTests(unittest.TestCase):
    def test_manifest_orders_assistant_after_case_workspace(self):
        modules = read_frontend_manifest()["modules"]
        ids = [item["id"] for item in modules]
        positions = {name: index for index, name in enumerate(ids)}
        assistant = next(item for item in modules if item["id"] == "investigation-assistant")
        self.assertIn("investigation-workspace", assistant["depends_on"])
        self.assertLess(positions["investigation-assistant"], positions["interactions"])
        self.assertEqual(assistant["path"], "investigation-assistant.js")

    def test_answer_engine_is_local_bounded_and_citation_bearing(self):
        source = (FRONTEND / "investigation-assistant.js").read_text(encoding="utf-8")
        for expected in (
            'const INVESTIGATION_ASSISTANT_SCHEMA="spectrascan-investigation-assistant"',
            "INVESTIGATION_ASSISTANT_MAX_RECORDS=12000",
            "INVESTIGATION_ASSISTANT_MAX_RECORD_BYTES=16000",
            "INVESTIGATION_ASSISTANT_MAX_RESULTS=8",
            "function investigationAssistantSources",
            "function investigationAssistantAnswer",
            "snapshot_id:",
            "evidence_count:",
            "Uncertainty:",
        ):
            self.assertIn(expected, source)
        self.assertNotIn("fetch(", source)
        self.assertNotIn("XMLHttpRequest", source)

    def test_no_match_and_unsupported_conclusions_are_disclosed(self):
        source = (FRONTEND / "investigation-assistant.js").read_text(encoding="utf-8")
        self.assertIn("I cannot establish an answer from the currently loaded records", source)
        self.assertIn("not proof of causation, exploitability, compromise, ownership or current reachability", source)
        self.assertIn("does not infer missing facts", source)
        self.assertIn("some matching records have no attached evidence", source)

    def test_viewer_navigation_and_dom_contract(self):
        viewer = (ROOT / "modules" / "topology" / "viewer.py").read_text(encoding="utf-8")
        panels = (FRONTEND / "panels.js").read_text(encoding="utf-8")
        bootstrap = (FRONTEND / "bootstrap.js").read_text(encoding="utf-8")
        commands = (FRONTEND / "commands.js").read_text(encoding="utf-8")
        self.assertIn('id="investigationAssistantPane"', viewer)
        self.assertIn('data-tab="investigation-assistant"', viewer)
        self.assertIn('["investigation-assistant","investigationAssistantPane"]', panels)
        self.assertIn('"investigationAssistantPane"', bootstrap)
        self.assertIn('route:"investigation-assistant"', commands)


if __name__ == "__main__":
    unittest.main()
