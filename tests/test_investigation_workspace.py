"""K30 investigation workspace contracts and bounded package behavior."""
import unittest
from pathlib import Path

from modules.topology.frontend.build import read_frontend_manifest

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "modules" / "topology" / "frontend"


class InvestigationWorkspaceContractTests(unittest.TestCase):
    def test_manifest_dependency_order_and_entrypoint(self):
        manifest = read_frontend_manifest()
        modules = manifest["modules"]
        ids = [item["id"] for item in modules]
        positions = {name: index for index, name in enumerate(ids)}
        self.assertEqual(ids[-1], "interactions")
        workspace = next(item for item in modules if item["id"] == "investigation-workspace")
        self.assertIn("security-graph", workspace["depends_on"])
        self.assertLess(positions["investigation-workspace"], positions["interactions"])
        self.assertEqual(workspace["path"], "investigation-workspace.js")

    def test_workspace_has_explicit_schema_and_resource_limits(self):
        source = (FRONTEND / "investigation-workspace.js").read_text(encoding="utf-8")
        for expected in (
            'const INVESTIGATION_WORKSPACE_SCHEMA="spectrascan-investigation-workspace"',
            'const INVESTIGATION_WORKSPACE_VERSION="1.0.0"',
            "INVESTIGATION_MAX_SESSIONS=50",
            "INVESTIGATION_MAX_NOTES=500",
            "INVESTIGATION_MAX_BOOKMARKS=1000",
            "INVESTIGATION_MAX_PIVOTS=1000",
            "INVESTIGATION_MAX_PACKAGE_BYTES=2*1024*1024",
            "function validateInvestigationWorkspace",
            "function investigationCaptureViewState",
        ):
            self.assertIn(expected, source)

    def test_bookmarks_preserve_original_evidence_state_and_snapshot(self):
        source = (FRONTEND / "investigation-workspace.js").read_text(encoding="utf-8")
        for expected in (
            'classification:String(item.classification||"unclassified")',
            'snapshot_id:String(activeTopology.snapshot_id)',
            "evidence_count:Array.isArray(item.evidence)?item.evidence.length:0",
            "evidence:(Array.isArray(item.evidence)?item.evidence:[]).slice(0,30)",
        ):
            self.assertIn(expected, source)
        documentation = (ROOT / "docs" / "investigation-workspace-k30.md").read_text(encoding="utf-8")
        self.assertIn("do not create topology relationships", documentation)

    def test_viewer_shell_and_navigation_are_present(self):
        viewer = (ROOT / "modules" / "topology" / "viewer.py").read_text(encoding="utf-8")
        panels = (FRONTEND / "panels.js").read_text(encoding="utf-8")
        commands = (FRONTEND / "commands.js").read_text(encoding="utf-8")
        self.assertIn('id="investigationPane"', viewer)
        self.assertIn('id="investigationImportFile"', viewer)
        self.assertIn('data-tab="investigation"', viewer)
        self.assertIn('["investigation","investigationPane"]', panels)
        self.assertIn('route:"investigation"', commands)


if __name__ == "__main__":
    unittest.main()
