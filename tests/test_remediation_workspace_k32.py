"""K32 remediation workspace contracts and safety boundaries."""
import unittest
from pathlib import Path
from modules.topology.frontend.build import read_frontend_manifest

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "modules" / "topology" / "frontend"


class RemediationWorkspaceK32Tests(unittest.TestCase):
    def test_manifest_orders_remediation_before_entrypoint(self):
        items = read_frontend_manifest()["modules"]
        ids = [item["id"] for item in items]
        positions = {value: index for index, value in enumerate(ids)}
        module = next(item for item in items if item["id"] == "remediation-workspace")
        self.assertIn("investigation-assistant", module["depends_on"])
        self.assertLess(positions["remediation-workspace"], positions["interactions"])
        self.assertEqual(ids[-1], "interactions")

    def test_source_is_bounded_and_versioned(self):
        source = (FRONTEND / "remediation-workspace.js").read_text(encoding="utf-8")
        for item in (
            "spectrascan-remediation-workspace",
            "REMEDIATION_MAX_TASKS=1000",
            "REMEDIATION_MAX_EVENTS=200",
            "REMEDIATION_MAX_PACKAGE=4*1024*1024",
            "function validateRemediationWorkspace",
            "function remediationImport",
        ):
            self.assertIn(item, source)

    def test_approval_and_status_transitions_are_fail_closed(self):
        source = (FRONTEND / "remediation-workspace.js").read_text(encoding="utf-8")
        for item in (
            "who.toLowerCase()===task.created_by.toLowerCase()",
            "Approval requires a different named reviewer",
            "This status transition is not permitted",
            "Completion record must describe the work performed",
            "Enter a verification reference or analyst observation",
        ):
            self.assertIn(item, source)

    def test_evidence_and_planning_only_semantics_are_preserved(self):
        source = (FRONTEND / "remediation-workspace.js").read_text(encoding="utf-8")
        for item in (
            "source_snapshot_id:snapshot",
            "source_classification:",
            "source_evidence_count:",
            "affected_asset_ids:",
            'execution!=="planning_only"',
            "No live control-plane action is available",
        ):
            self.assertIn(item, source)
        for item in ("fetch(", "XMLHttpRequest", "WebSocket", "eval("):
            self.assertNotIn(item, source)

    def test_route_and_menu_registration(self):
        contracts = (FRONTEND / "contracts.js").read_text(encoding="utf-8")
        panels = (FRONTEND / "panels.js").read_text(encoding="utf-8")
        self.assertIn('"remediation"', contracts)
        self.assertIn('["remediation","remediationPane"]', panels)
        self.assertIn(
            "workbenchRegisterToolRoute",
            (FRONTEND / "remediation-workspace.js").read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
