"""UI-16/UI-17 quality and acceptance regression tests."""
import unittest
from pathlib import Path
from scripts.check_workbench_quality import check_workbench_quality, ROOT

class UI16UI17QualityTests(unittest.TestCase):
    def test_security_performance_and_three_platform_preflight(self):
        report = check_workbench_quality(ROOT)
        failed = [item for item in report["checks"] if not item["ok"]]
        self.assertTrue(report["ready"], failed)

    def test_ui16_storage_limit_and_live_quality_diagnostics(self):
        source = (ROOT / "modules/topology/frontend/ui-advanced.js").read_text(encoding="utf-8")
        for token in ("UI_ADVANCED_MAX_STORAGE_BYTES=512*1024", "ui16QualityMetrics", "uiAdvancedByteLength", "activeAnimations", "UI-16 · Performance & security hardening"):
            self.assertIn(token, source)
        self.assertIn("Saved workspace data exceeds the 512 KiB limit.", source)

    def test_ui17_release_panel_does_not_claim_external_ci_or_publication(self):
        source = (ROOT / "modules/topology/frontend/ui-advanced.js").read_text(encoding="utf-8")
        self.assertIn("UI-17 · Release acceptance", source)
        self.assertIn("External gate required", source)
        self.assertIn("Not performed", source)

    def test_full_ui_roadmap_has_all_milestones_and_three_os_gate(self):
        roadmap = (ROOT / "docs/ui-01-ui-17-roadmap.md").read_text(encoding="utf-8")
        for milestone in range(1, 18):
            self.assertIn(f"UI-{milestone:02d}", roadmap)
        for os_name in ("Ubuntu", "Windows", "macOS"):
            self.assertIn(os_name, roadmap)
        self.assertIn("same commit", roadmap)

if __name__ == "__main__":
    unittest.main()
