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

    def test_public_documentation_describes_usage_without_internal_roadmaps(self):
        docs = (ROOT / "docs/README.md").read_text(encoding="utf-8")
        for heading in ("What it is for", "Installation", "Usage", "Authorization and responsible use", "License"):
            self.assertIn(heading, docs)
        for path in (ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "docs/README.md"):
            content = path.read_text(encoding="utf-8")
            self.assertNotRegex(content, r"(?i)\\broadmap\\b|\\bphase [A-J]\\b|\\bUI-\\d{2}\\b|\\bK\\d{1,2}\\b")

if __name__ == "__main__":
    unittest.main()
