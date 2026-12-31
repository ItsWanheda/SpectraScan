"""K32–K34 user-flow browser tests for the offline workbench."""
import unittest
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
from modules.topology.models import NetworkNode, ObservationEvidence, NetworkGraph, stable_entity_id
from modules.topology.viewer import render_topology_html

def _workspaces_html():
    evidence = ObservationEvidence("k32-k34-browser", "synthetic-browser-fixture")
    host = NetworkNode(stable_entity_id("host", "192.0.2.81"), "host", "k32-k34-host",
                       "observed", 0.99, "192.0.2.81", (evidence,),
                       {"address": "192.0.2.81", "hostname": "k32-k34-host"})
    graph = NetworkGraph("k32-k34-browser-snapshot", (host,), (), {})
    return render_topology_html({"topology": graph.to_dict(), "findings": [{
        "id": "finding:k32-k34-browser", "title": "Synthetic remediation finding",
        "severity": "high", "classification": "observed", "entities": [host.id],
        "evidence": [{"source": "k32-k34-browser", "method": "synthetic browser test",
                      "observed_at": "2026-12-31T00:00:00Z", "details": {"fixture": True}}],
    }]})

@unittest.skipIf(sync_playwright is None, "Playwright is not installed")
class WorkbenchK32K34BrowserTests(unittest.TestCase):
    def _open_workspace(self, page, route):
        if route == "investigation":
            direct = page.locator("#investigationToggle")
            if direct.is_visible():
                direct.click()
            else:
                page.locator("#dashboardToggle").click()
                page.locator("#dashboardPane .dashboard-actions button").filter(
                    has_text="Investigation workspace"
                ).click()
            return
        page.locator("#workbenchToolsToggle").click()
        page.locator(f'[data-tool-route="{route}"]').click()

    def test_remediation_approval_and_collaboration_case_thread(self):
        for width, height in ((390, 844), (1440, 900)):
            with self.subTest(width=width):
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch()
                    try:
                        page = browser.new_page(viewport={"width": width, "height": height})
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.set_content(_workspaces_html(), wait_until="domcontentloaded")
                        page.wait_for_function("document.querySelector('#workbenchToolsToggle') !== null")
                        # K32: finding-linked proposal, review and independent approval.
                        self._open_workspace(page, "remediation")
                        self.assertTrue(page.locator("#remediationPane").is_visible())
                        page.locator("#remediationFindingSelect").select_option("finding:k32-k34-browser")
                        page.get_by_role("button", name="Create proposal", exact=True).click()
                        self.assertEqual(page.locator(".remediation-row").count(), 1)
                        self.assertIn("finding:k32-k34-browser", page.locator(".remediation-row").inner_text())
                        page.locator("#remediationActor").fill("Proposal Author")
                        page.get_by_role("button", name="Submit for review").click()
                        page.locator("#remediationActor").fill("Independent Reviewer")
                        page.locator("textarea[placeholder^='Required for approval']").fill(
                            "Reviewed the supplied evidence and approved this planning proposal."
                        )
                        page.get_by_role("button", name="Approve proposal").click()
                        self.assertIn("approved", page.locator(".remediation-row").inner_text())
                        # K33: create a K30 case, add a participant label and post a comment.
                        self._open_workspace(page, "investigation")
                        page.get_by_role("button", name="New investigation").click()
                        self._open_workspace(page, "collaboration")
                        self.assertIn("Investigation 1", page.locator("#collaborationPane").inner_text())
                        page.get_by_placeholder("Participant display name").fill("Second Analyst")
                        page.locator(".collaboration-add select").select_option("reviewer")
                        page.get_by_role("button", name="Add role label").click()
                        self.assertIn("Second Analyst", page.locator("#collaborationPane").inner_text())
                        page.get_by_placeholder("Share an observation, question or review note…").fill(
                            "Review the source snapshot and confirm whether the finding remains reproducible."
                        )
                        page.get_by_role("button", name="Post comment").click()
                        self.assertIn("remains reproducible", page.locator("#collaborationPane").inner_text())
                        page.locator(".collaboration-field select").select_option("viewer")
                        self.assertTrue(page.get_by_role("button", name="Post comment").is_disabled())
                        # K34: save/apply a view, set contrast and use Alt+8.
                        self._open_workspace(page, "ui-advanced")
                        page.locator("#uiAdvancedViewName").fill("K34 Browser Saved View")
                        page.get_by_role("button", name="Save current view").click()
                        self.assertIn("K34 Browser Saved View", page.locator("#uiAdvancedPane").inner_text())
                        page.locator(".ui-advanced-field select").first.select_option("high")
                        self.assertEqual(page.locator("html").get_attribute("data-ui-contrast"), "high")
                        page.evaluate("document.activeElement.blur()")
                        page.keyboard.press("Alt+8")
                        self.assertTrue(page.locator("#performancePane").is_visible())
                        self.assertFalse(errors, errors)
                    finally:
                        browser.close()
if __name__ == "__main__":
    unittest.main()
