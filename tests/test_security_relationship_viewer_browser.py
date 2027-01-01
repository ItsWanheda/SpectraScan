"""K29 security relationship graph browser and responsive route tests."""
import unittest
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

from modules.topology.models import NetworkNode, NetworkEdge, NetworkGraph, ObservationEvidence, stable_entity_id
from modules.topology.viewer import render_topology_html


def _security_graph_html():
    evidence = ObservationEvidence("k29-browser", "synthetic browser correlation")
    host_id = stable_entity_id("host", "198.51.100.70")
    service_id = stable_entity_id("service", "198.51.100.70:443/tcp")
    host = NetworkNode(host_id, "host", "k29-api-host", "observed", .95,
                       "198.51.100.70", (evidence,),
                       {"address": "198.51.100.70", "principal_id": "directory:user-70"})
    service = NetworkNode(service_id, "service", "HTTPS 443", "observed", .98,
                          "198.51.100.70:tcp:443", (evidence,),
                          {"address": "198.51.100.70", "port": 443, "protocol": "tcp"})
    edge = NetworkEdge(stable_entity_id("link", "k29-browser-host-service"),
                       host_id, service_id, "provides_service", "observed", .98, (evidence,))
    graph = NetworkGraph("k29-browser-snapshot", (host, service), (edge,))
    report = {
        "findings": [{
            "id": "finding:k29-browser", "title": "API authorization finding",
            "classification": "heuristic_lead", "confidence": .7,
            "asset_ids": [host_id], "evidence": [{"source": "scanner", "method": "explicit finding asset reference"}]
        }],
        "vulnerability_exposures": [{
            "id": "vulnerability:k29-browser", "cve": "CVE-2026-12345",
            "classification": "suspected_version_correlation", "confidence": .65,
            "asset_ids": [service_id], "evidence": [{"source": "validation", "method": "explicit endpoint correlation"}]
        }],
        "threat_report": {"indicator_matches": [{
            "indicator": {"indicator_type": "ip", "value": "198.51.100.70", "source": "browser-feed"},
            "entity_id": host_id, "match_type": "exact_normalized_value",
            "classification": "confirmed_indicator_match", "freshness": "current",
            "confidence": .9, "evidence": [{"source": "browser-feed", "method": "exact match"}]
        }]}
    }
    return render_topology_html({"topology": graph.to_dict(), "security_intelligence": report})


def _click_workbench_more(page, selector):
    """Open the secondary navigation group before activating an advanced route."""
    page.locator("#workbenchMore > summary").click()
    page.locator(selector).click()


class SecurityRelationshipViewerBrowserTests(unittest.TestCase):
    def test_k29_graph_navigation_search_and_provenance(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_security_graph_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#securityGraphToggle")
                self.assertEqual(page.evaluate("location.hash"), "#security-graph")
                self.assertTrue(page.locator("#securityGraphPane").is_visible())
                self.assertGreaterEqual(page.locator(".security-graph-node").count(), 5)
                self.assertIn("Relationships", page.locator("#securityGraphPane").inner_text())
                page.locator(".security-graph-node.asset").first.click()
                self.assertIn("Evidence and provenance", page.locator("#securityGraphSelection").inner_text())
                self.assertIn("Open topology inspector", page.locator("#securityGraphSelection").inner_text())
                page.locator("#securityGraphSearch").fill("CVE-2026-12345")
                self.assertEqual(page.locator("#securityGraphSearch").input_value(), "CVE-2026-12345")
                self.assertTrue(page.locator("#securityGraphSearch").evaluate("(el) => document.activeElement === el"))
                self.assertGreaterEqual(page.locator(".security-graph-node").count(), 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k29_graph_mobile_route_and_no_horizontal_overflow(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_security_graph_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(has_text="Security graph").click()
                    else:
                        _click_workbench_more(page, "#securityGraphToggle")
                    self.assertEqual(page.evaluate("location.hash"), "#security-graph")
                    self.assertTrue(page.locator("#securityGraphPane").is_visible())
                    dimensions = page.locator("#securityGraphPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
