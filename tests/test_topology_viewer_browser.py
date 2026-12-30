"""Real browser viewport and interaction tests for the generated 3D workbench."""
import pytest

playwright = pytest.importorskip("playwright.sync_api")

from modules.topology.models import NetworkNode, ObservationEvidence, NetworkGraph
from modules.topology.viewer import render_topology_html


def _html():
    evidence = ObservationEvidence("browser-fixture", "synthetic-browser-test")
    node = NetworkNode("host:" + "a" * 24, "host", "mobile-lab-host", "observed",
                       0.99, "192.0.2.20", (evidence,), {"address": "192.0.2.20"})
    graph = NetworkGraph("browser-layout", (node,), (), {})
    return render_topology_html({
        "topology": graph.to_dict(),
        "history": {"removed_nodes": [{"id": "host:" + "b" * 24,
                                         "label": "previous-host",
                                         "position": {"x": 1.0, "y": -3.0, "z": 2.0}}]},
        "findings": [{"id": "finding:browser-risk", "title": "Synthetic high-risk fixture",
                      "severity": "high", "risk_score": 0,
                      "description": "Exercise severity-based risk visualization.",
                      "entities": ["host:" + "a" * 24], "evidence": []}],
    })


@pytest.mark.parametrize("width,height", [(360, 800), (390, 844), (768, 1024), (1024, 768), (1440, 900)])
def test_workbench_layout_and_controls_at_real_viewports(width, height):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": width, "height": height}, device_scale_factor=1)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.set_content(_html(), wait_until="domcontentloaded")
        page.wait_for_function("document.querySelector('#scene').width > 0")
        dimensions = page.locator("#scene").evaluate("(el) => ({width: el.clientWidth, height: el.clientHeight})")
        assert dimensions["width"] > 0
        assert dimensions["height"] > 0
        assert page.locator("#layoutMode").is_visible()
        for layout in ("layered", "radial", "clustered", "force"):
            page.locator("#layoutMode").select_option(layout)
            assert page.locator("#layoutMode").input_value() == layout
        signal = page.locator("#signalToggle")
        before = signal.get_attribute("aria-pressed")
        signal.click()
        assert signal.get_attribute("aria-pressed") != before
        if width <= 820:
            page.locator("#inventoryToggle").click()
            assert "mobile-open" in page.locator("#left").get_attribute("class")
            page.get_by_role("button", name="mobile-lab-host Host observed").click()
            assert "mobile-open" in page.locator("#right").get_attribute("class")
            assert page.locator("#detailsPane").is_visible()
        assert not errors
        browser.close()
