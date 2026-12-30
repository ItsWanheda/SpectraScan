"""Real browser viewport and interaction tests for the generated 3D workbench."""
import pytest

playwright = pytest.importorskip("playwright.sync_api")

from modules.topology.models import NetworkNode, NetworkEdge, ObservationEvidence, NetworkGraph, stable_entity_id
from modules.topology.viewer import render_topology_html


def _html():
    evidence = ObservationEvidence("browser-fixture", "synthetic-browser-test")
    node = NetworkNode("host:" + "a" * 24, "host", "mobile-lab-host", "observed",
                       0.99, "192.0.2.20", (evidence,), {"address": "192.0.2.20"})
    peer = NetworkNode(stable_entity_id("host", "192.0.2.21"), "host", "peer-lab-host",
                       "observed", 0.98, "192.0.2.21", (evidence,),
                       {"address": "192.0.2.21", "vlan": 20})
    edge = NetworkEdge(stable_entity_id("link", "192.0.2.20-peer"), node.id, peer.id,
                       "communicates_with", "observed", 0.9, (evidence,), {"vlan": 20})
    graph = NetworkGraph("browser-layout-current", (node, peer), (edge,), {})
    previous = NetworkGraph("browser-layout-previous", (node,), (), {})
    return render_topology_html({
        "topology": graph.to_dict(),
        "history_snapshots": [{"topology": previous.to_dict()},
                              {"topology": graph.to_dict(),
                               "diff": {"summary": {"nodes_added": 1}}}],
        "traffic_flows": [{"source": "192.0.2.20", "destination": "192.0.2.21",
                           "protocol": "tcp", "source_port": 51514,
                           "destination_port": 443, "bytes": 4096,
                           "packets": 12, "started_at": "2026-12-29T12:00:00Z"}],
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
        assert page.evaluate("DATA.history_snapshots.length") == 2
        assert page.evaluate("historySnapshots.length") == 2
        page.wait_for_function("document.querySelector('#scene').width > 0")
        assert not errors, errors
        if width <= 820:
            page.locator("#inventoryToggle").click()
        dimensions = page.locator("#scene").evaluate("(el) => ({width: el.clientWidth, height: el.clientHeight})")
        assert dimensions["width"] > 0
        assert dimensions["height"] > 0
        assert page.locator("#layoutMode").is_visible()
        assert page.locator("#minimap").is_visible()
        assert page.locator("#zoneFilter option").count() >= 2
        assert page.locator("#inventory details").count() >= 1
        for layout in ("layered", "radial", "clustered", "force"):
            page.locator("#layoutMode").select_option(layout)
            assert page.locator("#layoutMode").input_value() == layout
        page.locator("#protocolFilter").select_option("tcp")
        page.locator("#riskFilter").select_option("high")
        page.locator("#portFilter").fill("443")
        if width <= 820:
            page.locator("#inspectorToggle").click()
        page.locator("[data-tab=history]").click()
        assert page.locator("#historyPane").is_visible()
        assert page.locator("#snapshotSlider").is_visible(), page.locator("#historyPane").text_content()
        page.locator("#snapshotPrevious").click()
        assert "browser-layout-previous" in page.locator("#snapshot").text_content()
        page.locator("#snapshotNext").click()
        assert "browser-layout-current" in page.locator("#snapshot").text_content()
        page.locator("[data-tab=traffic]").click()
        assert "Directional traffic playback" in page.locator("#trafficPane").text_content()
        page.locator("#minimap").click(position={"x": 70, "y": 45})
        page.locator("#portFilter").fill("")
        page.locator("#riskFilter").select_option("all")
        page.locator("#protocolFilter").select_option("all")
        page.locator("#inventory .item").first.click()
        assert "Evidence observation timeline" in page.locator("#detailsPane").text_content()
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
