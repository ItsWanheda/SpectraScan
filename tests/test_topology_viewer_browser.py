"""Real browser viewport and interaction tests for the generated 3D workbench."""
import json
import unittest
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

from modules.topology.models import NetworkNode, NetworkEdge, ObservationEvidence, NetworkGraph, stable_entity_id
from modules.topology.viewer import render_topology_html


def _html():
    evidence = ObservationEvidence("browser-fixture", "synthetic-browser-test")
    node = NetworkNode("host:" + "a" * 24, "host", "mobile-lab-host", "observed",
                       0.99, "192.0.2.20", (evidence,), {"address": "192.0.2.20", "hostname": "mobile-lab-host"})
    peer = NetworkNode(stable_entity_id("host", "192.0.2.21"), "host", "peer-lab-host",
                       "observed", 0.98, "192.0.2.21", (evidence,),
                       {"address": "192.0.2.21", "hostname": "peer-lab-host", "vlan": 20, "device_type": "server"})
    edge = NetworkEdge(stable_entity_id("link", "192.0.2.20-peer"), node.id, peer.id,
                       "communicates_with", "observed", 0.9, (evidence,), {"vlan": 20, "directed": True})
    dependency = NetworkEdge(stable_entity_id("link", "peer-depends-host"), peer.id, node.id,
                            "depends_on", "inferred", 0.62, (), {"directionality": "directed"})
    graph = NetworkGraph("browser-layout-current", (node, peer), (edge, dependency), {})
    previous = NetworkGraph("browser-layout-previous", (node,), (), {})
    return render_topology_html({
        "topology": graph.to_dict(),
        "history_snapshots": [{"topology": previous.to_dict()},
                              {"topology": graph.to_dict(),
                               "diff": {"summary": {"nodes_added": 1}}}],
        "services": [{"address": "192.0.2.20", "port": 443, "protocol": "tcp",
                      "transport": "tcp", "service": "https", "state": "open",
                      "exposure": "internet-facing", "vantage": "external",
                      "evidence": [{"source": "synthetic-browser-test",
                                    "method": "authorized external vantage service observation",
                                    "details": {"vantage": "external"}}]},
                     {"address": "192.0.2.21", "port": 22, "protocol": "tcp",
                      "transport": "tcp", "service": "ssh", "state": "open",
                      "exposure": "network-reachable", "vantage": "internal",
                      "evidence": [{"source": "synthetic-browser-test",
                                    "method": "internal service observation",
                                    "details": {"vantage": "internal"}}]},
                     {"address": "192.0.2.21", "port": 8443, "protocol": "tcp",
                      "transport": "tcp", "service": "https-alt", "state": "open",
                      "exposure": "internet-facing",
                      "evidence": [{"source": "synthetic-browser-test",
                                    "method": "service observation",
                                    "details": {"vantage": "unspecified"}}]}],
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
                      "entities": ["host:" + "a" * 24], "evidence": [{"source": "synthetic-browser-test",
                      "method": "service finding correlation",
                      "details": {"reason": "fixture evidence"}}]},
                     {"id": "finding:browser-unqualified", "title": "Synthetic unqualified service lead",
                      "severity": "medium", "description": "Exercise missing finding evidence handling.",
                      "entities": [stable_entity_id("host", "192.0.2.21")], "evidence": []}],
    })



def _click_workbench_more(page, selector):
    """Open the secondary navigation group before activating a workspace route."""
    page.locator("#workbenchMore > summary").click()
    page.locator(selector).click()


def _attack_paths_html():
    evidence = ObservationEvidence("k26-browser-fixture", "synthetic-path-observation")
    origin = NetworkNode(stable_entity_id("host", "192.0.2.40"), "host", "Origin Host",
                         "observed", 0.99, "192.0.2.40", (evidence,),
                         {"address": "192.0.2.40", "hostname": "origin"})
    middle = NetworkNode(stable_entity_id("device", "192.0.2.41"), "device", "Middle Device",
                         "observed", 0.98, "192.0.2.41", (evidence,),
                         {"address": "192.0.2.41", "device_type": "server"})
    destination = NetworkNode(stable_entity_id("host", "192.0.2.42"), "host", "Destination Host",
                              "observed", 0.97, "192.0.2.42", (evidence,),
                              {"address": "192.0.2.42", "hostname": "destination"})
    observed_one = NetworkEdge(stable_entity_id("link", "k26-origin-middle"),
                               origin.id, middle.id, "connects_to", "observed", 0.96,
                               (evidence,), {"directed": True, "validated": True})
    validation_evidence = ObservationEvidence(
        "active validation report", "successful TCP connection",
        "2026-12-31T12:00:00Z", {"address": "192.0.2.42", "port": 443})
    observed_two = NetworkEdge(stable_entity_id("link", "k26-middle-destination"),
                               middle.id, destination.id, "verified_tcp_reachability", "observed", 0.99,
                               (validation_evidence,),
                               {"directed": True, "reachability": "verified_from_validation_runner"})
    inferred_shortcut = NetworkEdge(stable_entity_id("link", "k26-origin-destination"),
                                    origin.id, destination.id, "may_reach", "inferred", 0.55,
                                    (), {"directed": True})
    reverse_only = NetworkEdge(stable_entity_id("link", "k26-destination-origin"),
                               destination.id, origin.id, "return_path", "observed", 0.93,
                               (evidence,), {"directed": True})
    graph = NetworkGraph("k26-attack-path-fixture",
                         (origin, middle, destination),
                         (observed_one, observed_two, inferred_shortcut, reverse_only), {})
    return render_topology_html({
        "topology": graph.to_dict(),
        "services": [{"address": "192.0.2.42", "port": 443, "transport": "tcp",
                      "protocol": "tcp", "service": "https", "state": "open",
                      "exposure": "internet-facing", "evidence": [{"source": "k26-fixture",
                      "method": "service observation", "details": {"vantage": "unspecified"}}]}],
        "findings": [{"id": "finding:k26-middle", "title": "Synthetic intermediate finding",
                      "severity": "high", "description": "Path context fixture.",
                      "entities": [middle.id], "evidence": [{"source": "k26-fixture",
                      "method": "intermediate finding observation", "details": {"fixture": True}}]}]
    })


def _history_timeline_html():
    baseline_evidence = ObservationEvidence("k27-fixture", "baseline observation",
                                             "2026-12-29T10:00:00Z", {"phase": "baseline"})
    later_evidence = ObservationEvidence("k27-fixture", "later observation",
                                         "2026-12-29T10:05:00Z", {"phase": "later"})
    undated_evidence = ObservationEvidence("k27-fixture", "legacy observation")
    host_id = stable_entity_id("host", "198.51.100.51")
    peer_id = stable_entity_id("host", "198.51.100.52")
    added_id = stable_entity_id("device", "198.51.100.53")
    edge_id = stable_entity_id("link", "k27-host-peer")
    old_host = NetworkNode(host_id, "host", "timeline-host", "observed", 0.95,
                           "198.51.100.51", (baseline_evidence,),
                           {"address": "198.51.100.51", "os": "Linux"})
    peer = NetworkNode(peer_id, "host", "stable-peer", "observed", 0.94,
                       "198.51.100.52", (undated_evidence,),
                       {"address": "198.51.100.52"})
    new_host = NetworkNode(host_id, "host", "timeline-host", "observed", 0.97,
                           "198.51.100.51", (later_evidence,),
                           {"address": "198.51.100.51", "os": "Windows"})
    added = NetworkNode(added_id, "device", "new-device", "observed", 0.92,
                        "198.51.100.53", (later_evidence,),
                        {"address": "198.51.100.53", "device_type": "server"})
    old_edge = NetworkEdge(edge_id, host_id, peer_id, "connects_to", "observed",
                           0.9, (baseline_evidence,), {"directed": True})
    new_edge = NetworkEdge(edge_id, host_id, peer_id, "routes_to", "observed",
                           0.93, (later_evidence,), {"directed": True})
    added_edge = NetworkEdge(stable_entity_id("link", "k27-new-device-peer"),
                             added_id, peer_id, "connects_to", "observed",
                             0.88, (later_evidence,), {"directed": True})
    baseline = NetworkGraph("k27-baseline", (old_host, peer), (old_edge,),
                            {"captured_at": "2026-12-29T10:00:00Z"})
    current = NetworkGraph("k27-current", (new_host, peer, added),
                           (new_edge, added_edge),
                           {"captured_at": "2026-12-29T10:05:00Z"})
    return render_topology_html({
        "topology": current.to_dict(),
        "history_snapshots": [{"topology": baseline.to_dict()},
                              {"topology": current.to_dict()}]
    })


class TopologyViewerBrowserTests(unittest.TestCase):
    def test_native_report_v1_import_populates_inventory_findings_and_traffic(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        fixture = Path(__file__).resolve().parents[1] / "examples" / "workbench-report-v1-fixture.json"
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#scanReportImportFile").set_input_files(str(fixture))
                page.wait_for_function("document.querySelector('#reportImportDialog').open")
                page.locator("#reportImportReplace").click()
                page.wait_for_function("document.querySelector('#investigationStatus').textContent.includes('SpectraScan report-v1 imported:')")
                result = page.evaluate("""() => ({
                    nodes: window.SpectraScanWorkbench.getRendererStatus().nodes,
                    status: document.querySelector('#investigationStatus').textContent,
                    inventory: document.querySelector('#inventory').textContent,
                    findings: document.querySelector('#findingsPane').textContent,
                    traffic: document.querySelector('#trafficPane').textContent
                })""")
                self.assertIn("8 entities", result["status"])
                self.assertIn("8 relationships", result["status"])
                self.assertIn("4 services", result["status"])
                self.assertIn("1 findings", result["status"])
                self.assertIn("2 traffic flows", result["status"])
                self.assertIn("192.0.2.20", result["inventory"])
                self.assertIn("SSH service exposed on lab server", result["findings"])
                self.assertIn("192.0.2.20", result["traffic"])
                self.assertFalse(errors, errors)
            finally:
                browser.close()


    def test_webgl_renderer_tracks_layout_changes_and_renders_traffic(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")

        with sync_playwright() as p:
            browser = p.chromium.launch(
                args=["--enable-webgl", "--use-gl=angle", "--use-angle=swiftshader"]
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#topologyToggle").click()
                page.wait_for_function(
                    "window.SpectraScanWorkbench && "
                    "window.SpectraScanWorkbench.getRendererStatus().state === 'ready' && "
                    "window.SpectraScanWorkbench.getRendererStatus().packetInstances > 0"
                )
                status = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                self.assertEqual(status["nodes"], 2)
                self.assertEqual(status["devices"], 2)
                self.assertEqual(status["trafficRenderedFlows"], 1)
                self.assertGreater(status["drawCalls"], 0)
                self.assertGreater(status["resolution"]["width"], 0)
                self.assertGreater(status["resolution"]["height"], 0)

                before = page.evaluate("window.SpectraScanWorkbench.getRenderedNodePositions()")
                page.locator("#layoutMode").select_option("radial")
                page.wait_for_function(
                    "(before) => { const after = window.SpectraScanWorkbench.getRenderedNodePositions(); "
                    "return Object.keys(before).every(id => after[id] && "
                    "(before[id].x !== after[id].x || before[id].y !== after[id].y || before[id].z !== after[id].z)); }",
                    arg=before,
                )
                after = page.evaluate("window.SpectraScanWorkbench.getRenderedNodePositions()")
                self.assertNotEqual(before, after)
                prevented = page.evaluate("""() => {
                    const canvas = document.getElementById("sceneWebGL");
                    const event = new Event("webglcontextlost", {cancelable:true});
                    canvas.dispatchEvent(event);
                    return event.defaultPrevented;
                }""")
                self.assertTrue(prevented)
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getRendererStatus().state"), "context-lost")
                page.evaluate("document.getElementById('sceneWebGL').dispatchEvent(new Event('webglcontextrestored'))")
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().state === 'ready'")
                page.locator("#layoutMode").select_option("layered")
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().packetInstances > 0")
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_traffic_aliases_prefer_host_when_service_shares_address(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--enable-webgl", "--use-gl=angle", "--use-angle=swiftshader"])
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#topologyToggle").click()
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().state === 'ready'")
                page.evaluate("""() => window.SpectraScanWorkbench.replaceData({
                    topology: {snapshot_id:"alias-priority", topology_schema:{version:"1.0.0"}, edges:[], nodes:[
                        {id:"service:alias",kind:"service",identity:"192.0.2.50:tcp:22",label:"SSH",attributes:{address:"192.0.2.50"}},
                        {id:"host:source",kind:"host",identity:"192.0.2.50",label:"source",attributes:{address:"192.0.2.50"}},
                        {id:"host:destination",kind:"host",identity:"192.0.2.51",label:"destination",attributes:{address:"192.0.2.51"}}
                    ]},
                    findings:[], services:[], traffic_flows:[{source:"192.0.2.50",destination:"192.0.2.51",protocol:"tcp",packets:4,bytes:256}]
                })""")
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().trafficRenderedFlows === 1")
                status = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                self.assertGreaterEqual(status["packetInstances"], 2)
            finally:
                browser.close()

    def test_workbench_layout_and_controls_at_real_viewports(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")

        for width, height in ((360, 800), (390, 844), (768, 1024), (1024, 768), (1440, 900)):
            with self.subTest(width=width, height=height):
                with sync_playwright() as p:
                    browser = p.chromium.launch()
                    try:
                        page = browser.new_page(viewport={"width": width, "height": height},
                                                device_scale_factor=1)
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.set_content(_html(), wait_until="domcontentloaded")
                        page.locator("#topologyToggle").click()
                        self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getHistorySnapshotCount()"), 2)
                        page.wait_for_function("document.querySelector('#scene').getBoundingClientRect().width > 0")
                        self.assertFalse(errors, errors)

                        if width <= 820:
                            page.locator("#inventoryToggle").click()
                        dimensions = page.locator("#scene").evaluate(
                            "(el) => ({width: el.clientWidth, height: el.clientHeight})")
                        self.assertGreater(dimensions["width"], 0)
                        self.assertGreater(dimensions["height"], 0)
                        self.assertTrue(page.locator("#layoutMode").is_visible())
                        self.assertTrue(page.locator("#minimap").is_visible())
                        self.assertGreaterEqual(page.locator("#zoneFilter option").count(), 2)
                        self.assertGreaterEqual(page.locator("#inventory details").count(), 1)
                        for layout in ("layered", "hierarchical", "radial", "concentric", "subnet", "clustered", "force"):
                            page.locator("#layoutMode").select_option(layout)
                            self.assertEqual(page.locator("#layoutMode").input_value(), layout)
                        page.locator("#protocolFilter").select_option("tcp")
                        page.locator("#riskFilter").select_option("high")
                        page.locator("#portFilter").fill("443")

                        if width <= 820:
                            page.locator("#inspectorToggle").click()
                        page.locator("[data-tab=history]").click()
                        self.assertTrue(page.locator("#historyPane").is_visible())
                        self.assertTrue(page.locator("#snapshotSlider").is_visible(),
                                        page.locator("#historyPane").text_content())
                        page.locator("#snapshotPrevious").click()
                        self.assertIn("browser-layout-previous",
                                      page.locator("#snapshot").text_content())
                        page.locator("#snapshotNext").click()
                        self.assertIn("browser-layout-current",
                                      page.locator("#snapshot").text_content())
                        page.locator("[data-tab=traffic]").click()
                        self.assertIn("Directional traffic playback",
                                      page.locator("#trafficPane").text_content())

                        # The inspector overlays the stage on narrow screens. Close it before
                        # exercising the minimap so the browser's real hit-testing is respected.
                        if width <= 820:
                            page.locator("#inspectorToggle").click()
                        page.locator("#minimap").dispatch_event(
                            "click", {"clientX": 70, "clientY": 45})

                        # Reopen inventory, clear the fixture filters, and trigger the actual
                        # inventory button handler. Programmatic click avoids scrolling an open
                        # side panel over the stage while still exercising the selection path.
                        if width <= 820:
                            page.locator("#inventoryToggle").click()
                        page.locator("#portFilter").fill("")
                        page.locator("#riskFilter").select_option("all")
                        page.locator("#protocolFilter").select_option("all")
                        host_button = page.locator(
                            '#inventory button[aria-label="mobile-lab-host Host observed"]')
                        self.assertEqual(host_button.count(), 1)
                        page.evaluate("""
                            () => {
                                window.__inventoryClickCount = 0;
                                document.querySelector("#inventory").addEventListener(
                                    "click", () => { window.__inventoryClickCount += 1; }, true
                                );
                            }
                        """)
                        host_button.click(force=True)
                        page.wait_for_timeout(100)
                        details_text = page.locator("#detailsPane").text_content()
                        click_count = page.evaluate("window.__inventoryClickCount")
                        active_count = page.locator("#inventory .item.active").count()
                        self.assertIn(
                            "Evidence observation timeline",
                            details_text,
                            "Inventory selection did not render details; "
                            f"click_count={click_count}, active_count={active_count}, "
                            f"page_errors={errors!r}, details={details_text!r}",
                        )
                        self.assertIn("mobile-lab-host", details_text)
                        self.assertIn("Device inspector", details_text)
                        self.assertTrue(page.locator("#detailsPane [data-inspector-tab=summary]").get_attribute("aria-selected") == "true")
                        page.locator("#detailsPane [data-inspector-tab=network]").click()
                        self.assertTrue(page.locator("#detailsPane [data-inspector-content=network]").is_visible())
                        self.assertIn("192.0.2.20", page.locator("#detailsPane [data-inspector-content=network]").text_content())
                        page.locator("#detailsPane [data-inspector-tab=services]").click()
                        self.assertIn("https", page.locator("#detailsPane [data-inspector-content=services]").text_content())
                        page.locator("#detailsPane [data-inspector-tab=security]").click()
                        self.assertIn("Synthetic high-risk fixture", page.locator("#detailsPane [data-inspector-content=security]").text_content())
                        page.locator("#detailsPane [data-inspector-tab=summary]").click()
                        if width <= 820:
                            self.assertIn("mobile-open",
                                          page.locator("#right").get_attribute("class"))
                            # The inspector is a full-width mobile overlay. Close it before
                            # interacting with stage controls that sit underneath the panel.
                            page.locator("#inspectorToggle").click()
                            self.assertNotIn("mobile-open",
                                             page.locator("#right").get_attribute("class"))
                        signal = page.locator("#signalToggle")
                        before = signal.get_attribute("aria-pressed")
                        signal.click()
                        self.assertNotEqual(signal.get_attribute("aria-pressed"), before)
                        self.assertFalse(errors, errors)
                    finally:
                        browser.close()



    def test_design_tokens_and_evidence_states_render_with_distinct_semantics(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                page.set_content(_html(), wait_until="domcontentloaded")
                result = page.evaluate("""
                    () => {
                        const root = getComputedStyle(document.documentElement);
                        const host = document.createElement("div");
                        host.innerHTML = ["observed","validated","inferred","historical","unidentified"]
                            .map(state => '<span class="pill ' + state + '">' + state + '</span>').join("");
                        document.body.append(host);
                        const states = [...host.querySelectorAll(".pill")].map(element => {
                            const style = getComputedStyle(element);
                            const marker = getComputedStyle(element, "::before");
                            return {state: element.textContent, borderStyle: style.borderTopStyle,
                                    markerContent: marker.content, markerWidth: marker.width};
                        });
                        return {canvas:root.getPropertyValue("--ss-color-canvas").trim(),
                            surface:root.getPropertyValue("--ss-color-surface").trim(),
                            font:root.getPropertyValue("--ss-font-sans").trim(),
                            spacing:root.getPropertyValue("--ss-space-6").trim(),
                            radius:root.getPropertyValue("--ss-radius-card").trim(),
                            colorScheme:root.colorScheme,states};
                    }
                """)
                self.assertEqual(result["canvas"], "#090d14")
                self.assertEqual(result["surface"], "#101722")
                self.assertIn("Inter", result["font"])
                self.assertEqual(result["spacing"], "16px")
                self.assertEqual(result["radius"], "8px")
                self.assertEqual(result["colorScheme"], "dark")
                self.assertEqual([s["state"] for s in result["states"]],
                                 ["observed","validated","inferred","historical","unidentified"])
                self.assertEqual([s["borderStyle"] for s in result["states"]],
                                 ["solid","double","dashed","dotted","dotted"])
                self.assertTrue(all(s["markerContent"] not in ("none", "normal") and s["markerWidth"] == "5px"
                                    for s in result["states"]))
            finally:
                browser.close()


    def test_k15_responsive_shell_drawer_and_global_interactions(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width, height in ((360, 800), (768, 1024), (1024, 768), (1440, 900)):
                    with self.subTest(width=width, height=height):
                        page = browser.new_page(viewport={"width": width, "height": height})
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.set_content(_html(), wait_until="domcontentloaded")
                        page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                        self.assertFalse(errors, errors)
                        self.assertFalse(page.locator("#layoutScrim").is_visible())
                        if width <= 820:
                            inventory = page.locator("#inventoryToggle")
                            inspector = page.locator("#inspectorToggle")
                            inventory.click()
                            self.assertTrue(page.locator("#left").evaluate("(el) => el.classList.contains('mobile-open')"))
                            self.assertEqual(inventory.get_attribute("aria-expanded"), "true")
                            self.assertTrue(page.locator("#layoutScrim").is_visible())
                            inspector.click()
                            self.assertFalse(page.locator("#left").evaluate("(el) => el.classList.contains('mobile-open')"))
                            self.assertTrue(page.locator("#right").evaluate("(el) => el.classList.contains('mobile-open')"))
                            self.assertEqual(inspector.get_attribute("aria-expanded"), "true")
                            page.keyboard.press("Escape")
                            self.assertFalse(page.locator("#right").evaluate("(el) => el.classList.contains('mobile-open')"))
                            self.assertFalse(page.locator("#layoutScrim").is_visible())
                            inventory.click()
                            page.locator("#layoutScrim").click(position={"x": width - 20, "y": 10})
                            self.assertFalse(page.locator("#left").evaluate("(el) => el.classList.contains('mobile-open')"))
                        else:
                            self.assertTrue(page.locator("#left").is_visible())
                            self.assertTrue(page.locator("#right").is_visible())
                        dims = page.locator("#workspace").evaluate("(el) => ({w:el.clientWidth,h:el.clientHeight,scroll:el.scrollWidth})")
                        self.assertGreater(dims["w"], 0)
                        self.assertGreater(dims["h"], 0)
                        self.assertLessEqual(dims["scroll"], dims["w"])
                        self.assertEqual(page.locator(".skip-link").count(), 1)
                        self.assertFalse(errors, errors)
                        page.close()
            finally:
                browser.close()


    def test_k16_dashboard_is_data_driven_and_routes_to_workbench(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                self.assertEqual(page.evaluate("location.hash"), "#dashboard")
                self.assertTrue(page.locator("#dashboardPane").is_visible())
                self.assertTrue(page.locator("#workspace").evaluate("(el) => el.classList.contains('dashboard-active')"))
                self.assertGreaterEqual(page.locator("#dashboardPane .dashboard-card").count(), 8)
                values = page.locator("#dashboardPane").inner_text()
                self.assertIn("Assets & entities", values)
                self.assertIn("Relationships", values)
                self.assertIn("Security findings", values)
                self.assertIn("Directional flows", values)
                self.assertIn("Synthetic high-risk fixture", values)
                self.assertIn("browser-layout-current", values)
                page.locator("#dashboardPane [data-action='findings']").click()
                self.assertEqual(page.evaluate("location.hash"), "#findings")
                self.assertTrue(page.locator("#findingsPane").is_visible())
                page.locator("#dashboardToggle").click()
                self.assertEqual(page.evaluate("location.hash"), "#dashboard")
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k17_global_search_and_keyboard_command_palette(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.keyboard.press("Control+k")
                self.assertTrue(page.locator("#commandDialog").evaluate("(el) => el.open"))
                page.locator("#commandSearch").fill("mobile-lab-host")
                result = page.locator("#commandResults .command-result").filter(has_text="192.0.2.20")
                self.assertEqual(result.count(), 1)
                self.assertIn("HOST", result.first.inner_text().upper())
                self.assertLessEqual(page.locator("#commandResults .command-result").count(), 47)
                page.keyboard.press("Enter")
                self.assertFalse(page.locator("#commandDialog").evaluate("(el) => el.open"))
                page.locator("#inspectorToggle").click()
                page.wait_for_function("document.querySelector('#detailsPane').textContent.includes('mobile-lab-host')")
                self.assertIn("mobile-lab-host", page.locator("#detailsPane").inner_text())
                page.keyboard.press("Control+k")
                page.locator("#commandSearch").fill("Synthetic high-risk fixture")
                self.assertTrue(page.locator("#commandResults").get_by_text("Synthetic high-risk fixture").is_visible())
                page.keyboard.press("Escape")
                self.assertFalse(page.locator("#commandDialog").evaluate("(el) => el.open"))
                page.locator("#commandOpen").click()
                self.assertTrue(page.locator("#commandDialog").evaluate("(el) => el.open"))
                page.locator("#commandClose").click()
                self.assertFalse(page.locator("#commandDialog").evaluate("(el) => el.open"))
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k18_advanced_filters_and_search_integration(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")

                self.assertIn("2 of 2 visible entities", page.locator("#inventoryCount").inner_text())
                self.assertFalse(page.locator("#advancedFiltersPanel").evaluate("(el) => el.open"))
                page.locator("#advancedFiltersPanel > summary").click()
                page.locator("#advancedFilterField").select_option("asset.hostname")
                page.locator("#advancedFilterOperator").select_option("contains")
                page.locator("#advancedFilterValue").fill("peer-lab-host")
                page.locator("#advancedFilterAdd").click()
                self.assertIn("1 matching / 1 excluded / 2 total", page.locator("#advancedFilterSummary").inner_text())
                self.assertIn("Services 2 matching / 1 excluded / 3 total", page.locator("#advancedFilterSummary").inner_text())
                self.assertIn("Findings 1 matching / 1 excluded / 2 total", page.locator("#advancedFilterSummary").inner_text())
                self.assertIn("1 of 1 visible entities", page.locator("#inventoryCount").inner_text())
                self.assertEqual(page.locator("#inventory .item").count(), 1)
                self.assertIn("peer-lab-host", page.locator("#inventory").inner_text())

                page.locator("#advancedFilterLogic").select_option("or")
                page.locator("#advancedFilterField").select_option("asset.ip")
                page.locator("#advancedFilterOperator").select_option("is")
                page.locator("#advancedFilterValue").fill("192.0.2.20")
                page.locator("#advancedFilterAdd").click()
                self.assertIn("2 matching / 0 excluded / 2 total", page.locator("#advancedFilterSummary").inner_text())
                self.assertEqual(page.locator("#inventory .item").count(), 2)
                page.locator("#advancedFilterChips button").first.click()
                self.assertIn("1 matching / 1 excluded / 2 total", page.locator("#advancedFilterSummary").inner_text())

                page.locator("#advancedFilterClear").click()
                page.locator("#advancedFilterField").select_option("relationship.type")
                page.locator("#advancedFilterOperator").select_option("is")
                page.locator("#advancedFilterValue").fill("communicates_with")
                page.locator("#advancedFilterAdd").click()
                self.assertIn("Relationships 1 matching / 1 excluded / 2 total", page.locator("#advancedFilterSummary").inner_text())
                self.assertIn("1 of 2 relationships", page.locator("#inventoryCount").inner_text())

                page.locator("#advancedFilterClear").click()
                page.locator("#advancedFilterField").select_option("finding.severity")
                page.locator("#advancedFilterOperator").select_option("is")
                page.locator("#advancedFilterValue").fill("high")
                page.locator("#advancedFilterAdd").click()
                page.locator('[data-tab="findings"]').click()
                self.assertIn("Synthetic high-risk fixture", page.locator("#findingsPane").inner_text())
                self.assertIn("1 matching findings", page.locator("#findingsPane").inner_text())

                page.locator("#advancedFilterClear").click()
                page.locator("#advancedFilterField").select_option("service.port")
                page.locator("#advancedFilterOperator").select_option("equals")
                page.locator("#advancedFilterValue").fill("443")
                page.locator("#advancedFilterAdd").click()
                page.locator("#dashboardToggle").click()
                self.assertIn("1 reported open · 3 total", page.locator("#dashboardPane").inner_text())

                page.evaluate("""() => { window.prompt = (message) => message.includes("Rename") ? "HTTPS review renamed" : "HTTPS exposure review"; }""")
                page.locator("#advancedPresetSave").click()
                self.assertEqual(page.locator("#advancedPresetSelect option").count(), 2)
                page.locator("#advancedFilterClear").click()
                page.locator("#advancedPresetSelect").select_option(label="HTTPS exposure review")
                page.locator("#advancedPresetApply").click()
                self.assertIn("Services 1 matching / 2 excluded / 3 total", page.locator("#advancedFilterSummary").inner_text())
                page.evaluate("window.prompt = () => 'HTTPS review renamed'")
                page.locator("#advancedPresetRename").click()
                self.assertIn("HTTPS review renamed", page.locator("#advancedPresetSelect").inner_text())
                page.locator("#advancedPresetSelect").select_option(label="HTTPS review renamed")
                page.locator("#advancedPresetDelete").click()
                self.assertEqual(page.locator("#advancedPresetSelect option").count(), 1)

                page.locator("#advancedFilterClear").click()
                page.locator("#advancedFilterField").select_option("asset.hostname")
                page.locator("#advancedFilterOperator").select_option("is")
                page.locator("#advancedFilterValue").fill("peer-lab-host")
                page.locator("#advancedFilterAdd").click()
                page.keyboard.press("Control+k")
                page.locator("#commandSearch").fill("mobile-lab-host")
                self.assertEqual(page.locator("#commandResults .command-result").filter(has_text="mobile-lab-host").count(), 0)
                page.locator("#commandSearch").fill("peer-lab-host")
                self.assertEqual(page.locator("#commandResults .command-result").filter(has_text="peer-lab-host").count(), 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()


    def test_k18_three_engine_bootstrap_and_lifecycle(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--use-gl=angle", "--use-angle=swiftshader",
                                              "--enable-webgl", "--ignore-gpu-blocklist"])
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#topologyToggle").click()
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().state !== 'initializing'")
                page.wait_for_function("""() => {
                    const status = window.SpectraScanWorkbench.getRendererStatus();
                    return status.state === "fallback" ||
                           (status.resolution.width > 0 && status.resolution.height > 0);
                }""")
                status = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                self.assertIn(status["state"], ("ready", "fallback"))
                self.assertEqual(status["backend"], "three.js-webgl")
                self.assertEqual(status["version"], "160")
                if status["state"] == "ready":
                    self.assertTrue(page.locator("#sceneWebGL").is_visible())
                    self.assertGreater(status["nodes"], 0)
                    self.assertGreater(status["edges"], 0)
                    self.assertGreater(status["drawCalls"], 0)
                    self.assertGreater(status["devices"], 0)
                    self.assertGreater(sum(status["models"].values()), 0)
                    self.assertIn("phone", status["models"])
                    self.assertIn("server", status["models"])
                    self.assertGreater(status["modelEvidence"]["explicit"], 0)
                    self.assertGreater(status["modelEvidence"]["heuristic"], 0)
                    self.assertEqual(sum(status["lod"].values()), status["devices"])
                page.evaluate("window.dispatchEvent(new Event('pagehide'))")
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getRendererStatus().state"), "disposed")
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k19_device_model_evidence_and_lod_diagnostics(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--use-gl=angle", "--use-angle=swiftshader",
                                              "--enable-webgl", "--ignore-gpu-blocklist"])
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#topologyToggle").click()
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().state !== 'initializing'")
                page.wait_for_function("""() => {
                    const status = window.SpectraScanWorkbench.getRendererStatus();
                    return status.state === "fallback" ||
                           (status.resolution.width > 0 && status.resolution.height > 0);
                }""")
                status = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                self.assertIn(status["state"], ("ready", "fallback"))
                if status["state"] == "ready":
                    self.assertIn("phone", status["models"])
                    self.assertEqual(sum(status["models"].values()), status["devices"])
                    self.assertEqual(sum(status["lod"].values()), status["devices"])
                    self.assertGreater(status["devices"], 0)
                    self.assertGreater(status["modelCatalogParts"], status["devices"])
                    self.assertGreaterEqual(status["modelParts"], status["devices"])
                    self.assertEqual(status["textureResolution"], 2048)
                    self.assertGreaterEqual(status["renderScale"], 1.0)
                    self.assertLessEqual(status["renderScale"], 2.0)
                    self.assertLessEqual(max(status["resolution"].values()), 4096)
                    self.assertGreater(status["resolution"]["width"], 0)
                    self.assertGreater(status["resolution"]["height"], 0)
                    self.assertEqual(status["trafficRenderedFlows"], 1)
                    self.assertGreaterEqual(status["packetInstances"], 2)
                    self.assertEqual(status["trafficProtocols"]["tcp"], 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k20_relationship_categories_direction_confidence_and_filtering(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--use-gl=angle", "--use-angle=swiftshader",
                                              "--enable-webgl", "--ignore-gpu-blocklist"])
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#topologyToggle").click()
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().state !== 'initializing'")
                page.wait_for_function("""() => {
                    const status = window.SpectraScanWorkbench.getRendererStatus();
                    return status.state === "fallback" ||
                           Object.keys(status.relationshipCategories || {}).length > 0;
                }""")
                self.assertTrue(page.locator("#relationshipFilter").is_visible())
                self.assertEqual(page.locator("#relationshipFilter option").count(), 7)
                status = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                self.assertIn(status["state"], ("ready", "fallback"))
                if status["state"] == "ready":
                    self.assertEqual(status["relationshipCategories"]["logical"], 1)
                    self.assertEqual(status["relationshipCategories"]["dependency"], 1)
                    self.assertEqual(status["directedEdges"], 2)
                    self.assertGreater(status["relationshipDrawCalls"], 0)
                    page.locator("#relationshipFilter").select_option("logical")
                    filtered = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                    self.assertEqual(filtered["relationshipCategories"], {"logical": 1})
                    self.assertEqual(filtered["edges"], 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_frontend_router_state_store_and_lifecycle(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser=p.chromium.launch()
            try:
                page=browser.new_page(viewport={"width":1280,"height":800})
                errors=[];page.on("pageerror",lambda error:errors.append(str(error)))
                page.set_content(_html(),wait_until="domcontentloaded")
                page.wait_for_timeout(100)
                self.assertEqual(page.locator("html").get_attribute("data-workbench-state"),"ready",f"Browser errors: {errors!r}")
                self.assertEqual(page.locator("html").get_attribute("data-active-panel"),"dashboard")
                page.locator('[data-tab="history"]').click()
                self.assertEqual(page.evaluate("location.hash"),"#history")
                self.assertEqual(page.locator("html").get_attribute("data-active-panel"),"history")
                page.locator('[data-tab="traffic"]').click()
                self.assertEqual(page.evaluate("location.hash"),"#traffic")
                page.go_back();page.wait_for_function("location.hash === '#history'")
                self.assertEqual(page.locator("html").get_attribute("data-active-panel"),"history")
                page.locator("#snapshotPrevious").click()
                self.assertEqual(page.locator("html").get_attribute("data-snapshot-id"),"browser-layout-previous")
                page.locator('#inventory button[aria-label="mobile-lab-host Host observed"]').click(force=True)
                self.assertEqual(page.locator("html").get_attribute("data-selected-entity-id"),"host:"+"a"*24)
                page.evaluate("window.dispatchEvent(new Event('pagehide'))")
                self.assertEqual(page.locator("html").get_attribute("data-workbench-state"),"disposed")
                self.assertFalse(errors,errors)
            finally:browser.close()


    def test_k21_camera_focus_navigation_and_reset(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#topologyToggle").click()
                scene = page.locator("#scene")
                self.assertIn("double-click to focus", scene.get_attribute("aria-label"))
                before = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                scene.focus()
                self.assertTrue(page.evaluate("document.activeElement === document.querySelector('#scene')"))
                page.keyboard.press("ArrowRight")
                after_key = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                self.assertNotEqual(
                    before["rotationY"], after_key["rotationY"],
                    "ArrowRight must rotate the focused scene",
                )
                page.locator('#inventory button[aria-label="mobile-lab-host Host observed"]').click()
                page.wait_for_timeout(380)
                focused = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                self.assertGreater(focused["zoom"], 1.5)
                page.locator("#resetView").click()
                page.wait_for_timeout(380)
                reset = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                self.assertAlmostEqual(reset["zoom"], 1.0, places=2)
                self.assertAlmostEqual(reset["panX"], 0.0, places=1)
                self.assertAlmostEqual(reset["panY"], 0.0, places=1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k24_network_intelligence_dashboard_uses_supplied_data_and_discloses_limits(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("[data-tab=dashboard]").click()
                page.wait_for_function("document.querySelector('.dashboard-intelligence') !== null")
                text = page.locator("#dashboardPane").inner_text()
                self.assertIn("Network intelligence", text)
                self.assertIn("Entity composition", text)
                self.assertIn("Evidence classification", text)
                self.assertIn("Relationship types", text)
                self.assertIn("Traffic protocols", text)
                self.assertIn("Reported open services", text)
                self.assertIn("Evidence coverage and data limits", text)
                self.assertIn("No subnet attributes supplied.", text)
                self.assertIn("do not establish segmentation, reachability, utilization", text)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k25_attack_surface_separates_external_vantage_from_network_reachability(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#attackSurfaceToggle")
                page.wait_for_function("document.querySelector('.attack-surface-metrics') !== null")
                body = page.locator("#attackSurfacePane").inner_text()
                self.assertIn("Attack surface", body)
                self.assertIn("External vantage claims", body)
                self.assertIn("Vantage claim", body)
                self.assertIn("not independently verified", body)
                self.assertNotIn("External vantage verified", body)
                self.assertIn("External-facing label", body)
                self.assertIn("vantage unspecified", body)
                self.assertIn("Evidence-backed leads", body)
                self.assertIn("Potential vulnerability and security leads", body)
                self.assertIn("unqualified lead", body)
                self.assertIn("not proof of Internet exposure", body)
                metrics = page.locator(".attack-surface-metric").all_inner_texts()
                self.assertIn("3", metrics[0])
                self.assertIn("3", metrics[1])
                self.assertIn("2", metrics[2])
                self.assertIn("1", metrics[3])
                self.assertIn("1", metrics[4])
                page.locator(".attack-surface-filter").filter(has_text="External vantage claims").click()
                self.assertEqual(page.locator("#attackSurfacePane .attack-surface-row").count(), 1)
                self.assertIn("https", page.locator("#attackSurfacePane .attack-surface-row").inner_text())
                page.locator(".attack-surface-filter").filter(has_text="With evidence-backed leads").click()
                self.assertEqual(page.locator("#attackSurfacePane .attack-surface-row").count(), 1)
                page.locator("#attackSurfaceQuery").fill("ssh")
                self.assertEqual(page.locator("#attackSurfacePane .attack-surface-row").count(), 0)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k25_attack_surface_is_responsive_and_route_is_bookmarkable(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(has_text="Attack surface").click()
                    else:
                        _click_workbench_more(page, "#attackSurfaceToggle")
                    self.assertEqual(page.evaluate("location.hash"), "#attack-surface")
                    self.assertTrue(page.locator("#attackSurfacePane").is_visible())
                    dimensions = page.locator("#attackSurfacePane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()

    def test_investigation_trace_excludes_inferred_edges_and_disclaims_reachability(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page()
            try:
                page.set_content(_attack_paths_html())
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#topologyToggle").click()
                page.locator("#inventory button").filter(has_text="Origin Host").click()
                page.locator("#pathSource").click()
                page.locator("#inventory button").filter(has_text="Destination Host").click()
                page.locator("#pathTarget").click()
                details = page.locator("#detailsPane").inner_text()
                self.assertIn("Observed relationship trace", details)
                self.assertIn("Only observed relationships are included", details)
                self.assertIn("not proof of end-to-end reachability", details)
                self.assertIn("connects_to", details)
                self.assertIn("verified_tcp_reachability", details)
                self.assertIn("Relationship hops\n2", details)
                self.assertNotIn("may_reach", details)
                self.assertNotIn("return_path", details)
            finally:
                browser.close()

    def test_k26_attack_paths_rank_observed_paths_and_separate_inferences(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_attack_paths_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#attackPathsToggle")
                self.assertEqual(page.evaluate("location.hash"), "#attack-paths")
                page.locator("#attackPathSource").select_option(label="Origin Host · Host · observed")
                page.locator("#attackPathTarget").select_option(label="Destination Host · Host · observed")
                page.locator("#attackPathsPane button").filter(has_text="Find recorded paths").click()
                self.assertEqual(page.locator(".attack-path-card").count(), 2)
                first = page.locator(".attack-path-card").nth(0).inner_text()
                second = page.locator(".attack-path-card").nth(1).inner_text()
                self.assertIn("A TCP-validated edge records a successful connection", page.locator("#attackPathsPane").inner_text())
                self.assertIn("not prove end-to-end or public reachability", page.locator("#attackPathsPane").inner_text())
                self.assertIn("Mixed validated and observed", first)
                self.assertIn("Validated 1", first)
                self.assertIn("Observed 1", first)
                self.assertIn("Validated · evidence attached", first)
                self.assertIn("Observed · evidence attached", first)
                self.assertIn("Inferred path", second)
                self.assertIn("Middle Device", first)
                self.assertIn("linked finding(s)", first)
                page.locator("#attackPathIncludeInferred").uncheck()
                page.locator("#attackPathsPane button").filter(has_text="Find recorded paths").click()
                self.assertEqual(page.locator(".attack-path-card").count(), 1)
                self.assertIn("Mixed validated and observed",
                              page.locator(".attack-path-card").inner_text())
                page.locator("#attackPathSource").select_option(label="Destination Host · Host · observed")
                page.locator("#attackPathTarget").select_option(label="Origin Host · Host · observed")
                page.locator("#attackPathsPane button").filter(has_text="Find recorded paths").click()
                self.assertEqual(page.locator(".attack-path-card").count(), 1)
                self.assertIn("return_path", page.locator(".attack-path-card").inner_text())
                page.locator(".attack-path-card button").filter(has_text="Highlight path in topology").first.click()
                self.assertEqual(page.evaluate("document.documentElement.dataset.activePanel"), "details")
                self.assertGreater(page.locator("#inventory .item.path-active").count(), 0)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k26_attack_paths_mobile_layout_and_inferred_exclusion(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_attack_paths_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    page.locator("#dashboardToggle").click()
                    page.locator("#dashboardPane .dashboard-actions button").filter(has_text="Attack paths").click()
                    self.assertEqual(page.evaluate("location.hash"), "#attack-paths")
                    self.assertTrue(page.locator("#attackPathsPane").is_visible())
                    dimensions = page.locator("#attackPathsPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()

    def test_k27_historical_timeline_comparison_and_replay(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_history_timeline_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("[data-tab='history']").click()
                self.assertTrue(page.locator("#historyPane").is_visible())
                self.assertEqual(page.locator("#history-event-list .history-event").count(), 10)
                event_text = page.locator("#historyPane").inner_text()
                self.assertIn("2026-12-29T10:00:00Z", event_text)
                self.assertIn("2026-12-29T10:05:00Z", event_text)
                self.assertIn("Timestamp not supplied", event_text)
                comparison = page.locator("#historyComparisonResults").inner_text()
                self.assertIn("Assets added", comparison)
                self.assertIn("Assets changed", comparison)
                self.assertIn("Links added", comparison)
                self.assertIn("Links changed", comparison)
                metrics = page.locator(".history-compare-metric").all_inner_texts()
                self.assertIn("1", metrics[0])
                self.assertIn("1", metrics[2])
                self.assertIn("1", metrics[3])
                self.assertIn("1", metrics[5])
                page.locator("#historyReplay").click()
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                 "k27-baseline")
                page.wait_for_function(
                    "window.SpectraScanWorkbench.getState().snapshotId === 'k27-current'",
                    timeout=4000)
                page.wait_for_function(
                    "document.querySelector('#historyReplayStatus')?.textContent === 'Replay complete.'",
                    timeout=4000)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k27_historical_timeline_mobile_overflow_and_archive_navigation(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_history_timeline_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#inspectorToggle").click()
                    page.locator("[data-tab='history']").click()
                    page.wait_for_selector("#historyComparisonResults")
                    dimensions = page.locator("#historyPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                     "k27-current")
                    page.locator("#snapshotPrevious").click()
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                     "k27-baseline")
                    page.locator("#snapshotNext").click()
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                     "k27-current")
                    page.locator("#snapshotPrevious").click()
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                     "k27-baseline")
                    if width <= 820:
                        page.locator("#inspectorToggle").click()
                    page.locator("#dashboardToggle").click()
                    page.locator("#dashboardPane .dashboard-actions button").filter(has_text="Digital twin").click()
                    page.wait_for_selector("#digitalTwinSnapshotSelect")
                    self.assertEqual(page.locator("#digitalTwinSnapshotSelect").input_value(), "0")
                    self.assertEqual(page.locator("#digitalTwinTimeSlider").input_value(), "0")
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()

    def test_k28_digital_twin_tracks_state_changes_and_evidence_provenance(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_history_timeline_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#digitalTwinToggle")
                self.assertEqual(page.evaluate("location.hash"), "#digital-twin")
                self.assertTrue(page.locator("#digitalTwinPane").is_visible())
                summary = page.evaluate("window.SpectraScanWorkbench.getTemporalTwinSummary()")
                self.assertEqual(summary["snapshot_count"], 2)
                self.assertEqual(summary["entity_track_count"], 3)
                self.assertEqual(summary["relationship_track_count"], 2)
                self.assertIn("Added vs prior", page.locator("#digitalTwinPane").inner_text())
                page.locator("#digitalTwinSearch").fill("timeline")
                self.assertEqual(page.locator("#digitalTwinSearch").input_value(), "timeline")
                self.assertTrue(page.locator("#digitalTwinSearch").evaluate("(el) => document.activeElement === el"))
                self.assertGreater(page.locator(".digital-twin-record").count(), 0)
                self.assertIn("timeline-host", page.locator("#digitalTwinPane").inner_text().lower())
                page.locator(".digital-twin-record").filter(has_text="timeline-host").click()
                detail = page.locator("#digitalTwinSelection").inner_text()
                self.assertIn("baseline observation", detail)
                self.assertIn("later observation", detail)
                self.assertIn("2026-12-29T10:00:00Z", detail)
                self.assertIn("2026-12-29T10:05:00Z", detail)
                page.locator("#digitalTwinSnapshotSelect").select_option("0")
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                 "k27-baseline")
                self.assertEqual(page.locator("#digitalTwinSnapshotSelect").input_value(), "0")
                self.assertEqual(page.locator("#digitalTwinTimeSlider").input_value(), "0")
                self.assertTrue(page.locator("#digitalTwinPane").is_visible())
                page.locator("#digitalTwinSearch").fill("")
                page.locator(".digital-twin-record").filter(has_text="new-device").click()
                self.assertIn("Not yet observed", page.locator("#digitalTwinSelection").inner_text())
                page.locator(".digital-twin-record").filter(has_text="stable-peer").click()
                self.assertIn("Timestamp not supplied", page.locator("#digitalTwinSelection").inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k28_digital_twin_is_responsive_and_bookmarkable(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_history_timeline_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(
                            has_text="Digital twin").click()
                    else:
                        _click_workbench_more(page, "#digitalTwinToggle")
                    self.assertEqual(page.evaluate("location.hash"), "#digital-twin")
                    self.assertTrue(page.locator("#digitalTwinPane").is_visible())
                    dimensions = page.locator("#digitalTwinPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    page.locator("#digitalTwinTimeSlider").evaluate("(el) => { el.value = '0'; el.dispatchEvent(new Event('change', {bubbles: true})); }")
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getState().snapshotId"),
                                     "k27-baseline")
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()


 
 
def _k29_security_graph_html():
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


class K29SecurityRelationshipBrowserTests(unittest.TestCase):
    def test_k29_graph_navigation_search_and_provenance(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_k29_security_graph_html(), wait_until="domcontentloaded")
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
                    page.set_content(_k29_security_graph_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(
                            has_text="Security graph").click()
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


class K30InvestigationWorkspaceBrowserTests(unittest.TestCase):
    def test_k30_case_notes_evidence_pivots_and_export(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#investigationToggle")
                self.assertEqual(page.evaluate("location.hash"), "#investigation")
                self.assertTrue(page.locator("#investigationPane").is_visible())
                page.locator("#investigationPane button").filter(has_text="New investigation").click()
                page.locator("#investigationNoteInput").fill("Verify the exposed service from the approved vantage.")
                page.locator("#investigationPane button").filter(has_text="Add note").click()
                self.assertIn("Verify the exposed service", page.locator("#investigationPane").inner_text())
                page.locator("#inventory .item").first.click()
                _click_workbench_more(page, "#investigationToggle")
                page.locator("#investigationPane button").filter(has_text="Bookmark current selection").click()
                self.assertIn("Evidence register", page.locator("#investigationPane").inner_text())
                page.locator("#investigationPivotReason").fill("Follow the explicitly observed service relationship.")
                page.locator("#investigationPane button").filter(has_text="Record selected pivot").click()
                self.assertIn("Follow the explicitly observed service relationship", page.locator("#investigationPane").inner_text())
                with page.expect_download() as download_info:
                    page.locator("#investigationPane button").filter(has_text="Export case").click()
                download = download_info.value
                self.assertTrue(download.suggested_filename.startswith("spectrascan-investigation-"))
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k30_workspace_route_is_responsive_and_bookmarkable(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(
                            has_text="Investigation workspace").click()
                    else:
                        _click_workbench_more(page, "#investigationToggle")
                    self.assertEqual(page.evaluate("location.hash"), "#investigation")
                    self.assertTrue(page.locator("#investigationPane").is_visible())
                    dimensions = page.locator("#investigationPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertGreater(dimensions["width"], 0)
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()


    def test_k30_case_import_rename_status_and_delete(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        package = {
            "schema": "spectrascan-investigation-workspace",
            "version": "1.0.0",
            "session": {
                "id": "case-import-fixture",
                "title": "Imported incident review",
                "status": "open",
                "created_at": "2026-12-31T00:00:00Z",
                "updated_at": "2026-12-31T00:00:00Z",
                "snapshot_ids": ["fixture-snapshot"],
                "notes": [{"id": "note-1", "text": "Imported analyst note", "created_at": "2026-12-31T00:00:00Z", "snapshot_id": "fixture-snapshot"}],
                "bookmarks": [{"id": "host-fixture", "record_type": "host", "label": "fixture-host", "classification": "observed", "snapshot_id": "fixture-snapshot", "evidence_count": 1, "evidence": []}],
                "pivots": [{"id": "pivot-1", "entity_id": "host-fixture", "label": "fixture-host", "record_type": "host", "snapshot_id": "fixture-snapshot", "reason": "explicit pivot", "created_at": "2026-12-31T00:00:00Z"}],
                "context": {"initial_snapshot_id": "fixture-snapshot"}
            }
        }
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#investigationToggle")
                page.locator("#investigationPane button").filter(has_text="Import case").click()
                page.locator("#investigationImportFile").set_input_files({
                    "name": "case.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps(package).encode("utf-8")
                })
                page.wait_for_function(
                    "() => document.querySelector('#investigationSessionSelect')?.textContent.includes('Imported incident review (imported)')",
                    timeout=5000,
                )
                self.assertIn("Imported incident review (imported)", page.locator("#investigationPane").inner_text())
                self.assertIn("Imported analyst note", page.locator("#investigationPane").inner_text())
                page.locator("#investigationCaseTitle").fill("Reviewed incident")
                page.locator("#investigationPane button").filter(has_text="Rename case").click()
                self.assertIn("Reviewed incident", page.locator("#investigationPane").inner_text())
                page.locator("#investigationPane label").filter(has_text="Case status").locator("select").select_option("closed")
                self.assertIn("closed", page.locator("#investigationSessionSelect").inner_text())
                page.locator("#investigationPane button").filter(has_text="Delete case").click()
                self.assertIn("Create an investigation", page.locator("#investigationPane").inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class K31InvestigationAssistantBrowserTests(unittest.TestCase):
    def test_k31_assistant_answers_with_source_citations_and_uncertainty(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                _click_workbench_more(page, "#investigationAssistantToggle")
                self.assertEqual(page.evaluate("location.hash"), "#investigation-assistant")
                self.assertTrue(page.locator("#investigationAssistantPane").is_visible())
                page.locator("#investigationAssistantQuestion").fill("mobile-lab-host")
                page.locator("#investigationAssistantPane button").filter(has_text="Analyze loaded evidence").click()
                answer = page.locator(".investigation-assistant-result").first
                self.assertIn("source record(s) matching", answer.inner_text())
                self.assertIn("Source references", answer.inner_text())
                self.assertIn("browser-fixture", answer.inner_text())
                self.assertIn("Uncertainty:", answer.inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_k31_no_match_is_explicit_and_assistant_is_responsive(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for width in (390, 768, 1440):
                    page = browser.new_page(viewport={"width": width, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    if width <= 820:
                        page.locator("#dashboardToggle").click()
                        page.locator("#dashboardPane .dashboard-actions button").filter(
                            has_text="Investigation assistant").click()
                    else:
                        _click_workbench_more(page, "#investigationAssistantToggle")
                    self.assertEqual(page.evaluate("location.hash"), "#investigation-assistant")
                    page.locator("#investigationAssistantQuestion").fill("unrelated-unknown-record-zzxq")
                    page.locator("#investigationAssistantPane button").filter(has_text="Analyze loaded evidence").click()
                    self.assertIn("cannot establish an answer", page.locator(".investigation-assistant-result").inner_text())
                    dimensions = page.locator("#investigationAssistantPane").evaluate(
                        "(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                    self.assertLessEqual(dimensions["scroll"], dimensions["width"])
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()


    def test_ui03_empty_workbench_explains_empty_data_and_offers_import(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                empty = render_topology_html(NetworkGraph("ui-empty-state-fixture"))
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(empty, wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#topologyToggle").click()
                self.assertTrue(page.locator("#workbenchEmptyState").is_visible())
                self.assertIn("no renderable entities", page.locator("#workbenchEmptyDescription").inner_text().replace("network entities","entities"))
                self.assertTrue(page.locator("#emptyImportReport").is_visible())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_ui04_ipv6_and_ipv4_segment_membership_import(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        report = {
            "report_schema": {"name": "spectrascan-report", "version": "1.0.0"},
            "scan_id": "ui04-dual-stack-segments",
            "network_inventory": {"hosts": [
                {"ip": "2001:0db8:0042:0000:0000:0000:0000:0010", "hostname": "expanded-v6"},
                {"ip": "2001:db8:42::10", "hostname": "same-address-compressed-alias"},
                {"ip": "2001:db8:42::20", "hostname": "compressed-v6"},
                {"ip": "2001:db8:42::11", "hostname": "adjacent-v6"},
                {"ip": "2001:db8:43::20", "hostname": "outside-v6"},
                {"ip": "192.0.2.10", "hostname": "inside-v4"},
                {"ip": "192.0.3.10", "hostname": "outside-v4"},
                {"ip": "::ffff:192.0.2.11", "hostname": "mapped-v4-v6"},
                {"ip": "fe80::1%eth0", "hostname": "scoped-link-local"}
            ]},
            "network_topology": {"segments": [
                {"id": "v6-segment", "cidr": "2001:db8:42::/64"},
                {"id": "v6-single", "cidr": "2001:db8:42::10/128"},
                {"id": "v6-pair", "cidr": "2001:db8:42::10/127"},
                {"id": "v4-segment", "cidr": "192.0.2.0/24"},
                {"id": "mapped-segment", "cidr": "::ffff:c000:20b/128"},
                {"id": "link-local-segment", "cidr": "fe80::/64"},
                {"id": "invalid-v6", "cidr": "2001:db8:42::/129"}
            ]}
        }
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(render_topology_html(NetworkGraph("ui04-empty")), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#scanReportImportFile").set_input_files({
                    "name": "dual-stack-report.json", "mimeType": "application/json",
                    "buffer": json.dumps(report).encode("utf-8")
                })
                page.wait_for_function("document.querySelector('#reportImportDialog').open")
                self.assertIn("Network segments", page.locator("#reportImportMetrics").inner_text())
                page.locator("#reportImportReplace").click()
                page.wait_for_function("window.SpectraScanWorkbench.getDataSummary().nodes === 14")
                summary = page.evaluate("window.SpectraScanWorkbench.getDataSummary()")
                self.assertEqual(summary["segment_memberships"], 9)
                self.assertIn("Skipped invalid network segment CIDR", page.locator("#investigationStatus").inner_text())
                self.assertEqual(summary["services"], 0)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_ui05_nmap_xml_masscan_json_and_structured_csv_importers(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        cases = [
            ("nmap.xml", "application/xml",
             b'<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="2001:db8::11" addrtype="ipv6"/><hostnames><hostname name="nmap-v6"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="Example"/></port></ports></host></nmaprun>',
             "Nmap XML", 2, 1),
            ("masscan.json", "application/json",
             b'[{"ip":"198.51.100.10","ports":[{"port":8443,"proto":"tcp","status":"open","service":{"name":"https-alt"}}]}]',
             "Masscan JSON", 2, 1),
            ("inventory.csv", "text/csv",
             b'ip,hostname,port,protocol,service,state\n203.0.113.5,csv-host,22,tcp,ssh,open\n203.0.113.5,csv-host,443,tcp,https,open\n',
             "Structured CSV", 3, 2)
        ]
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for filename, mime, content, label, expected_nodes, expected_services in cases:
                    with self.subTest(filename=filename):
                        page = browser.new_page(viewport={"width": 1280, "height": 800})
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.set_content(render_topology_html(NetworkGraph("ui05-" + filename)), wait_until="domcontentloaded")
                        page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                        page.locator("#scanReportImportFile").set_input_files({
                            "name": filename, "mimeType": mime, "buffer": content
                        })
                        page.wait_for_function("document.querySelector('#reportImportDialog').open")
                        page.locator("#reportImportReplace").click()
                        page.wait_for_function(
                            f"window.SpectraScanWorkbench.getDataSummary().nodes === {expected_nodes}"
                        )
                        summary = page.evaluate("window.SpectraScanWorkbench.getDataSummary()")
                        self.assertEqual(summary["services"], expected_services)
                        self.assertIn(label, page.locator("#investigationStatus").inner_text())
                        self.assertFalse(errors, errors)
                        page.close()
            finally:
                browser.close()


    def test_ui05_rejects_unsupported_json_and_xml_entities_without_replacing_data(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        malicious = b'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun></nmaprun>'
        unsupported = b'{"hosts":[{"ip":"192.0.2.99"}]}'
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.set_content(render_topology_html(NetworkGraph("ui05-reject-fixture")), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                for filename, mime, content, expected in [
                    ("external-entity.xml", "application/xml", malicious, "document type or entity declarations"),
                    ("unsupported.json", "application/json", unsupported, "Unsupported JSON report schema")
                ]:
                    page.locator("#scanReportImportFile").set_input_files({
                        "name": filename, "mimeType": mime, "buffer": content
                    })
                    page.wait_for_function(
                        "document.querySelector('#investigationStatus').dataset.state === 'error'"
                    )
                    self.assertIn(expected, page.locator("#investigationStatus").inner_text())
                    self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getDataSummary().nodes"), 0)
                self.assertEqual(page.evaluate("document.documentElement.dataset.dataState"), "empty")
            finally:
                browser.close()


    def test_ui05_import_review_cancel_and_merge_preserve_active_data(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        first = {
            "report_schema": {"name": "spectrascan-report", "version": "1.0.0"},
            "scan_id": "ui05-first",
            "hosts": [{"ip": "198.51.100.10", "hostname": "existing-asset"}]
        }
        second = [{
            "ip": "198.51.100.10",
            "ports": [{"port": 443, "proto": "tcp", "status": "open", "service": {"name": "https"}}]
        }, {
            "ip": "198.51.100.20",
            "ports": [{"port": 80, "proto": "tcp", "status": "open", "service": {"name": "http"}}]
        }]
        cancelled = {
            "report_schema": {"name": "spectrascan-report", "version": "1.0.0"},
            "scan_id": "ui05-cancelled",
            "hosts": [{"ip": "203.0.113.99", "hostname": "must-not-appear"}]
        }
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.set_content(render_topology_html(NetworkGraph("ui05-merge-fixture")), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#scanReportImportFile").set_input_files({
                    "name": "first.json", "mimeType": "application/json",
                    "buffer": json.dumps(first).encode("utf-8")
                })
                page.wait_for_function("document.querySelector('#reportImportDialog').open")
                page.locator("#reportImportReplace").click()
                page.wait_for_function("window.SpectraScanWorkbench.getDataSummary().nodes === 1")
                page.evaluate("""() => {
                    const snapshot = window.SpectraScanWorkbench.getSnapshotData();
                    snapshot.history = {events: [{id: "existing-history-event", type: "host-added"}]};
                    window.SpectraScanWorkbench.replaceData(snapshot);
                }""")

                page.locator("#scanReportImportFile").set_input_files({
                    "name": "second-masscan.json", "mimeType": "application/json",
                    "buffer": json.dumps(second).encode("utf-8")
                })
                page.wait_for_function("document.querySelector('#reportImportDialog').open")
                self.assertFalse(page.locator("#reportImportMerge").is_disabled())
                page.locator("#reportImportMerge").click()
                page.wait_for_function("window.SpectraScanWorkbench.getDataSummary().nodes === 4")
                merged = page.evaluate("window.SpectraScanWorkbench.getDataSummary()")
                self.assertEqual(merged["services"], 2)
                self.assertEqual(merged["edges"], 2)
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getHistorySnapshotCount()"), 3)
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getSnapshotData().history.events[0].id"), "existing-history-event")

                page.locator("#scanReportImportFile").set_input_files({
                    "name": "cancelled.json", "mimeType": "application/json",
                    "buffer": json.dumps(cancelled).encode("utf-8")
                })
                page.wait_for_function("document.querySelector('#reportImportDialog').open")
                page.locator("#reportImportCancel").click()
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getDataSummary().nodes"), 4)
                page.wait_for_function("document.querySelector('#investigationStatus').textContent.includes('Import cancelled')")
                self.assertIn("Import cancelled", page.locator("#investigationStatus").inner_text())
            finally:
                browser.close()



class UI06DashboardRedesignBrowserTests(unittest.TestCase):
    def test_ui06_dashboard_redesign_is_responsive_accessible_and_data_driven(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for width in (360, 390, 768, 1024, 1440):
                    with self.subTest(width=width):
                        page = browser.new_page(viewport={"width": width, "height": 900})
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.set_content(_html(), wait_until="domcontentloaded")
                        page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                        page.wait_for_selector("#dashboardPane .dashboard-hero")
                        pane = page.locator("#dashboardPane")
                        self.assertEqual(pane.locator("h1").count(), 1)
                        self.assertEqual(pane.locator(".dashboard-card").count(), 8)
                        self.assertEqual(pane.locator(".dashboard-chart-card").count(), 7)
                        self.assertGreater(pane.locator(".dashboard-chart-track[role='meter']").count(), 0)
                        self.assertEqual(pane.locator(".dashboard-actions button").count(), 8)
                        self.assertTrue(pane.locator(".dashboard-stream-badge[role='status']").is_visible())
                        self.assertTrue(pane.locator(".dashboard-panel-title").filter(has_text="Priority findings").is_visible())
                        self.assertTrue(pane.locator(".dashboard-panel-title").filter(has_text="Snapshot & collection state").is_visible())
                        self.assertTrue(pane.locator(".dashboard-section-title").filter(has_text="Network intelligence").is_visible())
                        self.assertIn("does not establish throughput or utilization", pane.inner_text())
                        dimensions = pane.evaluate("(el) => ({width: el.clientWidth, scroll: el.scrollWidth})")
                        self.assertGreater(dimensions["width"], 0)
                        self.assertLessEqual(dimensions["scroll"], dimensions["width"] + 1)
                        self.assertNotIn("security score", pane.inner_text().lower())
                        self.assertFalse(errors, errors)
                        page.close()
            finally:
                browser.close()

    def test_ui06_dashboard_empty_data_and_missing_timestamps_are_explicit(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(render_topology_html(NetworkGraph("ui06-empty-dashboard")), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                text = page.locator("#dashboardPane").inner_text()
                self.assertIn("No security findings were supplied with this snapshot.", text)
                self.assertIn("No timestamped evidence activity is available", text)
                self.assertIn("No entities match the active filters.", text)
                self.assertIn("No relationships match the active filters.", text)
                self.assertIn("Snapshot only", text)
                self.assertIn("No live discovery stream", page.locator(".dashboard-stream-badge").get_attribute("aria-label"))
                self.assertIn("No live discovery stream", page.locator(".dashboard-context-note").inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_ui06_dashboard_metric_and_workspace_shortcuts_keep_existing_routes(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                for label, route in [
                    ("Attack surface", "#attack-surface"),
                    ("Attack paths", "#attack-paths"),
                    ("Digital twin", "#digital-twin"),
                    ("Security graph", "#security-graph"),
                    ("Investigation workspace", "#investigation"),
                    ("Investigation assistant", "#investigation-assistant")
                ]:
                    page.locator("#dashboardPane .dashboard-actions button").filter(has_text=label).click()
                    self.assertEqual(page.evaluate("location.hash"), route)
                    page.locator("#dashboardToggle").click()
                page.locator("#dashboardPane .dashboard-card[data-action='findings']").click()
                self.assertEqual(page.evaluate("location.hash"), "#findings")
                page.wait_for_function("document.querySelector('#right').classList.contains('mobile-open') && !document.querySelector('#findingsPane').hidden")
                page.wait_for_function("""() => {
                    const el = document.querySelector("#right");
                    const style = getComputedStyle(el), rect = el.getBoundingClientRect();
                    return el.classList.contains("mobile-open") && !document.querySelector("#findingsPane").hidden &&
                        style.display !== "none" && style.visibility === "visible" &&
                        Math.abs(rect.top - (innerHeight - rect.height)) < 2;
                }""")
                self.assertTrue(page.locator("#right").is_visible())
                self.assertFalse(page.locator("#findingsPane").evaluate("(el) => el.hidden"))
                self.assertIn("EVIDENCE-BACKED REVIEW QUEUE", page.locator("#findingsPane").inner_text().upper())
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class UI07AssetFindingInterfaceBrowserTests(unittest.TestCase):
    def test_asset_search_and_finding_review_are_interactive_and_evidence_qualified(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#inventoryToggle").click()
                page.locator("#inventory .ui07-search").fill("peer-lab-host")
                self.assertIn("peer-lab-host", page.locator("#inventory").inner_text())
                self.assertNotIn("mobile-lab-host", page.locator("#inventory").inner_text())
                page.locator("#inventory .ui07-search").fill("")
                page.locator("#inspectorToggle").click()
                page.locator("[data-tab='findings']").click()
                self.assertEqual(page.locator("#findingsPane .ui07-finding-card").count(), 2)
                page.locator("#findingsPane [aria-label='Filter findings by severity']").select_option("high")
                self.assertEqual(page.locator("#findingsPane .ui07-finding-card").count(), 1)
                page.locator("#findingsPane .ui07-finding-card").click()
                self.assertIn("Synthetic high-risk fixture", page.locator("#detailsPane").inner_text())
                self.assertIn("EVIDENCE PROVENANCE", page.locator("#detailsPane").inner_text().upper())
                self.assertIn("not independently validated", page.locator("#detailsPane").inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class UI08ServiceFlowExplorerBrowserTests(unittest.TestCase):
    def test_service_and_flow_explorers_search_filter_and_disclose_evidence(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#inspectorToggle").click()
                page.locator("[data-tab='traffic']").click()
                self.assertEqual(page.locator("#trafficPane .ui08-record-card").count(), 4)
                page.locator("#ui08ServiceSearch").fill("https-alt")
                self.assertEqual(page.locator("#trafficPane .ui08-record-card:not(.ui08-flow-card)").count(), 1)
                page.locator("#trafficPane .ui08-record-card:not(.ui08-flow-card)").click()
                self.assertIn("https-alt", page.locator("#detailsPane").inner_text())
                self.assertIn("Exposure label", page.locator("#detailsPane").inner_text())
                self.assertIn("does not independently verify service reachability", page.locator("#detailsPane").inner_text())
                page.locator("[data-tab='traffic']").click()
                page.locator("#ui08ServiceSearch").fill("")
                page.locator("#ui08FlowSearch").fill("192.0.2.20")
                self.assertEqual(page.locator("#trafficPane .ui08-flow-card").count(), 1)
                page.locator("#trafficPane .ui08-flow-card").click()
                details = page.locator("#detailsPane").inner_text()
                self.assertIn("192.0.2.20", details)
                self.assertIn("Bytes", details)
                self.assertIn("Not supplied", details)
                self.assertIn("not a live packet feed", details)
                dimensions = page.locator("#trafficPane").evaluate("(el) => ({width:el.clientWidth,scroll:el.scrollWidth})")
                self.assertLessEqual(dimensions["scroll"], dimensions["width"] + 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class UI09ToUI11SceneInteractionBrowserTests(unittest.TestCase):
    def test_nine_scene_layers_filter_the_shared_workbench_model(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#topologyToggle").click()
                self.assertEqual(page.locator("#sceneLayers [data-scene-layer]").count(), 9)
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getSceneLayers()"), {
                    "devices": True, "segments": True, "subnets": True,
                    "relationships": True, "traffic": True, "findings": True,
                    "attackPaths": True, "history": True, "boundaries": True
                })
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getSceneLayerSummary().layerCounts.devices"), 2)
                page.locator('[data-scene-layer="devices"]').click()
                self.assertFalse(page.evaluate("window.SpectraScanWorkbench.getSceneLayers().devices"))
                self.assertEqual(page.evaluate("window.SpectraScanWorkbench.getSceneLayerSummary().visibleEntityCount"), 0)
                page.wait_for_function("document.querySelectorAll('#inventory .item').length === 0")
                self.assertEqual(page.locator("#inventory .item").count(), 0)
                self.assertEqual(page.locator('[data-scene-layer="devices"]').get_attribute("aria-pressed"), "false")
                page.locator('[data-scene-layer="devices"]').click()
                self.assertGreater(page.locator("#inventory .item").count(), 0)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_search_selection_finding_highlight_and_reduced_motion_are_integrated(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.locator("#inventoryToggle").click()
                page.locator("#search").fill("peer-lab-host")
                page.locator("#search").press("Enter")
                summary = page.evaluate("window.SpectraScanWorkbench.getSelectionSummary()")
                self.assertEqual(summary["selectionType"], "entity")
                self.assertIsNotNone(summary["selectionId"])
                page.locator("[data-tab='findings']").click()
                page.locator("#findingsPane .ui07-finding-card").first.click()
                summary = page.evaluate("window.SpectraScanWorkbench.getSelectionSummary()")
                self.assertEqual(summary["findingId"], "finding:browser-risk")
                self.assertIn("host:" + "a" * 24, summary["findingEntityIds"])
                renderer = page.evaluate("window.SpectraScanWorkbench.getRendererStatus()")
                if renderer["state"] == "ready":
                    self.assertGreaterEqual(renderer["highlightedNodes"], 1)
                page.emulate_media(reduced_motion="reduce")
                page.wait_for_function("window.SpectraScanWorkbench.getMotionState().reduced === true")
                state = page.evaluate("window.SpectraScanWorkbench.getMotionState()")
                self.assertTrue(state["reduced"])
                self.assertTrue(all(value == 0 for value in state["durations"].values()))
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class UI12ToUI15AdvancedWorkbenchBrowserTests(unittest.TestCase):
    def test_ui12_scene_presets_and_ui13_topology_intelligence(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.evaluate("location.hash = 'ui-advanced'")
                page.wait_for_function("!document.querySelector('#uiAdvancedPane').hidden")
                pane = page.locator("#uiAdvancedPane")
                self.assertTrue(pane.get_by_role("heading", name="UI-12 · 3D scene intelligence").is_visible())
                self.assertTrue(pane.get_by_role("heading", name="UI-13 · Topology intelligence").is_visible())
                before = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                pane.get_by_role("button", name="Set 3D camera to Top").click()
                page.wait_for_function("Math.abs(window.SpectraScanWorkbench.getCameraState().rotationX - (-1.35)) < 0.001")
                after = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                self.assertNotEqual(before["rotationX"], after["rotationX"])
                self.assertIn("do not establish reachability", pane.inner_text())
                self.assertIn("Observed / inferred", pane.inner_text())
                self.assertIn("Not an FPS benchmark", pane.inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_ui14_evidence_ledger_discloses_missing_provenance(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.evaluate("location.hash = 'ui-advanced'")
                page.wait_for_function("!document.querySelector('#uiAdvancedPane').hidden")
                pane = page.locator("#uiAdvancedPane")
                self.assertTrue(pane.get_by_role("heading", name="UI-14 · Evidence ledger").is_visible())
                self.assertIn("Missing source / method", pane.inner_text())
                self.assertIn("Missing timestamp", pane.inner_text())
                self.assertIn("Missing provenance is reported as missing, never inferred", pane.inner_text())
                self.assertTrue(pane.get_by_role("button", name="Export active case").is_disabled())
                self.assertTrue(pane.get_by_role("button", name="Bookmark current selection").is_disabled())
                page.locator("#search").fill("peer-lab-host")
                page.locator("#search").press("Enter")
                page.wait_for_function("!document.querySelector('#ui14BookmarkSelection').disabled")
                dimensions = pane.evaluate("(el) => ({width:el.clientWidth,scroll:el.scrollWidth})")
                self.assertLessEqual(dimensions["scroll"], dimensions["width"] + 1)
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_ui15_accessibility_preferences_and_mobile_drawer_focus_trap(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.evaluate("location.hash = 'ui-advanced'")
                page.wait_for_function("!document.querySelector('#uiAdvancedPane').hidden")
                contrast = page.locator("#ui15Preference-contrast")
                contrast.click()
                self.assertEqual(page.locator("html").get_attribute("data-ui-contrast"), "high")
                self.assertEqual(contrast.get_attribute("aria-pressed"), "true")
                contrast.click()
                self.assertEqual(page.locator("html").get_attribute("data-uiContrast"), "standard")
                reduced = page.locator("#ui15Preference-reducedMotion")
                reduced.click()
                self.assertTrue(page.evaluate("window.SpectraScanWorkbench.getMotionState().reduced"))
                self.assertTrue(all(value == 0 for value in page.evaluate("window.SpectraScanWorkbench.getMotionState().durations").values()))
                reduced.click()
                self.assertFalse(page.evaluate("window.SpectraScanWorkbench.getMotionState().reduced"))
                page.evaluate("location.hash = 'details'")
                page.wait_for_function("!document.querySelector('#detailsPane').hidden")
                toggle = page.locator("#inspectorToggle")
                toggle.click()
                panel = page.locator("#right")
                self.assertEqual(panel.get_attribute("aria-modal"), "true")
                self.assertEqual(panel.get_attribute("role"), "dialog")
                self.assertTrue(panel.evaluate("(el) => el.contains(document.activeElement)"))
                focusables = panel.locator('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')
                count = focusables.count()
                self.assertGreater(count, 0)
                focusables.nth(count - 1).focus()
                page.keyboard.press("Tab")
                self.assertTrue(panel.evaluate("(el) => el.contains(document.activeElement)"))
                page.keyboard.press("Escape")
                self.assertNotIn("mobile-open", panel.get_attribute("class"))
                self.assertEqual(toggle.get_attribute("aria-expanded"), "false")
                self.assertEqual(page.evaluate("document.activeElement.id"), "inspectorToggle")
                self.assertFalse(errors, errors)
            finally:
                browser.close()


class UI16UI17AdvancedWorkbenchBrowserTests(unittest.TestCase):
    def test_ui16_hardening_and_ui17_release_acceptance_panel(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                page.evaluate("location.hash = 'ui-advanced'")
                page.wait_for_function("!document.querySelector('#uiAdvancedPane').hidden")
                pane = page.locator("#uiAdvancedPane")
                self.assertTrue(pane.get_by_role("heading", name="UI-16 · Performance & security hardening").is_visible())
                self.assertTrue(pane.get_by_role("heading", name="UI-17 · Release acceptance").is_visible())
                self.assertIn("512 KiB", pane.inner_text())
                self.assertIn("Active animations", pane.inner_text())
                self.assertIn("Ubuntu · Windows · macOS", pane.inner_text())
                self.assertIn("External gate required", pane.inner_text())
                self.assertIn("Not performed", pane.inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()
