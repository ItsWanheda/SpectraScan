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
                page.wait_for_function("document.querySelector('#investigationStatus').textContent.includes('Scan report imported:')")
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


    def test_native_report_import_links_ipv6_hosts_to_ipv6_segments(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        fixture = Path(__file__).resolve().parents[1] / "examples" / "workbench-report-v1-fixture.json"
        report = json.loads(fixture.read_text(encoding="utf-8"))
        report["network_inventory"]["hosts"].append({
            "ip": "2001:db8:20::10",
            "address_family": "IPv6",
            "services": [{"port": 443, "protocol": "tcp", "state": "open", "service": "https"}],
        })
        report["network_inventory"]["segments"].append({
            "name": "IPv6 lab segment",
            "cidr": "2001:db8:20::/64",
        })
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.locator("#scanReportImportFile").set_input_files({
                    "name": "ipv6-report.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps(report).encode("utf-8"),
                })
                page.wait_for_function(
                    "document.querySelector('#investigationStatus').textContent.includes('Scan report imported:')"
                )
                result = page.evaluate("""() => ({
                    status: document.querySelector('#investigationStatus').textContent,
                    inventory: document.querySelector('#inventory').textContent
                })""")
                self.assertIn("11 entities", result["status"])
                self.assertIn("10 relationships", result["status"])
                self.assertIn("2001:db8:20::10", result["inventory"])
                self.assertIn("IPv6 lab segment", result["inventory"])
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_empty_scene_guides_import_and_recovers_after_report_load(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        fixture = Path(__file__).resolve().parents[1] / "examples" / "workbench-report-v1-fixture.json"
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.evaluate("""() => window.SpectraScanWorkbench.replaceData({
                    topology: {snapshot_id:"ui09-empty",topology_schema:{name:"spectrascan-network-topology",version:"1.0.0"},nodes:[],edges:[]},
                    findings:[],services:[],traffic_flows:[]
                })""")
                self.assertTrue(page.locator("#sceneEmptyState").is_visible())
                self.assertIn("No topology loaded", page.locator("#hud").inner_text())
                self.assertIn("Import a SpectraScan report", page.locator("#sceneEmptyState").inner_text())
                with page.expect_file_chooser() as chooser_info:
                    page.locator("#sceneImportReport").click()
                chooser_info.value.set_files(str(fixture))
                page.wait_for_function(
                    "document.querySelector('#investigationStatus').textContent.includes('Scan report imported:')"
                )
                self.assertTrue(page.locator("#sceneEmptyState").is_hidden())
                self.assertIn("8 entities", page.locator("#hud").inner_text())
                self.assertIn("3D ready", page.locator("#hud").inner_text())
                self.assertFalse(errors, errors)
            finally:
                browser.close()

    def test_native_topology_snapshot_import_populates_scene_and_evidence_panels(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        evidence = ObservationEvidence("ui09-native-topology", "native-topology-export")
        host = NetworkNode(stable_entity_id("host", "192.0.2.90"), "host", "ui09-native-host",
                           "observed", 0.99, "192.0.2.90", (evidence,),
                           {"address": "192.0.2.90", "hostname": "ui09-native-host"})
        peer = NetworkNode(stable_entity_id("device", "192.0.2.91"), "device", "ui09-native-switch",
                           "observed", None, None, (evidence,),
                           {"address": "192.0.2.91", "device_type": "switch"})
        edge = NetworkEdge(stable_entity_id("link", "ui09-native-link"), host.id, peer.id,
                           "connects_to", "observed", 0.95, (evidence,), {"directed": True})
        graph = NetworkGraph("ui09-native-snapshot", (host, peer), (edge,), {})
        payload = {"topology": graph.to_dict(), "findings": [], "services": [],
                   "traffic_flows": [{"source": "192.0.2.90", "destination": "192.0.2.91",
                                      "protocol": "tcp", "packets": 7, "bytes": 512}]}
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.evaluate("""() => window.SpectraScanWorkbench.replaceData({
                    topology: {snapshot_id:"ui09-empty-native",topology_schema:{name:"spectrascan-network-topology",version:"1.0.0"},nodes:[],edges:[]},
                    findings:[],services:[],traffic_flows:[]
                })""")
                page.locator("#scanReportImportFile").set_input_files({
                    "name": "native-topology-export.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps(payload).encode("utf-8"),
                })
                page.wait_for_function(
                    "document.querySelector('#investigationStatus').textContent.includes('Topology snapshot imported:')"
                )
                status = page.locator("#investigationStatus").inner_text()
                self.assertIn("2 entities", status)
                self.assertIn("1 relationships", status)
                self.assertIn("1 traffic flows", status)
                self.assertIn("ui09-native-host", page.locator("#inventory").inner_text())
                self.assertTrue(page.locator("#sceneEmptyState").is_hidden())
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

    def test_ui10_scene_hover_context_inspector_finding_focus_and_layers(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        evidence = ObservationEvidence("ui10-browser", "interaction-regression")
        host = NetworkNode(stable_entity_id("host", "192.0.2.50"), "host", "ui10-host",
                           "observed", 0.99, "192.0.2.50", (evidence,),
                           {"address": "192.0.2.50", "hostname": "ui10-host"})
        peer = NetworkNode(stable_entity_id("device", "192.0.2.51"), "device", "ui10-switch",
                           "observed", 0.98, "192.0.2.51", (evidence,),
                           {"address": "192.0.2.51", "device_type": "switch"})
        subnet = NetworkNode(stable_entity_id("subnet", "192.0.2.0/24"), "subnet", "ui10-segment",
                             "observed", 0.97, "192.0.2.0/24", (evidence,),
                             {"cidr": "192.0.2.0/24"})
        edge = NetworkEdge(stable_entity_id("link", "ui10-host-switch"), host.id, peer.id,
                           "connects_to", "observed", 0.95, (evidence,), {"directed": True})
        graph = NetworkGraph("ui10-interaction-snapshot", (host, peer, subnet), (edge,), {})
        payload = {
            "topology": graph.to_dict(),
            "findings": [{
                "id": "ui10-finding", "title": "UI-10 linked finding",
                "description": "Finding references both observed devices.",
                "severity": "high", "confidence": 0.94, "classification": "observed",
                "entities": [host.id, peer.id], "evidence": [evidence.to_dict()],
            }],
            "services": [{
                "address": "192.0.2.50", "port": 443, "transport": "tcp",
                "service": "https", "state": "open", "exposure": "network-reachable",
            }],
            "traffic_flows": [{
                "source": "192.0.2.50", "destination": "192.0.2.51",
                "protocol": "tcp", "packets": 5, "bytes": 256,
            }],
        }
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_content(_html(), wait_until="domcontentloaded")
                page.evaluate("payload => window.SpectraScanWorkbench.replaceData(payload)", payload)
                page.wait_for_function("window.SpectraScanWorkbench.getRendererStatus().nodes === 3")
                page.wait_for_timeout(400)
                coordinates = page.evaluate("""({hostId,peerId}) => {
                    const positions = window.SpectraScanWorkbench.getRenderedNodePositions();
                    const camera = window.SpectraScanWorkbench.getCameraState();
                    const rect = document.querySelector('#scene').getBoundingClientRect();
                    const project = p => {
                        const cy=Math.cos(camera.rotationY),sy=Math.sin(camera.rotationY);
                        const cx=Math.cos(camera.rotationX),sx=Math.sin(camera.rotationX);
                        const x=p.x*cy-p.z*sy,z0=p.x*sy+p.z*cy;
                        const y=p.y*cx-z0*sx,z=p.y*sx+z0*cx;
                        const scale=Math.min(rect.width,rect.height)*.82*camera.zoom/Math.max(3,12+z);
                        return {x:rect.left+rect.width/2+camera.panX+x*scale,
                                y:rect.top+rect.height/2+camera.panY-y*scale};
                    };
                    return {host:project(positions[hostId]),peer:project(positions[peerId]),
                            camera:camera,rect:{left:rect.left,top:rect.top}};
                }""", {"hostId": host.id, "peerId": peer.id})
                page.mouse.move(coordinates["host"]["x"], coordinates["host"]["y"])
                self.assertTrue(page.locator("#sceneHoverCard").is_visible())
                self.assertIn("ui10-host", page.locator("#sceneHoverCard").inner_text())

                page.mouse.click(coordinates["host"]["x"], coordinates["host"]["y"], button="right")
                self.assertTrue(page.locator("#sceneContextMenu").is_visible())
                page.get_by_role("menuitem", name="Inspect details").click()
                self.assertIn("ui10-host", page.locator("#detailsPane").inner_text())

                midpoint = {
                    "x": (coordinates["host"]["x"] + coordinates["peer"]["x"]) / 2,
                    "y": (coordinates["host"]["y"] + coordinates["peer"]["y"]) / 2,
                }
                page.mouse.click(midpoint["x"], midpoint["y"])
                self.assertIn("Relationship", page.locator("#detailsPane").inner_text())
                relationship_selection = page.evaluate("window.SpectraScanWorkbench.getSelectionSummary()")
                self.assertEqual(relationship_selection["selectionType"], "relationship")
                self.assertEqual(set(relationship_selection["endpointIds"]), {host.id, peer.id})

                before_camera = page.evaluate("window.SpectraScanWorkbench.getCameraState()")
                page.mouse.dblclick(coordinates["host"]["x"], coordinates["host"]["y"])
                page.wait_for_function(
                    "(before) => { const after=window.SpectraScanWorkbench.getCameraState(); "
                    "return after.zoom>before.zoom || Math.abs(after.panX-before.panX)>1 || "
                    "Math.abs(after.panY-before.panY)>1; }",
                    arg=before_camera,
                )

                page.locator('[data-tab="findings"]').click()
                page.locator('[data-finding="ui10-finding"]').click()
                self.assertEqual(
                    page.evaluate("window.SpectraScanWorkbench.getState().selectedEntityId"),
                    host.id,
                )
                finding_selection = page.evaluate("window.SpectraScanWorkbench.getSelectionSummary()")
                self.assertEqual(finding_selection["findingId"], "ui10-finding")
                self.assertEqual(set(finding_selection["findingEntityIds"]), {host.id, peer.id})
                self.assertIn("Device inspector", page.locator("#detailsPane").inner_text())
                self.assertIn("ui10-host", page.locator("#detailsPane").inner_text())

                page.locator("#sceneLayerMenu > summary").click()
                page.locator("#layerDevices").uncheck()
                self.assertNotIn("ui10-host", page.locator("#inventory").inner_text())
                self.assertIn("ui10-segment", page.locator("#inventory").inner_text())
                page.locator("#layerSubnets").uncheck()
                self.assertNotIn("ui10-segment", page.locator("#inventory").inner_text())
                page.locator("#layerTraffic").uncheck()
                self.assertFalse(page.locator("#layerTraffic").is_checked())
                for layer_id in ("layerSegments", "layerRelationships", "layerFindings",
                                 "layerAttackPaths", "layerHistory", "layerBoundaries"):
                    page.locator("#" + layer_id).uncheck()
                    page.locator("#" + layer_id).check()

                page.locator("#layerDevices").check()
                page.locator("#layerSubnets").check()
                page.locator("#search").fill("ui10-host")
                page.locator("#search").press("Enter")
                self.assertEqual(
                    page.evaluate("window.SpectraScanWorkbench.getState().selectedEntityId"),
                    host.id,
                )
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
                page.locator("#attackSurfaceToggle").click()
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
                        page.locator("#attackSurfaceToggle").click()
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
                page.locator("#attackPathsToggle").click()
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
                page.locator("#digitalTwinToggle").click()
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
                        page.locator("#digitalTwinToggle").click()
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
                page.locator("#securityGraphToggle").click()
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
                        page.locator("#securityGraphToggle").click()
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
                page.locator("#investigationToggle").click()
                self.assertEqual(page.evaluate("location.hash"), "#investigation")
                self.assertTrue(page.locator("#investigationPane").is_visible())
                page.locator("#investigationPane button").filter(has_text="New investigation").click()
                page.locator("#investigationNoteInput").fill("Verify the exposed service from the approved vantage.")
                page.locator("#investigationPane button").filter(has_text="Add note").click()
                self.assertIn("Verify the exposed service", page.locator("#investigationPane").inner_text())
                page.locator("#inventory .item").first.click()
                page.locator("#investigationToggle").click()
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
                        page.locator("#investigationToggle").click()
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
                page.locator("#investigationToggle").click()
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
                page.locator("#investigationAssistantToggle").click()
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
                        page.locator("#investigationAssistantToggle").click()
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

    def test_ui11_motion_system_honors_reduced_motion_and_exposes_tokens(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this test environment")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                for preference, expected in (("reduce", 0), ("no-preference", 320)):
                    page = browser.new_page(viewport={"width": 1280, "height": 800})
                    page.emulate_media(reduced_motion=preference)
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.set_content(_html(), wait_until="domcontentloaded")
                    page.wait_for_function("document.documentElement.dataset.workbenchState === 'ready'")
                    state = page.evaluate("window.SpectraScanWorkbench.getMotionState()")
                    self.assertEqual(state["reduced"], preference == "reduce")
                    self.assertEqual(state["durations"]["camera"], expected)
                    self.assertEqual(page.locator("html").get_attribute("data-motion"), "reduced" if preference == "reduce" else "full")
                    self.assertFalse(errors, errors)
                    page.close()
            finally:
                browser.close()
