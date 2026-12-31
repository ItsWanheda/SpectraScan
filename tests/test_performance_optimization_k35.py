"""K35 performance optimization contracts and browser regression coverage."""
import unittest
from pathlib import Path
from modules.topology.frontend.build import read_frontend_manifest
from modules.topology.models import NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from modules.topology.viewer import render_topology_html
try:
 from playwright.sync_api import sync_playwright
except ImportError:
 sync_playwright=None
ROOT=Path(__file__).resolve().parents[1];FRONTEND=ROOT/"modules"/"topology"/"frontend"
class PerformanceOptimizationK35Tests(unittest.TestCase):
 def test_manifest_dependency_and_module_count(self):
  modules=read_frontend_manifest()["modules"];ids=[x["id"] for x in modules];position={v:i for i,v in enumerate(ids)}
  performance=next(x for x in modules if x["id"]=="performance")
  self.assertIn("three-engine",performance["depends_on"]);self.assertIn("ui-advanced",performance["depends_on"]);self.assertLess(position["performance"],position["interactions"]);self.assertEqual(len(ids),31)
 def test_inventory_cache_paging_and_worker_fallback(self):
  source=(FRONTEND/"performance.js").read_text(encoding="utf-8")
  for value in ("PERFORMANCE_INVENTORY_PAGE=180","PERFORMANCE_WORKER_THRESHOLD=4000","function performanceInventoryKey","function performanceCommitInventory","function performanceSynchronousSort","function performanceGetSortWorker","performanceStopWorker()","performance-show-more"):self.assertIn(value,source)
  self.assertIn("function renderInventory()",source);self.assertIn("visibleNode(node)",source);self.assertNotIn("innerHTML",source)
 def test_bounded_route_scoped_monitor(self):
  source=(FRONTEND/"performance.js").read_text(encoding="utf-8")
  for value in ("PERFORMANCE_SAMPLE_LIMIT=180","function performanceStartMonitor","function performanceStopMonitor","lifecycle.requestAnimationFrame","lifecycle.cancelAnimationFrame","performance.memory","33.3"):self.assertIn(value,source)
 def test_worker_is_local_data_only_and_disposed(self):
  source=(FRONTEND/"performance.js").read_text(encoding="utf-8")
  self.assertIn("new Worker(performanceSortWorkerUrl)",source);self.assertIn("new Blob([script]",source);self.assertIn("lifecycle.defer",source)
  for value in ("fetch(","XMLHttpRequest","WebSocket","eval(","new Function"):self.assertNotIn(value,source)
 @unittest.skipIf(sync_playwright is None,"Playwright is not installed")
 def test_inventory_pagination_and_performance_route(self):
  evidence=ObservationEvidence("k35-browser","synthetic-performance-fixture")
  nodes=tuple(NetworkNode(stable_entity_id("host",f"198.51.{i//254}.{i%254+1}"),"host",f"performance-host-{i:04d}","observed",0.95,f"198.51.{i//254}.{i%254+1}",(evidence,),{"address":f"198.51.{i//254}.{i%254+1}"}) for i in range(360))
  html=render_topology_html({"topology":NetworkGraph("k35-performance",nodes,(),{}).to_dict()})
  with sync_playwright() as playwright:
   browser=playwright.chromium.launch()
   try:
    page=browser.new_page(viewport={"width":1440,"height":900});errors=[];page.on("pageerror",lambda error:errors.append(str(error)))
    page.set_content(html,wait_until="domcontentloaded");page.wait_for_function("document.querySelectorAll('#inventory .item').length === 180")
    page.locator("#inventory .performance-show-more").click();self.assertEqual(page.locator("#inventory .item").count(),360)
    page.locator("#workbenchToolsToggle").click();page.locator('[data-tool-route="performance"]').click();self.assertTrue(page.locator("#performanceMetrics").is_visible());self.assertGreaterEqual(page.locator("#performanceMetrics .performance-metric").count(),8);self.assertFalse(errors,errors)
   finally:browser.close()
if __name__=="__main__":unittest.main()
