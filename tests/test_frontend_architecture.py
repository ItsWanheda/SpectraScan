"""K14–K31 frontend manifest and deterministic builder tests."""
import json,os,tempfile,unittest
from pathlib import Path
from modules.topology.frontend.build import FrontendBuildError,build_frontend_bundle,read_frontend_manifest
class FrontendArchitectureTests(unittest.TestCase):
 def test_manifest_dependencies(self):
  m=read_frontend_manifest();ids=[x["id"] for x in m["modules"]];pos={x:i for i,x in enumerate(ids)}
  self.assertEqual(ids[-1],"interactions");self.assertEqual(len(ids),len(set(ids)))
  for i,x in enumerate(m["modules"]):
   for dep in x["depends_on"]:self.assertLess(pos[dep],i)
 def test_deterministic_private_bundle(self):
  a=build_frontend_bundle();self.assertEqual(a,build_frontend_bundle())
  self.assertTrue(a.startswith("/* SpectraScan frontend bundle 1.0.0"));self.assertIn('(function () {\n"use strict";',a)
  self.assertTrue(a.rstrip().endswith("})();"));self.assertEqual(a.count("/* module:"),32)
  self.assertIn("function createWorkbenchLayout",a);self.assertIn("function renderDashboard",a);self.assertIn("function initCommandPalette",a);self.assertIn("function initAdvancedFilters",a);self.assertIn("function createThreeEngine",a);self.assertIn("function createDeviceModelCatalog",a);self.assertIn("function relationshipCategory",a);self.assertIn("relationshipIsDirected",a);self.assertIn("InstancedMesh",a);self.assertIn("THREE.WebGLRenderer",a);self.assertIn("function renderDeviceInspector",a);self.assertIn("data-inspector-tab",a);self.assertIn("function renderAttackSurface",a);self.assertIn("External vantage verified",a);self.assertIn("function renderAttackPaths",a);self.assertIn("attack-paths",a);self.assertIn("ATTACK_PATH_MAX_EXPANSIONS",a);self.assertIn("attack-surface",a);self.assertIn("function renderHistoricalTimeline",a);self.assertIn("historyCompareSnapshots",a);self.assertIn("function startHistoryReplay",a);self.assertIn("history-timeline",a);self.assertIn("function renderDigitalTwin",a);self.assertIn("digital-twin",a);self.assertIn("DIGITAL_TWIN_RENDER_LIMIT",a);self.assertIn("function renderSecurityGraph",a);self.assertIn("security-graph",a);self.assertIn("SECURITY_GRAPH_NODE_LIMIT",a);self.assertIn("securityRelationshipGraph",a);self.assertIn("function parseReportImportFile",a);self.assertIn("function reportIpInCidr",a);self.assertIn("function reportNormalizeIpAddress",a);self.assertIn("function initInvestigationWorkspace",a);self.assertIn("spectrascan-investigation-workspace",a);self.assertIn("investigationPane",a);self.assertIn("function investigationAssistantAnswer",a);self.assertIn("INVESTIGATION_ASSISTANT_SCHEMA",a);self.assertIn("investigationAssistantPane",a)
 def _manifest(self,r,mods,entry):
  (r/"manifest.json").write_text(json.dumps({"schema":"spectrascan-frontend-manifest","version":"1.0.0","delivery":"single-inline-classic-script","wrapper":"strict-iife","entrypoint":entry,"modules":mods}),encoding="utf-8")
 def test_dependency_order_and_traversal_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   r=Path(d);(r/"a.js").write_text("const a=1;");(r/"b.js").write_text("const b=2;")
   self._manifest(r,[{"id":"a","path":"a.js","depends_on":["b"]},{"id":"b","path":"b.js","depends_on":[]}],"b")
   with self.assertRaisesRegex(FrontendBuildError,"missing, cyclic"):build_frontend_bundle(r)
   self._manifest(r,[{"id":"a","path":"../a.js","depends_on":[]}],"a")
   with self.assertRaisesRegex(FrontendBuildError,"unsafe source path"):build_frontend_bundle(r)
 def test_script_termination_and_imports_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   r=Path(d);p=r/"entry.js";self._manifest(r,[{"id":"entry","path":"entry.js","depends_on":[]}],"entry")
   p.write_text('const x="</script>";')
   with self.assertRaisesRegex(FrontendBuildError,"unsafe inline-script"):build_frontend_bundle(r)
   p.write_text('import x from "./x.js";')
   with self.assertRaisesRegex(FrontendBuildError,"runtime imports/exports"):build_frontend_bundle(r)
 def test_symlink_rejected(self):
  if not hasattr(os,"symlink"):self.skipTest("symlinks unavailable")
  with tempfile.TemporaryDirectory() as d:
   r=Path(d);(r/"real.js").write_text("const x=1;")
   try:(r/"entry.js").symlink_to(r/"real.js")
   except OSError:self.skipTest("symlink unavailable")
   self._manifest(r,[{"id":"entry","path":"entry.js","depends_on":[]}],"entry")
   with self.assertRaisesRegex(FrontendBuildError,"symbolic link"):build_frontend_bundle(r)
if __name__=="__main__":unittest.main()
