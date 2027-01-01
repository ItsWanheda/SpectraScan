"""K36 static security, authorization-boundary and compatibility regression checks."""
import unittest
from pathlib import Path
from modules.topology.frontend.build import build_frontend_bundle,read_frontend_manifest
ROOT=Path(__file__).resolve().parents[1]
FRONTEND=ROOT/"modules"/"topology"/"frontend"
LOCAL_MODULES=("remediation-workspace.js","collaboration.js","ui-advanced.js","performance.js")
class SecurityRegressionK36Tests(unittest.TestCase):
 def test_manifest_and_bundle_are_bounded_and_deterministic(self):
  manifest=read_frontend_manifest();ids=[x["id"] for x in manifest["modules"]]
  self.assertEqual(len(ids),32);self.assertEqual(ids[-1],"interactions")
  bundle=build_frontend_bundle();self.assertEqual(bundle,build_frontend_bundle());self.assertLessEqual(len(bundle.encode("utf-8")),3*1024*1024);self.assertNotIn("</script",bundle.casefold())
 def test_new_local_workspaces_do_not_create_remote_transports_or_dynamic_html_sinks(self):
  forbidden=("fetch(","XMLHttpRequest","WebSocket","EventSource","navigator.sendBeacon","importScripts(","innerHTML","outerHTML","document.write(","eval(","new Function(")
  for filename in LOCAL_MODULES:
   source=(FRONTEND/filename).read_text(encoding="utf-8")
   for token in forbidden:
    with self.subTest(module=filename,token=token):self.assertNotIn(token,source)
 def test_remediation_is_planning_only_and_imported_records_are_constrained(self):
  source=(FRONTEND/"remediation-workspace.js").read_text(encoding="utf-8")
  self.assertIn('task.execution!=="planning_only"',source);self.assertIn("function validateRemediationWorkspace",source);self.assertIn("REMEDIATION_MAX_PACKAGE=4*1024*1024",source);self.assertIn("Approval requires a different named reviewer",source);self.assertIn("Verification records are analyst-supplied references",source)
 def test_collaboration_identity_and_role_limits_are_explicit(self):
  source=(FRONTEND/"collaboration.js").read_text(encoding="utf-8")
  for value in ("collaborationLocalPresenceId","collaborationStorageDisposer","COLLAB_MAX_MEMBERS=50","COLLAB_MAX_COMMENTS=500","COLLAB_MAX_AUDIT=2000","not authenticated","same-browser tabs"):self.assertIn(value,source)
 def test_performance_worker_has_a_bounded_fallback_and_lifecycle(self):
  source=(FRONTEND/"performance.js").read_text(encoding="utf-8")
  for value in ("PERFORMANCE_WORKER_THRESHOLD=4000","PERFORMANCE_INVENTORY_PAGE=180","performanceStopWorker","synchronous fallback","lifecycle.defer","lifecycle.cancelAnimationFrame"):self.assertIn(value,source)
 def test_go_authorization_regressions_are_in_the_required_gate(self):
  self.assertTrue((ROOT/"engine"/"go"/"internal"/"discovery"/"authorization_test.go").is_file())
  workflow=(ROOT/".github"/"workflows"/"phase-k36-security-regression.yml").read_text(encoding="utf-8")
  self.assertIn("go test ./...",workflow);self.assertIn("go test -race ./...",workflow);self.assertIn("windows-latest",workflow);self.assertIn("macos-latest",workflow)
 def test_release_compatibility_contracts_remain_present(self):
  for path in ("SpectraScan.py","engine/go/go.mod","docs/ROADMAP-K1-K38.md","docs/investigation-assistant-k31.md","docs/remediation-workspace-k32.md","docs/collaboration-k33.md","docs/ui-advanced-k34.md","docs/performance-optimization-k35.md"):self.assertTrue((ROOT/path).is_file(),path)
if __name__=="__main__":unittest.main()
