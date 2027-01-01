"""K37 release-readiness checker regression tests."""
import unittest
from unittest.mock import patch
from scripts.release_readiness import SEMVER, _project_version, check_release_readiness, ROOT
class ReleaseReadinessK37Tests(unittest.TestCase):
 def test_semver_parser_and_metadata_reader(self):
  self.assertTrue(SEMVER.fullmatch("3.0.0"));self.assertTrue(SEMVER.fullmatch("3.0.0-rc.1"))
  self.assertFalse(SEMVER.fullmatch("03.0.0"));self.assertFalse(SEMVER.fullmatch("3.0"))
  self.assertEqual(_project_version('[project]\nname="spectrascan"\nversion = "3.0.0"\n\n[tool.uv]\npackage=false'),"3.0.0")
 def test_current_repository_has_complete_release_preparation_inputs(self):
  report=check_release_readiness(ROOT);failed=[item for item in report["checks"] if not item["ok"]]
  self.assertTrue(report["ready"],failed);self.assertEqual(report["version"],"3.0.0")
 def test_stable_messaging_is_valid_on_feature_branches(self):
  with patch("scripts.release_readiness._git_branch",return_value="feat/ui-01-ui-05-workbench-foundation"):
   report=check_release_readiness(ROOT)
  matching=[item for item in report["checks"] if item["name"]=="stable release messaging"]
  self.assertEqual(len(matching),1);self.assertTrue(matching[0]["ok"],matching[0])

 def test_candidate_workflow_is_non_publishing_and_tag_release_is_separate(self):
  candidate=(ROOT/".github"/"workflows"/"release-candidate.yml").read_text(encoding="utf-8")
  official=(ROOT/".github"/"workflows"/"release.yml").read_text(encoding="utf-8")
  self.assertIn("workflow_dispatch",candidate);self.assertIn("feat/network-intelligence-3.0.0",candidate)
  self.assertNotIn("createRelease",candidate);self.assertNotIn("gh release",candidate);self.assertNotIn("contents: write",candidate)
  self.assertIn('tags: ["v*"]',official)
  self.assertIn('branches: ["release/v3.0.0"]',official)
  self.assertIn("if: startsWith(github.ref, 'refs/tags/v')",official)
if __name__=="__main__":unittest.main()
