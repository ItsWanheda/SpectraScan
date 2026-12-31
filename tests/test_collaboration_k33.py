"""K33 collaboration workspace contracts and trust boundaries."""
import unittest
from pathlib import Path
from modules.topology.frontend.build import read_frontend_manifest
ROOT=Path(__file__).resolve().parents[1]
FRONTEND=ROOT/"modules"/"topology"/"frontend"
class CollaborationK33Tests(unittest.TestCase):
 def test_manifest_order_and_dependency(self):
  items=read_frontend_manifest()["modules"];ids=[x["id"] for x in items];pos={x:i for i,x in enumerate(ids)}
  module=next(x for x in items if x["id"]=="collaboration")
  self.assertIn("investigation-workspace",module["depends_on"]);self.assertIn("remediation-workspace",module["depends_on"]);self.assertLess(pos["collaboration"],pos["interactions"])
 def test_room_limits_roles_and_validation(self):
  source=(FRONTEND/"collaboration.js").read_text(encoding="utf-8")
  for value in ("spectrascan-collaboration","COLLAB_MAX_COMMENTS=500","COLLAB_MAX_AUDIT=2000","COLLAB_MAX_MEMBERS=50","COLLAB_MAX_PACKAGE=2*1024*1024","function collaborationValidRoom","owner","editor","reviewer","viewer"):self.assertIn(value,source)
 def test_comments_replies_and_audit_are_present(self):
  source=(FRONTEND/"collaboration.js").read_text(encoding="utf-8")
  for value in ("function collaborationAddComment","reply_to","comment_added","reply_added","function collaborationAudit","Activity audit"):self.assertIn(value,source)
 def test_presence_is_same_origin_only_and_bounded(self):
  source=(FRONTEND/"collaboration.js").read_text(encoding="utf-8")
  self.assertIn("new BroadcastChannel",source);self.assertIn("COLLAB_PRESENCE_TTL=15000",source);self.assertIn("setInterval(heartbeat,5000)",source)
  self.assertIn("same origin/browser profile",source);self.assertNotIn("WebSocket",source);self.assertNotIn("fetch(",source);self.assertNotIn("XMLHttpRequest",source)
 def test_trust_boundaries_and_safe_dom(self):
  source=(FRONTEND/"collaboration.js").read_text(encoding="utf-8");doc=(ROOT/"docs"/"collaboration-k33.md").read_text(encoding="utf-8")
  self.assertIn("identity unverified",source);self.assertIn("not authenticated",doc);self.assertNotIn("innerHTML",source)
 def test_navigation_and_init(self):
  contracts=(FRONTEND/"contracts.js").read_text(encoding="utf-8");panels=(FRONTEND/"panels.js").read_text(encoding="utf-8");inter=(FRONTEND/"interactions.js").read_text(encoding="utf-8")
  self.assertIn('"collaboration"',contracts);self.assertIn("renderCollaborationWorkspace",panels);self.assertIn("initCollaboration()",inter)
if __name__=="__main__":unittest.main()
