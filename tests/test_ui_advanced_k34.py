"""K34 saved-view, accessibility and keyboard workflow contracts."""
import unittest
from pathlib import Path
from modules.topology.frontend.build import read_frontend_manifest
ROOT=Path(__file__).resolve().parents[1];FRONTEND=ROOT/"modules"/"topology"/"frontend"
class UIAdvancedK34Tests(unittest.TestCase):
 def test_manifest_dependencies(self):
  items=read_frontend_manifest()["modules"];pos={x["id"]:i for i,x in enumerate(items)};module=next(x for x in items if x["id"]=="ui-advanced")
  self.assertIn("advanced-filters",module["depends_on"]);self.assertIn("collaboration",module["depends_on"]);self.assertLess(pos["ui-advanced"],pos["interactions"])
 def test_saved_view_schema_and_bounds(self):
  source=(FRONTEND/"ui-advanced.js").read_text(encoding="utf-8")
  for value in ("spectrascan-saved-views","UI_ADVANCED_MAX_VIEWS=50","conditions.length<=20","function uiAdvancedCapture","function uiAdvancedApply","function uiAdvancedValidView"):self.assertIn(value,source)
 def test_view_restoration_and_local_preferences(self):
  source=(FRONTEND/"ui-advanced.js").read_text(encoding="utf-8")
  for value in ("advancedFilterConditions=","advancedFilterLogic=","currentLayout=s.layout","selected_entity_id","data-ui-contrast","data-ui-density","data-ui-focus","data-ui-reduced-motion"):self.assertIn(value,source)
  self.assertIn("localStorage.setItem",source);self.assertNotIn("fetch(",source);self.assertNotIn("XMLHttpRequest",source)
 def test_keyboard_navigation_and_reference(self):
  source=(FRONTEND/"ui-advanced.js").read_text(encoding="utf-8")
  for value in ('event.key==="?"','event.altKey','"7":"ui-advanced","8":"performance"','keyboardReference','prefers-reduced-motion'):self.assertIn(value,source)
 def test_route_registration(self):
  contracts=(FRONTEND/"contracts.js").read_text(encoding="utf-8");panels=(FRONTEND/"panels.js").read_text(encoding="utf-8");inter=(FRONTEND/"interactions.js").read_text(encoding="utf-8")
  self.assertIn('"ui-advanced"',contracts);self.assertIn('["ui-advanced","uiAdvancedPane"]',panels);self.assertIn("initUIAdvanced()",inter)
if __name__=="__main__":unittest.main()
