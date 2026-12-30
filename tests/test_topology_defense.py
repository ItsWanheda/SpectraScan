import tempfile,unittest
from pathlib import Path
from modules.topology import *
def ev():return (ObservationEvidence("fixture","phase-h"),)
def node(k,l,**a):return NetworkNode(stable_entity_id(k,l),k,l,evidence=ev(),attributes=a)
def graph(s,extra=False):
 a=node("host","client",critical=True);b=node("device","database",sensitive=True)
 edge=NetworkEdge(stable_entity_id("edge","ab"),a.id,b.id,"connects",evidence=ev())
 ns=(a,b)+((node("service","new-service",port=8080),) if extra else ())
 return NetworkGraph(s,ns,(edge,)),a,b,edge
def threat(g,b):
 f=ThreatFinding(stable_entity_id("threat","f"),"potentially_compromised_infrastructure","critical","Potential compromise","Investigate",(b.id,),({"source":"test"},),.9,91,"heuristic_lead",("correlated",))
 return ThreatReport(g.snapshot_id,(f,),(),{},{"x":1},(),(),{})
class PhaseHTests(unittest.TestCase):
 def test_response_requires_approval_and_never_executes(self):
  g,a,b,e=graph("s");p=plan_response(threat(g,b),mode="approval_required")
  self.assertTrue(p.recommendations[0].approval_required);self.assertTrue(p.recommendations[0].authorization_required);self.assertEqual(p.recommendations[0].action,"isolate_asset");self.assertEqual(p.to_dict()["execution"],"planning_only")
  with self.assertRaises(ValueError):plan_response(threat(g,b),approval_required=False)
 def test_firewall_permissive_rule(self):
  r=analyze_firewall_rules([FirewallRule("wide","allow")])
  self.assertIn("overly_permissive_rule",{x.code for x in r.findings})
 def test_firewall_shadowing(self):
  r=analyze_firewall_rules([FirewallRule("wide","deny",priority=1),FirewallRule("narrow","allow","10.0.0.0/8","10.1.0.0/16","tcp",443,443,priority=10)])
  self.assertIn("shadowed_rule",{x.code for x in r.findings})
 def test_firewall_validation(self):
  with self.assertRaises(ValueError):FirewallRule("bad","allow",source="bad")
  with self.assertRaises(ValueError):FirewallRule("bad","allow",protocol="tcp",port_start=0,port_end=1)
 def test_containment_dependency_blocks_critical(self):
  g,a,b,e=graph("s");p=plan_containment(g,b.id)
  self.assertIn(a.id,p.dependent_assets);self.assertEqual(p.state,"blocked_pending_review")
 def test_remediation_state_and_recurrence(self):
  g,a,b,e=graph("s");t=create_remediation_tasks(threat(g,b))[0]
  t=update_remediation_task(t,status="in_progress",assignee="analyst",evidence={"retest":True})
  again=create_remediation_tasks(threat(g,b),existing_tasks=[t])[0]
  self.assertEqual(again.status,"in_progress");self.assertEqual(again.recurrence_count,2);self.assertEqual(len(again.evidence),1)
 def test_defensive_validation_reports_removed_edge(self):
  old,a,b,e=graph("old");new=NetworkGraph("new",old.nodes,())
  r=validate_defense(old,new,suspicious_edges=[e.id])
  self.assertEqual(len(r.removed_paths),1);self.assertFalse(r.remaining_paths)
 def test_new_service_exposure(self):
  old,a,b,e=graph("old");new,_,_,_=graph("new",True)
  self.assertTrue(validate_defense(old,new).new_exposures)
 def test_workbench_no_overwrite(self):
  g,a,b,e=graph("s");r=build_defense_report(threat(g,b),g)
  with tempfile.TemporaryDirectory() as d:
   p=export_defense_workbench(r,Path(d)/"report.html");self.assertIn("Network Defense",p.read_text())
   with self.assertRaises(FileExistsError):export_defense_workbench(r,p)
 def test_json(self):
  g,a,b,e=graph("s");self.assertIn("spectrascan-defense-workbench",build_defense_report(threat(g,b),g).to_json())
if __name__=="__main__":unittest.main()
