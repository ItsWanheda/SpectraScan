import tempfile,unittest
from pathlib import Path
from modules.topology import *
def ev():return (ObservationEvidence("phase-i","fixture"),)
def node(k,l,**a):return NetworkNode(stable_entity_id(k,l),k,l,evidence=ev(),attributes=a)
def graph(s,extra=False,edge=True):
 a=node("host","10.0.0.10",ip="10.0.0.10",critical=True);b=node("service","HTTPS",port=443,externally_exposed=True)
 ns=(a,b)+((node("device","10.0.0.20",ip="10.0.0.20"),) if extra else ())
 es=(NetworkEdge(stable_entity_id("edge","a-b"),a.id,b.id,"communicates",evidence=ev(),attributes={"port":443}),) if edge else ()
 return NetworkGraph(s,ns,es)
class PhaseITests(unittest.TestCase):
 def test_monitor_new_asset_and_unexpected_relationship(self):
  old=graph("old",False,False);new=graph("new",True,True)
  r=monitor_topology(old,new,expected_relationships=[("x","y","communicates")])
  self.assertIn("asset_discovered",{x.code for x in r.events})
  self.assertIn("unexpected_relationship",{x.code for x in r.events})
 def test_absence_not_proof(self):
  r=monitor_topology(graph("old"),graph("new",edge=False))
  self.assertIn("does not prove",next(x for x in r.events if x.code=="relationship_not_observed").details["interpretation"])
 def test_posture_coverage(self):
  r=assess_posture(graph("p"),control_results={"fw":True,"ids":None})
  self.assertEqual(r.control_coverage["verified"],1);self.assertLess(r.score,100)
 def test_threat_snapshot_binding(self):
  with self.assertRaises(ValueError):assess_posture(graph("p"),threat_report=ThreatReport("wrong",(),(),{},{},(),(),{}))
 def test_compliance_pass_fail_na(self):
  g=graph("c");p=[SecurityPolicy("tls","TLS","TLS required",{"kind":"service","attribute":"tls"},"Enable TLS","high",True),SecurityPolicy("gw","Gateway","Gateway hardened",{"kind":"gateway","attribute":"hardened"},"Harden gateway","medium",True)]
  r=evaluate_compliance(g,p);self.assertEqual((r.passed,r.failed,r.not_applicable),(0,1,1))
 def test_configuration_drift_is_reported(self):
  old=graph("old");changed=NetworkGraph("new",tuple(NetworkNode(x.id,x.kind,x.label,x.classification,x.confidence,x.identity,x.evidence,{**dict(x.attributes),"encryption_enabled":False}) if x.kind=="service" else x for x in old.nodes),old.edges)
  r=evaluate_compliance(changed,[],baseline=old);self.assertEqual(r.failed,1);self.assertEqual(r.findings[0].code,"configuration_drift")
 def test_cis_inspired_policy_pack(self):
  self.assertGreaterEqual(len(cis_inspired_network_policies()),5)
 def test_compliance_remediation_state(self):
  g=graph("c");p=SecurityPolicy("tls","TLS","TLS required",{"kind":"service","attribute":"tls"},"Enable TLS","high",True)
  service=next(n for n in g.nodes if n.kind=="service");r=evaluate_compliance(g,[p],remediation_status={p.id+":"+service.id:"in_progress"});self.assertEqual(r.findings[0].status,"in_progress")
 def test_attack_surface_new_assets(self):
  r=inventory_attack_surface(graph("new",True),previous=graph("old"))
  self.assertTrue(r.new_asset_ids);self.assertGreaterEqual(r.external_count,1)
 def test_control_regression(self):
  old=graph("old",edge=False);new=graph("new",edge=True);host=next(n for n in new.nodes if n.kind=="host");service=next(n for n in new.nodes if n.kind=="service");c={"id":"seg","type":"relationship_absent","source":host.id,"target":service.id,"expected":False}
  before=verify_security_controls(old,[c]);after=verify_security_controls(new,[c],previous=before)
  self.assertEqual(after.failed,1);self.assertTrue(after.controls[0].regression)
 def test_unknown_control(self):
  r=verify_security_controls(graph("u"),[{"id":"x","type":"attribute_equals","asset_id":"missing","attribute":"a","expected":True}]);self.assertEqual(r.unknown,1)
 def test_workbench_no_overwrite(self):
  r=build_security_operations_report(graph("w"),control_definitions=[{"id":"c","type":"external_exposure_absent","asset_id":next(n for n in graph("w").nodes if n.kind=="service").id,"expected":True}])
  with tempfile.TemporaryDirectory() as d:
   p=export_security_operations_report(r,Path(d)/"ops.html");self.assertIn("Security Operations",p.read_text())
   with self.assertRaises(FileExistsError):export_security_operations_report(r,p)
 def test_json(self):self.assertIn("security-operations",build_security_operations_report(graph("j")).to_json())
if __name__=="__main__":unittest.main()
