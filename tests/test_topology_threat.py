import tempfile, unittest
from pathlib import Path
from modules.topology import (CommunicationObservation, NetworkEdge, NetworkGraph, NetworkNode,
 ObservationEvidence, ThreatIndicator, analyze_threats, build_behavioral_baseline,
 correlate_indicators, export_threat_workbench, stable_entity_id)
def ev(): return (ObservationEvidence("independent fixture","test",observed_at="2026-12-29T10:00:00Z"),)
def node(kind,label,**attrs): return NetworkNode(stable_entity_id(kind,label),kind,label,evidence=ev(),attributes=attrs)
def graph(snapshot="current"):
    workstation=node("host","10.0.0.10",ip="10.0.0.10",hostname="ws-10",segment_id="users",criticality_score=.4)
    server=node("device","10.0.1.20",ip="10.0.1.20",hostname="db.internal",segment_id="core",sensitive=True)
    svc=node("service","10.0.1.20:5432",ip="10.0.1.20",port=5432)
    edge=NetworkEdge(stable_entity_id("edge","db-service"),server.id,svc.id,"provides_service",evidence=ev())
    return NetworkGraph(snapshot,(workstation,server,svc),(edge,)),workstation,server,svc
def flow(dst="8.8.8.8",port=443,dns=None):
    return CommunicationObservation("10.0.0.10",dst,"2026-12-29T10:00:00Z",destination_port=port,dns_query=dns,evidence=ev())
class PhaseGTests(unittest.TestCase):
    def test_exact_ip_and_hostname_indicator_matches(self):
        g,_,_,_=graph()
        matches=correlate_indicators(g,[ThreatIndicator("ip","10.0.0.10","feed",.95),ThreatIndicator("hostname","DB.INTERNAL.","analyst",.7)],now="2026-12-29T12:00:00Z")
        self.assertEqual(len(matches),2); self.assertTrue(all(x["classification"]=="confirmed_indicator_match" for x in matches))
    def test_expired_indicator_downgraded(self):
        g,*_=graph(); item=ThreatIndicator("ip","10.0.0.10","feed",.9,expires_at="2026-01-01T00:00:00Z")
        match,=correlate_indicators(g,[item],now="2026-12-29T12:00:00Z")
        self.assertEqual(match["classification"],"stale_indicator_match"); self.assertEqual(match["confidence"],.45)
    def test_indicator_normalization_and_hash_validation(self):
        self.assertEqual(ThreatIndicator("domain","Example.COM.","feed").value,"example.com")
        with self.assertRaises(ValueError): ThreatIndicator("sha256","deadbeef","feed")
    def test_baseline_records_peer_service_and_dns(self):
        baseline=build_behavioral_baseline([flow("10.0.0.20",443,"api.internal")])
        self.assertIn(["10.0.0.10","10.0.0.20"],baseline["known_peers"])
        self.assertIn(["10.0.0.10","api.internal"],baseline["known_dns"])
    def test_novel_peer_service_dns_and_external_leads(self):
        g,*_=graph(); baseline=build_behavioral_baseline([flow("10.0.0.20",80,"known.internal")])
        report=analyze_threats(g,observations=[flow("8.8.8.8",8443,"new.example")],baseline=baseline,now="2026-12-29T12:00:00Z")
        codes={x.code for x in report.findings}
        self.assertTrue({"new_communication_peer","new_service_communication","new_dns_relationship","external_communication"}<=codes)
        self.assertTrue(all(x.classification=="heuristic_lead" for x in report.findings))
    def test_cross_segment_communication(self):
        g,*_=graph(); report=analyze_threats(g,observations=[flow("10.0.1.20",5432)])
        self.assertIn("cross_segment_communication",{x.code for x in report.findings})
    def test_new_service_exposure_uses_historical_graph(self):
        current,_,_,svc=graph("current"); previous,_,_,_=graph("previous")
        previous=NetworkGraph("previous",tuple(n for n in previous.nodes if n.id!=svc.id),())
        report=analyze_threats(current,previous_graph=previous)
        self.assertIn("new_service_exposure",{x.code for x in report.findings})
    def test_sensitive_asset_gets_higher_priority(self):
        g,_,_,_=graph()
        low=analyze_threats(g,indicators=[ThreatIndicator("ip","10.0.0.10","feed",.8)])
        high=analyze_threats(g,indicators=[ThreatIndicator("ip","10.0.1.20","feed",.8)])
        self.assertGreater(high.findings[0].risk_score,low.findings[0].risk_score)
    def test_phase_c_and_f_context_retains_provenance(self):
        g,_,server,_=graph()
        c={"findings":[{"code":"exposed","entities":[server.id],"confidence":.8}]}
        f={"risks":[{"code":"management","entities":[server.id],"confidence":.7}],"attack_paths":[{"nodes":[server.id],"edges":[],"confidence":.8,"classification":"inferred"}]}
        report=analyze_threats(g,intelligence=c,investigation=f)
        correlated=[x for x in report.findings if x.code=="correlated_prior_phase_finding"]
        self.assertEqual(len(correlated),1); self.assertEqual({e["source"] for e in correlated[0].evidence},{"phase_c_intelligence","phase_f_investigation"})
        self.assertIn("correlated_attack_path",{x.code for x in report.findings})
    def test_scores_bounded_and_sorted(self):
        g,*_=graph(); report=analyze_threats(g,indicators=[ThreatIndicator("ip","10.0.1.20","feed",.99)])
        self.assertTrue(all(0<=x.risk_score<=100 for x in report.findings))
        self.assertEqual(report.findings,tuple(sorted(report.findings,key=lambda x:(-x.risk_score,x.code,x.id))))
    def test_html_json_export_and_no_overwrite(self):
        g,*_=graph(); report=analyze_threats(g,indicators=[ThreatIndicator("ip","10.0.1.20","feed",.9)])
        self.assertIn("indicator_matches",report.to_json()); self.assertIn("Threat Intelligence",report.to_html())
        with tempfile.TemporaryDirectory() as d:
            path=export_threat_workbench(report,str(Path(d)/"threat.html")); self.assertTrue(path.is_file())
            with self.assertRaises(FileExistsError): export_threat_workbench(report,str(path))
    def test_invalid_inputs_fail_closed(self):
        with self.assertRaises(ValueError): CommunicationObservation("bad","8.8.8.8","2026-12-29T10:00:00Z")
        with self.assertRaises(ValueError): ThreatIndicator("ip","999.1.1.1","feed")
        with self.assertRaises(ValueError): build_behavioral_baseline([flow()],0)
    def test_baseline_built_from_same_rows_has_no_novelty(self):
        g,*_=graph(); rows=[flow("10.0.1.20",5432,"db.internal")]
        report=analyze_threats(g,observations=rows,baseline=build_behavioral_baseline(rows))
        self.assertNotIn("new_communication_peer",{x.code for x in report.findings})
        self.assertNotIn("new_service_communication",{x.code for x in report.findings})

    def test_host_activity_surge_compares_current_behaviour_to_baseline(self):
        g,*_=graph()
        baseline=build_behavioral_baseline([flow("10.0.1.20",5432)])
        current=[flow("10.0.1.20",5432) for _ in range(6)]
        report=analyze_threats(g,observations=current,baseline=baseline)
        self.assertIn("host_activity_surge",{x.code for x in report.findings})

    def test_multi_signal_correlation_creates_compromise_lead_not_verdict(self):
        g,*_=graph()
        baseline=build_behavioral_baseline([flow("10.0.0.20",443)])
        report=analyze_threats(g,indicators=[ThreatIndicator("ip","10.0.0.10","analyst-feed",.9)],
                               observations=[flow("8.8.8.8",8443)],baseline=baseline)
        finding=next(x for x in report.findings if x.code=="potentially_compromised_infrastructure")
        self.assertEqual(finding.classification,"heuristic_lead")
        self.assertTrue(any("does not confirm compromise" in x for x in finding.reasons))

if __name__=="__main__": unittest.main()
