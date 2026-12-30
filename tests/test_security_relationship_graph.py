"""K29 evidence-qualified security relationship graph tests."""
import unittest
from modules.topology.models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from modules.topology.security_relationships import build_security_relationship_graph
from modules.topology.viewer import render_topology_html

class SecurityRelationshipGraphTests(unittest.TestCase):
    def setUp(self):
        ev=ObservationEvidence("k29-fixture","explicit report reference","2026-12-30T09:00:00Z",{"fixture":True})
        self.host=stable_entity_id("host","192.0.2.60")
        self.service=stable_entity_id("service","192.0.2.60:443/tcp")
        self.peer=stable_entity_id("host","192.0.2.61")
        self.graph=NetworkGraph("k29-snapshot",(
            NetworkNode(self.host,"host","api-host","observed",.95,"192.0.2.60",(ev,),{"address":"192.0.2.60","user_id":"directory:alice"}),
            NetworkNode(self.service,"service","HTTPS","observed",.99,"192.0.2.60:tcp:443",(ev,),{"address":"192.0.2.60","port":443,"protocol":"tcp"}),
            NetworkNode(self.peer,"host","api-peer","observed",.9,"192.0.2.61",(ev,),{"address":"192.0.2.61","domain":"stale.example"}),
        ),(
            NetworkEdge(stable_entity_id("link","k29-host-service"),self.host,self.service,"provides_service","observed",.98,(ev,)),
        ),{"captured_at":"2026-12-30T09:00:00Z"})
        self.report={
          "assets":[],
          "relationships":[{"source":self.host,"target":self.service,"relationship":"security_service_reference","classification":"observed","evidence":[ev.to_dict()]}],
          "findings":[
            {"id":"finding:api-risk","title":"API security lead","classification":"heuristic_lead","confidence":.7,"asset_ids":[self.host],"evidence":[{"source":"scanner","method":"finding reference"}]},
            {"id":"finding:unlinked","title":"Unlinked finding","classification":"heuristic_lead","asset_ids":["192.0.2.60"],"evidence":[{"source":"scanner","method":"unlinked"}]}
          ],
          "vulnerability_exposures":[
            {"id":"vulnerability:lead-1","cve":"CVE-2026-12345","classification":"suspected_version_correlation","confidence":.65,"asset_ids":[self.service],"evidence":[{"source":"validation","method":"endpoint correlation"}]},
            {"id":"vulnerability:feed-only","cve":"CVE-2026-99999","classification":"unverified_intelligence","asset_ids":[],"evidence":[{"source":"feed","method":"unmatched record"}]}
          ],
          "threat_report":{
            "findings":[{"id":"threat:peer-finding","title":"Telemetry lead","classification":"heuristic_lead","entities":[self.peer],"evidence":[{"source":"telemetry","method":"explicit entity reference"}]}],
            "indicator_matches":[
              {"indicator":{"indicator_type":"ip","value":"192.0.2.60","source":"feed","confidence":.9},"entity_id":self.host,"match_type":"exact_normalized_value","classification":"confirmed_indicator_match","freshness":"current","confidence":.9,"evidence":[{"source":"feed","method":"exact match"}]},
              {"indicator":{"indicator_type":"ip","value":"192.0.2.250","source":"feed","confidence":.8},"entity_id":self.host,"match_type":"exact_normalized_value","classification":"confirmed_indicator_match","freshness":"current","confidence":.8,"evidence":[{"source":"feed","method":"claimed match"}]},
              {"indicator":{"indicator_type":"domain","value":"stale.example","source":"feed","confidence":.8},"entity_id":self.peer,"match_type":"exact_normalized_value","classification":"stale_indicator_match","freshness":"stale","confidence":.4,"evidence":[{"source":"feed","method":"historical match"}]}
            ]
          }
        }

    def test_only_explicit_references_and_verified_indicator_values_create_edges(self):
        result=build_security_relationship_graph(self.graph,security_intelligence=self.report,identity_records=[{
          "id":"directory:alice","label":"Alice","asset_ids":[self.host],
          "evidence":[{"source":"directory","method":"explicit asset_ids reference"}]
        }])
        nodes={node["id"]:node for node in result["nodes"]}
        pairs={(edge["source"],edge["relationship"],edge["target"]):edge for edge in result["edges"]}
        self.assertIn((self.host,"provides_service",self.service),pairs)
        identity_id=stable_entity_id("identity","user_id:directory:alice")
        self.assertIn((self.host,"associated_with_identity",identity_id),pairs)
        self.assertEqual(sum(node["record_type"]=="identity" for node in nodes.values()),1)
        self.assertIn((self.host,"has_security_finding",stable_entity_id("security_finding","finding:api-risk")),pairs)
        self.assertIn((self.service,"has_vulnerability_lead",stable_entity_id("security_vulnerability","vulnerability:lead-1")),pairs)
        self.assertIn((self.peer,"has_threat_finding",stable_entity_id("threat_finding","threat:peer-finding")),pairs)
        current=stable_entity_id("threat_indicator","ip:192.0.2.60")
        self.assertIn((self.host,"matched_threat_indicator",current),pairs)
        stale=stable_entity_id("threat_indicator","domain:stale.example")
        self.assertEqual(pairs[(self.peer,"matched_threat_indicator",stale)]["classification"],"inferred")
        false=stable_entity_id("threat_indicator","ip:192.0.2.250")
        self.assertNotIn(false,{edge["target"] for edge in result["edges"]})
        false_node=nodes[false]
        self.assertEqual(false_node["classification"],"inferred")
        self.assertFalse(false_node["attributes"]["exact_topology_value_verified"])
        unlinked=stable_entity_id("security_vulnerability","vulnerability:feed-only")
        self.assertIn(unlinked,nodes)
        self.assertNotIn(unlinked,{edge["target"] for edge in result["edges"]})
        self.assertGreater(result["summary"]["unresolved_references"].get("indicator_value_mismatches",0),0)
        self.assertGreater(result["summary"]["unresolved_references"].get("asset_ids",0),0)
        self.assertEqual(result["summary"]["unsupported_edges_created"],0)
        self.assertTrue(all(edge["evidence"] for edge in result["edges"]))

    def test_reported_indicator_match_is_rechecked_against_topology(self):
        report={"threat_report":{"indicator_matches":[{
          "indicator":{"indicator_type":"ip","value":"192.0.2.61","source":"feed"},
          "entity_id":self.host,"match_type":"exact_normalized_value",
          "classification":"confirmed_indicator_match","freshness":"current",
          "evidence":[{"source":"feed","method":"claimed match"}]
        }]}}
        result=build_security_relationship_graph(self.graph,security_intelligence=report)
        self.assertFalse(any(edge["relationship"]=="matched_threat_indicator" for edge in result["edges"]))
        self.assertGreater(result["summary"]["unresolved_references"].get("indicator_value_mismatches",0),0)

    def test_graph_limits_fail_closed(self):
        with self.assertRaisesRegex(ValueError,"node limit"):
            build_security_relationship_graph(self.graph,max_nodes=2)
        with self.assertRaisesRegex(ValueError,"edge limit"):
            build_security_relationship_graph(self.graph,max_edges=1)

    def test_viewer_embeds_security_relationship_graph(self):
        html=render_topology_html({"topology":self.graph.to_dict(),"security_intelligence":self.report})
        self.assertIn("spectrascan-security-relationship-graph",html)
        self.assertIn("matched_threat_indicator",html)
        self.assertIn("securityGraphPane",html)

if __name__=="__main__":
    unittest.main()
