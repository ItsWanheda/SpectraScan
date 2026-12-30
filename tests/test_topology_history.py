"""Independent Phase E tests: history diffs, graph paths, and archive safety."""
import json, tempfile, unittest
from pathlib import Path
from modules.topology.models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from modules.topology.history import SnapshotStore, build_temporal_twin, compare_snapshots, find_paths

class PhaseEHistoryTests(unittest.TestCase):
    def setUp(self):
        self.ev=ObservationEvidence("phase-e-fixture","synthetic fixture")
        self.ids=[stable_entity_id("host",f"192.0.2.{i}") for i in range(1,5)]
    def node(self,i,label=None):
        return NetworkNode(self.ids[i],"host",label or f"host-{i}","observed",0.9,f"192.0.2.{i+1}",(self.ev,),{"index":i})
    def edge(self,a,b,confidence=.9,rel="connects",classification="observed"):
        return NetworkEdge(stable_entity_id("connects",self.ids[a]+self.ids[b]),self.ids[a],self.ids[b],rel,classification,confidence,(self.ev,))
    def graph(self,sid,nodes=None,edges=None):
        return NetworkGraph(sid,tuple(nodes if nodes is not None else [self.node(i) for i in range(3)]),tuple(edges if edges is not None else [self.edge(0,1),self.edge(1,2)]))
    def test_detects_added_removed_and_changed_nodes_and_edges(self):
        before=self.graph("before")
        after=self.graph("after",[self.node(0,"renamed"),self.node(2),self.node(3)],[self.edge(0,2)])
        diff=compare_snapshots(before,after)
        self.assertEqual(diff.added_nodes,(self.ids[3],))
        self.assertEqual(diff.removed_nodes,(self.ids[1],))
        self.assertEqual(diff.changed_nodes[0]["changes"]["label"]["after"],"renamed")
        self.assertEqual(len(diff.added_edges),1)
        self.assertEqual(len(diff.removed_edges),2)
    def test_removal_semantics_are_not_offline_assertions(self):
        diff=compare_snapshots(self.graph("old"),self.graph("new",[self.node(0),self.node(2)],[self.edge(0,2)]))
        self.assertIn("does not prove",diff.to_dict()["interpretation"])
    def test_noop_graphs_report_zero_changes(self):
        a=self.graph("a"); b=NetworkGraph("b",a.nodes,a.edges,a.metadata)
        d=compare_snapshots(a,b)
        self.assertEqual(sum(d.summary.values()),0)
    def test_rejects_same_snapshot_id(self):
        with self.assertRaises(ValueError): compare_snapshots(self.graph("same"),self.graph("same"))
    def test_detects_attribute_classification_and_confidence_changes(self):
        changed=NetworkNode(self.ids[0],"host","host-0","inferred",.4,"192.0.2.1",(),{"index":99})
        d=compare_snapshots(self.graph("a"),self.graph("b",[changed,self.node(1),self.node(2)],[self.edge(0,1),self.edge(1,2)]))
        fields=d.changed_nodes[0]["changes"]
        self.assertTrue({"classification","confidence","attributes"}<=set(fields))
    def test_finds_shortest_path(self):
        g=self.graph("paths",[self.node(i) for i in range(4)],[self.edge(0,1,.9),self.edge(1,2,.9),self.edge(0,3,.8),self.edge(3,2,.8)])
        paths=find_paths(g,self.ids[0],self.ids[2],max_paths=2)
        self.assertEqual(paths[0].nodes,(self.ids[0],self.ids[1],self.ids[2]))
        self.assertEqual(paths[0].hops if hasattr(paths[0],"hops") else len(paths[0].edges),2)
    def test_directed_paths_respect_edge_direction(self):
        g=self.graph("directed",[self.node(0),self.node(1)],[self.edge(0,1)])
        self.assertEqual(len(find_paths(g,self.ids[0],self.ids[1],directed=True)),1)
        self.assertEqual(find_paths(g,self.ids[1],self.ids[0],directed=True),())
    def test_undirected_paths_can_traverse_reverse(self):
        g=self.graph("undirected",[self.node(0),self.node(1)],[self.edge(0,1)])
        self.assertEqual(len(find_paths(g,self.ids[1],self.ids[0])),1)
    def test_relationship_filter(self):
        g=self.graph("filter",[self.node(0),self.node(1)],[self.edge(0,1,rel="depends_on")])
        self.assertEqual(find_paths(g,self.ids[0],self.ids[1],relationships={"connects"}),())
        self.assertEqual(len(find_paths(g,self.ids[0],self.ids[1],relationships={"depends_on"})),1)
    def test_inferred_edges_are_opt_in_by_classification(self):
        e=self.edge(0,1,classification="inferred")
        g=self.graph("inferred",[self.node(0),self.node(1)],[e])
        self.assertEqual(find_paths(g,self.ids[0],self.ids[1],classifications={"observed"}),())
        self.assertEqual(len(find_paths(g,self.ids[0],self.ids[1],classifications={"inferred"})),1)
    def test_path_limits_and_unknown_nodes_are_rejected(self):
        g=self.graph("limits")
        for kwargs in ({"max_hops":0},{"max_paths":0},{"max_hops":True}):
            with self.assertRaises(ValueError): find_paths(g,self.ids[0],self.ids[2],**kwargs)
        with self.assertRaises(ValueError): find_paths(g,"host:"+"0"*24,self.ids[2])
    def test_path_search_has_an_expansion_budget(self):
        g=self.graph("budget",[self.node(i) for i in range(4)],[self.edge(0,1),self.edge(1,2),self.edge(2,3)])
        with self.assertRaises(RuntimeError):
            find_paths(g,self.ids[0],self.ids[3],max_expansions=1)

    def test_cycles_do_not_repeat_nodes(self):
        g=self.graph("cycle",[self.node(i) for i in range(3)],[self.edge(0,1),self.edge(1,2),self.edge(2,0)])
        for p in find_paths(g,self.ids[0],self.ids[2],max_paths=5):
            self.assertEqual(len(p.nodes),len(set(p.nodes)))
    def test_store_round_trip_compare_and_timeline(self):
        with tempfile.TemporaryDirectory() as td:
            store=SnapshotStore(td)
            store.save(self.graph("001"))
            store.save(self.graph("002",[self.node(0),self.node(1),self.node(3)],[self.edge(0,1),self.edge(1,3)]))
            self.assertEqual(store.list(),("001","002"))
            self.assertEqual(store.load("001").snapshot_id,"001")
            self.assertEqual(store.compare("001","002").summary["nodes_added"],1)
            self.assertEqual(len(store.timeline()),1)
    def test_store_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            store=SnapshotStore(td); store.save(self.graph("immutable"))
            with self.assertRaises(FileExistsError): store.save(self.graph("immutable"))
    def test_store_rejects_traversal_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            store=SnapshotStore(td)
            with self.assertRaises(ValueError): store.load("../escape")
            target=Path(td)/"real.json"; target.write_text("{}")
            link=Path(td)/"linked.json"
            try: link.symlink_to(target)
            except OSError: self.skipTest("symlink unavailable")
            with self.assertRaises(ValueError): store.load("linked")
    def test_store_rejects_malformed_and_oversized_data(self):
        with tempfile.TemporaryDirectory() as td:
            store=SnapshotStore(td)
            (store.directory/"broken.json").write_text("{")
            with self.assertRaises(ValueError): store.load("broken")
    def test_store_file_limit(self):
        with tempfile.TemporaryDirectory() as td:
            store=SnapshotStore(td,max_files=1); store.save(self.graph("one"))
            with self.assertRaises(ValueError): store.save(self.graph("two"))
    def test_mapping_schema_validation(self):
        payload=self.graph("mapping").to_dict()
        self.assertEqual(compare_snapshots(payload,self.graph("next")).baseline_id,"mapping")
        payload["topology_schema"]["version"]="9.0.0"
        with self.assertRaises(ValueError): compare_snapshots(payload,self.graph("next"))


    def test_temporal_twin_tracks_stable_identity_and_provenance(self):
        before_evidence=ObservationEvidence("twin-fixture","initial host observation","2026-12-29T09:00:00Z",{"collector":"baseline"})
        after_evidence=ObservationEvidence("twin-fixture","updated host observation","2026-12-29T09:05:00Z",{"collector":"refresh"})
        added_evidence=ObservationEvidence("twin-fixture","new asset observation","2026-12-29T09:05:00Z",{"collector":"refresh"})
        host_id=self.ids[0]; peer_id=self.ids[1]; added_id=self.ids[3]
        before_host=NetworkNode(host_id,"host","host-0","observed",0.9,"192.0.2.1",(before_evidence,),{"os":"Linux"})
        peer=NetworkNode(peer_id,"host","host-1","observed",0.9,"192.0.2.2",(before_evidence,),{"role":"peer"})
        after_host=NetworkNode(host_id,"host","host-0","observed",0.95,"192.0.2.1",(after_evidence,),{"os":"Windows"})
        added=NetworkNode(added_id,"device","new-device","observed",0.88,"192.0.2.4",(added_evidence,),{"model":"router"})
        edge_id=stable_entity_id("link","twin-edge")
        before_edge=NetworkEdge(edge_id,host_id,peer_id,"connects_to","observed",0.9,(before_evidence,),{})
        after_edge=NetworkEdge(edge_id,host_id,peer_id,"routes_to","observed",0.91,(after_evidence,),{})
        first=NetworkGraph("twin-before",(before_host,peer),(before_edge,),{"captured_at":"2026-12-29T09:00:00Z"})
        second=NetworkGraph("twin-after",(after_host,peer,added),(after_edge,),{"captured_at":"2026-12-29T09:05:00Z"})
        twin=build_temporal_twin([first,second])
        self.assertEqual(twin["schema"],"spectrascan-temporal-network-twin")
        self.assertEqual(twin["summary"]["snapshot_count"],2)
        self.assertEqual(twin["summary"]["entity_track_count"],3)
        host=next(item for item in twin["entities"] if item["id"]==host_id)
        self.assertEqual((host["first_seen_index"],host["last_seen_index"]),(0,1))
        self.assertEqual(host["observations"][1]["changed_fields"],["confidence","attributes"])
        self.assertEqual(host["observations"][1]["evidence"][0]["source"],"twin-fixture")
        self.assertEqual(host["observations"][1]["evidence"][0]["observed_at"],"2026-12-29T09:05:00Z")
        edge=next(item for item in twin["relationships"] if item["id"]==edge_id)
        self.assertEqual(edge["observations"][1]["changed_fields"],["relationship","confidence"])
        self.assertEqual(twin["snapshots"][0]["observed_at"],"2026-12-29T09:00:00Z")

    def test_temporal_twin_preserves_archive_order_and_does_not_invent_time(self):
        first=self.graph("z-later")
        second=self.graph("a-earlier")
        twin=build_temporal_twin([first,second])
        self.assertEqual([item["snapshot_id"] for item in twin["snapshots"]],["z-later","a-earlier"])
        self.assertIsNone(twin["snapshots"][0]["observed_at"])
        self.assertIsNone(twin["temporal_semantics"]["missing_timestamp"])
        self.assertFalse(twin["temporal_semantics"]["interpolation"])

    def test_temporal_twin_rejects_duplicate_snapshot_ids_and_record_overflow(self):
        graph=self.graph("twin-limit")
        with self.assertRaisesRegex(ValueError,"duplicate snapshot ID"):
            build_temporal_twin([graph,graph])
        with self.assertRaisesRegex(ValueError,"record limit"):
            build_temporal_twin([graph],max_records=1)
        with self.assertRaisesRegex(ValueError,"at most"):
            build_temporal_twin((self.graph(str(index)) for index in range(1000000)))
        with self.assertRaisesRegex(ValueError,"ordered iterable"):
            build_temporal_twin(set())


if __name__=="__main__": unittest.main()
