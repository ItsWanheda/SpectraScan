import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from argparse import Namespace
from modules.topology import NetworkGraph,NetworkNode,ObservationEvidence,stable_entity_id
from modules.topology.cli import _ports,_workbench,_archive,_capture,_discover,build_parser

class TopologyCliTests(unittest.TestCase):
    def test_port_parser(self):
        self.assertEqual(_ports("22,80,443,8000-8002"),(22,80,443,8000,8001,8002))
        with self.assertRaises(ValueError): _ports("0")
        with self.assertRaises(ValueError): _ports("1-300")

    def test_discovery_cli_exposes_validated_profiles_and_overrides(self):
        args=build_parser().parse_args(["discover","--scope","192.0.2.0/24","--authorization","approval.json","--profile","quiet","--rate","12"])
        self.assertEqual(args.authorization,"approval.json")
        self.assertEqual(args.profile,"quiet")
        self.assertEqual(args.rate,12.0)
        self.assertIsNone(args.ports)
        self.assertIsNone(args.concurrency)
        self.assertIsNone(args.min_concurrency)
        self.assertIsNone(args.max_targets)
        self.assertIsNone(args.checkpoint)
        self.assertFalse(args.resume)

    def test_discovery_cli_selects_existing_python_engine_by_default_and_supports_go(self):
        python_args = build_parser().parse_args([
            "discover", "--scope", "192.0.2.0/24", "--authorization", "approval.json",
        ])
        go_args = build_parser().parse_args([
            "discover", "--engine", "go", "--scope", "192.0.2.0/24",
            "--authorization", "approval.json",
        ])
        self.assertEqual(python_args.engine, "python")
        self.assertEqual(go_args.engine, "go")

    def test_discover_rejects_existing_output_before_starting_event_server(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authorization = root / "authorization.json"
            authorization.write_text(json.dumps({
                "authorized": True, "authorized_by": "test", "ticket": "CLI-PREFLIGHT-1",
                "expires_at": "2099-01-01T00:00:00Z", "networks": ["192.0.2.0/24"],
            }), encoding="utf-8")
            output = root / "topology.json"
            output.write_text("existing report", encoding="utf-8")
            args = build_parser().parse_args([
                "discover", "--scope", "192.0.2.7/32", "--authorization", str(authorization),
                "-o", str(output),
            ])
            with patch("modules.topology.event_stream.DiscoveryEventServer") as server_factory:
                with self.assertRaises(FileExistsError):
                    _discover(args)
                server_factory.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "existing report")


    def test_discover_does_not_follow_predictable_temporary_symlink(self):
        from modules.topology.discovery import DiscoveryObservation, DiscoveryResult

        class FakeServer:
            def __init__(self, hub, **_kwargs):
                self.hub = hub
            def start(self):
                return "http://127.0.0.1:8765/events"
            def close(self):
                return None

        async def fake_discover(targets, **_kwargs):
            return DiscoveryResult(observations=(DiscoveryObservation(
                "192.0.2.7", "responsive", "tcp-connect", 0.98),))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authorization = root / "authorization.json"
            authorization.write_text(json.dumps({
                "authorized": True, "authorized_by": "test", "ticket": "CLI-SYMLINK-1",
                "expires_at": "2099-01-01T00:00:00Z", "networks": ["192.0.2.0/24"],
            }), encoding="utf-8")
            output = root / "topology.json"
            protected = root / "protected.txt"
            protected.write_text("must remain unchanged", encoding="utf-8")
            temporary_link = output.with_name(output.name + ".tmp")
            try:
                temporary_link.symlink_to(protected)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            args = build_parser().parse_args([
                "discover", "--scope", "192.0.2.7/32", "--authorization", str(authorization),
                "--profile", "quiet", "--ports", "443", "--timeout", "0.05",
                "--concurrency", "1", "--min-concurrency", "1", "--scan-timeout", "5",
                "--rate", "100", "-o", str(output),
            ])
            with (
                patch("modules.topology.event_stream.DiscoveryEventServer", FakeServer),
                patch("modules.topology.discovery.discover_local", return_value=DiscoveryResult()),
                patch("modules.topology.discovery.discover_hosts", fake_discover),
            ):
                self.assertEqual(_discover(args), 0)
            self.assertEqual(protected.read_text(encoding="utf-8"), "must remain unchanged")
            self.assertTrue(output.is_file())
            self.assertTrue(temporary_link.is_symlink())


    def test_discovery_cli_checkpoints_and_resumes_real_runner(self):
        from modules.topology.discovery import DiscoveryObservation, DiscoveryResult
        class FakeServer:
            def __init__(self,hub,**_kwargs): pass
            def start(self): return "http://127.0.0.1:8765/events"
            def close(self): pass
        calls=[]
        async def fake_discover(targets, **_kwargs):
            calls.extend(targets)
            return DiscoveryResult(observations=(DiscoveryObservation(
                "192.0.2.7","responsive","tcp-connect",0.98),))
        with tempfile.TemporaryDirectory() as directory:
            authorization=Path(directory)/"authorization.json"
            authorization.write_text(json.dumps({"authorized":True,"authorized_by":"test","ticket":"TEST-2",
                "expires_at":"2099-01-01T00:00:00Z","networks":["192.0.2.0/24"]}),encoding="utf-8")
            checkpoint=Path(directory)/"discovery.checkpoint.json"
            output=Path(directory)/"topology.json"
            base=["discover","--scope","192.0.2.7/32","--authorization",str(authorization),
                  "--profile","quiet","--ports","9","--timeout","0.05","--concurrency","1",
                  "--min-concurrency","1","--scan-timeout","5","--rate","100",
                  "--checkpoint",str(checkpoint),"-o",str(output)]
            args=build_parser().parse_args(base)
            with (
                patch("modules.topology.event_stream.DiscoveryEventServer", FakeServer),
                patch("modules.topology.discovery.discover_local", return_value=DiscoveryResult()),
                patch("modules.topology.discovery.discover_hosts", fake_discover),
            ):
                self.assertEqual(_discover(args),0)
                self.assertTrue(checkpoint.is_file())
                self.assertEqual(calls,["192.0.2.7"])
                calls.clear()
                resumed=build_parser().parse_args(base+["--resume","--overwrite"])
                self.assertEqual(_discover(resumed),0)
                self.assertEqual(calls,[])
            payload=json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(any(node["kind"]=="host" for node in payload["nodes"]))

    def test_discover_routes_opt_in_go_engine_through_canonical_python_graph(self):
        from modules.topology.discovery import DiscoveryObservation, DiscoveryResult
        from modules.topology.go_engine import GoEngineResult
        evidence = ObservationEvidence("go-cli-test", "authorized TCP connection",
                                       details={"port": 443, "outcome": "connected"})
        discovery = DiscoveryResult(
            observations=(DiscoveryObservation(
                "192.0.2.7", "responsive", "go-engine-discovery", 0.98,
                evidence=(evidence,), open_ports=(443,),
            ),),
            networks=("192.0.2.7/32",),
            started_at=10.0,
            completed_at=11.0,
        )
        go_result = GoEngineResult(
            discovery, (), "go-cli-snapshot", "0.1.0-dev", "completed",
            report={"targets": [{"status": "responsive"}]},
        )
        captured = {}

        class FakeServer:
            def __init__(self, hub, **_kwargs):
                self.hub = hub
            def start(self):
                return "http://127.0.0.1:8765/events"
            def close(self):
                return None

        class FakeAdapter:
            def __init__(self, *, config):
                captured["config"] = config
            async def discover(self, scope, authorization, *, event_hub=None):
                captured["scope"] = tuple(scope)
                captured["ticket"] = authorization.ticket
                captured["hub"] = event_hub
                return go_result

        with tempfile.TemporaryDirectory() as directory:
            authorization = Path(directory) / "authorization.json"
            authorization.write_text(json.dumps({
                "authorized": True, "authorized_by": "test", "ticket": "GO-CLI-1",
                "purpose": "authorized CLI integration test",
                "expires_at": "2099-01-01T00:00:00Z",
                "networks": ["192.0.2.0/24"],
            }), encoding="utf-8")
            output = Path(directory) / "go-topology.json"
            args = build_parser().parse_args([
                "discover", "--engine", "go", "--scope", "192.0.2.7/32",
                "--authorization", str(authorization), "--profile", "quiet",
                "--ports", "443", "--timeout", "0.05", "--concurrency", "1",
                "--scan-timeout", "5", "--rate", "10",
                "--history-dir", str(Path(directory) / "history"), "-o", str(output),
            ])
            with (
                patch("modules.topology.event_stream.DiscoveryEventServer", FakeServer),
                patch("modules.topology.go_engine.GoEngineAdapter", FakeAdapter),
            ):
                self.assertEqual(_discover(args), 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            from modules.topology.history import SnapshotStore
            archived = SnapshotStore(Path(directory) / "history").load("go-cli-snapshot")
        self.assertEqual(captured["scope"], ("192.0.2.7/32",))
        self.assertEqual(captured["ticket"], "GO-CLI-1")
        self.assertEqual(captured["config"].ports, (443,))
        self.assertEqual(payload["discovery_status"]["engine"], "go")
        self.assertEqual(payload["discovery_status"]["snapshot_id"], "go-cli-snapshot")
        self.assertTrue(any(node["kind"] == "host" for node in payload["nodes"]))
        self.assertIn("discovery_report", payload)
        self.assertEqual(archived.snapshot_id, "go-cli-snapshot")
        self.assertTrue(any(node.kind == "host" for node in archived.nodes))

    def test_go_fast_profile_is_mapped_to_documented_engine_resource_ceilings(self):
        from modules.topology.discovery import DiscoveryObservation, DiscoveryResult
        from modules.topology.go_engine import GoEngineResult
        discovery = DiscoveryResult(
            observations=(DiscoveryObservation(
                "192.0.2.7", "responsive", "go-engine-discovery", 0.98,
                evidence=(ObservationEvidence("go-cli-test", "authorized TCP connection"),),
                open_ports=(443,),
            ),),
            networks=("192.0.2.7/32",), started_at=10.0, completed_at=11.0,
        )
        result = GoEngineResult(
            discovery, (), "go-fast-snapshot", "0.1.0-dev", "completed",
            report={"targets": [{"status": "responsive"}]},
        )
        captured = {}

        class FakeServer:
            def __init__(self, hub, **_kwargs): pass
            def start(self): return "http://127.0.0.1:8765/events"
            def close(self): pass

        class FakeAdapter:
            def __init__(self, *, config): captured["config"] = config
            async def discover(self, scope, authorization, *, event_hub=None): return result

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authorization = root / "authorization.json"
            authorization.write_text(json.dumps({
                "authorized": True, "authorized_by": "test", "ticket": "GO-FAST-1",
                "purpose": "bounded adapter contract test",
                "expires_at": "2099-01-01T00:00:00Z", "networks": ["192.0.2.0/24"],
            }), encoding="utf-8")
            output = root / "topology.json"
            args = build_parser().parse_args([
                "discover", "--engine", "go", "--scope", "192.0.2.7/32",
                "--authorization", str(authorization), "--profile", "fast",
                "-o", str(output),
            ])
            with (
                patch("modules.topology.event_stream.DiscoveryEventServer", FakeServer),
                patch("modules.topology.go_engine.GoEngineAdapter", FakeAdapter),
            ):
                self.assertEqual(_discover(args), 0)
        self.assertEqual(captured["config"].max_targets, 4096)
        self.assertEqual(captured["config"].burst, 100)

    def test_capture_cli_exposes_live_flow_workbench_options(self):
        args=build_parser().parse_args([
            "capture","--interface","Ethernet","--scope","192.0.2.0/24",
            "--authorization","approval.json","--topology","topology.json","--workbench","live.html",
        ])
        self.assertEqual(args.topology,"topology.json")
        self.assertEqual(args.workbench,"live.html")
        self.assertEqual(args.events_port,8766)
        self.assertEqual(args.authorization,"approval.json")

    def test_capture_publishes_flow_updates_and_writes_live_workbench(self):
        evidence=(ObservationEvidence("capture-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","192.0.2.1"),"host","capture-host",
                         evidence=evidence,attributes={"address":"192.0.2.1"})
        peer=NetworkNode(stable_entity_id("host","192.0.2.2"),"host","capture-peer",
                         evidence=evidence,attributes={"address":"192.0.2.2"})
        graph=NetworkGraph("capture-fixture",(host,peer),())
        class FakeServer:
            def __init__(self,hub,**_kwargs): self.hub=hub
            def start(self): return "http://127.0.0.1:8766/events"
            def close(self): pass
        class FakeCollector:
            def __init__(self,*,on_flow,**_kwargs): self.on_flow=on_flow
            def collect(self):
                flow={"source":"192.0.2.1","destination":"192.0.2.2","protocol":"tcp",
                      "source_port":50000,"destination_port":443,"packets":2,"bytes":128,
                      "first_seen":10.0,"last_seen":11.0}
                self.on_flow(flow)
                return [flow]
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            workbench=Path(directory)/"live.html"
            output=Path(directory)/"traffic.json"
            topology.write_text(graph.to_json(),encoding="utf-8")
            authorization=Path(directory)/"authorization.json"
            authorization.write_text(json.dumps({"authorized":True,"authorized_by":"test","ticket":"TEST-1",
                "expires_at":"2099-01-01T00:00:00Z","networks":["192.0.2.0/24"]}),encoding="utf-8")
            args=Namespace(interface="Ethernet",scope=["192.0.2.0/24"],authorization=str(authorization),duration=1,
                           max_packets=100,topology=str(topology),workbench=str(workbench),
                           events_host="127.0.0.1",events_port=8766,events_token=None,
                           output=str(output),overwrite=False)
            with patch("modules.topology.event_stream.DiscoveryEventServer",FakeServer), \
                 patch("modules.topology.telemetry.FlowCollector",FakeCollector):
                self.assertEqual(_capture(args),0)
            rendered=workbench.read_text(encoding="utf-8")
            self.assertIn("stream_type",rendered)
            self.assertIn("Live traffic",rendered)
            report=json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["flows"][0]["packets"],2)

    def test_archive_command_and_interactive_snapshot_timeline(self):
        evidence=(ObservationEvidence("archive-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","198.51.100.10"),"host","archive-host",
                         evidence=evidence,attributes={"address":"198.51.100.10"})
        graph=NetworkGraph("archive-cli-snapshot",(host,),())
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            output=Path(directory)/"workbench.html"
            archive=Path(directory)/"archive"
            topology.write_text(graph.to_json(),encoding="utf-8")
            self.assertEqual(_archive(Namespace(topology=str(topology),history_dir=str(archive))),0)
            with self.assertRaises(FileExistsError):
                _archive(Namespace(topology=str(topology),history_dir=str(archive)))
            result=_workbench(Namespace(topology=str(topology),reports=[],output=str(output),
                                        overwrite=False,history_dir=str(archive),oui_database=None))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("history_snapshots",rendered)
            self.assertIn("Historical topology timeline",rendered)
            self.assertIn("snapshotSlider",rendered)

    def test_unified_3d_imports_phase_findings(self):
        evidence=(ObservationEvidence("cli-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","127.0.0.1"),"host","127.0.0.1",evidence=evidence,attributes={"ip":"127.0.0.1"})
        graph=NetworkGraph("cli-snapshot",(host,),())
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            report=Path(directory)/"phase-j.json"
            output=Path(directory)/"workbench.html"
            topology.write_text(graph.to_json(),encoding="utf-8")
            report.write_text(json.dumps({"schema":"spectrascan-active-validation/1.0","services":[{"target":"127.0.0.1","address":"127.0.0.1","port":8080,"state":"open","service":"http","fingerprint":"http","evidence":[{"method":"exposure_policy","unexpected":True}]}],"segmentation":[],"vulnerabilities":[]}),encoding="utf-8")
            result=_workbench(Namespace(topology=str(topology),reports=[str(report)],output=str(output),overwrite=False,history_dir=None,oui_database=None))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("Unexpected service exposure",rendered)
            self.assertIn("cli-snapshot",rendered)
            self.assertIn("spectrascan-active-validation/1.0",rendered)
            self.assertIn("phase-j.json",rendered)

    def test_phase_f_risks_are_integrated_with_classification_and_reasoning(self):
        evidence=(ObservationEvidence("phase-f-cli-test","fixture"),)
        host=NetworkNode(stable_entity_id("host","198.51.100.40"),"host","phase-f-host",
                         evidence=evidence,attributes={"address":"198.51.100.40"})
        graph=NetworkGraph("phase-f-cli-snapshot",(host,),())
        report_payload={
            "schema":"spectrascan-investigation/1.0",
            "risks":[{
                "id":"risk:phase-f-lead",
                "code":"management_service_exposure",
                "severity":"medium",
                "title":"Management service requires review",
                "description":"A management service was observed.",
                "entities":[host.id],
                "evidence":[{"source":"fixture","method":"service_observation"}],
                "confidence":0.74,
                "classification":"heuristic_lead",
                "reasons":["Port presence alone is not proof of vulnerability."]
            }]
        }
        with tempfile.TemporaryDirectory() as directory:
            topology=Path(directory)/"topology.json"
            report=Path(directory)/"phase-f.json"
            output=Path(directory)/"workbench.html"
            topology.write_text(graph.to_json(),encoding="utf-8")
            report.write_text(json.dumps(report_payload),encoding="utf-8")
            result=_workbench(Namespace(topology=str(topology),reports=[str(report)],
                                        output=str(output),overwrite=False,
                                        history_dir=None,oui_database=None))
            self.assertEqual(result,0)
            rendered=output.read_text(encoding="utf-8")
            self.assertIn("Management service requires review",rendered)
            self.assertIn("heuristic_lead",rendered)
            self.assertIn("Port presence alone is not proof of vulnerability.",rendered)
            self.assertIn("phase-f.json",rendered)

if __name__=="__main__":unittest.main()
