"""Clear command-line interface for SpectraScan topology validation."""
from __future__ import annotations
import argparse
import asyncio
import json
import ipaddress
import signal
import sys
import threading
import time
from pathlib import Path
from .phase_j import AuthorizationScope, validate_services, test_segmentation_paths, build_validation_report, export_validation_report

def _json_file(path, limit=16*1024*1024):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>limit: raise ValueError(f"input must be a regular file no larger than {limit} bytes")
    try: value=json.loads(p.read_text(encoding="utf-8"))
    except (OSError,UnicodeError,json.JSONDecodeError) as exc: raise ValueError(f"cannot read JSON input: {p}") from exc
    if not isinstance(value,dict): raise ValueError("JSON input root must be an object")
    return value

def _ports(value):
    out=set()
    for part in value.split(","):
        part=part.strip()
        if not part: raise ValueError("empty port entry")
        if "-" in part:
            bits=part.split("-")
            if len(bits)!=2 or not all(x.isdigit() for x in bits): raise ValueError(f"invalid port range: {part}")
            start,end=map(int,bits)
            if start<1 or end>65535 or end<start or end-start>255: raise ValueError(f"port range is invalid or exceeds 256 ports: {part}")
            out.update(range(start,end+1))
        elif part.isdigit() and 1<=int(part)<=65535: out.add(int(part))
        else: raise ValueError(f"invalid TCP port: {part}")
    if not out or len(out)>256: raise ValueError("select between 1 and 256 TCP ports")
    return tuple(sorted(out))

def build_parser():
    p=argparse.ArgumentParser(prog="spectrascan topology",description="SpectraScan 3.x topology and authorized active validation",allow_abbrev=False)
    sub=p.add_subparsers(dest="command",required=True)
    v=sub.add_parser("validate",help="Run explicitly authorized TCP/TLS and segmentation validation",allow_abbrev=False)
    v.add_argument("--config",required=True,help="JSON job file: targets, ports, segmentation_paths and optional intelligence")
    v.add_argument("--authorization",required=True,help="Signed-off authorization JSON with exact targets/CIDRs and expiry")
    v.add_argument("-o","--output",default="spectrascan-validation.html",help="HTML or JSON report destination")
    v.add_argument("--format",choices=("html","json"),help="Output format; inferred from .json or .html")
    v.add_argument("--timeout",type=float,default=2.0,help="Per-connection timeout in seconds (0.05–15)")
    v.add_argument("--concurrency",type=int,default=8,help="Maximum concurrent TCP probes (1–32)")
    v.add_argument("--rate",type=float,default=4.0,help="Maximum probe start rate per second (0.1–100)")
    v.add_argument("--scan-timeout",type=float,default=300.0,help="Total validation deadline in seconds (1–3600)")
    v.add_argument("--no-tls",action="store_true",help="Skip TLS version and certificate checks")
    v.add_argument("--overwrite",action="store_true",help="Replace an existing report")
    d=sub.add_parser("discover",help="Discover an explicitly scoped network and publish workbench events")
    d.add_argument("--engine",choices=("python","go"),default="python",
                   help="Discovery runtime; Go results are replayed through the Python event hub after scan completion")
    d.add_argument("--scope",action="append",required=True,help="Authorized IP/CIDR scope; repeatable")
    d.add_argument("--authorization",required=True,help="Authorization JSON covering every requested address and a non-expired approval")
    d.add_argument("--profile",choices=("quiet","balanced","fast"),default="balanced",
                   help="Validated discovery profile; explicit options below override profile values")
    d.add_argument("--ports",help="TCP ports to probe; defaults to the selected profile")
    d.add_argument("--timeout",type=float,help="Per-port connect timeout; defaults to the selected profile")
    d.add_argument("--concurrency",type=int,help="Maximum concurrent hosts; defaults to the selected profile")
    d.add_argument("--min-concurrency",type=int,help="Minimum adaptive concurrency; defaults to the selected profile")
    d.add_argument("--max-targets",type=int,help="Maximum scoped addresses; defaults to the selected profile")
    d.add_argument("--rate",type=float,help="Global probe start rate per second; defaults to the selected profile")
    d.add_argument("--scan-timeout",type=float,help="Whole scan deadline; defaults to the selected profile")
    d.add_argument("--checkpoint",help="Atomic checkpoint file for interruption recovery")
    d.add_argument("--resume",action="store_true",help="Resume from the checkpoint file; requires --checkpoint")
    d.add_argument("--events-host",default="127.0.0.1",help="Loopback-only SSE bind address; remote HTTP bindings are disabled")
    d.add_argument("--events-port",type=int,default=8765)
    d.add_argument("--events-token",help="Optional bearer token; a strong token is generated automatically when omitted")
    d.add_argument("--workbench",help="Write a live 3D HTML workbench before scanning so it can connect to SSE")
    d.add_argument("--history-dir",help="Optional immutable Python SnapshotStore archive for this discovery graph")
    d.add_argument("-o","--output",default="spectrascan-topology.json")
    d.add_argument("--overwrite",action="store_true")
    s=sub.add_parser("schedule",help="Run restart-safe recurring discovery and immutable snapshot collection")
    s.add_argument("--scope",action="append",required=True,help="Explicit authorized IP/CIDR; repeatable")
    s.add_argument("--authorization",required=True,help="Authorization JSON covering every requested address and expiry")
    s.add_argument("--profile",choices=("quiet","balanced","fast"),default="balanced")
    s.add_argument("--interval",type=int,required=True,help="Recurring interval in seconds (minimum 60)")
    s.add_argument("--history-dir",required=True,help="Immutable snapshot archive directory")
    s.add_argument("--state-file",required=True,help="Persistent schedule state file")
    t=sub.add_parser("capture",help="Capture scoped network-flow metadata without packet payloads")
    t.add_argument("--interface",required=True,help="Explicit capture interface")
    t.add_argument("--scope",action="append",required=True,help="Authorized source/destination CIDR; repeatable")
    t.add_argument("--authorization",required=True,help="Authorization JSON covering capture scope and expiry")
    t.add_argument("--duration",type=float,default=30.0,help="Capture duration in seconds (1–300)")
    t.add_argument("--max-packets",type=int,default=100000)
    t.add_argument("--topology",help="Optional canonical topology JSON for live endpoint visualization")
    t.add_argument("--workbench",help="Write a live traffic workbench connected to the capture event stream")
    t.add_argument("--events-host",default="127.0.0.1",help="SSE bind address (non-loopback requires --events-token)")
    t.add_argument("--events-port",type=int,default=8766)
    t.add_argument("--events-token",help="Bearer token required for non-loopback SSE access")
    t.add_argument("-o","--output",default="spectrascan-traffic.json")
    t.add_argument("--overwrite",action="store_true")
    ag=sub.add_parser("agent-server",help="Run the mutual-TLS remote discovery coordinator")
    ag.add_argument("--config",required=True,help="Coordinator JSON with TLS, agent credentials and initial tasks")
    ag.add_argument("--results",default="spectrascan-agent-results.json",help="Atomic aggregated results and health report")
    aw=sub.add_parser("agent-worker",help="Run a remote discovery worker using mutual TLS")
    aw.add_argument("--agent-id",required=True)
    aw.add_argument("--secret-file",required=True,help="Raw 32-byte-or-longer shared secret file")
    aw.add_argument("--server-host",required=True,help="Coordinator hostname matching its TLS certificate")
    aw.add_argument("--server-port",type=int,default=8767)
    aw.add_argument("--ca",required=True,help="Coordinator CA certificate")
    aw.add_argument("--certificate",required=True,help="Agent client certificate")
    aw.add_argument("--private-key",required=True,help="Agent client private key")
    aw.add_argument("--scope",action="append",required=True,help="Agent-local allowed CIDR; repeatable")
    aw.add_argument("--authorization",required=True,help="Locally provisioned authorization record for the worker")
    aw.add_argument("--poll-interval",type=float,default=2.0)
    w=sub.add_parser("3d",help="Build the interactive 3D workbench from topology plus optional reports")
    w.add_argument("--topology",required=True,help="Canonical Phase A topology JSON")
    w.add_argument("--reports",action="append",default=[],help="Additional network/security JSON report; repeatable")
    w.add_argument("--oui-database",help="Optional trusted JSON OUI-prefix to vendor mapping")
    w.add_argument("--history-dir",help="Load immutable snapshots from a local SnapshotStore directory for interactive timeline navigation")
    w.add_argument("-o","--output",default="spectrascan-3d-workbench.html",help="HTML output path")
    a=sub.add_parser("archive",help="Validate and save a topology JSON snapshot into an immutable local history archive")
    a.add_argument("--topology",required=True,help="Canonical topology JSON snapshot")
    a.add_argument("--history-dir",required=True,help="Local snapshot archive directory")
    w.add_argument("--overwrite",action="store_true",help="Replace an existing workbench")
    sec=sub.add_parser("security",help="Correlate attack surface, verified reachability and security intelligence",allow_abbrev=False)
    sec.add_argument("--topology",required=True,help="Canonical topology JSON")
    sec.add_argument("--validation",help="Authorized active-validation JSON with TCP reachability evidence")
    sec.add_argument("--vulnerability-intelligence",help="JSON object containing a vulnerabilities array")
    sec.add_argument("--indicators",help="JSON object containing an indicators array")
    sec.add_argument("--communications",help="JSON object containing a communications array")
    sec.add_argument("--communication-baseline",help="Prior behavioral baseline JSON")
    sec.add_argument("--previous-topology",help="Prior canonical topology JSON for security drift")
    sec.add_argument("--suppressions",help="JSON object containing auditable suppression rules")
    sec.add_argument("-o","--output",default="spectrascan-security-intelligence.html")
    sec.add_argument("--format",choices=("html","json"))
    sec.add_argument("--overwrite",action="store_true")
    return p

def _validate(args):
    config=_json_file(args.config)
    auth=AuthorizationScope.load(args.authorization)
    targets=config.get("targets")
    if not isinstance(targets,list) or not targets: raise ValueError("config.targets must be a non-empty array")
    if not isinstance(config.get("ports","22,80,443"),str): raise ValueError("config.ports must be a comma-separated string or ranges")
    ports=_ports(config.get("ports","22,80,443"))
    for key in ("expected_services","firewall_rules","vulnerability_intelligence"):
        if key in config and (not isinstance(config[key],list) or any(not isinstance(x,dict) for x in config[key])): raise ValueError(f"config.{key} must be an array of objects")
    if "asset_criticality" in config and not isinstance(config["asset_criticality"],dict): raise ValueError("config.asset_criticality must be an object")
    if isinstance(args.scan_timeout,bool) or not 1<=args.scan_timeout<=3600: raise ValueError("--scan-timeout must be between 1 and 3600 seconds")
    scan_deadline=time.monotonic()+args.scan_timeout
    cancel=threading.Event()
    stop_reason={"value":None}
    def stop_for_deadline():
        stop_reason["value"]="scan_timeout"
        cancel.set()
    timer=threading.Timer(args.scan_timeout,stop_for_deadline)
    timer.daemon=True
    previous=signal.getsignal(signal.SIGINT)
    def stop(_sig,_frame):
        stop_reason["value"]="user_cancelled"
        cancel.set()
    signal.signal(signal.SIGINT,stop)
    timer.start()
    try:
        services=validate_services(targets,ports,auth,timeout=args.timeout,concurrency=args.concurrency,rate=args.rate,tls=not args.no_tls,cancel_event=cancel,expected_services=config.get("expected_services",()),scan_deadline=scan_deadline)
        paths=config.get("segmentation_paths",[])
        if not isinstance(paths,list): raise ValueError("segmentation_paths must be an array")
        seg=tuple(test_segmentation_paths(paths,auth,timeout=args.timeout,cancel_event=cancel,scan_deadline=scan_deadline)) if paths else ()
        scan_stopped=cancel.is_set() or time.monotonic()>=scan_deadline
        if scan_stopped and stop_reason["value"] is None:
            stop_reason["value"]="scan_timeout" if time.monotonic()>=scan_deadline else "user_cancelled"
        timer.cancel()
        report=build_validation_report(auth,services,segmentation_paths=tuple((p,r) for p,r in zip(paths,seg)),firewall_rules=config.get("firewall_rules",()),vulnerability_intelligence=config.get("vulnerability_intelligence",()),asset_criticality=config.get("asset_criticality",{}),status="partial" if scan_stopped else "completed",stop_reason=stop_reason["value"])
        fmt=args.format or ("json" if Path(args.output).suffix.lower()==".json" else "html")
        path=export_validation_report(report,args.output,format=fmt,overwrite=args.overwrite)
        print(f"Validation complete: {path}")
        print(f"TCP probes: {len(services)} | open: {sum(x.state=='open' for x in services)} | segmentation violations: {sum(x.violation for x in seg)} | vulnerability leads: {len(report.vulnerabilities)}")
        if scan_stopped: print(f"Validation stopped ({stop_reason['value']}); partial evidence was exported.")
        return 0
    finally:
        timer.cancel()
        signal.signal(signal.SIGINT,previous)

def _workbench(args):
    from .viewer import write_topology_html
    topology=_json_file(args.topology,32*1024*1024)
    if "topology" not in topology: topology={"topology":topology}
    findings=list(topology.get("findings",[]))
    services=list(topology.get("services",[]))
    reports=[]
    report_data=[]
    traffic_flows=list(topology.get("traffic_flows",[])) if isinstance(topology.get("traffic_flows",[]),list) else []
    history=dict(topology.get("history",{})) if isinstance(topology.get("history",{}),dict) else {}
    discovery_status=dict(topology.get("discovery_status",{})) if isinstance(topology.get("discovery_status",{}),dict) else {}
    def add_finding(item, source, index, default_severity="medium"):
        if not isinstance(item,dict): return
        severity=str(item.get("severity",default_severity)).lower()
        if severity not in {"critical","high","medium","low","info","unknown"}: severity="unknown"
        entities=item.get("entities",item.get("entity_ids",item.get("asset_ids",[])))
        if not isinstance(entities,(list,tuple)): entities=[]
        evidence=item.get("evidence",[])
        if isinstance(evidence,dict): evidence=[evidence]
        if not isinstance(evidence,list): evidence=[]
        code=str(item.get("code",item.get("type",source)))[:100]
        title=str(item.get("title",item.get("name",item.get("code",source))))[:300]
        description=str(item.get("description") or item.get("explanation") or item.get("rationale") or item.get("interpretation") or "Imported phase evidence.")[:2000]
        confidence=item.get("confidence",0.5)
        if isinstance(confidence,bool) or not isinstance(confidence,(int,float)) or not 0<=confidence<=1: confidence=0.5
        classification=item.get("classification","unclassified")
        if not isinstance(classification,str) or not classification.strip(): classification="unclassified"
        classification=classification.strip()[:64]
        reasons=item.get("reasons",[])
        if not isinstance(reasons,(list,tuple)): reasons=[]
        reasons=[str(reason)[:1000] for reason in reasons[:50]]
        findings.append({"id":str(item.get("id",source+":"+str(index))),"code":code,"severity":severity,"title":title,"description":description,"entities":[x for x in entities if isinstance(x,str)],"evidence":evidence,"confidence":confidence,"classification":classification,"reasons":reasons,"risk_score":item.get("risk_score",item.get("priority_score",0))})
    for path in args.reports:
        data=_json_file(path,32*1024*1024)
        schema_value=data.get("schema")
        if isinstance(schema_value,str) and schema_value.strip():
            schema=schema_value.strip()
        else:
            report_schema=data.get("report_schema")
            if isinstance(report_schema,dict):
                schema_name=report_schema.get("name")
                schema_version=report_schema.get("version")
                schema=(str(schema_name)+"/"+str(schema_version)
                        if isinstance(schema_name,str) and isinstance(schema_version,str)
                        else "unknown")
            else:
                schema="unknown"
        reports.append({"source":str(path),"schema":schema,"data":data})
        report_data.append(data)
        for flow_key in ("traffic_flows","flows","communications","connections"):
            rows=data.get(flow_key,[])
            if isinstance(rows,list):
                for flow in rows:
                    if isinstance(flow,dict) and (flow.get("source") or flow.get("src")) and (flow.get("destination") or flow.get("dst")):
                        traffic_flows.append(dict(flow))
        for history_key in ("added_nodes","removed_nodes","changed_nodes","added_edges","removed_edges"):
            rows=data.get(history_key)
            if isinstance(rows,list): history[history_key]=list(history.get(history_key,[]))+rows
        if any(key in data for key in ("status","started_at","completed_at","hosts","errors","progress")):
            inventory=data.get("network_inventory") if isinstance(data.get("network_inventory"),dict) else {}
            discovered_hosts=(data.get("hosts") or data.get("discovered_hosts")
                              or inventory.get("hosts") or [])
            discovery_status={"source":str(path),"schema":schema,"status":data.get("status",data.get("scan_status","completed")),"started_at":data.get("started_at"),"completed_at":data.get("completed_at"),"hosts":discovered_hosts,"errors":data.get("errors",[]),"progress":data.get("progress")}
        candidates=[]
        for key in ("findings","risk_findings","risks","events","recommendations","vulnerabilities","attack_paths","paths","containment_plans","remediation_tasks"):
            rows=data.get(key,[])
            if isinstance(rows,list): candidates.extend((key,x) for x in rows)
        for parent,key in (("posture","findings"),("compliance","findings"),("policy_report","findings"),("monitoring","events"),("response_plan","recommendations"),("controls","controls"),("attack_surface","assets")):
            child=data.get(parent)
            if isinstance(child,dict) and isinstance(child.get(key),list): candidates.extend((parent+"."+key,x) for x in child[key])
        for index,(source,item) in enumerate(candidates):
            if isinstance(item,dict): add_finding(item,source,index)
        # Phase E diffs become explicit historical-change findings instead of
        # disappearing when a snapshot comparison is opened in the 3D viewer.
        for index,ident in enumerate(data.get("added_nodes",[]) if isinstance(data.get("added_nodes",[]),list) else []):
            add_finding({"code":"historical_asset_added","severity":"medium","title":"Asset added in historical comparison","description":"The entity is present in the newer snapshot.","entities":[ident] if isinstance(ident,str) else []},"phase-e",index)
        for index,change in enumerate(data.get("changed_nodes",[]) if isinstance(data.get("changed_nodes",[]),list) else []):
            if isinstance(change,dict):
                add_finding({"code":"historical_asset_changed","severity":"medium","title":"Asset attributes changed","description":json.dumps(change.get("changes",{}),ensure_ascii=False)[:1500],"entities":[change.get("id")] if isinstance(change.get("id"),str) else [],"evidence":[{"source":"Phase E snapshot comparison","method":"snapshot_diff","details":change}]},"phase-e-change",index)
        for index,ident in enumerate(data.get("removed_nodes",[]) if isinstance(data.get("removed_nodes",[]),list) else []):
            add_finding({"code":"historical_asset_not_observed","severity":"info","title":"Asset not observed in newer snapshot","description":"Absence is not proof of outage or deletion.","entities":[ident] if isinstance(ident,str) else []},"phase-e-removed",index,"info")
        if schema=="spectrascan-active-validation/1.0":
            for item in data.get("services",[]):
                if isinstance(item,dict):
                    services.append({**item,"target":item.get("target"),"address":item.get("address"),"port":item.get("port"),"state":item.get("state"),"service":item.get("service"),"fingerprint":item.get("fingerprint"),"tls_version":item.get("tls_version",item.get("tls",{}).get("version") if isinstance(item.get("tls"),dict) else None),"evidence":item.get("evidence",[])})
                    if item.get("state")=="open" and any(x.get("method")=="exposure_policy" and x.get("unexpected") for x in item.get("evidence",[]) if isinstance(x,dict)):
                        add_finding({"code":"unexpected_service_exposure","severity":"high","title":f"Unexpected service exposure: {item.get('target')}:{item.get('port')}","description":"An open TCP service was not present in the supplied expected-service inventory.","evidence":item.get("evidence",[]),"confidence":1.0},"phase-j",len(findings))
            for item in data.get("segmentation",[]):
                if isinstance(item,dict) and item.get("violation"):
                    add_finding({"code":"segmentation_policy_violation","severity":"high","title":f"Unexpected {item.get('observed')} connectivity: {item.get('source')} → {item.get('destination')}:{item.get('port')}","description":"Active TCP connectivity differed from the declared segmentation expectation.","evidence":[item.get("evidence",{})],"confidence":1.0},"phase-j-segmentation",len(findings))
    # Merge legacy scan evidence into the canonical graph; source records remain attached.
    if report_data:
        from .legacy_import import import_legacy_reports
        graph = topology.get("topology", topology)
        oui_vendors = _json_file(args.oui_database) if args.oui_database else None
        if oui_vendors is not None and any(not isinstance(key,str) or not isinstance(value,str) for key,value in oui_vendors.items()):
            raise ValueError("OUI database must map prefix strings to vendor strings")
        imported = import_legacy_reports(report_data, snapshot_id=str(graph.get("snapshot_id", "legacy-import")),
                                         oui_vendors=oui_vendors)
        existing_nodes = {item["id"]: item for item in graph.get("nodes", []) if isinstance(item, dict)}
        existing_edges = {item["id"]: item for item in graph.get("edges", []) if isinstance(item, dict)}
        imported_data = imported.to_dict()
        for item in imported_data["nodes"]: existing_nodes.setdefault(item["id"], item)
        for item in imported_data["edges"]: existing_edges.setdefault(item["id"], item)
        graph["nodes"], graph["edges"] = list(existing_nodes.values()), list(existing_edges.values())
        # Resolve report finding asset aliases (IP addresses and canonical IDs)
        # to graph IDs so risk overlays and entity inspectors can correlate them.
        aliases = {}
        ambiguous = set()
        alias_priority = {}
        for node in graph["nodes"]:
            if not isinstance(node, dict):
                continue
            node_id = node.get("id")
            if not isinstance(node_id, str) or not node_id:
                continue
            attrs = node.get("attributes") if isinstance(node.get("attributes"), dict) else {}
            kind = str(node.get("kind") or node.get("type") or "").strip().lower()
            # Addresses identify hosts, not every service/device attached to a
            # host. Mapping an IP from a service node made otherwise valid
            # finding references ambiguous and silently left them unresolved.
            values = [(node_id, 3), (node.get("identity"), 3)]
            if kind == "host":
                values.extend((value, 2) for value in
                              (node.get("label"), attrs.get("address"), attrs.get("ip")))
                addresses = attrs.get("addresses")
                if isinstance(addresses, list):
                    values.extend((value, 2) for value in addresses)
            for value, priority in values:
                if not isinstance(value, str) or not value.strip():
                    continue
                key = value.strip().casefold()
                previous_priority = alias_priority.get(key, -1)
                previous = aliases.get(key)
                if priority > previous_priority:
                    aliases[key] = node_id
                    alias_priority[key] = priority
                    ambiguous.discard(key)
                elif priority == previous_priority and previous is not None and previous != node_id:
                    ambiguous.add(key)
        for key in ambiguous:
            aliases.pop(key, None)
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            entities = finding.get("entities")
            if isinstance(entities, list):
                finding["entities"] = [aliases.get(value.strip().casefold(), value)
                                       if isinstance(value, str) else value for value in entities]
        graph.setdefault("metadata", {})["legacy_report_import_count"] = len(report_data)
        topology["topology"] = graph
    from .telemetry import normalize_flows
    traffic_flows = normalize_flows(traffic_flows) if traffic_flows else []
    topology["findings"]=findings
    topology["services"]=services
    topology["phase_reports"]=reports
    topology["traffic_flows"]=traffic_flows
    topology["history"]=history
    topology["discovery_status"]=discovery_status
    history_snapshots=[]
    history_dir=getattr(args,"history_dir",None)
    if history_dir:
        from .history import SnapshotStore, compare_snapshots
        store=SnapshotStore(history_dir)
        archived=[]
        for snapshot_id in store.list():
            archived.append(store.load(snapshot_id).to_dict())
        current_graph=topology.get("topology",topology)
        if not any(item.get("snapshot_id")==current_graph.get("snapshot_id") for item in archived):
            archived.append(current_graph)
        archived=[item for item in archived if item.get("snapshot_id")!=current_graph.get("snapshot_id")]
        archived.sort(key=lambda item:str(item.get("snapshot_id","")))
        # Keep the HTML portable and bounded even when the local archive is large.
        archived=archived[-49:]
        while archived and sum(len(json.dumps(item,ensure_ascii=False,allow_nan=False).encode("utf-8")) for item in archived)>16*1024*1024:
            archived.pop(0)
        previous=None
        for graph in archived:
            item={"topology":graph}
            if previous is not None:
                item["diff"]=compare_snapshots(previous,graph).to_dict()
            history_snapshots.append(item)
            previous=graph
        if previous is not None:
            topology["active_snapshot_diff"]=compare_snapshots(previous,current_graph).to_dict()
        topology["history_snapshots"]=history_snapshots
    output=write_topology_html(topology,args.output,title="SpectraScan — Unified 3D Security Workbench",overwrite=args.overwrite)
    print(f"3D workbench written: {output}")
    print(f"Integrated reports: {len(reports)} | findings: {len(findings)}")
    return 0

def _archive(args):
    from .history import SnapshotStore
    payload=_json_file(args.topology,32*1024*1024)
    graph=payload.get("topology",payload)
    store=SnapshotStore(args.history_dir)
    destination=store.save(graph)
    print(f"Immutable topology snapshot archived: {destination}")
    print(f"Archive snapshots: {len(store.list())}")
    return 0

def _discover(args):
    from .discovery import (DiscoveryObservation, DiscoveryResult, build_topology, discover_hosts,
                            discover_local, merge_discovery_results)
    from .event_stream import DiscoveryEventHub, DiscoveryEventServer
    from .phase_j import AuthorizationScope
    from .discovery import normalize_scope
    from .scan_engine import (PROFILES, ScanProfile, CancellationToken, CheckpointStore,
                              RateLimiter, run_bounded)
    profile = PROFILES[getattr(args, "profile", "balanced")]
    engine = getattr(args, "engine", "python")
    if engine not in {"python", "go"}:
        raise ValueError("unsupported discovery engine")
    authorization = AuthorizationScope.load(args.authorization)
    max_targets_arg = getattr(args, "max_targets", None)
    scope_limit = profile.max_targets if max_targets_arg is None else max_targets_arg
    normalized_scope = normalize_scope(args.scope, max_targets=scope_limit)
    target_count = 0
    for scope_value in normalized_scope:
        network = ipaddress.ip_network(scope_value)
        addresses = (network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts()
        for address in addresses:
            authorization.check(str(address))
            target_count += 1
    if engine == "go" and target_count > 4096:
        raise ValueError("the Go discovery engine supports at most 4096 expanded targets per run")
    ports = _ports(args.ports) if getattr(args, "ports", None) else profile.ports
    timeout_arg = getattr(args, "timeout", None)
    concurrency_arg = getattr(args, "concurrency", None)
    min_concurrency_arg = getattr(args, "min_concurrency", None)
    scan_timeout_arg = getattr(args, "scan_timeout", None)
    rate_arg = getattr(args, "rate", None)
    timeout = profile.connect_timeout if timeout_arg is None else timeout_arg
    concurrency = profile.max_concurrency if concurrency_arg is None else concurrency_arg
    min_concurrency = profile.min_concurrency if min_concurrency_arg is None else min_concurrency_arg
    max_targets = profile.max_targets if max_targets_arg is None else max_targets_arg
    scan_timeout = profile.scan_timeout if scan_timeout_arg is None else scan_timeout_arg
    rate_per_second = profile.rate_per_second if rate_arg is None else rate_arg
    destination = Path(args.output).expanduser()
    if destination.is_symlink():
        raise ValueError("topology output must not be a symbolic link")
    if destination.exists() and not destination.is_file():
        raise ValueError("topology output destination must be a regular file")
    if destination.exists() and not args.overwrite:
        raise FileExistsError(f"refusing to overwrite existing output: {destination}")
    hub = DiscoveryEventHub()
    if getattr(args, "resume", False) and not getattr(args, "checkpoint", None):
        raise ValueError("--resume requires --checkpoint")
    if getattr(args, "checkpoint", None) and Path(args.checkpoint).exists() and not getattr(args, "resume", False):
        raise FileExistsError("checkpoint already exists; use --resume or choose a new checkpoint path")
    if getattr(args, "resume", False) and not Path(args.checkpoint).is_file():
        raise FileNotFoundError("resume checkpoint does not exist")
    # Go uses a fixed worker count and has no adaptive min-concurrency
    # control. Do not validate its worker setting against Python-only profile
    # constraints when the Python runner is not selected.
    selected_profile = None
    if engine == "python":
        selected_profile = ScanProfile(
            profile.name, tuple(ports), timeout, concurrency, min_concurrency,
            rate_per_second, profile.burst, max_targets, scan_timeout, profile.adaptive)
    checkpoint_store = CheckpointStore(args.checkpoint) if getattr(args, "checkpoint", None) else None
    resume_checkpoint = checkpoint_store.load() if getattr(args, "resume", False) else None
    cancellation = CancellationToken()
    shared_limiter = RateLimiter(rate_per_second, profile.burst)
    async def run():
        if engine == "go":
            if getattr(args, "checkpoint", None) or getattr(args, "resume", False):
                raise ValueError("the Go engine path does not yet support Python checkpoint/resume")
            if min_concurrency_arg is not None:
                raise ValueError("--min-concurrency is only supported by the Python adaptive discovery engine")
            from .go_engine import GoEngineAdapter, GoEngineConfig
            # The Go runtime has stricter resource ceilings than the Python
            # runner. Apply these explicitly rather than letting a valid Python
            # profile fail later during adapter construction.
            go_max_targets = min(max_targets, 4096)
            go_burst = min(profile.burst, 100)
            if go_max_targets != max_targets:
                print("Go engine limit: maximum configured targets reduced to 4096; requested scope is checked separately.")
            if go_burst != profile.burst:
                print("Go engine limit: probe burst reduced to 100 for this profile.")
            try:
                go_config = GoEngineConfig(
                    ports=tuple(ports),
                    timeout=timeout,
                    scan_timeout=scan_timeout,
                    workers=concurrency,
                    max_targets=go_max_targets,
                    rate_per_second=rate_per_second,
                    burst=go_burst,
                    enable_arp=False,
                    enable_icmp=False,
                    enable_neighbor_cache=True,
                    enable_reverse_dns=True,
                    enable_service_identification=True,
                )
            except (TypeError, ValueError) as exc:
                raise ValueError(f"selected Python scan profile exceeds the current Go engine contract: {exc}") from exc
            adapter = GoEngineAdapter(config=go_config)
            return await adapter.discover(normalized_scope, authorization, event_hub=hub)

        local = discover_local()
        async def probe_one(address):
            result = await discover_hosts(
                [address], ports=ports, timeout=timeout, concurrency=1, min_concurrency=1,
                max_targets=1, scan_timeout=scan_timeout, rate_per_second=rate_per_second,
                adaptive=False, shared_rate_limiter=shared_limiter)
            observation = result.observations[0]
            return {
                "address": observation.address, "status": observation.status,
                "method": observation.method, "confidence": observation.confidence,
                "hostname": observation.hostname, "open_ports": list(observation.open_ports),
                "service_banners": list(observation.service_banners),
                "os_family": observation.os_family, "os_confidence": observation.os_confidence,
                "os_evidence": list(observation.os_evidence),
                "mac_address": observation.mac_address, "machine_id": observation.machine_id,
                "certificate_fingerprint": observation.certificate_fingerprint,
                "agent_id": observation.agent_id, "dhcp_client_id": observation.dhcp_client_id,
                "evidence": [item.to_dict() for item in observation.evidence],
            }
        def progress(done, total):
            hub.publish("progress", {"status":"running","progress":{
                "completed":done,"total":total,"percent":round(done*100/max(1,total),1)}})
        values = await run_bounded(
            normalized_scope, probe_one, profile=selected_profile,
            cancellation=cancellation, checkpoint_store=checkpoint_store,
            resume=resume_checkpoint, progress=progress)
        from .models import ObservationEvidence
        observations = tuple(DiscoveryObservation(
            item["address"], item["status"], item["method"], item["confidence"],
            item.get("hostname"), tuple(ObservationEvidence(**e) for e in item.get("evidence", [])),
            tuple(item.get("open_ports", [])), tuple(item.get("service_banners", [])),
            item.get("os_family", "unknown"), item.get("os_confidence", 0.0),
            tuple(item.get("os_evidence", [])), item.get("mac_address"),
            item.get("machine_id"), item.get("certificate_fingerprint"), item.get("agent_id"),
            item.get("dhcp_client_id"))
            for item in values)
        active = DiscoveryResult(observations=observations, started_at=time.time(), completed_at=time.time())
        return merge_discovery_results(local, active)
    server = DiscoveryEventServer(hub, host=args.events_host, port=args.events_port, token=args.events_token)
    try:
        stream_url = server.start()
        if engine == "go":
            print(f"Discovery event stream (Go post-scan replay): {stream_url}")
        else:
            print(f"Live discovery event stream: {stream_url}")
        if args.workbench:
            from .models import NetworkGraph
            from .viewer import write_topology_html
            initial = {"topology": NetworkGraph("live-discovery-pending").to_dict(),
                       "discovery_status": {"status":"starting","stream_url":stream_url,
                                            "progress":{"percent":0}}}
            workbench_path = write_topology_html(initial, args.workbench, overwrite=args.overwrite)
            if engine == "go":
                print(f"Open this workbench now; Go publishes its completed graph after scan: {workbench_path}")
            else:
                print(f"Open this workbench while discovery runs: {workbench_path}")
        execution = asyncio.run(run())
        if engine == "go":
            go_result = execution
            result = go_result.discovery
            intelligence = go_result.analyze()
            graph = intelligence.graph
            payload = graph.to_dict()
            attempted = sum(
                1 for target in go_result.report.get("targets", [])
                if target.get("status") != "not_attempted"
            )
            total_targets = len(go_result.report.get("targets", []))
            payload["services"] = [item.to_dict() for item in intelligence.services]
            payload["findings"] = [item.to_dict() for item in intelligence.findings]
            payload["device_fingerprints"] = {
                key: dict(value) for key, value in intelligence.device_fingerprints.items()
            }
            payload["network_overlaps"] = [list(item) for item in intelligence.network_overlaps]
            payload["discovery_report"] = dict(go_result.report)
            payload["discovery_events"] = [dict(item) for item in go_result.events]
            payload["discovery_status"] = {
                "status": go_result.status,
                "engine": "go",
                "engine_version": go_result.engine_version,
                "snapshot_id": go_result.snapshot_id,
                "progress": {
                    "completed": attempted,
                    "total": total_targets,
                    "percent": round(attempted * 100 / max(1, total_targets), 1),
                },
                "started_at": result.started_at,
                "completed_at": result.completed_at,
            }
        else:
            result = execution
            graph = build_topology(result, snapshot_id=f"discovery-{int(result.completed_at)}")
            payload = graph.to_dict()
            payload["discovery_status"] = {"status":"completed",
                                           "engine":"python",
                                           "progress":{"percent":100},"started_at":result.started_at,
                                           "completed_at":result.completed_at}
        from ..report_store import atomic_write_text
        destination = Path(args.output)
        atomic_write_text(
            destination,
            json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
            overwrite=args.overwrite,
        )
        print(f"Topology snapshot written: {destination}")
        if getattr(args, "history_dir", None):
            from .history import SnapshotStore
            archived = SnapshotStore(args.history_dir).save(graph)
            print(f"Immutable topology snapshot archived: {archived}")
        if args.workbench:
            from .viewer import write_topology_html
            write_topology_html(payload, args.workbench, overwrite=True)
            print(f"Final 3D workbench updated: {args.workbench}")
        print(f"Interfaces: {len(result.interfaces)} | Networks: {len(result.networks)} | Hosts: {len(result.observations)}")
        return 0
    finally:
        hub.close()
        server.close()


async def _run_schedule(args):
    from .discovery import build_topology, discover_hosts, discover_local, merge_discovery_results, normalize_scope
    from .history import SnapshotStore
    from .phase_j import AuthorizationScope
    from .scan_engine import (PROFILES, PersistentScheduleState,
                              PersistentRecurringSnapshotCollector, RecurringSchedule)
    profile = PROFILES[args.profile]
    authorization = AuthorizationScope.load(args.authorization)
    scope = normalize_scope(args.scope, max_targets=profile.max_targets)
    for value in scope:
        network = ipaddress.ip_network(value)
        addresses = (network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts()
        for address in addresses:
            authorization.check(str(address))
    store = SnapshotStore(args.history_dir)
    state = PersistentScheduleState(args.state_file)
    schedule = state.load(args.interval)
    async def collect():
        local = discover_local()
        active = await discover_hosts(scope, ports=profile.ports,
            timeout=profile.connect_timeout, concurrency=profile.max_concurrency,
            min_concurrency=profile.min_concurrency, max_targets=profile.max_targets,
            scan_timeout=profile.scan_timeout, rate_per_second=profile.rate_per_second,
            adaptive=profile.adaptive)
        result = merge_discovery_results(local, active)
        return build_topology(result, snapshot_id=f"scheduled-{int(time.time() * 1000)}")
    collector = PersistentRecurringSnapshotCollector(store, state, schedule, collect)
    print(f"Recurring discovery active; interval={args.interval}s; archive={args.history_dir}")
    paths = await collector.run_forever()
    for path in paths:
        print(f"Archived snapshot: {path}")
    return 0


def _schedule(args):
    return asyncio.run(_run_schedule(args))


def _read_secret(path):
    source = Path(path)
    if source.is_symlink() or not source.is_file() or source.stat().st_size < 32 or source.stat().st_size > 4096:
        raise ValueError("agent secret must be a regular non-symlink file containing 32..4096 bytes")
    return source.read_bytes()


async def _agent_server(args):
    import ssl
    from .agent_runtime import AgentCoordinator
    from .scan_engine import AgentAuthenticator, AgentRegistration
    config = _json_file(args.config, 1024 * 1024)
    tls = config.get("tls")
    if not isinstance(tls, dict):
        raise ValueError("agent coordinator config requires a TLS object")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tls["certificate"], tls["private_key"])
    context.load_verify_locations(cafile=tls["client_ca"])
    context.verify_mode = ssl.CERT_REQUIRED
    authenticator = AgentAuthenticator()
    coordinator = AgentCoordinator(authenticator, context)
    agents = config.get("agents")
    if not isinstance(agents, list) or not agents:
        raise ValueError("agent coordinator config requires registered agents")
    for item in agents:
        if not isinstance(item, dict):
            raise ValueError("agent registrations must be objects")
        coordinator.register(AgentRegistration(
            item["agent_id"], tuple(item["scopes"]), tuple(item["capabilities"]),
            _read_secret(item["secret_file"]), float(item["expires_at"])))
    await coordinator.start(config.get("listen_host", "127.0.0.1"), int(config.get("port", 8767)))
    for task in config.get("tasks", []):
        if not isinstance(task, dict):
            raise ValueError("initial agent tasks must be objects")
        task_authorization = AuthorizationScope.load(task["authorization_file"])
        await coordinator.submit(task["agent_id"], task["task_id"], tuple(task["scope"]),
                                 tuple(task["ports"]), timeout=task.get("timeout", 0.8),
                                 rate_per_second=task.get("rate_per_second", 100.0),
                                 authorization=task_authorization)
    print(f"Mutual-TLS agent coordinator listening on {coordinator.addresses}")
    destination = Path(args.results)
    last_result_count = -1
    cached_topology = None
    try:
        while True:
            results = coordinator.results()
            if len(results) != last_result_count:
                cached_topology = coordinator.aggregated_topology(
                    f"remote-aggregate-{int(time.time())}").to_dict()
                last_result_count = len(results)
            payload = {"schema":"spectrascan-agent-results/1.0",
                       "updated_at":time.time(),
                       "health":[item.to_dict() for item in coordinator.health()],
                       "results":results, "topology":cached_topology}
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(destination.name + ".tmp")
            temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2,
                                            allow_nan=False) + "\\n", encoding="utf-8")
            temporary.replace(destination)
            await asyncio.sleep(1.0)
    finally:
        await coordinator.close()


async def _agent_worker(args):
    import ssl
    from .agent_runtime import AgentWorker
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.certificate, args.private_key)
    context.check_hostname = True
    authorization = AuthorizationScope.load(args.authorization)
    worker = AgentWorker(args.agent_id, _read_secret(args.secret_file),
                         args.server_host, args.server_port, context,
                         tuple(args.scope), authorization, poll_interval=args.poll_interval)
    print(f"Remote discovery agent {args.agent_id} connected to {args.server_host}:{args.server_port}")
    await worker.run_forever()


def _agent_server_command(args):
    return asyncio.run(_agent_server(args))


def _agent_worker_command(args):
    return asyncio.run(_agent_worker(args))

def _capture(args):
    from .event_stream import DiscoveryEventHub, DiscoveryEventServer
    from .telemetry import FlowCollector
    hub=DiscoveryEventHub()
    server=DiscoveryEventServer(hub,host=getattr(args,"events_host","127.0.0.1"),
                                port=getattr(args,"events_port",8766),
                                token=getattr(args,"events_token",None))
    stream_url=server.start()
    workbench_path=getattr(args,"workbench",None)
    try:
        from .discovery import normalize_scope
        authorization = AuthorizationScope.load(args.authorization)
        capture_scope = normalize_scope(args.scope, max_targets=65536)
        for scope_value in capture_scope:
            network = ipaddress.ip_network(scope_value, strict=False)
            addresses = (network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts()
            for address in addresses:
                authorization.check(str(address))
        if workbench_path:
            from .models import NetworkGraph
            from .viewer import write_topology_html
            source=getattr(args,"topology",None)
            base=_json_file(source,32*1024*1024) if source else NetworkGraph("live-traffic-pending").to_dict()
            if "topology" not in base: base={"topology":base}
            base["traffic_flows"]=list(base.get("traffic_flows",[])) if isinstance(base.get("traffic_flows",[]),list) else []
            base["discovery_status"]={"status":"capturing","stream_type":"traffic","stream_url":stream_url,
                                      "started_at":None,"progress":{"percent":0}}
            write_topology_html(base,workbench_path,overwrite=getattr(args,"overwrite",False))
            print(f"Open this workbench during capture for live directional traffic: {workbench_path}")
        collector=FlowCollector(interface=args.interface,scope=capture_scope,
                                duration=args.duration,max_packets=args.max_packets,
                                on_flow=lambda flow:hub.publish("traffic",flow))
        flows=collector.collect()
        destination=Path(args.output)
        if destination.exists() and not args.overwrite:
            raise FileExistsError(f"refusing to overwrite existing output: {destination}")
        destination.parent.mkdir(parents=True,exist_ok=True)
        temporary=destination.with_name(destination.name+".tmp")
        temporary.write_text(json.dumps({"schema":"spectrascan-traffic-flows/1.0",
                                         "interface":args.interface,"scope":args.scope,
                                         "flows":flows},ensure_ascii=False,indent=2,
                                        allow_nan=False)+"\n",encoding="utf-8")
        temporary.replace(destination)
        print(f"Traffic metadata report written: {destination}")
        print(f"Flows: {len(flows)} | packets: {sum(item['packets'] for item in flows)} | bytes: {sum(item['bytes'] for item in flows)}")
        return 0
    finally:
        hub.close()
        server.close()


def _security_graph(payload):
    from .models import NetworkGraph, NetworkNode, NetworkEdge, ObservationEvidence
    raw = payload.get("topology", payload)
    if not isinstance(raw, dict):
        raise ValueError("topology payload must contain an object")
    schema = raw.get("topology_schema")
    if (not isinstance(schema, dict) or schema.get("name") != "spectrascan-network-topology"
            or schema.get("version") != "1.0.0"):
        raise ValueError("unsupported canonical topology schema")
    def evidence(rows):
        if not isinstance(rows, list) or any(not isinstance(item, dict) for item in rows):
            raise ValueError("topology evidence must be an array of objects")
        return tuple(ObservationEvidence(
            str(item.get("source", "imported topology")),
            str(item.get("method", "imported evidence")),
            item.get("observed_at"),
            item.get("details", {}),
        ) for item in rows)
    raw_nodes, raw_edges = raw.get("nodes"), raw.get("edges")
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        raise ValueError("topology nodes and edges must be arrays")
    if any(not isinstance(item, dict) for item in raw_nodes + raw_edges):
        raise ValueError("topology nodes and edges must contain objects")
    nodes = tuple(NetworkNode(
        item["id"], item["kind"], item["label"],
        item.get("classification", "observed"), item.get("confidence"),
        item.get("identity"), evidence(item.get("evidence", [])),
        item.get("attributes", {}),
    ) for item in raw.get("nodes", []))
    edges = tuple(NetworkEdge(
        item["id"], item["source"], item["target"], item["relationship"],
        item.get("classification", "observed"), item.get("confidence"),
        evidence(item.get("evidence", [])), item.get("attributes", {}),
    ) for item in raw.get("edges", []))
    return NetworkGraph(raw.get("snapshot_id", "imported-security-snapshot"),
                        nodes, edges, raw.get("metadata", {}))


def _security(args):
    from .models import ObservationEvidence
    from .threat import ThreatIndicator, CommunicationObservation
    from .security_intelligence import SuppressionRule, analyze_security_surface
    topology = _security_graph(_json_file(args.topology, 32 * 1024 * 1024))
    previous = _security_graph(_json_file(args.previous_topology, 32 * 1024 * 1024)) if args.previous_topology else None
    validation = _json_file(args.validation, 32 * 1024 * 1024) if args.validation else None
    def rows(path, key):
        if not path:
            return []
        data = _json_file(path, 16 * 1024 * 1024)
        value = data.get(key)
        if value is None and key == "vulnerabilities":
            value = data.get("findings", data.get("cves", []))
        if value is None:
            value = []
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise ValueError(f"{path} must contain a {key} array of objects")
        return value
    indicators = []
    for item in rows(args.indicators, "indicators"):
        evidence_rows = item.get("evidence", [])
        if not isinstance(evidence_rows, list) or any(not isinstance(x, dict) for x in evidence_rows):
            raise ValueError("indicator evidence must be an array of objects")
        evidence = tuple(ObservationEvidence(
            str(x.get("source", "imported indicator")), str(x.get("method", "feed")),
            x.get("observed_at"), x.get("details", {})) for x in evidence_rows)
        indicators.append(ThreatIndicator(
            item["indicator_type"], item["value"], item["source"],
            item.get("confidence", .5), item.get("first_seen"), item.get("last_seen"),
            item.get("expires_at"), item.get("reference"), evidence))
    communications = []
    for item in rows(args.communications, "communications"):
        evidence_rows = item.get("evidence", [])
        if not isinstance(evidence_rows, list) or any(not isinstance(x, dict) for x in evidence_rows):
            raise ValueError("communication evidence must be an array of objects")
        evidence = tuple(ObservationEvidence(
            str(x.get("source", "imported flow")), str(x.get("method", "flow record")),
            x.get("observed_at"), x.get("details", {})) for x in evidence_rows)
        communications.append(CommunicationObservation(
            item["source"], item["destination"], item["timestamp"],
            item.get("protocol", "tcp"), item.get("destination_port"),
            item.get("bytes_sent", 0), item.get("dns_query"), evidence))
    baseline = _json_file(args.communication_baseline) if args.communication_baseline else None
    suppressions = [SuppressionRule(**item) for item in rows(args.suppressions, "suppressions")]
    feed = rows(args.vulnerability_intelligence, "vulnerabilities")
    report = analyze_security_surface(
        topology, validation=validation, vulnerability_intelligence=feed,
        indicators=indicators, communications=communications,
        communication_baseline=baseline, previous_graph=previous,
        suppressions=suppressions)
    fmt = args.format or ("json" if Path(args.output).suffix.lower() == ".json" else "html")
    target = Path(args.output)
    if target.is_symlink():
        raise ValueError("security report destination must not be a symlink")
    if target.exists() and not args.overwrite:
        raise FileExistsError(str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    data = report.to_json() if fmt == "json" else report.to_html()
    with target.open("w" if args.overwrite else "x", encoding="utf-8", newline="\n") as stream:
        stream.write(data)
    print(f"Security intelligence report written: {target}")
    print(f"Assets: {len(report.assets)} | relationships: {len(report.relationships)} | "
          f"open findings: {len(report.findings)} | suppressed: {len(report.suppressed_findings)}")
    return 0

def main(argv=None):
    args=build_parser().parse_args(argv)
    try:
        if args.command=="validate": return _validate(args)
        if args.command=="discover": return _discover(args)
        if args.command=="capture": return _capture(args)
        if args.command=="agent-server": return _agent_server_command(args)
        if args.command=="agent-worker": return _agent_worker_command(args)
        if args.command=="schedule": return _schedule(args)
        if args.command=="archive": return _archive(args)
        if args.command=="security": return _security(args)
        return _workbench(args)
    except KeyboardInterrupt:
        print("operation interrupted; configured persistent state was retained", file=sys.stderr)
        return 130
    except (ValueError,TypeError,PermissionError,OSError,InterruptedError,RuntimeError) as exc:
        print(f"error: {exc}",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
