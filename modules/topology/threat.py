"""Phase G offline threat intelligence and behavioural detection."""
from __future__ import annotations
import ipaddress, json, math, re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional
from .models import NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id

MAX_OBSERVATIONS=250_000
MAX_INDICATORS=100_000
MAX_FINDINGS=50_000
MAX_REPORT_BYTES=24*1024*1024
_HASH_LENGTHS={"md5":32,"sha1":40,"sha256":64,"sha512":128}

def _time(value,name,required=False):
    if value is None and not required: return None
    if not isinstance(value,str) or not value.strip(): raise ValueError(f"{name} must be an ISO-8601 timestamp")
    try: result=datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError as exc: raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if result.tzinfo is None: raise ValueError(f"{name} must include a timezone")
    return result.astimezone(timezone.utc)

def _text(value,name,limit=500):
    if not isinstance(value,str) or not value.strip() or len(value.strip())>limit or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError(f"{name} must be bounded non-empty text")
    return value.strip()

def _score(value,name):
    if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(float(value)) or not 0<=value<=1:
        raise ValueError(f"{name} must be a finite number between 0 and 1")
    return float(value)

def _domain(value):
    value=value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(value)>253 or not value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in value.split(".")):
        raise ValueError("invalid domain or hostname")
    return value

@dataclass(frozen=True)
class ThreatIndicator:
    indicator_type:str
    value:str
    source:str
    confidence:float=0.5
    first_seen:Optional[str]=None
    last_seen:Optional[str]=None
    expires_at:Optional[str]=None
    reference:Optional[str]=None
    evidence:tuple[ObservationEvidence,...]=()
    def __post_init__(self):
        kind=_text(self.indicator_type,"indicator_type",20).lower()
        if kind not in {"ip","domain","hostname","md5","sha1","sha256","sha512"}: raise ValueError("unsupported indicator type")
        value=_text(self.value,"indicator value",253)
        if kind=="ip": value=str(ipaddress.ip_address(value.split("%",1)[0]))
        elif kind in {"domain","hostname"}: value=_domain(value)
        else:
            value=value.lower()
            if len(value)!=_HASH_LENGTHS[kind] or not re.fullmatch(r"[a-f0-9]+",value): raise ValueError(f"invalid {kind} digest")
        first,last=_time(self.first_seen,"first_seen"),_time(self.last_seen,"last_seen")
        for key in ("first_seen","last_seen","expires_at"): _time(getattr(self,key),key)
        if first and last and first>last: raise ValueError("first_seen must not be later than last_seen")
        if self.reference is not None: _text(self.reference,"reference",1000)
        if not isinstance(self.evidence,(tuple,list)) or any(not isinstance(x,ObservationEvidence) for x in self.evidence): raise ValueError("invalid indicator evidence")
        object.__setattr__(self,"indicator_type",kind); object.__setattr__(self,"value",value)
        object.__setattr__(self,"source",_text(self.source,"source",200)); object.__setattr__(self,"confidence",_score(self.confidence,"confidence"))
        object.__setattr__(self,"evidence",tuple(self.evidence))
    def to_dict(self):
        return {"indicator_type":self.indicator_type,"value":self.value,"source":self.source,"confidence":self.confidence,
                "first_seen":self.first_seen,"last_seen":self.last_seen,"expires_at":self.expires_at,
                "reference":self.reference,"evidence":[x.to_dict() for x in self.evidence]}

@dataclass(frozen=True)
class CommunicationObservation:
    source:str
    destination:str
    timestamp:str
    protocol:str="tcp"
    destination_port:Optional[int]=None
    bytes_sent:int=0
    dns_query:Optional[str]=None
    evidence:tuple[ObservationEvidence,...]=()
    def __post_init__(self):
        try:
            src=str(ipaddress.ip_address(self.source.split("%",1)[0])); dst=str(ipaddress.ip_address(self.destination.split("%",1)[0]))
        except (AttributeError,ValueError) as exc: raise ValueError("communication endpoints must be IP addresses") from exc
        _time(self.timestamp,"timestamp",True)
        protocol=_text(self.protocol,"protocol",16).lower()
        if protocol not in {"tcp","udp","icmp","icmpv6","other"}: raise ValueError("unsupported protocol")
        if self.destination_port is not None and (isinstance(self.destination_port,bool) or not isinstance(self.destination_port,int) or not 1<=self.destination_port<=65535): raise ValueError("invalid destination port")
        if isinstance(self.bytes_sent,bool) or not isinstance(self.bytes_sent,int) or not 0<=self.bytes_sent<=2**63-1: raise ValueError("invalid bytes_sent")
        if self.dns_query is not None: object.__setattr__(self,"dns_query",_domain(_text(self.dns_query,"dns_query",253)))
        if not isinstance(self.evidence,(tuple,list)) or any(not isinstance(x,ObservationEvidence) for x in self.evidence): raise ValueError("invalid communication evidence")
        object.__setattr__(self,"source",src); object.__setattr__(self,"destination",dst); object.__setattr__(self,"protocol",protocol); object.__setattr__(self,"evidence",tuple(self.evidence))

@dataclass(frozen=True)
class ThreatFinding:
    id:str; code:str; severity:str; title:str; description:str
    entities:tuple[str,...]; evidence:tuple[Mapping[str,Any],...]
    confidence:float; risk_score:float; classification:str; reasons:tuple[str,...]
    first_observed:Optional[str]=None; last_observed:Optional[str]=None
    def to_dict(self):
        return {"id":self.id,"code":self.code,"severity":self.severity,"title":self.title,"description":self.description,
                "entities":list(self.entities),"evidence":[dict(x) for x in self.evidence],"confidence":self.confidence,
                "risk_score":self.risk_score,"classification":self.classification,"reasons":list(self.reasons),
                "first_observed":self.first_observed,"last_observed":self.last_observed}

@dataclass(frozen=True)
class ThreatReport:
    snapshot_id:str; findings:tuple[ThreatFinding,...]; indicator_matches:tuple[Mapping[str,Any],...]
    baselines:Mapping[str,Any]; anomaly_summary:Mapping[str,int]
    affected_assets:tuple[Mapping[str,Any],...]; timeline:tuple[Mapping[str,Any],...]
    metadata:Mapping[str,Any]=field(default_factory=dict)
    def to_dict(self):
        return {"schema":{"name":"spectrascan-threat-intelligence","version":"1.0.0"},"snapshot_id":self.snapshot_id,
                "findings":[x.to_dict() for x in self.findings],"indicator_matches":[dict(x) for x in self.indicator_matches],
                "baselines":dict(self.baselines),"anomaly_summary":dict(self.anomaly_summary),
                "affected_assets":[dict(x) for x in self.affected_assets],"timeline":[dict(x) for x in self.timeline],
                "metadata":dict(self.metadata)}
    def to_json(self,indent=2):
        data=json.dumps(self.to_dict(),sort_keys=True,indent=indent,ensure_ascii=False,allow_nan=False)
        if len(data.encode())>MAX_REPORT_BYTES: raise ValueError("threat report exceeds output size limit")
        return data+"\n"
    def to_html(self):
        data=json.dumps(self.to_dict(),ensure_ascii=False,separators=(",",":"),allow_nan=False)
        if len(data.encode())>MAX_REPORT_BYTES: raise ValueError("threat report exceeds output size limit")
        safe=data.replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
        return _WORKBENCH.replace("__REPORT_DATA__",safe)

def _node_values(node,kind):
    keys={"ip":("ip","address","ip_address"),"domain":("domain","fqdn"),"hostname":("hostname","host","fqdn"),
          "md5":("md5",),"sha1":("sha1",),"sha256":("sha256","hash","file_hash"),"sha512":("sha512",)}[kind]
    values={node.label}
    if node.identity: values.add(node.identity)
    values.update(v for k in keys if isinstance((v:=node.attributes.get(k)),str))
    if kind == "ip" and isinstance(node.attributes.get("addresses"), list):
        values.update(value for value in node.attributes["addresses"] if isinstance(value, str))
    result=set()
    for value in values:
        try:
            if kind=="ip": result.add(str(ipaddress.ip_address(value.split("%",1)[0])))
            elif kind in {"domain","hostname"}: result.add(_domain(value))
            elif re.fullmatch(r"[a-fA-F0-9]+",value): result.add(value.lower())
        except (ValueError,UnicodeError): pass
    return result

def correlate_indicators(graph,indicators,now=None):
    rows=tuple(indicators)
    if len(rows)>MAX_INDICATORS: raise ValueError("indicator count exceeds analysis limit")
    current=_time(now,"now") if now else datetime.now(timezone.utc)
    matches=[]
    for item in rows:
        if not isinstance(item,ThreatIndicator): raise ValueError("indicators must contain ThreatIndicator values")
        expiry=_time(item.expires_at,"expires_at"); last=_time(item.last_seen,"last_seen")
        freshness="expired" if expiry and expiry<current else "stale" if last and (current-last).days>365 else "current"
        for node in graph.nodes:
            if item.value in _node_values(node,item.indicator_type):
                matches.append({"indicator":item.to_dict(),"entity_id":node.id,"match_type":"exact_normalized_value",
                    "classification":"confirmed_indicator_match" if freshness=="current" else "stale_indicator_match",
                    "freshness":freshness,"confidence":item.confidence if freshness=="current" else item.confidence*.5,
                    "evidence":[x.to_dict() for x in item.evidence]+[{"source":"topology snapshot","method":"exact normalized attribute match",
                    "snapshot_id":graph.snapshot_id,"entity_id":node.id}]})
    return tuple(sorted(matches,key=lambda x:(x["entity_id"],x["indicator"]["indicator_type"],x["indicator"]["value"])))

def build_behavioral_baseline(observations,max_observations=MAX_OBSERVATIONS):
    rows=tuple(observations)
    if isinstance(max_observations,bool) or not isinstance(max_observations,int) or not 1<=max_observations<=MAX_OBSERVATIONS: raise ValueError("invalid observation limit")
    if len(rows)>max_observations: raise ValueError("observation count exceeds analysis limit")
    peers,services,dns,hosts,host_bytes=Counter(),Counter(),Counter(),Counter(),Counter()
    for row in rows:
        if not isinstance(row,CommunicationObservation): raise ValueError("invalid communication observation")
        peers[(row.source,row.destination)]+=1; hosts[row.source]+=1; host_bytes[row.source]+=row.bytes_sent
        if row.destination_port is not None: services[(row.destination,row.destination_port,row.protocol)]+=1
        if row.dns_query: dns[(row.source,row.dns_query)]+=1
    return {"observation_count":len(rows),"known_peers":[list(x) for x in sorted(peers)],
            "peer_counts":{"|".join(k):v for k,v in sorted(peers.items())},
            "known_services":[list(x) for x in sorted(services)],
            "service_counts":{"|".join(map(str,k)):v for k,v in sorted(services.items())},
            "known_dns":[list(x) for x in sorted(dns)],"dns_counts":{"|".join(k):v for k,v in sorted(dns.items())},
            "host_observation_counts":dict(sorted(hosts.items())), "host_bytes_sent":dict(sorted(host_bytes.items()))}

def _segment(node):
    for key in ("segment_id","subnet","network"):
        value=node.attributes.get(key)
        if isinstance(value,str) and value.strip(): return value.strip()
    return "unassigned"

def _importance(node):
    if node is None: return .35
    value=node.attributes.get("criticality_score")
    if isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(float(value)): return max(0,min(1,float(value)))
    if node.attributes.get("critical") is True or node.attributes.get("sensitive") is True: return 1.0
    return {"database":.9,"directory":.9,"server":.75,"gateway":.8,"device":.55,"host":.4}.get(node.kind,.3)

def _finding(code,title,description,entities,evidence,confidence,anomaly,exposure,importance,reasons,first=None,last=None):
    components=(_score(confidence,"confidence"),_score(anomaly,"anomaly"),_score(exposure,"exposure"),_score(importance,"importance"))
    risk=round(100*(.35*components[0]+.25*components[1]+.20*components[2]+.20*components[3]),2)
    severity="critical" if risk>=80 else "high" if risk>=60 else "medium" if risk>=35 else "low"
    ids=tuple(sorted(set(entities)))
    return ThreatFinding(stable_entity_id("threat",f"{code}:{'|'.join(ids)}"),code,severity,title,description,ids,
        tuple(evidence),components[0],risk,"heuristic_lead",tuple(reasons),first,last)

def _flow_evidence(row,method):
    return {"source":"imported communication observation","method":method,"timestamp":row.timestamp,
            "source_address":row.source,"destination_address":row.destination,"destination_port":row.destination_port,
            "protocol":row.protocol,"dns_query":row.dns_query,"records":[x.to_dict() for x in row.evidence]}

def analyze_threats(graph,*,indicators=(),observations=(),baseline=None,previous_graph=None,investigation=None,intelligence=None,now=None):
    rows,indicators=tuple(observations),tuple(indicators)
    if len(rows)>MAX_OBSERVATIONS or len(indicators)>MAX_INDICATORS: raise ValueError("input count exceeds Phase G limits")
    if any(not isinstance(x,CommunicationObservation) for x in rows): raise ValueError("invalid communication observations")
    nodes={n.id:n for n in graph.nodes}; by_ip={}
    for node in graph.nodes:
        for value in _node_values(node,"ip"):
            if node.kind not in {"service","port"} or value not in by_ip:
                by_ip[value]=node
    matches=correlate_indicators(graph,indicators,now=now); findings=[]
    for match in matches:
        node=nodes[match["entity_id"]]; item=match["indicator"]
        findings.append(_finding("threat_indicator_match","Threat indicator matched an asset",
            "An imported indicator exactly matched a normalized asset attribute. Validate source reliability and current ownership.",
            [node.id],match["evidence"],match["confidence"],.15,.65,_importance(node),
            [f"Indicator source: {item['source']}",f"Freshness: {match['freshness']}","Exact match does not establish malicious activity."],
            item.get("first_seen"),item.get("last_seen")))
    baseline_data=dict(baseline) if baseline is not None else build_behavioral_baseline(rows)
    peers={tuple(x) for x in baseline_data.get("known_peers",[])}
    services={tuple(x) for x in baseline_data.get("known_services",[])}
    dns={tuple(x) for x in baseline_data.get("known_dns",[])}
    if baseline is not None:
        current_counts=Counter(row.source for row in rows)
        current_bytes=Counter()
        for row in rows: current_bytes[row.source]+=row.bytes_sent
        old_counts=baseline_data.get("host_observation_counts",{})
        old_bytes=baseline_data.get("host_bytes_sent",{})
        for address,count in sorted(current_counts.items()):
            previous=old_counts.get(address,0)
            threshold=max(5,int(previous*2)+1)
            if isinstance(previous,int) and not isinstance(previous,bool) and count>=threshold:
                node=by_ip.get(address); ident=node.id if node else stable_entity_id("host",address)
                related=[row for row in rows if row.source==address]
                findings.append(_finding("host_activity_surge","Host communication activity increased",
                    "The host generated substantially more communication observations than its supplied baseline. Check scheduled tasks, software updates and endpoint telemetry.",
                    [ident],[_flow_evidence(related[0],"host activity compared with baseline")],
                    .55,.8,.55,_importance(node),[f"Current observations: {count}",f"Baseline observations: {previous}",
                    "Activity volume is an anomaly signal, not proof of compromise."],
                    related[0].timestamp,related[-1].timestamp))
            previous_bytes=old_bytes.get(address,0)
            if isinstance(previous_bytes,int) and not isinstance(previous_bytes,bool) and previous_bytes>=0 and current_bytes[address]>max(1_000_000,previous_bytes*3):
                node=by_ip.get(address); ident=node.id if node else stable_entity_id("host",address)
                related=[row for row in rows if row.source==address]
                findings.append(_finding("host_traffic_volume_surge","Host traffic volume increased",
                    "The host's observed byte volume substantially exceeds its supplied baseline. Validate transfer purpose and endpoint telemetry.",
                    [ident],[_flow_evidence(related[0],"host byte volume compared with baseline")],
                    .55,.8,.65,_importance(node),[f"Current bytes: {current_bytes[address]}",f"Baseline bytes: {previous_bytes}"],
                    related[0].timestamp,related[-1].timestamp))
        for row in rows:
            src,dst=by_ip.get(row.source),by_ip.get(row.destination)
            sid=src.id if src else stable_entity_id("host",row.source); did=dst.id if dst else stable_entity_id("host",row.destination)
            importance=max(_importance(src),_importance(dst))
            if (row.source,row.destination) not in peers:
                external=not ipaddress.ip_address(row.destination).is_private
                findings.append(_finding("new_communication_peer","Previously unseen communication relationship",
                    "A communication pair was absent from the supplied baseline; validate whether the peer is expected.",
                    [sid,did],[_flow_evidence(row,"peer absent from baseline")],.55,.75,.8 if external else .45,importance,
                    ["New peer relative to supplied baseline","A single anomaly is not proof of compromise."],row.timestamp,row.timestamp))
            if row.destination_port is not None and (row.destination,row.destination_port,row.protocol) not in services:
                findings.append(_finding("new_service_communication","Previously unseen destination service",
                    "A destination service tuple was absent from the supplied baseline; confirm whether access is authorized.",
                    [sid,did],[_flow_evidence(row,"service tuple absent from baseline")],.5,.7,.8,importance,
                    ["New destination address/port/protocol tuple","Novelty alone is not a vulnerability."],row.timestamp,row.timestamp))
            if row.dns_query and (row.source,row.dns_query) not in dns:
                findings.append(_finding("new_dns_relationship","Previously unseen DNS relationship",
                    "A host queried a domain absent from the supplied DNS baseline; review ownership and endpoint context.",
                    [sid],[_flow_evidence(row,"DNS relationship absent from baseline")],.48,.7,.5,_importance(src),
                    ["New source-to-domain relationship","No domain reputation is inferred without an imported indicator."],row.timestamp,row.timestamp))
            if not ipaddress.ip_address(row.destination).is_private and not ipaddress.ip_address(row.destination).is_loopback:
                findings.append(_finding("external_communication","External communication observed",
                    "The asset communicated with an address classified as non-private; public routability does not imply maliciousness.",
                    [sid,did],[_flow_evidence(row,"destination classified as non-private")],.45,.25,.7,_importance(src),
                    ["External destination classification","Confirm allow-list, business purpose and destination ownership."],row.timestamp,row.timestamp))
    if previous_graph is not None:
        old_nodes={n.id:n for n in previous_graph.nodes}
        old_edges={e.id:e for e in previous_graph.edges}
        added_nodes=sorted(set(nodes)-set(old_nodes))
        removed_nodes=sorted(set(old_nodes)-set(nodes))
        added_edges=sorted({e.id for e in graph.edges}-set(old_edges))
        removed_edges=sorted(set(old_edges)-{e.id for e in graph.edges})
        if added_nodes or removed_nodes or added_edges or removed_edges:
            changed_entities=added_nodes[:100]+removed_nodes[:100]
            findings.append(_finding("historical_topology_change","Historical topology change detected",
                "The current snapshot differs from the supplied prior topology. Added or missing records require validation; absence does not prove an asset was removed or disabled.",
                changed_entities,
                [{"source":"Phase E topology comparison","method":"snapshot entity and relationship set difference",
                  "added_nodes":added_nodes[:100],"removed_nodes":removed_nodes[:100],
                  "added_edges":added_edges[:100],"removed_edges":removed_edges[:100]}],
                .7,.6,.45,max((_importance(nodes.get(x) or old_nodes.get(x)) for x in changed_entities),default=.35),
                [f"Added nodes: {len(added_nodes)}",f"Missing nodes: {len(removed_nodes)}",
                 f"Added relationships: {len(added_edges)}",f"Missing relationships: {len(removed_edges)}",
                 "Snapshot differences are not proof of an outage or compromise."]))
        previous={(n.label,n.attributes.get("port"),n.attributes.get("transport","tcp")) for n in previous_graph.nodes if n.kind in {"service","port"}}
        for node in graph.nodes:
            key=(node.label,node.attributes.get("port"),node.attributes.get("transport","tcp"))
            if node.kind in {"service","port"} and key not in previous:
                findings.append(_finding("new_service_exposure","Newly observed service exposure",
                    "A service node is present in the current topology but absent from the prior snapshot. Verify whether planned.",
                    [node.id],[e.to_dict() for e in node.evidence],node.confidence if node.confidence is not None else .65,
                    .7,.85,_importance(node),["Service absent from previous topology","Observation does not establish exploitability."]))
    for row in rows:
        src,dst=by_ip.get(row.source),by_ip.get(row.destination)
        if src and dst and _segment(src)!="unassigned" and _segment(dst)!="unassigned" and _segment(src)!=_segment(dst):
            findings.append(_finding("cross_segment_communication","Cross-segment communication observed",
                "Communication crossed two explicitly labelled segments. Compare with intended segmentation policy.",
                [src.id,dst.id],[_flow_evidence(row,"explicit segment metadata")],.55,.5,.65,
                max(_importance(src),_importance(dst)),[f"Source segment: {_segment(src)}",f"Destination segment: {_segment(dst)}"],
                row.timestamp,row.timestamp))
    for phase,report in (("phase_c_intelligence",intelligence),("phase_f_investigation",investigation)):
        if report is None: continue
        payload=report.to_dict() if hasattr(report,"to_dict") else report
        if not isinstance(payload,Mapping): raise ValueError(f"{phase} must be a report or mapping")
        for item in payload.get("findings",payload.get("risks",[])):
            if not isinstance(item,Mapping): continue
            entities=item.get("entities",[]); entities=[x for x in entities if isinstance(x,str)] if isinstance(entities,list) else []
            findings.append(_finding("correlated_prior_phase_finding","Prior-phase intelligence finding correlated",
                "An earlier SpectraScan finding was retained as supporting investigation context.",
                entities,[{"source":phase,"method":"correlated prior-phase finding","finding":dict(item)}],
                item.get("confidence",.5),.55,.55,max((_importance(nodes.get(x)) for x in entities),default=.35),
                [f"Source: {phase}","Prior-phase context is not independent confirmation."]))
        if phase=="phase_f_investigation":
            correlated_ids={entity for finding in findings for entity in finding.entities}
            for path in payload.get("attack_paths",[]):
                if not isinstance(path,Mapping): continue
                path_nodes=[x for x in path.get("nodes",[]) if isinstance(x,str)]
                if not set(path_nodes).intersection(correlated_ids): continue
                findings.append(_finding("correlated_attack_path","Threat lead intersects an analyzed attack path",
                    "An affected asset also appears in a Phase F attack-path analysis. This is a prioritization relationship, not proof that the path is exploitable or traversed.",
                    path_nodes,[{"source":"phase_f_investigation","method":"attack-path entity overlap","attack_path":dict(path)}],
                    path.get("confidence",.5),.65,.85,
                    max((_importance(nodes.get(x)) for x in path_nodes),default=.35),
                    ["Asset overlap with Phase F attack-path analysis","Attack paths may contain inferred relationships."]))
    # Composite compromise leads require multiple independent signal classes.
    signals=defaultdict(list)
    for item in findings:
        for entity in item.entities:
            signals[entity].append(item)
    anomaly_codes={"new_communication_peer","new_service_communication","new_dns_relationship",
                   "host_activity_surge","host_traffic_volume_surge","external_communication"}
    for entity,items in sorted(signals.items()):
        indicator_hits=[x for x in items if x.code=="threat_indicator_match"]
        anomalies=[x for x in items if x.code in anomaly_codes]
        if indicator_hits and anomalies:
            node=nodes.get(entity)
            support=indicator_hits+anomalies
            findings.append(_finding("potentially_compromised_infrastructure",
                "Multiple threat signals converge on an asset",
                "An imported threat indicator match and one or more behavioural or communication anomalies affect the same asset. Prioritize investigation; this correlation does not confirm compromise.",
                [entity],[e for item in support for e in item.evidence[:5]],
                max(x.confidence for x in indicator_hits),.95,.85,_importance(node),
                ["Exact imported indicator match",f"Correlated anomaly classes: {', '.join(sorted({x.code for x in anomalies}))}",
                 "Multi-signal correlation is a lead, not a compromise verdict."]))
    merged={}
    for item in findings:
        if item.id not in merged: merged[item.id]=item
        else:
            old=merged[item.id]
            merged[item.id]=ThreatFinding(old.id,old.code,old.severity,old.title,old.description,old.entities,
                old.evidence+item.evidence,max(old.confidence,item.confidence),max(old.risk_score,item.risk_score),
                old.classification,tuple(dict.fromkeys(old.reasons+item.reasons)),
                min(filter(None,(old.first_observed,item.first_observed)),default=None),
                max(filter(None,(old.last_observed,item.last_observed)),default=None))
    ordered=tuple(sorted(merged.values(),key=lambda x:(-x.risk_score,x.code,x.id))[:MAX_FINDINGS])
    affected=[]
    for ident in sorted({e for f in ordered for e in f.entities}):
        node=nodes.get(ident)
        affected.append({"entity_id":ident,"label":node.label if node else ident,"kind":node.kind if node else "unknown",
                         "criticality":_importance(node),"finding_ids":[f.id for f in ordered if ident in f.entities]})
    timeline=tuple(sorted(({"timestamp":f.first_observed or f.last_observed or "","finding_id":f.id,"code":f.code,"severity":f.severity}
                           for f in ordered),key=lambda x:(x["timestamp"],x["finding_id"])))
    return ThreatReport(graph.snapshot_id,ordered,matches,baseline_data,dict(Counter(f.code for f in ordered)),
        tuple(affected),timeline,{"analysis_mode":"offline","observations_analyzed":len(rows),"indicators_analyzed":len(indicators),
        "interpretation":"Findings are investigation leads; no finding alone proves compromise."})

def export_threat_workbench(report,path):
    target=Path(path)
    if target.exists() or target.is_symlink(): raise FileExistsError(str(target))
    target.parent.mkdir(parents=True,exist_ok=True)
    data=report.to_html()
    if len(data.encode())>MAX_REPORT_BYTES+100_000: raise ValueError("workbench exceeds output size limit")
    with target.open("x",encoding="utf-8",newline="\n") as stream: stream.write(data)
    return target

_WORKBENCH=r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SpectraScan — Threat Intelligence Workbench</title><style>
:root{color-scheme:dark;font:15px/1.5 system-ui;background:#10151d;color:#e8edf5}body{margin:0;padding:24px;max-width:1450px;margin-inline:auto}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}
.card,section{background:#192331;border:1px solid #2b3a4d;border-radius:12px;padding:16px}.metric{font-size:1.8rem;font-weight:700}
.layout{display:grid;grid-template-columns:1fr 1fr;gap:16px}.finding{border-top:1px solid #304052;padding:12px 0}
small{color:#9ba9bb}.pill{padding:2px 8px;border-radius:20px;background:#34465d}input,button{background:#25364a;color:inherit;border:1px solid #52677e;border-radius:7px;padding:8px}
canvas{width:100%;height:330px;background:#111b27;border-radius:8px}@media(max-width:800px){.layout{grid-template-columns:1fr}body{padding:12px}}
</style></head><body><header><div><h1>SpectraScan Threat Intelligence</h1><small id="snapshot"></small></div><button id="export">Export JSON report</button></header>
<div class="grid" id="metrics"></div><div class="layout"><section><h2>Affected asset relationships</h2><canvas id="graph" width="900" height="420"></canvas>
<small>Co-occurrence in findings is schematic, not a verified network path.</small></section><section><h2>Investigation timeline</h2><div id="timeline"></div></section></div>
<section><h2>Correlated findings</h2><input id="filter" type="search" placeholder="Filter findings"><div id="findings"></div></section>
<section><h2>Indicator matches</h2><div id="indicators"></div></section>
<script type="application/json" id="report">__REPORT_DATA__</script><script>
"use strict";const r=JSON.parse(document.getElementById("report").textContent),esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
document.getElementById("snapshot").textContent="Snapshot: "+r.snapshot_id;
document.getElementById("metrics").innerHTML=[["Findings",r.findings.length],["Affected assets",r.affected_assets.length],["Indicator matches",r.indicator_matches.length],["Observations",r.metadata.observations_analyzed||0]].map(x=>'<div class="card"><small>'+x[0]+'</small><div class="metric">'+x[1]+'</div></div>').join("");
function render(q=""){document.getElementById("findings").innerHTML=r.findings.filter(f=>(f.title+" "+f.description+" "+f.code).toLowerCase().includes(q.toLowerCase())).map(f=>'<article class="finding"><b>'+esc(f.title)+'</b> <span class="pill">'+esc(f.severity)+'</span><p>'+esc(f.description)+'</p><small>Risk '+f.risk_score+' · Confidence '+f.confidence+' · '+esc(f.code)+'</small><p>'+f.reasons.map(esc).join(" · ")+'</p></article>').join("")||"<p>No matching findings.</p>"}
render();document.getElementById("filter").addEventListener("input",e=>render(e.target.value));
document.getElementById("timeline").innerHTML=r.timeline.map(t=>'<p><b>'+esc(t.timestamp||"No timestamp")+'</b><br>'+esc(t.code)+' · '+esc(t.severity)+'</p>').join("")||"<p>No events.</p>";
document.getElementById("indicators").innerHTML=r.indicator_matches.map(m=>'<p><b>'+esc(m.indicator.value)+'</b> → '+esc(m.entity_id)+' <span class="pill">'+esc(m.classification)+'</span><br><small>'+esc(m.indicator.source)+' · '+esc(m.freshness)+'</small></p>').join("")||"<p>No matches.</p>";
const c=document.getElementById("graph"),x=c.getContext("2d"),a=r.affected_assets,p=a.map((v,i)=>({v,x:450+Math.cos(i*2*Math.PI/Math.max(a.length,1))*Math.min(300,a.length*24),y:210+Math.sin(i*2*Math.PI/Math.max(a.length,1))*130}));
x.strokeStyle="#637d9b";for(let i=0;i<p.length;i++)for(let j=i+1;j<p.length;j++)if(p[i].v.finding_ids.some(id=>p[j].v.finding_ids.includes(id))){x.beginPath();x.moveTo(p[i].x,p[i].y);x.lineTo(p[j].x,p[j].y);x.stroke()}
p.forEach(v=>{x.beginPath();x.arc(v.x,v.y,8+v.v.criticality*8,0,Math.PI*2);x.fillStyle=v.v.criticality>.7?"#d47a65":"#65a8d1";x.fill();x.fillStyle="#e8edf5";x.font="12px system-ui";x.fillText(v.v.label.slice(0,24),v.x+12,v.y+4)});
document.getElementById("export").addEventListener("click",()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:"application/json"})),a=document.createElement("a");a.href=u;a.download="spectrascan-threat-report.json";a.click();URL.revokeObjectURL(u)});
</script></body></html>"""
__all__=["ThreatIndicator","CommunicationObservation","ThreatFinding","ThreatReport","correlate_indicators",
         "build_behavioral_baseline","analyze_threats","export_threat_workbench"]
