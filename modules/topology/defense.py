"""Phase H defensive planning and remediation primitives."""
from __future__ import annotations
import ipaddress, json, math
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Iterable
from .models import NetworkGraph, stable_entity_id
from .threat import ThreatReport

STATUSES={"open","in_progress","blocked","resolved","verified","accepted"}
def _num(v,n,lo=0,hi=100):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(float(v)) or not lo<=v<=hi: raise ValueError(f"{n} out of range")
    return float(v)
def _rows(r):
    if isinstance(r,ThreatReport): return r.snapshot_id,r.findings
    if isinstance(r,Mapping) and isinstance(r.get("findings"),list): return str(r.get("snapshot_id","unknown")),r["findings"]
    raise ValueError("expected ThreatReport or findings mapping")
def _get(f,k,d=None): return f.get(k,d) if isinstance(f,Mapping) else getattr(f,k,d)
@dataclass(frozen=True)
class ResponseRecommendation:
    id:str; finding_id:str; action:str; targets:tuple[str,...]; severity:str; rationale:str; expected_impact:str; approval_required:bool=True; mode:str="simulation_only"; preconditions:tuple[str,...]=(); authorization_required:bool=True
    def to_dict(self): return {**self.__dict__,"targets":list(self.targets),"preconditions":list(self.preconditions)}
@dataclass(frozen=True)
class ResponsePlan:
    snapshot_id:str; recommendations:tuple[ResponseRecommendation,...]; mode:str
    def to_dict(self): return {"schema":"spectrascan-response-plan/1.0","snapshot_id":self.snapshot_id,"mode":self.mode,"execution":"planning_only","recommendations":[x.to_dict() for x in self.recommendations]}
def plan_response(report,*,mode="simulation_only",approval_required=True):
    if mode not in {"simulation_only","approval_required"}: raise ValueError("invalid response mode")
    if approval_required is not True: raise ValueError("all response plans must require explicit approval")
    sid,findings=_rows(report); out=[]
    for f in findings:
        fid=_get(f,"id"); code=_get(f,"code",""); targets=tuple(sorted(set(_get(f,"entities",()) or ())))
        if not targets: continue
        risk=_num(_get(f,"risk_score",0),"risk score")
        if risk>=85: action="isolate_asset"; why="High-risk correlated evidence warrants urgent owner investigation before containment."; impact="Isolation can interrupt dependent workloads and management access."; pre=("Confirm asset identity and owner","Map critical dependencies","Obtain explicit approval")
        elif code in {"new_service_exposure","new_service_communication"}: action="restrict_service"; why="New service exposure requires owner and policy validation."; impact="Restriction may interrupt legitimate clients."; pre=("Confirm approved clients","Review change window","Prepare rollback")
        elif code in {"external_communication","cross_segment_communication"}: action="review_policy"; why="Observed communication crosses an external or labelled segment boundary."; impact="Blocking may disrupt business integrations, DNS or updates."; pre=("Validate destination purpose","Review flow and firewall logs","Use narrow rules")
        else: action="investigate"; why="Validate provenance and correlate independent telemetry before disruptive action."; impact="Investigation is non-disruptive."; pre=("Validate evidence","Correlate endpoint and change records")
        out.append(ResponseRecommendation(stable_entity_id("response",fid+action),fid,action,targets,_get(f,"severity","medium"),why,impact,bool(approval_required),mode,pre))
    return ResponsePlan(sid,tuple(sorted(out,key=lambda x:(-{"critical":4,"high":3,"medium":2,"low":1}.get(x.severity,0),x.id))),mode)
@dataclass(frozen=True)
class FirewallRule:
    id:str; action:str; source:str="0.0.0.0/0"; destination:str="0.0.0.0/0"; protocol:str="any"; port_start:Optional[int]=None; port_end:Optional[int]=None; priority:int=100; enabled:bool=True
    def __post_init__(self):
        if not isinstance(self.id,str) or not self.id.strip(): raise ValueError("rule ID required")
        if self.action not in {"allow","deny"} or self.protocol not in {"any","tcp","udp","icmp","icmpv6"}: raise ValueError("invalid action or protocol")
        for k in ("source","destination"):
            try: object.__setattr__(self,k,str(ipaddress.ip_network(getattr(self,k),strict=False)))
            except ValueError as e: raise ValueError(f"invalid {k} CIDR") from e
        if self.port_start is not None or self.port_end is not None:
            a=self.port_start if self.port_start is not None else self.port_end; b=self.port_end if self.port_end is not None else self.port_start
            if self.protocol not in {"tcp","udp"} or any(isinstance(x,bool) or not isinstance(x,int) or not 1<=x<=65535 for x in (a,b)) or a>b: raise ValueError("invalid port range")
            object.__setattr__(self,"port_start",a); object.__setattr__(self,"port_end",b)
        if isinstance(self.priority,bool) or not isinstance(self.priority,int) or self.priority<0: raise ValueError("invalid priority")
        if not isinstance(self.enabled,bool): raise ValueError("enabled must be boolean")
    def to_dict(self): return dict(self.__dict__)
@dataclass(frozen=True)
class PolicyFinding:
    code:str; severity:str; rule_ids:tuple[str,...]; explanation:str; recommendation:str
    def to_dict(self): return dict(self.__dict__)
@dataclass(frozen=True)
class PolicyReport:
    findings:tuple[PolicyFinding,...]; proposed_rules:tuple[Mapping,...]
    def to_dict(self): return {"schema":"spectrascan-policy-analysis/1.0","findings":[x.to_dict() for x in self.findings],"proposed_rules":[dict(x) for x in self.proposed_rules]}
def _covers(a,b):
    if a.protocol not in {"any",b.protocol}: return False
    if a.port_start is not None and (b.port_start is None or a.port_start>b.port_start or a.port_end<b.port_end): return False
    try: return all(ipaddress.ip_network(x).version==ipaddress.ip_network(y).version and ipaddress.ip_network(x).supernet_of(ipaddress.ip_network(y)) for x,y in ((a.source,b.source),(a.destination,b.destination)))
    except ValueError: return False
def analyze_firewall_rules(rules:Iterable[FirewallRule]):
    rows=tuple(rules)
    if len(rows)>20000 or any(not isinstance(x,FirewallRule) for x in rows): raise ValueError("invalid or excessive firewall rules")
    if len({x.id for x in rows})!=len(rows): raise ValueError("duplicate rule IDs")
    active=sorted((x for x in rows if x.enabled),key=lambda x:(x.priority,x.id)); findings=[]; proposed=[]
    for i,r in enumerate(active):
        if r.action=="allow" and (r.source in {"0.0.0.0/0","::/0"} or r.destination in {"0.0.0.0/0","::/0"}) and r.port_start is None:
            findings.append(PolicyFinding("overly_permissive_rule","high",(r.id,),"Allow rule has unrestricted address scope and no port limit.","Replace with explicit source, destination, protocol and required ports.")); proposed.append({"based_on":r.id,"change":"narrow_scope","requires_review":True})
        for p in active[:i]:
            if _covers(p,r):
                code="shadowed_rule" if p.action!=r.action else "redundant_rule"
                findings.append(PolicyFinding(code,"high" if code=="shadowed_rule" else "low",(p.id,r.id),"An earlier rule fully covers this rule under supplied priority ordering.","Validate platform semantics, then consolidate or correct precedence.")); break
            if p.action!=r.action and _covers(r,p):
                findings.append(PolicyFinding("conflicting_overlap","medium",(p.id,r.id),"Overlapping rules have different actions; effective result depends on platform semantics.","Resolve overlap and document intended precedence."))
    return PolicyReport(tuple(findings),tuple(proposed))
@dataclass(frozen=True)
class ContainmentPlan:
    asset_id:str; state:str; dependent_assets:tuple[str,...]; critical_dependencies:tuple[str,...]; actions:tuple[str,...]; blockers:tuple[str,...]; verification:tuple[str,...]
    def to_dict(self): return {**self.__dict__,"dependent_assets":list(self.dependent_assets),"critical_dependencies":list(self.critical_dependencies),"actions":list(self.actions),"blockers":list(self.blockers),"verification":list(self.verification)}
def _critical(n):
    v=n.attributes.get("criticality_score")
    if isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(float(v)): return max(0,min(1,float(v)))
    return 1.0 if n.attributes.get("critical") or n.attributes.get("sensitive") else .35
def plan_containment(graph:NetworkGraph,asset_id:str,*,criticality_threshold=.75):
    _num(criticality_threshold,"threshold",0,1); nodes={n.id:n for n in graph.nodes}
    if asset_id not in nodes: raise ValueError("unknown asset")
    adj={x:set() for x in nodes}
    for e in graph.edges: adj[e.source].add(e.target); adj[e.target].add(e.source)
    seen={asset_id}; stack=[asset_id]
    while stack:
        for x in adj[stack.pop()]-seen: seen.add(x); stack.append(x)
    deps=tuple(sorted(seen-{asset_id})); critical=tuple(x for x in deps if _critical(nodes[x])>=criticality_threshold)
    blockers=tuple("Critical dependency requires owner review: "+x for x in critical)
    return ContainmentPlan(asset_id,"blocked_pending_review" if blockers else "ready_for_approval",deps,critical,("Confirm asset identity and owner","Capture pre-containment telemetry","Review dependency impact","Obtain explicit approval","Execute only through authorized external control plane"),blockers,("Verify intended traffic restriction","Check dependent service health","Record operator, timestamp and rollback result"))
@dataclass(frozen=True)
class RemediationTask:
    id:str; finding_id:str; title:str; action:str; asset_ids:tuple[str,...]; priority_score:float; status:str="open"; assignee:Optional[str]=None; due_at:Optional[str]=None; evidence:tuple[Mapping,...]=(); recurrence_count:int=1
    def __post_init__(self):
        _num(self.priority_score,"priority")
        if self.status not in STATUSES: raise ValueError("invalid task status")
        if self.due_at is not None:
            from datetime import datetime
            try: d=datetime.fromisoformat(self.due_at.replace("Z","+00:00"))
            except Exception as e: raise ValueError("invalid due date") from e
            if d.tzinfo is None: raise ValueError("due date requires timezone")
        if isinstance(self.recurrence_count,bool) or not isinstance(self.recurrence_count,int) or self.recurrence_count<1: raise ValueError("invalid recurrence")
    def to_dict(self): return {**self.__dict__,"asset_ids":list(self.asset_ids),"evidence":[dict(x) for x in self.evidence]}
def create_remediation_tasks(report,*,existing_tasks=()):
    _,findings=_rows(report); prior={x.finding_id:x for x in existing_tasks}
    if any(not isinstance(x,RemediationTask) for x in existing_tasks): raise ValueError("invalid existing task")
    out=[]
    for f in findings:
        fid=_get(f,"id"); risk=_num(_get(f,"risk_score",0),"risk"); old=prior.get(fid)
        action="isolate_asset" if risk>=85 else "restrict_service" if risk>=60 else "investigate"
        out.append(RemediationTask(stable_entity_id("remediate",fid),fid,_get(f,"title",_get(f,"code","Threat finding")),action,tuple(sorted(set(_get(f,"entities",()) or ()))),risk,old.status if old else "open",old.assignee if old else None,old.due_at if old else None,old.evidence if old else (),old.recurrence_count+1 if old else 1))
    return tuple(sorted(out,key=lambda x:(-x.priority_score,x.id)))
def update_remediation_task(task:RemediationTask,*,status=None,assignee=None,due_at=None,evidence=None):
    if status is not None and status not in STATUSES: raise ValueError("invalid status")
    if evidence is not None and not isinstance(evidence,Mapping): raise ValueError("evidence must be mapping")
    ev=task.evidence+((json.loads(json.dumps(evidence,sort_keys=True,allow_nan=False)),) if evidence is not None else ())
    return RemediationTask(task.id,task.finding_id,task.title,task.action,task.asset_ids,task.priority_score,status or task.status,task.assignee if assignee is None else assignee,task.due_at if due_at is None else due_at,ev,task.recurrence_count)
@dataclass(frozen=True)
class DefensiveValidation:
    baseline_snapshot_id:str; current_snapshot_id:str; removed_paths:tuple[Mapping,...]; remaining_paths:tuple[Mapping,...]; new_exposures:tuple[str,...]; posture_delta:Mapping
    def to_dict(self): return {"schema":"spectrascan-defensive-validation/1.0","baseline_snapshot_id":self.baseline_snapshot_id,"current_snapshot_id":self.current_snapshot_id,"removed_paths":[dict(x) for x in self.removed_paths],"remaining_paths":[dict(x) for x in self.remaining_paths],"new_exposures":list(self.new_exposures),"posture_delta":dict(self.posture_delta),"interpretation":"Snapshot absence is not proof of successful blocking; corroborate with fresh flow telemetry and service checks."}
def validate_defense(baseline:NetworkGraph,current:NetworkGraph,*,suspicious_edges=()):
    old={e.id:e for e in baseline.edges}; new={e.id:e for e in current.edges}; sus=set(suspicious_edges)
    removed=tuple({"edge_id":x,"source":old[x].source,"target":old[x].target} for x in sorted(sus&(old.keys()-new.keys())))
    remain=tuple({"edge_id":x,"source":old[x].source,"target":old[x].target} for x in sorted(sus&new.keys()))
    services={(n.label,n.attributes.get("port"),n.attributes.get("transport","tcp")) for n in baseline.nodes if n.kind in {"service","port"}}
    added=tuple(sorted(n.id for n in current.nodes if n.kind in {"service","port"} and (n.label,n.attributes.get("port"),n.attributes.get("transport","tcp")) not in services))
    return DefensiveValidation(baseline.snapshot_id,current.snapshot_id,removed,remain,added,{"edges_added":len(new.keys()-old.keys()),"edges_removed":len(old.keys()-new.keys()),"nodes_added":len({n.id for n in current.nodes}-{n.id for n in baseline.nodes}),"nodes_removed":len({n.id for n in baseline.nodes}-{n.id for n in current.nodes})})
@dataclass(frozen=True)
class DefenseReport:
    response_plan:ResponsePlan; policy_report:PolicyReport; containment_plans:tuple[ContainmentPlan,...]; remediation_tasks:tuple[RemediationTask,...]; validation:Optional[DefensiveValidation]=None
    def to_dict(self): return {"schema":"spectrascan-defense-workbench/1.0","response_plan":self.response_plan.to_dict(),"policy_report":self.policy_report.to_dict(),"containment_plans":[x.to_dict() for x in self.containment_plans],"remediation_tasks":[x.to_dict() for x in self.remediation_tasks],"validation":self.validation.to_dict() if self.validation else None}
    def to_json(self):
        s=json.dumps(self.to_dict(),sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)
        if len(s.encode())>24*1024*1024: raise ValueError("report exceeds size limit")
        return s+"\n"
    def to_html(self):
        payload=json.dumps(self.to_dict(),ensure_ascii=False,separators=(",",":"),allow_nan=False).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
        return _HTML.replace("__DATA__",payload)
def build_defense_report(threat_report,graph:NetworkGraph,*,rules=(),baseline=None,current=None,suspicious_edges=(),existing_tasks=(),mode="simulation_only"):
    plan=plan_response(threat_report,mode=mode); assets={x for r in plan.recommendations if r.action=="isolate_asset" for x in r.targets}
    containment=tuple(plan_containment(graph,x) for x in sorted(assets) if x in {n.id for n in graph.nodes})
    validation=validate_defense(baseline,current,suspicious_edges=suspicious_edges) if baseline is not None and current is not None else None
    return DefenseReport(plan,analyze_firewall_rules(rules),containment,create_remediation_tasks(threat_report,existing_tasks=existing_tasks),validation)
def export_defense_workbench(report:DefenseReport,path):
    p=Path(path)
    if p.exists() or p.is_symlink(): raise FileExistsError(str(p))
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("x",encoding="utf-8",newline="\n") as f: f.write(report.to_html())
    return p
_HTML="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SpectraScan Defense Workbench</title><style>body{font:15px/1.5 system-ui;background:#101722;color:#e8eef7;max-width:1200px;margin:2rem auto;padding:0 1rem}section,article{background:#1b2939;border:1px solid #35485e;border-radius:10px;padding:1rem;margin:1rem 0}small{color:#aab8c8}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem}h1,h2{color:#e9c98d}button{padding:.6rem 1rem;background:#344d68;color:white;border:0;border-radius:6px}</style><h1>Network Defense &amp; Response</h1><p>Offline planning only — no live controls are executed.</p><div class="grid" id="metrics"></div><section><h2>Response recommendations</h2><div id="responses"></div></section><section><h2>Firewall intelligence</h2><div id="policy"></div></section><section><h2>Containment dependency review</h2><div id="containment"></div></section><section><h2>Remediation tasks</h2><div id="tasks"></div></section><section><h2>Defensive validation</h2><pre id="validation"></pre></section><button id="export">Export JSON</button><script type="application/json" id="data">__DATA__</script><script>"use strict";const d=JSON.parse(document.getElementById("data").textContent),e=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));function list(id,a,fn){document.getElementById(id).innerHTML=a.map(fn).join("")||"<p>None</p>"}document.getElementById("metrics").innerHTML=[["Recommendations",d.response_plan.recommendations.length],["Policy findings",d.policy_report.findings.length],["Containment plans",d.containment_plans.length],["Tasks",d.remediation_tasks.length]].map(x=>"<article><small>"+x[0]+"</small><h2>"+x[1]+"</h2></article>").join("");list("responses",d.response_plan.recommendations,x=>"<article><b>"+e(x.action)+"</b> "+e(x.severity)+"<p>"+e(x.rationale)+"</p><small>"+e(x.expected_impact)+"</small></article>");list("policy",d.policy_report.findings,x=>"<article><b>"+e(x.code)+"</b><p>"+e(x.explanation)+"</p></article>");list("containment",d.containment_plans,x=>"<article><b>"+e(x.asset_id)+"</b> "+e(x.state)+"<p>"+x.blockers.map(e).join("; ")+"</p></article>");list("tasks",d.remediation_tasks,x=>"<article><b>"+e(x.title)+"</b> "+e(x.status)+" · "+x.priority_score+"</article>");document.getElementById("validation").textContent=JSON.stringify(d.validation,null,2);document.getElementById("export").onclick=()=>{let u=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:"application/json"})),a=document.createElement("a");a.href=u;a.download="spectrascan-defense-report.json";a.click();URL.revokeObjectURL(u)};</script></html>"""
__all__=["ResponseRecommendation","ResponsePlan","plan_response","FirewallRule","PolicyFinding","PolicyReport","analyze_firewall_rules","ContainmentPlan","plan_containment","RemediationTask","create_remediation_tasks","update_remediation_task","DefensiveValidation","validate_defense","DefenseReport","build_defense_report","export_defense_workbench"]
