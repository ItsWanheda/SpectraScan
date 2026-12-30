"""Phase I offline continuous assurance and security operations."""
from __future__ import annotations
import html,ipaddress,json,math,os,tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any,Iterable,Mapping,Optional
from .models import NetworkGraph,stable_entity_id
from .history import compare_snapshots
from .threat import ThreatReport
MAX_POLICIES=2000
def _json(v):
    try:return json.loads(json.dumps(v,sort_keys=True,allow_nan=False))
    except (TypeError,ValueError) as e:raise ValueError("value must be finite JSON data") from e
def _public(v):
    try:return ipaddress.ip_address(str(v).split("%",1)[0]).is_global
    except ValueError:return False
def _addresses(n):
    out=[]
    for k in ("ip","address","ip_address","ipv4","ipv6"):
        v=n.attributes.get(k)
        if isinstance(v,str):out.append(v)
        elif isinstance(v,(list,tuple)):out.extend(x for x in v if isinstance(x,str))
    if n.kind in {"host","device","gateway","interface"}:out.extend(x for x in (n.label,n.identity) if isinstance(x,str))
    return tuple(sorted(set(out)))
def _importance(n):
    v=n.attributes.get("criticality_score")
    if isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(float(v)):return max(0,min(100,float(v)*100 if v<=1 else float(v)))
    if n.attributes.get("critical") is True or n.attributes.get("sensitive") is True:return 90.
    return {"gateway":75.,"device":55.,"host":40.,"service":45.,"port":45.}.get(n.kind,25.)
@dataclass(frozen=True)
class SecurityEvent:
    id:str;code:str;severity:str;title:str;entity_ids:tuple[str,...];snapshot_id:str;details:Mapping[str,Any]
    def to_dict(self):return {**self.__dict__,"entity_ids":list(self.entity_ids),"details":dict(self.details)}
@dataclass(frozen=True)
class MonitoringReport:
    baseline_snapshot_id:str;current_snapshot_id:str;events:tuple[SecurityEvent,...];diff:Mapping[str,Any]
    def to_dict(self):return {"schema":"spectrascan-continuous-monitoring/1.0","baseline_snapshot_id":self.baseline_snapshot_id,"current_snapshot_id":self.current_snapshot_id,"events":[x.to_dict() for x in self.events],"diff":dict(self.diff)}
def monitor_topology(baseline:NetworkGraph,current:NetworkGraph,*,expected_relationships=(),available_assets=None):
    d=compare_snapshots(baseline,current);old={n.id:n for n in baseline.nodes};new={n.id:n for n in current.nodes};expected={tuple(x) for x in expected_relationships};events=[]
    def emit(code,sev,title,ids,details):
        ids=tuple(sorted(set(ids)));events.append(SecurityEvent(stable_entity_id("event",current.snapshot_id+code+":".join(ids)),code,sev,title,ids,current.snapshot_id,_json(details)))
    for ident in d.added_nodes:
        n=new[ident];emit("asset_discovered","medium","New network asset discovered",(ident,),{"kind":n.kind,"label":n.label})
        if n.kind in {"service","port"}:emit("service_exposed","high" if n.attributes.get("externally_exposed") else "medium","New service or port appeared",(ident,),{"port":n.attributes.get("port")})
    for ident in d.removed_nodes:emit("asset_not_observed","info","Asset absent from current snapshot",(ident,),{"interpretation":"Not observed is not proof of offline or deletion."})
    for ident in d.added_edges:
        e=next(x for x in current.edges if x.id==ident);unexpected=bool(expected) and (e.source,e.target,e.relationship) not in expected
        emit("unexpected_relationship" if unexpected else "relationship_added","high" if unexpected else "medium","New topology relationship",(e.source,e.target),{"edge_id":ident,"relationship":e.relationship})
    for ident in d.removed_edges:
        e=next(x for x in baseline.edges if x.id==ident);emit("relationship_not_observed","info","Relationship absent from current snapshot",(e.source,e.target),{"edge_id":ident,"interpretation":"Absence does not prove a control blocked traffic."})
    if available_assets is not None:
        if not isinstance(available_assets,Mapping):raise ValueError("available_assets must be a mapping")
        for ident,state in available_assets.items():
            if state is not True and state is not False and state is not None:raise ValueError("availability must be true, false or null")
            if ident in new and state is False:emit("asset_unavailable","high","Caller-supplied availability check failed",(ident,),{"source":"availability input"})
    order={"critical":4,"high":3,"medium":2,"low":1,"info":0}
    return MonitoringReport(baseline.snapshot_id,current.snapshot_id,tuple(sorted(events,key=lambda x:(-order[x.severity],x.code,x.id))),d.to_dict())
@dataclass(frozen=True)
class PostureFinding:
    id:str;code:str;severity:str;asset_ids:tuple[str,...];title:str;rationale:str;evidence:tuple[Mapping[str,Any],...];risk_score:float
    def to_dict(self):return {**self.__dict__,"asset_ids":list(self.asset_ids),"evidence":[dict(x) for x in self.evidence]}
@dataclass(frozen=True)
class PostureReport:
    snapshot_id:str;score:float;grade:str;asset_scores:tuple[Mapping[str,Any],...];findings:tuple[PostureFinding,...];control_coverage:Mapping[str,Any];history:tuple[Mapping[str,Any],...]=()
    def to_dict(self):return {"schema":"spectrascan-security-posture/1.0","snapshot_id":self.snapshot_id,"score":self.score,"grade":self.grade,"asset_scores":[dict(x) for x in self.asset_scores],"findings":[x.to_dict() for x in self.findings],"control_coverage":dict(self.control_coverage),"history":[dict(x) for x in self.history]}
def assess_posture(graph:NetworkGraph,*,threat_report=None,policy_report=None,control_results=None,previous_reports=()):
    if threat_report and threat_report.snapshot_id!=graph.snapshot_id:raise ValueError("threat report snapshot mismatch")
    trisk={}
    if threat_report:
        for f in threat_report.findings:
            for a in f.entities:trisk[a]=max(trisk.get(a,0),float(f.risk_score))
    rows=[];findings=[]
    for n in graph.nodes:
        exposed=n.kind in {"service","port"} and (n.attributes.get("externally_exposed") is True or any(_public(x) for x in _addresses(n)))
        misconfigured=any(n.attributes.get(k) is True for k in ("misconfigured","configuration_invalid","policy_violation"))
        risk=max(trisk.get(n.id,0),65 if exposed else 0,70 if misconfigured else 0)
        score=max(0,100-risk*.65-_importance(n)*.08)
        rows.append({"asset_id":n.id,"kind":n.kind,"label":n.label,"criticality":_importance(n),"risk_score":round(risk,2),"posture_score":round(score,2)})
        for code,condition,title in (("external_exposure",exposed,"Externally exposed asset"),("asset_misconfiguration",misconfigured,"Explicit misconfiguration signal"),("threat_intelligence_risk",n.id in trisk,"Threat intelligence finding")):
            if condition:
                findings.append(PostureFinding(stable_entity_id("posture",graph.snapshot_id+code+n.id),code,"critical" if risk>=80 else "high",(n.id,),title,"Evidence-backed risk signal; validate against authoritative configuration and telemetry.",({"snapshot_id":graph.snapshot_id,"asset_id":n.id,"attributes":dict(n.attributes)},),risk))
    for f in getattr(policy_report,"findings",()) if policy_report else ():
        findings.append(PostureFinding(stable_entity_id("posture",graph.snapshot_id+f.code+str(f.rule_ids)),f.code,f.severity,tuple(f.rule_ids),f.code,f.explanation,({"source":"configuration policy analysis"},),{"critical":90,"high":75,"medium":50,"low":20}.get(f.severity,30)))
    score=round(sum(x["posture_score"] for x in rows)/len(rows),2) if rows else 100.;grade="A" if score>=90 else "B" if score>=80 else "C" if score>=70 else "D" if score>=60 else "F"
    controls=dict(control_results or {})
    if any(not isinstance(k,str) or (v is not True and v is not False and v is not None) for k,v in controls.items()):raise ValueError("control results must be boolean or null")
    known=[x for x in controls.values() if x is not None]
    coverage={"total":len(controls),"verified":sum(x is True for x in known),"failed":sum(x is False for x in known),"unknown":sum(x is None for x in controls.values()),"coverage_percent":round(100*sum(x is True for x in known)/len(controls),2) if controls else None}
    history=[{"snapshot_id":x.snapshot_id,"score":x.score,"grade":x.grade} for x in previous_reports];history.append({"snapshot_id":graph.snapshot_id,"score":score,"grade":grade})
    return PostureReport(graph.snapshot_id,score,grade,tuple(rows),tuple(sorted(findings,key=lambda x:(-x.risk_score,x.id))),coverage,tuple(history))
@dataclass(frozen=True)
class SecurityPolicy:
    id:str;title:str;description:str;selector:Mapping[str,Any];requirement:str;severity:str="medium";expected:Any=None
    def __post_init__(self):
        if not isinstance(self.id,str) or not self.id.strip() or self.severity not in {"critical","high","medium","low","info"} or not isinstance(self.selector,Mapping):raise ValueError("invalid security policy")
        _json(self.selector);_json(self.expected)
@dataclass(frozen=True)
class ComplianceFinding:
    id:str;policy_id:str;asset_id:str;severity:str;code:str;title:str;expected:Any;actual:Any;evidence:Mapping[str,Any];status:str="open"
    def to_dict(self):return {**self.__dict__,"evidence":dict(self.evidence)}
@dataclass(frozen=True)
class ComplianceReport:
    snapshot_id:str;benchmark:str;findings:tuple[ComplianceFinding,...];evaluated_assets:int;passed:int;failed:int;not_applicable:int
    def to_dict(self):return {"schema":"spectrascan-compliance/1.0","snapshot_id":self.snapshot_id,"benchmark":self.benchmark,"evaluated_assets":self.evaluated_assets,"passed":self.passed,"failed":self.failed,"not_applicable":self.not_applicable,"findings":[x.to_dict() for x in self.findings]}
def cis_inspired_network_policies():
    """Return a conservative, configurable CIS-inspired starter policy pack (not an official CIS benchmark)."""
    return (SecurityPolicy("network-exposure-restricted","Restrict exposed services","Services should not be marked externally exposed by default",{"kind":"service","attribute":"externally_exposed","equals":True},"Review and restrict externally exposed services","high",False),SecurityPolicy("network-insecure-protocols-disabled","Disable insecure protocols","Insecure protocol markers should be disabled",{"kind":"service","attribute":"insecure_protocol","equals":True},"Disable insecure protocols or document an exception","high",False),SecurityPolicy("network-encryption-enabled","Require service encryption","Services should explicitly enable encryption",{"kind":"service","attribute":"encryption_enabled"},"Enable encryption for supported services","high",True),SecurityPolicy("network-default-credentials-disabled","Disable default credentials","Assets should not permit default credentials",{"kind":"host","attribute":"default_credentials_enabled","equals":True},"Remove default credentials and rotate secrets","critical",False),SecurityPolicy("network-management-authentication","Require management authentication","Management services should require authentication",{"kind":"service","attribute":"management_service","equals":True},"Require strong authentication for management services","critical",True))
def evaluate_compliance(graph:NetworkGraph,policies:Iterable[SecurityPolicy],*,benchmark="custom",remediation_status=None,baseline:Optional[NetworkGraph]=None):
    ps=tuple(policies)
    if len(ps)>MAX_POLICIES or any(not isinstance(p,SecurityPolicy) for p in ps) or len({p.id for p in ps})!=len(ps):raise ValueError("invalid or duplicate policies")
    if not isinstance(benchmark,str) or not benchmark.strip():raise ValueError("benchmark must be non-empty text")
    status=dict(remediation_status or {});findings=[];passed=failed=na=0
    for p in ps:
        matched=[n for n in graph.nodes if (not p.selector.get("kind") or n.kind==p.selector["kind"]) and (not p.selector.get("attribute") or p.selector["attribute"] in n.attributes) and (p.selector.get("equals") is None or n.attributes.get(p.selector.get("attribute"))==p.selector["equals"])]
        if not matched:na+=1;continue
        for n in matched:
            key=p.selector.get("attribute");actual=n.attributes.get(key) if key else None
            if actual==p.expected:passed+=1;continue
            state=status.get(p.id+":"+n.id,"open")
            if state not in {"open","in_progress","blocked","resolved","verified","accepted"}:raise ValueError("invalid remediation state")
            failed+=1;findings.append(ComplianceFinding(stable_entity_id("compliance",graph.snapshot_id+p.id+n.id),p.id,n.id,p.severity,"policy_violation",p.title,p.expected,actual,{"snapshot_id":graph.snapshot_id,"requirement":p.requirement,"attribute":key},state))
    if baseline is not None:
        drift=compare_snapshots(baseline,graph)
        for item in drift.changed_nodes:
            changes=item.get("changes",{})
            if "attributes" in changes:
                failed+=1
                findings.append(ComplianceFinding(stable_entity_id("compliance",graph.snapshot_id+"configuration-drift"+item["id"]),"configuration-drift",item["id"],"medium","configuration_drift","Network configuration changed",changes["attributes"].get("before"),changes["attributes"].get("after"),{"baseline_snapshot_id":baseline.snapshot_id,"current_snapshot_id":graph.snapshot_id,"changed_fields":sorted(changes)},"open"))
    return ComplianceReport(graph.snapshot_id,benchmark,tuple(findings),len(graph.nodes),passed,failed,na)
@dataclass(frozen=True)
class AttackSurfaceAsset:
    asset_id:str;label:str;kind:str;exposure:str;addresses:tuple[str,...];ports:tuple[int,...];services:tuple[str,...];relationships:tuple[str,...];threat_risk:float;newly_exposed:bool=False
    def to_dict(self):return {**self.__dict__,"addresses":list(self.addresses),"ports":list(self.ports),"services":list(self.services),"relationships":list(self.relationships)}
@dataclass(frozen=True)
class AttackSurfaceReport:
    snapshot_id:str;assets:tuple[AttackSurfaceAsset,...];external_count:int;internal_count:int;new_asset_ids:tuple[str,...];expansion:tuple[Mapping[str,Any],...]
    def to_dict(self):return {"schema":"spectrascan-attack-surface/1.0","snapshot_id":self.snapshot_id,"assets":[x.to_dict() for x in self.assets],"external_count":self.external_count,"internal_count":self.internal_count,"new_asset_ids":list(self.new_asset_ids),"expansion":[dict(x) for x in self.expansion]}
def inventory_attack_surface(graph:NetworkGraph,*,previous=None,threat_report=None):
    if threat_report and threat_report.snapshot_id!=graph.snapshot_id:raise ValueError("threat report snapshot mismatch")
    risk={}
    if threat_report:
        for f in threat_report.findings:
            for a in f.entities:risk[a]=max(risk.get(a,0),float(f.risk_score))
    old={n.id for n in previous.nodes} if previous else set();adj={}
    for e in graph.edges:adj.setdefault(e.source,[]).append(e.id);adj.setdefault(e.target,[]).append(e.id)
    rows=[]
    for n in graph.nodes:
        addresses=_addresses(n);external=n.attributes.get("externally_exposed") is True or any(_public(x) for x in addresses);ports=set();services=set()
        port=n.attributes.get("port")
        if isinstance(port,int) and not isinstance(port,bool) and 1<=port<=65535:ports.add(port)
        for e in graph.edges:
            if n.id in (e.source,e.target):
                for k in ("port","destination_port"):
                    v=e.attributes.get(k)
                    if isinstance(v,int) and not isinstance(v,bool) and 1<=v<=65535:ports.add(v)
                if e.relationship in {"provides","hosts","listens_on","exposes"}:services.add(e.relationship)
        if n.kind=="service":services.add(n.label)
        if n.kind not in {"host","device","gateway","interface","service","port"}:continue
        rows.append(AttackSurfaceAsset(n.id,n.label,n.kind,"external" if external else "internal",addresses,tuple(sorted(ports)),tuple(sorted(services)),tuple(sorted(adj.get(n.id,()))),risk.get(n.id,0),n.id not in old if previous else False))
    rows=tuple(sorted(rows,key=lambda x:(x.exposure,x.label,x.asset_id)));new=tuple(x.asset_id for x in rows if x.newly_exposed)
    return AttackSurfaceReport(graph.snapshot_id,rows,sum(x.exposure=="external" for x in rows),sum(x.exposure=="internal" for x in rows),new,tuple({"asset_id":x.asset_id,"exposure":x.exposure,"ports":list(x.ports),"threat_risk":x.threat_risk} for x in rows if x.newly_exposed))
@dataclass(frozen=True)
class ControlVerification:
    control_id:str;state:str;confidence:float;expected:Any;observed:Any;evidence:tuple[Mapping[str,Any],...];regression:bool=False
    def to_dict(self):return {**self.__dict__,"evidence":[dict(x) for x in self.evidence]}
@dataclass(frozen=True)
class ControlVerificationReport:
    snapshot_id:str;controls:tuple[ControlVerification,...];verified:int;failed:int;unknown:int
    def to_dict(self):return {"schema":"spectrascan-control-verification/1.0","snapshot_id":self.snapshot_id,"verified":self.verified,"failed":self.failed,"unknown":self.unknown,"controls":[x.to_dict() for x in self.controls]}
def verify_security_controls(graph:NetworkGraph,controls:Iterable[Mapping[str,Any]],*,previous=None):
    specs=tuple(controls)
    if len(specs)>MAX_POLICIES:raise ValueError("control count exceeds limit")
    prior={x.control_id:x for x in previous.controls} if previous else {};edges={(e.source,e.target,e.relationship) for e in graph.edges};ids={e.id for e in graph.edges};nodes={n.id:n for n in graph.nodes};out=[]
    for c in specs:
        if not isinstance(c,Mapping) or not isinstance(c.get("id"),str):raise ValueError("invalid control definition")
        ident=c["id"];kind=c.get("type");expected=_json(c.get("expected"));observed=None;state="unknown";confidence=0.
        if kind in {"relationship_absent","relationship_present"}:
            observed=(c.get("source"),c.get("target"),c.get("relationship","communicates")) in edges
            state=("failed" if observed else "verified") if kind=="relationship_absent" else ("verified" if observed else "failed");confidence=.9
        elif kind=="edge_absent":
            observed=c.get("edge_id") in ids;state="failed" if observed else "verified";confidence=.9
        elif kind=="attribute_equals":
            n=nodes.get(c.get("asset_id"))
            if n is not None:observed=n.attributes.get(c.get("attribute"));state="verified" if observed==expected else "failed";confidence=.95
        elif kind=="external_exposure_absent":
            n=nodes.get(c.get("asset_id"))
            if n is not None:observed=n.attributes.get("externally_exposed") is True or any(_public(x) for x in _addresses(n));state="failed" if observed else "verified";confidence=.8
        else:raise ValueError("unsupported control type")
        old=prior.get(ident);regression=bool(old and old.state=="verified" and state=="failed")
        out.append(ControlVerification(ident,state,confidence,expected,observed,({"snapshot_id":graph.snapshot_id,"control_type":kind,"observation":observed},),regression))
    if len({x.control_id for x in out})!=len(out):raise ValueError("duplicate control IDs")
    return ControlVerificationReport(graph.snapshot_id,tuple(out),sum(x.state=="verified" for x in out),sum(x.state=="failed" for x in out),sum(x.state=="unknown" for x in out))
@dataclass(frozen=True)
class SecurityOperationsReport:
    posture:PostureReport;monitoring:Optional[MonitoringReport];compliance:Optional[ComplianceReport];attack_surface:AttackSurfaceReport;controls:ControlVerificationReport
    def to_dict(self):return {"schema":"spectrascan-security-operations/1.0","posture":self.posture.to_dict(),"monitoring":self.monitoring.to_dict() if self.monitoring else None,"compliance":self.compliance.to_dict() if self.compliance else None,"attack_surface":self.attack_surface.to_dict(),"controls":self.controls.to_dict()}
    def to_json(self):
        s=json.dumps(self.to_dict(),sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)
        if len(s.encode())>32*1024*1024:raise ValueError("report exceeds size limit")
        return s+"\n"
    def to_html(self):
        data=json.dumps(self.to_dict(),ensure_ascii=False,separators=(",",":"),allow_nan=False).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
        return _HTML.replace("__DATA__",data)
_HTML="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SpectraScan Security Operations</title><style>body{font:15px system-ui;margin:2rem;background:#101820;color:#e8eef2}main{max-width:1100px;margin:auto}section{background:#1b2933;padding:1rem;margin:1rem 0;border-radius:10px}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><main><h1>SpectraScan · Security Operations</h1><p>Offline assessment from supplied evidence. No live controls were changed.</p><section><h2>Posture</h2><p id="score"></p></section><section><h2>Events</h2><pre id="events"></pre></section><section><h2>Attack surface</h2><pre id="surface"></pre></section><section><h2>Compliance and controls</h2><pre id="checks"></pre></section><section><h2>Full report</h2><pre id="data"></pre><button id="export">Export JSON</button></section></main><script type="application/json" id="payload">__DATA__</script><script>const d=JSON.parse(document.getElementById('payload').textContent),e=id=>document.getElementById(id);e('score').textContent=d.posture.score+'/100 · '+d.posture.grade;e('events').textContent=JSON.stringify(d.monitoring?.events||[],null,2);e('surface').textContent=JSON.stringify(d.attack_surface.assets,null,2);e('checks').textContent=JSON.stringify({compliance:d.compliance,controls:d.controls},null,2);const raw=JSON.stringify(d,null,2);e('data').textContent=raw;e('export').onclick=()=>{const a=document.createElement('a'),u=URL.createObjectURL(new Blob([raw],{type:'application/json'}));a.href=u;a.download='spectrascan-security-operations.json';a.click();URL.revokeObjectURL(u)};</script></html>"""
def build_security_operations_report(graph:NetworkGraph,*,baseline=None,expected_relationships=(),available_assets=None,threat_report=None,policy_report=None,policies=(),benchmark="custom",control_definitions=(),previous_controls=None,previous_posture=()):
    controls=tuple(control_definitions)
    verified=verify_security_controls(graph,controls,previous=previous_controls)
    control_results={x.control_id:(True if x.state=="verified" else False if x.state=="failed" else None) for x in verified.controls}
    posture=assess_posture(graph,threat_report=threat_report,policy_report=policy_report,control_results=control_results,previous_reports=previous_posture)
    return SecurityOperationsReport(posture,monitor_topology(baseline,graph,expected_relationships=expected_relationships,available_assets=available_assets) if baseline else None,evaluate_compliance(graph,policies,benchmark=benchmark,baseline=baseline) if policies or baseline else None,inventory_attack_surface(graph,previous=baseline,threat_report=threat_report),verified)
def export_security_operations_report(report:SecurityOperationsReport,path):
    target=Path(path)
    if target.exists() or target.is_symlink():raise FileExistsError(str(target))
    target.parent.mkdir(parents=True,exist_ok=True);fd,tmp=tempfile.mkstemp(prefix=".spectrascan-",suffix=".tmp",dir=target.parent)
    try:
        with os.fdopen(fd,"wb") as f:f.write(report.to_html().encode());f.flush();os.fsync(f.fileno())
        os.link(tmp,target)
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass
    return target
