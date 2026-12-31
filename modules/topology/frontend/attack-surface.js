// K25 attack surface visualization. Uses only supplied service/finding evidence.
let attackSurfaceFilter="all",attackSurfaceQuery="";
function attackSurfaceText(value){return String(value??"").trim();}
function attackSurfaceNorm(value){return attackSurfaceText(value).toLowerCase().replaceAll("_","-").replaceAll(" ","-");}
function attackSurfaceExternalLabel(service){
 const labels=[service.exposure,service.exposure_status,service.exposure_scope,service.reachability,service.network_scope,service.visibility].map(attackSurfaceNorm);
 const positive=new Set(["internet-facing","internet-exposed","external","external-facing","public","public-facing","publicly-exposed"]);
 return [service.internet_facing,service.internet_exposed,service.externally_reachable,service.publicly_exposed].some(value=>value===true)||labels.some(value=>positive.has(value));
}
function attackSurfaceExternalVantageClaimRecord(record){
 if(record?.external_vantage===true||record?.verified_external_vantage===true||record?.details?.external_vantage===true)return true;
 const d=record?.details&&typeof record.details==="object"?record.details:{};
 const named=[record?.vantage,record?.observer,record?.observer_type,record?.observer_role,record?.network_position,
  d.vantage,d.observer_type,d.observer_role,d.network_position].map(attackSurfaceNorm);
 const explicit=new Set(["external","internet","public","outside","off-network","external-vantage","internet-vantage","public-vantage"]);
 if(named.some(value=>explicit.has(value)))return true;
 const descriptions=[record?.source,record?.method,d.source,d.method].map(attackSurfaceNorm);
 return descriptions.some(value=>/(?:^|-)(?:external|internet|public)-(?:vantage|observer|scan|probe|perspective)(?:-|$)/.test(value));
}
function attackSurfaceExternalVantageClaimed(service){
 const evidence=Array.isArray(service.evidence)?service.evidence:[];
 return evidence.length>0&&(attackSurfaceExternalVantageClaimRecord(service)||evidence.some(attackSurfaceExternalVantageClaimRecord));
}
function attackSurfaceReachability(service){
 const state=attackSurfaceNorm(service.state||service.status||service.reachability_state);
 const exposure=attackSurfaceNorm(service.exposure||service.exposure_status||service.reachability);
 return ["open","reachable","listening","network-reachable","externally-reachable"].includes(state)||
  ["network-reachable","reachable","open"].includes(exposure);
}
function attackSurfaceKey(address,transport,port){return attackSurfaceText(address)+"|"+attackSurfaceNorm(transport||"tcp")+"|"+String(Number(port));}
function attackSurfaceIndexes(){
 const hosts=new Map(),serviceNodes=new Map();
 for(const node of nodes){
  const a=node.attributes||{};
  if(node.kind==="host"){
   const values=[node.identity?.startsWith("ip:")?node.identity.slice(3):node.identity,a.address,a.ip,
    ...(Array.isArray(a.addresses)?a.addresses:[])];
   for(const value of values)if(value&&!hosts.has(String(value)))hosts.set(String(value),node);
  }
  if(node.kind==="service"||node.kind==="port"){
   let address=attackSurfaceText(a.address||a.ip||a.host_address),port=Number(a.port||a.destination_port);
   let transport=attackSurfaceNorm(a.transport||a.protocol||"");
   const identity=String(node.identity||"").match(/^(.*):(tcp|udp):(\d+)$/i);
   if(identity){address=address||identity[1];transport=transport||attackSurfaceNorm(identity[2]);port=Number.isFinite(port)&&port>0?port:Number(identity[3]);}
   if(address&&Number.isInteger(port)&&port>0&&port<=65535)serviceNodes.set(attackSurfaceKey(address,transport,port),node);
  }
 }
 const findingIndex=new Map();
 for(const finding of findings.filter(advancedFindingMatches)){
  for(const id of Array.isArray(finding.entities)?finding.entities:[]){
   if(!findingIndex.has(id))findingIndex.set(id,[]);
   findingIndex.get(id).push(finding);
  }
 }
 return {hosts,serviceNodes,findingIndex};
}
function attackSurfaceCandidates(indexes){
 const candidates=services.filter(advancedServiceMatches).map(service=>{
  const address=attackSurfaceText(service.address||service.target||service.host||service.ip);
  const key=attackSurfaceKey(address,service.transport||service.protocol||"tcp",service.port);
  return {...service,_surfaceAddress:address,_surfaceNode:indexes.serviceNodes.get(key)||null};
 });
 const known=new Set(candidates.map(row=>attackSurfaceKey(row._surfaceAddress,row.transport||row.protocol||"tcp",row.port)));
 for(const node of nodes){
  if(node.kind!=="service"&&node.kind!=="port")continue;
  const a=node.attributes||{},identity=String(node.identity||"").match(/^(.*):(tcp|udp):(\d+)$/i);
  const address=attackSurfaceText(a.address||a.ip||a.host_address||identity?.[1]);
  const port=Number(a.port||a.destination_port||identity?.[3]);
  const transport=attackSurfaceNorm(a.transport||a.protocol||identity?.[2]||"tcp");
  if(!address||!Number.isInteger(port)||port<1||port>65535)continue;
  const key=attackSurfaceKey(address,transport,port);if(known.has(key))continue;
  const record={address,port,transport,name:a.name||a.service||node.label,service:a.service||a.name||node.label,
   category:a.category,version:a.version,state:a.state||a.status,exposure:a.exposure||a.exposure_status,
   evidence:Array.isArray(node.evidence)?node.evidence:[],_surfaceAddress:address,_surfaceNode:node};
  if(advancedServiceMatches(record)){candidates.push(record);known.add(key);}
 }
 return candidates;
}
function buildAttackSurfaceRecords(){
 const indexes=attackSurfaceIndexes();
 return attackSurfaceCandidates(indexes).map(service=>{
  const evidence=Array.isArray(service.evidence)?service.evidence:[];
  const address=service._surfaceAddress||attackSurfaceText(service.address||service.target||service.host||service.ip);
  const host=indexes.hosts.get(address)||null;
  const port=Number(service.port),transport=service.transport||service.protocol||"tcp";
  const serviceNode=service._surfaceNode||indexes.serviceNodes.get(attackSurfaceKey(address,transport,port))||null;
  const linked=new Map();
  for(const id of [host?.id,serviceNode?.id])for(const finding of indexes.findingIndex.get(id)||[])linked.set(finding.id,finding);
  const leads=[...linked.values()];
  const reachable=attackSurfaceReachability(service);
  const externalLabel=attackSurfaceExternalLabel(service);
  const externalVantageClaimed=attackSurfaceExternalVantageClaimed(service);
  const exposureState=externalVantageClaimed?"External vantage claim · unverified":externalLabel?"External-facing label · vantage unverified":reachable?"Network reachable · vantage unspecified":"Exposure not verified";
  return {service,host,serviceNode,evidence,leads,reachable,externalLabel,externalVantageClaimed,exposureState,
   qualifiedLeads:leads.filter(f=>Array.isArray(f.evidence)&&f.evidence.length>0)};
 });
}
function renderAttackSurface(){
 const root=$("attackSurfacePane");if(!root)return;root.replaceChildren();
 const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};
 const button=(label,cls,action)=>{const el=make("button",cls,label);el.type="button";el.addEventListener("click",action);return el;};
 const records=buildAttackSurfaceRecords();
 const allLeads=records.flatMap(row=>row.qualifiedLeads);
 const uniqueQualified=[...new Map(allLeads.map(item=>[item.id,item])).values()];
 const critical=uniqueQualified.filter(item=>["critical","high"].includes(attackSurfaceNorm(item.severity))).length;
 const head=make("header","attack-surface-head"),intro=make("div","");
 intro.append(make("div","eyebrow","K25 · Exposure intelligence"),make("h1","dashboard-title","Attack surface"),
  make("p","dashboard-subtitle",activeTopology.snapshot_id+" · "+records.length+" matching service observations"));
 const actions=make("div","dashboard-actions");
 actions.append(button("Open topology","",()=>showTab("details")),button("Attack paths","",()=>showTab("attack-paths")),button("Review security findings","",()=>showTab("findings")));
 head.append(intro,actions);root.append(head);
 const externalVantageClaims=records.filter(row=>row.externalVantageClaimed).length;
 const metrics=[["Service records",records.length,"Matching imported observations"],
  ["Reported reachable",records.filter(row=>row.reachable).length,"Open or reachable state supplied by the report"],
  ["External-facing labels",records.filter(row=>row.externalLabel).length,"Explicit classification; vantage may be unknown"],
  ["External vantage claims",externalVantageClaims,"Report-provided claim; not independently verified"],
  ["Evidence-backed leads",uniqueQualified.length,"Linked findings with attached evidence"],
  ["High / critical leads",critical,"Severity labels from supplied findings"]];
 const grid=make("section","attack-surface-metrics");grid.setAttribute("aria-label","Attack surface metrics");
 for(const [label,value,detail] of metrics){const card=make("article","attack-surface-metric");card.append(make("strong","",Number(value).toLocaleString()),make("span","",label),make("small","",detail));grid.append(card);}
 root.append(grid);
 const controls=make("section","attack-surface-controls");
 const query=document.createElement("input");query.type="search";query.className="search attack-surface-search";query.placeholder="Filter address, hostname, service, port…";query.setAttribute("aria-label","Filter attack surface services");query.value=attackSurfaceQuery;
 query.addEventListener("input",()=>{attackSurfaceQuery=query.value;renderAttackSurface();const next=$("attackSurfaceQuery");next?.focus();if(next){next.setSelectionRange(attackSurfaceQuery.length,attackSurfaceQuery.length);}});
 const filters=make("div","attack-surface-filter-buttons");
 for(const [key,label] of [["all","All services"],["reachable","Reachable"],["external-label","External-facing"],["external-vantage","External vantage claims"],["leads","With evidence-backed leads"]]){
  const b=button(label,"attack-surface-filter"+(attackSurfaceFilter===key?" active":""),()=>{attackSurfaceFilter=key;renderAttackSurface();});
  b.setAttribute("aria-pressed",String(attackSurfaceFilter===key));filters.append(b);
 }
 query.id="attackSurfaceQuery";controls.append(query,filters);root.append(controls);
 const q=attackSurfaceNorm(attackSurfaceQuery);
 const visible=records.filter(row=>{
  const s=row.service,host=row.host;
  const hay=attackSurfaceNorm([s.address,s.target,s.host,s.ip,s.service,s.name,s.banner,s.fingerprint,s.port,s.transport,s.protocol,host?.label,host?.identity].join(" "));
  if(q&&!hay.includes(q))return false;
  if(attackSurfaceFilter==="reachable"&&!row.reachable)return false;
  if(attackSurfaceFilter==="external-label"&&!row.externalLabel)return false;
  if(attackSurfaceFilter==="external-vantage"&&!row.externalVantageClaimed)return false;
  if(attackSurfaceFilter==="leads"&&!row.qualifiedLeads.length)return false;
  return true;
 }).sort((a,b)=>Number(b.externalVantageClaimed)-Number(a.externalVantageClaimed)||Number(b.externalLabel)-Number(a.externalLabel)||Number(b.reachable)-Number(a.reachable)||String(a.service.address||"").localeCompare(String(b.service.address||""))||Number(a.service.port||0)-Number(b.service.port||0));
 const inventory=make("section","dashboard-section attack-surface-inventory");
 inventory.append(make("h2","","Service observation inventory"),make("p","dashboard-subtitle",visible.length+" displayed · "+records.length+" matching service records"));
 if(!visible.length)inventory.append(make("div","dashboard-empty",records.length?"No service records match this local filter.":"No service observations were supplied for this snapshot."));
 const list=make("div","attack-surface-list");
 for(const row of visible.slice(0,500)){
  const s=row.service,host=row.host,endpoint=attackSurfaceText(s.address||s.target||s.host||s.ip)||"Address not supplied";
  const title=attackSurfaceText(s.service||s.name||s.category)||"Unclassified service";
  const port=Number.isInteger(Number(s.port))?String(s.port):"Port not supplied";
  const transport=attackSurfaceText(s.transport||s.protocol||"Protocol not supplied").toUpperCase();
  const card=button("","attack-surface-row",()=>{
   const target=row.serviceNode||row.host;
   if(target){select(target);showTab("details");}
  });
  card.setAttribute("aria-label",title+" "+endpoint+" port "+port);
  const top=make("span","attack-surface-row-top");
  const label=make("span","attack-surface-row-title");label.append(make("strong","",title),make("small","",port+"/"+transport+" · "+endpoint));
  const state=make("span","attack-surface-state "+(row.externalVantageClaimed?"external":row.externalLabel?"external":row.reachable?"reachable":"unknown"),row.externalVantageClaimed?"Vantage claim":row.externalLabel?"External label":row.reachable?"Reachable":"Unverified");
  top.append(label,state);card.append(top);
  const meta=make("span","attack-surface-row-meta");
  meta.append(make("span","",host?.label||"Host identity not linked"),make("span","",row.evidence.length+" evidence record(s)"),
   make("span","",row.qualifiedLeads.length+" evidence-backed lead(s)"));
  card.append(meta);
  const context=make("span","attack-surface-row-context",row.externalVantageClaimed?"The report claims an external vantage; this claim is not independently verified.":row.externalLabel?"External-facing classification is supplied, but external vantage is unverified.":row.reachable?"Service is reported reachable; vantage unspecified.":"No explicit open/reachable service state was supplied.");
  card.append(context);list.append(card);
 }
 inventory.append(list);root.append(inventory);
 const leadsPanel=make("section","dashboard-section attack-surface-leads");leadsPanel.append(make("h2","","Potential vulnerability and security leads"),
  make("p","dashboard-subtitle","Leads are correlated to supplied host/service entities. They are not confirmed vulnerabilities."));
 const leadRows=[...new Map(records.flatMap(row=>row.leads.map(f=>[f.id,{finding:f,row}])).map(([id,item])=>[id,item])).values()]
  .sort((a,b)=>({critical:5,high:4,medium:3,low:2,info:1}[attackSurfaceNorm(b.finding.severity)]||0)-({critical:5,high:4,medium:3,low:2,info:1}[attackSurfaceNorm(a.finding.severity)]||0));
 if(!leadRows.length)leadsPanel.append(make("div","dashboard-empty","No findings are explicitly linked to the supplied service or host identities."));
 for(const {finding,row} of leadRows.slice(0,100)){
  const article=make("article","attack-surface-lead"),severity=attackSurfaceNorm(finding.severity);
  const header=make("div","attack-surface-lead-head");
  const tag=make("span","attack-surface-severity "+(["critical","high","medium","low","info"].includes(severity)?severity:"unknown"),finding.severity||"Severity not supplied");
  header.append(make("strong","",finding.title||finding.id||"Untitled finding"),tag);
  const evidenceCount=Array.isArray(finding.evidence)?finding.evidence.length:0;
  const qualification=evidenceCount?"Evidence attached · "+String(finding.classification||"classification not supplied")+" · "+evidenceCount+" record(s)":"No finding evidence attached · unqualified lead";
  article.append(header,make("p","",finding.description||"No description supplied."),make("small","attack-surface-lead-meta",qualification),
   make("small","attack-surface-lead-meta",(row.service.address||"Address not supplied")+":"+String(row.service.port??"?")+"/"+String(row.service.transport||row.service.protocol||"?")));
  leadsPanel.append(article);
 }
 root.append(leadsPanel);
 const limitations=make("section","dashboard-section attack-surface-limitations");
 limitations.append(make("h2","","Evidence interpretation and limits"),
  make("p","dashboard-subtitle","“Network reachable” is not proof of Internet exposure. An external-facing label is shown separately from an external-vantage observation. External-vantage verification requires a reachable service record and explicit external-vantage evidence. Security findings are qualified leads, not proof of exploitability; banner or CVE text correlation alone does not confirm a vulnerability."),
  make("p","dashboard-subtitle","This page is a read-only view of imported or streamed records. It does not probe targets, infer public reachability, test authentication, or change network configuration."));
 root.append(limitations);
}
