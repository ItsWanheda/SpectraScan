// K30 — bounded, local-first case/session workspace. Case records never mutate collected topology evidence.
const INVESTIGATION_WORKSPACE_SCHEMA="spectrascan-investigation-workspace";
const INVESTIGATION_WORKSPACE_VERSION="1.0.0";
const INVESTIGATION_STORAGE_KEY="spectrascan.investigation-workspace.v1";
const INVESTIGATION_MAX_SESSIONS=50,INVESTIGATION_MAX_NOTES=500,INVESTIGATION_MAX_BOOKMARKS=1000,INVESTIGATION_MAX_PIVOTS=1000,INVESTIGATION_MAX_PACKAGE_BYTES=2*1024*1024;
let investigationWorkspace={schema:INVESTIGATION_WORKSPACE_SCHEMA,version:INVESTIGATION_WORKSPACE_VERSION,sessions:[]};
let activeInvestigationId=null;
function investigationId(){return "case-"+(globalThis.crypto?.randomUUID?.()||Date.now().toString(36)+"-"+Math.random().toString(36).slice(2));}
function investigationText(value,max=4000){return String(value??"").replace(/\u0000/g,"").trim().slice(0,max);}
function investigationRecord(value){return value!==null&&typeof value==="object"&&!Array.isArray(value);}
function investigationPersist(){try{const raw=JSON.stringify(investigationWorkspace);if(raw.length>INVESTIGATION_MAX_PACKAGE_BYTES*4)throw new Error("Workspace storage limit exceeded.");localStorage.setItem(INVESTIGATION_STORAGE_KEY,raw);return true;}catch(error){setInvestigationStatus("Local save unavailable: "+(error?.message||"browser storage error"),true);return false;}}
function investigationLoad(){try{const raw=localStorage.getItem(INVESTIGATION_STORAGE_KEY);if(!raw)return;const parsed=JSON.parse(raw);if(validateInvestigationWorkspace(parsed))investigationWorkspace=parsed;}catch{investigationWorkspace={schema:INVESTIGATION_WORKSPACE_SCHEMA,version:INVESTIGATION_WORKSPACE_VERSION,sessions:[]};}}
function validateInvestigationWorkspace(value){if(!investigationRecord(value)||value.schema!==INVESTIGATION_WORKSPACE_SCHEMA||value.version!==INVESTIGATION_WORKSPACE_VERSION||!Array.isArray(value.sessions)||value.sessions.length>INVESTIGATION_MAX_SESSIONS)return false;const ids=new Set();for(const session of value.sessions){if(!investigationRecord(session)||typeof session.id!=="string"||ids.has(session.id)||typeof session.title!=="string"||!["open","closed"].includes(session.status)||!Array.isArray(session.notes)||session.notes.length>INVESTIGATION_MAX_NOTES||!Array.isArray(session.bookmarks)||session.bookmarks.length>INVESTIGATION_MAX_BOOKMARKS||!Array.isArray(session.pivots)||session.pivots.length>INVESTIGATION_MAX_PIVOTS||!Array.isArray(session.snapshot_ids)||session.snapshot_ids.length>100)return false;ids.add(session.id);for(const note of session.notes)if(!investigationRecord(note)||typeof note.text!=="string"||note.text.length>4000)return false;for(const item of [...session.bookmarks,...session.pivots])if(!investigationRecord(item)||typeof item.id!=="string"||item.id.length>200)return false;}return true;}
function activeInvestigation(){return investigationWorkspace.sessions.find(item=>item.id===activeInvestigationId)||null;}
function setInvestigationStatus(message,error=false,state){const el=$("investigationStatus");if(el){el.textContent=message;el.dataset.state=error?"error":(state||"ready");el.setAttribute("aria-live",error?"assertive":"polite");}}
function investigationCaptureViewState(){return{snapshot_id:String(activeTopology.snapshot_id),selected_entity_id:selected?.id||null,layout:$("layoutMode")?.value||"layered",filters:{search:$("search")?.value||"",kind:$("kindFilter")?.value||"all",classification:$("classFilter")?.value||"all",layer:$("layerFilter")?.value||"all",zone:$("zoneFilter")?.value||"all",risk:$("riskFilter")?.value||"all",port:$("portFilter")?.value||"",protocol:$("protocolFilter")?.value||"all",relationship:$("relationshipFilter")?.value||"all"}};}
function investigationTouch(session){session.updated_at=new Date().toISOString();session.context=session.context||{};session.context.latest_view=investigationCaptureViewState();if(!session.snapshot_ids.includes(String(activeTopology.snapshot_id)))session.snapshot_ids.push(String(activeTopology.snapshot_id));}
function investigationMakeSession(title){if(investigationWorkspace.sessions.length>=INVESTIGATION_MAX_SESSIONS){setInvestigationStatus("Maximum of 50 local investigation sessions reached.",true);return null;}const now=new Date().toISOString(),session={id:investigationId(),title:investigationText(title,120)||"Untitled investigation",status:"open",created_at:now,updated_at:now,snapshot_ids:[String(activeTopology.snapshot_id)],notes:[],bookmarks:[],pivots:[],context:{topology_schema:activeTopology.topology_schema?.name||"spectrascan-network-topology",topology_version:activeTopology.topology_schema?.version||"1.0.0",initial_snapshot_id:String(activeTopology.snapshot_id),latest_view:investigationCaptureViewState()}};investigationWorkspace.sessions.unshift(session);activeInvestigationId=session.id;investigationPersist();return session;}
function investigationEvidenceRecord(item){if(!item)return null;const edge=item.type==="edge",source=edge?nodeById.get(item.source):null,target=edge?nodeById.get(item.target):null;return{id:String(item.id||""),record_type:edge?"relationship":String(item.kind||"entity"),label:edge?((source?.label||item.source)+" → "+(target?.label||item.target)):String(item.label||item.id),classification:String(item.classification||"unclassified"),snapshot_id:String(activeTopology.snapshot_id),evidence_count:Array.isArray(item.evidence)?item.evidence.length:0,evidence:(Array.isArray(item.evidence)?item.evidence:[]).slice(0,30).map(ev=>({source:investigationText(ev.source,300),method:investigationText(ev.method,300),observed_at:investigationText(ev.observed_at||ev.timestamp,100)}))};}
function investigationBookmark(item){const session=activeInvestigation();if(!session){setInvestigationStatus("Create or select an investigation first.",true);return;}const record=investigationEvidenceRecord(item);if(!record){setInvestigationStatus("Select an entity or relationship to bookmark.",true);return;}if(session.bookmarks.some(x=>x.id===record.id&&x.snapshot_id===record.snapshot_id)){setInvestigationStatus("This evidence record is already bookmarked.");return;}if(session.bookmarks.length>=INVESTIGATION_MAX_BOOKMARKS){setInvestigationStatus("Bookmark limit reached.",true);return;}session.bookmarks.unshift(record);investigationTouch(session);investigationPersist();renderInvestigationWorkspace();setInvestigationStatus("Evidence bookmark added; source classification and provenance are unchanged.");}
function investigationAddPivot(){const session=activeInvestigation();if(!session||!selected){setInvestigationStatus("Select an entity before recording a pivot.",true);return;}const item=investigationEvidenceRecord(selected);if(session.pivots.length>=INVESTIGATION_MAX_PIVOTS){setInvestigationStatus("Pivot limit reached.",true);return;}const reason=investigationText($("investigationPivotReason").value,500);session.pivots.push({id:investigationId(),entity_id:item.id,label:item.label,record_type:item.record_type,snapshot_id:item.snapshot_id,reason,created_at:new Date().toISOString()});investigationTouch(session);investigationPersist();$("investigationPivotReason").value="";renderInvestigationWorkspace();setInvestigationStatus("Pivot recorded against the selected evidence item.");}
function investigationAddNote(){const session=activeInvestigation(),field=$("investigationNoteInput"),textValue=investigationText(field.value,4000);if(!session||!textValue){setInvestigationStatus("Select an investigation and enter a note.",true);return;}if(session.notes.length>=INVESTIGATION_MAX_NOTES){setInvestigationStatus("Note limit reached.",true);return;}session.notes.unshift({id:investigationId(),text:textValue,created_at:new Date().toISOString(),snapshot_id:String(activeTopology.snapshot_id)});investigationTouch(session);investigationPersist();field.value="";renderInvestigationWorkspace();setInvestigationStatus("Analyst note saved locally.");}
function investigationExport(session){const payload={schema:INVESTIGATION_WORKSPACE_SCHEMA,version:INVESTIGATION_WORKSPACE_VERSION,exported_at:new Date().toISOString(),snapshot_id:String(activeTopology.snapshot_id),session};const textValue=JSON.stringify(payload,null,2);if(textValue.length>INVESTIGATION_MAX_PACKAGE_BYTES){setInvestigationStatus("Case export exceeds the 2 MiB package limit.",true);return;}const blob=new Blob([textValue],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="spectrascan-investigation-"+String(session.id).replace(/[^a-z0-9_-]/gi,"_")+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);setInvestigationStatus("Portable case package exported. It contains notes and references, not raw scan artifacts.");}
async function investigationImport(file){if(!file)return;try{if(file.size>INVESTIGATION_MAX_PACKAGE_BYTES)throw new Error("Package exceeds 2 MiB.");const payload=JSON.parse(await file.text());if(!investigationRecord(payload)||payload.schema!==INVESTIGATION_WORKSPACE_SCHEMA||payload.version!==INVESTIGATION_WORKSPACE_VERSION||!validateInvestigationWorkspace({schema:INVESTIGATION_WORKSPACE_SCHEMA,version:INVESTIGATION_WORKSPACE_VERSION,sessions:[payload.session]}))throw new Error("Unsupported or invalid investigation package.");if(investigationWorkspace.sessions.length>=INVESTIGATION_MAX_SESSIONS)throw new Error("Maximum of 50 sessions reached.");const imported=payload.session; if(investigationWorkspace.sessions.some(item=>item.id===imported.id))imported.id=investigationId();imported.title=investigationText(imported.title,120)+" (imported)";investigationWorkspace.sessions.unshift(imported);activeInvestigationId=imported.id;investigationPersist();renderInvestigationWorkspace();setInvestigationStatus("Investigation package imported. Snapshot references are retained; source data must be loaded separately.");}catch(error){setInvestigationStatus("Import rejected: "+(error?.message||"invalid package"),true);}finally{$("investigationImportFile").value="";}}
function reportRows(value){if(Array.isArray(value))return value.filter(item=>item&&typeof item==="object"&&!Array.isArray(item));if(value&&typeof value==="object")return[value];return[];}
function reportText(value,max=300){return typeof value==="string"?value.trim().slice(0,max):"";}
async function reportEntityId(kind,identity){
 const normalized=String(identity).trim().toLowerCase();
 if(globalThis.crypto?.subtle&&globalThis.TextEncoder){
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(kind+"\0"+normalized));
  return kind+":"+Array.from(new Uint8Array(digest).slice(0,12),byte=>byte.toString(16).padStart(2,"0")).join("");
 }
 let hash=2166136261;for(const char of kind+"\0"+normalized){hash^=char.charCodeAt(0);hash=Math.imul(hash,16777619);}
 return kind+":"+Math.abs(hash>>>0).toString(16).padStart(8,"0").repeat(3).slice(0,24);
}
// Dual-stack CIDR parsing and format adapters are provided by report-importers.js.
let reportImportInProgress=false;
function reportImportEvidenceMerge(first,second){
 const values=[...(Array.isArray(first)?first:[]),...(Array.isArray(second)?second:[])],seen=new Set(),merged=[];
 for(const item of values){let key;try{key=JSON.stringify(item);}catch{continue;}if(seen.has(key))continue;seen.add(key);merged.push(item);}
 return merged;
}
function reportImportMergeClassification(first,second){
 if(first==="observed"||second==="observed")return "observed";
 if(first==="inferred"||second==="inferred")return "inferred";
 return second||first||"unidentified";
}
function reportImportMergeRows(existing,incoming,keyFor,merge){
 const values=new Map();
 for(const row of [...(Array.isArray(existing)?existing:[]),...(Array.isArray(incoming)?incoming:[])]){
  if(!row||typeof row!=="object")continue;
  const key=keyFor(row);if(!key)continue;
  values.set(key,values.has(key)?merge(values.get(key),row):row);
 }
 return [...values.values()];
}
function mergeReportImportHistory(first,second){
 const previous=first&&typeof first==="object"&&!Array.isArray(first)?first:{};
 const next=second&&typeof second==="object"&&!Array.isArray(second)?second:{};
 const merged={...previous,...next};
 for(const key of new Set([...Object.keys(previous),...Object.keys(next)])){
  const left=previous[key],right=next[key];
  if(Array.isArray(left)||Array.isArray(right)){
   merged[key]=reportImportMergeRows(left,right,item=>{
    if(item&&typeof item==="object")return item.id||item.event_id||item.snapshot_id||JSON.stringify(item);
    return String(item);
   },(older,newer)=>older&&typeof older==="object"&&newer&&typeof newer==="object"?{...older,...newer}:newer);
  }else if(left&&typeof left==="object"&&!Array.isArray(left)||right&&typeof right==="object"&&!Array.isArray(right)){
   merged[key]={...(left&&typeof left==="object"?left:{}),...(right&&typeof right==="object"?right:{})};
  }else if(right===undefined)merged[key]=left;
 }
 return merged;
}
function mergeReportImport(current,incoming){
 const previous=current.topology||{nodes:[],edges:[]},next=incoming.topology;
 const mergeEntity=(first,second)=>({
  ...first,...second,
  classification:reportImportMergeClassification(first.classification,second.classification),
  confidence:typeof first.confidence==="number"&&Number.isFinite(first.confidence)||typeof second.confidence==="number"&&Number.isFinite(second.confidence)?
   Math.max(typeof first.confidence==="number"&&Number.isFinite(first.confidence)?first.confidence:0,typeof second.confidence==="number"&&Number.isFinite(second.confidence)?second.confidence:0):null,
  evidence:reportImportEvidenceMerge(first.evidence,second.evidence),
  attributes:{...(first.attributes||{}),...(second.attributes||{})}
 });
 const nodes=reportImportMergeRows(previous.nodes,next.nodes,item=>item.id,mergeEntity);
 const edges=reportImportMergeRows(previous.edges,next.edges,item=>item.id,mergeEntity);
 const services=reportImportMergeRows(current.services,incoming.services,
  item=>[item.address||item.host||item.ip||"",item.protocol||item.transport||"tcp",item.port??""].join("|"),
  (first,second)=>({...first,...second,evidence:reportImportEvidenceMerge(first.evidence,second.evidence)}));
 const findings=reportImportMergeRows(current.findings,incoming.findings,
  item=>item.id||item.uuid||item.finding_id||item.fingerprint||([item.code||"",item.title||""].some(Boolean)?[item.code||"",item.title||""].join("|"):JSON.stringify(item)),
  (first,second)=>({...first,...second,entities:[...new Set([...(Array.isArray(first.entities)?first.entities:first.entities?[first.entities]:[]),...(Array.isArray(second.entities)?second.entities:second.entities?[second.entities]:[])])],
   evidence:reportImportEvidenceMerge(first.evidence,second.evidence)}));
 const flowKey=item=>{const parts=[item.source||item.src||item.source_ip||"",item.destination||item.dst||item.destination_ip||"",
  item.protocol||"",item.source_port??"",item.destination_port??"",item.started_at||item.timestamp||item.observed_at||"",
  item.packets??"",item.bytes??""];return parts.slice(0,6).some(Boolean)?parts.join("|"):JSON.stringify(item);};
 const trafficFlows=reportImportMergeRows(current.traffic_flows,incoming.traffic_flows,flowKey,
  (first,second)=>({...first,...second,evidence:reportImportEvidenceMerge(first.evidence,second.evidence)}));
 const priorSnapshots=Array.isArray(current.history_snapshots)?current.history_snapshots.slice(-49):[];
 const mergedFrom=[...(Array.isArray(previous.metadata?.merged_from_snapshots)?previous.metadata.merged_from_snapshots:[]),
  previous.snapshot_id,next.snapshot_id].filter(Boolean);
 return{
  ...incoming,
  topology:{...next,snapshot_id:"merged-"+Date.now().toString(36),nodes,edges,
   metadata:{...(previous.metadata||{}),...(next.metadata||{}),merged:true,merged_at:new Date().toISOString(),
    merged_from_snapshots:[...new Set(mergedFrom)]}},
  history:mergeReportImportHistory(current.history,incoming.history),services,findings,traffic_flows:trafficFlows,history_snapshots:[...priorSnapshots,...(Array.isArray(incoming.history_snapshots)?incoming.history_snapshots.slice(-49):[])].slice(-49),
  phase_reports:[...(Array.isArray(current.phase_reports)?current.phase_reports:[]),...(incoming.phase_reports||[])],
  discovery_status:incoming.discovery_status||current.discovery_status||{}
 };
}
async function showReportImportPreview(imported,filename,topology,services,findings,trafficFlows){
 const dialog=$("reportImportDialog");
 if(!dialog||typeof dialog.showModal!=="function")throw new Error("This browser does not support the report review dialog.");
 $("reportImportFileName").textContent=imported.format+" · "+String(filename||"selected report");
 const metrics=[
  ["Entities",topology.nodes.length],["Relationships",topology.edges.length],
  ["Network segments",topology.nodes.filter(node=>node.kind==="subnet").length],
  ["Services",services.length],["Findings",findings.length],["Traffic flows",trafficFlows.length]
 ];
 const list=$("reportImportMetrics");list.replaceChildren();
 for(const [label,value] of metrics){
  const term=document.createElement("dt"),detail=document.createElement("dd"),card=document.createElement("div");
  term.textContent=label;detail.textContent=String(value);card.className="report-import-metric";
  card.append(term,detail);list.append(card);
 }
 const warnings=$("reportImportWarnings");warnings.replaceChildren();warnings.hidden=imported.warnings.length===0;
 if(imported.warnings.length){
  const title=document.createElement("strong"),items=document.createElement("ul");
  title.textContent="Import warnings — review before applying";
  for(const warning of imported.warnings){const item=document.createElement("li");item.textContent=warning;items.append(item);}
  warnings.append(title,items);
 }
 const current=window.SpectraScanWorkbench.getDataSummary();
 $("reportImportMerge").disabled=!(current.nodes||current.edges||current.services||current.findings||current.traffic_flows);
 if(dialog.open)throw new Error("Another report review is already active.");
 dialog.returnValue="";
 return await new Promise(resolve=>{
  dialog.addEventListener("close",()=>resolve(dialog.returnValue||"cancel"),{once:true});
  dialog.showModal();
 });
}
async function importScanReport(file){
 if(!file)return;
 if(reportImportInProgress){setInvestigationStatus("A report import is already being reviewed.",true);return;}
 reportImportInProgress=true;
 try{
  setInvestigationStatus("Reading and detecting "+(file.name||"report")+"…",false,"loading");
  const imported=await parseReportImportFile(file),report=imported.report;
  setInvestigationStatus("Validating "+imported.format+" data…",false,"loading");
  if(!report||typeof report!=="object"||Array.isArray(report))throw new Error("The selected file is not a supported report object.");
  const schema=typeof report.schema==="string"?report.schema:
   report.report_schema&&typeof report.report_schema==="object"?
    String(report.report_schema.name||"")+"/"+String(report.report_schema.version||""):"";
  if(schema!=="spectrascan-report/1.0.0"&&schema!=="spectrascan-report/1.0"&&
     !(report.report_schema?.name==="spectrascan-report"&&["1.0.0","1.0"].includes(String(report.report_schema.version))))
   throw new Error("Unsupported report schema. Expected SpectraScan report-v1.");
  const inventory=report.network_inventory&&typeof report.network_inventory==="object"?report.network_inventory:{};
  const topology=report.network_topology&&typeof report.network_topology==="object"?report.network_topology:{};
  const hostRows=[...reportRows(report.hosts),...reportRows(report.discovered_hosts),...reportRows(inventory.hosts)];
  const rawNodes=[...reportRows(inventory.nodes),...reportRows(topology.nodes)];
  const rawEdges=[...reportRows(inventory.edges),...reportRows(topology.edges),...reportRows(inventory.relationships),...reportRows(topology.relationships)];
  const nodes=[],edges=[],nodeByIdentity=new Map(),aliases=new Map(),edgeKeys=new Set(),services=[],findings=[];
  const addAlias=(value,id)=>{const key=reportText(value,500).toLowerCase();if(key&&!aliases.has(key))aliases.set(key,id);};
  const addNode=async(kind,identity,label,attributes={},classification="observed",confidence=.75)=>{
   const key=kind+"|"+String(identity).toLowerCase();if(nodeByIdentity.has(key))return nodeByIdentity.get(key);
   if(nodes.length>=50000)throw new Error("Import exceeds the 50,000-entity Workbench limit.");
   const id=await reportEntityId(kind,identity),node={id,kind,label:reportText(label,300)||String(identity),identity:String(identity),
    classification:classification==="inferred"?"inferred":"observed",confidence:Number.isFinite(Number(confidence))?Math.max(0,Math.min(1,Number(confidence))):.75,
    evidence:[{source:reportText(report.module||report.tool||"SpectraScan report",120),method:"report-import",observed_at:reportText(report.generated_at||report.timestamp,100),details:{schema,scan_id:reportText(report.scan_id,200)}}],
    attributes:{...attributes,report_imported:true}};
   nodes.push(node);nodeByIdentity.set(key,id);addAlias(id,id);addAlias(identity,id);addAlias(node.label,id);
   return id;
  };
  const hostByAddress=new Map();let skippedHostAddresses=0;
  for(const host of hostRows){
   const rawAddress=reportText(host.ip||host.address||host.host||host.target,200),address=reportNormalizeIpAddress(rawAddress);if(!address){skippedHostAddresses++;continue;}
   const hostname=reportText(host.hostname||host.host_name||host.name,300);
   const confidence=typeof host.confidence==="number"?host.confidence:.75;
   const id=await addNode("host",address,hostname||address,{address,ip:address,hostname:hostname||null,os:host.os||host.os_fingerprint||null,mac_address:host.mac||host.mac_address||null,report_host:true},"observed",confidence);
   hostByAddress.set(address.toLowerCase(),id);addAlias(address,id);addAlias(rawAddress,id);
   addAlias(host.id,id);addAlias(host.hostname,id);
  }
  for(const row of rawNodes){
   const kind=reportText(row.kind||row.type||"host",32).toLowerCase()||"host";
   const identity=reportText(row.identity||row.address||row.ip||row.id||row.label,300);if(!identity)continue;
   const rawAddress=reportText(row.address||row.ip,200);let address=rawAddress;
   let id;
   if(kind==="host"){
    address=reportNormalizeIpAddress(rawAddress||identity);if(!address)continue;
    id=hostByAddress.get(address.toLowerCase());
    if(!id){id=await addNode("host",address,row.label||address,{address,ip:address,report_node:true});hostByAddress.set(address.toLowerCase(),id);}
    addAlias(address,id);
   }else{
    id=await addNode(/^(network|subnet|gateway|interface|device|domain|service)$/.test(kind)?kind:"unknown",identity,row.label||identity,{...row.attributes,report_node:true},row.classification,row.confidence);
   }
   addAlias(row.id,id);addAlias(identity,id);addAlias(address,id);addAlias(rawAddress,id);
  }
  const addEdge=async(sourceValue,targetValue,relationship,classification="observed",confidence=.75,attributes={})=>{
   const source=aliases.get(reportText(sourceValue,500).toLowerCase()),target=aliases.get(reportText(targetValue,500).toLowerCase());
   if(!source||!target||source===target)return;
   const key=[source,target,reportText(relationship,100)||"connects_to"].join("|");
   if(edgeKeys.has(key))return;
   if(edges.length>=100000)throw new Error("Import exceeds the 100,000-relationship Workbench limit.");
   edgeKeys.add(key);
   const id=await reportEntityId("legacyrel",key);
   edges.push({id,source,target,relationship:reportText(relationship,100)||"connects_to",
    classification:classification==="inferred"?"inferred":"observed",confidence:Number.isFinite(Number(confidence))?Math.max(0,Math.min(1,Number(confidence))):.75,
    evidence:[{source:"SpectraScan report",method:"report-topology-import"}],attributes:attributes&&typeof attributes==="object"?attributes:{},_key:key});
  };
  for(const host of hostRows){
   const address=reportNormalizeIpAddress(reportText(host.ip||host.address||host.host||host.target,200)),hostId=address?hostByAddress.get(address.toLowerCase()):null;if(!hostId)continue;
   const rows=[...reportRows(host.services),...reportRows(host.open_ports),...reportRows(host.ports)];
   for(const service of rows){
    const port=Number(service.port);if(!Number.isInteger(port)||port<1||port>65535)continue;
    const protocol=reportText(service.protocol||service.transport||"tcp",12).toLowerCase();
    const name=reportText(service.service||service.name||"unknown",100);
    const serviceId=await addNode("service",address+":"+protocol+":"+port,name+" ("+port+"/"+protocol+")",{address,port,transport:protocol,name,state:service.state||"unknown",banner:service.banner||null});
    await addEdge(hostId,serviceId,"provides_service","observed",.9,{port,protocol});
    services.push({address,host:address,port,protocol,transport:protocol,service:name,state:service.state||"unknown",banner:service.banner||"",evidence:service.evidence||[]});
   }
  }
  for(const service of reportRows(report.services)){
   const address=reportNormalizeIpAddress(reportText(service.address||service.ip||service.target||service.host,200)),port=Number(service.port);
   if(!address||!Number.isInteger(port)||port<1||port>65535)continue;
   services.push({...service,address,port});
  }
  const segmentRows=[...reportRows(report.segments),...reportRows(inventory.segments),...reportRows(topology.segments)];
  for(const segment of segmentRows){
   const cidr=reportText(segment.cidr||segment.network||segment.subnet,100);if(!cidr)continue;
   if(!reportIsValidCidr(cidr)){imported.warnings.push("Skipped invalid network segment CIDR: "+cidr+".");continue;}
   const id=await addNode("subnet",cidr,reportText(segment.name||segment.label,200)||cidr,{cidr,vlan:segment.vlan??segment.vlan_id??null,gateway:segment.gateway||null});
   addAlias(cidr,id);
   const slash=cidr.indexOf("/");if(slash>0){for(const [address,hostId] of hostByAddress){if(reportIpInCidr(address,cidr))await addEdge(id,hostId,"contains","observed",.9,{cidr});}}
  }
  for(const edge of rawEdges){
   await addEdge(edge.source||edge.from||edge.src,edge.target||edge.to||edge.dst,
    edge.relationship||edge.type||"connects_to",edge.classification,edge.confidence,edge.attributes||edge.metadata||{});
  }
  if(skippedHostAddresses)imported.warnings.push(skippedHostAddresses+" host record(s) without a valid IP address were skipped.");
  const findingRows=[...reportRows(report.findings),...reportRows(report.risk_findings),...reportRows(report.vulnerabilities)];
  for(let index=0;index<findingRows.length;index++){
   const item=findingRows[index],rawEntities=item.entities||item.entity_ids||item.asset_ids||[];
   const entityValues=Array.isArray(rawEntities)?rawEntities:[rawEntities];
   const entities=entityValues.map(value=>aliases.get(reportText(value,500).toLowerCase())||value).filter(value=>typeof value==="string");
   const confidence=typeof item.confidence==="number"?item.confidence:({high:.9,medium:.6,low:.3}[String(item.confidence||"").toLowerCase()]??.5);
   findings.push({id:reportText(item.id,200)||"report-finding-"+(index+1),code:reportText(item.code||item.type,100)||"imported_report_finding",
    title:reportText(item.title||item.name||item.code,300)||"Imported security finding",severity:reportText(item.severity,20).toLowerCase()||"unknown",
    description:reportText(item.description||item.explanation||item.rationale,2000),entities,evidence:reportRows(item.evidence),
    confidence,classification:reportText(item.classification,64)||"unclassified",reasons:Array.isArray(item.reasons)?item.reasons.slice(0,50):[],
    remediation:reportText(item.remediation,2000),risk_score:Number(item.risk_score||item.priority_score)||0});
  }
  const trafficFlows=[...reportRows(report.traffic_flows),...reportRows(report.flows),...reportRows(report.communications)];
  const snapshotId=reportText(report.scan_id||report.snapshot_id,200)||"report-import-"+Date.now().toString(36);
  const importedTopology={snapshot_id:snapshotId,topology_schema:{name:"spectrascan-network-topology",version:"1.0.0"},
   nodes,edges:edges.map(({_key,...edge})=>edge),metadata:{import_source:imported.format,report_schema:schema,generated_at:report.generated_at||null}};
  const payload={topology:importedTopology,findings,services,traffic_flows:trafficFlows,
   history:report.history&&typeof report.history==="object"&&!Array.isArray(report.history)?report.history:{},
   history_snapshots:Array.isArray(report.history_snapshots)?report.history_snapshots.slice(-49):[],
   phase_reports:[{source:file.name,schema,data:{report_schema:report.report_schema||schema}}],discovery_status:{source:file.name,schema,status:report.status||"imported",hosts:hostRows.length}};
  setInvestigationStatus("Reviewing detected format and "+nodes.length+" entities…",false,"loading");
  const choice=await showReportImportPreview(imported,file.name,importedTopology,services,findings,trafficFlows);
  if(choice!=="replace"&&choice!=="merge"){setInvestigationStatus("Import cancelled; the current Workbench data was preserved.");return;}
  const applied=choice==="merge"?mergeReportImport(window.SpectraScanWorkbench.getSnapshotData(),payload):payload;
  const result=window.SpectraScanWorkbench.replaceData(applied);
  setInvestigationStatus(imported.format+" "+(choice==="merge"?"merged":"imported")+": "+result.nodes+" entities, "+result.edges+" relationships, "+result.services+" services, "+result.findings+" findings and "+result.traffic_flows+" traffic flows."+(imported.warnings.length?" "+imported.warnings.join(" "):""));
 }catch(error){setInvestigationStatus("Scan report import rejected: "+(error?.message||"invalid report"),true);}
 finally{$("scanReportImportFile").value="";reportImportInProgress=false;}
}
function renderInvestigationWorkspace(){const root=$("investigationPane");if(!root)return;const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};const session=activeInvestigation();root.replaceChildren();const head=make("header","investigation-head"),intro=make("div","");intro.append(make("div","eyebrow","K30 · CASE MANAGEMENT"),make("h1","investigation-title","Investigation workspace"),make("p","investigation-subtitle","Organize analyst notes, evidence bookmarks, pivots and snapshot references without altering collected network facts."));const actions=make("div","investigation-actions");const create=make("button","","New investigation");create.type="button";create.addEventListener("click",()=>{const next=investigationMakeSession("Investigation "+(investigationWorkspace.sessions.length+1));renderInvestigationWorkspace();setInvestigationStatus(next?"New investigation created and saved locally.":"Could not create investigation.",!next);});const exportButton=make("button","","Export case");exportButton.type="button";exportButton.disabled=!session;exportButton.addEventListener("click",()=>session&&investigationExport(session));const importButton=make("button","","Import case");importButton.type="button";importButton.addEventListener("click",()=>$("investigationImportFile").click());const reportButton=make("button","investigation-primary","Import scan report");reportButton.type="button";reportButton.addEventListener("click",()=>$("scanReportImportFile").click());actions.append(create,exportButton,importButton,reportButton);head.append(intro,actions);root.append(head);
const controls=make("section","investigation-controls"),selectorWrap=make("label","investigation-field","Active investigation");const selector=document.createElement("select");selector.id="investigationSessionSelect";for(const item of investigationWorkspace.sessions){const option=document.createElement("option");option.value=item.id;option.textContent=item.title+" · "+item.status;selector.append(option);}if(session)selector.value=session.id;selector.addEventListener("change",()=>{activeInvestigationId=selector.value||null;renderInvestigationWorkspace();});selectorWrap.append(selector);controls.append(selectorWrap);if(session){const titleWrap=make("label","investigation-field","Case title"),titleInput=document.createElement("input");titleInput.id="investigationCaseTitle";titleInput.value=session.title;titleInput.maxLength=120;titleWrap.append(titleInput);const rename=make("button","investigation-primary","Rename case");rename.type="button";rename.addEventListener("click",()=>{const title=investigationText(titleInput.value,120);if(!title){setInvestigationStatus("Case title cannot be empty.",true);return;}session.title=title;investigationTouch(session);investigationPersist();renderInvestigationWorkspace();setInvestigationStatus("Case title updated.");});titleWrap.append(rename);controls.append(titleWrap);const statusWrap=make("label","investigation-field","Case status"),statusSelect=document.createElement("select");for(const value of ["open","closed"]){const option=document.createElement("option");option.value=value;option.textContent=value==="open"?"Open":"Closed";statusSelect.append(option);}statusSelect.value=session.status;statusSelect.addEventListener("change",()=>{session.status=statusSelect.value;investigationTouch(session);investigationPersist();renderInvestigationWorkspace();});statusWrap.append(statusSelect);controls.append(statusWrap);const deleteCase=make("button","investigation-primary","Delete case");deleteCase.type="button";deleteCase.addEventListener("click",()=>{investigationWorkspace.sessions=investigationWorkspace.sessions.filter(item=>item.id!==session.id);activeInvestigationId=investigationWorkspace.sessions[0]?.id||null;investigationPersist();renderInvestigationWorkspace();setInvestigationStatus("Investigation case deleted from this browser.");});controls.append(deleteCase);const snapshot=make("div","investigation-field","Snapshot references");snapshot.append(make("strong","",session.snapshot_ids.length+" referenced snapshot(s)"),make("small","",session.snapshot_ids.join(" · ")));controls.append(snapshot);}else controls.append(make("p","investigation-empty","Create an investigation to begin recording case context."));root.append(controls);
const grid=make("div","investigation-grid"),notes=make("section","investigation-card"),evidence=make("section","investigation-card"),pivots=make("section","investigation-card");notes.append(make("h2","","Analyst notes"));const noteInput=document.createElement("textarea");noteInput.id="investigationNoteInput";noteInput.maxLength=4000;noteInput.placeholder="Record an observation, hypothesis, decision or follow-up…";noteInput.disabled=!session;notes.append(noteInput);const noteButton=make("button","investigation-primary","Add note");noteButton.type="button";noteButton.disabled=!session;noteButton.addEventListener("click",investigationAddNote);notes.append(noteButton);if(session?.notes.length){for(const note of session.notes.slice(0,40)){const card=make("article","investigation-record"),meta=make("small","",note.created_at+" · "+note.snapshot_id),body=make("p","",note.text);card.append(meta,body);notes.append(card);}}else notes.append(make("p","investigation-empty","No notes recorded."));
evidence.append(make("h2","","Evidence register"));const selectedLabel=selected?(selected.label||selected.relationship||selected.id):"No selected entity or relationship";evidence.append(make("p","investigation-subtitle","Selected: "+selectedLabel));const bookmark=make("button","investigation-primary","Bookmark current selection");bookmark.type="button";bookmark.disabled=!session||!selected;bookmark.addEventListener("click",()=>investigationBookmark(selected));evidence.append(bookmark);if(session?.bookmarks.length){for(const item of session.bookmarks.slice(0,80)){const card=make("article","investigation-record"),title=make("strong","",item.label),meta=make("small","",item.record_type+" · "+item.classification+" · "+item.snapshot_id),detail=make("p","",item.evidence_count+" evidence record(s) referenced");card.append(title,meta,detail);evidence.append(card);}}else evidence.append(make("p","investigation-empty","No evidence bookmarks recorded."));
pivots.append(make("h2","","Investigation pivots"));const pivotInput=document.createElement("input");pivotInput.id="investigationPivotReason";pivotInput.maxLength=500;pivotInput.placeholder="Why is this pivot relevant?";pivotInput.disabled=!session;pivots.append(pivotInput);const pivotButton=make("button","investigation-primary","Record selected pivot");pivotButton.type="button";pivotButton.disabled=!session||!selected;pivotButton.addEventListener("click",investigationAddPivot);pivots.append(pivotButton);if(session?.pivots.length){for(const item of session.pivots.slice(0,80)){const card=make("article","investigation-record");card.append(make("strong","",item.label),make("small","",item.record_type+" · "+item.snapshot_id),make("p","",item.reason||"No analyst rationale supplied"));pivots.append(card);}}else pivots.append(make("p","investigation-empty","No pivots recorded."));grid.append(notes,evidence,pivots);root.append(grid);root.append(make("p","investigation-limitations","Local browser storage only. Export case packages to transfer work between browsers. Imported packages preserve analyst-authored notes and references; they do not include raw network data, prove findings, or automatically resolve references against another snapshot."));}
function initInvestigationWorkspace(){investigationLoad();activeInvestigationId=investigationWorkspace.sessions[0]?.id||null;const input=$("investigationImportFile");input.addEventListener("change",()=>investigationImport(input.files?.[0]));const reportInput=$("scanReportImportFile");reportInput.addEventListener("change",()=>importScanReport(reportInput.files?.[0]));renderInvestigationWorkspace();if(!investigationWorkspace.sessions.length){setInvestigationStatus("No saved local investigation sessions. Create one to begin.");} }
