// UI-06 — redesigned, evidence-grounded operational and network-intelligence dashboard.
function renderDashboard(){
 const root=$("dashboardPane");if(!root)return;root.replaceChildren();
 const make=(tag,cls,value)=>{
  const element=document.createElement(tag);
  if(cls)element.className=cls;
  if(value!==undefined)element.textContent=String(value);
  return element;
 };
 const number=value=>Number(value||0).toLocaleString();
 const route=(label,target,cls="")=>{
  const button=make("button",cls,label);button.type="button";
  button.addEventListener("click",()=>showTab(target));return button;
 };
 const icon=(name)=>{
  const paths={
   entities:"M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z",
   links:"M8 12h8 M12 8l4 4-4 4 M8 8l-4 4 4 4",
   services:"M12 3 20 7.5v9L12 21l-8-4.5v-9L12 3Z M4 7.5 12 12l8-4.5 M12 12v9",
   findings:"M12 3 22 20H2L12 3Z M12 9v5 M12 17h.01",
   evidence:"M7 3h8l4 4v14H7z M15 3v5h4 M10 13h6 M10 17h6",
   flows:"M4 7h14 M14 3l4 4-4 4 M20 17H6 M10 13l-4 4 4 4",
   history:"M4 12a8 8 0 1 0 2.4-5.7L4 8 M4 4v4h4 M12 7v5l3 2",
   reports:"M5 3h10l4 4v14H5z M15 3v5h4 M8 12h8 M8 16h8"
  };
  const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
  svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("aria-hidden","true");svg.setAttribute("focusable","false");
  const path=document.createElementNS("http://www.w3.org/2000/svg","path");
  path.setAttribute("d",paths[name]||paths.entities);path.setAttribute("fill","none");
  path.setAttribute("stroke","currentColor");path.setAttribute("stroke-width","1.55");
  path.setAttribute("stroke-linecap","round");path.setAttribute("stroke-linejoin","round");
  svg.append(path);return svg;
 };
 const countBy=(items,keyFor)=>{
  const counts=new Map();
  for(const item of items){
   let label=keyFor(item);if(label===null||label===undefined||String(label).trim()==="")label="Unclassified";
   label=String(label);counts.set(label,(counts.get(label)||0)+1);
  }
  return [...counts.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]));
 };
 const filteredNodes=nodes.filter(item=>advancedMatches("asset",item));
 const filteredEdges=edges.filter(advancedRelationshipMatches);
 const filteredServices=services.filter(advancedServiceMatches);
 const filteredFindings=findings.filter(advancedFindingMatches);
 const evidenceRecords=[...filteredNodes,...filteredEdges].reduce((total,item)=>total+(Array.isArray(item.evidence)?item.evidence.length:0),0);
 const criticalHigh=filteredFindings.filter(f=>["critical","high"].includes(String(f.severity||"").toLowerCase())).length;
 const openServices=filteredServices.filter(service=>String(service.state||"").toLowerCase()==="open").length;
 const stream=workbenchStore.getState().streamStatus;
 const streamPresentation={
  idle:{label:"Snapshot only",detail:"No live discovery stream",state:"idle"},
  connecting:{label:"Connecting",detail:"Live stream connection is being established",state:"connecting"},
  active:{label:"Live stream",detail:"Discovery updates are being received",state:"active"},
  complete:{label:"Stream complete",detail:"The live stream reported completion",state:"complete"},
  interrupted:{label:"Stream interrupted",detail:"The live stream reported an interruption",state:"interrupted"}
 };
 const streamInfo=streamPresentation[stream]||{label:"Stream state unavailable",detail:"No recognized stream state was supplied",state:"unknown"};
 const snapshotId=activeTopology.snapshot_id||"Snapshot identifier unavailable";
 const schemaVersion=activeTopology.topology_schema?.version||"Schema version unavailable";
 const reportStatus=discoveryStatus.status||"Snapshot loaded";
 const parseSuppliedTimestamp=value=>{
  let milliseconds;
  if(typeof value==="number"&&Number.isFinite(value))milliseconds=value<1e12?value*1000:value;
  else{
   const textValue=String(value??"").trim();
   if(/^\d{10,13}$/.test(textValue)){const numeric=Number(textValue);milliseconds=textValue.length<=10?numeric*1000:numeric;}
   else milliseconds=Date.parse(textValue);
  }
  return Number.isFinite(milliseconds)&&Math.abs(milliseconds)<=8640000000000000?milliseconds:NaN;
 };
 const fmtConfidence=value=>{
  if(typeof value!=="number"||!Number.isFinite(value))return "Confidence not supplied";
  return "Confidence "+(value>=0&&value<=1?Math.round(value*100)+"%":number(value));
 };
 const panel=(eyebrow,title,description)=>{
  const section=make("section","dashboard-panel");
  section.append(make("div","dashboard-panel-kicker",eyebrow),make("h2","dashboard-panel-title",title));
  if(description)section.append(make("p","dashboard-panel-description",description));
  return section;
 };

 // Snapshot hero: distinguishes the loaded report from live collection state.
 const hero=make("header","dashboard-hero");
 const heroMain=make("div","dashboard-hero-main");
 const heroEyebrow=make("div","dashboard-hero-eyebrow");
 const heroDot=make("span","dashboard-eyebrow-mark");heroDot.setAttribute("aria-hidden","true");
 heroEyebrow.append(heroDot,make("span","","SECURITY OPERATIONS"),make("span","dashboard-eyebrow-divider","/"),make("span","","SNAPSHOT OVERVIEW"));
 heroMain.append(heroEyebrow,make("h1","dashboard-title","Network intelligence"));
 heroMain.append(make("p","dashboard-hero-copy","A focused view of the assets, relationships, findings and evidence recorded in the current investigation."));
 const snapshotLine=make("div","dashboard-snapshot-line");
 snapshotLine.append(make("span","dashboard-snapshot-id",snapshotId),make("span","dashboard-snapshot-separator","·"),make("span","","Topology schema "+schemaVersion));
 heroMain.append(snapshotLine);
 const heroAside=make("div","dashboard-hero-aside");
 const streamBadge=make("div","dashboard-stream-badge dashboard-stream-"+streamInfo.state);
 streamBadge.append(make("span","dashboard-stream-dot"),make("span","",streamInfo.label));
 streamBadge.setAttribute("role","status");streamBadge.setAttribute("aria-label",streamInfo.detail);
 heroAside.append(streamBadge);
 const heroActions=make("nav","dashboard-actions");
 heroActions.setAttribute("aria-label","Dashboard workspace shortcuts");
 heroActions.append(route("Open topology","details","dashboard-action-secondary"));
 heroActions.append(route("Attack surface","attack-surface","dashboard-route-shortcut"));
 heroActions.append(route("Attack paths","attack-paths","dashboard-route-shortcut"));
 heroActions.append(route("Digital twin","digital-twin","dashboard-route-shortcut"));
 heroActions.append(route("Security graph","security-graph","dashboard-route-shortcut"));
 heroActions.append(route("Investigation workspace","investigation","dashboard-route-shortcut"));
 heroActions.append(route("Investigation assistant","investigation-assistant","dashboard-route-shortcut"));
 heroActions.append(route("Review findings","findings","dashboard-action-primary"));
 hero.append(heroMain,heroAside,heroActions);root.append(hero);

 // Eight stable operational metrics. Every card routes to an existing investigation view.
 const metrics=[
  ["entities","Assets & entities",filteredNodes.length,filteredNodes.length+" matching · "+nodes.length+" total","details"],
  ["links","Relationships",filteredEdges.length,filteredEdges.length+" matching · "+edges.length+" total","details"],
  ["services","Services",filteredServices.length,openServices+" reported open · "+services.length+" total","traffic"],
  ["findings","Security findings",filteredFindings.length,criticalHigh+" critical/high · "+findings.length+" total","findings"],
  ["evidence","Evidence records",evidenceRecords,"Attached to matching entities and relationships","overview"],
  ["flows","Directional flows",trafficFlows.length,"Imported or streamed flow records","traffic"],
  ["history","Historical snapshots",historySnapshots.length,"Available comparison snapshots","history"],
  ["reports","Analysis reports",phaseReports.length,"Additional imported reports","phases"]
 ];
 const metricSection=make("section","dashboard-metrics-section");
 const sectionHead=make("div","dashboard-section-heading");
 const sectionTitle=make("div","");
 sectionTitle.append(make("div","dashboard-section-kicker","CURRENT SNAPSHOT"),make("h2","dashboard-section-title","Operational metrics"));
 sectionHead.append(sectionTitle,make("span","dashboard-section-note","Live counts · active investigation filters"));
 metricSection.append(sectionHead);
 const grid=make("div","dashboard-grid");grid.setAttribute("aria-label","Operational metrics");
 for(const [symbol,label,value,detail,target] of metrics){
  const card=make("button","dashboard-card");card.type="button";card.dataset.action=target;
  const top=make("div","dashboard-card-top");const symbolWrap=make("span","dashboard-card-icon");
  symbolWrap.append(icon(symbol));top.append(symbolWrap,make("span","dashboard-card-open","↗"));card.append(top);
  card.append(make("span","dashboard-card-label",label),make("strong","dashboard-card-value",number(value)),make("small","dashboard-card-detail",detail));
  card.setAttribute("aria-label",label+": "+number(value)+". "+detail+". Open "+target+".");
  card.addEventListener("click",()=>showTab(target));grid.append(card);
 }
 metricSection.append(grid);root.append(metricSection);

 // Collection context and analyst-facing finding triage.
 const mainGrid=make("div","dashboard-main-grid");
 const findingPanel=panel("TRIAGE QUEUE","Priority findings","Highest-severity supplied findings matching the active filters.");
 const sortedFindings=[...filteredFindings].sort((a,b)=>{
  const weight={critical:5,high:4,medium:3,low:2,info:1};
  return (weight[String(b.severity||"").toLowerCase()]||0)-(weight[String(a.severity||"").toLowerCase()]||0);
 }).slice(0,5);
 const findingHeader=make("div","dashboard-panel-toolbar");
 findingHeader.append(make("span","dashboard-result-count",number(filteredFindings.length)+" matching findings"));
 findingHeader.append(route("View all","findings","dashboard-text-action"));
 findingPanel.append(findingHeader);
 const findingList=make("div","dashboard-findings-list");
 if(!sortedFindings.length){
  findingList.append(make("div","dashboard-empty-state",findings.length?"No findings match the active investigation filters.":"No security findings were supplied with this snapshot."));
 }
 for(const finding of sortedFindings){
  const row=make("button","dashboard-finding-row");row.type="button";
  const severity=String(finding.severity||"unknown").toLowerCase();
  const severityBadge=make("span","dashboard-severity-badge dashboard-severity-"+severity,severity);
  const content=make("span","dashboard-finding-content");
  content.append(make("strong","dashboard-finding-title",finding.title||finding.id||"Untitled finding"));
  const meta=make("span","dashboard-finding-meta");
  const classification=String(finding.classification||"Classification not supplied").replace(/[_-]+/g," ");
  meta.append(make("span","",classification),make("span","dashboard-meta-separator","·"),make("span","",fmtConfidence(finding.confidence)));
  content.append(meta);
  const evidenceCount=Array.isArray(finding.evidence)?finding.evidence.length:null;
  const evidenceLabel=evidenceCount===null?"Evidence count unavailable":number(evidenceCount)+" evidence "+(evidenceCount===1?"record":"records");
  const tail=make("span","dashboard-finding-tail");
  tail.append(make("span","dashboard-finding-evidence",evidenceLabel),make("span","dashboard-row-arrow","›"));
  row.append(severityBadge,content,tail);
  row.addEventListener("click",()=>showTab("findings"));findingList.append(row);
 }
 findingPanel.append(findingList);
 const contextPanel=panel("COLLECTION CONTEXT","Snapshot & collection state","Reported state only — this panel does not measure live network health.");
 const contextList=make("dl","dashboard-context-list");
 const contextItems=[
  ["Report status",reportStatus],
  ["Stream state",streamInfo.label],
  ["Snapshot ID",snapshotId],
  ["Topology schema",schemaVersion],
  ["Discovery completed",discoveryStatus.completed_at||"Not supplied"]
 ];
 for(const [label,value] of contextItems){
  const row=make("div","dashboard-context-row"),term=make("dt","",label),detail=make("dd","",value);
  row.append(term,detail);contextList.append(row);
 }
 contextPanel.append(contextList);
 const contextNote=make("p","dashboard-context-note");
 contextNote.textContent=stream==="idle"?"This is a loaded snapshot. No live discovery stream is currently active.":"Stream state is taken from the Workbench connection state; it is not a reachability test.";
 contextPanel.append(contextNote);
 mainGrid.append(findingPanel,contextPanel);root.append(mainGrid);

 // Recent activity includes only timestamps supplied by evidence or finding records.
 const activityPanel=panel("EVIDENCE TIMELINE","Recent activity","Timestamped evidence and finding records in the active investigation.");
 const activityRecords=[];
 for(const item of [...filteredNodes,...filteredEdges]){
  for(const evidence of Array.isArray(item.evidence)?item.evidence:[]){
   const raw=evidence.observed_at||evidence.timestamp||evidence.details?.timestamp||evidence.details?.observed_at;
   if(!raw)continue;
   const parsed=parseSuppliedTimestamp(raw);
   activityRecords.push({title:item.label||item.relationship||item.id,kind:item.kind||"relationship",
    source:evidence.method||evidence.source||"Evidence observation",raw:String(raw),time:Number.isFinite(parsed)?parsed:NaN});
  }
 }
 for(const finding of filteredFindings){
  const raw=finding.observed_at||finding.created_at||finding.updated_at;
  if(!raw)continue;
  const parsed=parseSuppliedTimestamp(raw);
  activityRecords.push({title:finding.title||finding.id,kind:"security finding",
   source:String(finding.severity||"unknown")+" severity",raw:String(raw),time:Number.isFinite(parsed)?parsed:NaN});
 }
 activityRecords.sort((a,b)=>(Number.isFinite(b.time)?b.time:-Infinity)-(Number.isFinite(a.time)?a.time:-Infinity));
 const timeline=make("ol","dashboard-timeline");
 if(!activityRecords.length){
  const empty=make("li","dashboard-empty-state","No timestamped evidence activity is available in this snapshot. Records without supplied timestamps are not assigned dates.");
  timeline.append(empty);
 }
 for(const record of activityRecords.slice(0,8)){
  const item=make("li","dashboard-timeline-item"),marker=make("span","dashboard-timeline-marker");
  const body=make("div","dashboard-timeline-body");
  body.append(make("strong","dashboard-timeline-title",record.title),make("span","dashboard-timeline-meta",record.kind+" · "+record.source));
  const time=make("time","dashboard-timeline-time",Number.isFinite(record.time)?new Date(record.time).toLocaleString():record.raw);
  if(Number.isFinite(record.time))time.dateTime=new Date(record.time).toISOString();
  item.append(marker,body,time);timeline.append(item);
 }
 activityPanel.append(timeline);root.append(activityPanel);

 // K24 intelligence: compact count charts whose bars are relative within each category.
 const intelligence=make("section","dashboard-intelligence");
 const intelligenceHead=make("div","dashboard-section-heading");
 const intelligenceTitle=make("div","");
 intelligenceTitle.append(make("div","dashboard-section-kicker","EVIDENCE-GROUNDED ANALYSIS"),
  make("h2","dashboard-section-title","Network intelligence"));
 intelligenceHead.append(intelligenceTitle,make("span","dashboard-section-note","Descriptive counts · supplied records only"));
 intelligence.append(intelligenceHead);
 const chartGrid=make("div","dashboard-chart-grid");
 const makeChart=(title,description,rows,emptyText)=>{
  const card=make("section","dashboard-chart-card");
  const head=make("div","dashboard-chart-head");
  head.append(make("h3","dashboard-chart-title",title),make("p","dashboard-chart-description",description));
  card.append(head);
  if(!rows.length){card.append(make("div","dashboard-empty-state dashboard-chart-empty",emptyText));return card;}
  const maximum=Math.max(1,...rows.map(row=>Number(row[1])||0));
  const list=make("div","dashboard-chart-list");
  for(const [label,value,detail] of rows.slice(0,8)){
   const row=make("div","dashboard-chart-row");
   const labels=make("div","dashboard-chart-labels");
   labels.append(make("span","dashboard-chart-label",label),make("b","dashboard-chart-value",number(value)));
   const bar=make("div","dashboard-chart-track");
   const fill=make("span","dashboard-chart-fill");fill.style.width=(Math.max(0,Math.min(100,(Number(value)||0)/maximum*100)))+"%";
   bar.append(fill);bar.setAttribute("role","meter");bar.setAttribute("aria-label",label+": "+number(value));
   bar.setAttribute("aria-valuemin","0");bar.setAttribute("aria-valuemax",String(maximum));bar.setAttribute("aria-valuenow",String(Number(value)||0));
   row.append(labels,bar);if(detail)row.append(make("small","dashboard-chart-detail",detail));list.append(row);
  }
  card.append(list);return card;
 };
 const entityTypes=countBy(filteredNodes,node=>kindName(node.kind)).map(([label,value])=>[label,value,"Entities in the active filter"]);
 const evidenceStates=countBy([...filteredNodes,...filteredEdges],item=>item.classification).map(([label,value])=>[label,value,"Entities and relationships"]);
 const relationshipTypes=countBy(filteredEdges,edge=>edge.relationship).map(([label,value])=>[label,value,"Recorded relationships"]);
 const subnetRows=countBy(filteredNodes,node=>node.attributes?.subnet||node.attributes?.cidr||node.attributes?.network)
  .filter(([label])=>label!=="Unclassified").map(([label,value])=>[label,value,"Supplied subnet/CIDR attribute"]);
 const vlanRows=countBy(filteredNodes,node=>node.attributes?.vlan??node.attributes?.vlan_id)
  .filter(([label])=>label!=="Unclassified").map(([label,value])=>[label,value,"Supplied VLAN attribute"]);
 const protocolRows=countBy(trafficFlows,flow=>String(flow.protocol||flow.transport||"").toUpperCase())
  .map(([label,value])=>[label,value,"Imported or streamed flow records"]);
 const serviceRows=countBy(filteredServices.filter(service=>String(service.state||"").toLowerCase()==="open"),
  service=>service.service||service.name).map(([label,value])=>[label,value,"Reported open service records"]);
 chartGrid.append(
  makeChart("Entity composition","Normalized entity types",entityTypes,"No entities match the active filters."),
  makeChart("Evidence classification","Observed, inferred and unidentified records",evidenceStates,"No classified entities or relationships are available."),
  makeChart("Relationship types","Relationships in the active topology",relationshipTypes,"No relationships match the active filters."),
  makeChart("Observed subnet labels","CIDR and subnet attributes in source data",subnetRows,"No subnet attributes supplied."),
  makeChart("VLAN labels","VLAN attributes in source data",vlanRows,"No VLAN attributes supplied."),
  makeChart("Traffic protocols","Protocol distribution across supplied flows",protocolRows,"No traffic flow records supplied."),
  makeChart("Reported open services","Service records whose supplied state is open",serviceRows,"No matching open service records supplied.")
 );
 intelligence.append(chartGrid);root.append(intelligence);

 // Evidence coverage and limits: no composite health score is manufactured.
 const quality=panel("DATA QUALITY","Evidence coverage and data limits","These counts describe the loaded records; they do not form a composite assessment.");
 quality.classList.add("dashboard-quality");
 const missingEvidence=[...filteredNodes,...filteredEdges].filter(item=>!Array.isArray(item.evidence)||!item.evidence.length).length;
 const missingIdentity=filteredNodes.filter(item=>!item.identity).length;
 const unidentified=filteredNodes.filter(item=>item.classification==="unidentified").length;
 const qualityMetrics=[
  ["No attached evidence",missingEvidence,"Entities and relationships"],
  ["No supplied identity",missingIdentity,"Matching entities"],
  ["Unidentified entities",unidentified,"Classification is unresolved"],
  ["Reported open services",openServices,"Not a current reachability check"]
 ];
 const qualityGrid=make("div","dashboard-quality-grid");
 for(const [label,value,detail] of qualityMetrics){
  const item=make("div","dashboard-quality-item");
  item.append(make("span","dashboard-quality-label",label),make("strong","dashboard-quality-value",number(value)),make("small","dashboard-quality-detail",detail));
  qualityGrid.append(item);
 }
 quality.append(qualityGrid);
 const disclaimer=make("p","dashboard-disclaimer");
 disclaimer.textContent="These descriptive summaries do not establish segmentation, reachability, utilization or network health. Subnet and VLAN labels do not prove segmentation enforcement. Reported open services do not prove current reachability. A flow count does not establish throughput or utilization. Missing source data is not inferred.";
 quality.append(disclaimer);root.append(quality);
}
