// K29 — security relationships backed by explicit references and source evidence.
const SECURITY_GRAPH_NODE_LIMIT=120;
const SECURITY_GRAPH_EDGE_LIMIT=240;
let securityGraphSearch="";
let securityGraphNodeType="all";
let securityGraphClassification="all";
let securityGraphRelationship="all";
let securityGraphSelected=null;

const SECURITY_GRAPH_LANES=[
 ["asset","Assets"],["service","Services"],["identity","Identities"],
 ["vulnerability","Vulnerability leads"],["finding","Findings"],["threat_indicator","Threat indicators"]
];
function securityGraphElement(tag,className,value){
 const el=document.createElement(tag);if(className)el.className=className;if(value!==undefined)el.textContent=String(value);return el;
}
function securityGraphSvg(tag,attrs={}){
 const el=document.createElementNS("http://www.w3.org/2000/svg",tag);
 for(const [key,value] of Object.entries(attrs))el.setAttribute(key,String(value));
 return el;
}
function securityGraphEvidenceLabel(evidence){
 return String(evidence?.source||"Source not supplied")+" · "+String(evidence?.method||"Method not supplied")+
  " · "+String(evidence?.observed_at||evidence?.timestamp||"Timestamp not supplied");
}
function securityGraphFiltered(){
 const graph=securityRelationshipGraph,query=securityGraphSearch.trim().toLowerCase();
 const matches=(graph.nodes||[]).filter(node=>
  (securityGraphNodeType==="all"||node.record_type===securityGraphNodeType)&&
  (securityGraphClassification==="all"||node.classification===securityGraphClassification)&&
  (!query||[node.label,node.id,node.record_type,node.classification,JSON.stringify(node.attributes)].join(" ").toLowerCase().includes(query))
 );
 const visibleIds=new Set(matches.slice(0,SECURITY_GRAPH_NODE_LIMIT).map(node=>node.id));
 const matchingEdges=(graph.edges||[]).filter(edge=>securityGraphRelationship==="all"||edge.relationship===securityGraphRelationship);
 // Include immediate relationship context for a searched or filtered node, without
 // changing the direct-match count shown to the investigator.
 for(const edge of matchingEdges){
  if(visibleIds.size>=SECURITY_GRAPH_NODE_LIMIT)break;
  if(visibleIds.has(edge.source)||visibleIds.has(edge.target)){visibleIds.add(edge.source);visibleIds.add(edge.target);}
 }
 const rows=(graph.nodes||[]).filter(node=>visibleIds.has(node.id));
 const visibleEdges=matchingEdges.filter(edge=>visibleIds.has(edge.source)&&visibleIds.has(edge.target));
 return {rows,edges:visibleEdges.slice(0,SECURITY_GRAPH_EDGE_LIMIT),matchedCount:matches.length,
  hiddenNodes:Math.max(0,matches.length-SECURITY_GRAPH_NODE_LIMIT),hiddenEdges:Math.max(0,visibleEdges.length-SECURITY_GRAPH_EDGE_LIMIT)};
}
function securityGraphNodeDetail(node){
 const root=$("securityGraphSelection");if(!root)return;root.replaceChildren();
 root.append(securityGraphElement("div","eyebrow",node.record_type.replaceAll("_"," ")),
  securityGraphElement("h2","",node.label),
  securityGraphElement("p","muted",node.classification+" · "+node.id));
 const attributes=securityGraphElement("pre","security-graph-json",JSON.stringify(node.attributes,null,2));
 root.append(attributes);
 const evidence=securityGraphElement("div","security-graph-evidence-list");
 evidence.append(securityGraphElement("h3","","Evidence and provenance"));
 if(!node.evidence?.length)evidence.append(securityGraphElement("p","muted","No source evidence supplied for this record."));
 for(const item of (node.evidence||[]).slice(0,24)){
  const card=securityGraphElement("article","security-graph-evidence",securityGraphEvidenceLabel(item));
  if(item.details&&Object.keys(item.details).length)card.append(securityGraphElement("small","",JSON.stringify(item.details)));
  evidence.append(card);
 }
 if(node.evidence?.length>24)evidence.append(securityGraphElement("p","muted",(node.evidence.length-24)+" additional evidence records."));
 root.append(evidence);
 if(["asset","service"].includes(node.record_type)&&nodeById.has(node.id)){
  const open=securityGraphElement("button","security-graph-open-entity","Open topology inspector");open.type="button";
  open.addEventListener("click",()=>{showTab("details");const target=nodeById.get(node.id);if(target)select(target);});
  root.append(open);
 }
}
function securityGraphEdgeDetail(edge){
 const root=$("securityGraphSelection");if(!root)return;root.replaceChildren();
 const source=securityRelationshipGraph.nodes.find(node=>node.id===edge.source);
 const target=securityRelationshipGraph.nodes.find(node=>node.id===edge.target);
 root.append(securityGraphElement("div","eyebrow","Relationship · "+edge.classification),
  securityGraphElement("h2","",edge.relationship.replaceAll("_"," ")),
  securityGraphElement("p","muted",String(source?.label||edge.source)+" → "+String(target?.label||edge.target)),
  securityGraphElement("small","muted",edge.id));
 const attrs=securityGraphElement("pre","security-graph-json",JSON.stringify(edge.attributes||{},null,2));root.append(attrs);
 const evidence=securityGraphElement("div","security-graph-evidence-list");
 evidence.append(securityGraphElement("h3","","Evidence supporting this relationship"));
 for(const item of (edge.evidence||[]))evidence.append(securityGraphElement("article","security-graph-evidence",securityGraphEvidenceLabel(item)));
 if(!edge.evidence?.length)evidence.append(securityGraphElement("p","muted","No evidence was attached to this relationship."));
 root.append(evidence);
}
function securityGraphSelectNode(node){
 securityGraphSelected={kind:"node",id:node.id};
 document.querySelectorAll(".security-graph-node").forEach(item=>item.classList.toggle("selected",item.dataset.nodeId===node.id));
 securityGraphNodeDetail(node);
}
function securityGraphSelectEdge(edge){
 securityGraphSelected={kind:"edge",id:edge.id};
 document.querySelectorAll(".security-graph-edge").forEach(item=>item.classList.toggle("selected",item.dataset.edgeId===edge.id));
 securityGraphEdgeDetail(edge);
}
function renderSecurityGraph(){
 const pane=$("securityGraphPane");if(!pane||pane.hidden)return;
 pane.replaceChildren();
 const graph=securityRelationshipGraph;
 const head=securityGraphElement("header","security-graph-head");
 const title=securityGraphElement("div","");
 title.append(securityGraphElement("div","eyebrow","K29 · Evidence-qualified correlation"),
  securityGraphElement("h1","dashboard-title","Security Relationship Graph"),
  securityGraphElement("p","dashboard-subtitle","Correlate topology assets, services, identities, vulnerabilities, findings and threat indicators without speculative joins."));
 head.append(title);pane.append(head);
 const summary=graph.summary||{};
 const metrics=securityGraphElement("section","security-graph-metrics");
 for(const [label,value,detail] of [
  ["Graph records",summary.node_count||0,"Assets and security intelligence"],
  ["Relationships",summary.edge_count||0,"Explicitly referenced connections"],
  ["Evidence-backed",summary.evidence_backed_edges||0,"Edges with attached provenance"],
  ["Inferred links",summary.inferred_edges||0,"Qualified leads, not confirmed facts"]
 ]){
  const card=securityGraphElement("article","security-graph-metric");
  card.append(securityGraphElement("strong","",Number(value).toLocaleString()),securityGraphElement("span","",label),securityGraphElement("small","",detail));metrics.append(card);
 }
 pane.append(metrics);
 const controls=securityGraphElement("section","security-graph-controls");
 const search=document.createElement("input");search.type="search";search.id="securityGraphSearch";search.className="search";search.placeholder="Search assets, CVEs, identities, findings, indicators…";search.value=securityGraphSearch;search.setAttribute("aria-label","Search security relationship graph");
 const type=document.createElement("select");type.id="securityGraphNodeType";
 for(const [value,label] of [["all","All record types"],...SECURITY_GRAPH_LANES])type.add(new Option(label,value));
 type.value=securityGraphNodeType;
 const classification=document.createElement("select");classification.id="securityGraphClassification";
 for(const [value,label] of [["all","All classifications"],["observed","Observed"],["inferred","Inferred"],["unidentified","Unidentified"]])classification.add(new Option(label,value));
 classification.value=securityGraphClassification;
 const relationship=document.createElement("select");relationship.id="securityGraphRelationship";
 relationship.add(new Option("All relationship types","all"));
 for(const name of Object.keys(summary.relationship_types||{}).sort())relationship.add(new Option(name.replaceAll("_"," "),name));
 relationship.value=securityGraphRelationship;
 controls.append(search,type,classification,relationship);pane.append(controls);
 const filtered=securityGraphFiltered();
 const status=securityGraphElement("p","security-graph-status",
  filtered.matchedCount+" direct matches · "+filtered.rows.length+" nodes in view · "+filtered.edges.length+" edges in view"+
  (summary.unresolved_references&&Object.values(summary.unresolved_references).some(Boolean)?" · unresolved references are listed below":""));
 status.setAttribute("role","status");status.setAttribute("aria-live","polite");pane.append(status);
 const graphSection=securityGraphElement("section","security-graph-canvas-wrap");
 graphSection.append(securityGraphElement("h2","","Relationship map"));
 const legend=securityGraphElement("div","security-graph-legend");
 legend.append(securityGraphElement("span","observed","Observed · solid"),securityGraphElement("span","inferred","Inferred · dashed"));
 graphSection.append(legend);
 const laneGroups=new Map(SECURITY_GRAPH_LANES.map(([key])=>[key,[]]));
 for(const node of filtered.rows)(laneGroups.get(node.record_type)||laneGroups.get("asset")).push(node);
 for(const rows of laneGroups.values())rows.sort((a,b)=>a.label.localeCompare(b.label)||a.id.localeCompare(b.id));
 const maxRows=Math.max(1,...[...laneGroups.values()].map(rows=>rows.length));
 const height=Math.max(440,110+maxRows*86);
 const svg=securityGraphSvg("svg",{class:"security-graph-svg",viewBox:"0 0 1450 "+height,role:"group","aria-label":"Security relationship node-link graph"});
 const defs=securityGraphSvg("defs"),marker=securityGraphSvg("marker",{id:"securityGraphArrow",viewBox:"0 0 10 10",refX:8,refY:5,markerWidth:5,markerHeight:5,orient:"auto-start-reverse"});
 marker.append(securityGraphSvg("path",{d:"M 0 0 L 10 5 L 0 10 z",class:"security-graph-arrow"}));defs.append(marker);svg.append(defs);
 const positions=new Map();
 const laneX={asset:20,service:255,identity:490,vulnerability:725,finding:960,threat_indicator:1195};
 for(const [lane,label] of SECURITY_GRAPH_LANES){
  const x=laneX[lane],rows=laneGroups.get(lane);
  const laneTitle=securityGraphSvg("text",{x:x+88,y:30,class:"security-graph-lane-title"});laneTitle.textContent=label;svg.append(laneTitle);
  rows.forEach((node,index)=>{
   const y=56+index*86;positions.set(node.id,{x:x+88,y:y+27,lane});
  });
 }
 for(const edge of filtered.edges){
  const start=positions.get(edge.source),end=positions.get(edge.target);if(!start||!end)continue;
  let pathData;
  if(start.lane===end.lane){
   const side=start.y<=end.y?1:-1,x=start.x+side*82,bend=x+side*42;
   pathData="M "+x+" "+start.y+" C "+bend+" "+start.y+", "+bend+" "+end.y+", "+x+" "+end.y;
  }else{
   const direction=end.x>=start.x?1:-1,sx=start.x+direction*82,ex=end.x-direction*82,mid=(sx+ex)/2;
   pathData="M "+sx+" "+start.y+" C "+mid+" "+start.y+", "+mid+" "+end.y+", "+ex+" "+end.y;
  }
  const line=securityGraphSvg("path",{d:pathData,
   class:"security-graph-edge "+edge.classification,"marker-end":"url(#securityGraphArrow)"});
  line.dataset.edgeId=edge.id;line.setAttribute("tabindex","0");line.setAttribute("role","button");
  line.setAttribute("aria-label",edge.relationship+" relationship");
  line.append(securityGraphSvg("title",{}));line.querySelector("title").textContent=edge.relationship+" · "+edge.classification;
  const choose=()=>securityGraphSelectEdge(edge);
  line.addEventListener("click",choose);line.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();choose();}});
  svg.append(line);
 }
 for(const node of filtered.rows){
  const point=positions.get(node.id);if(!point)continue;
  const group=securityGraphSvg("g",{transform:"translate("+(point.x-82)+","+(point.y-25)+")",
   class:"security-graph-node "+node.record_type+(securityGraphSelected?.kind==="node"&&securityGraphSelected.id===node.id?" selected":"")});
  group.dataset.nodeId=node.id;group.setAttribute("tabindex","0");group.setAttribute("role","button");
  group.setAttribute("aria-label",node.record_type+": "+node.label);
  group.append(securityGraphSvg("rect",{width:164,height:52,rx:8}));
  const text1=securityGraphSvg("text",{x:10,y:20,class:"security-graph-node-label"});text1.textContent=node.label.length>22?node.label.slice(0,21)+"…":node.label;
  const text2=securityGraphSvg("text",{x:10,y:39,class:"security-graph-node-kind"});text2.textContent=node.classification+" · "+node.record_type.replaceAll("_"," ");
  group.append(text1,text2);
  const choose=()=>securityGraphSelectNode(node);
  group.addEventListener("click",choose);group.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();choose();}});
  group.append(securityGraphSvg("title",{}));group.querySelector("title").textContent=node.label+" · "+node.id;
  svg.append(group);
 }
 if(!filtered.rows.length)graphSection.append(securityGraphElement("div","empty-state","No records match the active search and filters."));
 else graphSection.append(svg);
 if(filtered.hiddenNodes||filtered.hiddenEdges)graphSection.append(securityGraphElement("p","muted",(filtered.hiddenNodes?filtered.hiddenNodes+" more matching nodes":"")+(filtered.hiddenNodes&&filtered.hiddenEdges?" · ":"")+(filtered.hiddenEdges?filtered.hiddenEdges+" additional relationships":"")+" are not drawn in this bounded view."));
 pane.append(graphSection);
 const legendSummary=securityGraphElement("section","security-graph-limitations");
 legendSummary.append(securityGraphElement("h2","","Correlation rules and unresolved references"));
 legendSummary.append(securityGraphElement("p","muted","Edges require a stable asset ID reference, an explicit identity reference field, or an exact normalized threat-indicator match. Similar names, labels, addresses or port numbers do not create security relationships."));
 const unresolved=summary.unresolved_references||{};
 const unresolvedRows=Object.entries(unresolved).filter(([,count])=>Number(count)>0);
 if(unresolvedRows.length){
  const list=securityGraphElement("div","security-graph-unresolved");
  for(const [kind,count] of unresolvedRows)list.append(securityGraphElement("div","",kind.replaceAll("_"," ")+": "+count+" reference(s) not linked"));
  legendSummary.append(list);
 }else legendSummary.append(securityGraphElement("p","muted","No unresolved explicit references were recorded."));
 pane.append(legendSummary);
 const relationships=securityGraphElement("section","security-graph-relationship-list");
 relationships.append(securityGraphElement("h2","","Relationships in this view"));
 const list=securityGraphElement("div","security-graph-relationship-rows");
 for(const edge of filtered.edges.slice(0,160)){
  const source=graph.nodes.find(node=>node.id===edge.source),target=graph.nodes.find(node=>node.id===edge.target);
  const button=securityGraphElement("button","security-graph-relationship"+(securityGraphSelected?.kind==="edge"&&securityGraphSelected.id===edge.id?" selected":""));
  button.type="button";button.append(securityGraphElement("strong","",edge.relationship.replaceAll("_"," ")),
   securityGraphElement("span","",String(source?.label||edge.source)+" → "+String(target?.label||edge.target)),
   securityGraphElement("small","",edge.classification+" · "+edge.evidence.length+" evidence record(s)"));
  button.addEventListener("click",()=>{securityGraphSelected={kind:"edge",id:edge.id};renderSecurityGraph();securityGraphEdgeDetail(edge);});
  list.append(button);
 }
 if(!filtered.edges.length)list.append(securityGraphElement("p","muted","No explicit relationships match the current view."));
 relationships.append(list);pane.append(relationships);
 const selection=securityGraphElement("section","security-graph-selection");selection.id="securityGraphSelection";pane.append(selection);
 if(securityGraphSelected?.kind==="node"){
  const node=graph.nodes.find(item=>item.id===securityGraphSelected.id);if(node)securityGraphNodeDetail(node);
 }else if(securityGraphSelected?.kind==="edge"){
  const edge=graph.edges.find(item=>item.id===securityGraphSelected.id);if(edge)securityGraphEdgeDetail(edge);
 }else selection.append(securityGraphElement("p","muted","Select a node or relationship to inspect its source references and provenance."));
 const searchHandler=()=>{
  const start=search.selectionStart,end=search.selectionEnd;
  securityGraphSearch=search.value;renderSecurityGraph();
  const next=$("securityGraphSearch");if(next){next.focus();if(Number.isInteger(start)&&Number.isInteger(end))next.setSelectionRange(start,end);}
 };
 search.addEventListener("input",searchHandler);
 type.addEventListener("change",()=>{securityGraphNodeType=type.value;renderSecurityGraph();});
 classification.addEventListener("change",()=>{securityGraphClassification=classification.value;renderSecurityGraph();});
 relationship.addEventListener("change",()=>{securityGraphRelationship=relationship.value;renderSecurityGraph();});
}
