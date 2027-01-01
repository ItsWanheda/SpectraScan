// K26 attack-path visualization. Paths are graph traversals, not exploit simulation.
let attackPathIncludeInferred=true,attackPathResults=[],attackPathStatus="";
const ATTACK_PATH_MAX_NODES=5000,ATTACK_PATH_MAX_EXPANSIONS=30000;
function attackPathNodeEligible(node){return !!node&&["host","device","gateway","network","subnet","domain","service","port","interface"].includes(node.kind);}
function attackPathNodeLabel(node){return String(node.label||node.identity||node.id)+" · "+kindName(node.kind)+" · "+String(node.classification||"unclassified");}
function attackPathEdgeStatus(edge){
 const attrs=edge.attributes&&typeof edge.attributes==="object"?edge.attributes:{};
 const reachability=String(edge.reachability||attrs.reachability||"").toLowerCase();
 const evidence=Array.isArray(edge.evidence)?edge.evidence:[];
 const validatedTcpEvidence=evidence.some(item=>{
  if(!item||typeof item!=="object")return false;
  const source=String(item.source||"").trim().toLowerCase();
  const method=String(item.method||"").trim().toLowerCase();
  const address=item.address||item.details?.address;
  const port=Number(item.port??item.details?.port);
  return source==="active validation report"&&method==="successful tcp connection"&&
   typeof address==="string"&&address.trim().length>0&&Number.isInteger(port)&&port>=1&&port<=65535;
 });
 // A generic "validated" flag is not proof. Only the explicit successful-TCP
 // validation record emitted by the authorized validation pipeline earns this status.
 if(edge.relationship==="verified_tcp_reachability"&&
    reachability==="verified_from_validation_runner"&&validatedTcpEvidence)return "validated";
 if(edge.classification==="inferred")return "inferred";
 return "observed";
}
function attackPathEdgeEvidence(edge){
 return Array.isArray(edge.evidence)?edge.evidence:[];
}
function attackPathAdjacency(includeInferred){
 const map=new Map(nodes.map(node=>[node.id,[]]));
 let accepted=0;
 for(const edge of edges){
  if(!advancedRelationshipMatches(edge))continue;
  if(edge.classification==="inferred"&&!includeInferred)continue;
  if(edge.classification!=="observed"&&edge.classification!=="inferred")continue;
  if(!map.has(edge.source)||!map.has(edge.target))continue;
  const directed=relationshipIsDirected(edge);
  const forward={edge,from:edge.source,to:edge.target,reversed:false,directed,status:attackPathEdgeStatus(edge)};
  map.get(edge.source).push(forward);accepted++;
  if(!directed)map.get(edge.target).push({...forward,from:edge.target,to:edge.source,reversed:true});
 }
 for(const list of map.values())list.sort((a,b)=>{
  const rank={validated:0,observed:1,inferred:2};
  return rank[a.status]-rank[b.status]||String(a.edge.relationship).localeCompare(String(b.edge.relationship))||a.to.localeCompare(b.to)||a.edge.id.localeCompare(b.edge.id);
 });
 return {map,accepted};
}
function attackPathEnumerate(source,target,{includeInferred=true,maxHops=8,maxPaths=5}={}){
 if(!nodeById.has(source)||!nodeById.has(target)||source===target)return {paths:[],expanded:0,truncated:false,acceptedEdges:0};
 const {map,accepted}=attackPathAdjacency(includeInferred);
 const queue=[{nodeIds:[source],links:[]}],found=[],seen=new Set();let cursor=0,expanded=0,truncated=false;
 while(cursor<queue.length){
  const state=queue[cursor++];
  if(state.links.length>=maxHops)continue;
  for(const arc of map.get(state.nodeIds[state.nodeIds.length-1])||[]){
   if(state.nodeIds.includes(arc.to))continue;
   expanded++;
   if(expanded>ATTACK_PATH_MAX_EXPANSIONS){truncated=true;break;}
   const nodeIds=[...state.nodeIds,arc.to],links=[...state.links,arc];
   if(arc.to===target){
    const key=links.map(link=>link.edge.id+(link.reversed?"<":">")).join("|");
    if(!seen.has(key)){seen.add(key);found.push({nodeIds,links});}
   }else queue.push({nodeIds,links});
  }
  if(truncated)break;
 }
 const quality=path=>{const counts={validated:0,observed:0,inferred:0};for(const link of path.links)counts[link.status]++;return counts;};
 found.sort((a,b)=>{
  const x=quality(a),y=quality(b);
  return y.validated-x.validated||y.observed-x.observed||x.inferred-y.inferred||
   a.links.length-b.links.length||a.links.map(link=>link.edge.id).join("|").localeCompare(b.links.map(link=>link.edge.id).join("|"));
 });
 return {paths:found.slice(0,maxPaths).map(path=>({...path,counts:quality(path)})),expanded,truncated,acceptedEdges:accepted};
}
function attackPathContext(){
 const findingsByNode=new Map(),exposureByNode=new Map();
 for(const finding of findings.filter(advancedFindingMatches)){
  for(const id of Array.isArray(finding.entities)?finding.entities:[]){
   if(!findingsByNode.has(id))findingsByNode.set(id,[]);
   findingsByNode.get(id).push(finding);
  }
 }
 if(typeof buildAttackSurfaceRecords==="function"){
  for(const row of buildAttackSurfaceRecords()){
   const context=row.externalVerified?"External vantage verified":row.externalLabel?"External-facing label":row.reachable?"Reported reachable":"";
   if(!context)continue;
   for(const nodeId of [row.host?.id,row.serviceNode?.id].filter(Boolean)){
    if(!exposureByNode.has(nodeId))exposureByNode.set(nodeId,new Set());
    exposureByNode.get(nodeId).add(context);
   }
  }
 }
 return {findingsByNode,exposureByNode};
}
function attackPathClassification(path){
 const c=path.counts;
 if(c.inferred&&c.validated&&c.observed)return "Mixed validated, observed and inferred";
 if(c.inferred&&c.validated)return "Mixed validated and inferred";
 if(c.inferred&&c.observed)return "Mixed observed and inferred";
 if(c.inferred)return "Inferred path";
 if(c.validated===path.links.length)return "Validated path";
 if(c.validated&&c.observed)return "Mixed validated and observed";
 return "Observed path";
}
function renderAttackPaths(){
 const root=$("attackPathsPane");if(!root||root.hidden)return;root.replaceChildren();attackPathResults=[];attackPathStatus="";
 const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};
 const button=(label,cls,action)=>{const el=make("button",cls,label);el.type="button";el.addEventListener("click",action);return el;};
 const eligible=nodes.filter(node=>attackPathNodeEligible(node)&&advancedMatches("asset",node))
  .sort((a,b)=>kindName(a.kind).localeCompare(kindName(b.kind))||String(a.label).localeCompare(String(b.label))||a.id.localeCompare(b.id));
 const head=make("header","attack-path-head"),intro=make("div","");
 intro.append(make("div","eyebrow","K26 · Evidence-backed graph traversal"),make("h1","dashboard-title","Attack paths"),
  make("p","dashboard-subtitle",activeTopology.snapshot_id+" · "+eligible.length+" eligible entities · "+edges.length+" total relationships"));
 const actions=make("div","dashboard-actions");
 actions.append(button("Open topology","",()=>showTab("details")),button("Attack surface","",()=>showTab("attack-surface")));
 head.append(intro,actions);root.append(head);
 if(!eligible.length){root.append(make("div","dashboard-empty","No eligible network entities are present in this snapshot."));return;}
 const controls=make("section","dashboard-section attack-path-controls");
 const form=make("div","attack-path-form");
 const sourceLabel=make("label","attack-path-field");sourceLabel.append(make("span","","Path source"));
 const source=document.createElement("select");source.id="attackPathSource";source.setAttribute("aria-label","Attack path source");
 const targetLabel=make("label","attack-path-field");targetLabel.append(make("span","","Path destination"));
 const target=document.createElement("select");target.id="attackPathTarget";target.setAttribute("aria-label","Attack path destination");
 const options=eligible.slice(0,ATTACK_PATH_MAX_NODES);
 for(const [index,node] of options.entries()){
  const label=attackPathNodeLabel(node);
  source.add(new Option(label,node.id));target.add(new Option(label,node.id));
 }
 const sourceNode=options.find(node=>node.kind==="host")||options[0];
 const targetNode=options.find(node=>node.id!==sourceNode.id&&node.kind==="host")||options.find(node=>node.id!==sourceNode.id);
 if(sourceNode)source.value=sourceNode.id;if(targetNode)target.value=targetNode.id;
 sourceLabel.append(source);targetLabel.append(target);form.append(sourceLabel,targetLabel);
 const settings=make("div","attack-path-settings");
 const inferredLabel=make("label","attack-path-check"),inferred=document.createElement("input");
 inferred.type="checkbox";inferred.id="attackPathIncludeInferred";inferred.checked=attackPathIncludeInferred;
 inferred.addEventListener("change",()=>{attackPathIncludeInferred=inferred.checked;});
 inferredLabel.append(inferred,make("span","","Include inferred relationships"));
 const hopsLabel=make("label","attack-path-field");hopsLabel.append(make("span","","Maximum hops"));
 const hops=document.createElement("select");hops.id="attackPathMaxHops";for(const value of [4,6,8,10,12])hops.add(new Option(String(value),String(value)));hops.value="8";hopsLabel.append(hops);
 const maxPathsLabel=make("label","attack-path-field");maxPathsLabel.append(make("span","","Maximum paths"));
 const maxPaths=document.createElement("select");maxPaths.id="attackPathMaxResults";for(const value of [1,3,5])maxPaths.add(new Option(String(value),String(value)));maxPaths.value="5";maxPathsLabel.append(maxPaths);
 settings.append(inferredLabel,hopsLabel,maxPathsLabel);
 const run=button("Find recorded paths","primary",()=>{
  attackPathIncludeInferred=inferred.checked;
  const result=attackPathEnumerate(source.value,target.value,{includeInferred:inferred.checked,maxHops:Number(hops.value),maxPaths:Number(maxPaths.value)});
  attackPathResults=result.paths;attackPathStatus=result.truncated?"Search reached the "+ATTACK_PATH_MAX_EXPANSIONS.toLocaleString()+"-expansion safety cap. Results may be incomplete.":result.paths.length?"Search complete.":"No recorded path matched the current relationship filters and direction rules.";
  renderAttackPathResults();
 });
 form.append(settings,run);
 controls.append(form,make("p","dashboard-subtitle",options.length+" of "+eligible.length+" entities available in endpoint selectors"+(eligible.length>options.length?" · selector capped to keep large snapshots responsive.":"")));
 root.append(controls);
 root.append(make("p","dashboard-subtitle","A TCP-validated edge records a successful connection from the authorized validation runner based on supplied report evidence. It does not prove end-to-end or public reachability; imported reports are not cryptographically authenticated."));
 const resultHost=make("div","attack-path-results");resultHost.id="attackPathResults";root.append(resultHost);
 attackPathStatus="Choose a source and destination, then find recorded paths.";
 renderAttackPathResults();
}
function renderAttackPathResults(){
 const root=$("attackPathResults");if(!root)return;root.replaceChildren();
 const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};
 const button=(label,cls,action)=>{const el=make("button",cls,label);el.type="button";el.addEventListener("click",action);return el;};
 root.append(make("p","dashboard-subtitle attack-path-status",attackPathStatus));
 if(!attackPathResults.length){root.append(make("div","dashboard-empty","No paths to display. Path discovery uses supplied topology relationships only."));return;}
 const context=attackPathContext();
 const findingsByNode=context.findingsByNode,exposureByNode=context.exposureByNode;
 for(const [index,path] of attackPathResults.entries()){
  const card=make("article","dashboard-section attack-path-card"),classification=attackPathClassification(path);
  const counts=path.counts;
  const heading=make("header","attack-path-card-head");
  heading.append(make("div","attack-path-card-title", "Path "+(index+1)+" · "+classification),
   make("span","attack-path-hops",path.links.length+" hops"));
  const metrics=make("div","attack-path-edge-summary");
  for(const [key,label] of [["validated","Validated"],["observed","Observed"],["inferred","Inferred"]]){
   const item=make("span","",label+" "+counts[key]);metrics.append(item);
  }
  card.append(heading,metrics);
  const steps=make("div","attack-path-steps");
  path.nodeIds.forEach((id,nodeIndex)=>{
   const node=nodeById.get(id);if(!node)return;
   const entry=make("div","attack-path-node");
   const nodeButton=button(node.label||node.id,"attack-path-node-link",()=>{const item=nodeById.get(id);if(item)select(item,{focus:true});});
   entry.append(make("span","attack-path-step-index",String(nodeIndex+1)),nodeButton,
    make("small","attack-path-node-kind",kindName(node.kind)+" · "+String(node.classification||"unclassified")));
   const nodeFindings=findingsByNode.get(id)||[],contexts=[...(exposureByNode.get(id)||[])];
   if(nodeFindings.length)entry.append(make("span","attack-path-context",nodeFindings.length+" linked finding(s), "+nodeFindings.filter(f=>Array.isArray(f.evidence)&&f.evidence.length).length+" evidence-backed"));
   for(const label of contexts)entry.append(make("span","attack-path-context",label));
   steps.append(entry);
   if(nodeIndex<path.links.length){
    const link=path.links[nodeIndex],edge=link.edge,status=link.status;
    const relation=make("div","attack-path-edge "+status);
    const direction=link.directed?"→":"↔";
    relation.append(make("span","attack-path-edge-direction",(link.reversed?node.label:node.label)+" "+direction+" "+(nodeById.get(link.to)?.label||link.to)),
     make("strong","attack-path-edge-label",edge.relationship),
     make("small","attack-path-edge-status",status==="validated"?"Validated · evidence attached":status==="inferred"?"Inferred relationship": "Observed · evidence attached"));
    if(typeof edge.confidence==="number"&&Number.isFinite(edge.confidence))relation.append(make("small","attack-path-edge-confidence","Confidence "+Math.round(edge.confidence*100)+"%"));
    const provenance=attackPathEdgeEvidence(edge).slice(0,3).map(item=>{
     const row=make("small","attack-path-provenance",(item.method||"Observation")+" · "+(item.source||"Source not supplied")+(item.observed_at?" · "+item.observed_at:""));return row;
    });
    for(const row of provenance)relation.append(row);
    steps.append(relation);
   }
  });
  card.append(steps);
  card.append(button("Highlight path in topology","",()=>{
   investigationPath=path.nodeIds.slice();pathSource=path.nodeIds[0];pathTarget=path.nodeIds[path.nodeIds.length-1];
   draw();renderInventory();showTab("details");
  }));
  root.append(card);
 }
}
