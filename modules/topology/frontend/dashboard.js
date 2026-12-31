// K16 operational dashboard: all values originate in workbench report/stream data.
function renderDashboard(){
 const root=$("dashboardPane");if(!root)return;root.replaceChildren();
 const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};
 const nav=(label,route)=>{const b=make("button","",label);b.type="button";b.addEventListener("click",()=>showTab(route));return b;};
 const filteredNodes=nodes.filter(item=>advancedMatches("asset",item)),filteredEdges=edges.filter(advancedRelationshipMatches),filteredServices=services.filter(advancedServiceMatches),filteredFindings=findings.filter(advancedFindingMatches);
 const evidence=[...filteredNodes,...filteredEdges].reduce((n,x)=>n+(Array.isArray(x.evidence)?x.evidence.length:0),0);
 const critical=filteredFindings.filter(f=>["critical","high"].includes(String(f.severity||"").toLowerCase())).length;
 const openServices=filteredServices.filter(s=>String(s.state||"").toLowerCase()==="open").length;
 const stream=workbenchStore.getState().streamStatus;
 const streamNames={idle:"No live stream",connecting:"Connecting",active:"Live stream active",complete:"Stream completed",interrupted:"Stream interrupted"};
 const head=make("header","dashboard-head"),intro=make("div","");
 intro.append(make("div","eyebrow","Operational overview"),make("h1","dashboard-title","Network dashboard"),make("p","dashboard-subtitle",activeTopology.snapshot_id+" · "+String(activeTopology.topology_schema?.version||"Schema unavailable")));
 const actions=make("div","dashboard-actions");actions.append(nav("Open topology","details"),nav("Attack surface","attack-surface"),nav("Attack paths","attack-paths"),nav("Digital twin","digital-twin"),nav("Security graph","security-graph"),nav("Investigation workspace","investigation"),nav("Investigation assistant","investigation-assistant"),nav("Review findings","findings"));head.append(intro,actions);root.append(head);
 const metrics=[["Assets & entities",filteredNodes.length,filteredNodes.length+" matching · "+nodes.length+" total","details"],["Relationships",filteredEdges.length,filteredEdges.length+" matching · "+edges.length+" total","details"],["Services",filteredServices.length,openServices+" reported open · "+services.length+" total","traffic"],["Security findings",filteredFindings.length,critical+" critical/high · "+findings.length+" total","findings"],["Evidence records",evidence,"Evidence attached to entities and links","overview"],["Directional flows",trafficFlows.length,"Imported or streamed flow records","traffic"],["Historical snapshots",historySnapshots.length,"Available comparison snapshots","history"],["Analysis reports",phaseReports.length,"Additional imported reports","phases"]];
 const grid=make("section","dashboard-grid");grid.setAttribute("aria-label","Operational metrics");
 for(const [label,value,detail,route] of metrics){const card=make("button","dashboard-card");card.type="button";card.dataset.action=route;card.append(make("strong","",Number(value).toLocaleString()),make("span","",label),make("small","",detail));card.addEventListener("click",()=>showTab(route));grid.append(card);}root.append(grid);
 const cols=make("div","dashboard-columns"),health=make("section","dashboard-section");health.append(make("h2","","Collection and snapshot health"));
 const healthGrid=make("div","dashboard-health");
 for(const [label,value] of [["Report status",discoveryStatus.status||"Imported snapshot"],["Stream state",streamNames[stream]||"Unknown"],["Snapshot",activeTopology.snapshot_id],["Discovery completed",discoveryStatus.completed_at||"Not supplied"]]){const item=make("div","dashboard-health-item");item.append(make("span","",label),make("strong","",value));healthGrid.append(item);}
 health.append(healthGrid,make("p","dashboard-subtitle","Health reflects supplied report and stream state. An imported snapshot is not evidence of a running scan."));
 const findingsPanel=make("section","dashboard-section");findingsPanel.append(make("h2","","Priority findings"));
 const findingList=make("div","dashboard-list"),priority=[...filteredFindings].sort((a,b)=>{const w={critical:5,high:4,medium:3,low:2,info:1};return (w[String(b.severity||"").toLowerCase()]||0)-(w[String(a.severity||"").toLowerCase()]||0);}).slice(0,5);
 if(!priority.length)findingList.append(make("div","dashboard-empty",findings.length?"No findings match the active investigation filters.":"No security findings were supplied with this snapshot."));
 for(const f of priority){const row=make("button","dashboard-row");row.type="button";const main=make("span","dashboard-row-main");main.append(make("strong","",f.title||f.id||"Untitled finding"),make("small","",String(f.classification||"unclassified")+" · "+String(f.confidence??"Confidence not supplied")+" confidence"));row.append(main,make("span","dashboard-severity",String(f.severity||"unknown")));row.addEventListener("click",()=>showTab("findings"));findingList.append(row);}
 findingsPanel.append(findingList);cols.append(health,findingsPanel);root.append(cols);
 const activity=make("section","dashboard-section");activity.style.maxWidth="1500px";activity.style.margin="14px auto 0";activity.append(make("h2","","Recent evidence activity"));
 const records=[];
 for(const item of [...filteredNodes,...filteredEdges])for(const ev of Array.isArray(item.evidence)?item.evidence:[]){const raw=ev.observed_at||ev.timestamp||ev.details?.timestamp||ev.details?.observed_at;records.push({title:item.label||item.relationship||item.id,kind:item.kind||"relationship",source:ev.method||ev.source||"Evidence observation",raw,time:raw?Date.parse(raw):NaN});}
 for(const f of filteredFindings){const raw=f.observed_at||f.created_at||f.updated_at;if(raw)records.push({title:f.title||f.id,kind:"security finding",source:String(f.severity||"unknown")+" severity",raw,time:Date.parse(raw)});}
 records.sort((a,b)=>(Number.isFinite(b.time)?b.time:-Infinity)-(Number.isFinite(a.time)?a.time:-Infinity));
 const list=make("div","dashboard-list");if(!records.length)list.append(make("div","dashboard-empty","No timestamped evidence activity is available in this snapshot."));
 for(const item of records.slice(0,8)){const row=make("div","dashboard-row"),main=make("span","dashboard-row-main");main.append(make("strong","",item.title),make("small","",item.kind+" · "+item.source));row.append(main,make("time","",item.raw||"Timestamp not supplied"));list.append(row);}
 activity.append(list);root.append(activity);

 // K24 intelligence panels: summaries are computed only from the active, filtered snapshot.
 const breakdown=(title,rows,empty)=>{const section=make("section","dashboard-section"),body=make("div","dashboard-breakdown");section.append(make("h2","",title));if(!rows.length)body.append(make("div","dashboard-empty",empty));for(const [label,count,detail] of rows){const row=make("div","dashboard-breakdown-row"),main=make("span","dashboard-row-main");main.append(make("strong","",label),make("small","",detail||""));row.append(main,make("b","dashboard-breakdown-value",Number(count).toLocaleString()));body.append(row);}section.append(body);return section;};
 const countBy=(items,keyFn)=>{const map=new Map();for(const item of items){const key=String(keyFn(item)||"Unclassified");map.set(key,(map.get(key)||0)+1);}return [...map.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]));};
 const entityTypes=countBy(filteredNodes,n=>n.kind).map(([k,v])=>[kindName(k),v,"Entities in the active filter"]);
 const evidenceStates=countBy([...filteredNodes,...filteredEdges],x=>x.classification).map(([k,v])=>[k,v,"Entities and relationships"]);
 const relationshipTypes=countBy(filteredEdges,e=>e.relationship).slice(0,8).map(([k,v])=>[k,v,"Recorded relationships"]);
 const subnets=countBy(filteredNodes,n=>n.attributes?.subnet||n.attributes?.cidr||n.attributes?.network).filter(([k])=>k!=="Unclassified");
 const vlans=countBy(filteredNodes,n=>n.attributes?.vlan??n.attributes?.vlan_id).filter(([k])=>k!=="Unclassified");
 const flowProtocols=countBy(trafficFlows,f=>f.protocol||f.transport).map(([k,v])=>[k.toUpperCase(),v,"Imported or streamed flow records"]);
 const exposure=filteredServices.filter(s=>String(s.state||"").toLowerCase()==="open");
 const serviceTypes=countBy(exposure,s=>s.service||s.name||"Unclassified").slice(0,8).map(([k,v])=>[k,v,"Reported open service records"]);
 const intelligence=make("section","dashboard-intelligence");
 intelligence.append(make("div","dashboard-intelligence-heading","Network intelligence"));
 const top=make("div","dashboard-intelligence-grid");
 top.append(breakdown("Entity composition",entityTypes,"No entities match the active filters."));
 top.append(breakdown("Evidence classification",evidenceStates,"No classified entities or relationships are available."));
 top.append(breakdown("Relationship types",relationshipTypes,"No relationships match the active filters."));
 const lower=make("div","dashboard-intelligence-grid");
 lower.append(breakdown("Observed subnet labels",subnets.slice(0,8).map(([k,v])=>[k,v,"Supplied subnet/CIDR attributes"]),subnets.length?"No subnet attributes supplied.":"No subnet attributes supplied."));
 lower.append(breakdown("VLAN labels",vlans.slice(0,8).map(([k,v])=>[k,v,"Supplied VLAN attributes"]),"No VLAN attributes supplied."));
 lower.append(breakdown("Traffic protocols",flowProtocols,"No traffic flow records supplied."));
 lower.append(breakdown("Reported open services",serviceTypes,"No matching open service records supplied."));
 intelligence.append(top,lower);root.append(intelligence);
 const quality=make("section","dashboard-section dashboard-quality");quality.append(make("h2","","Evidence coverage and data limits"));
 const missingEvidence=[...filteredNodes,...filteredEdges].filter(x=>!Array.isArray(x.evidence)||!x.evidence.length).length;
 const missingIdentity=filteredNodes.filter(x=>!x.identity).length;
 const unknownEntities=filteredNodes.filter(x=>x.classification==="unidentified").length;
 const qualityGrid=make("div","dashboard-quality-grid");
 for(const [label,value,detail] of [["Entities/links without evidence",missingEvidence,"No attached evidence record in this snapshot"],["Entities without identity",missingIdentity,"Stable graph ID remains available"],["Unidentified entities",unknownEntities,"Classification is not resolved"],["Open service records",exposure.length,"Reported state only; not a fresh reachability check"]]){const card=make("div","dashboard-health-item");card.append(make("span","",label),make("strong","",Number(value).toLocaleString()),make("small","",detail));qualityGrid.append(card);}
 quality.append(qualityGrid,make("p","dashboard-subtitle","Subnet, VLAN, service and flow summaries are descriptive counts of supplied records. They do not establish segmentation, reachability, utilization, vulnerability, or current network health."));root.append(quality);
}
