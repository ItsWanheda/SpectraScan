// K16 operational dashboard: all values originate in workbench report/stream data.
function renderDashboard(){
 const root=$("dashboardPane");if(!root)return;root.replaceChildren();
 const make=(tag,cls,value)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(value!==undefined)el.textContent=String(value);return el;};
 const nav=(label,route)=>{const b=make("button","",label);b.type="button";b.addEventListener("click",()=>showTab(route));return b;};
 const filteredNodes=nodes.filter(item=>advancedMatches("asset",item)),filteredEdges=edges.filter(item=>advancedMatches("relationship",item)),filteredServices=services.filter(item=>advancedMatches("service",item)),filteredFindings=findings.filter(item=>advancedMatches("finding",item));
 const evidence=[...filteredNodes,...filteredEdges].reduce((n,x)=>n+(Array.isArray(x.evidence)?x.evidence.length:0),0);
 const critical=filteredFindings.filter(f=>["critical","high"].includes(String(f.severity||"").toLowerCase())).length;
 const openServices=filteredServices.filter(s=>String(s.state||"").toLowerCase()==="open").length;
 const stream=workbenchStore.getState().streamStatus;
 const streamNames={idle:"No live stream",connecting:"Connecting",active:"Live stream active",complete:"Stream completed",interrupted:"Stream interrupted"};
 const head=make("header","dashboard-head"),intro=make("div","");
 intro.append(make("div","eyebrow","Operational overview"),make("h1","dashboard-title","Network dashboard"),make("p","dashboard-subtitle",activeTopology.snapshot_id+" · "+String(activeTopology.topology_schema?.version||"Schema unavailable")));
 const actions=make("div","dashboard-actions");actions.append(nav("Open topology","details"),nav("Review findings","findings"));head.append(intro,actions);root.append(head);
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
}
