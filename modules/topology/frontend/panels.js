function renderInventory(){const list=$("inventory");list.replaceChildren();const visible=nodes.filter(visibleNode).sort((a,b)=>networkGroup(a).localeCompare(networkGroup(b))||a.kind.localeCompare(b.kind)||a.label.localeCompare(b.label));const groups=new Map();for(const n of visible){const key=["host","device","interface","gateway"].includes(n.kind)?networkGroup(n):kindName(n.kind)+" inventory";if(!groups.has(key))groups.set(key,[]);groups.get(key).push(n);}for(const [group,items] of groups){const section=document.createElement("details");section.className="inventory-group";section.open=true;const heading=document.createElement("summary");heading.className="tree-group";heading.textContent=group+" · "+items.length;section.append(heading);for(const n of items){const type=deviceType(n),button=document.createElement("button");button.className="item"+(selected?.id===n.id?" active":"")+(investigationPath.includes(n.id)?" path-active":"");button.type="button";button.setAttribute("aria-label",n.label+" "+kindName(n.kind)+" "+n.classification);button.innerHTML='<span class="device-shape" title="'+esc(type)+'">'+esc(DEVICE_GLYPHS[type]||GLYPHS[n.kind]||"?")+'</span><span class="item-main"><span class="item-name">'+esc(n.label)+'</span><span class="item-sub">'+esc(kindName(n.kind))+" · "+esc(type)+" · "+esc(networkGroup(n))+" · "+esc(n.id.slice(0,9))+'</span></span><span class="pill '+esc(n.classification)+'">'+esc(n.classification)+'</span>';button.addEventListener("click",()=>select(n));section.append(button);}list.append(section);}$("inventoryCount").textContent=visible.length+" of "+nodes.length+" entities · "+edges.filter(advancedRelationshipMatches).length+" of "+edges.length+" relationships · "+groups.size+" collapsible groups";}function select(item){
 selected=item;
 dispatchWorkbench("selection",item?.id||null);
 renderInventory();
 draw();
 if(typeof focusSelection==="function")focusSelection(item);
 showTab("details");
 if(window.matchMedia("(max-width: 820px)").matches){
  $("right").classList.add("mobile-open");
  $("left").classList.remove("mobile-open");
 }
 const details=$("detailsPane");
 if(item.type==="edge"){
  const source=nodeById.get(item.source),target=nodeById.get(item.target);
  details.innerHTML='<div class="eyebrow">Relationship</div><div class="panel-title">'+
   esc(item.relationship)+'</div>'+kv("Classification",item.classification)+
   kv("Confidence",confidence(item.confidence))+kv("Source",source?.label||item.source)+
   kv("Target",target?.label||item.target)+kv("Relationship ID",item.id)+
   '<div class="section"><h3>Evidence provenance</h3>'+evidenceHtml(item.evidence)+'</div>';
 }else{
  const connected=(adj.get(item.id)||[]).map(link=>{
   const node=nodeById.get(link.other);
   return '<button class="item" data-related="'+esc(link.other)+'"><span class="glyph">'+
    esc(GLYPHS[node?.kind]||"?")+'</span><span class="item-main"><span class="item-name">'+
    esc(node?.label||link.other)+'</span><span class="item-sub">'+esc(link.edge.relationship)+
    ' · '+esc(link.edge.classification)+'</span></span></button>';
  }).join("")||'<div class="muted">No connected entities.</div>';
  details.innerHTML='<div class="node-head"><div class="glyph">'+
   esc(GLYPHS[item.kind]||"?")+'</div><div><h2>'+esc(item.label)+
   '</h2><span class="pill '+esc(item.classification)+'">'+esc(item.classification)+
   '</span></div></div><div class="section"><h3>Identity & confidence</h3>'+
   kv("Entity type",kindName(item.kind))+kv("Confidence",confidence(item.confidence))+
   kv("Stable ID",item.id)+kv("Identity",item.identity)+
   kv("Relationships",(adj.get(item.id)||[]).length)+
   kv("Evidence records",(item.evidence||[]).length)+'</div><div class="section"><h3>Attributes</h3>'+
   Object.entries(item.attributes||{}).map(([key,value])=>
    kv(key,typeof value==="object"?JSON.stringify(value):value)).join("")+
   '</div><div class="section"><h3>Connected entities</h3>'+connected+
   '</div><div class="section"><h3>Evidence provenance</h3>'+
   evidenceHtml(item.evidence)+'</div>';
  const controls=document.createElement("div");
  controls.className="section";
  controls.innerHTML='<h3>Investigation path</h3><div class="toolbar-row">'+
   '<button id="pathSource">Set as source</button><button id="pathTarget">Trace to this asset</button>'+
   '</div><p class="muted">Choose a source asset, then select a destination to trace recorded topology relationships.</p>';
  details.append(controls);
  $("pathSource").addEventListener("click",()=>traceAction("source",item.id));
  $("pathTarget").addEventListener("click",()=>traceAction("target",item.id));
  const linked=services.filter(service=>advancedServiceMatches(service)&&
   [item.identity,item.attributes?.address,item.attributes?.ip,
    ...(Array.isArray(item.attributes?.addresses)?item.attributes.addresses:[])].some(value=>
      value&&String(value)===String(service.address||service.target||service.host||"")));
  if(linked.length){
   const section=document.createElement("div");
   section.className="section";
   section.innerHTML='<h3>Service exposure</h3>'+linked.map(service=>
    '<article class="evidence"><strong>'+esc(service.service||service.name||"Service")+
    ' · '+esc(service.port??"unknown port")+'/'+esc(service.transport||"tcp")+
    '</strong><p>'+esc(service.state||"state not supplied")+' · TLS '+
    esc(service.tls_version||service.tls?.version||"not supplied")+
    '</p><p>'+esc(service.fingerprint||service.banner||"No fingerprint supplied")+
    '</p></article>').join("");
   details.append(section);
  }
  details.querySelectorAll("[data-related]").forEach(button=>
   button.addEventListener("click",()=>{
    const node=nodeById.get(button.dataset.related);
    if(node)select(node);
   }));
 }
 if(item.type!=="edge")renderDeviceInspector(item);
 renderEvidenceTimeline(item);
 $("announcer").textContent="Selected "+(item.label||item.relationship);
}

function renderDeviceInspector(item){
 const a=item.attributes||{},links=adj.get(item.id)||[],value=keys=>{for(const k of keys)if(a[k]!==undefined&&a[k]!==null&&a[k]!=="")return a[k];return null;},show=v=>v==null||v===""?"Not supplied":typeof v==="object"?JSON.stringify(v):String(v),rows=list=>list.map(([k,v])=>kv(k,show(v))).join("");
 const network=rows([["Address",value(["address","ip","ipv4","primary_ip"])],["Additional addresses",value(["addresses","ip_addresses","ipv6_addresses"])],["MAC",value(["mac","mac_address"])],["Hostname",value(["hostname","fqdn","dns_name"])],["Subnet",value(["subnet","cidr","network"])],["VLAN",value(["vlan","vlan_id"])],["Gateway",value(["gateway","default_gateway"])],["Zone",value(["zone","network_zone"])]]);
 const hardware=rows([["Vendor",value(["vendor","manufacturer"])],["Model",value(["model","model_name","product"])],["Serial",value(["serial","serial_number"])],["Operating system",value(["os","operating_system","platform"])],["Interfaces",value(["interfaces","interface_names"])],["Ports",value(["ports","open_ports"])]]);
 const servicesFor=services.filter(s=>advancedServiceMatches(s)&&[item.identity,a.address,a.ip,a.primary_ip,...(Array.isArray(a.addresses)?a.addresses:[])].some(v=>v&&String(v)===String(s.address||s.target||s.host||"")));
 const findingsFor=findings.filter(f=>Array.isArray(f.entities)&&f.entities.includes(item.id));
 const serviceHtml=servicesFor.length?servicesFor.map(s=>'<article class="evidence"><strong>'+esc(s.service||s.name||"Service")+' · '+esc(s.port??"unknown")+'/'+esc(s.transport||"tcp")+'</strong><p>'+esc(s.state||"State not supplied")+' · '+esc(s.exposure||"Exposure not classified")+'</p><p>TLS '+esc(s.tls_version||s.tls?.version||"not supplied")+'</p></article>').join(""):'<p class="muted">No matched service records.</p>';
 const findingHtml=findingsFor.length?findingsFor.map(f=>'<article class="finding"><span class="severity '+esc(String(f.severity||"").toLowerCase())+'">'+esc(f.severity||"Unclassified")+'</span><div class="finding-title">'+esc(f.title||"Untitled finding")+'</div><div class="finding-desc">'+esc(f.description||"No description supplied")+'</div></article>').join(""):'<p class="muted">No imported findings reference this entity.</p>';
 const connected=links.map(l=>{const n=nodeById.get(l.other);return '<button class="item" type="button" data-related="'+esc(l.other)+'"><span class="glyph">'+esc(GLYPHS[n?.kind]||"?")+'</span><span class="item-main"><span class="item-name">'+esc(n?.label||l.other)+'</span><span class="item-sub">'+esc(l.edge.relationship)+' · '+esc(l.edge.classification)+'</span></span></button>';}).join("")||'<p class="muted">No connected entities.</p>';
 const identity=rows([["Stable ID",item.id],["Identity",item.identity],["Entity type",kindName(item.kind)],["Device type",deviceType(item)],["Evidence state",item.classification],["Confidence",confidence(item.confidence)]]);
 const p=$("detailsPane");
 p.innerHTML='<div class="device-inspector" data-inspector-entity="'+esc(item.id)+'"><div class="eyebrow">Device inspector · '+esc(deviceType(item))+'</div><div class="node-head"><div class="glyph">'+esc(DEVICE_GLYPHS[deviceType(item)]||GLYPHS[item.kind]||"?")+'</div><div><h2>'+esc(item.label)+'</h2><span class="pill '+esc(item.classification)+'">'+esc(item.classification)+'</span></div></div><div class="inspector-summary"><span><b>'+links.length+'</b>Relationships</span><span><b>'+(item.evidence||[]).length+'</b>Evidence</span><span><b>'+findingsFor.length+'</b>Findings</span></div>'+
 '<div class="device-inspector-tabs" role="tablist" aria-label="Device information"><button type="button" role="tab" aria-selected="true" data-inspector-tab="summary">Summary</button><button type="button" role="tab" aria-selected="false" data-inspector-tab="network">Network</button><button type="button" role="tab" aria-selected="false" data-inspector-tab="hardware">Hardware</button><button type="button" role="tab" aria-selected="false" data-inspector-tab="services">Services</button><button type="button" role="tab" aria-selected="false" data-inspector-tab="security">Security</button></div>'+
 '<div class="inspector-tab-content" data-inspector-content="summary"><section class="section"><h3>Identity & confidence</h3>'+identity+'</section><section class="section"><h3>Network snapshot</h3>'+network+'</section><section class="section"><h3>Investigation path</h3><div class="toolbar-row"><button id="pathSource" type="button">Set as source</button><button id="pathTarget" type="button">Trace to this asset</button></div></section><section class="section"><h3>Connected entities</h3>'+connected+'</section></div>'+
 '<div class="inspector-tab-content" data-inspector-content="network" hidden><section class="section"><h3>Addressing & placement</h3>'+network+'</section></div><div class="inspector-tab-content" data-inspector-content="hardware" hidden><section class="section"><h3>Hardware & platform</h3>'+hardware+'</section></div><div class="inspector-tab-content" data-inspector-content="services" hidden><section class="section"><h3>Matched service exposure · '+servicesFor.length+'</h3>'+serviceHtml+'</section></div><div class="inspector-tab-content" data-inspector-content="security" hidden><section class="section"><h3>Linked findings</h3>'+findingHtml+'</section><section class="section"><h3>Evidence provenance</h3>'+evidenceHtml(item.evidence)+'</section></div></div>';
 p.querySelectorAll("[data-inspector-tab]").forEach(b=>b.addEventListener("click",()=>{const tab=b.dataset.inspectorTab;p.querySelectorAll("[data-inspector-tab]").forEach(x=>x.setAttribute("aria-selected",String(x===b)));p.querySelectorAll("[data-inspector-content]").forEach(x=>x.hidden=x.dataset.inspectorContent!==tab);}));
 $("pathSource").addEventListener("click",()=>traceAction("source",item.id));$("pathTarget").addEventListener("click",()=>traceAction("target",item.id));
 p.querySelectorAll("[data-related]").forEach(b=>b.addEventListener("click",()=>{const n=nodeById.get(b.dataset.related);if(n)select(n);}));
}
function renderFindings(){const p=$("findingsPane"),visibleFindings=findings.filter(advancedFindingMatches);if(!findings.length){p.innerHTML='<div class="empty-state">No intelligence findings were supplied with this snapshot.</div>';return;}if(!visibleFindings.length){p.innerHTML='<div class="empty-state">No findings match the active investigation filters.</div>';return;}p.innerHTML='<div class="eyebrow">Evidence-backed review queue</div><div class="panel-title">'+visibleFindings.length+' matching findings · '+findings.length+' total</div>'+visibleFindings.map(f=>'<article class="finding" tabindex="0" data-finding="'+esc(f.id)+'"><div class="finding-meta"><span class="severity '+esc(f.severity)+'">'+esc(f.severity)+'</span><span class="muted">'+esc(confidence(f.confidence))+' confidence</span><span class="muted">'+esc(f.classification||"unclassified")+'</span></div><div class="finding-title">'+esc(f.title)+'</div><div class="finding-desc">'+esc(f.description)+'</div></article>').join("");p.querySelectorAll("[data-finding]").forEach(el=>{const f=visibleFindings.find(x=>x.id===el.dataset.finding);const action=()=>{const n=nodeById.get(f.entities?.[0]);if(n)select(n);else{$("detailsPane").innerHTML='<div class="panel-title">'+esc(f.title)+'</div><p class="muted">'+esc(f.description)+'</p>'+kv("Severity",f.severity)+kv("Confidence",confidence(f.confidence))+kv("Classification",f.classification||"unclassified")+'<div class="section"><h3>Reasoning</h3>'+((f.reasons||[]).map(reason=>'<p>'+esc(reason)+'</p>').join("")||'<p class="muted">No additional reasoning supplied.</p>')+'</div><div class="section"><h3>Evidence</h3>'+evidenceHtml(f.evidence)+'</div>';showTab("details");}};el.addEventListener("click",action);el.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();action();}});});}
function renderTraffic(){const p=$("trafficPane");if(!trafficFlows.length){p.innerHTML='<div class="eyebrow">Communication intelligence</div><div class="panel-title">Directional traffic playback</div><div class="empty-state">No packet or flow records were supplied. Import a flow report containing source, destination, protocol, timestamps and byte or packet counters to enable directional traffic visualization.</div>';return;}const totalBytes=trafficFlows.reduce((sum,f)=>sum+Math.max(0,Number(f.bytes||f.bytes_total||0)),0),totalPackets=trafficFlows.reduce((sum,f)=>sum+Math.max(0,Number(f.packets||f.packet_count||0)),0),protocols=[...new Set(trafficFlows.map(f=>String(f.protocol||"unknown").toLowerCase()))].sort();p.innerHTML='<div class="eyebrow">Captured communication evidence</div><div class="panel-title">Directional traffic playback</div><div class="metric-grid"><div class="metric"><b>'+trafficFlows.length+'</b><span>Flow records</span></div><div class="metric"><b>'+totalBytes.toLocaleString()+'</b><span>Bytes recorded</span></div><div class="metric"><b>'+totalPackets.toLocaleString()+'</b><span>Packets recorded</span></div><div class="metric"><b>'+protocols.length+'</b><span>Protocols</span></div></div><div class="section"><h3>Protocol distribution</h3>'+protocols.map(protocol=>kv(protocol,trafficFlows.filter(flow=>String(flow.protocol||"unknown").toLowerCase()===protocol).length+" flows")).join("")+'</div><div class="section"><h3>Flow records</h3>'+trafficFlows.slice(0,500).map(f=>'<article class="evidence"><strong>'+esc(f.source||f.src||"Unknown source")+' → '+esc(f.destination||f.dst||"Unknown destination")+'</strong><p>'+esc(f.protocol||"Protocol unknown")+' · '+esc(f.source_port??"—")+' → '+esc(f.destination_port??f.port??"—")+'</p><p>'+esc((Number(f.bytes||f.bytes_total||0)).toLocaleString())+' bytes · '+esc((Number(f.packets||f.packet_count||0)).toLocaleString())+' packets</p><p>'+esc(f.started_at||f.timestamp||"Start time not supplied")+' → '+esc(f.ended_at||"End time not supplied")+'</p></article>').join("")+'</div><p class="muted">Directional pulses replay the imported source-to-destination flow records. They are animated playback, not a live packet feed. Use capture again to collect a newer observation.</p>';}
function renderHistory(){const p=$("historyPane"),added=history.added_nodes||history.added||[],removed=history.removed_nodes||history.removed||[],changed=history.changed_nodes||history.changed||[],addedEdges=history.added_edges||[],removedEdges=history.removed_edges||[];let html='<div class="eyebrow">Snapshot navigation</div><div class="panel-title">Historical topology timeline</div>';if(historySnapshots.length){html+='<p class="muted">'+historySnapshots.length+' archived snapshots · select a point to load its actual topology into the 3D scene.</p><div class="toolbar-row"><button id="snapshotPrevious" type="button">Previous</button><button id="snapshotNext" type="button">Next</button><span id="snapshotPosition" class="muted"></span></div><input id="snapshotSlider" type="range" min="0" max="'+(historySnapshots.length-1)+'" value="'+activeSnapshotIndex+'" style="width:100%" aria-label="Historical snapshot timeline"><div id="snapshotTimelineLabel" class="evidence"></div>';}else html+='<div class="empty-state">No archived snapshots were supplied. Use the topology 3d command with --history-dir to load the local snapshot archive.</div>';html+='<div class="section"><h3>Current comparison evidence</h3><div class="metric-grid"><div class="metric"><b>'+added.length+'</b><span>Added assets</span></div><div class="metric"><b>'+removed.length+'</b><span>Not observed</span></div><div class="metric"><b>'+changed.length+'</b><span>Changed assets</span></div><div class="metric"><b>'+(addedEdges.length+removedEdges.length)+'</b><span>Changed links</span></div></div></div>';html+=[["Added assets",added],["Removed / not observed",removed],["Changed assets",changed],["Added relationships",addedEdges],["Removed relationships",removedEdges]].map(([label,rows])=>'<div class="section"><h3>'+label+'</h3>'+(rows.length?rows.slice(0,300).map(row=>'<article class="evidence compare-row" tabindex="0" data-compare-id="'+esc(typeof row==="string"?row:row.id||"")+'"><strong>'+esc(typeof row==="string"?row:row.label||row.id||row.relationship||"Change record")+'</strong><p>'+esc(typeof row==="string"?"Entity identifier":JSON.stringify(row.changes||row.details||row))+'</p></article>').join(""):'<p class="muted">No changes recorded.</p>')+'</div>').join("")+'<p class="muted">Removed means absent from the newer observation; it does not prove that an asset was deleted or is offline.</p>';p.innerHTML=html;if(historySnapshots.length){const slider=$("snapshotSlider"),update=()=>{const item=historySnapshots[activeSnapshotIndex],isHistorical=activeSnapshotIndex<historySnapshots.length-1;$("snapshotPosition").textContent=(activeSnapshotIndex+1)+" / "+historySnapshots.length;$("snapshotTimelineLabel").innerHTML='<strong>'+esc(item.topology.snapshot_id)+'</strong>'+(isHistorical?'<span class="pill historical">Historical snapshot</span>':'<span class="pill current">Latest snapshot</span>')+'<p>'+item.topology.nodes.length+' entities · '+item.topology.edges.length+' relationships</p>'+(item.diff?'<p>'+esc(JSON.stringify(item.diff.summary||{}))+'</p>':'<p>Baseline snapshot</p>');};slider.addEventListener("input",()=>{activeSnapshotIndex=Number(slider.value);update();});slider.addEventListener("change",()=>activateSnapshot(activeSnapshotIndex));$("snapshotPrevious").addEventListener("click",()=>{activeSnapshotIndex=Math.max(0,activeSnapshotIndex-1);slider.value=activeSnapshotIndex;update();activateSnapshot(activeSnapshotIndex);});$("snapshotNext").addEventListener("click",()=>{activeSnapshotIndex=Math.min(historySnapshots.length-1,activeSnapshotIndex+1);slider.value=activeSnapshotIndex;update();activateSnapshot(activeSnapshotIndex);});update();}p.querySelectorAll("[data-compare-id]").forEach(el=>{const open=()=>{const id=el.dataset.compareId,node=nodeById.get(id);if(node)select(node);else{$("detailsPane").innerHTML='<div class="eyebrow">Historical comparison record</div><div class="panel-title">'+esc(id||"Relationship change")+'</div><p class="muted">'+esc(el.querySelector("p")?.textContent||"No additional comparison detail.")+'</p>';showTab("details");}};el.addEventListener("click",open);el.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();open();}});});}
function activateSnapshot(index){const item=historySnapshots[index];if(!item||!item.topology)return;activeSnapshotIndex=index;activeTopology=item.topology;dispatchWorkbench("snapshot",activeTopology.snapshot_id);nodes=activeTopology.nodes||[];edges=activeTopology.edges||[];const isActivePayload=item.topology.snapshot_id===DATA.topology.snapshot_id;findings=Array.isArray(item.findings)?item.findings:(isActivePayload?(DATA.findings||[]):[]);services=Array.isArray(item.services)?item.services:(isActivePayload?(DATA.services||[]):[]);trafficFlows=Array.isArray(item.traffic_flows)?item.traffic_flows:(isActivePayload?(DATA.traffic_flows||[]):[]);removedHistory=item.history?.removed_nodes||item.history?.removed||[];history=item.diff||{};selected=null;dispatchWorkbench("selection",null);investigationPath=[];rebuildIndexes();points=makePositions(currentLayout);$("snapshot").textContent=activeTopology.snapshot_id+" · schema "+(activeTopology.topology_schema?.version||"unknown");$("stageSub").textContent=nodes.length+" entities · "+edges.length+" relationships · "+findings.length+" findings · historical snapshot";$("findingTabCount").textContent=findings.length?"("+findings.length+")":"";$("zoneFilter").replaceChildren(new Option("All network zones","all"));for(const zone of [...new Set(nodes.map(networkGroup))].sort())$("zoneFilter").append(new Option(zone,zone));$("kindFilter").replaceChildren(new Option("All entity types","all"));for(const kind of [...new Set(nodes.map(n=>n.kind))].sort())$("kindFilter").append(new Option(kindName(kind),kind));renderInventory();renderFindings();renderTraffic();renderOverview();renderHistory();renderAdvancedFilters();draw();drawMinimap();fitView();showTab("history");}
function renderEvidenceTimeline(item){const records=Array.isArray(item.evidence)?item.evidence:[];const section=document.createElement("div");section.className="section";section.innerHTML='<h3>Evidence observation timeline</h3>'+(records.length?records.map((record,index)=>{const timestamp=record.observed_at||record.timestamp||record.details?.timestamp||record.details?.observed_at||"Time not supplied";return '<article class="evidence"><strong>'+esc(timestamp)+' · '+esc(record.method||"Observation")+'</strong><p>'+esc(record.source||"Unknown source")+'</p><p>'+esc(JSON.stringify(record.details||{}))+'</p></article>';}).join(""):'<p class="muted">No evidence timestamps or provenance records are attached to this entity.</p>');$("detailsPane").append(section);}
function shortestPath(start,end){if(!nodeById.has(start)||!nodeById.has(end))return{nodes:[],edges:[]};const queue=[start],previous=new Map([[start,null]]),previousEdges=new Map();while(queue.length){const id=queue.shift();if(id===end)break;for(const link of adj.get(id)||[]){const edge=link.edge;if(edge?.classification!=="observed")continue;const attributes=edge.attributes&&typeof edge.attributes==="object"?edge.attributes:{};const directed=attributes.directed===true||edge.directed===true;if(directed&&edge.source!==id)continue;if(!previous.has(link.other)){previous.set(link.other,id);previousEdges.set(link.other,edge);queue.push(link.other);}}}if(!previous.has(end))return{nodes:[],edges:[]};const path=[];for(let at=end;at!==null;at=previous.get(at))path.push(at);path.reverse();const pathEdges=path.slice(1).map(nodeId=>previousEdges.get(nodeId));return{nodes:path,edges:pathEdges};}
function traceAction(kind,id){let trace={nodes:[],edges:[]};if(kind==="source"){pathSource=id;pathTarget=null;investigationPath=[];showToast("Path source selected. Choose a destination asset.");}else{if(!pathSource){showToast("Choose a path source first.");return;}pathTarget=id;trace=shortestPath(pathSource,pathTarget);investigationPath=trace.nodes;showToast(investigationPath.length?"Observed relationship trace contains "+investigationPath.length+" entities; reachability is not validated.":"No path using observed relationships. Inferred links are excluded.");}draw();renderInventory();if(investigationPath.length){$("detailsPane").innerHTML='<div class="eyebrow">Investigation path</div><div class="panel-title">Observed relationship trace</div><p class="muted">Only observed relationships are included. This graph trace is not proof of end-to-end reachability; active validation is separate.</p>'+investigationPath.map((nodeId,index)=>{const n=nodeById.get(nodeId),edge=trace.edges[index];return '<div class="path-step"><span class="glyph">'+esc(DEVICE_GLYPHS[deviceType(n)]||"?")+'</span><div><b>'+esc(n.label)+'</b><small>'+esc(kindName(n.kind))+' · '+(index+1)+' / '+investigationPath.length+'</small>'+(edge?'<small>via '+esc(edge.relationship||"observed relationship")+' · observed · '+(Array.isArray(edge.evidence)?edge.evidence.length:0)+' evidence record(s)</small>':"")+'</div></div>';}).join("")+kv("Relationship hops",trace.edges.length)+"<div class=\"toolbar-row\"><button id=\"clearPath\">Clear path</button></div>";$("clearPath").addEventListener("click",()=>{pathSource=null;pathTarget=null;investigationPath=[];draw();});showTab("details");}}
function showToast(message){const el=$("toast");el.textContent=message;el.classList.add("show");window.setTimeout(()=>el.classList.remove("show"),2200);}
function renderPhases(){const p=$("phasesPane");p.replaceChildren();if(!phaseReports.length){p.innerHTML='<div class="empty-state">No additional analysis reports were imported. Use the topology 3d command with repeatable --reports arguments.</div>';return;}const head=document.createElement("div");head.innerHTML='<div class="eyebrow">Unified analysis</div><div class="panel-title">'+phaseReports.length+' imported reports</div><p class="muted">Report data is displayed as inert JSON. Findings are also normalized into the shared evidence review queue.</p>';p.append(head);phaseReports.forEach((r,i)=>{const details=document.createElement("details");details.className="evidence";const summary=document.createElement("summary");summary.textContent=(r.source||"Imported report")+" · "+(r.schema||"unknown schema");const body=document.createElement("pre");body.style.whiteSpace="pre-wrap";body.style.overflowWrap="anywhere";body.textContent=JSON.stringify(r.data??r,null,2);details.append(summary,body);p.append(details);});}
function renderOverview(){const visibleNodes=nodes.filter(n=>advancedMatches("asset",n)),visibleEdges=edges.filter(advancedRelationshipMatches),visibleFindings=findings.filter(advancedFindingMatches),visibleServices=services.filter(advancedServiceMatches),count=k=>visibleNodes.filter(n=>n.kind===k).length,observed=visibleNodes.filter(n=>n.classification==="observed").length,inferred=visibleNodes.filter(n=>n.classification==="inferred").length,observedEdges=visibleEdges.filter(e=>e.classification==="observed").length,inferredEdges=visibleEdges.filter(e=>e.classification==="inferred").length,evidenceCount=[...visibleNodes,...visibleEdges].reduce((sum,item)=>sum+(item.evidence?.length||0),0),critical=visibleFindings.filter(f=>["critical","high"].includes(String(f.severity).toLowerCase())).length,openServices=visibleServices.filter(service=>String(service.state||"").toLowerCase()==="open").length,tlsServices=visibleServices.filter(service=>service.tls_version||service.tls).length,unknown=count("unknown"),status=discoveryStatus.status||"No discovery report supplied",progress=Number(discoveryStatus.progress?.percent??discoveryStatus.progress??0),hostCount=Array.isArray(discoveryStatus.hosts)?discoveryStatus.hosts.length:Number(discoveryStatus.hosts??0);const severities=["critical","high","medium","low","info"].map(level=>[level,visibleFindings.filter(f=>String(f.severity).toLowerCase()===level).length]);$("overviewPane").innerHTML='<div class="eyebrow">Snapshot overview</div><div class="panel-title">Network security posture</div><div class="stats">'+[["Entities",visibleNodes.length],["Relationships",visibleEdges.length],["Services",visibleServices.length],["Open services",openServices],["TLS records",tlsServices],["Findings",visibleFindings.length],["Critical / high",critical],["Evidence records",evidenceCount],["Observed entities",observed],["Inferred entities",inferred],["Observed links",observedEdges],["Inferred links",inferredEdges],["Unknown entities",unknown],["Traffic flows",trafficFlows.length]].map(([label,value])=>'<div class="stat"><b>'+Number(value).toLocaleString()+'</b><span>'+label+'</span></div>').join("")+'</div><div class="section"><h3>Discovery report status · imported snapshot</h3>'+kv("Status",status)+kv("Started",discoveryStatus.started_at||"Not supplied")+kv("Completed",discoveryStatus.completed_at||"Not supplied")+kv("Reported hosts",hostCount||"Not supplied")+(Number.isFinite(progress)&&progress>0?'<div class="status-bar"><i style="width:'+Math.max(0,Math.min(100,progress))+'%"></i></div>':'<p class="muted">This is report status, not a live scan connection. Generate a new report to refresh the snapshot.</p>')+'</div><div class="section"><h3>Entity distribution</h3>'+Object.keys(COLORS).filter(k=>count(k)).map(k=>kv(kindName(k),count(k))).join("")+'</div><div class="section"><h3>Security severity</h3>'+severities.map(([k,v])=>kv(k,v)).join("")+'</div><div class="section"><h3>Schema & provenance</h3>'+kv("Schema",activeTopology.topology_schema?.name)+kv("Version",activeTopology.topology_schema?.version)+kv("Snapshot",activeTopology.snapshot_id)+kv("Intelligence",activeTopology.metadata?.intelligence_version||"Not supplied")+'</div><div class="section"><h3>Evidence interpretation</h3><p class="muted">Observed records are backed by supplied evidence. Inferred entities and relationships remain hypotheses. Traffic arrows and security rings represent imported evidence, not live capture or proof of exploitability. A removed historical asset means it was not observed in the newer snapshot.</p></div>';}
function showTab(tab,options={}){
 const route=PANEL_ROUTES.includes(tab)?tab:"dashboard";
 if(!options.fromRouter&&panelRouter.current()!==route){panelRouter.navigate(route);return;}
 const inspectorRoutes=["details","findings","traffic","history","phases","overview"];
 if(inspectorRoutes.includes(route)&&window.matchMedia("(max-width: 820px)").matches&&!$("right").classList.contains("mobile-open"))$("inspectorToggle").click();
 activeTab=route;dispatchWorkbench("panel",route);
 for(const button of document.querySelectorAll("[data-tab]"))button.classList.toggle("active",button.dataset.tab===route);
 for(const [id,pane] of [["details","detailsPane"],["findings","findingsPane"],["traffic","trafficPane"],["history","historyPane"],["phases","phasesPane"],["overview","overviewPane"],["dashboard","dashboardPane"],["attack-surface","attackSurfacePane"],["attack-paths","attackPathsPane"],["digital-twin","digitalTwinPane"],["security-graph","securityGraphPane"],["investigation","investigationPane"],["investigation-assistant","investigationAssistantPane"],["remediation","remediationPane"],["collaboration","collaborationPane"],["ui-advanced","uiAdvancedPane"],["performance","performancePane"]])$(pane).hidden=id!==route;
 $("workspace").classList.toggle("dashboard-active",route==="dashboard");
 $("workspace").classList.toggle("attack-surface-active",route==="attack-surface");
 $("workspace").classList.toggle("attack-paths-active",route==="attack-paths");
 $("workspace").classList.toggle("digital-twin-active",route==="digital-twin");
 $("workspace").classList.toggle("security-graph-active",route==="security-graph");
 $("workspace").classList.toggle("investigation-active",route==="investigation");
 $("workspace").classList.toggle("investigation-assistant-active",route==="investigation-assistant");
 $("workspace").classList.toggle("remediation-active",route==="remediation");
 $("workspace").classList.toggle("collaboration-active",route==="collaboration");
 $("workspace").classList.toggle("ui-advanced-active",route==="ui-advanced");
 $("workspace").classList.toggle("performance-active",route==="performance");
 if(route==="dashboard")renderDashboard();
 if(route==="attack-surface")renderAttackSurface();
 if(route==="attack-paths")renderAttackPaths();
 if(route==="digital-twin")renderDigitalTwin();
 if(route==="security-graph")renderSecurityGraph();
 if(route==="investigation")renderInvestigationWorkspace();
 if(route==="investigation-assistant")renderInvestigationAssistant();
 if(route==="remediation")renderRemediationWorkspace();
 if(route==="collaboration")renderCollaborationWorkspace();
 if(route==="ui-advanced")renderUIAdvanced();
 if(route==="performance"){renderPerformanceDashboard();performanceStartMonitor();}else if(typeof performanceStopMonitor==="function")performanceStopMonitor();
}
document.querySelectorAll("[data-tab]").forEach(b=>b.addEventListener("click",()=>showTab(b.dataset.tab)));


// UI-07 — evidence-grounded asset inventory and finding review interfaces.
let ui07AssetQuery="",ui07AssetSort="name",ui07FindingQuery="",ui07FindingSeverity="all",ui07FindingSort="severity";
const UI07_SEVERITY_ORDER={critical:0,high:1,medium:2,low:3,info:4,informational:4};
function ui07Text(value){return value===null||value===undefined||value===""?"Not supplied":typeof value==="object"?JSON.stringify(value):String(value);}
function ui07Confidence(value){return typeof value==="number"&&Number.isFinite(value)?value:null;}
function ui07AssetMatches(item){
 const haystack=[item.label,item.identity,item.id,item.kind,item.classification,JSON.stringify(item.attributes||{})].join(" ").toLowerCase();
 return haystack.includes(ui07AssetQuery.trim().toLowerCase());
}
function ui07FindingMatches(item){
 const severity=String(item.severity||"unclassified").toLowerCase();
 return (ui07FindingSeverity==="all"||severity===ui07FindingSeverity)&&
  [item.title,item.description,item.id,item.classification,item.severity,...(item.reasons||[])].join(" ").toLowerCase().includes(ui07FindingQuery.trim().toLowerCase());
}
function ui07SortAssets(items){
 return items.sort((a,b)=>{
  if(ui07AssetSort==="kind")return String(a.kind).localeCompare(String(b.kind))||String(a.label).localeCompare(String(b.label));
  if(ui07AssetSort==="evidence")return (b.evidence||[]).length-(a.evidence||[]).length||String(a.label).localeCompare(String(b.label));
  if(ui07AssetSort==="confidence"){const av=ui07Confidence(a.confidence),bv=ui07Confidence(b.confidence);return (bv??-1)-(av??-1)||String(a.label).localeCompare(String(b.label));}
  return String(a.label).localeCompare(String(b.label),undefined,{numeric:true,sensitivity:"base"});
 });
}
function renderInventory(){
 const list=$("inventory");if(!list)return;list.replaceChildren();
 const visible=ui07SortAssets(nodes.filter(visibleNode).filter(ui07AssetMatches));
 const toolbar=document.createElement("div");toolbar.className="ui07-inventory-toolbar";
 const search=document.createElement("input");search.type="search";search.className="ui07-search";search.placeholder="Search assets, addresses, attributes…";search.setAttribute("aria-label","Search asset inventory");search.value=ui07AssetQuery;
 search.addEventListener("input",()=>{const start=search.selectionStart,end=search.selectionEnd;ui07AssetQuery=search.value;renderInventory();const next=list.querySelector(".ui07-search");next?.focus();next?.setSelectionRange(start,end);});
 const sort=document.createElement("select");sort.className="ui07-sort";sort.setAttribute("aria-label","Sort asset inventory");
 for(const [value,label] of [["name","Name"],["kind","Entity type"],["evidence","Evidence count"],["confidence","Confidence"]])sort.add(new Option("Sort: "+label,value));
 sort.value=ui07AssetSort;sort.addEventListener("change",()=>{ui07AssetSort=sort.value;renderInventory();});
 toolbar.append(search,sort);list.append(toolbar);
 const summary=document.createElement("div");summary.className="ui07-list-summary";summary.textContent=visible.length+" visible · "+nodes.length+" total assets";list.append(summary);
 const groups=new Map();
 for(const item of visible){const group=["host","device","interface","gateway"].includes(item.kind)?networkGroup(item):kindName(item.kind)+" inventory";if(!groups.has(group))groups.set(group,[]);groups.get(group).push(item);}
 for(const [group,items] of groups){
  const section=document.createElement("details");section.className="inventory-group ui07-inventory-group";section.open=true;
  const heading=document.createElement("summary");heading.className="tree-group";heading.textContent=group+" · "+items.length;section.append(heading);
  for(const item of items){
   const button=document.createElement("button");button.type="button";button.className="item ui07-asset-row"+(selected?.id===item.id?" active":"")+(investigationPath.includes(item.id)?" path-active":"");
   button.setAttribute("aria-label",item.label+", "+kindName(item.kind)+", "+item.classification);
   const glyph=document.createElement("span");glyph.className="device-shape";glyph.setAttribute("aria-hidden","true");glyph.textContent=DEVICE_GLYPHS[deviceType(item)]||GLYPHS[item.kind]||"?";
   const main=document.createElement("span");main.className="item-main";
   const title=document.createElement("span");title.className="item-name";title.textContent=item.label;
   const meta=document.createElement("span");meta.className="item-sub";meta.textContent=kindName(item.kind)+" · "+deviceType(item)+" · "+networkGroup(item);
   const identity=document.createElement("span");identity.className="item-sub";identity.textContent=item.identity||item.id;
   main.append(title,meta,identity);
   const state=document.createElement("span");state.className="pill "+String(item.classification||"unidentified");state.textContent=item.classification||"unclassified";
   button.append(glyph,main,state);button.addEventListener("click",()=>select(item));section.append(button);
  }
  list.append(section);
 }
 if(!visible.length){const empty=document.createElement("div");empty.className="empty-state ui07-empty";empty.textContent=nodes.length?"No assets match this inventory search and the active filters.":"No assets were supplied with this snapshot.";list.append(empty);}
 $("inventoryCount").textContent=visible.length+" of "+nodes.length+" assets · "+edges.filter(advancedRelationshipMatches).length+" of "+edges.length+" relationships · "+groups.size+" groups";
}
function ui07OpenFinding(finding){
 const pane=$("detailsPane");pane.replaceChildren();
 const head=document.createElement("div");head.className="ui07-finding-detail-head";
 const eyebrow=document.createElement("div");eyebrow.className="eyebrow";eyebrow.textContent="Finding record · evidence review";
 const title=document.createElement("h2");title.className="panel-title";title.textContent=finding.title||"Untitled finding";
 const description=document.createElement("p");description.className="muted";description.textContent=finding.description||"No description supplied.";
 const meta=document.createElement("div");meta.className="ui07-finding-meta";
 for(const [label,value] of [["Severity",finding.severity||"Unclassified"],["Classification",finding.classification||"Not supplied"],["Confidence",confidence(finding.confidence)],["Evidence records",(finding.evidence||[]).length]]){const cell=document.createElement("div");cell.className="ui07-meta-cell";const strong=document.createElement("strong");strong.textContent=ui07Text(value);const small=document.createElement("span");small.textContent=label;cell.append(strong,small);meta.append(cell);}
 head.append(eyebrow,title,description,meta);pane.append(head);
 const addSection=(heading,content)=>{const section=document.createElement("section");section.className="section";const h=document.createElement("h3");h.textContent=heading;section.append(h);if(typeof content==="string"){const body=document.createElement("div");body.textContent=content;section.append(body);}else section.append(content);pane.append(section);};
 const reasons=document.createElement("div");const reasonRows=Array.isArray(finding.reasons)?finding.reasons:[];if(reasonRows.length){for(const reason of reasonRows){const row=document.createElement("p");row.textContent=String(reason);reasons.append(row);}}else{const empty=document.createElement("p");empty.className="muted";empty.textContent="No additional reasoning was supplied.";reasons.append(empty);}addSection("Supplied reasoning",reasons);
 const linked=document.createElement("div");const ids=Array.isArray(finding.entities)?finding.entities:[];const linkedNodes=ids.map(id=>nodeById.get(id)).filter(Boolean);
 if(linkedNodes.length){for(const node of linkedNodes){const button=document.createElement("button");button.type="button";button.className="item ui07-linked-asset";button.textContent=node.label+" · "+kindName(node.kind)+" · "+node.classification;button.addEventListener("click",()=>select(node));linked.append(button);}}
 else{const empty=document.createElement("p");empty.className="muted";empty.textContent=ids.length?"Referenced asset records are not present in this snapshot.":"No affected asset IDs were supplied.";linked.append(empty);}
 addSection("Referenced assets",linked);
 const provenance=document.createElement("div");provenance.innerHTML=evidenceHtml(finding.evidence);addSection("Evidence provenance",provenance);
 const caution=document.createElement("p");caution.className="muted ui07-integrity-note";caution.textContent="This view presents the supplied finding record. Severity, classification and confidence are not independently validated here; missing evidence is not treated as confirmation.";pane.append(caution);
 showTab("details");
 if(window.matchMedia("(max-width: 820px)").matches){$("right").classList.add("mobile-open");$("left").classList.remove("mobile-open");}
}
function renderFindings(){
 const pane=$("findingsPane");if(!pane)return;pane.replaceChildren();
 const all=findings.filter(advancedFindingMatches),visible=all.filter(ui07FindingMatches);
 const toolbar=document.createElement("div");toolbar.className="ui07-findings-toolbar";
 const search=document.createElement("input");search.type="search";search.className="ui07-search";search.placeholder="Search findings and reasoning…";search.setAttribute("aria-label","Search findings");search.value=ui07FindingQuery;
 search.addEventListener("input",()=>{const start=search.selectionStart,end=search.selectionEnd;ui07FindingQuery=search.value;renderFindings();const next=pane.querySelector(".ui07-search");next?.focus();next?.setSelectionRange(start,end);});
 const severity=document.createElement("select");severity.className="ui07-sort";severity.setAttribute("aria-label","Filter findings by severity");
 for(const [value,label] of [["all","All severities"],["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"],["info","Info"]])severity.add(new Option(label,value));
 severity.value=ui07FindingSeverity;severity.addEventListener("change",()=>{ui07FindingSeverity=severity.value;renderFindings();});
 const sort=document.createElement("select");sort.className="ui07-sort";sort.setAttribute("aria-label","Sort findings");
 for(const [value,label] of [["severity","Severity"],["confidence","Confidence"],["title","Title"],["evidence","Evidence count"]])sort.add(new Option("Sort: "+label,value));
 sort.value=ui07FindingSort;sort.addEventListener("change",()=>{ui07FindingSort=sort.value;renderFindings();});
 toolbar.append(search,severity,sort);pane.append(toolbar);
 const counts=document.createElement("div");counts.className="ui07-finding-summary";counts.textContent=visible.length+" visible · "+all.length+" matching active filters · "+findings.length+" total findings";pane.append(counts);
 visible.sort((a,b)=>{
  if(ui07FindingSort==="confidence")return (ui07Confidence(b.confidence)??-1)-(ui07Confidence(a.confidence)??-1);
  if(ui07FindingSort==="title")return String(a.title||"").localeCompare(String(b.title||""));
  if(ui07FindingSort==="evidence")return (b.evidence||[]).length-(a.evidence||[]).length;
  return (UI07_SEVERITY_ORDER[String(a.severity||"").toLowerCase()]??9)-(UI07_SEVERITY_ORDER[String(b.severity||"").toLowerCase()]??9)||String(a.title||"").localeCompare(String(b.title||""));
 });
 if(!findings.length){const empty=document.createElement("div");empty.className="empty-state";empty.textContent="No intelligence findings were supplied with this snapshot.";pane.append(empty);return;}
 if(!visible.length){const empty=document.createElement("div");empty.className="empty-state";empty.textContent="No findings match the current search, severity and investigation filters.";pane.append(empty);return;}
 for(const finding of visible){
  const card=document.createElement("button");card.type="button";card.className="finding ui07-finding-card";card.dataset.finding=finding.id;
  const top=document.createElement("span");top.className="ui07-finding-card-top";
  const severityBadge=document.createElement("span");severityBadge.className="severity "+String(finding.severity||"").toLowerCase();severityBadge.textContent=finding.severity||"Unclassified";
  const classification=document.createElement("span");classification.className="muted";classification.textContent=finding.classification||"Classification not supplied";
  const evidence=document.createElement("span");evidence.className="muted";evidence.textContent=(finding.evidence||[]).length+" evidence record(s)";
  top.append(severityBadge,classification,evidence);
  const title=document.createElement("strong");title.className="finding-title";title.textContent=finding.title||"Untitled finding";
  const description=document.createElement("span");description.className="finding-desc";description.textContent=finding.description||"No description supplied.";
  const footer=document.createElement("span");footer.className="ui07-finding-footer";footer.textContent=confidence(finding.confidence)+" confidence · "+(Array.isArray(finding.entities)?finding.entities.length:0)+" referenced asset(s)";
  card.append(top,title,description,footer);card.addEventListener("click",()=>ui07OpenFinding(finding));pane.append(card);
 }
}
