function connectDiscoveryStream(){const endpoint=discoveryStatus.stream_url;if(typeof endpoint!=="string"||!endpoint)return;const streamLabel=discoveryStatus.stream_type==="traffic"?"Live traffic":"Live discovery";let url;try{url=new URL(endpoint,window.location.href);}catch(_error){return;}if(!["http:","https:"].includes(url.protocol)||(url.origin!==window.location.origin&&!(window.location.protocol==="file:"&&["127.0.0.1","localhost","[::1]"].includes(url.hostname)))||typeof EventSource==="undefined")return;const stream=new EventSource(url.href,{withCredentials:false});
 lifecycle.trackEventSource(stream);
 dispatchWorkbench("stream","connecting");$("stageSub").textContent=streamLabel+" · connecting";stream.addEventListener("progress",event=>{try{const update=JSON.parse(event.data);Object.assign(discoveryStatus,update);dispatchWorkbench("stream","active");$("stageSub").textContent="Live discovery · "+String(update.status||"running")+" · "+String(update.progress?.percent??update.percent??0)+"%";renderOverview();renderDashboard();renderAdvancedFilters();}catch(_error){$("stageSub").textContent="Live discovery · invalid progress event";}});stream.addEventListener("asset",event=>{
 try{
  const update=JSON.parse(event.data),incomingNodes=Array.isArray(update.nodes)?update.nodes:(update.node?[update.node]:[]);
  for(const node of incomingNodes){
   if(!node||typeof node.id!=="string"||!/^([a-z][a-z0-9_-]{0,31}):[a-f0-9]{24}$/.test(node.id)||nodeById.has(node.id)||!["network","subnet","host","interface","service","port","domain","gateway","device","finding","unknown"].includes(node.kind)||!["observed","inferred","unidentified"].includes(node.classification)||typeof node.label!=="string"||!node.label||!Array.isArray(node.evidence)||(node.classification==="observed"&&!node.evidence.length))continue;
   nodes.push(node);nodeById.set(node.id,node);adj.set(node.id,[]);
  }
  for(const edge of Array.isArray(update.edges)?update.edges:[]){
   if(!edge||typeof edge.id!=="string"||!/^([a-z][a-z0-9_-]{0,31}):[a-f0-9]{24}$/.test(edge.id)||!["observed","inferred"].includes(edge.classification)||typeof edge.relationship!=="string"||!Array.isArray(edge.evidence)||!nodeById.has(edge.source)||!nodeById.has(edge.target)||edges.some(existing=>existing.id===edge.id))continue;
   edges.push(edge);if(edge.classification==="observed")hasObservedSignals=true;adj.get(edge.source)?.push({edge,other:edge.target});adj.get(edge.target)?.push({edge,other:edge.source});
  }
  points=makePositions(currentLayout);renderInventory();renderOverview();renderDashboard();renderAttackSurface();renderAttackPaths();draw();
  if(signalsEnabled&&hasObservedSignals)animateSignals();
  $("stageSub").textContent="Live discovery · "+nodes.length+" entities";
 }catch(_error){$("stageSub").textContent="Live discovery · asset event rejected";}
});
stream.addEventListener("traffic",event=>{
 try{
  const update=JSON.parse(event.data),rows=Array.isArray(update.flows)?update.flows:(update.flow?[update.flow]:[update]);
  let accepted=0;
  for(const row of rows){
   if(!row||typeof row!=="object"||Array.isArray(row))continue;
   const source=String(row.source||row.src||"").trim(),destination=String(row.destination||row.dst||"").trim();
   const protocol=String(row.protocol||row.proto||"").trim().toLowerCase();
   const bytes=Number(row.bytes??row.byte_count??0),packets=Number(row.packets??row.packet_count??0);
   if(!source||!destination||source.length>64||destination.length>64||!/^[0-9a-f:.]+$/i.test(source)||!/^[0-9a-f:.]+$/i.test(destination)||!protocol||protocol.length>24||!/^[a-z0-9_-]+$/.test(protocol)||!Number.isSafeInteger(bytes)||bytes<0||!Number.isSafeInteger(packets)||packets<0)continue;
   trafficFlows.push({...row,source,destination,protocol,bytes,packets});
   accepted++;
  }
  if(trafficFlows.length>20000)trafficFlows.splice(0,trafficFlows.length-20000);
  renderTraffic();renderDashboard();renderAdvancedFilters();draw();
  if(signalsEnabled&&trafficFlows.length)animateSignals();
  $("stageSub").textContent="Live traffic · "+trafficFlows.length+" flow records"+(accepted?" · "+accepted+" updated":"");
 }catch(_error){$("stageSub").textContent="Live traffic · invalid flow event";}
});
stream.addEventListener("complete",event=>{try{Object.assign(discoveryStatus,JSON.parse(event.data));}catch(_error){}stream.close();dispatchWorkbench("stream","complete");renderOverview();renderDashboard();$("stageSub").textContent=(discoveryStatus.stream_type==="traffic"?"Traffic capture complete · ":"Discovery complete · ")+nodes.length+" entities";});stream.onerror=()=>{dispatchWorkbench("stream","interrupted");$("stageSub").textContent=streamLabel+" · connection interrupted";};}
