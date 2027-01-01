// HTML escaping is supplied by the DOM adapter.
function confidence(v){return v==null?"Not scored":Math.round(Number(v)*100)+"%";}
function kv(key,value){return '<div class="kv"><span class="key">'+esc(key)+'</span><span class="value">'+esc(value??"Not supplied")+'</span></div>';}
function evidenceHtml(records){
 const rows=Array.isArray(records)?records:[];
 if(!rows.length)return '<p class="muted">No evidence records supplied.</p>';
 return rows.map(record=>{
  const item=record&&typeof record==="object"&&!Array.isArray(record)?record:{value:record};
  const details=item.details&&typeof item.details==="object"?item.details:
    (item.details!==undefined&&item.details!==null?{value:item.details}:{});
  const timestamp=item.observed_at||item.timestamp||"Time not supplied";
  const method=item.method||"Observation";
  const source=item.source||"Unknown source";
  const body=Object.keys(details).length
    ?'<pre class="evidence-details">'+esc(JSON.stringify(details,null,2))+'</pre>'
    :"";
  return '<article class="evidence"><strong>'+esc(method)+'</strong><p>'+
   esc(source)+' · '+esc(timestamp)+'</p>'+body+'</article>';
 }).join("");
}
function kindName(k){return ({host:"Host",network:"Network",subnet:"Subnet",gateway:"Gateway",interface:"Interface",device:"Device",service:"Service",port:"Port",domain:"Domain",finding:"Finding"})[k]||k;}
function attrs(n){return n.attributes||{};}
function deviceType(n){const a=attrs(n),raw=[a.device_type,a.deviceType,a.device_class,a.vendor,a.model,a.os,n.label].filter(Boolean).join(" ").toLowerCase();for(const [key,words] of [["router",["router","gateway"]],["switch",["switch"]],["firewall",["firewall","utm"]],["server",["server","nas","storage"]],["printer",["printer","print"]],["phone",["phone","mobile","smartphone","voip"]],["access_point",["access point","access-point","wireless ap","wifi ap"]],["camera",["camera","cctv"]],["workstation",["desktop","workstation","laptop","pc"]]])if(words.some(w=>raw.includes(w)))return key;return n.kind==="gateway"?"router":n.kind==="device"?"device":n.kind==="host"?"device":n.kind;}
const DEVICE_GLYPHS={router:"◇",switch:"▦",firewall:"⬡",server:"▤",printer:"▧",phone:"▯",access_point:"◉",camera:"◍",workstation:"▣",device:"◆",gateway:"◇",host:"▣",network:"◎",subnet:"◌",interface:"⌁",service:"⚙",port:"⊙",domain:"◎",unknown:"?"};
function networkGroup(n){const a=attrs(n),links=adj.get(n.id)||[],parent=links.map(x=>nodeById.get(x.other)).find(x=>x&&["subnet","network","gateway"].includes(x.kind));const vlan=a.vlan??a.vlan_id??a.vlanId??a.dot1q_vlan;const subnet=a.subnet??a.cidr??a.network;const gateway=a.gateway??a.default_gateway;return String(vlan!==undefined&&vlan!==null&&vlan!==""?"VLAN "+vlan:subnet||gateway||parent?.label||"Unassigned network");}
function parentLabel(n){const parent=(adj.get(n.id)||[]).map(link=>nodeById.get(link.other)).find(candidate=>candidate&&["network","subnet","gateway","interface","host","device"].includes(candidate.kind)&&candidate.id!==n.id);return parent?.label||networkGroup(n);}
function layerOf(n){return ["network","subnet","gateway","interface"].includes(n.kind)?"network":["service","port"].includes(n.kind)?"services":n.kind==="finding"?"security":"assets";}
function ui09NodeLayer(n){
 const kind=String(n.kind||"").toLowerCase(),a=attrs(n),cidr=String(a.cidr||a.subnet_cidr||a.network_cidr||"");
 if(kind==="subnet"||a.is_subnet===true||cidr.includes("/"))return "subnets";
 if(["network","segment","network_segment","vlan","zone"].includes(kind))return "segments";
 if(["finding","vulnerability","security_finding"].includes(kind))return "findings";
 return "devices";
}
function ui09VisibleNode(n){return ui09Layers[ui09NodeLayer(n)]!==false;}
function visibleLayer(n){const layer=$("layerFilter")?.value||"all";return layer==="all"||layer===layerOf(n);}
let currentLayout="layered";
function makePositions(mode=currentLayout){return calculateTopologyLayout({nodes,edges,mode,networkGroup,hash});}
function rotate(p){let cy=Math.cos(rotationY),sy=Math.sin(rotationY),cx=Math.cos(rotationX),sx=Math.sin(rotationX);let x=p.x*cy-p.z*sy,z=p.x*sy+p.z*cy,y=p.y*cx-z*sx;z=p.y*sx+z*cx;return{x,y,z};}
function project(p,w,h){const q=rotate(p),f= Math.min(w,h)*.82*zoom,depth=12+q.z;const scale=f/Math.max(3,depth);return{x:w/2+panX+q.x*scale,y:h/2+panY-q.y*scale,scale,z:q.z};}
function resize(){const rect=canvas.getBoundingClientRect(),deviceRatio=Number(window.devicePixelRatio)||1,dpr=Math.min(2,Math.max(1,deviceRatio),4096/Math.max(1,rect.width,rect.height)),w=Math.max(1,Math.floor(rect.width*dpr)),h=Math.max(1,Math.floor(rect.height*dpr));if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h;ctx.setTransform(dpr,0,0,dpr,0,0);}lastSize=[rect.width,rect.height];threeEngine.resize(rect.width,rect.height);draw();drawMinimap();}
// Observe the actual canvas, not only its parent: a hidden pane can reveal
// the canvas without changing the parent's own dimensions.
if(typeof ResizeObserver!=="undefined"){
 const topologyCanvasResizeObserver=new ResizeObserver(()=>{
  const rect=canvas.getBoundingClientRect();
  if(rect.width>0&&rect.height>0&&(Math.abs(rect.width-lastSize[0])>.5||Math.abs(rect.height-lastSize[1])>.5))resize();
 });
 topologyCanvasResizeObserver.observe(canvas);
 lifecycle.defer(()=>topologyCanvasResizeObserver.disconnect());
}
// Keep the framebuffer synchronized when ResizeObserver is unavailable and
// when the viewport changes without a parent-layout notification.
lifecycle.listen(window,"resize",resize);
function visibleNode(n){const q=$("search").value.trim().toLowerCase(),k=$("kindFilter").value,c=$("classFilter").value,zone=$("zoneFilter")?.value||"all",risk=$("riskFilter")?.value||"all",port=$("portFilter")?.value.trim()||"",protocol=$("protocolFilter")?.value||"all";const nodeRisk=riskForNode(n.id).score;const linked=services.filter(service=>[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>value&&String(value)===String(service.address||service.target||service.host||"")));const portMatch=!port||linked.some(service=>String(service.port)===port)||String(n.attributes?.port||"")===port;const protocolMatch=protocol==="all"||linked.some(service=>String(service.transport||service.protocol||"tcp").toLowerCase()===protocol)||trafficFlows.some(flow=>([n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.source||flow.src||""))||[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.destination||flow.dst||"")))&&String(flow.protocol||"").toLowerCase()===protocol);return ui09VisibleNode(n)&&visibleLayer(n)&&(k==="all"||n.kind===k)&&(c==="all"||n.classification===c)&&(zone==="all"||networkGroup(n)===zone)&&(risk==="all"||(risk==="high"&&nodeRisk>=75)||(risk==="medium"&&nodeRisk>=50&&nodeRisk<75)||(risk==="low"&&nodeRisk>0&&nodeRisk<50)||(risk==="none"&&nodeRisk===0))&&portMatch&&protocolMatch&&(!q||[n.label,n.id,n.identity,n.kind,JSON.stringify(n.attributes)].join(" ").toLowerCase().includes(q))&&advancedMatches("asset",n);}
