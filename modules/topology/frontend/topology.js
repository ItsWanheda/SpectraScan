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
function deviceType(n){const a=attrs(n),raw=[a.device_type,a.deviceType,a.device_class,a.vendor,a.model,a.os,n.label].filter(Boolean).join(" ").toLowerCase();for(const [key,words] of [["router",["router","gateway"]],["switch",["switch"]],["firewall",["firewall","utm"]],["server",["server","nas","storage"]],["printer",["printer","print"]],["phone",["phone","mobile","smartphone","voip"]],["access_point",["access point","access-point","wireless ap","wifi ap"]],["camera",["camera","cctv"]],["workstation",["desktop","workstation","laptop","pc"]]])if(words.some(w=>raw.includes(w)))return key;return n.kind==="gateway"?"router":n.kind==="device"?"device":n.kind==="host"?"workstation":n.kind;}
const DEVICE_GLYPHS={router:"◇",switch:"▦",firewall:"⬡",server:"▤",printer:"▧",phone:"▯",access_point:"◉",camera:"◍",workstation:"▣",device:"◆",gateway:"◇",host:"▣",network:"◎",subnet:"◌",interface:"⌁",service:"⚙",port:"⊙",domain:"◎",unknown:"?"};
function networkGroup(n){const a=attrs(n),links=adj.get(n.id)||[],parent=links.map(x=>nodeById.get(x.other)).find(x=>x&&["subnet","network","gateway"].includes(x.kind));const vlan=a.vlan??a.vlan_id??a.vlanId??a.dot1q_vlan;const subnet=a.subnet??a.cidr??a.network;const gateway=a.gateway??a.default_gateway;return String(vlan!==undefined&&vlan!==null&&vlan!==""?"VLAN "+vlan:subnet||gateway||parent?.label||"Unassigned network");}
function parentLabel(n){const parent=(adj.get(n.id)||[]).map(link=>nodeById.get(link.other)).find(candidate=>candidate&&["network","subnet","gateway","interface","host","device"].includes(candidate.kind)&&candidate.id!==n.id);return parent?.label||networkGroup(n);}
function layerOf(n){return ["network","subnet","gateway","interface"].includes(n.kind)?"network":["service","port"].includes(n.kind)?"services":n.kind==="finding"?"security":"assets";}
function visibleLayer(n){const layer=$("layerFilter")?.value||"all";return layer==="all"||layer===layerOf(n);}
let currentLayout="layered";
function makePositions(mode=currentLayout){
 const tier={network:0,subnet:0,gateway:1,interface:1,host:2,device:2,domain:2,unknown:2,service:3,port:3,finding:4};
 const result=new Map(),groups=new Map();
 for(const node of nodes){const key=mode==="clustered"?networkGroup(node):String(tier[node.kind]??2);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(node);}
 const ordered=[...groups.entries()].sort((a,b)=>String(a[0]).localeCompare(String(b[0])));
 if(mode==="force"){
  if(nodes.length<=1200){
   const count=nodes.length,byId=new Map(nodes.map((node,index)=>[node.id,index]));
   const positions=nodes.map((node,index)=>{const angle=index*2.399963229728653,r=2+Math.sqrt(index+1)*.8;return{x:Math.cos(angle)*r,y:((tier[node.kind]??2)-2)*1.3,z:Math.sin(angle)*r};});
   const links=edges.map(edge=>[byId.get(edge.source),byId.get(edge.target)]).filter(pair=>pair[0]!==undefined&&pair[1]!==undefined);
   const ideal=Math.sqrt((Math.max(16,Math.sqrt(count)*5)**2)/Math.max(1,count));
   for(let iteration=0;iteration<40;iteration++){
    const forces=positions.map(()=>({x:0,y:0,z:0}));
    for(let a=0;a<count;a++)for(let b=a+1;b<count;b++){
     const dx=positions[a].x-positions[b].x,dy=positions[a].y-positions[b].y,dz=positions[a].z-positions[b].z,distance=Math.max(.08,Math.hypot(dx,dy,dz)),strength=(ideal*ideal)/distance;
     const fx=dx/distance*strength,fy=dy/distance*strength,fz=dz/distance*strength;
     forces[a].x+=fx;forces[a].y+=fy;forces[a].z+=fz;forces[b].x-=fx;forces[b].y-=fy;forces[b].z-=fz;
    }
    for(const [a,b] of links){
     const dx=positions[b].x-positions[a].x,dy=positions[b].y-positions[a].y,dz=positions[b].z-positions[a].z,distance=Math.max(.08,Math.hypot(dx,dy,dz)),strength=(distance-ideal)*.075;
     const fx=dx/distance*strength,fy=dy/distance*strength,fz=dz/distance*strength;
     forces[a].x+=fx;forces[a].y+=fy;forces[a].z+=fz;forces[b].x-=fx;forces[b].y-=fy;forces[b].z-=fz;
    }
    const cooling=.16*(1-iteration/44);
    for(let index=0;index<count;index++){const force=forces[index],magnitude=Math.max(1,Math.hypot(force.x,force.y,force.z)),step=Math.min(cooling,magnitude);positions[index].x+=force.x/magnitude*step;positions[index].y+=force.y/magnitude*step;positions[index].z+=force.z/magnitude*step;}
   }
   positions.forEach((position,index)=>result.set(nodes[index].id,{...position,phase:(hash(nodes[index].id)%628)/100}));
  }else{
   const fallback=makePositions("clustered");
   fallback.forEach((position,index)=>result.set(nodes[index].id,position));
  }
  return nodes.map(node=>result.get(node.id)||{x:0,y:0,z:0,phase:0});
 }
 ordered.forEach(([group,items],groupIndex)=>{
  items.sort((a,b)=>a.label.localeCompare(b.label)||a.id.localeCompare(b.id));
  const cols=Math.max(1,Math.ceil(Math.sqrt(items.length))),rows=Math.ceil(items.length/cols),width=Math.max(5,cols*2.7),offset=(groupIndex-(ordered.length-1)/2)*width;
  items.forEach((node,index)=>{
   const row=Math.floor(index/cols),col=index%cols;
   let x=offset+(col-(Math.min(cols,items.length)-1)/2)*2.5,z=(row-(rows-1)/2)*2.5,y=mode==="clustered"?((hash(String(group))%7)-3)*1.4:((tier[node.kind]??2)-2)*3.2;
   if(mode==="radial"){const angle=(index/Math.max(1,items.length))*Math.PI*2,r=2.4+Math.sqrt(items.length)*.48;x=offset+Math.cos(angle)*r;z=Math.sin(angle)*r;}
   result.set(node.id,{x,y,z,phase:(hash(node.id)%628)/100});
  });
 });
 return nodes.map(node=>result.get(node.id)||{x:0,y:0,z:0,phase:0});
}function hash(s){let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);}return h>>>0;}
function rotate(p){let cy=Math.cos(rotationY),sy=Math.sin(rotationY),cx=Math.cos(rotationX),sx=Math.sin(rotationX);let x=p.x*cy-p.z*sy,z=p.x*sy+p.z*cy,y=p.y*cx-z*sx;z=p.y*sx+z*cx;return{x,y,z};}
function project(p,w,h){const q=rotate(p),f= Math.min(w,h)*.82*zoom,depth=12+q.z;const scale=f/Math.max(3,depth);return{x:w/2+panX+q.x*scale,y:h/2+panY-q.y*scale,scale,z:q.z};}
function resize(){const rect=canvas.getBoundingClientRect(),dpr=Math.min(window.devicePixelRatio||1,2),w=Math.max(1,Math.floor(rect.width*dpr)),h=Math.max(1,Math.floor(rect.height*dpr));if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h;ctx.setTransform(dpr,0,0,dpr,0,0);}lastSize=[rect.width,rect.height];threeEngine.resize(rect.width,rect.height);draw();drawMinimap();}
function visibleNode(n){const q=$("search").value.trim().toLowerCase(),k=$("kindFilter").value,c=$("classFilter").value,zone=$("zoneFilter")?.value||"all",risk=$("riskFilter")?.value||"all",port=$("portFilter")?.value.trim()||"",protocol=$("protocolFilter")?.value||"all";const nodeRisk=riskForNode(n.id).score;const linked=services.filter(service=>[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>value&&String(value)===String(service.address||service.target||service.host||"")));const portMatch=!port||linked.some(service=>String(service.port)===port)||String(n.attributes?.port||"")===port;const protocolMatch=protocol==="all"||linked.some(service=>String(service.transport||service.protocol||"tcp").toLowerCase()===protocol)||trafficFlows.some(flow=>([n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.source||flow.src||""))||[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.destination||flow.dst||"")))&&String(flow.protocol||"").toLowerCase()===protocol);return visibleLayer(n)&&(k==="all"||n.kind===k)&&(c==="all"||n.classification===c)&&(zone==="all"||networkGroup(n)===zone)&&(risk==="all"||(risk==="high"&&nodeRisk>=75)||(risk==="medium"&&nodeRisk>=50&&nodeRisk<75)||(risk==="low"&&nodeRisk>0&&nodeRisk<50)||(risk==="none"&&nodeRisk===0))&&portMatch&&protocolMatch&&(!q||[n.label,n.id,n.identity,n.kind,JSON.stringify(n.attributes)].join(" ").toLowerCase().includes(q))&&advancedMatches("asset",n);}
