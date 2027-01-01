// K19 evidence-aware device models on the K18 Three.js scene foundation.
function createThreeEngine({document,window,lifecycle,overlay,deviceModels,inferDeviceType}){
 const state={state:"initializing",backend:"three.js-webgl",version:THREE.REVISION||"unknown",nodes:0,devices:0,edges:0,drawCalls:0,lod:{high:0,medium:0,low:0},models:{},modelEvidence:{explicit:0,heuristic:0,unidentified:0},modelParts:0,modelCatalogParts:0,textureResolution:0,renderScale:1,resolution:{width:0,height:0},relationshipCategories:{},directedEdges:0,highlightedNodes:0,highlightedEdges:0,relationshipDrawCalls:0,trafficFlows:0,trafficRenderedFlows:0,packetInstances:0,trafficProtocols:{},reason:""};
 const canvas=document.createElement("canvas");canvas.id="sceneWebGL";canvas.setAttribute("aria-hidden","true");canvas.tabIndex=-1;
 canvas.style.position="absolute";canvas.style.inset="0";canvas.style.width="100%";canvas.style.height="100%";canvas.style.pointerEvents="none";overlay.parentElement.insertBefore(canvas,overlay);
 let renderer=null,scene=null,camera=null,root=null,nodeRoot=null,edgeObject=null,edgeGeometry=null,edgeMaterial=null,nodeGeometry=null,packetGeometry=null,packetMaterial=null,glowGeometry=null,glowMaterial=null,trailGeometry=null,trailMaterial=null,ringGeometry=null,ringMaterial=null,packetMesh=null,glowMesh=null,trailMesh=null,ringMesh=null,disposed=false,contextLost=false,width=0,height=0,lastNodeKey="",lastFlowNodes=null,lastFlowNodeCount=0,lastFlowNodeSignature="",lastFlowRef=null,lastFlowRowsLength=0,lastFlowHead=null,lastFlowSignature="",flowAliasMap=new Map(),flowDescriptors=[];
 const surfaceMaterials=new Map(),tintColors=new Map();
 const batches=new Map(),relationshipBatches=new Map(),dummy=new THREE.Object3D(),color=new THREE.Color(),direction=new THREE.Vector3(0,1,0),packetAxis=new THREE.Vector3(1,0,0),flowDirection=new THREE.Vector3(),arrowQuaternion=new THREE.Quaternion(),packetQuaternion=new THREE.Quaternion(),arrowGeometry=new THREE.ConeGeometry(.075,.22,10),MAX_TRAFFIC_FLOWS=64,PACKETS_PER_FLOW=2,MAX_PACKET_INSTANCES=MAX_TRAFFIC_FLOWS*PACKETS_PER_FLOW,TRAIL_SEGMENTS=3;
 const palette={host:0x62d8ef,device:0x6c9cff,gateway:0xf2bd66,network:0x91a9ba,subnet:0x91a9ba,interface:0xb99aff,service:0x8ed6b2,port:0x8ed6b2,domain:0xb99aff,finding:0xff6e79,unknown:0x91a1b5};
 const evidenceColors={observed:0xffffff,validated:0x83b8ff,inferred:0xf2bd66,historical:0x8290a0,unidentified:0x91a1b5};
 function fail(reason){state.state="fallback";state.reason=String(reason||"WebGL unavailable").slice(0,240);canvas.hidden=true;}
 function init(){
  if(!window.WebGLRenderingContext){fail("WebGL is not supported by this browser.");return;}
  try{
   renderer=new THREE.WebGLRenderer({canvas,alpha:true,antialias:true,powerPreference:"high-performance",preserveDrawingBuffer:false});
   renderer.setClearColor(0x000000,0);renderer.toneMapping=THREE.ACESFilmicToneMapping;renderer.toneMappingExposure=1.12;if(deviceModels.metalTexture&&renderer.capabilities?.getMaxAnisotropy){deviceModels.metalTexture.anisotropy=Math.min(8,renderer.capabilities.getMaxAnisotropy());deviceModels.metalTexture.needsUpdate=true;}
   if("outputColorSpace" in renderer)renderer.outputColorSpace=THREE.SRGBColorSpace;
   scene=new THREE.Scene();scene.fog=new THREE.Fog(0x08121d,28,96);camera=new THREE.PerspectiveCamera(58,1,.1,2000);root=new THREE.Group();scene.add(root);nodeRoot=new THREE.Group();root.add(nodeRoot);
   scene.add(new THREE.HemisphereLight(0xdceeff,0x152333,1.55));
   const key=new THREE.DirectionalLight(0xf0f7ff,2.7);key.position.set(-8,12,14);scene.add(key);
   const fill=new THREE.DirectionalLight(0x6c9cff,1.05);fill.position.set(9,-5,7);scene.add(fill);const rim=new THREE.DirectionalLight(0x62d8ef,1.25);rim.position.set(2,7,-12);scene.add(rim);
   nodeGeometry=new THREE.IcosahedronGeometry(.2,2);edgeGeometry=new THREE.BufferGeometry();edgeMaterial=new THREE.LineBasicMaterial({color:0x41647a,transparent:true,opacity:.42});edgeObject=new THREE.LineSegments(edgeGeometry,edgeMaterial);edgeObject.frustumCulled=false;root.add(edgeObject);
   packetGeometry=new THREE.BoxGeometry(.105,.032,.026,1,1,1);packetMaterial=new THREE.MeshBasicMaterial({color:0xffffff,transparent:true,opacity:.98,depthWrite:false});packetMesh=new THREE.InstancedMesh(packetGeometry,packetMaterial,MAX_PACKET_INSTANCES);packetMesh.count=0;packetMesh.frustumCulled=false;root.add(packetMesh);
   glowGeometry=new THREE.SphereGeometry(.075,12,8);glowMaterial=new THREE.MeshBasicMaterial({color:0x62d8ef,transparent:true,opacity:.26,blending:THREE.AdditiveBlending,depthWrite:false});glowMesh=new THREE.InstancedMesh(glowGeometry,glowMaterial,MAX_PACKET_INSTANCES);glowMesh.count=0;glowMesh.frustumCulled=false;root.add(glowMesh);
   trailGeometry=new THREE.BoxGeometry(.09,.009,.009);trailMaterial=new THREE.MeshBasicMaterial({color:0xffffff,transparent:true,opacity:.52,blending:THREE.AdditiveBlending,depthWrite:false});trailMesh=new THREE.InstancedMesh(trailGeometry,trailMaterial,MAX_PACKET_INSTANCES*TRAIL_SEGMENTS);trailMesh.count=0;trailMesh.frustumCulled=false;root.add(trailMesh);
   ringGeometry=new THREE.TorusGeometry(.19,.009,8,28);ringMaterial=new THREE.MeshBasicMaterial({color:0xffffff,transparent:true,opacity:.58,blending:THREE.AdditiveBlending,depthWrite:false});ringMesh=new THREE.InstancedMesh(ringGeometry,ringMaterial,MAX_TRAFFIC_FLOWS*2);ringMesh.count=0;ringMesh.frustumCulled=false;root.add(ringMesh);
   lifecycle.listen(canvas,"webglcontextlost",event=>{event.preventDefault();contextLost=true;state.state="context-lost";state.reason="WebGL context lost; waiting for browser restoration.";});
   lifecycle.listen(canvas,"webglcontextrestored",()=>{contextLost=false;state.state="ready";state.reason="";lastNodeKey="";lastFlowNodes=null;lastFlowNodeCount=0;lastFlowNodeSignature="";lastFlowRef=null;flowAliasMap.clear();flowDescriptors=[];if(width>0&&height>0)resize(width,height);});state.state="ready";
  }catch(error){fail(error&&error.message||"WebGL initialization failed");}
 }
 function lodFor(point,zoomValue){
  const depth=Math.max(3,12+(point&&Number.isFinite(point.z)?point.z:0));
  const pixels=(height*.82*Math.max(.35,zoomValue||1)/depth)*.24;
  return pixels<5?0:pixels<12?1:2;
 }
 function isDevice(node){return node&&["host","device","gateway"].includes(node.kind);}
 function modelInfo(node){
  if(!isDevice(node))return {type:"node:"+String(node.kind||"unknown"),evidence:"observed",parts:[{geometry:nodeGeometry,position:[0,0,0],scale:[1,1,1],lod:0}]};
  const result=deviceModels.resolve(node,inferDeviceType);
  return {type:result.type,evidence:result.evidence,parts:result.model.parts};
 }
 
 function surfaceMaterial(surface){
  if(surfaceMaterials.has(surface))return surfaceMaterials.get(surface);
  let material;
  if(surface==="metal")material=new THREE.MeshStandardMaterial({color:0xffffff,map:deviceModels.metalTexture||null,roughness:.34,metalness:.72});
  else if(surface==="dark")material=new THREE.MeshStandardMaterial({color:0x263748,roughness:.42,metalness:.48});
  else if(surface==="rubber")material=new THREE.MeshStandardMaterial({color:0x101923,roughness:.94,metalness:.02});
  else if(surface==="glass")material=new THREE.MeshPhysicalMaterial({color:0x88b7d2,roughness:.15,metalness:.18,clearcoat:1,clearcoatRoughness:.08});
  else {const lights={"led-blue":[0x9beaff,0x36bfff],"led-green":[0xa6ffd1,0x28d98c],"led-amber":[0xffd18c,0xff9d32]},pair=lights[surface];material=new THREE.MeshStandardMaterial({color:pair?pair[0]:0xffffff,emissive:pair?pair[1]:0x000000,emissiveIntensity:pair?2.2:0,roughness:.26,metalness:.12});}
  surfaceMaterials.set(surface,material);return material;
 }
 function tintColor(value){const key=Number(value)||0xffffff;if(!tintColors.has(key))tintColors.set(key,new THREE.Color(key));return tintColors.get(key);}
 function protocolColor(protocol){const value=String(protocol||"unknown").toLowerCase();if(value==="udp")return 0xb99aff;if(value==="icmp"||value==="icmpv6"||value==="1"||value==="58")return 0xf2bd66;if(value==="dns")return 0x8ed6b2;if(value==="tls"||value==="https")return 0x83b8ff;return 0x62d8ef;}
 function alias(value){return String(value||"").trim().toLowerCase();}

 function makeFlowDescriptor(flow,index){
  const sourceId=flowAliasMap.get(alias(flow.source||flow.src)),targetId=flowAliasMap.get(alias(flow.destination||flow.dst));
  if(!sourceId||!targetId||sourceId===targetId)return null;
  const protocol=String(flow.protocol||flow.proto||"unknown").toLowerCase(),packets=Math.max(0,Number(flow.packets||flow.packet_count||0)||0),bytes=Math.max(0,Number(flow.bytes||flow.byte_count||0)||0),sourcePort=flow.source_port||flow.src_port||flow.sport||"",destinationPort=flow.destination_port||flow.dst_port||flow.dport||"",stamp=(()=>{const value=flow.last_seen||flow.started_at||flow.timestamp||0;const numeric=Number(value);return Number.isFinite(numeric)&&numeric>0?numeric:(typeof value==="string"?Date.parse(value)||0:0);})();
  return {key:[sourceId,targetId,protocol,sourcePort,destinationPort].join("|"),sourceId,targetId,protocol,packets,bytes,score:packets*1024+bytes,color:protocolColor(protocol),seed:(index*.173)%1,stamp};
 }
 function refreshFlowDescriptors(nodes,flows){
  const nodeSignature=nodes.map(node=>{const attrs=node&&node.attributes||{};return [node.id,node.identity,node.label,node.kind,attrs.address,attrs.ip,...(Array.isArray(attrs.addresses)?attrs.addresses:[])].map(value=>String(value??"")).join("~");}).join("|");
  const nodesChanged=nodes!==lastFlowNodes||nodes.length!==lastFlowNodeCount||nodeSignature!==lastFlowNodeSignature;
  if(nodesChanged){
   flowAliasMap=new Map();
   for(const node of nodes){
    const attrs=node&&node.attributes||{},values=[node.id,node.identity,node.label];
    // An IP/address belongs to the host alias namespace. Services and device
    // classifications often repeat that address and must not shadow the host.
    if(String(node.kind||"").toLowerCase()==="host")values.push(attrs.address,attrs.ip,...(Array.isArray(attrs.addresses)?attrs.addresses:[]));
    for(const value of values){const key=alias(value);if(key&&!flowAliasMap.has(key))flowAliasMap.set(key,node.id);}
   }
   lastFlowNodes=nodes;lastFlowNodeCount=nodes.length;lastFlowNodeSignature=nodeSignature;lastFlowRef=null;
  }
  const rows=Array.isArray(flows)?flows:[],first=rows[0]||null,last=rows[rows.length-1]||null;
  const tailSignature=last?[last.source||last.src||"",last.destination||last.dst||"",last.protocol||last.proto||"",last.source_port||last.src_port||last.sport||"",last.destination_port||last.dst_port||last.dport||"",last.last_seen||last.started_at||last.timestamp||"",last.packets||last.packet_count||0,last.bytes||last.byte_count||0].join("|"):"";
  const rebuild=rows!==lastFlowRef||rows.length<lastFlowRowsLength;
  let changed=false;
  if(rebuild){
   const byKey=new Map();
   for(let i=0;i<rows.length;i++){
    const descriptor=makeFlowDescriptor(rows[i]||{},i);if(!descriptor)continue;
    const previous=byKey.get(descriptor.key);
    if(!previous||descriptor.score>previous.score||descriptor.stamp>previous.stamp)byKey.set(descriptor.key,descriptor);
   }
   flowDescriptors=Array.from(byKey.values()).sort((a,b)=>b.score-a.score).slice(0,MAX_TRAFFIC_FLOWS);changed=true;
  }else{
   let start=lastFlowRowsLength;
   if(rows.length===lastFlowRowsLength&&(first!==lastFlowHead||tailSignature!==lastFlowSignature))start=first!==lastFlowHead?Math.max(0,rows.length-MAX_TRAFFIC_FLOWS):Math.max(0,rows.length-1);
   for(let i=start;i<rows.length;i++){
    const descriptor=makeFlowDescriptor(rows[i]||{},i);if(!descriptor)continue;
    const existing=flowDescriptors.findIndex(item=>item.key===descriptor.key);
    if(existing>=0){const previous=flowDescriptors[existing];if(descriptor.score<previous.score&&descriptor.stamp<=previous.stamp)continue;flowDescriptors.splice(existing,1);}
    else if(flowDescriptors.length>=MAX_TRAFFIC_FLOWS&&descriptor.score<=flowDescriptors[flowDescriptors.length-1].score)continue;
    flowDescriptors.push(descriptor);changed=true;
   }
   if(changed)flowDescriptors.sort((a,b)=>b.score-a.score);
   if(flowDescriptors.length>MAX_TRAFFIC_FLOWS)flowDescriptors.length=MAX_TRAFFIC_FLOWS;
  }
  lastFlowRef=rows;lastFlowRowsLength=rows.length;lastFlowHead=first;lastFlowSignature=tailSignature;
 }
 function renderTraffic(nodes,flows,positions,enabled){
  if(!packetMesh||!enabled||!Array.isArray(flows)||!flows.length){packetMesh.count=0;glowMesh.count=0;trailMesh.count=0;ringMesh.count=0;state.trafficFlows=Array.isArray(flows)?flows.length:0;state.trafficRenderedFlows=0;state.packetInstances=0;state.trafficProtocols={};return;}
  refreshFlowDescriptors(nodes,flows);
  const now=(window.performance&&window.performance.now?window.performance.now():Date.now())*.001,protocols={},active=[];
  for(const flow of flowDescriptors){const a=positions.get(flow.sourceId),b=positions.get(flow.targetId);if(!a||!b)continue;active.push({flow,a,b});protocols[flow.protocol]=(protocols[flow.protocol]||0)+1;}
  let packetIndex=0,trailIndex=0,ringIndex=0;
  for(let i=0;i<active.length;i++){
   const {flow,a,b}=active[i],dx=b.x-a.x,dy=b.y-a.y,dz=b.z-a.z,length=Math.max(.001,Math.hypot(dx,dy,dz));flowDirection.set(dx/length,dy/length,dz/length);packetQuaternion.setFromUnitVectors(packetAxis,flowDirection);
   const speed=.23+Math.min(.42,Math.log10(Math.max(1,flow.packets))/12),pulse=(now*speed+flow.seed)%1,brightness=.72+Math.min(.28,Math.log10(Math.max(1,flow.bytes))/20);
   for(let copy=0;copy<PACKETS_PER_FLOW;copy++){
    if(packetIndex>=MAX_PACKET_INSTANCES)break;
    const t=(pulse+copy*.5)%1,wave=Math.sin(t*Math.PI*2+flow.seed*8)*.035,px=a.x+dx*t,py=a.y+dy*t+wave,pz=a.z+dz*t;
    dummy.position.set(px,py,pz);dummy.quaternion.copy(packetQuaternion);dummy.scale.set(1,1,1);dummy.updateMatrix();packetMesh.setMatrixAt(packetIndex,dummy.matrix);color.setHex(flow.color).multiplyScalar(brightness);packetMesh.setColorAt(packetIndex,color);
    dummy.position.set(px,py,pz);dummy.quaternion.identity();dummy.scale.setScalar(1.15+Math.sin(now*7+copy)*.18);dummy.updateMatrix();glowMesh.setMatrixAt(packetIndex,dummy.matrix);glowMesh.setColorAt(packetIndex,color);
    for(let tail=1;tail<=TRAIL_SEGMENTS;tail++){
     if(trailIndex>=MAX_PACKET_INSTANCES*TRAIL_SEGMENTS)break;
     const trailT=Math.max(0,t-tail*.018),tx=a.x+dx*trailT,ty=a.y+dy*trailT+Math.sin(trailT*Math.PI*2+flow.seed*8)*.035,tz=a.z+dz*trailT;
     dummy.position.set(tx,ty,tz);dummy.quaternion.copy(packetQuaternion);const fade=1-tail/(TRAIL_SEGMENTS+1);dummy.scale.set(fade,fade,fade);dummy.updateMatrix();trailMesh.setMatrixAt(trailIndex,dummy.matrix);color.setHex(flow.color).multiplyScalar(fade*brightness);trailMesh.setColorAt(trailIndex,color);trailIndex++;
    }
    packetIndex++;
   }
   if(ringIndex+1<MAX_TRAFFIC_FLOWS*2){
    for(const endpoint of [a,b]){
     const phase=now*2.2+flow.seed*6+(endpoint===b?Math.PI:0),scale=.55+((Math.sin(phase)+1)*.5)*.65;
     dummy.position.set(endpoint.x,endpoint.y+.035,endpoint.z);dummy.rotation.set(Math.PI/2,0,0);dummy.scale.setScalar(scale);dummy.updateMatrix();ringMesh.setMatrixAt(ringIndex,dummy.matrix);color.setHex(flow.color).multiplyScalar(.7+.3*scale);ringMesh.setColorAt(ringIndex,color);ringIndex++;
    }
   }
  }
  packetMesh.count=packetIndex;glowMesh.count=packetIndex;trailMesh.count=trailIndex;ringMesh.count=ringIndex;
  if(packetIndex){packetMesh.instanceMatrix.needsUpdate=true;packetMesh.instanceColor.needsUpdate=true;glowMesh.instanceMatrix.needsUpdate=true;glowMesh.instanceColor.needsUpdate=true;trailMesh.instanceMatrix.needsUpdate=true;trailMesh.instanceColor.needsUpdate=true;ringMesh.instanceMatrix.needsUpdate=true;ringMesh.instanceColor.needsUpdate=true;}
  state.trafficFlows=flows.length;state.trafficRenderedFlows=active.length;state.packetInstances=packetIndex;state.trafficProtocols=protocols;
 }

 function clearBatches(){
  for(const batch of batches.values())for(const entry of batch.meshes)nodeRoot.remove(entry.mesh);
  batches.clear();lastNodeKey="";
 }
 function rebuild(items){
  clearBatches();const grouped=new Map();
  for(const item of items){const key=item.info.type+"|"+item.lod;if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push(item);}
  for(const [key,group] of grouped){
   const info=group[0].info,level=group[0].lod,parts=info.parts.filter(part=>part.lod<=level),meshes=[];
   for(const part of parts){
    const material=surfaceMaterial(part.surface||"metal");
    const mesh=new THREE.InstancedMesh(part.geometry,material,group.length);mesh.frustumCulled=false;mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);nodeRoot.add(mesh);meshes.push({mesh,part});
   }
   batches.set(key,{items:group,meshes});
  }
  lastNodeKey=items.map(item=>item.node.id+"|"+item.info.type+"|"+item.lod).join(";");
 }
 function clearRelationshipBatches(){for(const batch of relationshipBatches.values()){root.remove(batch.lines);batch.geometry.dispose();batch.material.dispose();if(batch.arrows){root.remove(batch.arrows);batch.arrows.material.dispose();}}relationshipBatches.clear();}
 function resize(w,h){if(disposed||!renderer||!Number.isFinite(w)||!Number.isFinite(h)||w<=0||h<=0)return;width=Math.max(1,w);height=Math.max(1,h);const deviceRatio=Number(window.devicePixelRatio)||1,pixelRatio=Math.min(2,Math.max(1,deviceRatio),4096/Math.max(width,height));renderer.setPixelRatio(pixelRatio);renderer.setSize(width,height,false);camera.aspect=width/height;camera.updateProjectionMatrix();state.renderScale=pixelRatio;state.resolution={width:Math.round(width*pixelRatio),height:Math.round(height*pixelRatio)};state.textureResolution=deviceModels.textureResolution||0;}
 function render(input){
  if(disposed||!renderer||contextLost||state.state!=="ready")return;
  const {nodes,edges,points,visibleNode,selected,rotationX,rotationY,zoom,panX,panY,showEdges,hovered,hoveredEdge,relationshipFilter,trafficFlows:flowRows=[],signalsEnabled=true,highlightedNodeIds=[],highlightedEdgeIds=[],selectionPulse=0,inferDeviceType:unused}=input;
  const highlightedNodes=new Set(highlightedNodeIds),highlightedEdges=new Set(highlightedEdgeIds);
  const items=[],positions=new Map(),byId=new Map(nodes.map(node=>[node.id,node])),modelCounts={},modelEvidence={explicit:0,heuristic:0,unidentified:0};let devices=0,high=0,medium=0,low=0;
  for(let i=0;i<nodes.length;i++){
   const node=nodes[i];if(!visibleNode(node))continue;const point=points[i]||{x:0,y:0,z:0};positions.set(node.id,point);
   const info=modelInfo(node),lod=isDevice(node)?lodFor(point,zoom):0;items.push({node,point,info,lod});if(isDevice(node)){devices++;modelCounts[info.type]=(modelCounts[info.type]||0)+1;modelEvidence[info.evidence]=(modelEvidence[info.evidence]||0)+1;if(lod===2)high++;else if(lod===1)medium++;else low++;}
  }
  const key=items.map(item=>item.node.id+"|"+item.info.type+"|"+item.lod).join(";");if(key!==lastNodeKey)rebuild(items);else{
   // Layout engines replace point objects without changing entity membership. Refresh
   // cached batch records so WebGL instances follow the current 3D coordinates.
   const currentItems=new Map(items.map(item=>[item.node.id,item]));
   for(const batch of batches.values())for(let index=0;index<batch.items.length;index++){
    const current=currentItems.get(batch.items[index].node.id);if(current)batch.items[index]=current;
   }
  }
  for(const batch of batches.values()){
   batch.meshes.forEach(({mesh,part})=>{
    batch.items.forEach((item,index)=>{
     const p=item.point,offset=part.position||[0,0,0],partScale=part.scale||[1,1,1],selectedNode=!!(selected&&selected.id===item.node.id)||highlightedNodes.has(item.node.id);
     dummy.position.set(p.x+offset[0],p.y+offset[1],p.z+offset[2]);dummy.rotation.set(0,0,0);const factor=selectedNode?1.2+Math.min(.2,Math.max(0,selectionPulse)*.18):1;
     dummy.scale.set(partScale[0]*factor,partScale[1]*factor,partScale[2]*factor);dummy.updateMatrix();mesh.setMatrixAt(index,dummy.matrix);
     const classification=String(item.node.classification||"observed").toLowerCase(),base=palette[item.node.kind]||palette.unknown;
     color.setHex(classification==="observed"?base:(evidenceColors[classification]||base));if(item.info.evidence==="heuristic")color.lerp(new THREE.Color(0x91a1b5),.38);if(selectedNode)color.lerp(new THREE.Color(0xffffff),.28);if(part.tint)color.multiply(tintColor(part.tint));
     mesh.setColorAt(index,color);
    });mesh.instanceMatrix.needsUpdate=true;if(mesh.instanceColor)mesh.instanceColor.needsUpdate=true;
   });
  }
  const groupedEdges=new Map(),categoryCounts={},selectedEdge=selected&&edges.find(edge=>edge.id===selected.id),activeNode=selected&&!selectedEdge?selected.id:null,hoverNode=hovered||null;
  let directedEdges=0;
  if(showEdges)for(const edge of edges){
   const a=positions.get(edge.source),b=positions.get(edge.target);if(!a||!b)continue;
   const category=relationshipCategory(edge),filter=input.relationshipFilter||"all";if(filter!=="all"&&filter!==category)continue;
   const connected=!!(activeNode&&(edge.source===activeNode||edge.target===activeNode)),hoverConnected=!!(hoverNode&&(edge.source===hoverNode||edge.target===hoverNode));
   const highlighted=!!(selectedEdge&&selectedEdge.id===edge.id)||highlightedEdges.has(edge.id)||connected||!!(hoveredEdge&&hoveredEdge.id===edge.id)||hoverConnected;
   const isolated=!!(activeNode||selectedEdge||hoverNode||hoveredEdge||highlightedNodes.size||highlightedEdges.size)&&!highlighted;
   const inferred=edge.classification==="inferred",directed=relationshipIsDirected(edge);if(directed)directedEdges++;
   const opacity=relationshipOpacity(edge,category),strengthBucket=Math.round(opacity*10);const key=[category,edge.classification,strengthBucket,highlighted?"active":"normal",isolated?"dim":"full"].join("|");
   if(!groupedEdges.has(key))groupedEdges.set(key,{category,edges:[],segments:[],arrows:[],opacity,highlighted,isolated});
   const group=groupedEdges.get(key);group.edges.push(edge);
   group.segments.push(...relationshipSegments(a,b,inferred));
   if(directed){const t=.84;group.arrows.push({x:a.x+(b.x-a.x)*t,y:a.y+(b.y-a.y)*t,z:a.z+(b.z-a.z)*t,dx:b.x-a.x,dy:b.y-a.y,dz:b.z-a.z});}
   categoryCounts[category]=(categoryCounts[category]||0)+1;
  }
  const retained=new Set();
  for(const [key,group] of groupedEdges){
   retained.add(key);let batch=relationshipBatches.get(key);
   if(!batch){
    const geometry=new THREE.BufferGeometry(),material=new THREE.LineBasicMaterial({color:RELATIONSHIP_STYLES[group.category].color,transparent:true,opacity:group.opacity,depthWrite:false});
    const lines=new THREE.LineSegments(geometry,material);lines.frustumCulled=false;root.add(lines);
    let arrows=null;
    if(group.arrows.length){const arrowMaterial=new THREE.MeshBasicMaterial({color:RELATIONSHIP_STYLES[group.category].color,transparent:true,opacity:group.opacity,depthWrite:false});arrows=new THREE.InstancedMesh(arrowGeometry,arrowMaterial,Math.max(1,group.arrows.length));arrows.frustumCulled=false;root.add(arrows);}
    batch={geometry,material,lines,arrows};relationshipBatches.set(key,batch);
   }
   const values=group.segments,capacity=Math.max(96,Math.ceil(values.length/768)*256);
   let attribute=batch.geometry.getAttribute("position");
   if(!attribute||attribute.count<values.length/3){batch.geometry.setAttribute("position",new THREE.BufferAttribute(new Float32Array(capacity*3),3).setUsage(THREE.DynamicDrawUsage));attribute=batch.geometry.getAttribute("position");}
   if(values.length)attribute.array.set(values);attribute.needsUpdate=true;batch.geometry.setDrawRange(0,values.length/3);batch.geometry.computeBoundingSphere();
   batch.material.color.setHex(group.highlighted?0xe9fbff:RELATIONSHIP_STYLES[group.category].color);batch.material.opacity=group.opacity*(group.isolated?.16:1);
   if(group.arrows.length){
    if(!batch.arrows||batch.arrows.count!==group.arrows.length){if(batch.arrows){root.remove(batch.arrows);batch.arrows.material.dispose();}const arrowMaterial=new THREE.MeshBasicMaterial({color:RELATIONSHIP_STYLES[group.category].color,transparent:true,opacity:group.opacity,depthWrite:false});batch.arrows=new THREE.InstancedMesh(arrowGeometry,arrowMaterial,group.arrows.length);batch.arrows.frustumCulled=false;root.add(batch.arrows);}
    group.arrows.forEach((arrow,index)=>{dummy.position.set(arrow.x,arrow.y,arrow.z);arrowQuaternion.setFromUnitVectors(direction,new THREE.Vector3(arrow.dx,arrow.dy,arrow.dz).normalize());dummy.quaternion.copy(arrowQuaternion);dummy.scale.setScalar(group.isolated?.65:1);dummy.updateMatrix();batch.arrows.setMatrixAt(index,dummy.matrix);});batch.arrows.instanceMatrix.needsUpdate=true;batch.arrows.material.color.setHex(group.highlighted?0xe9fbff:RELATIONSHIP_STYLES[group.category].color);batch.arrows.material.opacity=group.opacity*(group.isolated?.16:1);
   }else if(batch.arrows){batch.arrows.count=0;}
  }
  for(const [key,batch] of relationshipBatches)if(!retained.has(key)){root.remove(batch.lines);batch.geometry.dispose();batch.material.dispose();if(batch.arrows){root.remove(batch.arrows);batch.arrows.material.dispose();}relationshipBatches.delete(key);}
  root.rotation.set(0,0,0);const scale=12/(Math.max(1,Math.min(width,height))*.82*zoom),px=-panX*scale,py=panY*scale,distance=12/Math.max(.35,zoom),pitch=rotationX,yaw=-rotationY;camera.position.set(px-Math.sin(yaw)*Math.cos(pitch)*distance,py+Math.sin(pitch)*distance,Math.cos(yaw)*Math.cos(pitch)*distance);camera.up.set(0,1,0);camera.lookAt(px,py,0);
  renderTraffic(nodes,flowRows,positions,signalsEnabled);
  renderer.render(scene,camera);state.nodes=items.length;state.devices=devices;state.edges=groupedEdges.size?Array.from(groupedEdges.values()).reduce((sum,group)=>sum+group.edges.length,0):0;state.drawCalls=renderer.info.render.calls;state.lod={high,medium,low};state.models=modelCounts;state.modelEvidence=modelEvidence;state.modelParts=items.reduce((sum,item)=>sum+(item.info.parts||[]).filter(part=>part.lod<=item.lod).length,0);state.modelCatalogParts=items.reduce((sum,item)=>sum+(item.info.parts||[]).length,0);state.textureResolution=deviceModels.textureResolution||0;state.relationshipCategories=categoryCounts;state.directedEdges=directedEdges;state.highlightedNodes=highlightedNodes.size;state.highlightedEdges=highlightedEdges.size;state.relationshipDrawCalls=relationshipBatches.size;
 }
 function dispose(){if(disposed)return;disposed=true;clearBatches();clearRelationshipBatches();for(const mesh of [packetMesh,glowMesh,trailMesh,ringMesh])if(mesh)root.remove(mesh);for(const material of surfaceMaterials.values())material.dispose();surfaceMaterials.clear();if(packetGeometry)packetGeometry.dispose();if(packetMaterial)packetMaterial.dispose();if(glowGeometry)glowGeometry.dispose();if(glowMaterial)glowMaterial.dispose();if(trailGeometry)trailGeometry.dispose();if(trailMaterial)trailMaterial.dispose();if(ringGeometry)ringGeometry.dispose();if(ringMaterial)ringMaterial.dispose();if(nodeGeometry)nodeGeometry.dispose();arrowGeometry.dispose();if(edgeGeometry)edgeGeometry.dispose();if(edgeMaterial)edgeMaterial.dispose();deviceModels.dispose();if(renderer){renderer.dispose();renderer=null;}if(canvas.parentNode)canvas.parentNode.removeChild(canvas);state.state="disposed";}
 function getRenderedNodePositions(){
  const result={};
  for(const batch of batches.values())for(const item of batch.items){
   const point=item.point;if(point&&Number.isFinite(point.x)&&Number.isFinite(point.y)&&Number.isFinite(point.z))result[item.node.id]={x:point.x,y:point.y,z:point.z};
  }
  return result;
 }
 init();lifecycle.defer(dispose);return Object.freeze({resize,render,dispose,getRenderedNodePositions,getStatus:()=>Object.freeze({...state,lod:Object.freeze({...state.lod})})});
}