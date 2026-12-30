// K19 evidence-aware device models on the K18 Three.js scene foundation.
function createThreeEngine({document,window,lifecycle,overlay,deviceModels,inferDeviceType}){
 const state={state:"initializing",backend:"three.js-webgl",version:THREE.REVISION||"unknown",nodes:0,devices:0,edges:0,drawCalls:0,lod:{high:0,medium:0,low:0},models:{},modelEvidence:{explicit:0,heuristic:0,unidentified:0},relationshipCategories:{},directedEdges:0,relationshipDrawCalls:0,reason:""};
 const canvas=document.createElement("canvas");canvas.id="sceneWebGL";canvas.setAttribute("aria-hidden","true");canvas.tabIndex=-1;
 canvas.style.position="absolute";canvas.style.inset="0";canvas.style.width="100%";canvas.style.height="100%";canvas.style.pointerEvents="none";overlay.parentElement.insertBefore(canvas,overlay);
 let renderer=null,scene=null,camera=null,root=null,nodeRoot=null,edgeObject=null,edgeGeometry=null,edgeMaterial=null,nodeGeometry=null,disposed=false,contextLost=false,width=0,height=0,lastNodeKey="";
 const batches=new Map(),relationshipBatches=new Map(),dummy=new THREE.Object3D(),color=new THREE.Color(),direction=new THREE.Vector3(0,1,0),arrowQuaternion=new THREE.Quaternion(),arrowGeometry=new THREE.ConeGeometry(.075,.22,6);
 const palette={host:0x62d8ef,device:0x6c9cff,gateway:0xf2bd66,network:0x91a9ba,subnet:0x91a9ba,interface:0xb99aff,service:0x8ed6b2,port:0x8ed6b2,domain:0xb99aff,finding:0xff6e79,unknown:0x91a1b5};
 const evidenceColors={observed:0xffffff,validated:0x83b8ff,inferred:0xf2bd66,historical:0x8290a0,unidentified:0x91a1b5};
 function fail(reason){state.state="fallback";state.reason=String(reason||"WebGL unavailable").slice(0,240);canvas.hidden=true;}
 function init(){
  if(!window.WebGLRenderingContext){fail("WebGL is not supported by this browser.");return;}
  try{
   renderer=new THREE.WebGLRenderer({canvas,alpha:true,antialias:true,powerPreference:"high-performance",preserveDrawingBuffer:false});
   renderer.setPixelRatio(Math.min(window.devicePixelRatio||1,2));renderer.setClearColor(0x000000,0);
   if("outputColorSpace" in renderer)renderer.outputColorSpace=THREE.SRGBColorSpace;
   scene=new THREE.Scene();camera=new THREE.PerspectiveCamera(62.7,1,.1,2000);root=new THREE.Group();scene.add(root);nodeRoot=new THREE.Group();root.add(nodeRoot);
   scene.add(new THREE.HemisphereLight(0xc8e5ff,0x172334,1.35));
   const key=new THREE.DirectionalLight(0xffffff,2.1);key.position.set(-7,10,12);scene.add(key);
   const fill=new THREE.DirectionalLight(0x6c9cff,.65);fill.position.set(8,-4,5);scene.add(fill);
   nodeGeometry=new THREE.IcosahedronGeometry(.2,1);edgeGeometry=new THREE.BufferGeometry();edgeMaterial=new THREE.LineBasicMaterial({color:0x41647a,transparent:true,opacity:.42});edgeObject=new THREE.LineSegments(edgeGeometry,edgeMaterial);edgeObject.frustumCulled=false;root.add(edgeObject);
   lifecycle.listen(canvas,"webglcontextlost",event=>{event.preventDefault();contextLost=true;state.state="context-lost";state.reason="WebGL context lost; waiting for browser restoration.";});
   lifecycle.listen(canvas,"webglcontextrestored",()=>{contextLost=false;state.state="ready";state.reason="";lastNodeKey="";});state.state="ready";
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
 function clearBatches(){
  for(const batch of batches.values())for(const entry of batch.meshes){nodeRoot.remove(entry.mesh);entry.mesh.material.dispose();}
  batches.clear();lastNodeKey="";
 }
 function rebuild(items){
  clearBatches();const grouped=new Map();
  for(const item of items){const key=item.info.type+"|"+item.lod;if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push(item);}
  for(const [key,group] of grouped){
   const info=group[0].info,level=group[0].lod,parts=info.parts.filter(part=>part.lod<=level),meshes=[];
   for(const part of parts){
    const material=new THREE.MeshStandardMaterial({color:0xffffff,roughness:.62,metalness:.08,vertexColors:false});
    const mesh=new THREE.InstancedMesh(part.geometry,material,group.length);mesh.frustumCulled=false;mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);nodeRoot.add(mesh);meshes.push({mesh,part});
   }
   batches.set(key,{items:group,meshes});
  }
  lastNodeKey=items.map(item=>item.node.id+"|"+item.info.type+"|"+item.lod).join(";");
 }
 function clearRelationshipBatches(){for(const batch of relationshipBatches.values()){root.remove(batch.lines);batch.geometry.dispose();batch.material.dispose();if(batch.arrows){root.remove(batch.arrows);batch.arrows.material.dispose();}}relationshipBatches.clear();}
 function resize(w,h){if(disposed||!renderer||!w||!h)return;width=Math.max(1,w);height=Math.max(1,h);renderer.setSize(width,height,false);camera.aspect=width/height;camera.updateProjectionMatrix();}
 function render(input){
  if(disposed||!renderer||contextLost||state.state!=="ready")return;
  const {nodes,edges,points,visibleNode,selected,rotationX,rotationY,zoom,panX,panY,showEdges,hovered,hoveredEdge,relationshipFilter,inferDeviceType:unused}=input;
  const items=[],positions=new Map(),byId=new Map(nodes.map(node=>[node.id,node])),modelCounts={},modelEvidence={explicit:0,heuristic:0,unidentified:0};let devices=0,high=0,medium=0,low=0;
  for(let i=0;i<nodes.length;i++){
   const node=nodes[i];if(!visibleNode(node))continue;const point=points[i]||{x:0,y:0,z:0};positions.set(node.id,point);
   const info=modelInfo(node),lod=isDevice(node)?lodFor(point,zoom):0;items.push({node,point,info,lod});if(isDevice(node)){devices++;modelCounts[info.type]=(modelCounts[info.type]||0)+1;modelEvidence[info.evidence]=(modelEvidence[info.evidence]||0)+1;if(lod===2)high++;else if(lod===1)medium++;else low++;}
  }
  const key=items.map(item=>item.node.id+"|"+item.info.type+"|"+item.lod).join(";");if(key!==lastNodeKey)rebuild(items);
  for(const batch of batches.values()){
   batch.meshes.forEach(({mesh,part})=>{
    batch.items.forEach((item,index)=>{
     const p=item.point,offset=part.position||[0,0,0],partScale=part.scale||[1,1,1],selectedNode=!!(selected&&selected.id===item.node.id);
     dummy.position.set(p.x+offset[0],p.y+offset[1],p.z+offset[2]);dummy.rotation.set(0,0,0);const factor=selectedNode?1.2:1;
     dummy.scale.set(partScale[0]*factor,partScale[1]*factor,partScale[2]*factor);dummy.updateMatrix();mesh.setMatrixAt(index,dummy.matrix);
     const classification=String(item.node.classification||"observed").toLowerCase(),base=palette[item.node.kind]||palette.unknown;
     color.setHex(classification==="observed"?base:(evidenceColors[classification]||base));if(item.info.evidence==="heuristic")color.lerp(new THREE.Color(0x91a1b5),.38);if(selectedNode)color.lerp(new THREE.Color(0xffffff),.28);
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
   const highlighted=!!(selectedEdge&&selectedEdge.id===edge.id)||connected||!!(hoveredEdge&&hoveredEdge.id===edge.id)||hoverConnected;
   const isolated=!!(activeNode||selectedEdge||hoverNode||hoveredEdge)&&!highlighted;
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
   }
  }
  for(const [key,batch] of relationshipBatches)if(!retained.has(key)){root.remove(batch.lines);batch.geometry.dispose();batch.material.dispose();if(batch.arrows){root.remove(batch.arrows);batch.arrows.material.dispose();}relationshipBatches.delete(key);}
  root.rotation.set(0,0,0);const scale=12/(Math.max(1,Math.min(width,height))*.82*zoom),px=-panX*scale,py=panY*scale,distance=12/Math.max(.35,zoom),pitch=rotationX,yaw=-rotationY;camera.position.set(px-Math.sin(yaw)*Math.cos(pitch)*distance,py+Math.sin(pitch)*distance,Math.cos(yaw)*Math.cos(pitch)*distance);camera.up.set(0,1,0);camera.lookAt(px,py,0);
  renderer.render(scene,camera);state.nodes=items.length;state.devices=devices;state.edges=groupedEdges.size?Array.from(groupedEdges.values()).reduce((sum,group)=>sum+group.edges.length,0):0;state.drawCalls=renderer.info.render.calls;state.lod={high,medium,low};state.models=modelCounts;state.modelEvidence=modelEvidence;state.relationshipCategories=categoryCounts;state.directedEdges=directedEdges;state.relationshipDrawCalls=relationshipBatches.size;
 }
 function dispose(){if(disposed)return;disposed=true;clearBatches();clearRelationshipBatches();if(nodeGeometry)nodeGeometry.dispose();arrowGeometry.dispose();if(edgeGeometry)edgeGeometry.dispose();if(edgeMaterial)edgeMaterial.dispose();deviceModels.dispose();if(renderer){renderer.dispose();renderer=null;}if(canvas.parentNode)canvas.parentNode.removeChild(canvas);state.state="disposed";}
 init();lifecycle.defer(dispose);return Object.freeze({resize,render,dispose,getStatus:()=>Object.freeze({...state,lod:Object.freeze({...state.lod})})});
}