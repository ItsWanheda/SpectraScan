// K19 evidence-aware device models on the K18 Three.js scene foundation.
function createThreeEngine({document,window,lifecycle,overlay,deviceModels,inferDeviceType}){
 const state={state:"initializing",backend:"three.js-webgl",version:THREE.REVISION||"unknown",nodes:0,devices:0,edges:0,drawCalls:0,lod:{high:0,medium:0,low:0},models:{},modelEvidence:{explicit:0,heuristic:0,unidentified:0},reason:""};
 const canvas=document.createElement("canvas");canvas.id="sceneWebGL";canvas.setAttribute("aria-hidden","true");canvas.tabIndex=-1;
 canvas.style.position="absolute";canvas.style.inset="0";canvas.style.width="100%";canvas.style.height="100%";canvas.style.pointerEvents="none";overlay.parentElement.insertBefore(canvas,overlay);
 let renderer=null,scene=null,camera=null,root=null,nodeRoot=null,edgeObject=null,edgeGeometry=null,edgeMaterial=null,nodeGeometry=null,disposed=false,contextLost=false,width=0,height=0,lastNodeKey="";
 const batches=new Map(),dummy=new THREE.Object3D(),color=new THREE.Color();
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
 function resize(w,h){if(disposed||!renderer||!w||!h)return;width=Math.max(1,w);height=Math.max(1,h);renderer.setSize(width,height,false);camera.aspect=width/height;camera.updateProjectionMatrix();}
 function render(input){
  if(disposed||!renderer||contextLost||state.state!=="ready")return;
  const {nodes,edges,points,visibleNode,selected,rotationX,rotationY,zoom,panX,panY,showEdges,inferDeviceType:unused}=input;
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
  const lineValues=[];if(showEdges)for(const edge of edges){const a=positions.get(edge.source),b=positions.get(edge.target);if(!a||!b)continue;const na=byId.get(edge.source),nb=byId.get(edge.target);if(!na||!nb)continue;lineValues.push(a.x,a.y,a.z,b.x,b.y,b.z);}
  const required=lineValues.length;
  if(!edgeGeometry.getAttribute("position")||edgeGeometry.getAttribute("position").count<required/3){
   const capacity=Math.max(96,Math.ceil(required/3/256)*256);edgeGeometry.setAttribute("position",new THREE.BufferAttribute(new Float32Array(capacity*3),3).setUsage(THREE.DynamicDrawUsage));
  }
  const attribute=edgeGeometry.getAttribute("position");if(required)attribute.array.set(lineValues);attribute.needsUpdate=true;edgeGeometry.setDrawRange(0,required/3);edgeGeometry.computeBoundingSphere();
  root.rotation.set(rotationX,rotationY,0);const scale=12/(Math.max(1,Math.min(width,height))*.82*zoom),px=-panX*scale,py=panY*scale;camera.position.set(px,py,12/Math.max(.35,zoom));camera.lookAt(px,py,0);
  renderer.render(scene,camera);state.nodes=items.length;state.devices=devices;state.edges=lineValues.length/6;state.drawCalls=renderer.info.render.calls;state.lod={high,medium,low};state.models=modelCounts;state.modelEvidence=modelEvidence;
 }
 function dispose(){if(disposed)return;disposed=true;clearBatches();if(nodeGeometry)nodeGeometry.dispose();if(edgeGeometry)edgeGeometry.dispose();if(edgeMaterial)edgeMaterial.dispose();deviceModels.dispose();if(renderer){renderer.dispose();renderer=null;}if(canvas.parentNode)canvas.parentNode.removeChild(canvas);state.state="disposed";}
 init();lifecycle.defer(dispose);return Object.freeze({resize,render,dispose,getStatus:()=>Object.freeze({...state,lod:Object.freeze({...state.lod})})});
}