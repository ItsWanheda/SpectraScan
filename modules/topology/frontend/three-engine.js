// K18 production WebGL scene foundation. Three.js r160 is vendored locally;
// no CDN, runtime fetch, module loader, or network dependency is used.
function createThreeEngine({document,window,lifecycle,overlay}){
 const state={state:"initializing",backend:"three.js-webgl",version:THREE.REVISION||"unknown",nodes:0,edges:0,drawCalls:0,reason:""};
 const canvas=document.createElement("canvas");canvas.id="sceneWebGL";canvas.setAttribute("aria-hidden","true");canvas.tabIndex=-1;
 canvas.style.position="absolute";canvas.style.inset="0";canvas.style.width="100%";canvas.style.height="100%";canvas.style.pointerEvents="none";overlay.parentElement.insertBefore(canvas,overlay);
 let renderer=null,scene=null,camera=null,root=null,nodeRoot=null,edgeObject=null,edgeGeometry=null,edgeMaterial=null,edgeAttribute=null,edgeCapacity=0,nodeGeometry=null,disposed=false,contextLost=false,width=0,height=0,lastNodeKey="";
 const batches=new Map(),dummy=new THREE.Object3D();
 const palette={host:0x62d8ef,device:0x6c9cff,gateway:0xf2bd66,network:0x91a9ba,subnet:0x91a9ba,interface:0xb99aff,service:0x8ed6b2,port:0x8ed6b2,domain:0xb99aff,finding:0xff6e79,unknown:0x91a1b5};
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
   nodeGeometry=new THREE.SphereGeometry(.19,12,8);edgeGeometry=new THREE.BufferGeometry();edgeMaterial=new THREE.LineBasicMaterial({color:0x41647a,transparent:true,opacity:.42});edgeObject=new THREE.LineSegments(edgeGeometry,edgeMaterial);edgeObject.frustumCulled=false;root.add(edgeObject);
   lifecycle.listen(canvas,"webglcontextlost",event=>{event.preventDefault();contextLost=true;state.state="context-lost";state.reason="WebGL context lost; waiting for browser restoration.";});
   lifecycle.listen(canvas,"webglcontextrestored",()=>{contextLost=false;state.state="ready";state.reason="";lastNodeKey="";});state.state="ready";
  }catch(error){fail(error&&error.message||"WebGL initialization failed");}
 }
 function clearBatches(){for(const batch of batches.values()){nodeRoot.remove(batch.mesh);batch.mesh.material.dispose();}batches.clear();lastNodeKey="";}
 function rebuild(nodes){
  clearBatches();const grouped=new Map();for(const node of nodes){const kind=String(node.kind||"unknown");if(!grouped.has(kind))grouped.set(kind,[]);grouped.get(kind).push(node);}
  for(const [kind,items] of grouped){const material=new THREE.MeshStandardMaterial({color:palette[kind]||palette.unknown,roughness:.58,metalness:.12});const mesh=new THREE.InstancedMesh(nodeGeometry,material,items.length);mesh.frustumCulled=false;mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);nodeRoot.add(mesh);batches.set(kind,{mesh,items});}
  lastNodeKey=nodes.map(n=>n.id+"|"+n.kind).join(";");
 }
 function resize(w,h){if(disposed||!renderer||!w||!h)return;width=Math.max(1,w);height=Math.max(1,h);renderer.setSize(width,height,false);camera.aspect=width/height;camera.updateProjectionMatrix();}
 function render(input){
  if(disposed||!renderer||contextLost||state.state!=="ready")return;
  const {nodes,edges,points,visibleNode,selected,rotationX,rotationY,zoom,panX,panY,showEdges}=input;
  const visible=nodes.filter(visibleNode),key=visible.map(n=>n.id+"|"+n.kind).join(";");if(key!==lastNodeKey)rebuild(visible);
  const positions=new Map(nodes.map((n,i)=>[n.id,points[i]])),nodeById=new Map(nodes.map(node=>[node.id,node]));
  for(const batch of batches.values()){batch.items.forEach((node,index)=>{const p=positions.get(node.id)||{x:0,y:0,z:0};dummy.position.set(p.x,p.y,p.z);dummy.rotation.set(0,0,0);dummy.scale.setScalar(selected&&selected.id===node.id?1.28:1);dummy.updateMatrix();batch.mesh.setMatrixAt(index,dummy.matrix);});batch.mesh.instanceMatrix.needsUpdate=true;}
  const lineValues=[];if(showEdges)for(const edge of edges){const a=positions.get(edge.source),b=positions.get(edge.target);if(!a||!b)continue;const na=nodes.find(n=>n.id===edge.source),nb=nodes.find(n=>n.id===edge.target);if(!na||!nb||!visibleNode(na)||!visibleNode(nb))continue;lineValues.push(a.x,a.y,a.z,b.x,b.y,b.z);}
  edgeGeometry.setAttribute("position",new THREE.Float32BufferAttribute(lineValues,3));edgeGeometry.computeBoundingSphere();root.rotation.set(rotationX,rotationY,0);
  const scale=12/(Math.max(1,Math.min(width,height))*.82*zoom),px=-panX*scale,py=panY*scale;camera.position.set(px,py,12/Math.max(.35,zoom));camera.lookAt(px,py,0);
  renderer.render(scene,camera);state.nodes=visible.length;state.edges=lineValues.length/6;state.drawCalls=renderer.info.render.calls;
 }
 function dispose(){if(disposed)return;disposed=true;clearBatches();if(nodeGeometry)nodeGeometry.dispose();if(edgeGeometry)edgeGeometry.dispose();if(edgeMaterial)edgeMaterial.dispose();if(renderer){renderer.dispose();renderer=null;}if(canvas.parentNode)canvas.parentNode.removeChild(canvas);state.state="disposed";}
 init();lifecycle.defer(dispose);return Object.freeze({resize,render,dispose,getStatus:()=>Object.freeze({...state})});
}
