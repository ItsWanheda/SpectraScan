const workbenchLayout=createWorkbenchLayout({document,window,lifecycle,inventory:$("left"),inspector:$("right"),scrim:$("layoutScrim"),inventoryToggle:$("inventoryToggle"),inspectorToggle:$("inspectorToggle")});
workbenchLayout.init();
initCommandPalette();
initAdvancedFilters();
initInvestigationWorkspace();
initInvestigationAssistant();
initRemediationWorkspace();
initCollaboration();
initUIAdvanced();
initPerformance();
function init(){showTab(panelRouter.current(),{fromRouter:true});points=makePositions();$("snapshot").textContent=activeTopology.snapshot_id+" · schema "+(activeTopology.topology_schema?.version||"unknown");$("stageSub").textContent=nodes.length+" entities · "+edges.length+" relationships · "+findings.length+" findings";$("findingTabCount").textContent=findings.length?"("+findings.length+")":"";const kinds=[...new Set(nodes.map(n=>n.kind))].sort();for(const k of kinds){const o=document.createElement("option");o.value=k;o.textContent=kindName(k);$("kindFilter").append(o);}const zones=[...new Set(nodes.map(networkGroup))].sort();for(const zone of zones){const o=document.createElement("option");o.value=zone;o.textContent=zone;$("zoneFilter").append(o);}renderInventory();renderFindings();renderTraffic();renderHistory();renderPhases();renderOverview();renderDashboard();resize();connectDiscoveryStream();dispatchWorkbench("lifecycle","ready");lifecycle.listen(window,"resize",()=>{resize();workbenchLayout.syncViewport();});$("layoutMode").addEventListener("change",e=>{currentLayout=e.target.value;points=makePositions(currentLayout);fitView();});$("fitView").addEventListener("click",fitView);$("signalToggle").addEventListener("click",()=>{signalsEnabled=!signalsEnabled;$("signalToggle").textContent="Signals: "+(signalsEnabled?"on":"off");$("signalToggle").setAttribute("aria-pressed",String(signalsEnabled));if(signalsEnabled&&hasObservedSignals)animateSignals();draw();});if(signalsEnabled&&(hasObservedSignals||trafficFlows.length))animateSignals();}
function hit(x,y){let best=null,dist=18;for(const p of projected){if(!visibleNode(p.node))continue;const d=Math.hypot(p.x-x,p.y-y);if(d<dist){dist=d;best=p.node;}}return best;}
function hitEdge(x,y){if(!showEdges||!ui10Layers.relationships)return null;let best=null,dist=7;const byId=new Map(projected.map(p=>[p.node.id,p]));for(const edge of edges){if(!advancedRelationshipMatches(edge)||(($("relationshipFilter")?.value||"all")!=="all"&&relationshipCategory(edge)!==$("relationshipFilter").value))continue;const a=byId.get(edge.source),b=byId.get(edge.target);if(!a||!b||!visibleNode(a.node)||!visibleNode(b.node))continue;const dx=b.x-a.x,dy=b.y-a.y,len=dx*dx+dy*dy;if(!len)continue;const t=Math.max(0,Math.min(1,((x-a.x)*dx+(y-a.y)*dy)/len));const d=Math.hypot(x-(a.x+t*dx),y-(a.y+t*dy));if(d<dist){dist=d;best={...edge,type:"edge"};}}return best;}
let cameraMotionFrame=0,cameraVelocity={x:0,y:0},cameraFocusFrame=0;
function animateCameraMotion(){if(cameraMotionFrame)return;const tick=()=>{cameraVelocity.x*=.88;cameraVelocity.y*=.88;if(Math.abs(cameraVelocity.x)+Math.abs(cameraVelocity.y)<.025){cameraMotionFrame=0;return;}rotationY+=cameraVelocity.x;rotationX=Math.max(-1.45,Math.min(1.45,rotationX+cameraVelocity.y));draw();cameraMotionFrame=lifecycle.requestAnimationFrame(tick);};cameraMotionFrame=lifecycle.requestAnimationFrame(tick);}
function animateCameraTo(target,duration=260){if(cameraFocusFrame)lifecycle.cancelAnimationFrame(cameraFocusFrame);const start={rotationX,rotationY,zoom,panX,panY},began=performance.now();const tick=now=>{const t=Math.min(1,(now-began)/duration),ease=1-Math.pow(1-t,3);rotationX=start.rotationX+(target.rotationX-start.rotationX)*ease;rotationY=start.rotationY+(target.rotationY-start.rotationY)*ease;zoom=start.zoom+(target.zoom-start.zoom)*ease;panX=start.panX+(target.panX-start.panX)*ease;panY=start.panY+(target.panY-start.panY)*ease;draw();if(t<1)cameraFocusFrame=lifecycle.requestAnimationFrame(tick);else cameraFocusFrame=0;};cameraFocusFrame=lifecycle.requestAnimationFrame(tick);}
function focusSelection(item){if(!item)return;const a=projected.find(p=>p.node.id===item.id||p.node.id===item.source),b=item.type==="edge"?projected.find(p=>p.node.id===item.target):null;if(!a)return;const x=b?(a.x+b.x)/2:a.x,y=b?(a.y+b.y)/2:a.y,rect=canvas.getBoundingClientRect();animateCameraTo({rotationX,rotationY,zoom:Math.min(3.5,Math.max(zoom,2.1)),panX:panX+(rect.width/2-x),panY:panY+(rect.height/2-y)});}
canvas.addEventListener("pointerdown",e=>{if(e.button===2)return;if(cameraMotionFrame){lifecycle.cancelAnimationFrame(cameraMotionFrame);cameraMotionFrame=0;}cameraVelocity={x:0,y:0};canvas.setPointerCapture(e.pointerId);drag={x:e.clientX,y:e.clientY,rx:rotationX,ry:rotationY,px:panX,py:panY,lastX:e.clientX,lastY:e.clientY,shift:e.shiftKey||e.button===1,moved:false};canvas.classList.add("dragging");});
canvas.addEventListener("pointermove",e=>{const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;if(drag){const dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(Math.abs(dx)+Math.abs(dy)>3)drag.moved=true;const stepX=e.clientX-drag.lastX,stepY=e.clientY-drag.lastY;drag.lastX=e.clientX;drag.lastY=e.clientY;if(drag.shift){panX=drag.px+dx;panY=drag.py+dy;}else{rotationY=drag.ry+dx*.008;rotationX=Math.max(-1.45,Math.min(1.45,drag.rx+dy*.008));cameraVelocity={x:stepX*.004,y:stepY*.004};}draw();}else{const n=hit(x,y),item=n||hitEdge(x,y);hovered=n?.id||null;hoveredEdge=n?null:item;canvas.style.cursor=item?"pointer":"grab";showSceneHover(item,e.clientX,e.clientY);draw();}});
canvas.addEventListener("pointerleave",()=>{if(!drag){hovered=null;hoveredEdge=null;hideSceneHover();draw();}});
canvas.addEventListener("pointerup",e=>{if(!drag)return;const wasMoved=drag.moved,shift=drag.shift;drag=null;canvas.classList.remove("dragging");if(!wasMoved&&!shift){const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top,n=hit(x,y),edge=n?null:hitEdge(x,y);if(n)select(n);else if(edge)select(edge);}});
canvas.addEventListener("pointercancel",()=>{drag=null;canvas.classList.remove("dragging");});
canvas.addEventListener("lostpointercapture",()=>{if(drag){drag=null;canvas.classList.remove("dragging");}});
canvas.addEventListener("contextmenu",e=>{e.preventDefault();const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top,item=hit(x,y)||hitEdge(x,y);if(item)openSceneContextMenu(item,e.clientX,e.clientY);else closeSceneContextMenu();});
function sceneItemTitle(item){return item.type==="edge"?String(item.relationship||"Relationship"):String(item.label||item.id||"Entity");}
function showSceneHover(item,clientX,clientY){
 const card=$("sceneHoverCard");if(!item){hideSceneHover();return;}
 const title=document.createElement("strong"),line=document.createElement("span");title.textContent=sceneItemTitle(item);
 if(item.type==="edge"){line.textContent=(nodeById.get(item.source)?.label||item.source)+" → "+(nodeById.get(item.target)?.label||item.target)+" · "+item.classification+" · "+confidence(item.confidence)+" confidence · "+(item.evidence?.length||0)+" evidence record(s)";}
 else{const address=item.attributes?.address||item.attributes?.ip||item.identity||"Address not supplied";line.textContent=kindName(item.kind)+" · "+item.classification+" · "+confidence(item.confidence)+" confidence · "+String(address)+" · "+(item.evidence?.length||0)+" evidence record(s)";}
 card.replaceChildren(title,line);const stage=$("workspace").getBoundingClientRect();card.hidden=false;
 const left=Math.max(8,Math.min(stage.width-card.offsetWidth-8,clientX-stage.left+14));
 const top=Math.max(8,Math.min(stage.height-card.offsetHeight-8,clientY-stage.top+14));
 card.style.left=left+"px";card.style.top=top+"px";
}
function hideSceneHover(){$("sceneHoverCard").hidden=true;}
let sceneContextItem=null;
function openSceneContextMenu(item,clientX,clientY){
 sceneContextItem=item;hideSceneHover();const menu=$("sceneContextMenu"),stage=$("workspace").getBoundingClientRect();
 menu.hidden=false;const left=Math.max(8,Math.min(stage.width-menu.offsetWidth-8,clientX-stage.left));
 const top=Math.max(8,Math.min(stage.height-menu.offsetHeight-8,clientY-stage.top));
 menu.style.left=left+"px";menu.style.top=top+"px";
 menu.querySelector('[data-scene-action="source"]').disabled=item.type==="edge";
 menu.querySelector('[data-scene-action="target"]').disabled=item.type==="edge";
 menu.querySelector('[data-scene-action="inspect"]').focus();
}
function closeSceneContextMenu(){sceneContextItem=null;$("sceneContextMenu").hidden=true;}
$("sceneContextMenu").addEventListener("click",async event=>{
 const button=event.target.closest("[data-scene-action]");if(!button||button.disabled||!sceneContextItem)return;
 const item=sceneContextItem,action=button.dataset.sceneAction;closeSceneContextMenu();
 if(action==="inspect"){select(item);return;}
 if(action==="focus"){select(item);focusSelection(item);return;}
 if(action==="source"||action==="target"){select(item);traceAction(action,item.id);return;}
 if(action==="copy"){try{await navigator.clipboard.writeText(String(item.id));showToast("Identifier copied.");}catch{showToast("Clipboard access is unavailable in this browser.");}}
});
document.addEventListener("pointerdown",event=>{if(!$("sceneContextMenu").contains(event.target))closeSceneContextMenu();});
document.addEventListener("keydown",event=>{if(event.key==="Escape"&&!$("sceneContextMenu").hidden){closeSceneContextMenu();event.stopPropagation();}});
canvas.addEventListener("dblclick",e=>{const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top,item=hit(x,y)||hitEdge(x,y);if(item){select(item);focusSelection(item);}});
canvas.addEventListener("wheel",e=>{e.preventDefault();const delta=e.deltaMode===1?e.deltaY*16:e.deltaMode===2?e.deltaY*canvas.clientHeight:e.deltaY;zoom=Math.max(.35,Math.min(3.5,zoom*Math.exp(-delta*.0012)));draw();},{passive:false});
canvas.addEventListener("keydown",e=>{if(["ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Home","End","PageUp","PageDown"].includes(e.key)){e.preventDefault();if(e.key==="ArrowLeft")rotationY-=.12;if(e.key==="ArrowRight")rotationY+=.12;if(e.key==="ArrowUp")e.shiftKey?panY-=24:rotationX=Math.max(-1.45,rotationX-.12);if(e.key==="ArrowDown")e.shiftKey?panY+=24:rotationX=Math.min(1.45,rotationX+.12);if(e.key==="PageUp")zoom=Math.min(3.5,zoom*1.15);if(e.key==="PageDown")zoom=Math.max(.35,zoom/1.15);if(e.key==="Home")fitView();else draw();}if(e.key==="+"||e.key==="="){zoom=Math.min(3.5,zoom*1.1);draw();}if(e.key==="-"){zoom=Math.max(.35,zoom*.9);draw();}if(e.key==="Escape"){if(!$("sceneContextMenu").hidden){closeSceneContextMenu();return;}activeFinding=null;selected=null;dispatchWorkbench("selection",null);renderInventory();draw();$("detailsPane").innerHTML='<div class="empty-state">Selection cleared.</div>';$("right").classList.remove("mobile-open"); }});
function fitView(){const visible=nodes.map((node,index)=>({node,point:points[index]})).filter(item=>item.point&&visibleNode(item.node));if(!visible.length){reset();return;}const xs=visible.map(item=>item.point.x),ys=visible.map(item=>item.point.y),zs=visible.map(item=>item.point.z),span=Math.max(8,Math.max(xs.reduce((a,b)=>Math.max(a,b),-Infinity)-xs.reduce((a,b)=>Math.min(a,b),Infinity),ys.reduce((a,b)=>Math.max(a,b),-Infinity)-ys.reduce((a,b)=>Math.min(a,b),Infinity),zs.reduce((a,b)=>Math.max(a,b),-Infinity)-zs.reduce((a,b)=>Math.min(a,b),Infinity)));animateCameraTo({rotationX:-.28,rotationY:.48,zoom:Math.max(.35,Math.min(2.4,10/span)),panX:0,panY:0},320);drawMinimap();}
function reset(){animateCameraTo({rotationX:-.28,rotationY:.48,zoom:1,panX:0,panY:0},280);drawMinimap();}
let signalFrame=0;
function animateSignals(){if(signalFrame)return;const tick=()=>{signalFrame=0;if(!signalsEnabled||(!showEdges&&!trafficFlows.length)||(!hasObservedSignals&&!trafficFlows.length))return;draw();signalFrame=lifecycle.requestAnimationFrame(tick);};signalFrame=lifecycle.requestAnimationFrame(tick);}
$("resetView").addEventListener("click",reset);$("toggleLabels").addEventListener("click",()=>{showLabels=!showLabels;$("toggleLabels").textContent="Labels: "+(showLabels?"on":"off");draw();});
$("showEdges").addEventListener("change",e=>{showEdges=e.target.checked;ui10Layers.relationships=showEdges;$("layerRelationships").checked=showEdges;if(showEdges&&signalsEnabled&&hasObservedSignals)animateSignals();draw();});
for(const id of ["search","kindFilter","classFilter","layerFilter","zoneFilter","riskFilter","portFilter","protocolFilter"])$(id).addEventListener(id==="search"||id==="portFilter"?"input":"change",()=>{renderInventory();draw();drawMinimap();});$("showZones").addEventListener("change",e=>{showZones=e.target.checked;ui10Layers.boundaries=showZones;$("layerBoundaries").checked=showZones;draw();});
$("relationshipFilter").addEventListener("change",()=>{draw();});
const layerControls={layerDevices:"devices",layerSegments:"segments",layerSubnets:"subnets",layerRelationships:"relationships",layerTraffic:"traffic",layerFindings:"findings",layerAttackPaths:"attackPaths",layerHistory:"history",layerBoundaries:"boundaries"};
for(const [id,key] of Object.entries(layerControls)){
 const control=$(id);control.checked=ui10Layers[key];
 control.addEventListener("change",()=>{ui10Layers[key]=control.checked;if(key==="relationships"){showEdges=control.checked;$("showEdges").checked=control.checked;}if(key==="boundaries"){showZones=control.checked;$("showZones").checked=control.checked;}renderInventory();draw();drawMinimap();});
}
$("search").addEventListener("keydown",event=>{if(event.key!=="Enter")return;const query=$("search").value.trim();if(!query)return;const match=nodes.find(node=>visibleNode(node));if(match){select(match,{focus:true});showToast("Focused "+match.label);}});

$("exportJson").addEventListener("click",()=>download(JSON.stringify({...DATA,topology:activeTopology,findings,services,traffic_flows:trafficFlows},null,2),"spectrascan-topology-"+safeName(activeTopology.snapshot_id)+".json","application/json"));
$("exportPng").addEventListener("click",()=>{draw();const output=document.createElement("canvas");output.width=canvas.width;output.height=canvas.height;const outputContext=output.getContext("2d");const webgl=document.getElementById("sceneWebGL");if(webgl)outputContext.drawImage(webgl,0,0,output.width,output.height);outputContext.drawImage(canvas,0,0,output.width,output.height);const a=document.createElement("a");a.href=output.toDataURL("image/png");a.download="spectrascan-topology.png";a.click();});
$("fullscreen").addEventListener("click",()=>{if(!document.fullscreenElement)document.documentElement.requestFullscreen?.();else document.exitFullscreen?.();});
function safeName(s){return String(s||"snapshot").replace(/[^a-z0-9._-]+/gi,"_").slice(0,80)||"snapshot";}
function download(text,name,type){const blob=new Blob([text],{type}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
lifecycle.listen(window,"keydown",e=>{if(e.target instanceof HTMLInputElement||e.target instanceof HTMLSelectElement)return;if(e.key==="/"){e.preventDefault();$("search").focus();}if(e.key.toLowerCase()==="r")reset();if(e.key.toLowerCase()==="f")$("fullscreen").click();if(e.key==="Escape"&&document.fullscreenElement)document.exitFullscreen?.();});
init();