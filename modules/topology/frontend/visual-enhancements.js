function initVisualEnhancements(){
 const stage=document.querySelector(".stage"),canvas=document.getElementById("scene");if(!stage||!canvas)return;
 const style=document.createElement("style");
 style.textContent=".ui09-stage-chrome{position:absolute;z-index:5;top:82px;left:14px;display:flex;gap:6px;flex-wrap:wrap;max-width:min(560px,calc(100% - 28px))}.ui09-layer{font-size:10px;padding:6px 9px;background:rgba(12,22,34,.9);border:1px solid #34485e;border-radius:7px;color:#b8c8d9}.ui09-layer[aria-pressed=false]{opacity:.52;text-decoration:line-through}.ui09-hover{position:absolute;z-index:7;display:none;pointer-events:none;min-width:170px;max-width:260px;padding:10px 12px;border:1px solid #4b6c83;border-radius:9px;background:rgba(8,15,24,.96);box-shadow:0 12px 32px #0008;color:#e8eef6;font-size:11px}.ui09-hover strong{display:block;font-size:12px;margin-bottom:4px}.ui09-hover small{display:block;color:#9eb0c4;margin-top:3px}.ui09-context{position:absolute;z-index:9;display:none;min-width:180px;padding:6px;border:1px solid #425a72;border-radius:9px;background:#101b28;box-shadow:0 14px 36px #0009}.ui09-context button{display:block;width:100%;text-align:left;border:0;background:transparent;font-size:11px}.ui09-context button:hover{background:#203449}.ui09-status{position:absolute;z-index:4;left:50%;top:12px;transform:translateX(-50%);padding:5px 9px;border-radius:20px;background:#0b1520c9;border:1px solid #34495c;color:#a8bbce;font-size:9px;pointer-events:none;white-space:nowrap}.ui09-selected{animation:ui09-select-pulse 1.15s ease-out 1}@keyframes ui09-select-pulse{0%{filter:drop-shadow(0 0 0 rgba(98,216,239,0))}35%{filter:drop-shadow(0 0 9px rgba(98,216,239,.9))}100%{filter:drop-shadow(0 0 0 rgba(98,216,239,0))}}@media(prefers-reduced-motion:reduce){.ui09-selected{animation:none!important;transition:none!important}}@media(max-width:820px){.ui09-stage-chrome{top:72px;right:10px;left:10px}.ui09-layer{padding:5px 7px}.ui09-status{top:auto;bottom:62px;max-width:80%;overflow:hidden;text-overflow:ellipsis}}";
 document.head.append(style);
 const controls=document.createElement("div");controls.className="ui09-stage-chrome";controls.setAttribute("aria-label","Scene layers");
 const state={devices:true,relationships:true,traffic:true,labels:true};
 for(const [key,label] of [["devices","Devices"],["relationships","Relationships"],["traffic","Recorded flows"],["labels","Labels"]]){
  const button=document.createElement("button");button.type="button";button.className="ui09-layer";button.textContent=label;button.setAttribute("aria-pressed","true");
  button.addEventListener("click",()=>{state[key]=!state[key];button.setAttribute("aria-pressed",String(state[key]));
   if(key==="relationships"){const c=document.getElementById("showEdges");if(c){c.checked=state[key];c.dispatchEvent(new Event("change",{bubbles:true}));}}
   else if(key==="labels"){document.getElementById("toggleLabels")?.click();}
   else if(key==="traffic"){document.getElementById("signalToggle")?.click();}
   else canvas.style.opacity=state.devices?"1":".16";
  });controls.append(button);
 }
 stage.append(controls);
 const status=document.createElement("div");status.className="ui09-status";status.textContent="3D investigation · evidence-qualified scene";stage.append(status);
 const hover=document.createElement("div");hover.className="ui09-hover";hover.setAttribute("role","status");stage.append(hover);
 const menu=document.createElement("div");menu.className="ui09-context";menu.setAttribute("role","menu");menu.setAttribute("aria-label","Entity actions");stage.append(menu);
 let current=null;
 const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
 function close(){menu.style.display="none";current=null;}
 function action(label,fn){const b=document.createElement("button");b.type="button";b.setAttribute("role","menuitem");b.textContent=label;b.addEventListener("click",()=>{fn();close();});menu.append(b);}
 function showHover(item,x,y){if(!item){hover.style.display="none";return;}const r=stage.getBoundingClientRect();hover.innerHTML="<strong>"+esc(item.label||item.id||"Unnamed entity")+"</strong><small>"+esc(item.kind||item.type||"entity")+" · "+esc(item.classification||"unclassified")+"</small><small>"+esc(item.identity||item.id||"No stable identifier")+"</small>";hover.style.left=Math.max(8,Math.min(x-r.left+14,r.width-270))+"px";hover.style.top=Math.max(8,Math.min(y-r.top+14,r.height-100))+"px";hover.style.display="block";}
 canvas.addEventListener("pointermove",e=>{if(typeof hit!=="function")return;const r=canvas.getBoundingClientRect();showHover(hit(e.clientX-r.left,e.clientY-r.top),e.clientX,e.clientY);});
 canvas.addEventListener("pointerleave",()=>hover.style.display="none");
 canvas.addEventListener("contextmenu",e=>{const r=canvas.getBoundingClientRect(),item=typeof hit==="function"?hit(e.clientX-r.left,e.clientY-r.top):null;if(!item)return;e.preventDefault();current=item;menu.replaceChildren();action("Inspect entity",()=>select(item));action("Focus entity",()=>{select(item);focusSelection(item);});action("Copy identifier",()=>{const v=String(item.identity||item.id||"");navigator.clipboard?.writeText(v).catch(()=>{});});const b=stage.getBoundingClientRect();menu.style.left=Math.max(8,Math.min(e.clientX-b.left,b.width-195))+"px";menu.style.top=Math.max(8,Math.min(e.clientY-b.top,b.height-150))+"px";menu.style.display="block";});
 document.addEventListener("pointerdown",e=>{if(!menu.contains(e.target))close();},{capture:true});document.addEventListener("keydown",e=>{if(e.key==="Escape")close();});
 const media=window.matchMedia?.("(prefers-reduced-motion: reduce)");const update=e=>document.documentElement.dataset.motionPreference=e.matches?"reduced":"full";update(media||{matches:false});media?.addEventListener?.("change",update);
 lifecycle.defer(()=>{style.remove();controls.remove();status.remove();hover.remove();menu.remove();media?.removeEventListener?.("change",update);});
}