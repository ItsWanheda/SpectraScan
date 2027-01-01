// K15 responsive workspace shell. Owns drawer state, scrim, and keyboard dismissal.
function createWorkbenchLayout({document,window,lifecycle,inventory,inspector,scrim,inventoryToggle,inspectorToggle}){
 const panels={inventory,inspector},toggles={inventory:inventoryToggle,inspector:inspectorToggle};
 let active=null,initialized=false;
 function mobile(){return window.matchMedia("(max-width: 820px)").matches;}
 function reflect(){
  for(const [key,panel] of Object.entries(panels)){
   const open=active===key&&mobile();
   panel.classList.toggle("mobile-open",open);
   toggles[key].setAttribute("aria-expanded",String(open));
  }
  scrim.hidden=!(active&&mobile());
  document.documentElement.dataset.openPanel=active||"";
 }
 function focusable(panel){return [...panel.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter(el=>!el.hidden&&el.getAttribute("aria-hidden")!=="true"&&el.getClientRects().length);}
 function close({restoreFocus=false}={}){const previous=active;active=null;reflect();if(previous){panels[previous].removeAttribute("aria-modal");panels[previous].removeAttribute("role");if(restoreFocus&&mobile())toggles[previous].focus({preventScroll:true});}}
 function open(key){if(!mobile()||!panels[key])return;const alreadyOpen=active===key||panels[key].classList.contains("mobile-open");active=alreadyOpen?null:key;reflect();if(active){panels[active].setAttribute("role","dialog");panels[active].setAttribute("aria-modal","true");if(!panels[active].hasAttribute("aria-label")&&!panels[active].hasAttribute("aria-labelledby"))panels[active].setAttribute("aria-label",key==="inventory"?"Network inventory":"Inspector panel");const first=focusable(panels[active])[0];(first||panels[active]).focus({preventScroll:true});}else{panels[key].removeAttribute("aria-modal");panels[key].removeAttribute("role");toggles[key].focus({preventScroll:true});}}
 function syncViewport(){if(!mobile()&&active){panels[active].removeAttribute("aria-modal");panels[active].removeAttribute("role");active=null;}reflect();}
 function trapFocus(event){if(!active||!mobile()||event.key!=="Tab")return;const panel=panels[active],items=focusable(panel);if(!items.length){event.preventDefault();panel.focus({preventScroll:true});return;}const first=items[0],last=items[items.length-1];if(event.shiftKey&&(document.activeElement===first||!panel.contains(document.activeElement))){event.preventDefault();last.focus();}else if(!event.shiftKey&&(document.activeElement===last||!panel.contains(document.activeElement))){event.preventDefault();first.focus();}}
 function init(){
  if(initialized)return;initialized=true;
  for(const panel of Object.values(panels))if(!panel.hasAttribute("tabindex"))panel.tabIndex=-1;
  inventoryToggle.addEventListener("click",()=>open("inventory"));
  inspectorToggle.addEventListener("click",()=>open("inspector"));
  scrim.addEventListener("click",()=>close({restoreFocus:true}));
  lifecycle.listen(document,"keydown",event=>{
   if(event.key==="Escape"&&active){event.preventDefault();close({restoreFocus:true});return;}trapFocus(event);
  });
  lifecycle.listen(window,"resize",syncViewport);
  reflect();
 }
 return Object.freeze({init,close,syncViewport,getActivePanel:()=>active});
}
