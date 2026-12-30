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
 function close({restoreFocus=false}={}){
  const previous=active;active=null;reflect();
  if(restoreFocus&&previous&&mobile())toggles[previous].focus({preventScroll:true});
 }
 function open(key){if(!mobile())return;const alreadyOpen=active===key||panels[key].classList.contains("mobile-open");active=alreadyOpen?null:key;reflect();}
 function syncViewport(){if(!mobile())active=null;reflect();}
 function init(){
  if(initialized)return;initialized=true;
  inventoryToggle.addEventListener("click",()=>open("inventory"));
  inspectorToggle.addEventListener("click",()=>open("inspector"));
  scrim.addEventListener("click",()=>close());
  lifecycle.listen(document,"keydown",event=>{
   if(event.key==="Escape"&&active){event.preventDefault();close({restoreFocus:true});}
  });
  lifecycle.listen(window,"resize",syncViewport);
  reflect();
 }
 return Object.freeze({init,close,syncViewport,getActivePanel:()=>active});
}
