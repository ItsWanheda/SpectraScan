// Long-lived resource owner for browser events, streams and animation frames.
function createLifecycle(target){
 let disposed=false;const disposers=[],frames=new Set();
 function defer(fn){if(typeof fn!=="function")throw new TypeError("Disposer must be callable.");if(disposed){fn();return()=>{};}let active=true;const run=()=>{if(active){active=false;fn();}};disposers.push(run);return run;}
 function listen(element,type,handler,options){if(disposed)throw new Error("Lifecycle disposed.");element.addEventListener(type,handler,options);return defer(()=>element.removeEventListener(type,handler,options));}
 function trackEventSource(source){if(!source||typeof source.close!=="function")throw new TypeError("Invalid EventSource.");return defer(()=>source.close());}
 function requestAnimationFrame(callback){if(disposed)return 0;let id=0;id=target.requestAnimationFrame(time=>{frames.delete(id);if(!disposed)callback(time);});frames.add(id);return id;}
 function cancelAnimationFrame(id){if(frames.delete(id))target.cancelAnimationFrame(id);}
 function dispose(){if(disposed)return;disposed=true;for(const id of frames)target.cancelAnimationFrame(id);frames.clear();for(const fn of disposers.splice(0).reverse()){try{fn();}catch(_error){}}}
 return Object.freeze({defer,listen,trackEventSource,requestAnimationFrame,cancelAnimationFrame,dispose,isDisposed:()=>disposed});
}


// UI-11 — centralized, cancellable motion system with live reduced-motion handling.
function createMotionSystem({window,document,lifecycle}){
 const media=typeof window.matchMedia==="function"?window.matchMedia("(prefers-reduced-motion: reduce)"):{matches:false};
 const durations=Object.freeze({instant:0,fast:120,normal:180,slow:280,camera:360});
 const easings=Object.freeze({standard:t=>t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2,decelerate:t=>1-Math.pow(1-t,3),accelerate:t=>t*t*t,linear:t=>t});
 const active=new Set();let reduced=!!media.matches,disposed=false;
 function finishAll(){for(const finish of [...active])finish(true);}
 function syncPreference(){reduced=!!media.matches||document.documentElement.dataset.uiReducedMotion==="true";document.documentElement.dataset.motionPreference=reduced?"reduced":"full";if(reduced)finishAll();}
 syncPreference();const onChange=()=>syncPreference();
 if(media.addEventListener)media.addEventListener("change",onChange);else if(media.addListener)media.addListener(onChange);
 lifecycle.defer(()=>{disposed=true;if(media.removeEventListener)media.removeEventListener("change",onChange);else if(media.removeListener)media.removeListener(onChange);for(const stop of [...active])stop(false);});
 function duration(value){syncPreference();const resolved=typeof value==="number"?value:(durations[value]??durations.normal);return reduced?0:Math.max(0,Number(resolved)||0);}
 function animate({duration:durationValue="normal",easing="standard",update,complete}={}){
  if(typeof update!=="function")throw new TypeError("motion.animate requires an update callback");
  const total=duration(durationValue),curve=easings[easing]||easings.standard;
  if(total===0||disposed){update(1);if(typeof complete==="function")complete();return()=>{};}
  let frame=0,started=null,finished=false;
  const cancelFrame=()=>{if(frame){lifecycle.cancelAnimationFrame(frame);frame=0;}};
  const settle=finish=>{if(finished)return;finished=true;cancelFrame();active.delete(settle);if(finish){update(1);if(typeof complete==="function")complete();}};
  const tick=now=>{if(finished||disposed)return;if(started===null)started=now;const progress=Math.min(1,Math.max(0,(now-started)/total));update(curve(progress));if(progress<1)frame=lifecycle.requestAnimationFrame(tick);else{finished=true;frame=0;active.delete(settle);if(typeof complete==="function")complete();}};
  active.add(settle);frame=lifecycle.requestAnimationFrame(tick);return()=>settle(false);
 }
 return Object.freeze({animate,duration,reduced:()=>{syncPreference();return reduced;},getState:()=>{syncPreference();return Object.freeze({reduced,durations:Object.freeze(Object.fromEntries(Object.entries(durations).map(([key,value])=>[key,reduced?0:value]))),activeAnimations:active.size});}});
}
