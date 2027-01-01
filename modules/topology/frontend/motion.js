// UI-11: centralized, lifecycle-safe motion primitives.
function createMotionSystem({window,document,lifecycle}){
 const media=typeof window.matchMedia==="function"?window.matchMedia("(prefers-reduced-motion: reduce)"):{matches:false,addEventListener:null,addListener:null};
 const durations=Object.freeze({instant:0,fast:120,normal:180,slow:280,camera:320});
 const easings=Object.freeze({
  standard:t=>t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2,
  decelerate:t=>1-Math.pow(1-t,3),
  accelerate:t=>t*t*t,
  linear:t=>t
 });
 const active=new Set();
 let reduced=!!media.matches;
 function syncPreference(){
  reduced=!!media.matches;
  document.documentElement.dataset.motion=reduced?"reduced":"full";
  if(reduced)for(const finish of [...active])finish();
 }
 syncPreference();
 if(media.addEventListener)media.addEventListener("change",syncPreference);else if(media.addListener)media.addListener(syncPreference);
 lifecycle.defer(()=>{if(media.removeEventListener)media.removeEventListener("change",syncPreference);else if(media.removeListener)media.removeListener(syncPreference);for(const finish of [...active])finish();});
 function duration(value){const resolved=typeof value==="number"?value:(durations[value]??durations.normal);return reduced?0:Math.max(0,Number(resolved)||0);}
 function animate({duration:durationValue="normal",easing="standard",update,complete}={}){
  if(typeof update!=="function")throw new TypeError("motion.animate requires an update callback");
  const total=duration(durationValue),curve=easings[easing]||easings.standard;
  if(total===0){update(1);if(typeof complete==="function")complete();return()=>{};}
  let frame=0,started=null,cancelled=false;
  const cancel=()=>{if(cancelled)return;cancelled=true;if(frame)lifecycle.cancelAnimationFrame(frame);frame=0;active.delete(finish);};
  const finish=()=>{if(cancelled)return;cancelled=true;if(frame)lifecycle.cancelAnimationFrame(frame);frame=0;active.delete(finish);update(1);if(typeof complete==="function")complete();};
  const tick=now=>{
   if(cancelled)return;
   if(started===null)started=now;
   const progress=Math.min(1,Math.max(0,(now-started)/total));
   update(curve(progress));
   if(progress<1)frame=lifecycle.requestAnimationFrame(tick);
   else{cancelled=true;frame=0;active.delete(finish);if(typeof complete==="function")complete();}
  };
  active.add(finish);
  frame=lifecycle.requestAnimationFrame(tick);
  return cancel;
 }
 function getState(){return Object.freeze({reduced,durations:Object.freeze(Object.fromEntries(Object.entries(durations).map(([key,value])=>[key,reduced?0:value])))});}
 return Object.freeze({animate,duration,reduced:()=>reduced,getState});
}
