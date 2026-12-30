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
