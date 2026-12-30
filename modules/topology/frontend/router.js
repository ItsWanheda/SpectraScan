// Allowlisted panel hash router with browser back/forward support.
function createPanelRouter(target,routes,fallback){
 const allowed=new Set(routes);if(!allowed.has(fallback))throw new TypeError("Unregistered default route.");
 let current=allowed.has((target.location.hash||"").slice(1))?(target.location.hash||"").slice(1):fallback;
 const listeners=new Set();let disposed=false;
 function publish(path){const next=allowed.has(path)?path:fallback;if(next===current)return;current=next;for(const fn of [...listeners])fn(current);}
 function onLocation(){publish((target.location.hash||"").replace(/^#/,""));}
 function navigate(path){if(disposed)throw new Error("Router disposed.");if(!allowed.has(path))return false;if(path!==current){target.location.hash=path;publish(path);}return true;}
 function subscribe(fn,options={}){if(disposed||typeof fn!=="function")throw new TypeError("Invalid route subscriber.");listeners.add(fn);if(options.emitCurrent!==false)fn(current);return()=>listeners.delete(fn);}
 function dispose(){if(disposed)return;disposed=true;target.removeEventListener("hashchange",onLocation);target.removeEventListener("popstate",onLocation);listeners.clear();}
 target.addEventListener("hashchange",onLocation);target.addEventListener("popstate",onLocation);\n if(!target.location.hash)target.location.hash=current;
 return Object.freeze({current:()=>current,navigate,subscribe,dispose});
}
