// Immutable application state and typed transitions.
const WORKBENCH_STREAM_STATES=Object.freeze(["idle","connecting","active","complete","interrupted"]);
const WORKBENCH_LIFECYCLE_STATES=Object.freeze(["booting","ready","disposed"]);
function createWorkbenchStore(initial){
 const listeners=new Set();let destroyed=false,state=Object.freeze({...initial,revision:0});
 const fields={selection:{key:"selectedEntityId",valid:v=>v===null||typeof v==="string"},panel:{key:"activePanel",valid:v=>FRONTEND_PANEL_ROUTES.includes(v)},snapshot:{key:"snapshotId",valid:v=>typeof v==="string"&&v.length>0&&v.length<=256},stream:{key:"streamStatus",valid:v=>WORKBENCH_STREAM_STATES.includes(v)},lifecycle:{key:"lifecycle",valid:v=>WORKBENCH_LIFECYCLE_STATES.includes(v)}};
 function getState(){return state;}
 function dispatch(action){
  if(destroyed)throw new Error("State store disposed.");
  if(!action||typeof action!=="object"||!fields[action.type])throw new TypeError("Unsupported workbench action.");
  const f=fields[action.type];if(!f.valid(action.value))throw new TypeError("Invalid workbench action value: "+action.type);
  if(Object.is(state[f.key],action.value))return state;
  state=Object.freeze({...state,[f.key]:action.value,revision:state.revision+1});for(const fn of [...listeners])fn(state);return state;
 }
 function subscribe(fn,options={}){if(destroyed||typeof fn!=="function")throw new TypeError("Invalid state subscriber.");listeners.add(fn);if(options.emitCurrent)fn(state);return()=>listeners.delete(fn);}
 function destroy(){destroyed=true;listeners.clear();}
 return Object.freeze({getState,dispatch,subscribe,destroy});
}
