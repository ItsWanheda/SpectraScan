// K19 device model catalogue. Geometry is shared and instanced by the engine.
function createDeviceModelCatalog(THREE){
 const cache=new Map(),owned=new Set();
 const add=(type,geometry,position=[0,0,0],scale=[1,1,1],lod=0)=>({type,geometry,position,scale,lod});
 const box=(w,h,d)=>new THREE.BoxGeometry(w,h,d);
 const cyl=(r1,r2,h,segments=10)=>new THREE.CylinderGeometry(r1,r2,h,segments);
 const sphere=(r,segments=10)=>new THREE.SphereGeometry(r,segments,7);
 const definitions={
  router:()=>[add("body",box(.68,.23,.46)),add("antenna",cyl(.018,.018,.32),[-.23,.25,0],[1,1,1],2),add("antenna",cyl(.018,.018,.32),[.23,.25,0],[1,1,1],2),add("led",sphere(.025),[.2,.04,.235],[1,1,1],1)],
  switch:()=>[add("body",box(.82,.19,.48)),...Array.from({length:5},(_,i)=>add("port",box(.075,.055,.018),[-.29+i*.145,-.015,.25],[1,1,1],1)),...Array.from({length:3},(_,i)=>add("led",sphere(.018),[-.28+i*.08,.075,.25],[1,1,1],2))],
  firewall:()=>[add("body",box(.68,.3,.48)),add("shield",new THREE.OctahedronGeometry(.17,0),[0,.27,0],[1,1,1],2),add("port",box(.08,.06,.02),[-.2,-.04,.25],[1,1,1],1),add("port",box(.08,.06,.02),[0,-.04,.25],[1,1,1],1),add("port",box(.08,.06,.02),[.2,-.04,.25],[1,1,1],1)],
  server:()=>[add("cabinet",box(.54,.82,.42)),...Array.from({length:4},(_,i)=>add("bay",box(.4,.12,.018),[0,-.28+i*.18,.22],[1,1,1],1)),...Array.from({length:4},(_,i)=>add("led",sphere(.018),[.19,-.28+i*.18,.24],[1,1,1],2))],
  workstation:()=>[add("screen",box(.62,.42,.075),[0,.15,0]),add("stand",cyl(.035,.045,.22),[0,-.17,0],[1,1,1],1),add("base",box(.3,.035,.2),[0,-.29,0],[1,1,1],1),add("screen-glow",box(.52,.32,.012),[0,.15,.045],[1,1,1],2))],
  phone:()=>[add("body",new THREE.BoxGeometry(.3,.58,.075,1,1,1),[0,0,0],[1,1,1],0),add("screen",box(.245,.46,.012),[0,.015,.044],[1,1,1],1),add("camera",sphere(.018),[.09,.255,.045],[1,1,1],2))],
  access_point:()=>[add("body",cyl(.34,.34,.12,16)),add("signal",new THREE.TorusGeometry(.24,.018,5,20),[0,.1,0],[1,1,1],2),add("led",sphere(.025),[0,.065,.33],[1,1,1],1)],
  printer:()=>[add("body",box(.62,.34,.46)),add("paper",box(.34,.28,.018),[0,.3,-.02],[1,1,1],1),add("tray",box(.42,.045,.18),[0,-.2,.28],[1,1,1],2))],
  camera:()=>[add("body",box(.48,.28,.28)),add("lens",cyl(.12,.12,.16,12),[0,0,.2],[1,1,1],1),add("mount",cyl(.045,.045,.2),[0,-.22,0],[1,1,1],2))],
  device:()=>[add("body",new THREE.IcosahedronGeometry(.24,1))],
  unknown:()=>[add("body",new THREE.IcosahedronGeometry(.2,0))]
 };
 function get(type){
  const key=Object.prototype.hasOwnProperty.call(definitions,type)?type:"unknown";
  if(cache.has(key))return cache.get(key);
  const parts=definitions[key]();for(const part of parts)owned.add(part.geometry);
  const record=Object.freeze({type:key,parts:Object.freeze(parts.map(Object.freeze))});cache.set(key,record);return record;
 }
 function resolve(node,inferType){
  const attrs=node&&node.attributes&&typeof node.attributes==="object"?node.attributes:{};
  const explicit=String(attrs.device_type||attrs.deviceType||attrs.device_class||"").trim().toLowerCase();
  const inferred=String(typeof inferType==="function"?inferType(node):"unknown").toLowerCase();
  const recognized=new Set(Object.keys(definitions));
  const type=recognized.has(explicit.replace(/[\s-]+/g,"_"))?explicit.replace(/[\s-]+/g,"_"):recognized.has(inferred)?inferred:"unknown";
  const evidence=type==="unknown"?"unidentified":recognized.has(explicit.replace(/[\s-]+/g,"_"))?"explicit":"heuristic";
  return Object.freeze({type,evidence,model:get(type)});
 }
 function dispose(){for(const geometry of owned)geometry.dispose();owned.clear();cache.clear();}
 return Object.freeze({resolve,dispose,types:Object.freeze(Object.keys(definitions))});
}