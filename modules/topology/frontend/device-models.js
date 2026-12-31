// High-detail offline device catalogue. Geometry and the 2K surface texture are shared.
function createDeviceModelCatalog(THREE,documentRef){
 const cache=new Map(),owned=new Set(),surfaces=new Set();
 const add=(type,geometry,position=[0,0,0],scale=[1,1,1],lod=0,surface="metal",tint=0xffffff)=>({type,geometry,position,scale,lod,surface,tint});
 const box=(w,h,d)=>new THREE.BoxGeometry(w,h,d,2,2,2);
 const cylinder=(r,h,segments=24)=>new THREE.CylinderGeometry(r,r,h,segments,1);
 const sphere=(r,segments=18,rings=12)=>new THREE.SphereGeometry(r,segments,rings);
 const torus=(r,tube=.012,segments=28)=>new THREE.TorusGeometry(r,tube,8,segments);
 const definitions={
  router:()=> {
   const p=[],caseGeo=box(.82,.17,.54),socket=box(.071,.052,.018),socketRim=box(.079,.06,.014),vent=box(.018,.008,.12),rod=cylinder(.012,.34,16),antennaBase=cylinder(.035,.045,20),led=sphere(.012,12,8),foot=cylinder(.035,.035,14);
   p.push(add("chassis",caseGeo,[0,0,0],[1,1,1],0,"metal"),add("top-panel",box(.74,.016,.43),[0,.092,0],[1,1,1],1,"dark"));
   p.push(add("front-fascia",box(.76,.066,.018),[0,-.026,.279],[1,1,1],1,"dark"));
   for(let i=0;i<7;i++)p.push(add("cooling-vent",vent,[-.25+i*.083,.103,-.025],[1,1,1],2,"dark"));
   for(let i=0;i<4;i++){const x=-.25+i*.145;p.push(add("rj45-rim",socketRim,[x,-.025,.294],[1,1,1],2,"metal"));p.push(add("rj45-port",socket,[x,-.025,.305],[1,1,1],2,"rubber"));p.push(add("port-led",led,[x+.047,-.005,.307],[1,1,1],2,i%2?"led-green":"led-blue"));}
   for(const x of [-.29,.29]){p.push(add("antenna-base",antennaBase,[x,.104,-.16],[1,1,1],1,"dark"));p.push(add("antenna",rod,[x,.30,-.16],[1,1,1],1,"metal"));p.push(add("antenna-tip",sphere(.014,12,8),[x,.475,-.16],[1,1,1],2,"rubber"));}
   for(const x of [-.29,.29])for(const z of [-.18,.18])p.push(add("rubber-foot",foot,[x,-.1,z],[1,.45,1],2,"rubber"));
   return p;
  },
  switch:()=> {
   const p=[],port=box(.066,.047,.016),rim=box(.073,.055,.012),led=sphere(.009,10,7),screw=cylinder(.009,.008,12),vent=box(.014,.006,.13);
   p.push(add("1u-chassis",box(.96,.145,.5),[0,0,0],[1,1,1],0,"metal"),add("front-bezel",box(.91,.087,.018),[0,-.018,.258],[1,1,1],1,"dark"));
   p.push(add("left-rack-ear",box(.055,.17,.52),[-.51,0,0],[1,1,1],1,"metal"),add("right-rack-ear",box(.055,.17,.52),[.51,0,0],[1,1,1],1,"metal"));
   for(let i=0;i<12;i++){const x=-.39+i*.071;p.push(add("port-frame",rim,[x,-.007,.272],[1,1,1],1,"metal"));p.push(add("ethernet-port",port,[x,-.007,.281],[1,1,1],2,"rubber"));p.push(add("link-led",led,[x-.023,.028,.282],[1,1,1],2,"led-green"));}
   for(let i=0;i<8;i++)p.push(add("top-vent",vent,[-.31+i*.088,.077,-.01],[1,1,1],2,"dark"));
   for(const x of [-.505,.505])for(const y of [-.047,.047])p.push(add("rack-screw",screw,[x,y,.267],[1,1,1],2,"metal"));
   return p;
  },
  firewall:()=> {
   const p=[],port=box(.075,.05,.018),rim=box(.084,.06,.014),led=sphere(.012,12,8),vent=box(.012,.007,.11);
   p.push(add("appliance-body",box(.82,.23,.5),[0,0,0],[1,1,1],0,"metal"),add("front-panel",box(.76,.13,.018),[0,-.015,.258],[1,1,1],1,"dark"));
   p.push(add("status-display",box(.16,.07,.012),[-.27,.018,.275],[1,1,1],2,"glass"));
   for(let i=0;i<6;i++){const x=-.1+i*.095;p.push(add("port-rim",rim,[x,-.035,.274],[1,1,1],1,"metal"));p.push(add("network-port",port,[x,-.035,.285],[1,1,1],2,"rubber"));p.push(add("port-status",led,[x,.005,.29],[1,1,1],2,i%3===0?"led-amber":"led-green"));}
   for(let i=0;i<8;i++)p.push(add("top-vent",vent,[-.3+i*.085,.124,-.025],[1,1,1],2,"dark"));
   p.push(add("security-shield",new THREE.OctahedronGeometry(.075,1),[.29,.02,.279],[1,1,1],2,"metal",0xc7e2f3));
   p.push(add("left-rack-ear",box(.045,.24,.48),[-.43,0,0],[1,1,1],1,"dark"),add("right-rack-ear",box(.045,.24,.48),[.43,0,0],[1,1,1],1,"dark"));
   return p;
  },
  server:()=> {
   const p=[],led=sphere(.011,12,8),drive=box(.39,.13,.014),handle=box(.025,.075,.018),fanRing=torus(.047,.009,24),fanHub=sphere(.018,14,10),vent=box(.012,.008,.13),screw=cylinder(.008,.009,12);
   p.push(add("server-chassis",box(.62,.94,.48),[0,0,0],[1,1,1],0,"metal"),add("front-recess",box(.53,.83,.018),[0,0,.252],[1,1,1],1,"dark"));
   p.push(add("left-rack-rail",box(.035,.98,.5),[-.335,0,0],[1,1,1],1,"dark"),add("right-rack-rail",box(.035,.98,.5),[.335,0,0],[1,1,1],1,"dark"));
   for(let i=0;i<4;i++){const y=.29-i*.19;p.push(add("drive-bay",drive,[0,y,.27],[1,1,1],1,"metal"),add("drive-handle",handle,[.19,y,.283],[1,1,1],2,"dark"));p.push(add("drive-led",led,[.245,y,.286],[1,1,1],2,i===0?"led-green":"led-blue"));}
   for(let i=0;i<3;i++){const y=-.22+i*.16;p.push(add("fan-bezel",fanRing,[-.17,y,.279],[1,1,1],2,"metal"),add("fan-hub",fanHub,[-.17,y,.281],[1,1,1],2,"dark"));for(let b=0;b<4;b++){const a=b*Math.PI/2;p.push(add("fan-spoke",box(.012,.07,.009),[-.17+Math.cos(a)*.022,y+Math.sin(a)*.022,.286],[1,1,1],2,"metal"));}}
   for(let i=0;i<8;i++)p.push(add("air-vent",vent,[.255,-.32+i*.085,.245],[1,1,1],2,"dark"));
   for(const x of [-.34,.34])for(const y of [-.42,.42])p.push(add("rack-fastener",screw,[x,y,.26],[1,1,1],2,"metal"));
   return p;
  },
  workstation:()=> {
   const p=[];
   p.push(add("monitor-housing",box(.7,.47,.075),[-.23,.25,0],[1,1,1],0,"dark"),add("monitor-glass",box(.635,.395,.012),[-.23,.26,.044],[1,1,1],1,"glass"),add("display-highlight",box(.57,.018,.004),[-.23,.07,.052],[1,1,1],2,"led-blue"));
   p.push(add("monitor-stand",cylinder(.025,.22,20),[-.23,-.025,0],[1,1,1],1,"metal"),add("monitor-base",box(.28,.025,.18),[-.23,-.15,.015],[1,1,1],1,"dark"));
   p.push(add("tower-case",box(.34,.62,.46),[.48,-.04,-.02],[1,1,1],0,"metal"),add("tower-front",box(.3,.56,.018),[.48,-.04,.218],[1,1,1],1,"dark"));
   p.push(add("tower-glass-side",box(.012,.48,.35),[.658,-.04,-.02],[1,1,1],2,"glass"),add("power-button",sphere(.018,12,8),[.48,.2,.24],[1,1,1],2,"led-blue"));
   for(let i=0;i<5;i++)p.push(add("tower-vent",box(.2,.008,.01),[.48,-.12+i*.035,.235],[1,1,1],2,"metal"));
   p.push(add("keyboard",box(.38,.025,.13),[-.23,-.3,.28],[1,1,1],1,"dark"));
   for(let i=0;i<10;i++)p.push(add("keyboard-key",box(.026,.008,.018),[-.39+i*.035,-.28,.351],[1,1,1],2,"metal"));
   return p;
  },
  phone:()=> {
   const p=[];
   p.push(add("phone-body",box(.29,.59,.07),[0,0,0],[1,1,1],0,"dark"),add("display-glass",box(.255,.51,.012),[0,.005,.042],[1,1,1],1,"glass"));
   p.push(add("earpiece",box(.055,.006,.008),[0,.253,.052],[1,1,1],2,"rubber"),add("front-camera",sphere(.012,12,8),[.075,.25,.052],[1,1,1],2,"glass"),add("home-sensor",sphere(.012,12,8),[0,-.255,.052],[1,1,1],2,"metal"));
   p.push(add("volume-rocker",box(.014,.11,.022),[-.155,.12,0],[1,1,1],2,"metal"),add("power-key",box(.014,.075,.022),[.155,.16,0],[1,1,1],2,"metal"));
   return p;
  },
  access_point:()=> {
   const p=[],led=sphere(.013,12,8),vent=box(.012,.006,.065);
   p.push(add("ceiling-access-point",cylinder(.34,.1,40),[0,0,0],[1,1,1],0,"metal"),add("underside",cylinder(.28,.018,40),[0,-.06,0],[1,1,1],1,"dark"),add("radio-ring",torus(.22,.012,40),[0,.055,0],[1,1,1],1,"metal"),add("status-light",led,[0,-.068,.12],[1,1,1],2,"led-blue"));
   for(let i=0;i<16;i++){const a=i*Math.PI/8;p.push(add("radial-vent",vent,[Math.cos(a)*.19,.066,Math.sin(a)*.19],[1,1,1],2,"dark"));}
   return p;
  },
  printer:()=> {
   const p=[],button=sphere(.012,12,8),roller=cylinder(.018,.16,20);
   p.push(add("printer-base",box(.68,.28,.52),[0,-.05,0],[1,1,1],0,"metal"),add("top-cover",box(.66,.08,.48),[0,.13,-.01],[1,1,1],1,"dark"));
   p.push(add("paper-feeder",box(.38,.26,.025),[0,.29,-.16],[1,1,1],1,"metal"),add("output-tray",box(.44,.035,.23),[0,-.22,.29],[1,1,1],1,"dark"));
   p.push(add("control-panel",box(.2,.09,.012),[.19,.105,.245],[1,1,1],2,"glass"),add("control-led",button,[.27,.105,.26],[1,1,1],2,"led-green"));
   p.push(add("paper-sheet",box(.27,.34,.009),[0,.26,-.12],[1,1,1],2,"glass"),add("feed-roller",roller,[0,-.02,.25],[1,1,1],2,"dark"));
   return p;
  },
  camera:()=> {
   const p=[];
   p.push(add("camera-housing",box(.46,.29,.28),[0,.02,0],[1,1,1],0,"metal"),add("front-bezel",box(.31,.23,.028),[0,.02,.151],[1,1,1],1,"dark"));
   p.push(add("lens-ring",cylinder(.105,.055,32),[0,.02,.19],[1,1,1],1,"metal"),add("lens-glass",cylinder(.074,.012,32),[0,.02,.223],[1,1,1],2,"glass"),add("lens-highlight",sphere(.018,14,10),[.022,.045,.236],[1,1,1],2,"led-blue"));
   p.push(add("sunshade",cylinder(.135,.045,32),[0,.02,.265],[1,1,1],2,"dark"),add("mount-neck",cylinder(.035,.19,18),[0,-.2,-.01],[1,1,1],1,"metal"),add("mount-foot",box(.2,.035,.18),[0,-.31,-.01],[1,1,1],1,"dark"));
   return p;
  },
  device:()=>[add("generic-appliance",box(.48,.34,.4),[0,0,0],[1,1,1],0,"metal"),add("generic-front",box(.42,.23,.018),[0,-.02,.21],[1,1,1],1,"dark"),add("generic-status",sphere(.02,12,8),[.16,.06,.225],[1,1,1],2,"led-blue")],
  unknown:()=>[add("unidentified-device",new THREE.IcosahedronGeometry(.24,2),[0,0,0],[1,1,1],0,"metal")]
 };
 function createMetalTexture(){
  if(!documentRef||typeof documentRef.createElement!=="function")return null;
  const canvas=documentRef.createElement("canvas");canvas.width=2048;canvas.height=2048;
  const context=canvas.getContext("2d");if(!context)return null;
  const gradient=context.createLinearGradient(0,0,2048,2048);
  gradient.addColorStop(0,"#b5c5d1");gradient.addColorStop(.48,"#8798a7");gradient.addColorStop(1,"#c5d0d9");
  context.fillStyle=gradient;context.fillRect(0,0,2048,2048);
  for(let i=0;i<4096;i++){const x=(i*733)%2048,y=(i*947)%2048,alpha=.025+((i*17)%11)/240;context.fillStyle=i%2?"rgba(255,255,255,"+alpha+")":"rgba(8,20,32,"+alpha+")";context.fillRect(x,y,1+(i%4),2048);}
  for(let i=0;i<12000;i++){const x=(i*811)%2048,y=(i*1297)%2048;context.fillStyle=i%3?"rgba(255,255,255,.11)":"rgba(0,0,0,.12)";context.fillRect(x,y,1,1);}
  const texture=new THREE.CanvasTexture(canvas);
  texture.wrapS=THREE.RepeatWrapping;texture.wrapT=THREE.RepeatWrapping;
  texture.colorSpace=THREE.SRGBColorSpace;texture.generateMipmaps=true;
  texture.minFilter=THREE.LinearMipmapLinearFilter;texture.magFilter=THREE.LinearFilter;
  surfaces.add(texture);return texture;
 }
 const metalTexture=createMetalTexture();
 function get(type){
  const key=Object.prototype.hasOwnProperty.call(definitions,type)?type:"unknown";
  if(cache.has(key))return cache.get(key);
  const parts=definitions[key]();
  for(const part of parts)owned.add(part.geometry);
  const record=Object.freeze({type:key,parts:Object.freeze(parts.map(part=>Object.freeze(part)))});
  cache.set(key,record);return record;
 }
 function resolve(node,inferType){
  const attrs=node&&node.attributes&&typeof node.attributes==="object"?node.attributes:{};
  const explicit=String(attrs.device_type||attrs.deviceType||attrs.device_class||"").trim().toLowerCase().replace(/[\\s-]+/g,"_");
  const inferred=String(typeof inferType==="function"?inferType(node):"unknown").toLowerCase().replace(/[\\s-]+/g,"_");
  const recognized=Object.keys(definitions);
  const type=recognized.includes(explicit)?explicit:recognized.includes(inferred)?inferred:"unknown";
  const evidence=type==="unknown"?"unidentified":recognized.includes(explicit)?"explicit":"heuristic";
  return Object.freeze({type,evidence,model:get(type)});
 }
 function dispose(){for(const geometry of owned)geometry.dispose();owned.clear();for(const texture of surfaces)texture.dispose();surfaces.clear();cache.clear();}
 return Object.freeze({resolve,dispose,types:Object.freeze(Object.keys(definitions)),metalTexture,textureResolution:metalTexture?2048:0});
}