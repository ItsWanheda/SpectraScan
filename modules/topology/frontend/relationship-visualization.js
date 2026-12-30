// K20 relationship semantics: classify only from supplied relationship labels/attributes.
const RELATIONSHIP_STYLES=Object.freeze({
 physical:Object.freeze({color:0x62d8ef,opacity:.78}),
 logical:Object.freeze({color:0x6c9cff,opacity:.72}),
 routing:Object.freeze({color:0xb99aff,opacity:.78}),
 service:Object.freeze({color:0x64d6a0,opacity:.78}),
 dependency:Object.freeze({color:0xf2bd66,opacity:.78}),
 other:Object.freeze({color:0x91a1b5,opacity:.58})
});
function relationshipCategory(edge){
 const value=String(edge&&edge.relationship||"").toLowerCase().replace(/[\s-]+/g,"_");
 const attrs=edge&&edge.attributes&&typeof edge.attributes==="object"?edge.attributes:{};
 const declared=String(attrs.relationship_type||attrs.category||"").toLowerCase().replace(/[\s-]+/g,"_");
 const key=declared||value;
 if(/physical|cable|ethernet_link|wireless_link|connected_to|connects_to/.test(key))return "physical";
 if(/route|routes_to|next_hop|gateway_path|forward/.test(key))return "routing";
 if(/service|exposes|listens|hosted_on|runs_on|provides/.test(key))return "service";
 if(/depend|requires|prerequisite|calls|invokes/.test(key))return "dependency";
 if(/logical|communicat|reachable|flow|session|peer|member_of|contains|belongs/.test(key))return "logical";
 return "other";
}
function relationshipIsDirected(edge){
 const attrs=edge&&edge.attributes&&typeof edge.attributes==="object"?edge.attributes:{};
 const direction=String(attrs.directionality||attrs.direction||"").toLowerCase();
 return attrs.directed===true||direction==="directed"||direction==="source_to_target"||direction==="outbound";
}
function relationshipOpacity(edge,category){
 const style=RELATIONSHIP_STYLES[category]||RELATIONSHIP_STYLES.other;
 const confidence=edge&&edge.confidence;
 const base=edge&&edge.classification==="inferred"?.42:style.opacity;
 return typeof confidence==="number"&&Number.isFinite(confidence)&&confidence>=0&&confidence<=1
  ?Math.max(.16,Math.min(.95,base*(.45+.55*confidence))):base;
}
function relationshipSegments(a,b,dashed){
 if(!dashed)return [a.x,a.y,a.z,b.x,b.y,b.z];
 const result=[],parts=8;
 for(let index=0;index<parts;index+=2){
  const start=index/parts,end=Math.min(1,(index+1)/parts);
  result.push(a.x+(b.x-a.x)*start,a.y+(b.y-a.y)*start,a.z+(b.z-a.z)*start,
   a.x+(b.x-a.x)*end,a.y+(b.y-a.y)*end,a.z+(b.z-a.z)*end);
 }
 return result;
}