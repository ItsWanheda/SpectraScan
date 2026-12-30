// Required shell validation, nullable lookup and canonical HTML escaping.
function createDOMAdapter(doc){
 const get=id=>doc.getElementById(id);
 function assertRequired(ids){const missing=ids.filter(id=>!get(id));if(missing.length)throw new Error("Missing workbench shell elements: "+missing.join(", "));}
 function escapeHTML(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
 return Object.freeze({get,assertRequired,escapeHTML});
}
