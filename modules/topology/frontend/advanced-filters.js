// Evidence-aware, local advanced filtering. Presets never leave this offline workbench.
const ADVANCED_FILTER_FIELDS=Object.freeze({
 asset:["hostname","ip","os","type","classification","status"],
 service:["port","protocol","name","state","exposure"],
 finding:["severity","type","confidence","evidence_status"],
 relationship:["type","direction","classification"]
});
const ADVANCED_FILTER_STORAGE="spectrascan.advanced-filters.v1";
let advancedFilterConditions=[],advancedFilterLogic="and",advancedFilterPresets=[],advancedFilterRevision=0;
function filterCategory(field){return String(field||"").split(".")[0];}
function filterValue(category,field,item){
 const key=String(field||"").split(".")[1]||"",a=item?.attributes||{},evidence=Array.isArray(item?.evidence)?item.evidence:[];
 if(category==="asset"){
  const values={hostname:item?.hostname??a.hostname??a.host_name,ip:item?.identity??a.ip??a.address??(Array.isArray(a.addresses)?a.addresses.join(" "):undefined),os:item?.os??a.os??a.os_name??a.operating_system??a.operatingSystem??a.platform,type:item?.device_type??a.device_type??a.device_class??item?.kind,classification:item?.classification,status:item?.status??a.status??a.state};
  return values[key];
 }
 if(category==="service"){
  const values={port:item?.port,protocol:item?.transport??item?.protocol,name:item?.service??item?.name,state:item?.state,exposure:item?.exposure??item?.exposure_status??item?.state};
  return values[key];
 }
 if(category==="finding"){
  const values={severity:item?.severity,type:item?.finding_type??item?.type??item?.category,confidence:item?.confidence==null?undefined:(Number(item.confidence)<=1?Number(item.confidence)*100:Number(item.confidence)),evidence_status:Array.isArray(item?.evidence)?(evidence.length?"with_evidence":"without_evidence"):undefined};
  return values[key];
 }
 if(category==="relationship"){
  const values={type:item?.relationship,direction:item?.direction,classification:item?.classification};
  return values[key];
 }
 return undefined;
}
function evaluateAdvancedCondition(condition,category,item){
 if(filterCategory(condition.field)!==category)return null;
 const actual=filterValue(category,condition.field,item),operator=condition.operator,expected=String(condition.value??"").trim().toLowerCase();
 if(operator==="exists")return actual!==undefined&&actual!==null&&String(actual)!=="";
 if(operator==="missing")return actual===undefined||actual===null||String(actual)==="";
 if(actual===undefined||actual===null)return false;
 const left=String(actual).toLowerCase();
 if(operator==="contains")return left.includes(expected);
 if(operator==="not_contains")return !left.includes(expected);
 if(operator==="is")return left===expected;
 if(operator==="is_not")return left!==expected;
 const a=Number(actual),b=Number(condition.value);
 if(!Number.isFinite(a)||!Number.isFinite(b))return false;
 if(operator==="equals")return a===b;
 if(operator==="greater")return a>b;
 if(operator==="less")return a<b;
 return false;
}
function advancedMatches(category,item){
 const applicable=advancedFilterConditions.filter(condition=>filterCategory(condition.field)===category);
 if(!applicable.length)return true;
 const results=applicable.map(condition=>evaluateAdvancedCondition(condition,category,item));
 return advancedFilterLogic==="or"?results.some(Boolean):results.every(Boolean);
}
function hasAdvancedAssetScope(){return advancedFilterConditions.some(condition=>filterCategory(condition.field)==="asset");}
function advancedRelationshipMatches(edge){
 if(!advancedMatches("relationship",edge))return false;
 if(!hasAdvancedAssetScope())return true;
 const source=nodeById.get(edge.source),target=nodeById.get(edge.target);
 return !!source&&!!target&&advancedMatches("asset",source)&&advancedMatches("asset",target);
}
function advancedServiceMatches(service){
 if(!advancedMatches("service",service))return false;
 if(!hasAdvancedAssetScope())return true;
 const address=String(service.address||service.target||service.host||"");
 const node=nodes.find(item=>[item.identity,item.attributes?.address,item.attributes?.ip,...(Array.isArray(item.attributes?.addresses)?item.attributes.addresses:[])].some(value=>value&&String(value)===address));
 return !!node&&advancedMatches("asset",node);
}
function advancedFindingMatches(finding){
 if(!advancedMatches("finding",finding))return false;
 if(!hasAdvancedAssetScope())return true;
 return (Array.isArray(finding.entities)?finding.entities:[]).some(id=>{const node=nodeById.get(id);return !!node&&advancedMatches("asset",node);});
}
function advancedFilterCounts(){
 const filtered={assets:nodes.filter(item=>advancedMatches("asset",item)).length,relationships:edges.filter(advancedRelationshipMatches).length,services:services.filter(advancedServiceMatches).length,findings:findings.filter(advancedFindingMatches).length};
 return {filtered,total:{assets:nodes.length,relationships:edges.length,services:services.length,findings:findings.length}};
}
function persistAdvancedPresets(){
 try{localStorage.setItem(ADVANCED_FILTER_STORAGE,JSON.stringify(advancedFilterPresets.slice(0,50)));return true;}catch(_error){return false;}
}
function loadAdvancedPresets(){
 try{const parsed=JSON.parse(localStorage.getItem(ADVANCED_FILTER_STORAGE)||"[]");if(Array.isArray(parsed))advancedFilterPresets=parsed.filter(item=>item&&typeof item.id==="string"&&typeof item.name==="string"&&Array.isArray(item.conditions)&&item.conditions.length>0&&item.conditions.length<=20&&["and","or"].includes(item.logic)&&item.conditions.every(condition=>condition&&Object.prototype.hasOwnProperty.call(ADVANCED_FILTER_FIELDS,filterCategory(condition.field))&&ADVANCED_FILTER_FIELDS[filterCategory(condition.field)].includes(String(condition.field).split(".")[1])&&["contains","not_contains","is","is_not","equals","greater","less","exists","missing"].includes(condition.operator)&&typeof condition.value==="string")).slice(0,50);}catch(_error){advancedFilterPresets=[];}
}
function renderAdvancedFilters(){
 const chips=$("advancedFilterChips"),summary=$("advancedFilterSummary"),preset=$("advancedPresetSelect");
 if(!chips||!summary||!preset)return;
 chips.replaceChildren();
 advancedFilterConditions.forEach((condition,index)=>{
  const chip=document.createElement("span");chip.className="advanced-filter-chip";
  const label=document.createElement("span");label.textContent=condition.field+" "+condition.operator.replaceAll("_"," ") +(condition.value?" "+condition.value:"");
  const remove=document.createElement("button");remove.type="button";remove.textContent="×";remove.setAttribute("aria-label","Remove filter "+(index+1));remove.addEventListener("click",()=>{advancedFilterConditions.splice(index,1);applyAdvancedFilters();});
  chip.append(label,remove);chips.append(chip);
 });
 const counts=advancedFilterCounts();
 const describe=(label,matching,total)=>label+" "+matching+" matching / "+(total-matching)+" excluded / "+total+" total";
 summary.textContent=advancedFilterConditions.length+" conditions · "+advancedFilterLogic.toUpperCase()+" · "+[describe("Assets",counts.filtered.assets,counts.total.assets),describe("Relationships",counts.filtered.relationships,counts.total.relationships),describe("Services",counts.filtered.services,counts.total.services),describe("Findings",counts.filtered.findings,counts.total.findings)].join(" · ");
 const current=preset.value;preset.replaceChildren(new Option("Saved presets",""));
 for(const item of advancedFilterPresets)preset.add(new Option(item.name,item.id));
 if(advancedFilterPresets.some(item=>item.id===current))preset.value=current;
}
function applyAdvancedFilters(){
 advancedFilterRevision++;
 renderAdvancedFilters();
 renderInventory();renderFindings();renderTraffic();renderDashboard();renderAttackSurface();renderAttackPaths();draw();drawMinimap();
 if(typeof renderOverview==="function")renderOverview();
}
function initAdvancedFilters(){
 const field=$("advancedFilterField"),operator=$("advancedFilterOperator"),value=$("advancedFilterValue"),logic=$("advancedFilterLogic"),preset=$("advancedPresetSelect");
 if(!field||!operator||!value||!logic||!preset)return;
 loadAdvancedPresets();
 $("advancedFilterAdd").addEventListener("click",()=>{
  if(advancedFilterConditions.length>=20){$("advancedFilterStatus").textContent="Maximum 20 active conditions.";return;}
  const condition={field:field.value,operator:operator.value,value:value.value.trim()};
  if(!["exists","missing"].includes(condition.operator)&&!condition.value){$("advancedFilterStatus").textContent="Enter a value for this condition.";value.focus();return;}
  advancedFilterConditions.push(condition);$("advancedFilterStatus").textContent="Condition added.";applyAdvancedFilters();
 });
 logic.addEventListener("change",()=>{advancedFilterLogic=logic.value==="or"?"or":"and";applyAdvancedFilters();});
 $("advancedFilterClear").addEventListener("click",()=>{advancedFilterConditions=[];advancedFilterLogic="and";logic.value="and";$("advancedFilterStatus").textContent="All advanced conditions cleared.";applyAdvancedFilters();});
 $("advancedPresetSave").addEventListener("click",()=>{
  if(!advancedFilterConditions.length){$("advancedFilterStatus").textContent="Add at least one condition before saving a preset.";return;}
  const name=window.prompt("Name this investigation filter preset:");if(!name||!name.trim())return;
  if(advancedFilterPresets.length>=50){$("advancedFilterStatus").textContent="Preset limit reached (50). Delete a preset first.";return;}
  const id="preset-"+Date.now().toString(36)+"-"+Math.random().toString(36).slice(2,8);
  advancedFilterPresets.push({id,name:name.trim().slice(0,64),logic:advancedFilterLogic,conditions:advancedFilterConditions.map(item=>({...item}))});
  const persisted=persistAdvancedPresets();preset.value=id;renderAdvancedFilters();$("advancedFilterStatus").textContent=persisted?"Preset saved locally in this browser.":"Preset saved for this session only; browser storage is unavailable.";
 });
 $("advancedPresetApply").addEventListener("click",()=>{
  const item=advancedFilterPresets.find(entry=>entry.id===preset.value);if(!item)return;
  advancedFilterConditions=item.conditions.map(condition=>({...condition}));advancedFilterLogic=item.logic;logic.value=advancedFilterLogic;$("advancedFilterStatus").textContent="Preset applied.";applyAdvancedFilters();
 });
 $("advancedPresetRename").addEventListener("click",()=>{
  const item=advancedFilterPresets.find(entry=>entry.id===preset.value);if(!item)return;
  const name=window.prompt("Rename investigation filter preset:",item.name);if(!name||!name.trim())return;
  item.name=name.trim().slice(0,64);persistAdvancedPresets();renderAdvancedFilters();preset.value=item.id;$("advancedFilterStatus").textContent="Preset renamed.";
 });
 $("advancedPresetDelete").addEventListener("click",()=>{
  const index=advancedFilterPresets.findIndex(entry=>entry.id===preset.value);if(index<0)return;
  advancedFilterPresets.splice(index,1);persistAdvancedPresets();renderAdvancedFilters();$("advancedFilterStatus").textContent="Preset deleted from this browser.";
 });
 renderAdvancedFilters();
}
