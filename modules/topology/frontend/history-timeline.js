// K27 historical timeline, record-to-record comparison and replay controls.
// All timestamps and changes are derived from imported snapshots and evidence only.
const HISTORY_EVENT_LIMIT=5000;
const HISTORY_RENDER_LIMIT=240;
const HISTORY_ENTITY_SCAN_LIMIT=30000;
let historyReplayTimer=null;
let historyReplayRunning=false;

function historyTimestamp(record){
 if(!record||typeof record!=="object")return{raw:null,time:null};
 const candidates=[record.observed_at,record.timestamp,record.created_at,record.updated_at,record.captured_at,record.generated_at,record.time,record.details?.observed_at,record.details?.timestamp];
 for(const value of candidates){
  if(value===undefined||value===null||value==="")continue;
  let time=NaN;
  if(typeof value==="number"&&Number.isFinite(value))time=value<100000000000?value*1000:value;
  else if(typeof value==="string")time=Date.parse(value);
  if(Number.isFinite(time))return{raw:String(value),time};
 }
 return{raw:null,time:null};
}
function historySnapshotTimestamp(item){
 const topology=item?.topology||{},metadata=topology.metadata||{};
 for(const value of [metadata.observed_at,metadata.captured_at,metadata.created_at,metadata.generated_at,metadata.timestamp,topology.observed_at,topology.captured_at,topology.created_at,topology.timestamp]){
  const parsed=historyTimestamp({timestamp:value});if(parsed.time!==null)return parsed;
 }
 return{raw:null,time:null};
}
function historyCanonical(value){
 if(value===null||typeof value!=="object")return JSON.stringify(value);
 if(Array.isArray(value))return"["+value.map(historyCanonical).join(",")+"]";
 return"{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+historyCanonical(value[key])).join(",")+"}";
}
function historyCompareSnapshots(beforeIndex,afterIndex){
 const before=historySnapshots[beforeIndex]?.topology,after=historySnapshots[afterIndex]?.topology;
 if(!before||!after||beforeIndex===afterIndex)return null;
 const compare=(left,right,fields)=>{const a=new Map((left||[]).map(item=>[item.id,item])),b=new Map((right||[]).map(item=>[item.id,item]));
  const added=[...b.keys()].filter(id=>!a.has(id)).sort(),removed=[...a.keys()].filter(id=>!b.has(id)).sort(),changed=[];
  for(const id of [...a.keys()].filter(id=>b.has(id)).sort()){
   const changes=fields.filter(field=>historyCanonical(a.get(id)?.[field])!==historyCanonical(b.get(id)?.[field]));
   if(changes.length)changed.push({id,fields:changes,before:a.get(id),after:b.get(id)});
  }
  return{added,removed,changed};
 };
 return{
  before,after,
  nodes:compare(before.nodes,after.nodes,["kind","label","classification","confidence","identity","attributes"]),
  edges:compare(before.edges,after.edges,["source","target","relationship","classification","confidence","attributes"])
 };
}
function historyElement(tag,className,text){
 const element=document.createElement(tag);if(className)element.className=className;if(text!==undefined)element.textContent=String(text);return element;
}
function historyEntityLabel(topology,id){
 const node=(topology?.nodes||[]).find(item=>item.id===id);
 const edge=(topology?.edges||[]).find(item=>item.id===id);
 return node?.label||edge?.relationship||id||"Unknown record";
}
function historyRenderComparison(){
 const baselineEl=$("historyBaseline"),currentEl=$("historyComparison"),root=$("historyComparisonResults");
 if(!baselineEl||!currentEl||!root)return;
 const beforeIndex=Number(baselineEl.value),afterIndex=Number(currentEl.value);
 root.replaceChildren();
 if(!Number.isInteger(beforeIndex)||!Number.isInteger(afterIndex)||beforeIndex===afterIndex){
  root.append(historyElement("p","muted","Choose two different snapshots to compare."));return;
 }
 const diff=historyCompareSnapshots(beforeIndex,afterIndex);
 if(!diff){root.append(historyElement("p","muted","The selected snapshots could not be compared."));return;}
 const summary=historyElement("div","history-compare-summary");
 const counts=[
  ["Assets added",diff.nodes.added.length],["Assets absent later",diff.nodes.removed.length],
  ["Assets changed",diff.nodes.changed.length],["Links added",diff.edges.added.length],
  ["Links absent later",diff.edges.removed.length],["Links changed",diff.edges.changed.length]
 ];
 for(const [label,count] of counts){const cell=historyElement("div","history-compare-metric");cell.append(historyElement("strong","",count.toLocaleString()),historyElement("span","",label));summary.append(cell);}
 root.append(summary);
 const section=(title,rows,kind)=>{
  const box=historyElement("section","history-compare-section"),heading=historyElement("h3","",title);
  box.append(heading);
  if(!rows.length){box.append(historyElement("p","muted","No changes recorded."));root.append(box);return;}
  const list=historyElement("div","history-change-list");
  for(const row of rows.slice(0,100)){
   const id=typeof row==="string"?row:row.id;
   const label=historyEntityLabel(kind==="asset"?diff.after:diff.after,id);
   const details=typeof row==="string"?"Stable identifier":row.fields?.join(", ")||"Record changed";
   const item=historyElement("article","history-change");
   item.append(historyElement("strong","",label),historyElement("small","",id),historyElement("p","",details));
   if(kind==="asset"&&diff.after.nodes.some(node=>node.id===id)){
    const inspect=historyElement("button","history-inspect","Load and inspect");inspect.type="button";
    inspect.addEventListener("click",()=>{stopHistoryReplay();activateSnapshot(afterIndex);const node=nodeById.get(id);if(node)select(node);else showTab("details");});
    item.append(inspect);
   }
   list.append(item);
  }
  box.append(list);
  if(rows.length>100)box.append(historyElement("p","muted",(rows.length-100)+" additional records not rendered."));
  root.append(box);
 };
 section("Added assets",diff.nodes.added,"asset");
 section("Assets absent from the later snapshot",diff.nodes.removed,"asset");
 section("Changed assets",diff.nodes.changed,"asset");
 section("Added relationships",diff.edges.added,"relationship");
 section("Relationships absent from the later snapshot",diff.edges.removed,"relationship");
 section("Changed relationships",diff.edges.changed,"relationship");
 root.append(historyElement("p","muted","“Absent later” means the record is not present in the selected newer snapshot. It does not prove deletion, outage, or loss of reachability. Comparisons use stable record IDs and supplied fields; evidence-only changes are not counted as asset or relationship changes."));
}
function historyBuildEvents(){
 const events=[];let truncated=false,scanned=0;
 const inspect=()=>{scanned++;if(scanned>HISTORY_ENTITY_SCAN_LIMIT){truncated=true;return false;}return true;};
 const add=event=>{if(events.length>=HISTORY_EVENT_LIMIT){truncated=true;return false;}events.push({...event,sequence:events.length});return true;};
 for(let index=0;index<historySnapshots.length;index++){
  const item=historySnapshots[index],topology=item.topology||{},stamp=historySnapshotTimestamp(item);
  add({kind:"snapshot",title:"Snapshot · "+String(topology.snapshot_id||"unnamed"),description:(topology.nodes||[]).length+" entities · "+(topology.edges||[]).length+" relationships",raw:stamp.raw,time:stamp.time,index});
  const collect=(records,subject,kind)=>{
   for(const record of Array.isArray(records)?records:[]){
    const when=historyTimestamp(record);
    if(!add({kind,title:subject+" · "+String(record.method||record.source||"Evidence observation"),description:String(record.source||"Source not supplied")+(record.details&&Object.keys(record.details).length?" · "+JSON.stringify(record.details):""),raw:when.raw,time:when.time,index}))return;
   }
  };
  for(const node of topology.nodes||[]){if(!inspect())break;collect(node.evidence,node.label||node.id,"asset evidence");if(truncated)break;}
  if(!truncated)for(const edge of topology.edges||[]){if(!inspect())break;collect(edge.evidence,edge.relationship||edge.id,"relationship evidence");if(truncated)break;}
  if(!truncated){
   const diff=item.diff||(index===activeSnapshotIndex?history:null)||{};
   for(const [key,label] of [["added_nodes","Asset added"],["removed_nodes","Asset absent"],["changed_nodes","Asset changed"],["added_edges","Relationship added"],["removed_edges","Relationship absent"]]){
    for(const row of Array.isArray(diff[key])?diff[key]:[]){
     if(!inspect())break;
     const id=typeof row==="string"?row:row.id||row.label||row.relationship||"Change record";
     add({kind:"change",title:label+" · "+String(id),description:typeof row==="string"?"Change recorded in supplied snapshot diff":JSON.stringify(row.changes||row.details||row),raw:stamp.raw,time:stamp.time,index});
     if(truncated)break;
    }
    if(truncated)break;
   }
  }
  if(truncated)break;
 }
 events.sort((a,b)=>{
  if(a.time===null&&b.time!==null)return 1;if(a.time!==null&&b.time===null)return-1;
  if(a.time!==null&&b.time!==null&&a.time!==b.time)return a.time-b.time;
  return a.sequence-b.sequence;
 });
 return{events,truncated};
}
function stopHistoryReplay(message){
 if(historyReplayTimer!==null){window.clearInterval(historyReplayTimer);historyReplayTimer=null;}
 historyReplayRunning=false;
 const status=$("historyReplayStatus"),button=$("historyReplay");
 if(button)button.textContent="Replay from oldest";
 if(status)status.textContent=message||"Replay paused.";
}
function historyReplayStep(){
 if(!historyReplayRunning)return;
 const next=activeSnapshotIndex+1;
 if(next>=historySnapshots.length){stopHistoryReplay("Replay complete.");return;}
 activateSnapshot(next);
 const status=$("historyReplayStatus");if(status)status.textContent="Replaying snapshot "+(next+1)+" of "+historySnapshots.length+".";
}
function startHistoryReplay(){
 if(historyReplayRunning){stopHistoryReplay();return;}
 if(historySnapshots.length<2){const status=$("historyReplayStatus");if(status)status.textContent="At least two snapshots are required for replay.";return;}
 stopHistoryReplay();
 if(activeSnapshotIndex>=historySnapshots.length-1)activateSnapshot(0);
 historyReplayRunning=true;
 const button=$("historyReplay"),status=$("historyReplayStatus");
 if(button)button.textContent="Pause replay";
 if(status)status.textContent="Replaying snapshot "+(activeSnapshotIndex+1)+" of "+historySnapshots.length+".";
 historyReplayTimer=window.setInterval(historyReplayStep,1400);
}
function renderHistoricalTimeline(){
 const pane=$("historyPane");if(!pane)return;
 pane.replaceChildren();
 const heading=historyElement("div","eyebrow","K27 · Historical evidence");
 pane.append(heading,historyElement("div","panel-title","Historical timeline"));
 const intro=historyElement("p","muted",historySnapshots.length+" snapshots loaded · replay follows supplied archive order. Event timestamps are shown only when present in snapshot metadata or evidence.");
 pane.append(intro);
 if(!historySnapshots.length){pane.append(historyElement("div","empty-state","No archived snapshots were supplied. Use the topology 3d command with --history-dir to load a local snapshot archive."));return;}
 const toolbar=historyElement("div","toolbar-row history-replay-controls");
 const previous=historyElement("button","","Previous snapshot");previous.type="button";previous.id="snapshotPrevious";
 const next=historyElement("button","","Next snapshot");next.type="button";next.id="snapshotNext";
 const replay=historyElement("button","",historyReplayRunning?"Pause replay":"Replay from oldest");replay.type="button";replay.id="historyReplay";
 const position=historyElement("span","muted",(activeSnapshotIndex+1)+" / "+historySnapshots.length);position.id="snapshotPosition";
 toolbar.append(previous,next,replay,position);pane.append(toolbar);
 let pendingSnapshotIndex=activeSnapshotIndex;
 const progress=document.createElement("input");progress.type="range";progress.min="0";progress.max=String(historySnapshots.length-1);progress.value=String(activeSnapshotIndex);progress.id="snapshotSlider";progress.setAttribute("aria-label","Historical snapshot timeline");progress.className="history-slider";pane.append(progress);
 const current=historySnapshots[activeSnapshotIndex],stamp=historySnapshotTimestamp(current);
 const currentCard=historyElement("div","history-current-snapshot");currentCard.id="snapshotTimelineLabel";
 currentCard.append(historyElement("strong","",String(current.topology.snapshot_id)),historyElement("span",activeSnapshotIndex===historySnapshots.length-1?"pill current":"pill historical",stamp.raw||"Timestamp not supplied"),historyElement("p","",(current.topology.nodes||[]).length+" entities · "+(current.topology.edges||[]).length+" relationships"));
 const load=historyElement("button","","Load selected snapshot");load.type="button";load.id="historyLoadSnapshot";currentCard.append(load);pane.append(currentCard);
 const replayStatus=historyElement("p","history-status",historyReplayRunning?"Replaying snapshot "+(activeSnapshotIndex+1)+" of "+historySnapshots.length+".":"Replay is idle.");replayStatus.id="historyReplayStatus";replayStatus.setAttribute("role","status");replayStatus.setAttribute("aria-live","polite");pane.append(replayStatus);
 const compare=historyElement("section","section history-comparison");compare.append(historyElement("h3","","Snapshot comparison"));
 const selects=historyElement("div","history-compare-selects");
 const baselineLabel=historyElement("label","history-select-label","Baseline snapshot");
 const baseline=document.createElement("select");baseline.id="historyBaseline";
 const laterLabel=historyElement("label","history-select-label","Compare with");
 const later=document.createElement("select");later.id="historyComparison";
 historySnapshots.forEach((item,index)=>{
  const label=(index+1)+". "+String(item.topology.snapshot_id);
  baseline.add(new Option(label,String(index)));later.add(new Option(label,String(index)));
 });
 const defaultLater=activeSnapshotIndex,defaultBefore=Math.max(0,defaultLater-1);
 baseline.value=String(defaultBefore);later.value=String(defaultLater);
 baselineLabel.append(baseline);laterLabel.append(later);selects.append(baselineLabel,laterLabel);compare.append(selects);
 const results=historyElement("div","history-comparison-results");results.id="historyComparisonResults";compare.append(results);pane.append(compare);
 const eventSection=historyElement("section","section history-event-section");
 eventSection.append(historyElement("h3","","Evidence and change events"));
 const built=historyBuildEvents(),events=built.events;
 const dated=events.filter(event=>event.time!==null).length,undated=events.length-dated;
 eventSection.append(historyElement("p","muted",events.length+" events · "+dated+" timestamped · "+undated+" without timestamps"+(built.truncated?" · indexing reached a safety bound ("+HISTORY_EVENT_LIMIT+" events / "+HISTORY_ENTITY_SCAN_LIMIT+" source records)":"")));
 const list=historyElement("ol","history-event-list");list.id="history-event-list";
 if(!events.length)list.append(historyElement("li","muted","No snapshot or evidence events were supplied."));
 for(const event of events.slice(0,HISTORY_RENDER_LIMIT)){
  const row=historyElement("li","history-event "+event.kind),meta=historyElement("div","history-event-meta");
  meta.append(historyElement("span","history-event-kind",event.kind),historyElement("time","",event.raw||"Timestamp not supplied"));
  row.append(meta,historyElement("strong","",event.title),historyElement("p","",event.description||"No additional detail supplied."),historyElement("small","","Snapshot "+(event.index+1)+" · "+String(historySnapshots[event.index]?.topology?.snapshot_id||"unknown")));
  list.append(row);
 }
 if(events.length>HISTORY_RENDER_LIMIT)eventSection.append(historyElement("p","muted",(events.length-HISTORY_RENDER_LIMIT)+" additional events retained in the bounded index but not rendered."));
 eventSection.append(list);pane.append(eventSection);
 const limitation=historyElement("p","muted","Historical records are read-only. Missing timestamps are not inferred from snapshot IDs or archive order. “Removed”/“absent” means not observed in the later snapshot, not proof of deletion or outage.");
 pane.append(limitation);
 previous.disabled=activeSnapshotIndex<=0;next.disabled=activeSnapshotIndex>=historySnapshots.length-1;
 previous.addEventListener("click",()=>{stopHistoryReplay();activateSnapshot(Math.max(0,activeSnapshotIndex-1));});
 next.addEventListener("click",()=>{stopHistoryReplay();activateSnapshot(Math.min(historySnapshots.length-1,activeSnapshotIndex+1));});
 replay.addEventListener("click",startHistoryReplay);
 progress.addEventListener("input",()=>{pendingSnapshotIndex=Number(progress.value);position.textContent=(pendingSnapshotIndex+1)+" / "+historySnapshots.length;});
 progress.addEventListener("change",()=>{stopHistoryReplay();activateSnapshot(Number(progress.value));});
 load.addEventListener("click",()=>{stopHistoryReplay();activateSnapshot(pendingSnapshotIndex);});
 baseline.addEventListener("change",historyRenderComparison);
 later.addEventListener("change",historyRenderComparison);
 historyRenderComparison();
}
function renderHistory(){renderHistoricalTimeline();}
lifecycle.defer(()=>stopHistoryReplay("Workbench disposed."));
