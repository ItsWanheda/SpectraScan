// K28 — a temporal digital twin built exclusively from normalized snapshot tracks.
const DIGITAL_TWIN_RENDER_LIMIT=160;
let digitalTwinSelectedKey=null;
let digitalTwinSearch="";
let digitalTwinCategory="all";
let digitalTwinClassification="all";

function digitalTwinSnapshotRecord(index){
 return temporalTwin.snapshots.find(item=>item.snapshot_index===index)||null;
}
function digitalTwinTrackRows(index){
 const rows=[];
 for(const track of temporalTwin.entities||[]){
  const observation=track.observations.find(item=>item.snapshot_index===index);
  const record=observation?.record||track.observations[track.observations.length-1]?.record||{};
  const prior=[...track.observations].reverse().find(item=>item.snapshot_index<index);
  const next=track.observations.find(item=>item.snapshot_index>index);
  const status=observation?(track.first_seen_index===index?"First recorded":"Present in this snapshot"):
   track.first_seen_index>index?"Not yet observed":"Not present in this snapshot";
  rows.push({key:"entity:"+track.id,track,category:"entity",id:track.id,label:record.label||track.id,kind:record.kind||"unknown",classification:record.classification||"unclassified",observation,status,prior,next});
 }
 for(const track of temporalTwin.relationships||[]){
  const observation=track.observations.find(item=>item.snapshot_index===index);
  const record=observation?.record||track.observations[track.observations.length-1]?.record||{};
  const prior=[...track.observations].reverse().find(item=>item.snapshot_index<index);
  const next=track.observations.find(item=>item.snapshot_index>index);
  const status=observation?(track.first_seen_index===index?"First recorded":"Present in this snapshot"):
   track.first_seen_index>index?"Not yet observed":"Not present in this snapshot";
  rows.push({key:"relationship:"+track.id,track,category:"relationship",id:track.id,label:record.relationship||track.id,kind:"relationship",classification:record.classification||"unclassified",observation,status,prior,next,record});
 }
 const query=digitalTwinSearch.trim().toLowerCase();
 return rows.filter(row=>(digitalTwinCategory==="all"||row.category===digitalTwinCategory)&&
  (digitalTwinClassification==="all"||row.classification===digitalTwinClassification)&&
  (!query||[row.label,row.id,row.kind,row.classification,row.status].join(" ").toLowerCase().includes(query)));
}
function digitalTwinSnapshotTime(snapshot){
 return snapshot?.observed_at||"Timestamp not supplied";
}
function digitalTwinLoadSnapshot(index){
 if(!Number.isInteger(index)||index<0||index>=historySnapshots.length)return;
 if(typeof stopHistoryReplay==="function")stopHistoryReplay("Digital twin selected a snapshot.");
 activateSnapshot(index);
 showTab("digital-twin");
}
function digitalTwinElement(tag,className,value){
 const node=document.createElement(tag);if(className)node.className=className;if(value!==undefined)node.textContent=String(value);return node;
}
function digitalTwinMetrics(snapshot,index){
 const previous=index>0?temporalTwin.snapshots.find(item=>item.snapshot_index===index-1):null;
 const delta=previous?historyCompareSnapshots(index-1,index):null;
 return[
  ["Entities",snapshot.entity_count,"Observed in selected snapshot"],
  ["Relationships",snapshot.relationship_count,"Observed in selected snapshot"],
  ["Evidence records",snapshot.evidence_count,"Attached evidence records"],
  ["Entity tracks",temporalTwin.summary.entity_track_count,"Stable IDs across archive"],
  ["Added vs prior",delta?delta.nodes.added.length:0,"Present in this frame, absent from the previous frame"],
  ["Changed records",delta?delta.nodes.changed.length+delta.edges.changed.length:0,"Material supplied fields changed"]
 ];
}
function digitalTwinRenderSelection(rows,index){
 const root=$("digitalTwinSelection");if(!root)return;root.replaceChildren();
 const row=rows.find(item=>item.key===digitalTwinSelectedKey);
 if(!row){root.append(digitalTwinElement("p","muted","Select an entity or relationship to inspect its temporal versions and provenance."));return;}
 const heading=digitalTwinElement("div","digital-twin-selected-head");
 heading.append(digitalTwinElement("div","eyebrow",row.category==="entity"?"Entity track":"Relationship track"),
  digitalTwinElement("h2","",row.label),
  digitalTwinElement("p","muted",row.kind+" · "+row.classification+" · "+row.id));
 root.append(heading);
 const timeline=digitalTwinElement("ol","digital-twin-track");
 for(const observation of row.track.observations){
  const snapshot=temporalTwin.snapshots.find(item=>item.snapshot_index===observation.snapshot_index);
  const item=digitalTwinElement("li","digital-twin-version");
  const time=digitalTwinElement("time","",digitalTwinSnapshotTime(snapshot));
  item.append(digitalTwinElement("strong","",String(snapshot?.snapshot_id||observation.snapshot_id)),
   time,digitalTwinElement("span","digital-twin-classification",observation.record.classification||"unclassified"));
  if(observation.changed_fields.length)item.append(digitalTwinElement("p","", "Changed fields: "+observation.changed_fields.join(", ")));
  if(row.category==="entity"){
   item.append(digitalTwinElement("p","", "Type: "+String(observation.record.kind||"unknown")+" · Label: "+String(observation.record.label||"unknown")));
  }else{
   item.append(digitalTwinElement("p","",String(observation.record.source||"unknown")+" → "+String(observation.record.target||"unknown")+" · "+String(observation.record.relationship||"relationship")));
  }
  const evidence=observation.evidence||[];
  if(evidence.length){
   const list=digitalTwinElement("div","digital-twin-provenance");
   for(const ev of evidence.slice(0,8)){
    list.append(digitalTwinElement("article","digital-twin-evidence",
     String(ev.source||"Source not supplied")+" · "+String(ev.method||"Method not supplied")+" · "+String(ev.observed_at||ev.timestamp||"Timestamp not supplied")));
   }
   if(evidence.length>8)list.append(digitalTwinElement("p","muted",(evidence.length-8)+" additional evidence records."));
   item.append(list);
  }else item.append(digitalTwinElement("p","muted","No evidence records attached to this version."));
  timeline.append(item);
 }
 root.append(timeline);
 const observation=row.track.observations.find(item=>item.snapshot_index===index);
 if(observation){
  const inspect=digitalTwinElement("button","digital-twin-inspect","Inspect this version in topology");inspect.type="button";
  inspect.addEventListener("click",()=>{
   digitalTwinLoadSnapshot(index);
   if(row.category==="entity"){
    const node=nodeById.get(row.id);if(node)select(node);
   }else{
    const edge=edges.find(item=>item.id===row.id);if(edge)select({...edge,type:"edge"});
   }
   showTab("details");
  });
  root.append(inspect);
 }else{
  const temporalSpan="Track observations span "+String(row.track.first_seen_snapshot_id)+" through "+String(row.track.last_seen_snapshot_id)+". ";
  root.append(digitalTwinElement("p","muted",row.status+" · "+temporalSpan+"Absence is not a deletion or availability verdict."));
 }
}
function renderDigitalTwin(){
 const pane=$("digitalTwinPane");if(!pane||pane.hidden)return;
 pane.replaceChildren();
 const snapshots=temporalTwin.snapshots||[];
 const header=digitalTwinElement("header","digital-twin-head");
 const title=digitalTwinElement("div","");
 title.append(digitalTwinElement("div","eyebrow","K28 · Time-aware network model"),
  digitalTwinElement("h1","dashboard-title","Network Digital Twin"),
  digitalTwinElement("p","dashboard-subtitle","Stable-identity network state across supplied snapshots, with source evidence and explicit temporal limits."));
 header.append(title);
 const actions=digitalTwinElement("div","dashboard-actions");
 const topology=digitalTwinElement("button","","Open selected topology");topology.type="button";
 topology.addEventListener("click",()=>{showTab("details");});
 actions.append(topology);header.append(actions);pane.append(header);
 if(!snapshots.length){pane.append(digitalTwinElement("div","empty-state","No normalized temporal snapshots are available."));return;}
 const index=Math.max(0,Math.min(activeSnapshotIndex,snapshots.length-1));
 const snapshot=digitalTwinSnapshotRecord(index)||snapshots[index];
 const controls=digitalTwinElement("section","digital-twin-controls");
 const selectorLabel=digitalTwinElement("label","digital-twin-field","Model timepoint");
 const selector=document.createElement("select");selector.id="digitalTwinSnapshotSelect";
 for(const item of snapshots){
  const option=new Option((item.snapshot_index+1)+". "+item.snapshot_id+" · "+digitalTwinSnapshotTime(item),String(item.snapshot_index));
  selector.add(option);
 }
 selector.value=String(index);selectorLabel.append(selector);
 const current=digitalTwinElement("div","digital-twin-time-state");
 current.append(digitalTwinElement("strong","",snapshot.snapshot_id),
  digitalTwinElement("span","",digitalTwinSnapshotTime(snapshot)),
  digitalTwinElement("small","", "Frame "+(index+1)+" of "+snapshots.length+" · archive sequence"));
 const slider=document.createElement("input");slider.type="range";slider.id="digitalTwinTimeSlider";slider.min="0";slider.max=String(snapshots.length-1);slider.value=String(index);slider.setAttribute("aria-label","Digital twin timepoint");
 const buttons=digitalTwinElement("div","digital-twin-time-actions");
 const previous=digitalTwinElement("button","","Previous frame");previous.type="button";previous.disabled=index===0;
 const next=digitalTwinElement("button","","Next frame");next.type="button";next.disabled=index===snapshots.length-1;
 const load=digitalTwinElement("button","primary","Load timepoint");load.type="button";
 buttons.append(previous,next,load);
 controls.append(selectorLabel,current,slider,buttons);pane.append(controls);
 const metrics=digitalTwinElement("section","digital-twin-metrics");
 for(const [label,value,detail] of digitalTwinMetrics(snapshot,index)){
  const card=digitalTwinElement("article","digital-twin-metric");
  card.append(digitalTwinElement("strong","",Number(value).toLocaleString()),digitalTwinElement("span","",label),digitalTwinElement("small","",detail));metrics.append(card);
 }
 pane.append(metrics);
 const strip=digitalTwinElement("section","digital-twin-keyframes");
 strip.append(digitalTwinElement("h2","","Snapshot keyframes"));
 const keyframes=digitalTwinElement("div","digital-twin-keyframe-list");
 for(const item of snapshots){
  const frame=digitalTwinElement("button","digital-twin-keyframe"+(item.snapshot_index===index?" active":""),String(item.snapshot_index+1));
  frame.type="button";frame.title=item.snapshot_id+" · "+digitalTwinSnapshotTime(item);
  frame.setAttribute("aria-label","Load "+item.snapshot_id);
  frame.addEventListener("click",()=>digitalTwinLoadSnapshot(item.snapshot_index));
  keyframes.append(frame);
 }
 strip.append(keyframes);pane.append(strip);
 const inventory=digitalTwinElement("section","digital-twin-inventory");
 inventory.append(digitalTwinElement("h2","","Temporal inventory"),
  digitalTwinElement("p","muted","The twin joins versions only by stable entity or relationship ID. “Not present” describes the selected observation, not a live reachability test."));
 const filters=digitalTwinElement("div","digital-twin-filters");
 const search=document.createElement("input");search.type="search";search.id="digitalTwinSearch";search.className="search";search.placeholder="Search labels, IDs and types";search.value=digitalTwinSearch;search.setAttribute("aria-label","Search digital twin records");
 const category=document.createElement("select");category.id="digitalTwinCategory";
 for(const [value,label] of [["all","All records"],["entity","Entities"],["relationship","Relationships"]])category.add(new Option(label,value));
 category.value=digitalTwinCategory;
 const classification=document.createElement("select");classification.id="digitalTwinClassification";
 for(const [value,label] of [["all","All evidence classes"],["observed","Observed"],["inferred","Inferred"],["unidentified","Unidentified"]])classification.add(new Option(label,value));
 classification.value=digitalTwinClassification;
 filters.append(search,category,classification);inventory.append(filters);
 const rows=digitalTwinTrackRows(index);
 const list=digitalTwinElement("div","digital-twin-record-list");
 const filteredCount=digitalTwinElement("p","muted",rows.length+" matching temporal tracks · "+(temporalTwin.summary.entity_track_count+temporalTwin.summary.relationship_track_count)+" total");
 inventory.append(filteredCount);
 for(const row of rows.slice(0,DIGITAL_TWIN_RENDER_LIMIT)){
  const button=digitalTwinElement("button","digital-twin-record"+(row.key===digitalTwinSelectedKey?" selected":""),"");
  button.type="button";button.dataset.twinKey=row.key;
  const top=digitalTwinElement("span","digital-twin-record-top");
  top.append(digitalTwinElement("strong","",row.label),digitalTwinElement("span","digital-twin-status",row.status));
  button.append(top,digitalTwinElement("small","",row.category+" · "+row.kind+" · "+row.classification+" · "+row.id));
  if(row.observation?.changed_fields?.length)button.append(digitalTwinElement("small","", "Changed: "+row.observation.changed_fields.join(", ")));
  button.addEventListener("click",()=>{digitalTwinSelectedKey=row.key;renderDigitalTwin();});
  list.append(button);
 }
 if(!rows.length)list.append(digitalTwinElement("p","muted","No records match the selected filters."));
 if(rows.length>DIGITAL_TWIN_RENDER_LIMIT)list.append(digitalTwinElement("p","muted",(rows.length-DIGITAL_TWIN_RENDER_LIMIT)+" additional tracks are not rendered."));
 inventory.append(list);pane.append(inventory);
 const selected=digitalTwinElement("section","digital-twin-selection");selected.id="digitalTwinSelection";pane.append(selected);
 digitalTwinRenderSelection(rows,index);
 const limitations=digitalTwinElement("p","digital-twin-limitations","This is an evidence-backed temporal model, not a physics or traffic simulator. Positions and network behavior are not interpolated. Missing timestamps remain unknown; absent records are not declared deleted or offline. Services, findings and flows appear in history only when they are included in the supplied snapshot model.");
 pane.append(limitations);
 selector.addEventListener("change",()=>digitalTwinLoadSnapshot(Number(selector.value)));
 slider.addEventListener("input",()=>{current.querySelector("small").textContent="Selected frame "+(Number(slider.value)+1)+" of "+snapshots.length+" · load to apply";});
 slider.addEventListener("change",()=>digitalTwinLoadSnapshot(Number(slider.value)));
 previous.addEventListener("click",()=>digitalTwinLoadSnapshot(Math.max(0,index-1)));
 next.addEventListener("click",()=>digitalTwinLoadSnapshot(Math.min(snapshots.length-1,index+1)));
 load.addEventListener("click",()=>digitalTwinLoadSnapshot(Number(slider.value)));
 search.addEventListener("input",()=>{
  const start=search.selectionStart,end=search.selectionEnd;
  digitalTwinSearch=search.value;renderDigitalTwin();
  const nextSearch=$("digitalTwinSearch");
  if(nextSearch){nextSearch.focus();if(Number.isInteger(start)&&Number.isInteger(end))nextSearch.setSelectionRange(start,end);}
 });
 category.addEventListener("change",()=>{digitalTwinCategory=category.value;renderDigitalTwin();});
 classification.addEventListener("change",()=>{digitalTwinClassification=classification.value;renderDigitalTwin();});
}
