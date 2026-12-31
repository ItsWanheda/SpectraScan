// K17 global search and keyboard command palette. Results are derived only from loaded workbench data.
function initCommandPalette(){
 const dialog=$("commandDialog"),input=$("commandSearch"),list=$("commandResults"),status=$("commandStatus");
 if(!dialog||!input||!list||!status)return;
 let activeIndex=0,results=[];
 const routes=[
  {label:"Open dashboard",hint:"Operational overview",route:"dashboard",keywords:"home overview"},
  {label:"Open topology",hint:"3D network graph",route:"details",keywords:"network graph assets"},
  {label:"Open attack surface",hint:"Exposed services and qualified security leads",route:"attack-surface",keywords:"attack surface exposure external public ports services"},
  {label:"Open attack paths",hint:"Evidence-backed network relationship paths",route:"attack-paths",keywords:"attack paths relationships reachability route graph pivot"},
  {label:"Open network digital twin",hint:"Time-aware model of historical and current network evidence",route:"digital-twin",keywords:"digital twin temporal model time history asset versions snapshots provenance"},
  {label:"Open security relationship graph",hint:"Evidence-qualified asset, service, identity and threat correlations",route:"security-graph",keywords:"security relationship graph identities vulnerabilities indicators assets services findings correlation"} ,
  {label:"Open investigation workspace",hint:"Manage local cases, notes, evidence bookmarks and pivots",route:"investigation",keywords:"investigation case session notes evidence bookmarks pivots export import"},
  {label:"Open investigation assistant",hint:"Ask questions grounded in loaded topology and source evidence",route:"investigation-assistant",keywords:"investigation assistant evidence source citation provenance uncertainty ask question analyze"},
  {label:"Open remediation workspace",hint:"Track finding-linked defensive plans, approvals and verification",route:"remediation",keywords:"remediation defense response approval tasks audit verification containment"},
  {label:"Open collaboration workspace",hint:"Discuss a case with role-labelled participants and an auditable local thread",route:"collaboration",keywords:"collaboration shared case comments replies participant roles presence audit"},
  {label:"Open saved views and settings",hint:"Restore named filters, customize accessibility and learn keyboard shortcuts",route:"ui-advanced",keywords:"saved views preferences accessibility high contrast compact density keyboard shortcuts"},
  {label:"Open performance monitor",hint:"Inspect large-network rendering and browser resource metrics",route:"performance",keywords:"performance monitor memory rendering frame interval worker large network profiling"},
  {label:"Review security findings",hint:"Evidence-backed findings",route:"findings",keywords:"security risk vulnerability"},
  {label:"Open traffic intelligence",hint:"Imported flow records",route:"traffic",keywords:"flows packets communication"},
  {label:"Open history",hint:"Historical snapshots",route:"history",keywords:"timeline snapshots changes"},
  {label:"Open analysis reports",hint:"Phase and analysis reports",route:"phases",keywords:"reports analysis"},
  {label:"Focus inventory search",hint:"Filter the network inventory",action:()=>$("search").focus(),keywords:"find filter inventory"}
 ];
 const normalize=value=>String(value??"").normalize("NFKC").toLowerCase().trim();
 const add=(kind,label,hint,keywords,run)=>({kind,label,hint,keywords:normalize([label,hint,keywords].join(" ")),run});
 function build(query){
  const q=normalize(query),items=[];
  for(const command of routes)items.push(add("Command",command.label,command.hint,command.keywords,()=>command.action?command.action():showTab(command.route)));
  if(q){
   let count=0;
   for(const node of nodes){
    if(count>=10)break;
    const attributes=Object.values(node.attributes||{}).map(value=>typeof value==="object"?JSON.stringify(value):value);
    const hay=normalize([node.label,node.identity,node.id,node.kind,node.classification,...attributes].join(" "));
    if(hay.includes(q)&&advancedMatches("asset",node)){items.push(add(kindName(node.kind),node.label,node.identity||node.id+" · "+node.classification,hay,()=>{select(node);showTab("details");}));count++;}
   }
   count=0;
   for(const edge of edges){
    if(count>=10)break;
    const source=nodeById.get(edge.source),target=nodeById.get(edge.target);
    const label=(source?.label||edge.source)+" → "+(target?.label||edge.target);
    const hay=normalize([label,edge.relationship,edge.classification,edge.id].join(" "));
    if(hay.includes(q)&&advancedRelationshipMatches(edge)){items.push(add("Relationship",label,edge.relationship+" · "+edge.classification,hay,()=>{select({...edge,type:"edge"});showTab("details");}));count++;}
   }
   count=0;
   for(const service of services){
    if(count>=10)break;
    const label=(service.service||service.name||"Service")+" · "+(service.address||service.target||service.host||"Unknown host")+":"+(service.port??"?");
    const hay=normalize([label,service.protocol,service.transport,service.state,service.banner,service.fingerprint].join(" "));
    if(hay.includes(q)&&advancedServiceMatches(service)){items.push(add("Service",label,String(service.state||"State not supplied")+" · "+String(service.transport||service.protocol||"Protocol not supplied"),hay,()=>{const address=String(service.address||service.target||service.host||"");const node=nodes.find(item=>advancedMatches("asset",item)&&[item.identity,item.attributes?.address,item.attributes?.ip].some(value=>value&&String(value)===address));if(node){select(node);showTab("details");}else showTab("traffic");}));count++;}
   }
   count=0;
   for(const finding of findings){
    if(count>=10)break;
    const label=finding.title||finding.id||"Untitled finding";
    const hay=normalize([label,finding.id,finding.severity,finding.description,finding.classification].join(" "));
    if(hay.includes(q)&&advancedFindingMatches(finding)){items.push(add("Finding",label,String(finding.severity||"Severity unknown")+" · "+String(finding.classification||"unclassified"),hay,()=>{showTab("findings");const card=[...$("findingsPane").querySelectorAll("[data-finding]")].find(el=>el.dataset.finding===finding.id);card?.scrollIntoView({block:"nearest"});card?.focus();}));count++;}
   }
  }
  const commandItems=items.filter(item=>item.kind==="Command");
  const matched=items.filter(item=>item.kind!=="Command");
  return q?[...commandItems.filter(item=>item.keywords.includes(q)),...matched].slice(0,47):commandItems;
 }
 function render(){
  results=build(input.value);activeIndex=0;list.replaceChildren();
  if(!results.length){status.textContent="No matching hosts, services, relationships or findings.";return;}
  status.textContent=results.length+" results · use ↑/↓ and Enter";
  results.forEach((item,index)=>{
   const button=document.createElement("button");button.type="button";button.className="command-result";button.setAttribute("role","option");button.setAttribute("aria-selected",String(index===activeIndex));
   const title=document.createElement("strong"),meta=document.createElement("span"),kind=document.createElement("small");
   title.textContent=item.label;meta.textContent=item.hint;kind.textContent=item.kind;button.append(title,meta,kind);
   button.addEventListener("mouseenter",()=>{activeIndex=index;syncActive();});
   button.addEventListener("click",()=>execute(index));list.append(button);
  });
 }
 function syncActive(){[...list.children].forEach((el,index)=>el.setAttribute("aria-selected",String(index===activeIndex)));list.children[activeIndex]?.scrollIntoView({block:"nearest"});}
 function execute(index){const item=results[index];if(!item)return;dialog.close();item.run();}
 function open(){if(!dialog.open){dialog.showModal();input.value="";render();input.focus();}}
 input.addEventListener("input",render);
 input.addEventListener("keydown",event=>{
  if(event.key==="ArrowDown"||event.key==="ArrowUp"){event.preventDefault();if(results.length){activeIndex=(activeIndex+(event.key==="ArrowDown"?1:-1)+results.length)%results.length;syncActive();}}
  if(event.key==="Enter"){event.preventDefault();execute(activeIndex);}
 });
 lifecycle.listen(window,"keydown",event=>{
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==="k"){event.preventDefault();open();}
 });
 $("commandOpen").addEventListener("click",open);
 $("commandClose").addEventListener("click",()=>dialog.close());
 lifecycle.listen(dialog,"cancel",event=>{event.preventDefault();dialog.close();});
 lifecycle.listen(dialog,"keydown",event=>{if(event.key==="Escape"){event.preventDefault();dialog.close();}});
 dialog.addEventListener("click",event=>{if(event.target===dialog)dialog.close();});
}
