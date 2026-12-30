// K22 deterministic, evidence-grounded topology layout algorithms.
function calculateTopologyLayout({nodes,edges,mode="layered",networkGroup,hash}){
 const tier={network:0,subnet:0,gateway:1,interface:1,host:2,device:2,domain:2,unknown:2,service:3,port:3,finding:4};
 const ordered=[...nodes].sort((a,b)=>String(a.id).localeCompare(String(b.id)));
 const byId=new Map(ordered.map((node,index)=>[node.id,index]));
 const links=edges.map(edge=>[byId.get(edge.source),byId.get(edge.target)]).filter(pair=>pair[0]!==undefined&&pair[1]!==undefined);
 const output=new Map(),phase=node=>(hash(String(node.id))%628)/100;
 const place=(node,x,y,z)=>output.set(node.id,{x,y,z,phase:phase(node)});
 const groups=new Map();
 for(const node of ordered){const key=String(networkGroup(node)||"Unassigned network");if(!groups.has(key))groups.set(key,[]);groups.get(key).push(node);}
 const groupEntries=[...groups.entries()].sort((a,b)=>a[0].localeCompare(b[0]));

 // Hierarchical layout uses only explicitly directed edges. Cycles are bounded
 // by the node count and remain stable rather than triggering unbounded passes.
 if(mode==="hierarchical"){
  const directed=[];
  for(const edge of edges){
   const a=edge.attributes||{},direction=a.directed===true||String(a.directionality||a.direction||"").toLowerCase()==="directed";
   if(!direction)continue;
   const source=byId.get(edge.source),target=byId.get(edge.target);
   if(source!==undefined&&target!==undefined&&source!==target)directed.push([source,target]);
  }
  const rank=ordered.map(()=>0),limit=Math.max(1,ordered.length);
  directed.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
  for(let pass=0;pass<limit;pass++){
   let changed=false;
   for(const [source,target] of directed){
    const next=Math.min(limit-1,rank[source]+1);
    if(next>rank[target]){rank[target]=next;changed=true;}
   }
   if(!changed)break;
  }
  const levels=new Map();
  ordered.forEach((node,index)=>{const level=rank[index];if(!levels.has(level))levels.set(level,[]);levels.get(level).push(node);});
  [...levels.entries()].sort((a,b)=>a[0]-b[0]).forEach(([level,items])=>{
   const sorted=[...items].sort((a,b)=>String(a.label).localeCompare(String(b.label))||String(a.id).localeCompare(String(b.id)));
   const width=Math.max(1,sorted.length);
   sorted.forEach((node,index)=>place(node,(index-(width-1)/2)*3.2,0,level*4.2));
  });
 }else if(mode==="concentric"){
  const degree=new Map(ordered.map(node=>[node.id,0]));
  for(const edge of edges){if(degree.has(edge.source)&&degree.has(edge.target)){degree.set(edge.source,degree.get(edge.source)+1);degree.set(edge.target,degree.get(edge.target)+1);}}
  const buckets=new Map();
  for(const node of ordered){const level=degree.get(node.id);if(!buckets.has(level))buckets.set(level,[]);buckets.get(level).push(node);}
  [...buckets.entries()].sort((a,b)=>b[0]-a[0]).forEach(([level,items],ring)=>{
   const radius=items.length===1?0:Math.max(2.5,2.2+ring*3.1);
   [...items].sort((a,b)=>String(a.id).localeCompare(String(b.id))).forEach((node,index)=>{
    const angle=2*Math.PI*index/Math.max(1,items.length);
    place(node,Math.cos(angle)*radius,((tier[node.kind]??2)-2)*.45,Math.sin(angle)*radius);
   });
  });
 }else if(mode==="force"){

  const count=ordered.length,positions=ordered.map((node,index)=>{const angle=(hash(String(node.id))%628)/100,r=2+Math.sqrt(index+1)*.32;return{x:Math.cos(angle)*r,y:((tier[node.kind]??2)-2)*.9,z:Math.sin(angle)*r};});
  const adjacency=Array.from({length:count},()=>[]);for(const [a,b] of links){adjacency[a].push(b);adjacency[b].push(a);}
  const cellSize=4.5;
  for(let iteration=0;iteration<48;iteration++){
   const buckets=new Map();for(let i=0;i<count;i++){const p=positions[i],key=[Math.floor(p.x/cellSize),Math.floor(p.y/cellSize),Math.floor(p.z/cellSize)].join(",");if(!buckets.has(key))buckets.set(key,[]);buckets.get(key).push(i);}
   const forces=positions.map(()=>({x:0,y:0,z:0}));
   for(let i=0;i<count;i++){
    const p=positions[i],cx=Math.floor(p.x/cellSize),cy=Math.floor(p.y/cellSize),cz=Math.floor(p.z/cellSize);
    for(let x=cx-1;x<=cx+1;x++)for(let y=cy-1;y<=cy+1;y++)for(let z=cz-1;z<=cz+1;z++)for(const j of buckets.get([x,y,z].join(","))||[]){if(j<=i)continue;const q=positions[j],dx=p.x-q.x,dy=p.y-q.y,dz=p.z-q.z,d2=dx*dx+dy*dy+dz*dz+.04,d=Math.sqrt(d2),push=3.2/d2,fx=dx/d*push,fy=dy/d*push,fz=dz/d*push;forces[i].x+=fx;forces[i].y+=fy;forces[i].z+=fz;forces[j].x-=fx;forces[j].y-=fy;forces[j].z-=fz;}
    for(const j of adjacency[i]){if(j<=i)continue;const q=positions[j],dx=q.x-p.x,dy=q.y-p.y,dz=q.z-p.z,d=Math.max(.1,Math.hypot(dx,dy,dz)),pull=(d-3.2)*.035,fx=dx/d*pull,fy=dy/d*pull,fz=dz/d*pull;forces[i].x+=fx;forces[i].y+=fy;forces[i].z+=fz;forces[j].x-=fx;forces[j].y-=fy;forces[j].z-=fz;}
   }
   const cooling=.12*(1-iteration/52);for(let i=0;i<count;i++){const f=forces[i],m=Math.max(1,Math.hypot(f.x,f.y,f.z)),step=Math.min(cooling,m);positions[i].x+=f.x/m*step;positions[i].y+=f.y/m*step;positions[i].z+=f.z/m*step;}
  }
  ordered.forEach((node,index)=>place(node,positions[index].x,positions[index].y,positions[index].z));
 }else if(mode==="radial"){
  const tiers=new Map();for(const node of ordered){const key=tier[node.kind]??2;if(!tiers.has(key))tiers.set(key,[]);tiers.get(key).push(node);}
  const entries=[...tiers.entries()].sort((a,b)=>a[0]-b[0]);entries.forEach(([level,items])=>{const radius=2.8+level*3.2;items.forEach((node,index)=>{const angle=(index/Math.max(1,items.length))*Math.PI*2;place(node,Math.cos(angle)*radius,0,Math.sin(angle)*radius);});});
 }else if(mode==="subnet"||mode==="clustered"){
  const cols=Math.max(1,Math.ceil(Math.sqrt(groupEntries.length)));groupEntries.forEach(([group,items],groupIndex)=>{const centerX=(groupIndex%cols)*Math.max(9,Math.sqrt(items.length)*2.7),centerZ=Math.floor(groupIndex/cols)*Math.max(9,Math.sqrt(items.length)*2.7),sorted=[...items].sort((a,b)=>String(a.label).localeCompare(String(b.label))||String(a.id).localeCompare(String(b.id)));sorted.forEach((node,index)=>{const angle=index*2.399963229728653,r=mode==="subnet"?1.2+Math.sqrt(index)*.85:1.1+Math.sqrt(index)*.65,y=mode==="subnet"?((tier[node.kind]??2)-2)*.75:((hash(group)%7)-3)*.55;place(node,centerX+Math.cos(angle)*r,y,centerZ+Math.sin(angle)*r);});});
 }else{
  const tiers=new Map();for(const node of ordered){const key=tier[node.kind]??2;if(!tiers.has(key))tiers.set(key,[]);tiers.get(key).push(node);}
  const entries=[...tiers.entries()].sort((a,b)=>a[0]-b[0]);entries.forEach(([level,items],groupIndex)=>{const sorted=[...items].sort((a,b)=>String(a.label).localeCompare(String(b.label))||String(a.id).localeCompare(String(b.id))),cols=Math.max(1,Math.ceil(Math.sqrt(sorted.length))),rows=Math.ceil(sorted.length/cols);sorted.forEach((node,index)=>{const row=Math.floor(index/cols),col=index%cols;place(node,(col-(Math.min(cols,sorted.length)-1)/2)*2.8,level*3.4,(row-(rows-1)/2)*2.8);});});
 }
 return nodes.map(node=>output.get(node.id)||{x:0,y:0,z:0,phase:phase(node)});
}
