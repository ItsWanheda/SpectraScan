"""Historical topology comparison, graph-path analysis, and snapshot tracking."""
from __future__ import annotations
import contextlib, heapq, json, os, tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional
from .models import NetworkGraph, NetworkNode, NetworkEdge, ObservationEvidence, TOPOLOGY_SCHEMA_NAME, TOPOLOGY_SCHEMA_VERSION

MAX_SNAPSHOT_BYTES=32*1024*1024
MAX_HISTORY_FILES=10000
MAX_PATH_HOPS=128
MAX_PATH_RESULTS=100
MAX_PATH_EXPANSIONS=1_000_000

def _graph(value: Any) -> NetworkGraph:
    if isinstance(value, NetworkGraph): return value
    if isinstance(value, Mapping) and "topology" in value: value=value["topology"]
    if not isinstance(value, Mapping): raise ValueError("snapshot must be a NetworkGraph or topology mapping")
    schema=value.get("topology_schema")
    if not isinstance(schema, Mapping) or schema.get("name")!=TOPOLOGY_SCHEMA_NAME or schema.get("version")!=TOPOLOGY_SCHEMA_VERSION: raise ValueError("unsupported topology schema")
    nr,er=value.get("nodes"),value.get("edges")
    if not isinstance(nr,list) or not isinstance(er,list): raise ValueError("snapshot nodes and edges must be arrays")
    if len(nr)>50000 or len(er)>100000: raise ValueError("snapshot exceeds entity limits")
    def evidence(raw):
        if not isinstance(raw,list): raise ValueError("evidence must be an array")
        return tuple(ObservationEvidence(**x) for x in raw)
    nodes=[]
    for x in nr:
        if not isinstance(x,Mapping): raise ValueError("node entries must be objects")
        nodes.append(NetworkNode(x.get("id"),x.get("kind"),x.get("label"),x.get("classification","observed"),x.get("confidence"),x.get("identity"),evidence(x.get("evidence",[])),x.get("attributes",{})))
    edges=[]
    for x in er:
        if not isinstance(x,Mapping): raise ValueError("edge entries must be objects")
        edges.append(NetworkEdge(x.get("id"),x.get("source"),x.get("target"),x.get("relationship"),x.get("classification","observed"),x.get("confidence"),evidence(x.get("evidence",[])),x.get("attributes",{})))
    return NetworkGraph(value.get("snapshot_id"),tuple(nodes),tuple(edges),value.get("metadata",{}))

def _canonical(v): return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)

@dataclass(frozen=True)
class SnapshotDiff:
    baseline_id:str; current_id:str; added_nodes:tuple[str,...]; removed_nodes:tuple[str,...]
    changed_nodes:tuple[Mapping[str,Any],...]; added_edges:tuple[str,...]; removed_edges:tuple[str,...]
    summary:Mapping[str,int]
    def to_dict(self):
        return {"baseline_id":self.baseline_id,"current_id":self.current_id,"added_nodes":list(self.added_nodes),"removed_nodes":list(self.removed_nodes),"changed_nodes":[dict(x) for x in self.changed_nodes],"added_edges":list(self.added_edges),"removed_edges":list(self.removed_edges),"summary":dict(self.summary),"interpretation":"Removed means not present in the current snapshot; it does not prove the entity is offline or deleted."}

def compare_snapshots(baseline:Any,current:Any)->SnapshotDiff:
    b,a=_graph(baseline),_graph(current)
    if b.snapshot_id==a.snapshot_id: raise ValueError("baseline and current snapshot IDs must differ")
    bn,an={n.id:n for n in b.nodes},{n.id:n for n in a.nodes}; be,ae={e.id:e for e in b.edges},{e.id:e for e in a.edges}
    changed=[]
    for ident in sorted(bn.keys()&an.keys()):
        old,new=bn[ident],an[ident]; fields={}
        for name in ("kind","label","classification","confidence","identity","attributes"):
            ov,nv=getattr(old,name),getattr(new,name)
            if _canonical(ov)!=_canonical(nv): fields[name]={"before":ov,"after":nv}
        if fields: changed.append({"id":ident,"changes":fields})
    addn,remn=tuple(sorted(an.keys()-bn.keys())),tuple(sorted(bn.keys()-an.keys()))
    adde,reme=tuple(sorted(ae.keys()-be.keys())),tuple(sorted(be.keys()-ae.keys()))
    return SnapshotDiff(b.snapshot_id,a.snapshot_id,addn,remn,tuple(changed),adde,reme,{"nodes_added":len(addn),"nodes_removed":len(remn),"nodes_changed":len(changed),"edges_added":len(adde),"edges_removed":len(reme)})

@dataclass(frozen=True)
class GraphPath:
    nodes:tuple[str,...]; edges:tuple[str,...]; cost:float; confidence:float
    def to_dict(self): return {"nodes":list(self.nodes),"edges":list(self.edges),"hops":len(self.edges),"cost":self.cost,"confidence":self.confidence}

def find_paths(graph:Any,source:str,target:str,*,max_hops:int=12,max_paths:int=10,max_expansions:int=100000,directed:bool=False,relationships:Optional[Iterable[str]]=None,classifications:Iterable[str]=( "observed","inferred"))->tuple[GraphPath,...]:
    """Find deterministic lowest-cost simple paths; inferred edges are selectable."""
    g=_graph(graph)
    if not isinstance(source,str) or not isinstance(target,str) or source==target: raise ValueError("source and target must be distinct node IDs")
    if isinstance(max_hops,bool) or not isinstance(max_hops,int) or not 1<=max_hops<=MAX_PATH_HOPS: raise ValueError(f"max_hops must be between 1 and {MAX_PATH_HOPS}")
    if isinstance(max_paths,bool) or not isinstance(max_paths,int) or not 1<=max_paths<=MAX_PATH_RESULTS: raise ValueError(f"max_paths must be between 1 and {MAX_PATH_RESULTS}")
    if isinstance(max_expansions,bool) or not isinstance(max_expansions,int) or not 1<=max_expansions<=MAX_PATH_EXPANSIONS: raise ValueError(f"max_expansions must be between 1 and {MAX_PATH_EXPANSIONS}")
    known={n.id for n in g.nodes}
    if source not in known or target not in known: raise ValueError("source and target must exist in the graph")
    allowed=set(classifications)
    if not allowed or not allowed<={"observed","inferred"}: raise ValueError("invalid edge classifications")
    rels=None if relationships is None else set(relationships)
    adj={n:[] for n in known}
    for e in g.edges:
        if e.classification not in allowed or (rels is not None and e.relationship not in rels): continue
        adj[e.source].append((e.target,e))
        if not directed: adj[e.target].append((e.source,e))
    for values in adj.values(): values.sort(key=lambda p:(p[0],p[1].id))
    queue=[(0.0,(source,),(),1.0)]; found=[]; expansions=0
    while queue and len(found)<max_paths:
        cost,path,edge_ids,conf=heapq.heappop(queue); current=path[-1]
        if current==target: found.append(GraphPath(path,edge_ids,cost,conf)); continue
        if expansions >= max_expansions:
            raise RuntimeError("path search expansion budget exceeded")
        expansions += 1
        if len(edge_ids)>=max_hops: continue
        for neighbor,e in adj[current]:
            if neighbor in path: continue
            ec=e.confidence; weight=1.0 if ec is None else 1.0/max(float(ec),0.05)
            heapq.heappush(queue,(cost+weight,path+(neighbor,),edge_ids+(e.id,),conf*(float(ec) if ec is not None else 1.0)))
    return tuple(found)

class SnapshotStore:
    """Immutable local JSON archive with atomic no-clobber publication."""
    def __init__(self,directory:os.PathLike[str]|str,*,max_files:int=MAX_HISTORY_FILES):
        if isinstance(max_files,bool) or not isinstance(max_files,int) or not 1<=max_files<=MAX_HISTORY_FILES: raise ValueError("invalid max_files")
        self.directory=Path(directory); self.max_files=max_files
    def _path(self,snapshot_id:str)->Path:
        if not isinstance(snapshot_id,str) or not snapshot_id or len(snapshot_id)>128 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for c in snapshot_id): raise ValueError("invalid snapshot ID for storage")
        return self.directory/(snapshot_id+".json")
    def save(self,snapshot:Any)->Path:
        graph=_graph(snapshot); data=graph.to_json(indent=2).encode("utf-8")
        if len(data)>MAX_SNAPSHOT_BYTES: raise ValueError("snapshot exceeds storage size limit")
        self.directory.mkdir(parents=True,exist_ok=True)
        if self.directory.is_symlink(): raise ValueError("snapshot directory must not be a symlink")
        target=self._path(graph.snapshot_id)
        if target.is_symlink(): raise ValueError("snapshot destination must not be a symlink")
        if target.exists(): raise FileExistsError(f"snapshot {graph.snapshot_id!r} already exists")
        if sum(1 for _ in self.directory.glob("*.json"))>=self.max_files: raise ValueError("snapshot archive file limit reached")
        fd,tmp=tempfile.mkstemp(prefix=".snapshot-",suffix=".tmp",dir=self.directory)
        try:
            with os.fdopen(fd,"wb") as stream: stream.write(data); stream.flush(); os.fsync(stream.fileno())
            # Publish the fully flushed file atomically and without replacing
            # an existing path. Fail closed on filesystems without hard-link support.
            os.link(tmp,target)
        finally:
            try: os.unlink(tmp)
            except FileNotFoundError: pass
        return target
    def load(self,snapshot_id:str)->NetworkGraph:
        path=self._path(snapshot_id)
        if path.is_symlink(): raise ValueError("snapshot file must not be a symlink")
        data=path.read_bytes()
        if len(data)>MAX_SNAPSHOT_BYTES: raise ValueError("snapshot exceeds storage size limit")
        try: payload=json.loads(data.decode("utf-8"),parse_constant=lambda x: (_ for _ in ()).throw(ValueError("non-finite JSON")))
        except (UnicodeDecodeError,json.JSONDecodeError) as exc: raise ValueError("snapshot file is not valid UTF-8 JSON") from exc
        return _graph(payload)
    def list(self)->tuple[str,...]:
        if not self.directory.exists(): return ()
        if self.directory.is_symlink(): raise ValueError("snapshot directory must not be a symlink")
        return tuple(sorted(p.stem for p in self.directory.glob("*.json") if p.is_file() and not p.is_symlink()))
    def compare(self,baseline_id:str,current_id:str)->SnapshotDiff: return compare_snapshots(self.load(baseline_id),self.load(current_id))
    def timeline(self)->tuple[SnapshotDiff,...]:
        ids=self.list()
        return tuple(compare_snapshots(self.load(a),self.load(b)) for a,b in zip(ids,ids[1:]))
