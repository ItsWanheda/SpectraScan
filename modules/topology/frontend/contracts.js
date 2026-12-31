// Shared deterministic hash used for layout jitter and edge curvature.
function hash(value){
 const input=String(value??"");
 let result=2166136261;
 for(let index=0;index<input.length;index++){
  result^=input.charCodeAt(index);
  result=Math.imul(result,16777619);
 }
 return result>>>0;
}

// Browser structural boundary. Python remains the full schema authority.
const FRONTEND_PANEL_ROUTES=Object.freeze(["dashboard","details","findings","traffic","history","phases","overview","attack-surface","attack-paths","digital-twin","security-graph","investigation","investigation-assistant","remediation","collaboration","ui-advanced","performance"]);
const FRONTEND_CONTRACTS=Object.freeze({schema:"spectrascan-workbench-bootstrap",version:"1.0",assertBootstrap(data){
 const record=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
 if(!record(data)||!record(data.topology))throw new TypeError("Workbench bootstrap/topology must be objects.");
 const s=data.topology.topology_schema;
 if(!record(s)||s.name!=="spectrascan-network-topology"||s.version!=="1.0.0")throw new TypeError("Unsupported topology schema.");
 if(!Array.isArray(data.topology.nodes)||!Array.isArray(data.topology.edges))throw new TypeError("Topology nodes/edges must be arrays.");
 if(data.topology.nodes.length>50000||data.topology.edges.length>100000)throw new RangeError("Topology exceeds browser entity limits.");
 for(const k of ["services","findings","phase_reports","network_overlaps","traffic_flows"])if(!Array.isArray(data[k]))throw new TypeError(k+" must be an array.");
 for(const k of ["device_fingerprints","history","discovery_status"])if(!record(data[k]))throw new TypeError(k+" must be an object.");
 if(!Array.isArray(data.history_snapshots)||data.history_snapshots.length>50)throw new TypeError("Invalid history snapshot collection.");
 if(!record(data.temporal_twin)||data.temporal_twin.schema!=="spectrascan-temporal-network-twin"||data.temporal_twin.version!=="1.0.0"||!Array.isArray(data.temporal_twin.snapshots)||data.temporal_twin.snapshots.length>51||!Array.isArray(data.temporal_twin.entities)||!Array.isArray(data.temporal_twin.relationships)||!record(data.temporal_twin.summary))throw new TypeError("Invalid temporal network twin.");
 const graph=data.security_relationship_graph;
 if(!record(graph)||graph.schema!=="spectrascan-security-relationship-graph"||graph.version!=="1.0.0"||!Array.isArray(graph.nodes)||!Array.isArray(graph.edges)||graph.nodes.length>50000||graph.edges.length>100000||!record(graph.summary))throw new TypeError("Invalid security relationship graph.");
 const securityIds=new Set();
 for(const node of graph.nodes){if(!record(node)||typeof node.id!=="string"||securityIds.has(node.id)||!["asset","service","identity","vulnerability","finding","threat_indicator"].includes(node.record_type)||!["observed","inferred","unidentified"].includes(node.classification)||!record(node.attributes)||!Array.isArray(node.evidence))throw new TypeError("Invalid security relationship graph node.");securityIds.add(node.id);}
 for(const edge of graph.edges){if(!record(edge)||typeof edge.id!=="string"||!securityIds.has(edge.source)||!securityIds.has(edge.target)||!["observed","inferred"].includes(edge.classification)||!Array.isArray(edge.evidence))throw new TypeError("Invalid security relationship graph edge.");}
 return data;
}});
