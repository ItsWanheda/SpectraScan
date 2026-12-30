// Browser structural boundary. Python remains the full schema authority.
const FRONTEND_PANEL_ROUTES=Object.freeze(["dashboard","details","findings","traffic","history","phases","overview","attack-surface","attack-paths","digital-twin","security-graph"]);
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
 return data;
}});
