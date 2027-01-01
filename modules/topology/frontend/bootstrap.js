const DATA=__TOPOLOGY_DATA__;
FRONTEND_CONTRACTS.assertBootstrap(DATA);
const DOM=createDOMAdapter(document);
DOM.assertRequired(["scene","minimap","snapshot","stageSub","search","kindFilter","classFilter","layerFilter","zoneFilter","riskFilter","portFilter","protocolFilter","showEdges","showZones","inventory","inventoryCount","detailsPane","findingsPane","trafficPane","historyPane","phasesPane","overviewPane","dashboardPane","attackSurfacePane","attackPathsPane","digitalTwinPane","securityGraphPane","investigationPane","investigationAssistantPane","investigationImportFile","investigationStatus","dashboardToggle","attackSurfaceToggle","attackPathsToggle","digitalTwinToggle","securityGraphToggle","topologyToggle","commandOpen","commandClose","commandDialog","commandSearch","commandResults","commandStatus","advancedFilterField","advancedFilterOperator","advancedFilterValue","advancedFilterLogic","advancedPresetSelect","advancedFilterAdd","advancedFilterClear","advancedPresetSave","advancedPresetApply","advancedPresetRename","advancedPresetDelete","advancedFilterChips","advancedFilterSummary","advancedFilterStatus","findingTabCount","announcer","left","right","layoutScrim","inventoryToggle","inspectorToggle","layoutMode","relationshipFilter","fitView","signalToggle","resetView","toggleLabels","exportJson","exportPng","fullscreen","toast"]);
const $=DOM.get;
const esc=DOM.escapeHTML;
const UI_COLORS=(()=>{const style=getComputedStyle(document.documentElement),read=name=>style.getPropertyValue(name).trim();return{host:read("--ss-color-host"),network:read("--ss-color-network"),gateway:read("--ss-color-gateway"),interface:read("--ss-color-interface"),device:read("--ss-color-device"),service:read("--ss-color-service"),domain:read("--ss-color-domain"),finding:read("--ss-color-finding"),unknown:read("--ss-color-unknown"),observed:read("--ss-evidence-observed"),validated:read("--ss-evidence-validated"),inferred:read("--ss-evidence-inferred"),historical:read("--ss-evidence-historical"),focus:read("--ss-color-focus"),grid:read("--ss-color-grid"),edgeObserved:read("--ss-color-edge-observed"),inferredRgb:read("--ss-evidence-inferred-rgb")};})();
const COLORS={host:UI_COLORS.host,network:UI_COLORS.network,subnet:UI_COLORS.network,gateway:UI_COLORS.gateway,interface:UI_COLORS.interface,device:UI_COLORS.device,service:UI_COLORS.service,port:UI_COLORS.service,domain:UI_COLORS.domain,finding:UI_COLORS.finding,unknown:UI_COLORS.unknown};
const GLYPHS={host:"H",network:"N",subnet:"S",gateway:"G",interface:"I",device:"D",service:"⌘",port:"P",domain:"◎",finding:"!",unknown:"?"};
let activeTopology=DATA.topology,nodes=activeTopology.nodes||[],edges=activeTopology.edges||[],findings=DATA.findings||[],services=DATA.services||[],phaseReports=DATA.phase_reports||[],trafficFlows=DATA.traffic_flows||[],history=DATA.history||{},discoveryStatus=DATA.discovery_status||{};
const historySnapshots=Array.isArray(DATA.history_snapshots)?DATA.history_snapshots.filter(item=>item&&item.topology&&Array.isArray(item.topology.nodes)&&Array.isArray(item.topology.edges)):[];if(!historySnapshots.some(item=>item.topology.snapshot_id===activeTopology.snapshot_id))historySnapshots.push({topology:activeTopology,diff:DATA.active_snapshot_diff||null});let activeSnapshotIndex=Math.max(0,historySnapshots.findIndex(item=>item.topology.snapshot_id===activeTopology.snapshot_id));if(historySnapshots[activeSnapshotIndex]?.diff)history=historySnapshots[activeSnapshotIndex].diff;
const temporalTwin=DATA.temporal_twin;
const securityRelationshipGraph=DATA.security_relationship_graph;
const PANEL_ROUTES=FRONTEND_PANEL_ROUTES;
const panelRouter=createPanelRouter(window,PANEL_ROUTES,"dashboard");
const workbenchStore=createWorkbenchStore({selectedEntityId:null,activePanel:panelRouter.current(),snapshotId:activeTopology.snapshot_id,streamStatus:"idle",lifecycle:"booting"});
const lifecycle=createLifecycle(window);
window.SpectraScanWorkbench=Object.freeze({
 getHistorySnapshotCount:()=>historySnapshots.length,
 getTemporalTwinSummary:()=>({...temporalTwin.summary}),
 getSecurityRelationshipGraphSummary:()=>({...securityRelationshipGraph.summary}),
 getCameraState:()=>({rotationX,rotationY,zoom,panX,panY}),
 getLayoutPositions:mode=>makePositions(mode),
 getRenderedNodePositions:()=>threeEngine?threeEngine.getRenderedNodePositions():{},
 getState:()=>workbenchStore.getState(),
 getRendererStatus:()=>threeEngine?threeEngine.getStatus():{state:"initializing",backend:"three.js-webgl"}
});
lifecycle.defer(()=>panelRouter.dispose());
function dispatchWorkbench(type,value){return workbenchStore.dispatch({type,value});}
workbenchStore.subscribe(state=>{
 const root=document.documentElement;
 root.dataset.activePanel=state.activePanel;
 root.dataset.selectedEntityId=state.selectedEntityId||"";
 root.dataset.snapshotId=state.snapshotId;
 root.dataset.streamStatus=state.streamStatus;
 root.dataset.workbenchState=state.lifecycle;
},{emitCurrent:true});
panelRouter.subscribe(route=>showTab(route,{fromRouter:true}),{emitCurrent:false});
lifecycle.listen(window,"pagehide",()=>{
 dispatchWorkbench("lifecycle","disposed");
 dispatchWorkbench("stream","idle");
 lifecycle.dispose();
},{once:true});
let removedHistory=history.removed_nodes||history.removed||[];
let nodeById=new Map(),adj=new Map(),hasObservedSignals=false;
function rebuildIndexes(){nodeById=new Map(nodes.map(n=>[n.id,n]));adj=new Map(nodes.map(n=>[n.id,[]]));for(const e of edges){if(adj.has(e.source))adj.get(e.source).push({edge:e,other:e.target});if(adj.has(e.target))adj.get(e.target).push({edge:e,other:e.source});}hasObservedSignals=edges.some(e=>e.classification==="observed")||trafficFlows.length>0;}
rebuildIndexes();
let selected=null,activeTab="details",showLabels=true,showEdges=true,showZones=true,signalsEnabled=true,pathSource=null,pathTarget=null,investigationPath=[],rotationX=-.28,rotationY=.48,zoom=1,panX=0,panY=0,drag=null,hovered=null,points=[],projected=[],lastSize=[0,0];
let threeEngine=null;
const canvas=$("scene"),ctx=canvas.getContext("2d",{alpha:true});
