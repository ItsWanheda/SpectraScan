"""Canonical network-topology domain model for SpectraScan 3.x."""
from .models import TOPOLOGY_SCHEMA_NAME, TOPOLOGY_SCHEMA_VERSION, NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from .discovery import (DiscoveryObservation, DiscoveryResult, GatewayRoute, InterfaceAddress, NetworkInterface, build_topology, classify_device, collect_gateways, collect_interfaces, derive_networks, discover_local, discover_hosts, merge_discovery_results, normalize_scope, parse_linux_ipv4_routes, parse_linux_ipv6_routes, resolve_host_addresses)
from .intelligence import IntelligenceFinding, IntelligenceReport, ServiceDependencyObservation, ServiceIntel, ServiceObservation, analyze_network
from .history import GraphPath, SnapshotDiff, SnapshotStore, build_temporal_twin, compare_snapshots, find_paths
from .investigation import (AttackPath, GraphMetrics, InvestigationReport, RiskFinding, Segment, SegmentationAssessment, analyze_attack_paths, compare_segmentation, analyze_graph, analyze_segmentation, compare_investigations, correlate_risks, export_workbench, investigate)
__all__ = ["AttackPath", "GraphMetrics", "InvestigationReport", "RiskFinding", "Segment", "SegmentationAssessment", "analyze_attack_paths", "compare_segmentation", "analyze_graph", "analyze_segmentation", "compare_investigations", "correlate_risks", "export_workbench", "investigate", "GraphPath", "SnapshotDiff", "SnapshotStore", "build_temporal_twin", "compare_snapshots", "find_paths", "IntelligenceFinding", "IntelligenceReport", "ServiceIntel", "ServiceObservation", "ServiceDependencyObservation", "analyze_network", "render_topology_html", "write_topology_html", "TOPOLOGY_SCHEMA_NAME", "TOPOLOGY_SCHEMA_VERSION", "NetworkEdge", "NetworkGraph", "NetworkNode", "ObservationEvidence", "stable_entity_id", "DiscoveryObservation", "DiscoveryResult", "GatewayRoute", "InterfaceAddress", "NetworkInterface", "build_topology", "classify_device", "collect_gateways", "collect_interfaces", "derive_networks", "discover_local", "discover_hosts", "merge_discovery_results", "normalize_scope", "parse_linux_ipv4_routes", "parse_linux_ipv6_routes", "resolve_host_addresses"]
def __getattr__(name):
    """Load viewer helpers lazily so python -m modules.topology.viewer stays clean."""
    if name in {"render_topology_html", "write_topology_html"}:
        from . import viewer
        return getattr(viewer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
from .threat import (ThreatIndicator, CommunicationObservation, ThreatFinding, ThreatReport, correlate_indicators, build_behavioral_baseline, analyze_threats, export_threat_workbench)
__all__ += ["ThreatIndicator", "CommunicationObservation", "ThreatFinding", "ThreatReport", "correlate_indicators", "build_behavioral_baseline", "analyze_threats", "export_threat_workbench"]
from .defense import (ResponseRecommendation, ResponsePlan, plan_response, FirewallRule, PolicyFinding, PolicyReport, analyze_firewall_rules, ContainmentPlan, plan_containment, RemediationTask, create_remediation_tasks, update_remediation_task, DefensiveValidation, validate_defense, DefenseReport, build_defense_report, export_defense_workbench)
__all__ += ["ResponseRecommendation", "ResponsePlan", "plan_response", "FirewallRule", "PolicyFinding", "PolicyReport", "analyze_firewall_rules", "ContainmentPlan", "plan_containment", "RemediationTask", "create_remediation_tasks", "update_remediation_task", "DefensiveValidation", "validate_defense", "DefenseReport", "build_defense_report", "export_defense_workbench"]
from .phase_i import (SecurityEvent, MonitoringReport, monitor_topology, PostureFinding, PostureReport, assess_posture, SecurityPolicy, ComplianceFinding, ComplianceReport, cis_inspired_network_policies, evaluate_compliance, AttackSurfaceAsset, AttackSurfaceReport, inventory_attack_surface, ControlVerification, ControlVerificationReport, verify_security_controls, SecurityOperationsReport, build_security_operations_report, export_security_operations_report)
__all__ += ["SecurityEvent", "MonitoringReport", "monitor_topology", "PostureFinding", "PostureReport", "assess_posture", "SecurityPolicy", "ComplianceFinding", "ComplianceReport", "cis_inspired_network_policies", "evaluate_compliance", "AttackSurfaceAsset", "AttackSurfaceReport", "inventory_attack_surface", "ControlVerification", "ControlVerificationReport", "verify_security_controls", "SecurityOperationsReport", "build_security_operations_report", "export_security_operations_report"]

from .phase_j import (AuthorizationScope, ProbeResult, SegmentationResult, ValidationReport, validate_services, test_segmentation_paths, evaluate_firewall_expectations, correlate_vulnerability_intelligence, build_validation_report, export_validation_report)
__all__ += ["AuthorizationScope", "ProbeResult", "SegmentationResult", "ValidationReport", "validate_services", "test_segmentation_paths", "evaluate_firewall_expectations", "correlate_vulnerability_intelligence", "build_validation_report", "export_validation_report", "DiscoveryEventHub", "DiscoveryEventServer", "import_legacy_reports", "FlowCollector", "TrafficFlow", "normalize_flow", "normalize_flows", "classify_device_fingerprint"]

from .event_stream import DiscoveryEventHub, DiscoveryEventServer
from .legacy_import import import_legacy_reports
from .telemetry import FlowCollector, TrafficFlow, normalize_flow, normalize_flows

from .device_fingerprints import classify_device_fingerprint

from .security_intelligence import (SuppressionRule, SecurityIntelligenceReport, analyze_security_surface, export_security_intelligence_report)
__all__ += ["SuppressionRule", "SecurityIntelligenceReport", "analyze_security_surface", "export_security_intelligence_report"]

from .go_engine import (
    BRIDGE_SCHEMA_VERSION, GO_DISCOVERY_SCHEMA, GoEngineAdapter, GoEngineConfig,
    GoEngineError, GoEngineExecutionError, GoEngineProtocolError, GoEngineResult,
    GoEngineTimeout, GoEngineUnavailable, discover_with_go_engine,
)
__all__ += [
    "BRIDGE_SCHEMA_VERSION", "GO_DISCOVERY_SCHEMA", "GoEngineAdapter", "GoEngineConfig",
    "GoEngineError", "GoEngineExecutionError", "GoEngineProtocolError", "GoEngineResult",
    "GoEngineTimeout", "GoEngineUnavailable", "discover_with_go_engine",
]

from .security_relationships import (SECURITY_GRAPH_SCHEMA, SECURITY_GRAPH_VERSION, build_security_relationship_graph)
__all__ += ["SECURITY_GRAPH_SCHEMA", "SECURITY_GRAPH_VERSION", "build_security_relationship_graph"]
