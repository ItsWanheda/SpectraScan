"""Canonical network-topology domain model for SpectraScan 3.x."""
from .models import TOPOLOGY_SCHEMA_NAME, TOPOLOGY_SCHEMA_VERSION, NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id
from .discovery import (DiscoveryObservation, DiscoveryResult, GatewayRoute, InterfaceAddress, NetworkInterface, build_topology, classify_device, collect_gateways, collect_interfaces, derive_networks, discover_local, discover_hosts, merge_discovery_results, normalize_scope, parse_linux_ipv4_routes, parse_linux_ipv6_routes, resolve_host_addresses)
from .intelligence import IntelligenceFinding, IntelligenceReport, ServiceDependencyObservation, ServiceIntel, ServiceObservation, analyze_network
from .history import GraphPath, SnapshotDiff, SnapshotStore, compare_snapshots, find_paths
from .investigation import (AttackPath, GraphMetrics, InvestigationReport, RiskFinding, Segment, SegmentationAssessment, analyze_attack_paths, compare_segmentation, analyze_graph, analyze_segmentation, compare_investigations, correlate_risks, export_workbench, investigate)

__all__ = ["AttackPath", "GraphMetrics", "InvestigationReport", "RiskFinding", "Segment", "SegmentationAssessment", "analyze_attack_paths", "compare_segmentation", "analyze_graph", "analyze_segmentation", "compare_investigations", "correlate_risks", "export_workbench", "investigate", "GraphPath", "SnapshotDiff", "SnapshotStore", "compare_snapshots", "find_paths", "IntelligenceFinding", "IntelligenceReport", "ServiceIntel", "ServiceObservation", "ServiceDependencyObservation", "analyze_network", "render_topology_html", "write_topology_html", "TOPOLOGY_SCHEMA_NAME", "TOPOLOGY_SCHEMA_VERSION", "NetworkEdge", "NetworkGraph", "NetworkNode", "ObservationEvidence", "stable_entity_id", "DiscoveryObservation", "DiscoveryResult", "GatewayRoute", "InterfaceAddress", "NetworkInterface", "build_topology", "classify_device", "collect_gateways", "collect_interfaces", "derive_networks", "discover_local", "discover_hosts", "merge_discovery_results", "normalize_scope", "parse_linux_ipv4_routes", "parse_linux_ipv6_routes", "resolve_host_addresses"]

def __getattr__(name):
    """Load viewer helpers lazily so `python -m modules.topology.viewer` stays clean."""
    if name in {"render_topology_html", "write_topology_html"}:
        from . import viewer
        return getattr(viewer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

from .threat import (ThreatIndicator, CommunicationObservation, ThreatFinding, ThreatReport,
                     correlate_indicators, build_behavioral_baseline, analyze_threats,
                     export_threat_workbench)

__all__ += ["ThreatIndicator", "CommunicationObservation", "ThreatFinding", "ThreatReport",
            "correlate_indicators", "build_behavioral_baseline", "analyze_threats",
            "export_threat_workbench"]

from .defense import (ResponseRecommendation, ResponsePlan, plan_response, FirewallRule, PolicyFinding, PolicyReport, analyze_firewall_rules, ContainmentPlan, plan_containment, RemediationTask, create_remediation_tasks, update_remediation_task, DefensiveValidation, validate_defense, DefenseReport, build_defense_report, export_defense_workbench)
__all__ += ["ResponseRecommendation", "ResponsePlan", "plan_response", "FirewallRule", "PolicyFinding", "PolicyReport", "analyze_firewall_rules", "ContainmentPlan", "plan_containment", "RemediationTask", "create_remediation_tasks", "update_remediation_task", "DefensiveValidation", "validate_defense", "DefenseReport", "build_defense_report", "export_defense_workbench"]
