"""Independent Phase C fixtures for fingerprinting and network intelligence."""
import socket
import unittest

from modules.topology.discovery import DiscoveryObservation, DiscoveryResult, GatewayRoute
from modules.topology.intelligence import ServiceDependencyObservation, ServiceObservation, analyze_network
from modules.topology.models import ObservationEvidence


class NetworkIntelligenceTests(unittest.TestCase):
    def evidence(self, source="fixture"):
        return ObservationEvidence(source, "independent fixture")

    def test_hostname_fingerprint_is_explainable(self):
        result = DiscoveryResult(observations=(
            DiscoveryObservation("192.0.2.10", "responsive", "tcp-connect", 0.98,
                                hostname="edge-firewall-01", evidence=(self.evidence(),)),
        ))
        report = analyze_network(result, snapshot_id="fingerprint-firewall")
        fingerprint = report.device_fingerprints["192.0.2.10"]
        self.assertEqual(fingerprint["device_type"], "security_appliance")
        self.assertEqual(fingerprint["reason"], "hostname_pattern")
        self.assertEqual(fingerprint["classification"], "inferred")
        self.assertTrue(any(edge.relationship == "fingerprinted_as" for edge in report.graph.edges))
        devices = [node for node in report.graph.nodes if node.kind == "device"]
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].attributes["device_type"], "security_appliance")

    def test_mixed_device_types_and_ambiguous_fingerprint(self):
        names = {
            "192.0.2.61": "edge-router-01",
            "192.0.2.62": "core-switch-01",
            "192.0.2.63": "lab-printer-01",
            "192.0.2.64": "dev-workstation-01",
            "192.0.2.65": "office-camera-01",
            "192.0.2.66": "app-server-01",
            "192.0.2.67": "node-unknown-01",
        }
        observations = tuple(DiscoveryObservation(address, "responsive", "tcp-connect", 0.9,
            hostname=hostname, evidence=(self.evidence(),)) for address, hostname in names.items())
        report = analyze_network(DiscoveryResult(observations=observations), snapshot_id="mixed-devices")
        expected = {"router", "switch", "printer", "workstation", "iot", "server"}
        actual = {item["device_type"] for item in report.device_fingerprints.values()}
        self.assertTrue(expected.issubset(actual))
        self.assertEqual(report.device_fingerprints["192.0.2.67"]["device_type"], "unknown")
        self.assertEqual(report.device_fingerprints["192.0.2.67"]["confidence"], 0.0)
        printer = next(node for node in report.graph.nodes if node.kind == "device" and node.attributes.get("device_type") == "printer")
        self.assertIn("phase_c_fingerprint", printer.attributes)
    def test_vendor_and_service_combination_fingerprints(self):
        result = DiscoveryResult(observations=(
            DiscoveryObservation("192.0.2.11", "responsive", "tcp-connect", 0.98,
                                open_ports=(161, 443), evidence=(self.evidence(),)),
        ))
        report = analyze_network(result, snapshot_id="fingerprint-vendor",
                                 vendor_by_address={"192.0.2.11": "Cisco Systems"})
        self.assertEqual(report.device_fingerprints["192.0.2.11"]["device_type"], "network_appliance")

    def test_mac_oui_hint_contributes_to_device_fingerprint(self):
        result = DiscoveryResult(observations=(
            DiscoveryObservation("192.0.2.12", "responsive", "tcp-connect", 0.98,
                                evidence=(self.evidence(),)),
        ))
        report = analyze_network(result, snapshot_id="fingerprint-oui",
                                 mac_by_address={"192.0.2.12": "b8:27:eb:00:11:22"})
        fingerprint = report.device_fingerprints["192.0.2.12"]
        self.assertEqual(fingerprint["vendor_hint"], "Raspberry Pi")
        self.assertEqual(fingerprint["device_type"], "iot")

    def test_service_nodes_versions_and_exposure_findings(self):
        result = DiscoveryResult(observations=(
            DiscoveryObservation("192.0.2.20", "responsive", "tcp-connect", 0.98,
                                evidence=(self.evidence(),)),
        ))
        services = (
            ServiceObservation("192.0.2.20", 22, banner="OpenSSH_9.6p1 Ubuntu-3"),
            ServiceObservation("192.0.2.20", 23, banner="Telnet ready"),
            ServiceObservation("192.0.2.20", 2375, banner="Docker API"),
        )
        report = analyze_network(result, snapshot_id="service-intel", services=services)
        self.assertEqual(len(report.services), 3)
        ssh = next(item for item in report.services if item.port == 22)
        self.assertEqual(ssh.name, "ssh")
        self.assertEqual(ssh.version, "9.6p1")
        self.assertTrue(any(node.kind == "service" for node in report.graph.nodes))
        codes = {finding.code for finding in report.findings}
        self.assertIn("cleartext_remote_access", codes)
        self.assertIn("container_api_exposure_review", codes)

    def test_service_only_observation_builds_host_and_service_relationship(self):
        report = analyze_network(DiscoveryResult(), snapshot_id="service-only",
                                 services=(ServiceObservation("2001:db8::5", 443),))
        self.assertTrue(any(node.kind == "host" for node in report.graph.nodes))
        self.assertTrue(any(edge.relationship == "provides_service" for edge in report.graph.edges))

    def test_service_dependency_is_an_explicit_graph_relationship(self):
        services = (
            ServiceObservation("192.0.2.40", 443),
            ServiceObservation("192.0.2.41", 5432),
        )
        dependency = ServiceDependencyObservation(
            "192.0.2.40", 443, "192.0.2.41", 5432,
            confidence=0.73, classification="inferred",
            evidence=(self.evidence("dependency-fixture"),),
        )
        report = analyze_network(DiscoveryResult(), snapshot_id="dependency",
                                 services=services, dependencies=(dependency,))
        edge = next(edge for edge in report.graph.edges if edge.relationship == "depends_on_service")
        self.assertEqual(edge.classification, "inferred")
        self.assertEqual(edge.confidence, 0.73)

    def test_dependency_requires_known_service_endpoints(self):
        dependency = ServiceDependencyObservation("192.0.2.1", 443, "192.0.2.2", 5432)
        with self.assertRaises(ValueError):
            analyze_network(DiscoveryResult(), snapshot_id="missing-dependency", dependencies=(dependency,))

    def test_overlapping_subnets_are_reported_with_evidence(self):
        result = DiscoveryResult(networks=("192.0.2.0/24", "192.0.2.128/25", "2001:db8::/64"))
        report = analyze_network(result, snapshot_id="overlap")
        self.assertEqual(report.network_overlaps, (("192.0.2.0/24", "192.0.2.128/25"),))
        finding = next(f for f in report.findings if f.code == "overlapping_subnets")
        self.assertEqual(finding.severity, "medium")
        self.assertTrue(finding.evidence)

    def test_shared_subnet_peer_relationship_is_inferred_not_observed(self):
        result = DiscoveryResult(networks=("192.0.2.0/24",), observations=(
            DiscoveryObservation("192.0.2.70", "responsive", "tcp", 0.9, evidence=(self.evidence(),)),
            DiscoveryObservation("192.0.2.71", "responsive", "tcp", 0.9, evidence=(self.evidence(),)),
        ))
        report = analyze_network(result, snapshot_id="peer-correlation")
        edge = next(edge for edge in report.graph.edges if edge.relationship == "shares_subnet")
        self.assertEqual(edge.classification, "inferred")
        self.assertEqual(edge.confidence, 0.4)
        self.assertIn("192.0.2.0/24", edge.evidence[0].details["network"])
    def test_shared_gateway_relationship_is_explicitly_inferred(self):
        result = DiscoveryResult(
            networks=("192.0.2.0/24",),
            gateways=(GatewayRoute("192.0.2.1", socket.AF_INET, "eth0"),),
            observations=(DiscoveryObservation("192.0.2.50", "responsive", "tcp", 0.9,
                                               evidence=(self.evidence(),)),),
        )
        report = analyze_network(result, snapshot_id="gateway-correlation")
        edge = next(edge for edge in report.graph.edges if edge.relationship == "shares_default_gateway")
        self.assertEqual(edge.classification, "inferred")
        self.assertLess(edge.confidence, 1.0)

    def test_conflicting_service_banners_are_not_silently_discarded(self):
        services = (
            ServiceObservation("192.0.2.30", 443, banner="nginx/1.24.0"),
            ServiceObservation("192.0.2.30", 443, banner="Apache/2.4.58"),
        )
        report = analyze_network(DiscoveryResult(), snapshot_id="conflict", services=services)
        self.assertTrue(any(f.code == "conflicting_service_fingerprint" for f in report.findings))

    def test_unsafe_banner_and_invalid_ports_are_rejected(self):
        with self.assertRaises(ValueError):
            ServiceObservation("192.0.2.1", 0)
        with self.assertRaises(ValueError):
            ServiceObservation("192.0.2.1", 443, banner="bad\x00banner")
        with self.assertRaises(ValueError):
            analyze_network(DiscoveryResult(), snapshot_id="bad", vendor_by_address={"192.0.2.1": 4})

    def test_json_output_is_serializable_and_versioned(self):
        report = analyze_network(DiscoveryResult(networks=("2001:db8::/64",)),
                                 snapshot_id="json-output")
        rendered = report.to_dict()
        self.assertEqual(rendered["topology"]["topology_schema"]["version"], "1.0.0")
        self.assertIn("device_fingerprints", rendered)
        self.assertIn("findings", rendered)


if __name__ == "__main__":
    unittest.main()
