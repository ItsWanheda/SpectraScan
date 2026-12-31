"""Independent fixtures for network discovery normalization and topology."""
import asyncio
import ipaddress
import socket
import unittest

from modules.topology.discovery import (
    DiscoveryObservation, DiscoveryResult, GatewayRoute, InterfaceAddress, NetworkInterface,
    build_topology, classify_device, collect_interfaces, derive_networks,
    normalize_scope, parse_linux_ipv4_routes, parse_linux_ipv6_routes,
    resolve_host_addresses, discover_hosts, merge_discovery_results, _scapy_ipv4_prefix,
)
from modules.topology.models import ObservationEvidence


class NetworkDiscoveryTests(unittest.TestCase):
    def test_ipv4_and_ipv6_addresses_derive_distinct_networks(self):
        interface = NetworkInterface("eth0", 2, addresses=(
            InterfaceAddress("192.0.2.10", 24, socket.AF_INET, "private"),
            InterfaceAddress("2001:db8:1::10", 64, socket.AF_INET6, "global"),
            InterfaceAddress("fe80::10", 64, socket.AF_INET6, "link_local"),
        ))
        self.assertEqual(derive_networks((interface,)), ("192.0.2.0/24", "2001:db8:1::/64"))
        self.assertEqual(len(derive_networks((interface,), include_link_local=True)), 3)

    def test_scapy_integer_ipv4_netmask_is_converted_to_prefix(self):
        self.assertEqual(_scapy_ipv4_prefix(0), 0)
        self.assertEqual(_scapy_ipv4_prefix(4294967040), 24)
        self.assertEqual(_scapy_ipv4_prefix(4294901760), 16)
        self.assertEqual(_scapy_ipv4_prefix(0xFFFFFFFF), 32)
        with self.assertRaises(ValueError):
            _scapy_ipv4_prefix(0xFFFFFF00 | 0x00000001)
        with self.assertRaises(ValueError):
            _scapy_ipv4_prefix(0x100000000)

    def test_interface_provider_is_normalized_and_sorted(self):
        def provider():
            return [
                {"name": "zeta", "index": 9, "is_up": True, "addresses": ()},
                {"name": "alpha", "index": 1, "is_up": False, "addresses": ()},
            ]
        result = collect_interfaces(provider)
        self.assertEqual([item.name for item in result], ["alpha", "zeta"])

    def test_linux_ipv4_default_gateway_fixture(self):
        fixture = (
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
            "eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n"
            "eth0 0002A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0\n"
        )
        routes = parse_linux_ipv4_routes(fixture)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].gateway, "192.168.2.1")
        self.assertEqual(routes[0].interface, "eth0")

    def test_linux_ipv6_default_gateway_fixture(self):
        gateway = "fe800000000000000000000000000001"
        fixture = f"00000000000000000000000000000000 00 00000000000000000000000000000000 00 {gateway} 00000064 00000000 00000000 00000001 eth0\n"
        routes = parse_linux_ipv6_routes(fixture)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].gateway, "fe80::1")
        self.assertEqual(routes[0].family, socket.AF_INET6)

    def test_scope_is_explicit_and_bounded(self):
        self.assertEqual(normalize_scope(["192.0.2.5", "2001:db8::/126"]),
                         ("192.0.2.5/32", "2001:db8::/126"))
        with self.assertRaises(ValueError):
            normalize_scope(["0.0.0.0/0"])
        with self.assertRaises(ValueError):
            normalize_scope(["192.0.2.0/24"], max_targets=10)

    def test_dns_resolution_retains_a_and_aaaa(self):
        rows = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.8", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::8", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.8", 0)),
        ]
        self.assertEqual(resolve_host_addresses("fixture.example", resolver=lambda *args: rows),
                         ("192.0.2.8", "2001:db8::8"))

    def test_classification_is_explainable_and_conservative(self):
        self.assertEqual(classify_device(hostname="edge-router-01")[0], "router")
        self.assertEqual(classify_device(open_ports=(22, 443))[0], "server")
        self.assertEqual(classify_device(hostname="unknown-node")[0], "unknown")

    def test_invalid_families_prefixes_and_confidence_are_rejected(self):
        with self.assertRaises(ValueError):
            InterfaceAddress("192.0.2.1", 64, socket.AF_INET)
        with self.assertRaises(ValueError):
            GatewayRoute("2001:db8::1", socket.AF_INET)
        with self.assertRaises(ValueError):
            DiscoveryObservation("192.0.2.1", "responsive", "tcp", 1.1)

    def test_topology_preserves_evidence_and_links_interface_subnet_gateway(self):
        evidence = ObservationEvidence("fixture", "fixture capture")
        interface = NetworkInterface("eth0", 2, addresses=(
            InterfaceAddress("192.0.2.10", 24, socket.AF_INET, "private"),
        ))
        result = DiscoveryResult(
            interfaces=(interface,),
            gateways=(GatewayRoute("192.0.2.1", socket.AF_INET, "eth0"),),
            networks=("192.0.2.0/24",),
            observations=(DiscoveryObservation("192.0.2.20", "responsive", "tcp-connect", 0.9,
                                               evidence=(evidence,)),),
        )
        graph = build_topology(result, snapshot_id="fixture-snapshot")
        self.assertTrue(any(node.kind == "gateway" for node in graph.nodes))
        self.assertTrue(any(edge.relationship == "default_gateway" for edge in graph.edges))
        self.assertTrue(any(edge.relationship == "member_of" for edge in graph.edges))
        self.assertTrue(all(edge.evidence for edge in graph.edges if edge.classification == "observed"))
        self.assertEqual(graph.to_dict()["topology_schema"]["name"], "spectrascan-network-topology")

    def test_merge_keeps_local_and_active_discovery_facts(self):
        local = DiscoveryResult(networks=("192.0.2.0/24",))
        active = DiscoveryResult(observations=(
            DiscoveryObservation("192.0.2.8", "responsive", "tcp-connect", 0.98,
                                evidence=(ObservationEvidence("fixture", "tcp-connect"),)),
        ))
        merged = merge_discovery_results(local, active)
        self.assertEqual(merged.networks, ("192.0.2.0/24",))
        self.assertEqual(merged.observations[0].address, "192.0.2.8")

    def test_open_port_evidence_drives_low_confidence_server_heuristic(self):
        observation = DiscoveryObservation(
            "192.0.2.50", "responsive", "tcp-connect", 0.98,
            evidence=(ObservationEvidence("fixture", "tcp-connect"),),
            open_ports=(22, 443),
        )
        graph = build_topology(DiscoveryResult(observations=(observation,)),
                               snapshot_id="port-classification")
        device = next(node for node in graph.nodes if node.kind == "device")
        self.assertEqual(device.attributes["device_type"], "server")
        self.assertEqual(device.classification, "inferred")
        self.assertEqual(device.confidence, 0.87)

    def test_merge_preserves_all_duplicate_observation_evidence(self):
        first = DiscoveryObservation(
            "192.0.2.9", "unknown", "tcp-connect", 0.25,
            evidence=(ObservationEvidence("run-a", "tcp-connect"),),
        )
        second = DiscoveryObservation(
            "192.0.2.9", "responsive", "tcp-connect", 0.98,
            evidence=(ObservationEvidence("run-b", "tcp-connect"),),
            open_ports=(443,),
        )
        merged = merge_discovery_results(
            DiscoveryResult(observations=(first,)),
            DiscoveryResult(observations=(second,)),
        )
        observation = merged.observations[0]
        self.assertEqual(observation.status, "responsive")
        self.assertEqual(observation.open_ports, (443,))
        self.assertEqual({item.source for item in observation.evidence}, {"run-a", "run-b"})

    def test_service_banners_are_collected_and_fingerprint_os(self):
        async def handler(reader, writer):
            writer.write(b"SSH-2.0-OpenSSH_9.0 Ubuntu\\r\\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        async def scenario():
            servers = [await asyncio.start_server(handler, "127.0.0.1", 0) for _ in range(2)]
            try:
                ports = tuple(server.sockets[0].getsockname()[1] for server in servers)
                result = await discover_hosts(["127.0.0.1/32"], ports=ports, timeout=0.5)
                observation = result.observations[0]
                self.assertEqual(len(observation.service_banners), 2)
                self.assertTrue(all("OpenSSH" in banner for banner in observation.service_banners))
                self.assertEqual(observation.os_family, "linux_unix")
            finally:
                for server in servers:
                    server.close()
                    await server.wait_closed()
        asyncio.run(scenario())

    def test_stable_identity_reconciliation_merges_only_non_conflicting_assets(self):
        evidence = ObservationEvidence("agent", "authenticated remote observation")
        first = DiscoveryObservation("192.0.2.10", "responsive", "agent", 0.99,
            evidence=(evidence,), mac_address="aa:bb:cc:dd:ee:ff", machine_id="machine-a")
        second = DiscoveryObservation("192.0.2.11", "responsive", "agent", 0.99,
            evidence=(evidence,), mac_address="AA:BB:CC:DD:EE:FF", machine_id="machine-a")
        conflicting = DiscoveryObservation("192.0.2.12", "responsive", "agent", 0.99,
            evidence=(evidence,), mac_address="aa:bb:cc:dd:ee:ff", machine_id="machine-b")
        graph = build_topology(DiscoveryResult(observations=(first, second, conflicting)),
                               snapshot_id="identity-reconciliation")
        hosts = [node for node in graph.nodes if node.kind == "host"]
        self.assertEqual(len(hosts), 2)
        merged = next(node for node in hosts if "192.0.2.10" in node.attributes.get("addresses", []))
        self.assertEqual(set(merged.attributes["addresses"]), {"192.0.2.10", "192.0.2.11"})
        self.assertEqual(len(graph.metadata["identity_correlations"]), 1)

    def test_inferred_device_classification_does_not_claim_observation(self):
        evidence = ObservationEvidence("fixture", "hostname banner")
        result = DiscoveryResult(
            observations=(DiscoveryObservation("192.0.2.40", "responsive", "banner", 0.8,
                                               hostname="lab-printer", evidence=(evidence,)),)
        )
        graph = build_topology(result, snapshot_id="classification-fixture")
        device = next(node for node in graph.nodes if node.kind == "device")
        self.assertEqual(device.attributes["device_type"], "printer")
        self.assertEqual(device.classification, "inferred")
        edge = next(edge for edge in graph.edges if edge.relationship == "classified_as")
        self.assertEqual(edge.classification, "inferred")
        self.assertLess(edge.confidence, 1.0)


class ActiveHostDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_ipv4_scope_finds_local_tcp_listener(self):
        async def handler(reader, writer):
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        try:
            port = server.sockets[0].getsockname()[1]
            result = await discover_hosts(["127.0.0.1/32"], ports=(port,), timeout=0.5, concurrency=1)
            self.assertEqual(len(result.observations), 1)
            observation = result.observations[0]
            self.assertEqual(observation.status, "responsive")
            self.assertEqual(observation.confidence, 0.98)
            self.assertEqual(observation.evidence[0].details["responsive_ports"], [port])
            self.assertEqual(observation.open_ports, (port,))
        finally:
            server.close()
            await server.wait_closed()

    async def test_explicit_ipv6_scope_finds_local_tcp_listener(self):
        async def handler(reader, writer):
            writer.close()
            await writer.wait_closed()

        try:
            server = await asyncio.start_server(handler, "::1", 0, family=socket.AF_INET6)
        except OSError:
            self.skipTest("IPv6 loopback is unavailable on this runner")
        try:
            port = server.sockets[0].getsockname()[1]
            result = await discover_hosts(["::1/128"], ports=(port,), timeout=0.5)
            self.assertEqual(len(result.observations), 1)
            self.assertEqual(result.observations[0].status, "responsive")
            self.assertEqual(ipaddress.ip_address(result.observations[0].address).version, 6)
        finally:
            server.close()
            await server.wait_closed()

    async def test_probe_budget_and_port_validation(self):
        with self.assertRaises(ValueError):
            await discover_hosts(["192.0.0.0/21"], ports=tuple(range(1, 65)))
        with self.assertRaises(ValueError):
            await discover_hosts(["192.0.2.1"], ports=(0,))

    async def test_rate_limit_configuration_is_validated(self):
        with self.assertRaises(ValueError):
            await discover_hosts(["127.0.0.1/32"], ports=(9,), rate_per_second=0)


if __name__ == "__main__":
    unittest.main()
