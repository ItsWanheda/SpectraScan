"""Contract, authorization and process integration tests for the Python/Go bridge."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from modules.topology.event_stream import MAX_EVENT_BYTES, DiscoveryEventHub
from modules.topology.go_engine import (
    BRIDGE_SCHEMA_VERSION,
    GO_DISCOVERY_SCHEMA,
    GoEngineAdapter,
    GoEngineConfig,
    GoEngineProtocolError,
    _graph_event_batches,
    _parse_report,
    _prepare_authorized_scope,
)
from modules.topology.phase_j import AuthorizationScope


OBSERVED_AT = "2026-12-30T12:00:00Z"


def authorization(*, networks=None, targets=None):
    return {
        "authorized": True,
        "authorized_by": "SpectraScan integration test",
        "ticket": "TEST-K10-01",
        "purpose": "Loopback-only bridge integration fixture",
        "expires_at": "2035-01-01T00:00:00Z",
        "networks": list(["192.0.2.1/32"] if networks is None else networks),
        "targets": list([] if targets is None else targets),
    }


def discovery_report(*, address="192.0.2.1", snapshot="go-k10-fixture"):
    return {
        "schema": GO_DISCOVERY_SCHEMA,
        "engine_version": "0.1.0-dev",
        "status": "completed",
        "snapshot_id": snapshot,
        "started_at": OBSERVED_AT,
        "completed_at": "2026-12-30T12:00:01Z",
        "authorization": {
            "authorized_by": "SpectraScan integration test",
            "ticket": "TEST-K10-01",
            "purpose": "Loopback-only bridge integration fixture",
            "expires_at": "2035-01-01T00:00:00Z",
            "approved_networks": [f"{address}/32"],
        },
        "requested_scopes": [f"{address}/32"],
        "targets": [{
            "address": address,
            "status": "responsive",
            "methods": ["tcp_connect_response"],
            "hostname": "fixture.example",
            "mac_address": "02:00:00:00:00:01",
            "vendor": "Example Vendor",
            "tcp_responses": [
                {"port": 443, "state": "connected"},
                {"port": 22, "state": "refused"},
            ],
            "services": [{
                "port": 443,
                "transport": "tcp",
                "service": "https",
                "fingerprint": "nginx/1.24.0",
                "confidence": "high",
                "confirmed": True,
                "exposure_status": "not_evaluated",
                "tls": {
                    "version": "TLS 1.3",
                    "cipher_suite": "TLS_AES_128_GCM_SHA256",
                    "certificate_subject": "CN=fixture.example",
                    "certificate_issuer": "CN=fixture CA",
                    "not_before": OBSERVED_AT,
                    "not_after": "2027-12-30T12:00:00Z",
                    "san_count": 1,
                    "chain_verified": True,
                    "findings": [],
                },
            }],
            "device_profile": {
                "schema_version": "1.0.0",
                "device_type": "server",
                "os_family": "linux_unix",
                "classification": "inferred",
                "confidence": 0.82,
                "os_confidence": 0.76,
                "signals": ["server_service_fingerprint"],
                "evidence": [{
                    "source": "spectrascan_go_device_intelligence",
                    "method": "conservative_fingerprint_correlation",
                    "observed_at": OBSERVED_AT,
                    "details": {"device_type": "server", "authoritative_identity": False},
                }],
            },
            "evidence": [
                {
                    "source": "spectrascan_go_discovery",
                    "method": "tcp_connect_response",
                    "observed_at": OBSERVED_AT,
                    "details": {"port": 443, "outcome": "connected"},
                },
                {
                    "source": "spectrascan_go_discovery",
                    "method": "tcp_connect_response",
                    "observed_at": OBSERVED_AT,
                    "details": {"port": 22, "outcome": "refused"},
                },
                {
                    "source": "spectrascan_go_discovery",
                    "method": "service_fingerprint",
                    "observed_at": OBSERVED_AT,
                    "details": {"port": 443, "service": "https", "fingerprint": "nginx/1.24.0"},
                },
                {
                    "source": "spectrascan_go_discovery",
                    "method": "tls_handshake",
                    "observed_at": OBSERVED_AT,
                    "details": {"port": 443, "version": "TLS 1.3"},
                },
            ],
        }],
        "interfaces": [],
        "warnings": [],
        "topology": {"nodes": [], "edges": []},
        "events": [{
            "event_id": "event-k10-1",
            "sequence": 1,
            "snapshot_id": snapshot,
            "event_type": "service_identified",
            "observed_at": OBSERVED_AT,
            "target": address,
            "classification": "observed",
            "source": "spectrascan_go_discovery",
            "method": "service_fingerprint",
            "details": {"port": 443},
            "evidence": [],
        }],
        "events_truncated": False,
    }


class FakeProcess:
    def __init__(self, returncode=0):
        self.returncode = returncode

    async def communicate(self):
        return b"", b""

    async def wait(self):
        return self.returncode

    def terminate(self):
        self.returncode = -1

    def kill(self):
        self.returncode = -9


class GoEngineContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_large_topology_events_are_chunked_below_sse_limit(self):
        class Row:
            def __init__(self, value):
                self.value = value
            def to_dict(self):
                return self.value

        class Graph:
            nodes = [Row({"id": f"node-{index}", "metadata": "n" * 15000})
                     for index in range(90)]
            edges = [Row({"id": f"edge-{index}", "metadata": "e" * 15000})
                     for index in range(100)]

        batches = list(_graph_event_batches(Graph()))
        self.assertGreater(len(batches), 1)
        self.assertEqual(sum(len(nodes) for nodes, _ in batches), 90)
        self.assertEqual(sum(len(edges) for _, edges in batches), 100)
        for nodes, edges in batches:
            payload = {"engine": "go", "snapshot_id": "snapshot-" + "x" * 64,
                       "nodes": nodes, "edges": edges}
            size = len(json.dumps(payload, ensure_ascii=False,
                                  separators=(",", ":"), allow_nan=False).encode("utf-8"))
            self.assertLessEqual(size, MAX_EVENT_BYTES)

    async def test_ipv4_scope_expansion_matches_go_network_broadcast_rules(self):
        approval = AuthorizationScope.from_mapping(authorization(networks=["192.0.2.0/24"]))
        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["192.0.2.0/29"], approval, max_targets=64, resolver=socket.getaddrinfo,
        )
        self.assertEqual(scopes, ("192.0.2.0/29",))
        self.assertEqual(targets, tuple(f"192.0.2.{value}" for value in range(1, 7)))
        self.assertEqual(allowed, ("192.0.2.0/24",))
        self.assertEqual(dict(names), {})

    async def test_scope_outside_authorization_is_rejected_before_process_launch(self):
        approval = AuthorizationScope.from_mapping(authorization(networks=["192.0.2.0/24"]))
        with self.assertRaises(PermissionError):
            await _prepare_authorized_scope(
                ["198.51.100.8"], approval, max_targets=64, resolver=socket.getaddrinfo,
            )

    async def test_authorized_hostname_is_resolved_and_pinned_to_numeric_targets(self):
        approval = AuthorizationScope.from_mapping(authorization(networks=[], targets=["lab.example"]))

        def resolver(host, _port, _family, _kind):
            self.assertEqual(host, "lab.example")
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.10", 0))]

        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["lab.example"], approval, max_targets=64, resolver=resolver,
        )
        self.assertEqual(scopes, ("192.0.2.10/32",))
        self.assertEqual(targets, ("192.0.2.10",))
        self.assertEqual(allowed, ("192.0.2.10/32",))
        self.assertEqual(names["192.0.2.10"], ("lab.example",))

    async def test_hostname_dns_answer_outside_approved_network_is_rejected(self):
        approval = AuthorizationScope.from_mapping(authorization(networks=["192.0.2.0/24"]))

        def resolver(_host, _port, _family, _kind):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("198.51.100.7", 0))]

        with self.assertRaises(PermissionError):
            await _prepare_authorized_scope(
                ["host.example"], approval, max_targets=64, resolver=resolver,
            )

    async def test_interface_parser_treats_negative_platform_mtu_as_unknown(self):
        from modules.topology.go_engine import _parse_interfaces
        interfaces = _parse_interfaces([{
            "name": "Loopback Pseudo-Interface",
            "index": 1,
            "mtu": -1,
            "up": True,
            "addresses": [],
        }])
        self.assertEqual(len(interfaces), 1)
        self.assertIsNone(interfaces[0].mtu)

    async def test_versioned_report_preserves_open_ports_service_tls_and_provenance(self):
        approval = AuthorizationScope.from_mapping(authorization())
        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["192.0.2.1"], approval, max_targets=1, resolver=socket.getaddrinfo,
        )
        parsed = _parse_report(
            discovery_report(),
            expected_scopes=scopes,
            expected_targets=targets,
            authorized_by=approval.authorized_by,
            ticket=approval.ticket,
            purpose=approval.purpose,
            expires_at=approval.expires_at,
            approved_networks=allowed,
            hostname_map=names,
        )
        self.assertEqual(parsed.bridge_schema, BRIDGE_SCHEMA_VERSION)
        self.assertEqual(parsed.status, "completed")
        self.assertEqual(len(parsed.discovery.observations), 1)
        self.assertIn("192.0.2.1/32", parsed.discovery.networks)
        observation = parsed.discovery.observations[0]
        self.assertEqual(observation.status, "responsive")
        self.assertEqual(observation.open_ports, (443,))
        self.assertEqual(observation.hostname, "fixture.example")
        self.assertEqual(observation.os_family, "linux_unix")
        self.assertTrue(any(item.method == "tls_handshake" for item in observation.evidence))
        self.assertEqual(len(parsed.services), 1)
        self.assertIn("nginx/1.24.0", parsed.services[0].banner)
        self.assertTrue(any(item.method == "tls_handshake_result" for item in parsed.services[0].evidence))
        self.assertTrue(any(item.method == "device_profile_inferred" for item in observation.evidence))
        self.assertTrue(parsed.events)
        intelligence = parsed.analyze()
        self.assertTrue(any(node.kind == "service" for node in intelligence.graph.nodes))
        self.assertEqual(parsed.vendor_by_address["192.0.2.1"], "Example Vendor")
        self.assertEqual(intelligence.device_fingerprints["192.0.2.1"]["vendor_hint"], "Example Vendor")
        service = next(item for item in intelligence.services if item.port == 443)
        self.assertEqual(service.address, "192.0.2.1")

    async def test_protocol_rejects_unversioned_or_out_of_scope_report(self):
        approval = AuthorizationScope.from_mapping(authorization())
        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["192.0.2.1"], approval, max_targets=1, resolver=socket.getaddrinfo,
        )
        report = discovery_report()
        report["schema"] = "unknown/99"
        with self.assertRaises(GoEngineProtocolError):
            _parse_report(report, expected_scopes=scopes, expected_targets=targets,
                          authorized_by=approval.authorized_by, ticket=approval.ticket,
                          purpose=approval.purpose, expires_at=approval.expires_at,
                          approved_networks=allowed, hostname_map=names)
        report = discovery_report()
        report["targets"][0]["address"] = "198.51.100.7"
        with self.assertRaises(GoEngineProtocolError):
            _parse_report(report, expected_scopes=scopes, expected_targets=targets,
                          authorized_by=approval.authorized_by, ticket=approval.ticket,
                          purpose=approval.purpose, expires_at=approval.expires_at,
                          approved_networks=allowed, hostname_map=names)

    async def test_report_rejects_responsive_without_direct_evidence(self):
        approval = AuthorizationScope.from_mapping(authorization())
        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["192.0.2.1"], approval, max_targets=1, resolver=socket.getaddrinfo,
        )
        report = discovery_report()
        report["targets"][0]["evidence"] = [
            item for item in report["targets"][0]["evidence"]
            if item["method"] not in {"tcp_connect_response", "icmp_echo", "arp_reply"}
        ]
        with self.assertRaises(GoEngineProtocolError):
            _parse_report(
                report, expected_scopes=scopes, expected_targets=targets,
                authorized_by=approval.authorized_by, ticket=approval.ticket,
                purpose=approval.purpose, expires_at=approval.expires_at,
                approved_networks=allowed, hostname_map=names,
            )

    async def test_process_adapter_writes_ephemeral_authorization_and_replays_python_events(self):
        approval = authorization()
        raw_report = discovery_report()
        captured = {}

        async def fake_process_factory(*command, **kwargs):
            captured["command"] = command
            authorization_path = Path(command[command.index("--authorization") + 1])
            report_path = Path(command[command.index("--output") + 1])
            captured["authorization"] = json.loads(authorization_path.read_text(encoding="utf-8"))
            report_path.write_text(json.dumps(raw_report), encoding="utf-8")
            return FakeProcess()

        config = GoEngineConfig(
            ports=(443,), timeout=0.2, scan_timeout=5, workers=1, max_targets=1,
            rate_per_second=100, burst=5, enable_arp=False, enable_icmp=False,
            enable_neighbor_cache=False, enable_reverse_dns=False,
            enable_service_identification=True,
        )
        adapter = GoEngineAdapter(
            sys.executable, config=config, process_factory=fake_process_factory,
        )
        hub = DiscoveryEventHub(queue_size=16)
        channel = hub.subscribe()
        result = await adapter.discover(
            ["192.0.2.1"], approval, local_discovery=False, event_hub=hub,
        )
        events = []
        while not channel.empty():
            events.append(channel.get_nowait())
        hub.close()
        self.assertEqual(result.status, "completed")
        self.assertEqual(captured["authorization"]["authorized"], True)
        self.assertEqual(captured["authorization"]["ticket"], "TEST-K10-01")
        self.assertIn("--overwrite", captured["command"])
        self.assertEqual([name for name, _ in events], ["progress", "asset", "progress", "complete"])

    async def test_partial_discovery_is_not_promoted_to_unresponsive(self):
        approval = AuthorizationScope.from_mapping(authorization())
        scopes, targets, allowed, names = await _prepare_authorized_scope(
            ["192.0.2.1"], approval, max_targets=1, resolver=socket.getaddrinfo,
        )
        report = discovery_report()
        report["status"] = "partial"
        report["targets"][0]["status"] = "not_attempted"
        report["targets"][0]["evidence"] = []
        report["targets"][0]["tcp_responses"] = []
        report["targets"][0]["services"] = []
        report["events"] = []
        parsed = _parse_report(
            report, expected_scopes=scopes, expected_targets=targets,
            authorized_by=approval.authorized_by, ticket=approval.ticket,
            purpose=approval.purpose, expires_at=approval.expires_at,
            approved_networks=allowed, hostname_map=names,
        )
        self.assertEqual(parsed.status, "partial")
        self.assertEqual(parsed.discovery.observations[0].status, "unknown")

    async def test_invalid_go_profile_limits_are_rejected(self):
        with self.assertRaises(ValueError):
            GoEngineConfig(ports=tuple(range(1, 10)))
        with self.assertRaises(ValueError):
            GoEngineConfig(rate_per_second=1001)
        with self.assertRaises(ValueError):
            GoEngineConfig(max_targets=4097)


class GoEngineRuntimeIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(os.environ.get("SPECTRASCAN_GO_ENGINE"), "Go engine binary is not built in this environment")
    async def test_go_binary_scans_only_an_explicitly_authorized_loopback_target(self):
        async def handler(reader, writer):
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        try:
            port = server.sockets[0].getsockname()[1]
            config = GoEngineConfig(
                ports=(port,), timeout=0.5, scan_timeout=15, workers=1, max_targets=1,
                rate_per_second=1000, burst=5, enable_arp=False, enable_icmp=False,
                enable_neighbor_cache=False, enable_reverse_dns=False,
                enable_service_identification=False,
            )
            result = await GoEngineAdapter(config=config).discover(
                ["127.0.0.1"],
                authorization(networks=["127.0.0.1/32"]),
                local_discovery=False,
            )
            self.assertEqual(result.status, "completed")
            observation = result.discovery.observations[0]
            self.assertEqual(observation.address, "127.0.0.1")
            self.assertEqual(observation.status, "responsive")
            self.assertIn(port, observation.open_ports)
            self.assertTrue(any(item.method == "tcp_connect_response" for item in observation.evidence))
        finally:
            server.close()
            await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
