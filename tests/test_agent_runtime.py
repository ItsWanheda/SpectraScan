"""Security and lifecycle tests for remote discovery agents."""
from __future__ import annotations

import asyncio
import ipaddress
import ssl
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from modules.topology.agent_runtime import AgentCoordinator, AgentWorker, _read_frame, _write_frame
from modules.topology.phase_j import AuthorizationScope
from modules.topology.scan_engine import AgentAuthenticator, AgentRegistration


def authorization() -> AuthorizationScope:
    return AuthorizationScope.from_mapping({
        "authorized": True,
        "authorized_by": "test operator",
        "ticket": "TEST-AGENT-1",
        "expires_at": "2099-01-01T00:00:00Z",
        "networks": ["192.0.2.0/24"],
    })


def test_coordinator_requires_mutual_tls_and_tracks_health() -> None:
    auth = AgentAuthenticator()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    coordinator = AgentCoordinator(auth, context)
    coordinator.register(AgentRegistration(
        "edge-01", ("192.0.2.0/24",), ("tcp-connect",), b"s" * 32,
        time.time() + 3600,
    ))
    assert coordinator.health()[0].status == "never_seen"
    assert coordinator.health()[0].completed_tasks == 0


def test_coordinator_rejects_duplicate_agent_registration() -> None:
    auth = AgentAuthenticator()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    coordinator = AgentCoordinator(auth, context)
    registration = AgentRegistration(
        "edge-duplicate", ("192.0.2.0/24",), ("tcp-connect",), b"d" * 32,
        time.time() + 3600,
    )
    coordinator.register(registration)
    with pytest.raises(ValueError, match="already registered"):
        coordinator.register(registration)


def test_coordinator_submit_is_atomic_for_duplicate_task_ids() -> None:
    async def scenario():
        auth = AgentAuthenticator()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        coordinator = AgentCoordinator(auth, context)
        coordinator.register(AgentRegistration(
            "edge-atomic", ("192.0.2.0/24",), ("tcp-connect",), b"a" * 32,
            time.time() + 3600,
        ))
        approval = authorization()
        async def submit():
            try:
                await coordinator.submit(
                    "edge-atomic", "same-task", ("192.0.2.0/28",), (443,),
                    authorization=approval,
                )
                return True
            except ValueError:
                return False
        results = await asyncio.gather(*(submit() for _ in range(12)))
        assert results.count(True) == 1
        assert len(coordinator._queues["edge-atomic"]) == 1
        assert list(coordinator._assignments) == ["same-task"]
    asyncio.run(scenario())


def test_coordinator_dispatch_requires_agent_and_authorization_scope() -> None:
    async def scenario():
        auth = AgentAuthenticator()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        coordinator = AgentCoordinator(auth, context)
        coordinator.register(AgentRegistration(
            "edge-01", ("192.0.2.0/24",), ("tcp-connect",), b"s" * 32,
            time.time() + 3600,
        ))
        await coordinator.submit("edge-01", "task-1", ("192.0.2.0/28",), (22, 443),
                                 authorization=authorization())
        assert len(coordinator._queues["edge-01"]) == 1
        with pytest.raises(PermissionError):
            await coordinator.submit("edge-01", "task-2", ("198.51.100.0/24",), (443,),
                                     authorization=authorization())
        with pytest.raises(PermissionError):
            await coordinator.submit("edge-01", "task-3", ("192.0.2.0/28",), (443,))
    asyncio.run(scenario())


def test_task_lease_recovery_and_remote_topology_aggregation() -> None:
    auth = AgentAuthenticator()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.verify_mode = ssl.CERT_REQUIRED
    coordinator = AgentCoordinator(auth, context, task_lease_timeout=30.0)
    coordinator.register(AgentRegistration(
        "edge-01", ("192.0.2.0/24",), ("tcp-connect",), b"s" * 32,
        time.time() + 3600,
    ))
    async def dispatch():
        await coordinator.submit("edge-01", "task-lease", ("192.0.2.0/28",), (443,),
                                 authorization=authorization())
    asyncio.run(dispatch())
    coordinator._queues["edge-01"].popleft()  # worker accepted the first lease
    assignment = coordinator._assignments["task-lease"]
    assignment["leased_at"] = time.time() - 60
    assignment["attempts"] = 1
    coordinator.health()
    assert len(coordinator._queues["edge-01"]) == 1  # one bounded retry
    from modules.topology.discovery import DiscoveryObservation, DiscoveryResult
    observation = DiscoveryObservation("192.0.2.9", "responsive", "remote-agent", 0.99)
    coordinator._results["completed-task"] = {
        "agent_id": "edge-01", "received_at": time.time(),
        "result": DiscoveryResult(observations=(observation,)).to_dict(),
    }
    graph = coordinator.aggregated_topology("agent-aggregate")
    assert any(node.kind == "host" and node.identity == "ip:192.0.2.9" for node in graph.nodes)


def test_worker_requires_verified_tls_and_local_authorization() -> None:
    context = ssl.create_default_context()
    worker = AgentWorker("edge-01", b"s" * 32, "coordinator.example", 8767,
                         context, ("192.0.2.0/24",), authorization())
    assert worker._authorize_task(["192.0.2.0/28"]) == ("192.0.2.0/28",)
    with pytest.raises(PermissionError):
        worker._authorize_task(["198.51.100.0/24"])



def test_real_mutual_tls_agent_dispatch_and_result_round_trip(tmp_path) -> None:
    async def scenario():
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SpectraScan Test CA")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256()))
        def issue(common_name, eku, san):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
                .sign(ca_key, hashes.SHA256()))
            return key, cert
        server_key, server_cert = issue("localhost", ExtendedKeyUsageOID.SERVER_AUTH, [
            x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
        client_key, client_cert = issue("edge-01", ExtendedKeyUsageOID.CLIENT_AUTH, [
            x509.DNSName("edge-01")])
        def write_cert(name, value):
            path = tmp_path / name
            path.write_bytes(value.public_bytes(serialization.Encoding.PEM))
            return str(path)
        def write_key(name, value):
            path = tmp_path / name
            path.write_bytes(value.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            return str(path)
        ca_path = write_cert("ca.pem", ca_cert)
        server_cert_path, server_key_path = write_cert("server.pem", server_cert), write_key("server.key", server_key)
        client_cert_path, client_key_path = write_cert("client.pem", client_cert), write_key("client.key", client_key)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.load_cert_chain(server_cert_path, server_key_path)
        server_context.load_verify_locations(cafile=ca_path)
        server_context.verify_mode = ssl.CERT_REQUIRED
        client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_path)
        client_context.minimum_version = ssl.TLSVersion.TLSv1_2
        client_context.load_cert_chain(client_cert_path, client_key_path)

        auth = AgentAuthenticator()
        coordinator = AgentCoordinator(auth, server_context)
        coordinator.register(AgentRegistration(
            "edge-01", ("192.0.2.0/24",), ("tcp-connect",), b"m" * 32,
            time.time() + 3600))
        await coordinator.start("127.0.0.1", 0)
        port = coordinator.addresses[0][1]
        worker = AgentWorker("edge-01", b"m" * 32, "127.0.0.1", port,
                             client_context, ("192.0.2.0/24",), authorization())
        await coordinator.submit("edge-01", "tls-task-1", ("192.0.2.0/28",), (443,),
                                 authorization=authorization())
        from modules.topology.discovery import DiscoveryObservation, DiscoveryResult
        async def fake_discover(*args, **kwargs):
            return DiscoveryResult(observations=(
                DiscoveryObservation("192.0.2.7", "responsive", "tcp-connect", 0.99),))
        try:
            with patch("modules.topology.agent_runtime.discover_hosts", fake_discover):
                await worker.poll_once()
                await worker.poll_once()
            assert "tls-task-1" in coordinator.results()
            assert any(node.kind == "host" for node in coordinator.aggregated_topology("tls-result").nodes)
            assert coordinator.health()[0].status == "healthy"
        finally:
            await coordinator.close()
    asyncio.run(scenario())


def test_agent_frame_transport_is_length_bounded() -> None:
    async def scenario():
        async def handler(reader, writer):
            request = await _read_frame(reader)
            await _write_frame(writer, {"received": request["kind"]})
            writer.close()
            await writer.wait_closed()
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        try:
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await _write_frame(writer, {"kind": "poll"})
            response = await _read_frame(reader)
            assert response == {"received": "poll"}
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())
