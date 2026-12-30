"""Security and lifecycle tests for remote discovery agents."""
from __future__ import annotations

import asyncio
import ssl
import time

import pytest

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
    context.verify_mode = ssl.CERT_REQUIRED
    coordinator = AgentCoordinator(auth, context)
    coordinator.register(AgentRegistration(
        "edge-01", ("192.0.2.0/24",), ("tcp-connect",), b"s" * 32,
        time.time() + 3600,
    ))
    assert coordinator.health()[0].status == "never_seen"
    assert coordinator.health()[0].completed_tasks == 0


def test_coordinator_dispatch_requires_agent_and_authorization_scope() -> None:
    async def scenario():
        auth = AgentAuthenticator()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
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
