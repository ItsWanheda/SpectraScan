"""Mutually authenticated remote discovery agents and bounded task aggregation.

The transport is TLS-only. Each agent additionally authenticates every framed
message with an expiring HMAC credential. Tasks are data-only TCP discovery
requests; remote agents never execute supplied commands or arbitrary code.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import secrets
import ssl
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .discovery import discover_hosts
from .phase_j import AuthorizationScope
from .scan_engine import AgentAuthenticator, AgentRegistration, validate_scope

MAX_FRAME = 8_388_608
MAX_TASK_TARGETS = 4096
MAX_TASKS = 1000
MAX_AGGREGATE_BYTES = 128 * 1024 * 1024


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _signature(secret: bytes, agent_id: str, timestamp: int, nonce: str,
               payload: Mapping[str, Any]) -> str:
    body = _canonical({"agent_id": agent_id, "timestamp": timestamp,
                       "nonce": nonce, "payload": dict(payload)})
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def _envelope(agent_id: str, secret: bytes, payload: Mapping[str, Any]) -> dict[str, Any]:
    timestamp = int(time.time())
    nonce = secrets.token_urlsafe(24)
    return {"agent_id": agent_id, "timestamp": timestamp, "nonce": nonce,
            "payload": dict(payload),
            "signature": _signature(secret, agent_id, timestamp, nonce, payload)}


async def _read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    header = await reader.readexactly(4)
    size = int.from_bytes(header, "big")
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("agent frame size is outside the permitted limit")
    raw = await reader.readexactly(size)
    value = json.loads(raw.decode("utf-8"),
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))
    if not isinstance(value, dict):
        raise ValueError("agent frame must contain a JSON object")
    return value


async def _write_frame(writer: asyncio.StreamWriter, value: Mapping[str, Any]) -> None:
    raw = _canonical(value)
    if not 1 <= len(raw) <= MAX_FRAME:
        raise ValueError("agent frame exceeds the permitted size")
    writer.write(len(raw).to_bytes(4, "big") + raw)
    await writer.drain()


@dataclass(frozen=True)
class AgentHealth:
    agent_id: str
    status: str
    last_seen: Optional[float]
    completed_tasks: int
    failed_tasks: int

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "status": self.status,
                "last_seen": self.last_seen, "completed_tasks": self.completed_tasks,
                "failed_tasks": self.failed_tasks}


class AgentCoordinator:
    """TLS-only task coordinator with strict per-agent scope and result validation."""
    def __init__(self, authenticator: AgentAuthenticator, tls_context: ssl.SSLContext,
                 *, health_timeout: float = 90.0,
                 task_lease_timeout: float = 3600.0) -> None:
        if not isinstance(authenticator, AgentAuthenticator):
            raise ValueError("AgentAuthenticator is required")
        if (not isinstance(tls_context, ssl.SSLContext) or
                tls_context.verify_mode != ssl.CERT_REQUIRED or
                tls_context.minimum_version < ssl.TLSVersion.TLSv1_2):
            raise ValueError("agent server TLS context must require verified client certificates and TLS 1.2+")
        if not 5.0 <= float(health_timeout) <= 3600.0:
            raise ValueError("health_timeout must be between 5 and 3600 seconds")
        if not 30.0 <= float(task_lease_timeout) <= 86400.0:
            raise ValueError("task_lease_timeout must be between 30 and 86400 seconds")
        self.authenticator, self.tls_context = authenticator, tls_context
        self.health_timeout = float(health_timeout)
        self.task_lease_timeout = float(task_lease_timeout)
        self._queues: dict[str, deque[dict[str, Any]]] = {}
        self._assignments: dict[str, dict[str, Any]] = {}
        self._health: dict[str, dict[str, Any]] = {}
        self._results: dict[str, dict[str, Any]] = {}
        self._result_bytes = 0
        self._server: Optional[asyncio.AbstractServer] = None
        self._lock = asyncio.Lock()

    def register(self, registration: AgentRegistration) -> None:
        if (not isinstance(registration, AgentRegistration)
                or not isinstance(registration.agent_id, str)):
            raise ValueError("agent registration with a string ID is required")
        if registration.agent_id in self._queues:
            raise ValueError("agent is already registered with this coordinator")
        self.authenticator.register(registration)
        self._queues[registration.agent_id] = deque()
        self._health[registration.agent_id] = {
            "last_seen": None, "completed_tasks": 0, "failed_tasks": 0}

    async def start(self, host: str, port: int) -> None:
        if self._server is not None:
            raise RuntimeError("agent coordinator is already running")
        self._server = await asyncio.start_server(
            self._handle, host, port, ssl=self.tls_context,
            limit=MAX_FRAME + 4)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    @property
    def addresses(self) -> tuple[Any, ...]:
        return tuple(sock.getsockname() for sock in (self._server.sockets if self._server else ()))

    async def submit(self, agent_id: str, task_id: str, scope: tuple[str, ...],
                     ports: tuple[int, ...], *, timeout: float = 0.8,
                     rate_per_second: float = 100.0,
                     authorization: Optional[AuthorizationScope] = None) -> None:
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("agent_id must be a non-empty string")
        if not isinstance(task_id, str) or not task_id or len(task_id) > 128:
            raise ValueError("task_id must contain 1..128 characters")
        if not self.authenticator.supports(agent_id, "tcp-connect"):
            raise PermissionError("agent is not registered for TCP discovery")
        if not isinstance(authorization, AuthorizationScope):
            raise PermissionError("a valid local authorization record is required for every remote task")
        if not isinstance(scope, (tuple, list)):
            raise ValueError("task scope must be an array of IP/CIDR entries")
        scope = validate_scope(scope, max_targets=MAX_TASK_TARGETS)
        authorized = self.authenticator.authorize_scope(agent_id, scope)
        for value in authorized:
            network = ipaddress.ip_network(value)
            addresses = (network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts()
            for address in addresses:
                authorization.check(str(address))
        if not isinstance(ports, (tuple, list)) or not ports or len(ports) > 64:
            raise ValueError("task ports must contain 1..64 TCP ports")
        if any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports):
            raise ValueError("task ports must be valid TCP ports")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.05 <= float(timeout) <= 10:
            raise ValueError("task timeout must be between 0.05 and 10 seconds")
        if isinstance(rate_per_second, bool) or not isinstance(rate_per_second, (int, float)) or not 0.1 <= float(rate_per_second) <= 100000:
            raise ValueError("task rate must be between 0.1 and 100000")
        async with self._lock:
            # Recheck mutable coordinator state under the lock so concurrent
            # submissions cannot overwrite assignments or exceed task capacity.
            if task_id in self._assignments or task_id in self._results:
                raise ValueError("task_id already exists")
            if len(self._assignments) + len(self._results) >= MAX_TASKS:
                raise ValueError("coordinator task capacity reached")
            task = {"kind": "discover", "task_id": task_id, "scope": list(authorized),
                    "ports": sorted(set(ports)), "timeout": float(timeout),
                    "rate_per_second": float(rate_per_second)}
            self._assignments[task_id] = {"agent_id": agent_id, "scope": authorized,
                "task": task, "leased_at": None, "attempts": 0}
            self._queues[agent_id].append(task)

    def _requeue_expired_tasks(self) -> None:
        now = time.time()
        for task_id, assignment in tuple(self._assignments.items()):
            leased_at = assignment["leased_at"]
            if leased_at is None or now - leased_at <= self.task_lease_timeout:
                continue
            agent_id = assignment["agent_id"]
            if assignment["attempts"] < 3:
                assignment["leased_at"] = None
                self._queues[agent_id].append(dict(assignment["task"]))
            else:
                self._health[agent_id]["failed_tasks"] += 1
                self._assignments.pop(task_id, None)

    def health(self) -> tuple[AgentHealth, ...]:
        self._requeue_expired_tasks()
        now = time.time()
        rows = []
        for agent_id, value in sorted(self._health.items()):
            last = value["last_seen"]
            status = "never_seen" if last is None else "healthy" if now - last <= self.health_timeout else "stale"
            rows.append(AgentHealth(agent_id, status, last,
                                    value["completed_tasks"], value["failed_tasks"]))
        return tuple(rows)

    def results(self) -> Mapping[str, Mapping[str, Any]]:
        return {key: dict(value) for key, value in self._results.items()}

    def aggregated_topology(self, snapshot_id: str):
        """Reconcile validated remote observations into one canonical graph."""
        from .discovery import DiscoveryObservation, DiscoveryResult, build_topology, merge_discovery_results
        from .models import ObservationEvidence
        results = []
        for record in self._results.values():
            raw = record["result"]
            observations = []
            for item in raw.get("observations", []):
                observations.append(DiscoveryObservation(
                    item["address"], item["status"], item["method"], item["confidence"],
                    item.get("hostname"), tuple(ObservationEvidence(**entry)
                    for entry in item.get("evidence", [])), tuple(item.get("open_ports", [])),
                    tuple(item.get("service_banners", [])), item.get("os_family", "unknown"),
                    item.get("os_confidence", 0.0), tuple(item.get("os_evidence", [])),
                    item.get("mac_address"), item.get("machine_id"),
                    item.get("certificate_fingerprint"), item.get("agent_id"),
                    item.get("dhcp_client_id")))
            results.append(DiscoveryResult(observations=tuple(observations)))
        merged = merge_discovery_results(*results) if results else DiscoveryResult()
        return build_topology(merged, snapshot_id=snapshot_id)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        agent_id = None
        try:
            request = await asyncio.wait_for(_read_frame(reader), timeout=15.0)
            agent_id = request.get("agent_id")
            timestamp, nonce = request.get("timestamp"), request.get("nonce")
            payload, signature = request.get("payload"), request.get("signature")
            if not isinstance(agent_id, str) or not self.authenticator.verify(
                    agent_id, timestamp, nonce, payload, signature):
                raise PermissionError("agent message authentication failed")
            if agent_id not in self._health or not isinstance(payload, Mapping):
                raise PermissionError("unregistered agent")
            async with self._lock:
                self._health[agent_id]["last_seen"] = time.time()
                kind = payload.get("kind")
                if kind == "poll":
                    response = self._queues[agent_id].popleft() if self._queues[agent_id] else {"kind": "idle"}
                    if response.get("kind") == "discover":
                        assignment = self._assignments.get(response.get("task_id"))
                        if assignment is not None:
                            assignment["leased_at"] = time.time()
                            assignment["attempts"] += 1
                elif kind == "result":
                    task_id = payload.get("task_id")
                    assignment = self._assignments.get(task_id)
                    if (assignment is None or assignment["agent_id"] != agent_id
                            or assignment["leased_at"] is None):
                        raise PermissionError("result does not match an active leased agent task")
                    if task_id in self._results:
                        raise PermissionError("duplicate task result")
                    result = payload.get("result")
                    if not isinstance(result, Mapping) or not isinstance(result.get("observations"), list):
                        raise ValueError("agent result must contain an observations array")
                    allowed = tuple(ipaddress.ip_network(x) for x in assignment["scope"])
                    if len(result["observations"]) > MAX_TASK_TARGETS:
                        raise ValueError("agent result exceeds observation limit")
                    from .discovery import DiscoveryObservation, DiscoveryResult
                    from .models import ObservationEvidence
                    validated_observations = []
                    for observation in result["observations"]:
                        if not isinstance(observation, Mapping) or not isinstance(observation.get("address"), str):
                            raise ValueError("agent observation must be an object with a string address")
                        address = ipaddress.ip_address(observation["address"])
                        if not any(address.version == net.version and address in net for net in allowed):
                            raise PermissionError("agent result contains an address outside its assigned scope")
                        evidence_rows = observation.get("evidence", [])
                        if not isinstance(evidence_rows, list):
                            raise ValueError("agent observation evidence must be an array")
                        for array_field in ("open_ports", "service_banners", "os_evidence"):
                            if not isinstance(observation.get(array_field, []), list):
                                raise ValueError(f"agent observation {array_field} must be an array")
                        validated_observations.append(DiscoveryObservation(
                            observation["address"], observation.get("status"),
                            observation.get("method"), observation.get("confidence"),
                            observation.get("hostname"),
                            tuple(ObservationEvidence(**entry) for entry in evidence_rows),
                            tuple(observation.get("open_ports", [])),
                            tuple(observation.get("service_banners", [])),
                            observation.get("os_family", "unknown"),
                            observation.get("os_confidence", 0.0),
                            tuple(observation.get("os_evidence", [])),
                            observation.get("mac_address"), observation.get("machine_id"),
                            observation.get("certificate_fingerprint"), observation.get("agent_id"),
                            observation.get("dhcp_client_id")))
                    validated_result = DiscoveryResult(observations=tuple(validated_observations)).to_dict()
                    result_size = len(_canonical(validated_result))
                    if self._result_bytes + result_size > MAX_AGGREGATE_BYTES:
                        raise ValueError("coordinator aggregate result storage limit reached")
                    self._result_bytes += result_size
                    self._results[task_id] = {"agent_id": agent_id, "received_at": time.time(),
                                              "result": validated_result}
                    self._health[agent_id]["completed_tasks"] += 1
                    self._assignments.pop(task_id, None)
                    response = {"kind": "accepted", "task_id": task_id}
                else:
                    raise ValueError("unsupported agent message kind")
            response_timestamp = int(time.time())
            response_nonce = secrets.token_urlsafe(24)
            await _write_frame(writer, {
                "agent_id": agent_id, "timestamp": response_timestamp,
                "nonce": response_nonce, "payload": response,
                "signature": self.authenticator.sign(
                    agent_id, response_timestamp, response_nonce, response),
            })
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeError, json.JSONDecodeError,
                ValueError, PermissionError, KeyError, TypeError):
            if isinstance(agent_id, str) and agent_id in self._health:
                self._health[agent_id]["failed_tasks"] += 1
            # Close without returning detailed authentication/parser errors.
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass


class AgentWorker:
    """Long-running remote agent that polls over verified mutual TLS."""
    def __init__(self, agent_id: str, secret: bytes, host: str, port: int,
                 tls_context: ssl.SSLContext, allowed_scopes: tuple[str, ...],
                 authorization: AuthorizationScope, *, poll_interval: float = 2.0) -> None:
        if not isinstance(agent_id, str) or not agent_id or len(agent_id) > 128:
            raise ValueError("invalid agent ID")
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("agent secret must contain at least 32 bytes")
        if (not isinstance(tls_context, ssl.SSLContext) or
                tls_context.verify_mode != ssl.CERT_REQUIRED or not tls_context.check_hostname or
                tls_context.minimum_version < ssl.TLSVersion.TLSv1_2):
            raise ValueError("agent TLS client context must verify the server certificate and hostname using TLS 1.2+")
        if not isinstance(authorization, AuthorizationScope):
            raise PermissionError("agent requires a locally provisioned authorization record")
        self.authorization = authorization
        self.agent_id, self.secret = agent_id, bytes(secret)
        self.host, self.port, self.tls_context = host, port, tls_context
        self.allowed_scopes = tuple(str(ipaddress.ip_network(x, strict=False)) for x in allowed_scopes)
        if not self.allowed_scopes:
            raise ValueError("agent requires explicit local allowed scopes")
        if not 0.1 <= float(poll_interval) <= 60:
            raise ValueError("poll_interval must be between 0.1 and 60 seconds")
        self.poll_interval = float(poll_interval)
        self._pending_result: Optional[dict[str, Any]] = None

    def _authorize_task(self, scope: list[str]) -> tuple[str, ...]:
        if not isinstance(scope, (tuple, list)):
            raise ValueError("agent task scope must be an array")
        requested = validate_scope(scope, max_targets=MAX_TASK_TARGETS)
        allowed = tuple(ipaddress.ip_network(x) for x in self.allowed_scopes)
        for value in requested:
            network = ipaddress.ip_network(value)
            if not any(network.version == parent.version and network.subnet_of(parent) for parent in allowed):
                raise PermissionError("coordinator task exceeds the agent's local allowed scope")
            addresses = (network.network_address,) if network.prefixlen == network.max_prefixlen else network.hosts()
            for address in addresses:
                self.authorization.check(str(address))
        return requested

    async def poll_once(self) -> Optional[dict[str, Any]]:
        request_payload = self._pending_result or {"kind": "poll"}
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=self.tls_context,
                                    server_hostname=self.host), timeout=15.0)
        try:
            await _write_frame(writer, _envelope(self.agent_id, self.secret, request_payload))
            response = await asyncio.wait_for(_read_frame(reader), timeout=30.0)
            payload = response.get("payload")
            if (response.get("agent_id") != self.agent_id or
                    not isinstance(payload, Mapping) or
                    not isinstance(response.get("timestamp"), int) or
                    abs(time.time() - response["timestamp"]) > 60 or
                    not isinstance(response.get("nonce"), str)):
                raise PermissionError("coordinator response authentication failed")
            expected = _signature(self.secret, self.agent_id, response["timestamp"],
                                  response["nonce"], payload)
            if not isinstance(response.get("signature"), str) or not hmac.compare_digest(
                    expected, response["signature"]):
                raise PermissionError("coordinator response signature is invalid")
            if request_payload.get("kind") == "result":
                self._pending_result = None
                return None
            if payload.get("kind") != "discover":
                return None
            scope = self._authorize_task(payload.get("scope", []))
            ports = payload.get("ports")
            if not isinstance(ports, list) or not ports:
                raise ValueError("coordinator sent invalid port list")
            discovered = await discover_hosts(
                scope, ports=ports, timeout=payload.get("timeout", 0.8),
                rate_per_second=payload.get("rate_per_second", 100.0))
            self._pending_result = {
                "kind": "result", "task_id": payload.get("task_id"),
                "result": discovered.to_dict(),
            }
            return self._pending_result
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def run_forever(self, stop: Optional[asyncio.Event] = None) -> None:
        while stop is None or not stop.is_set():
            try:
                await self.poll_once()
            except (OSError, asyncio.TimeoutError, PermissionError, ValueError, TypeError):
                await asyncio.sleep(min(self.poll_interval * 2, 30.0))
            else:
                await asyncio.sleep(self.poll_interval)
