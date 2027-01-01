# Controlled discovery engine

SpectraScan's discovery engine is explicitly scoped, bounded and evidence
preserving. Profiles control performance; they never grant authorization or
expand a target list. Active discovery, scheduled collection, traffic capture
and remote tasks require a non-expired authorization record.

## Authorization records

Provision an access-controlled UTF-8 JSON file for each approved collection:

```json
{
  "authorized": true,
  "authorized_by": "Network Operations",
  "ticket": "CHANGE-1234",
  "expires_at": "2099-01-01T00:00:00Z",
  "networks": ["192.0.2.0/24"],
  "purpose": "Approved asset inventory"
}
```

The file must contain `authorized: true`, an owner, a ticket, a timezone-aware
expiry, and exact target addresses or CIDR networks. DNS targets are resolved
and every resulting address is checked. Never commit authorization files or
agent secrets to the repository.

## Scan profiles and adaptive execution

`modules.topology.scan_engine` exposes validated `quiet`, `balanced` and
`fast` profiles. They constrain ports, connect timeout, adaptive concurrency,
rate, burst, target count and total deadline. CLI overrides are validated
through the same `ScanProfile` model.

The discovery CLI runs bounded batches through the checkpoint runner. A
global token bucket limits probe starts, while an AIMD controller adjusts host
concurrency from observed latency and failures. A failed connection remains
unknown/unresponsive evidence; it is not proof that a host is offline.

## Local discovery and resume

Example using an explicitly approved test subnet:

```powershell
py -m uv run python -m modules.topology.cli discover `
  --authorization .\reports\approved-scope.json `
  --scope 192.0.2.0/24 `
  --profile quiet `
  --checkpoint .\reports\discovery.checkpoint.json `
  --workbench .\reports\discovery.html `
  --output .\reports\topology.json
```

If the process is interrupted, resume with the same scope, profile and
checkpoint:

```powershell
py -m uv run python -m modules.topology.cli discover `
  --authorization .\reports\approved-scope.json `
  --scope 192.0.2.0/24 `
  --profile quiet `
  --checkpoint .\reports\discovery.checkpoint.json `
  --resume `
  --workbench .\reports\discovery.html `
  --output .\reports\topology.json
```

Completed batches are atomically checkpointed. Resume rejects scope or profile
changes and does not treat the checkpoint as authorization. An interruption
during an in-flight batch may cause that batch to be repeated; completed
batches are retained. Checkpoints are size-bounded and reject symlink
destinations. Store them in an access-controlled directory.

## Service and OS fingerprinting

Active TCP discovery records positive open-port evidence and makes bounded,
short-timeout banner attempts for common service ports. The observed banners
are passed to `classify_os_fingerprint()`; independent service banners can
contribute separate evidence. Device classification also consumes the
observed service and banner inventory. TTL, TCP-window and TCP-option signals
remain available to providers that can collect them. Middleboxes and shared
network defaults reduce confidence, so unknown is preferred to an unsupported
OS claim. No payload capture or TLS decryption is performed by this discovery
path.

## Identity reconciliation and history

Topology construction invokes stable-identifier correlation for MAC address,
DHCP client ID, machine ID, certificate fingerprint and endpoint agent ID.
IP address and hostname alone never merge assets. Conflicting stable
identifiers veto a match. When a strong, non-conflicting identifier is
available, its stable asset ID is used across addresses and snapshots;
observed addresses and correlation reasons remain in node attributes and
graph metadata. Correlation is conservative and does not rewrite existing
archived snapshots.

## Persistent recurring snapshots

The scheduler stores its next due time atomically and uses a process lock to
prevent concurrent collectors from owning the same schedule. It recovers a
stale lock when the recorded process no longer exists. Each interval is
claimed in persistent state before collection, avoiding duplicate interval
execution after a crash. A crash during collection can therefore skip that
claimed interval; the next interval remains scheduled rather than launching a
catch-up storm.

```powershell
py -m uv run python -m modules.topology.cli schedule `
  --authorization .\reports\approved-scope.json `
  --scope 192.0.2.0/24 `
  --profile balanced `
  --interval 3600 `
  --history-dir .\reports\topology-history `
  --state-file .\reports\schedule-state.json
```

The service runs until stopped. Snapshot files are immutable and use the
existing `SnapshotStore`. Protect the state and archive directories with
appropriate filesystem permissions.

## Distributed collection agents

Remote collection uses a TLS 1.2-or-newer transport with verified client
certificates (mutual TLS), plus HMAC-SHA256 authentication, timestamp checks
and nonce replay rejection. The coordinator accepts only registered agents
with the `tcp-connect` capability. Tasks are data-only TCP discovery requests;
agents do not execute commands or arbitrary code. Task scope must be a subset
of both the agent registration and the coordinator's authorization record.
Workers independently enforce their locally provisioned authorization record
and local CIDR allowlist. Result addresses are checked against the assigned
scope before aggregation.

The coordinator tracks last-seen health, completed/failed tasks and leases.
Unfinished leased tasks are requeued after the lease timeout, with a bounded
retry count. Validated observations from completed tasks can be reconciled
into one canonical topology report. The coordinator and workers must use
separate certificates and secrets per installation. Protect private keys,
secret files and authorization records; use a trusted CA and certificates
whose SANs match the coordinator hostname.

Coordinator configuration example (paths are relative to the process working
directory):

```json
{
  "listen_host": "0.0.0.0",
  "port": 8767,
  "tls": {
    "certificate": "certs/coordinator.crt",
    "private_key": "secrets/coordinator.key",
    "client_ca": "certs/agent-ca.crt"
  },
  "agents": [
    {
      "agent_id": "edge-01",
      "secret_file": "secrets/edge-01.key",
      "scopes": ["192.0.2.0/24"],
      "capabilities": ["tcp-connect"],
      "expires_at": 4070908800
    }
  ],
  "tasks": [
    {
      "agent_id": "edge-01",
      "task_id": "inventory-lab-001",
      "scope": ["192.0.2.0/24"],
      "ports": [22, 80, 443],
      "authorization_file": "approvals/lab-approval.json",
      "timeout": 0.8,
      "rate_per_second": 100
    }
  ]
}
```

Start the coordinator:

```powershell
py -m uv run python -m modules.topology.cli agent-server `
  --config .\agent-coordinator.json `
  --results .\reports\remote-agent-results.json
```

Start a worker on the remote collection host. The worker must have the
coordinator CA, its own client certificate/key, its secret, a local CIDR
allowlist and a locally provisioned authorization record:

```powershell
py -m uv run python -m modules.topology.cli agent-worker `
  --agent-id edge-01 `
  --secret-file .\secrets\edge-01.key `
  --server-host coordinator.example.internal `
  --server-port 8767 `
  --ca .\certs\agent-ca.crt `
  --certificate .\certs\edge-01.crt `
  --private-key .\secrets\edge-01-client.key `
  --scope 192.0.2.0/24 `
  --authorization .\approvals\lab-approval.json
```

The worker polls for tasks, validates each task locally, executes the
discovery provider and returns a bounded result. The coordinator writes
health, task results and the aggregated topology to the configured report
file. Do not expose the coordinator port to untrusted networks.

## Traffic capture authorization

Traffic metadata capture also requires the same authorization file:

```powershell
py -m uv run python -m modules.topology.cli capture `
  --interface "Ethernet" `
  --scope 192.0.2.0/24 `
  --authorization .\reports\approved-scope.json `
  --duration 30 `
  --output .\reports\traffic.json
```

Capture remains metadata-only; it does not save packet payloads.

## Validation

The dedicated workflow compiles and tests the scan engine, discovery
integration, OS fingerprints, CLI and remote-agent runtime on Windows and
Linux with Python 3.10 and 3.12. A feature is not considered complete until
all four matrix jobs pass. Real deployment additionally requires certificates
from the operator's trusted CA and separate authorization records on the
coordinator and each worker.

## Go topology discovery integration boundary

The optional Go discovery runtime is selected with `python -m modules.topology.cli discover --engine go`. It is adapted into the canonical Python topology discovery and intelligence models through the versioned process bridge. This does not change the root `SpectraScan.py` port-scanning runtime: that path continues to use `modules.async_scanner.AsyncPortScanner` and the existing Python scanner modules. The Go runtime is bounded to TCP-connect discovery with at most eight TCP ports per run and does not provide UDP or raw SYN scanning. Go discovery results are not currently passed through the legacy `modules.vuln_scanner.VulnScanner` execution path. Use the root CLI for its existing full scanner workflow; use the topology CLI when explicitly selecting the Go discovery runtime.
