# K10 — Go/Python Integration

## Status and boundary

K10 connects the optional Go discovery executable to the existing Python SpectraScan application through a versioned, validated process boundary.

- **Go owns:** bounded, authorized discovery probes; TCP reachability; service/TLS observations; host evidence; device-profile hints; and the `spectrascan-discovery/1.0` report.
- **Python owns:** authorization policy; hostname resolution and scope pinning; process lifecycle; canonical domain models; local interface/gateway enrichment; identity reconciliation; topology and security intelligence; persistence/history; existing CLI/reporting behavior; and the existing SSE/workbench event hub.

The bridge is deliberately not a second database, event server, topology schema or application runtime. Go produces a report; Python validates and converts that report, then passes it through the same domain and intelligence functions used by the Python application.

## Build and configure the Go executable

Build the existing Go command from the repository root:

~~~sh
cd engine/go
go test ./...
go build -o spectrascan-engine ./cmd/spectrascan-engine
~~~

On Windows, use an `.exe` output name:

~~~powershell
go build -o spectrascan-engine.exe ./cmd/spectrascan-engine
~~~

Set `SPECTRASCAN_GO_ENGINE` to the executable path, or pass `executable=` to `GoEngineAdapter`. The bridge does not invoke `go run`, fetch dependencies or build a binary during a scan.

## Python API

~~~python
import asyncio
from modules.topology import (
    AuthorizationScope,
    DiscoveryEventHub,
    GoEngineAdapter,
    GoEngineConfig,
)

async def run_authorized_discovery():
    approval = AuthorizationScope.from_mapping({
        "authorized": True,
        "authorized_by": "Network Operations",
        "ticket": "CHANGE-1234",
        "purpose": "Approved internal asset inventory",
        "expires_at": "2035-01-01T00:00:00Z",
        "networks": ["192.0.2.0/24"],
        "targets": [],
    })

    hub = DiscoveryEventHub(queue_size=256)
    adapter = GoEngineAdapter(
        config=GoEngineConfig(
            ports=(22, 80, 443),
            workers=32,
            max_targets=4096,
            rate_per_second=20,
            burst=5,
        )
    )
    try:
        result = await adapter.discover(
            ["192.0.2.0/24"],
            approval,
            event_hub=hub,
        )
        # The same Python graph and intelligence pipeline remains authoritative.
        intelligence = result.analyze()
        return result, intelligence
    finally:
        hub.close()

result, intelligence = asyncio.run(run_authorized_discovery())
~~~

`GoEngineConfig` is intentionally aligned to the current Go CLI contract: at most eight TCP reachability ports, 4,096 targets, 256 workers, a rate of at most 1,000 probe starts per second, and a burst of at most 100. A broader Python scan profile does not silently bypass these Go engine bounds.

`GoEngineResult.discovery` is a Python `DiscoveryResult`. `GoEngineResult.services` contains confirmed service observations converted into the existing Python `ServiceObservation` model. `GoEngineResult.analyze()` calls `modules.topology.intelligence.analyze_network`; it does not introduce a Go-owned graph model. The caller can pass the resulting `IntelligenceReport` to the application's existing persistence, history and reporting layers. The discovery CLI also accepts `--history-dir` to archive the canonical Python graph with the existing immutable `SnapshotStore`.

## Authorization and DNS pinning

The bridge requires an explicit `AuthorizationScope` or an authorization mapping accepted by the existing `AuthorizationScope` model. The authorization must include the owner, ticket, purpose, timezone-aware expiry and exact targets or approved CIDRs.

Before starting Go, Python:

1. Normalizes the requested IPs and CIDRs.
2. Resolves explicitly requested hostnames on the Python side, retaining A/AAAA answers.
3. Checks every resolved answer against the exact-host authorization or approved CIDR.
4. Pins accepted DNS answers as numeric IP targets. Go receives those addresses, not hostnames, and does not re-resolve them.
5. Builds a temporary Go authorization file and validates that the resulting report echoes the expected owner, ticket, purpose, expiry, approved networks and requested scopes.

The Python adapter also requires the Go report to contain every expected target exactly once, and rejects omitted, duplicate or out-of-scope targets. Invalid JSON, duplicate keys, non-finite values, unknown report schemas, malformed evidence, inconsistent services, invalid events and oversized output are rejected.

The authorization file lives in a temporary directory and is removed after the child process exits. The process is invoked with an argument vector (not a shell command), closed stdin, bounded stderr capture, an overall timeout and cancellation/termination handling. The output report is size-bounded and written using the Go command's atomic output path.

## Evidence mapping

The adapter preserves the existing distinctions:

| Go result | Python interpretation |
|---|---|
| `connected` TCP response | Included in `DiscoveryObservation.open_ports` |
| `refused` TCP response | Response evidence; not an open port |
| `responsive` host | Python `responsive`, supported by Go evidence |
| `neighbor_cache_only` | Python `unknown`; cache state is not current reachability proof |
| `no_response_observed` | Python `unknown`; not proof that a host is offline |
| `not_attempted` | Python `unknown`; partial/cancelled work remains unknown |
| confirmed service fingerprint | Existing Python `ServiceObservation` and service graph path |
| TLS handshake/certificate metadata | Evidence details; it does not become a vulnerability finding by itself |
| Go device profile | Inferred profile evidence; never authoritative device identity |
| Go CVE/product text correlation | Not promoted to a confirmed vulnerability |

The canonical Python graph builder performs identity reconciliation and constructs the workbench-compatible `NetworkGraph`. The Go-provided event timeline is validated and retained in `GoEngineResult.events`.

## Existing event/workbench pipeline

The current Go discovery command writes a versioned report when the scan finishes; it does not yet expose a live event socket or stream. K10 therefore publishes:
- initial `progress`,
- a post-scan canonical `asset` graph for responsive observations,
- final `progress`,
- `complete`.

These are sent to the existing `DiscoveryEventHub` and optional callback. The adapter does not label the post-scan replay as live traffic, packet telemetry or per-probe streaming. Existing Python `traffic` events remain owned by the existing Python traffic collectors.

## Interchange contract

- Go report schema: `spectrascan-discovery/1.0`
- Python bridge result schema: `spectrascan-python-go-bridge/1.0`
- JSON Schema: [schemas/go-discovery-report-v1.schema.json](../schemas/go-discovery-report-v1.schema.json)
- Go schema source is implemented by the JSON-tagged report types under `engine/go/internal/discovery`.
- Python's strict adapter validation is implemented in `modules/topology/go_engine.py`.

The bridge schema is a wrapper over existing Python domain models; it does not change `spectrascan-network-topology/1.0.0`, legacy report schemas, or the public Python CLI.

## Deliberate current limitations

- Go scope expansion remains capped at 4,096 addresses per run.
- The current Go CLI supports at most eight TCP reachability ports per run.
- The current Go discovery path uses TCP connect plus configured ICMP/ARP/neighbor-cache/PTR enrichment. It does not yet implement full UDP scan-state semantics or raw SYN scanning.
- Hostname resolution is performed and pinned by Python for the bridge; the Go authorization-file format itself remains IP/CIDR-only.
- Go currently produces a completed/partial report, not a live per-probe stream.
- The Go process never writes Python persistence, history, suppression, reporting or workbench stores directly. When requested with `--history-dir`, the Python CLI archives the canonical graph through the existing `SnapshotStore`; other application persistence remains owned by Python callers.
- The bridge does not claim Nmap parity, global Internet reachability, authoritative OS/device identification or confirmed CVE applicability.

These limitations are explicit integration boundaries and do not change existing Python capabilities or behavior.

## Tests

Run the Python bridge and existing topology regression tests:

~~~sh
python -m pytest -q tests/test_go_engine_bridge.py tests/test_topology_discovery.py tests/test_topology_live_features.py
~~~

To run the real executable integration case, build the Go binary and set `SPECTRASCAN_GO_ENGINE` to its absolute path. The test starts a TCP listener on loopback, authorizes only that loopback host, and verifies that the Python adapter receives the real Go result. It does not scan public or third-party targets.

## K10 validation result

K10 passed its integration phase gate on December 30, 2026:

- [Controlled Discovery and Go/Python Bridge workflow](https://github.com/ItsWanheda/SpectraScan/actions/runs/52803178588): all four jobs succeeded (Python 3.10 and 3.12 on Ubuntu and Windows). The run built the native Go binary per OS and executed the real loopback integration test plus bridge, CLI, history and existing topology/scan-engine regression suites.
- [Go Engine workflow](https://github.com/ItsWanheda/SpectraScan/actions/runs/52802405769): Ubuntu and Windows unit tests/static analysis succeeded. macOS remained queued and is non-blocking under the project gate.

K10 is closed. Its documented limits remain: no Go-owned persistence, no live per-probe stream, and no claim of full Nmap parity. Python remains the authority for application state and downstream workflows.
