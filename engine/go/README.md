# SpectraScan Go Engine

The Go module is an optional discovery and validation engine integrated with the existing Python SpectraScan application through a versioned process boundary. Python remains authoritative for authorization policy, orchestration, canonical topology models, intelligence correlation, persistence, history, reporting, event delivery and workbench integration.

## Requirements and commands

Go 1.23 or newer. Run from this directory:

~~~sh
go test ./...
go vet ./...
go test -race ./...
go run ./cmd/spectrascan-engine --version
go run ./cmd/spectrascan-engine --check-config
~~~

Build the executable used by the Python bridge:

~~~sh
go build -o spectrascan-engine ./cmd/spectrascan-engine
~~~

On Windows, use `go build -o spectrascan-engine.exe ./cmd/spectrascan-engine`.

Set `SPECTRASCAN_GO_ENGINE` to the executable path, or pass the path directly to `modules.topology.GoEngineAdapter`. The Python adapter never invokes `go run` or builds/downloading dependencies during a scan.

## Engine capabilities

K1 provides validated configuration, component lifecycle management, bounded work admission, health aggregation, structured logging, and evidence-contract validation.

K2 adds explicitly authorized, bounded network discovery. K3 adds active service fingerprinting and TLS evidence. Existing early device-profile inference supports future K4 work but does not complete canonical Protocol Intelligence. K5 currently normalizes collector evidence into a bounded deterministic event timeline and optional JSONL output; packet capture and live flow telemetry are not claimed.

K6 adds offline attack-surface correlation and independently reports confirmed open TCP ports, even where service identification is unavailable:

~~~sh
go run ./cmd/spectrascan-engine exposure --input ./reports/discovery.json --output ./reports/exposure.json
~~~

K7 adds a deterministic, evidence-backed scanner-to-endpoint reachability graph:

~~~sh
go run ./cmd/spectrascan-engine reachability --input ./reports/discovery.json --output ./reports/reachability.json
~~~

K8 adds IP-prefix segmentation intelligence, with direct ARP replies distinguished from inferred prefix membership:

~~~sh
go run ./cmd/spectrascan-engine segmentation --input ./reports/discovery.json --output ./reports/segmentation.json
~~~

K9 adds reproducible, allocation-aware performance benchmarks for authorized discovery, scope expansion, event normalization/JSONL, device profiling, reachability graphs, segmentation and exposure correlation. It also removes avoidable per-host regular-expression compilation, uses indexed discovery result aggregation, parallelizes reverse-DNS enrichment within the configured worker bound, replaces quadratic target sorting and groups vulnerability-feed matching by normalized product/version.

Run the Go benchmark suite from this directory:

~~~sh
go test -run='a^' -bench . -benchmem -benchtime=100ms ./...
~~~

See `docs/go-engine-k9.md` for CPU/heap profiling commands and interpretation. Benchmark output is diagnostic; shared CI runners are not used as fixed performance-threshold gates.

K6–K8 preserve evidence provenance. They do not invent service identities, CVE applicability, host-to-host paths, VLAN membership, isolation boundaries or global Internet reachability. TCP connect evidence is scoped to the authorized scanner vantage. An IP classified as global-unicast is not proof that it is reachable from the public Internet.

## Authorization and current scanner limits

The discovery command requires an explicit authorization record and requested IP/CIDR scopes contained in that record. Current scope expansion is capped at 4,096 addresses and the current discovery profile accepts at most eight TCP reachability ports per run. These are implementation ceilings, not a claim of full Nmap feature parity. Hostname resolution for the integrated path is performed and pinned by Python before the Go process starts. UDP scan-state semantics, raw SYN scanning and multi-vantage external reachability remain future work. Public targets must be explicitly authorized.

## Python integration — K10

The versioned bridge is implemented in `modules/topology/go_engine.py`:

- Go discovery report: `spectrascan-discovery/1.0`
- Python bridge wrapper: `spectrascan-python-go-bridge/1.0`
- JSON Schema: `schemas/go-discovery-report-v1.schema.json`
- Integration guide: `../../docs/network-discovery.md`

The adapter pins authorized DNS answers to numeric IPs before launching Go, validates the report against the submitted authorization and exact scope, converts observations into the existing Python `DiscoveryResult` and `ServiceObservation` models, and feeds the canonical Python intelligence graph. It publishes a post-scan graph replay through the existing `DiscoveryEventHub`; the current Go CLI does not provide live per-probe streaming. The Python topology CLI also accepts `discover --engine go --history-dir <directory>` to archive the canonical graph through the existing immutable Python `SnapshotStore`.

Python remains authoritative for graph identity reconciliation, persistence, history, security correlation, reporting, and the 3D workbench. Go does not write application state directly. The K10 bridge and CLI/history integration are validated on Python 3.10 and 3.12 across Ubuntu, Windows and macOS.

Run the Python integration and regression tests from the repository root:

~~~sh
python -m pytest -q tests/test_go_engine_bridge.py tests/test_topology_discovery.py tests/test_topology_live_features.py
~~~

The real process integration test runs only when `SPECTRASCAN_GO_ENGINE` points to a built executable. It opens a loopback listener and authorizes only that loopback target.

### Integration boundary

The Go executable is currently selected by the topology discovery command:

```sh
python -m modules.topology.cli discover --engine go --authorization approval.json --scope 192.0.2.0/24
```

It is **not** a drop-in replacement for the root `SpectraScan.py` port-scanning path, which continues to use `modules.async_scanner.AsyncPortScanner` and the existing Python scanner modules. The Go profile currently performs bounded TCP-connect discovery and optional service/TLS identification for at most eight TCP ports per run. It does not implement the full Python scanner feature set, UDP scanning, raw SYN scanning, or every legacy scan mode. The Python bridge converts Go observations into the topology discovery and intelligence models; it does not currently route Go results through the legacy `VulnScanner` execution path.

This boundary is intentional and must remain explicit: do not claim that selecting the Go topology engine changes the engine used by the root CLI. A future unified scanner adapter must preserve the existing authorization, result, reporting and backward-compatibility contracts before it can replace or supplement the legacy scanner.

## Package boundaries

- `cmd/spectrascan-engine`: diagnostics, authorized discovery, exposure, reachability and segmentation analysis
- `internal/discovery`: authorization, scope expansion, probes, interfaces, neighbor cache, OUI lookup, service fingerprints, TLS inspection, service policy, worker execution, topology and event normalization
- `internal/exposure`: deterministic attack-surface projection and conservative vulnerability correlation
- `internal/reachability`: evidence-backed scanner-to-endpoint graph projection
- `internal/segmentation`: IP-prefix segmentation groups and inferred host membership
- `internal/contracts`: evidence classification and provenance
- `internal/engine`, `internal/health`, `internal/limits`, `internal/config`: runtime foundation
- `modules/topology/go_engine.py`: Python authorization handoff, subprocess lifecycle, report validation, domain-model mapping and existing event-hub replay


## Go security — K11

K11 hardens file and JSON input handling, OUI parsing, network protocol banners/headers, direct probe arguments and subprocess output concurrency. The current Go configuration exposes operational limits only and carries no credential fields; the Go module has no native secret store. A shared bounded reader rejects symlink/non-regular inputs; JSON pre-validation rejects duplicate keys and malformed/trailing input. The Go Engine CI also verifies module integrity and runs the Linux race detector.

See [`docs/go-security-k11.md`](../../docs/controlled-discovery-engine.md) for control details, regression coverage and residual limitations. Authorization records remain operator-supplied JSON rather than cryptographically signed approvals; the Go engine remains subject to the explicit 4,096-target and eight-TCP-port ceilings.


## Versioning and release packages — K12

The source fallback version is 0.1.0-dev. Tagged builds inject the tag's SemVer (tag vX.Y.Z becomes version X.Y.Z) and the full Git commit SHA at link time. The --version command displays the version and abbreviated commit; discovery reports retain the engine version field used by the existing Python bridge.

The Go Packaging workflow builds Linux, Windows and macOS artifacts for amd64 and arm64 using the pinned Go 1.27.5 toolchain and CGO-disabled cross-compilation. It builds each target twice and compares executable bytes before producing a deterministic tar.gz or ZIP package. Packages include the engine binary, README, MIT license, VERSION, build metadata and a user-level installer.

Each package has a SHA-256 sidecar. A v-prefixed tag additionally publishes all six target archives, sidecars and an aggregate SHA256SUMS file as GitHub release assets. No artifact signature or provenance attestation is claimed by K12.

See docs/packaging.md for target names, installer commands, local package builds and checksum verification.
