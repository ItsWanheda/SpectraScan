# SpectraScan Go Engine

The Go module is an optional runtime foundation for SpectraScan. Python remains the authoritative orchestration, security-intelligence, and reporting layer. The canonical topology schema remains the shared interchange contract.

## Requirements and commands

Go 1.23 or newer. Run from this directory:

```sh
go test ./...
go vet ./...
go test -race ./...
go run ./cmd/spectrascan-engine --version
go run ./cmd/spectrascan-engine --check-config
```

K1 provides validated configuration, component lifecycle management, bounded work admission, health aggregation, structured logging, and evidence-contract validation.

K2 adds explicitly authorized, bounded network discovery. K3 adds active service fingerprinting and TLS evidence. K4 adds offline, evidence-backed device and coarse OS-family hints. K5 normalizes collector evidence into a bounded event timeline and optional JSONL output.

K6 adds offline attack-surface correlation and independently reports confirmed open TCP ports, even where service identification is unavailable:

```sh
go run ./cmd/spectrascan-engine exposure --input ./reports/discovery.json --output ./reports/exposure.json
```

K7 adds a deterministic, evidence-backed scanner-to-endpoint reachability graph:

```sh
go run ./cmd/spectrascan-engine reachability --input ./reports/discovery.json --output ./reports/reachability.json
```

K8 adds IP-prefix segmentation intelligence, with direct ARP replies distinguished from inferred prefix membership:

```sh
go run ./cmd/spectrascan-engine segmentation --input ./reports/discovery.json --output ./reports/segmentation.json
```

K9 adds reproducible, allocation-aware performance benchmarks for authorized discovery, scope expansion, event normalization/JSONL, device profiling, reachability graphs, segmentation, and exposure correlation. It also removes avoidable per-host regular-expression compilation, uses indexed discovery result aggregation, parallelizes reverse-DNS enrichment within the configured worker bound, replaces quadratic target sorting, and groups vulnerability-feed matching by normalized product/version.

Run the suite from this directory:

```sh
go test -run '^
K6–K8 preserve evidence provenance. They do not invent service identities, CVE applicability, host-to-host paths, VLAN membership, isolation boundaries, or global Internet reachability. TCP connect evidence is scoped to the authorized scanner vantage. An IP classified as global-unicast is not proof that it is reachable from the public Internet. See the phase documents under `docs/`.

## Authorization and current scanner limits

The discovery command requires an explicit authorization record and requested IP/CIDR scopes contained in that record. Current scope expansion is capped at 4,096 addresses and the current discovery profile accepts at most eight TCP reachability ports per run. These are implementation ceilings, not a claim of full Nmap feature parity. Hostname authorization, DNS expansion, configurable port-range profiles, UDP semantics, SYN scanning, and multi-vantage external reachability remain future work. Public scanning is intended for explicitly authorized assets only.

## Python integration

Python remains authoritative for cross-source correlation, threat intelligence, persistence, history, suppression, reporting, event streaming, and workbench integration. Go reports are versioned interchange artifacts; a runtime Python bridge is not yet claimed as complete.

## Package boundaries

- `cmd/spectrascan-engine`: diagnostics, authorized discovery, exposure, reachability and segmentation analysis
- `internal/discovery`: authorization, scope expansion, probes, interfaces, neighbor cache, OUI lookup, service fingerprints, TLS inspection, service policy, worker execution, topology and event normalization
- `internal/exposure`: deterministic attack-surface projection and conservative vulnerability correlation
- `internal/reachability`: evidence-backed scanner-to-endpoint graph projection
- `internal/segmentation`: IP-prefix segmentation groups and inferred host membership
- `internal/contracts`: evidence classification and provenance
- `internal/engine`, `internal/health`, `internal/limits`, `internal/config`: runtime foundation
 -bench . -benchmem -benchtime=100ms ./...
```

See `docs/go-engine-k9.md` for CPU/heap profiling commands and interpretation. Benchmark output is diagnostic: shared CI runners are not used as fixed performance-threshold gates.

K6–K8 preserve evidence provenance. They do not invent service identities, CVE applicability, host-to-host paths, VLAN membership, isolation boundaries, or global Internet reachability. TCP connect evidence is scoped to the authorized scanner vantage. An IP classified as global-unicast is not proof that it is reachable from the public Internet. See the phase documents under `docs/`.

## Authorization and current scanner limits

The discovery command requires an explicit authorization record and requested IP/CIDR scopes contained in that record. Current scope expansion is capped at 4,096 addresses and the current discovery profile accepts at most eight TCP reachability ports per run. These are implementation ceilings, not a claim of full Nmap feature parity. Hostname authorization, DNS expansion, configurable port-range profiles, UDP semantics, SYN scanning, and multi-vantage external reachability remain future work. Public scanning is intended for explicitly authorized assets only.

## Python integration

Python remains authoritative for cross-source correlation, threat intelligence, persistence, history, suppression, reporting, event streaming, and workbench integration. Go reports are versioned interchange artifacts; a runtime Python bridge is not yet claimed as complete.

## Package boundaries

- `cmd/spectrascan-engine`: diagnostics, authorized discovery, exposure, reachability and segmentation analysis
- `internal/discovery`: authorization, scope expansion, probes, interfaces, neighbor cache, OUI lookup, service fingerprints, TLS inspection, service policy, worker execution, topology and event normalization
- `internal/exposure`: deterministic attack-surface projection and conservative vulnerability correlation
- `internal/reachability`: evidence-backed scanner-to-endpoint graph projection
- `internal/segmentation`: IP-prefix segmentation groups and inferred host membership
- `internal/contracts`: evidence classification and provenance
- `internal/engine`, `internal/health`, `internal/limits`, `internal/config`: runtime foundation
