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

K2 adds authorized, bounded network discovery. K3 adds active service fingerprinting and TLS evidence. K4 adds offline, evidence-backed device and coarse OS-family hints without additional network traffic. K5 normalizes actual collector evidence into a bounded event timeline and optional JSONL output. K6 adds offline attack-surface and exposure correlation:

```sh
go run ./cmd/spectrascan-engine exposure --input ./reports/discovery.json \
  --vulnerability-feed ./reports/vulnerabilities.json \
  --output ./reports/exposure.json
```

Read `docs/go-engine-k2.md`, `docs/go-engine-k3.md`, `docs/go-engine-k5.md`, and `docs/go-engine-k6.md` before using discovery or exposure analysis. K6 never performs network probes. It emits confirmed service/TLS observations and suspected product/version vulnerability leads; it does not confirm CVE applicability. Python remains authoritative for graph-wide correlation, threat intelligence, persistence, history, suppression, reporting and workbench integration. The collector requires an explicit authorization file and a requested scope contained in that record. It caps expansion at 4,096 targets, applies global rate limits, and retains partial results.

## K1 configuration

| Environment variable | Default | Bounds |
| --- | ---: | --- |
| SPECTRASCAN_ENGINE_MAX_CONCURRENT_TASKS | 32 | 1–4096 |
| SPECTRASCAN_ENGINE_MAX_QUEUED_TASKS | 128 | 0–65536 |
| SPECTRASCAN_ENGINE_MAX_PAYLOAD_BYTES | 4194304 | 1024–67108864 |
| SPECTRASCAN_ENGINE_SHUTDOWN_TIMEOUT | 10s | 1s–5m |
| SPECTRASCAN_ENGINE_LOG_LEVEL | info | debug/info/warn/error |

The K2/K3 discovery command applies a stricter 256-worker and 4,096-queued-job ceiling even where the shared engine configuration permits higher values.

## Package boundaries

- cmd/spectrascan-engine: diagnostics, authorized discovery and offline exposure analysis
- internal/config: validated process configuration
- internal/engine: component lifecycle and rollback
- internal/health: deterministic health aggregation
- internal/limits: bounded active work and waiting queue
- internal/contracts: evidence classification and provenance
- internal/discovery: authorization, scope expansion, probes, interfaces, neighbor cache, OUI lookup, service fingerprints, TLS inspection, service policy, worker execution, topology projection and event normalization
- internal/exposure: deterministic attack-surface projection and conservative vulnerability correlation
- internal/buildinfo: engine build identity

Go does not replace existing Python modules. K6 output is a versioned interchange artifact for a future validated Python adapter; it is not a second authoritative security-intelligence pipeline.
