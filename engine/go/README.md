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

K2 adds authorized, bounded network discovery. K3 adds active service fingerprinting and TLS evidence. K4 adds offline, evidence-backed device and coarse OS-family hints without additional network traffic. K5 normalizes actual collector evidence into a bounded event timeline and optional JSONL output:

```sh
go run ./cmd/spectrascan-engine discover \
  --authorization ./approved-scope.json \
  --scope 192.0.2.0/29 \
  --tcp-ports 22,80,443,8443 \
  --service-policy ./expected-services.json \
  --output ./reports/active-validation.json
```

Read `docs/go-engine-k2.md`, `docs/go-engine-k3.md`, and `docs/go-engine-k5.md` before running discovery. Add `--events-output ./reports/events.jsonl` to write an evidence-backed timeline for downstream Python ingestion. K5 does not perform packet capture or invent traffic metrics. Every run requires an explicit authorization file and a requested scope contained in that record. The collector caps expansion at 4,096 targets, applies global rate limits, and retains partial results. A timeout is never proof that a host is offline. K3 identifies a service only after a confirmed TCP connection and protocol response or TLS handshake. An optional exact-IP/port baseline is required to classify unexpected exposure; without one, exposure is `not_evaluated`.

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

- cmd/spectrascan-engine: diagnostics and discovery command
- internal/config: validated process configuration
- internal/engine: component lifecycle and rollback
- internal/health: deterministic health aggregation
- internal/limits: bounded active work and waiting queue
- internal/contracts: evidence classification and provenance
- internal/observability: structured JSON logging
- internal/discovery: authorization, scope expansion, probes, interfaces, neighbor cache, OUI lookup, service fingerprints, TLS inspection, service policy, worker execution, and topology projection
- internal/buildinfo: engine build identity

Go does not replace existing Python modules. K3 does not perform vulnerability validation, traffic capture, graph analytics, gRPC integration, or remediation; those are later phases.