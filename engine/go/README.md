# SpectraScan Go Engine

K1 introduces a standard-library-only Go runtime foundation. It does not
perform discovery, service validation, traffic capture, or open a network
listener. Those features belong to later phases.

## Requirements and commands

Go 1.23 or newer. Run from this directory:

```sh
go test ./...
go vet ./...
go test -race ./...
go run ./cmd/spectrascan-engine --version
go run ./cmd/spectrascan-engine --check-config
```

## Configuration

| Environment variable | Default | Bounds |
| --- | ---: | --- |
| SPECTRASCAN_ENGINE_MAX_CONCURRENT_TASKS | 32 | 1–4096 |
| SPECTRASCAN_ENGINE_MAX_QUEUED_TASKS | 128 | 0–65536 |
| SPECTRASCAN_ENGINE_MAX_PAYLOAD_BYTES | 4194304 | 1024–67108864 |
| SPECTRASCAN_ENGINE_SHUTDOWN_TIMEOUT | 10s | 1s–5m |
| SPECTRASCAN_ENGINE_LOG_LEVEL | info | debug/info/warn/error |

Python remains authoritative for orchestration, intelligence and reporting.
The existing topology schema remains authoritative for interchange.
Evidence classes match Python: observed, inferred and unidentified. Observed
data requires source and method provenance; inference is never promoted to
observation by the Go layer.
