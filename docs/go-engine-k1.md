# Go Engine K1 — Core Architecture

K1 establishes the Go foundation without replacing Python modules or changing
the canonical topology schema. The component currently reports version
0.1.0-dev; this is not a SpectraScan product-version change.

## Decisions

- Module path: github.com/ItsWanheda/SpectraScan/engine/go.
- Standard library only; no RPC or network dependency yet.
- Environment-backed, bounded configuration.
- Components start in registration order and stop in reverse order.
- Startup failure rolls back components already started.
- Health aggregation is deterministic and reports unknown when no checks exist.
- Work admission has explicit active and waiting limits and supports cancellation.
- Evidence classifications match the existing Python topology model.
- No discovery, traffic capture, or listener is implemented in K1.

## Validation

From engine/go, run go test ./..., go vet ./..., go test -race ./...,
go run ./cmd/spectrascan-engine --version, and
go run ./cmd/spectrascan-engine --check-config.

Discovery, protocol parsing, traffic ingestion, TLS inspection, graph
algorithms, gRPC, Python bindings and frontend changes are deferred.
