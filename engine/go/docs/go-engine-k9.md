# K9 — Go Performance

## Scope

K9 establishes reproducible measurements and removes avoidable work in the existing Go engine. It does not change discovery evidence semantics, authorization scope, report schemas, or Python ownership.

## Implemented performance work

- **Discovery result aggregation:** workers return target indexes; the coordinator writes into a pre-sized result slice. This avoids building a second address-keyed map and repeating string hashing for every attempted host.
- **Reverse DNS:** PTR enrichment uses a worker pool bounded by the scanner's configured `Workers` value. Per-address timeouts and cancellation remain in force. Each result is written only to its own target slot, and the lexicographically smallest returned PTR name is selected without sorting or mutating the resolver's slice. PTR evidence remains non-authoritative.
- **Fingerprint rules:** device and OS regular expressions are compiled once at package initialization instead of being compiled repeatedly for every host/service.
- **Scope expansion:** address ordering uses the standard-library O(n log n) sort rather than insertion sort.
- **Exposure matching:** vulnerability records are indexed by normalized product and version. Service banners are checked once per distinct product/version pair; all matching CVE records are still emitted and retain their existing inferred/lead classification.
- **Benchmark coverage:** synthetic small/medium/large data exercises scope expansion up to the current 4,096-target bound, scanner scheduling, event generation and JSONL encoding, device profiling, graph projection, segmentation, and exposure correlation.

## Benchmark commands

Run from `engine/go`:

~~~sh
go test -run '^$' -bench . -benchmem -count=5 ./...
~~~

Capture CPU and heap profiles for a package of interest:

~~~sh
go test -run '^$' -bench BenchmarkBuildEvents -benchmem -cpuprofile cpu.out -memprofile mem.out ./internal/discovery
go tool pprof -http=:0 cpu.out
go tool pprof -http=:0 -alloc_space mem.out
~~~

For scanner profiling without live network traffic, run the synthetic benchmark:

~~~sh
go test -run '^$' -bench BenchmarkScannerDiscover -benchmem -cpuprofile scanner-cpu.out -memprofile scanner-heap.out ./internal/discovery
~~~

For garbage-collection diagnostics:

~~~sh
GODEBUG=gctrace=1 go test -run '^$' -bench . -benchtime=100ms ./...
~~~

## Benchmark design and safety

Benchmarks use documentation/test address ranges and injected fake probes. They do not send packets, resolve public hosts, or contact production systems. Scanner benchmark authorization is synthetic, bounded and valid only inside the in-memory fixture.

The Linux CI benchmark step is diagnostic. It prints nanoseconds/op, bytes/op and allocations/op without imposing fixed thresholds that vary with the hosted runner. Linux remains the race-detector platform; Windows runs the regular test and static-analysis suite.

## Evidence and compatibility constraints

- Reverse-DNS names remain enrichment, not authoritative asset identity.
- Discovery target ordering and output report fields remain unchanged.
- The worker bound remains the configured scanner worker count.
- Exposure CVE matches remain unverified leads; no new vulnerability is marked confirmed.
- The benchmark harness does not introduce a runtime dependency or change the Python/Go interchange contract.
- Python remains authoritative for orchestration, persistence, correlation, reporting, event streaming and workbench integration. K10 remains the integration phase.
