# Protocol module interface

This document describes the protocol adapter contract in the SpectraScan 2.6.0 development snapshot. Adapter APIs may evolve before the stable 2.6.0 release; keep adapters and regression tests aligned.

Protocol implementations live under `modules/`. The service registry in `modules.network_services.SERVICE_MAP` maps supported ports to concrete adapter callables. A registry entry with no callable is intentionally marked `skipped`; it is not a substitute for a protocol implementation.

## Adapter expectations

A protocol adapter should:

1. Expose a `scan(target, port=..., timeout=...)`-style entry point. Adapters whose protocol defines the port internally may omit the `port` argument.
2. Validate protocol framing, lengths, identifiers and response structure before parsing.
3. Apply the supplied finite timeout to all socket and subprocess operations.
4. Bound response and collection sizes before allocating or decoding remote data.
5. Close sockets, file handles, subprocess pipes and temporary files in `finally` blocks or context managers.
6. Return structured dictionaries. Include an `error` string or an `errors` list when the adapter cannot complete successfully.
7. Never classify a port number or unverified banner alone as a confirmed vulnerability.

Adapters may accept `scan_context` when they can check cancellation between operations. The dispatcher detects support for `timeout` and `scan_context` and supplies them when the signature allows it.

## Dispatcher API

`scan_port_with_service(target, port, timeout=...)` invokes one registered adapter and normalizes its outcome.

`deep_scan(target, ports, max_workers=..., timeout=..., scan_timeout=..., scan_context=...)` runs a bounded selection. It limits worker count and selection size, cancels queued work on stop, and returns per-port statuses and aggregate errors. It does not silently substitute a connectivity probe for an unavailable protocol adapter.

## Regression tests

Add unit tests for each parser and adapter using deterministic byte strings, fake sockets or mocked transport calls. Tests should cover valid and malformed framing, truncated responses, invalid lengths, unexpected disconnects, protocol timeouts, cancellation, and cleanup. Tests must not require public internet access or a live third-party service. Cross-platform CI runs the same suite on Linux, Windows and macOS with supported Python versions.
