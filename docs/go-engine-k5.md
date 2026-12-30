# Go Engine K5 — Network Event Intelligence

## Scope

K5 converts actual K2/K3/K4 collector evidence into a normalized, ordered event timeline. It does not claim packet capture, byte counts, throughput, flow direction, or traffic volume: those values are unavailable from the current collectors. No synthetic traffic is generated.

## Event contract

Each event contains a deterministic event ID, per-snapshot sequence, snapshot ID, UTC observation timestamp, target, event type, observed/inferred classification, source, method, optional confidence, details, and supporting evidence. Event types include host reachability, neighbor-cache observation, hostname observation, TCP response, confirmed service identification, TLS configuration observation, and inferred device profile.

Only evidence records with valid observation timestamps become events. Device-profile events remain inferred; raw probe and service evidence remains observed. Events are ordered by timestamp, target, type and stable ID. A 50,000-event report cap is explicit through the events_truncated field and a warning.

## Output

The discovery JSON report contains an additive events array. Use --events-output ./reports/events.jsonl to write the same timeline as JSON Lines for downstream ingestion. The destination uses the existing atomic, non-symlink, no-overwrite-by-default report writer; --overwrite is required to replace it. The event file must differ from the main report path.

## Python and workbench integration

The JSONL and Protobuf NetworkEvent contract are transport-neutral inputs for Python. The intended bridge validates event IDs, sequence, timestamps, snapshot identity, target scope, event type, evidence provenance and classification before mapping them to the existing Python event stream and DiscoveryEventHub. Python remains responsible for authorization orchestration, correlation with other collectors, persistence, alerting and browser SSE fan-out. The Go engine does not open a second browser-facing server or bypass the existing Python event hub.

The 3D workbench should render only events accepted by Python's canonical event pipeline. Traffic particles or flow paths require a future authorized packet/flow collector with measured source/destination, protocol, timestamps and byte/packet counters; K5 does not fabricate them.

## Safety and resource bounds

- Events derive only from actual collector evidence.
- No new network probes or packet capture are introduced.
- No event is created from a timeout or missing response.
- Inferred device profiles remain distinguishable from observed network evidence.
- Event count is capped at 50,000 per report with explicit truncation.
- JSONL output is atomic and refuses symlink destinations and accidental overwrite.
