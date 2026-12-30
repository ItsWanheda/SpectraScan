# K27 — Historical Timeline

## Scope

K27 extends the existing History workspace into a read-only event timeline, selectable snapshot comparison and deterministic investigation replay.

## Timeline inputs and time semantics

The timeline indexes the supplied archive snapshots, snapshot metadata timestamps, node/relationship evidence observations and provided snapshot diff records. Supported timestamp fields include explicit observation, capture, creation, generation and event timestamps.

A missing or invalid timestamp is rendered as **Timestamp not supplied**. Snapshot IDs and archive ordering are not converted into dates. Dated events are ordered by their explicit timestamps; undated events follow in stable collection order. Replay follows the supplied archive order because the archive may not contain enough time metadata to establish a chronological sequence.

The event index is capped at 5,000 events and 30,000 source records inspected across the archive; the UI renders at most 240 events at once. Truncation is disclosed in the timeline status.

## Snapshot comparison

Investigators can select any two different snapshots. The browser compares stable node and edge IDs and the same material fields used by the Python snapshot comparison logic:

- Nodes: kind, label, classification, confidence, identity and attributes.
- Relationships: source, target, relationship type, classification, confidence and attributes.

Evidence-only changes are not presented as entity or relationship field changes. Comparison sections show bounded result lists and counts. “Absent later” is intentionally not described as deletion, downtime or loss of reachability.

## Replay and navigation

Previous/next and the range slider load archived snapshots into the existing topology, while replay advances at a fixed interval through the supplied archive sequence. Replay is cancellable, stops at the final snapshot and is cleared when the workbench is disposed. A comparison result can load the later snapshot and inspect a corresponding asset when that ID exists there.

## Safety and limitations

K27 is read-only. It does not modify archive files, launch discovery, probe hosts, create timestamps, infer deletions or merge historical records into the current snapshot. Findings and services that are not stored with historical snapshot records are not represented as historical evidence.

## Validation

The browser regression fixture covers timestamped and undated evidence, two-snapshot additions and field changes, relationship changes, replay completion, archive navigation and mobile/tablet/desktop overflow. The frontend architecture test covers deterministic bundle inclusion and the expanded 23-module manifest.

Formal acceptance still depends on the deterministic bundle, browser suite and required Linux/Windows CI gates.
