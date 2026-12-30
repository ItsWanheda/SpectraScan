# K26 — Attack Path Visualization

**Status: implementation committed to `feat/network-intelligence-3.0.0`; CI acceptance pending.**

K26 adds a dedicated, bookmarkable Attack Paths workspace to the offline investigation viewer. It discovers bounded, simple paths between selected entities from the relationships already present in the normalized topology.

## Path discovery semantics

- Only supplied topology edges are considered; no paths are synthesized from service ports, scan assumptions, or presumed trust relationships.
- An edge explicitly marked directed (`directed=true` or the K20 directionality fields) can be traversed only from its source to its target.
- An edge without explicit direction is treated as traversable in either direction.
- Observed, explicitly validated, and inferred edges retain separate labels and counts. An edge is called validated only when the source explicitly supplies a validated marker and the edge has evidence.
- Inferred edges can be included or excluded. The UI defaults to including them but never presents an inferred link as observed or validated.
- Candidate paths are ranked with validated/observed evidence ahead of inferred-only alternatives, then by hop count and stable edge ordering.

## Bounded search

The path enumerator uses simple paths (no repeated node within a path), a user-selected hop limit (4–12), a result cap (1, 3 or 5 paths), and a fixed 30,000-edge-expansion safety cap. The endpoint selector is capped at 5,000 eligible entities per view; the UI reports when the full entity set exceeds that limit. If the expansion cap is reached, the result is explicitly marked potentially incomplete.

## Path context and interaction

Each path shows ordered entities, traversed relationships, direction, per-edge classification, supplied confidence, and up to three provenance records per edge. Linked findings and K25 attack-surface context are attached to the relevant entity as context only; they do not prove exploitability or reachability along the path. Selected paths can be highlighted in the existing topology workspace.

## Limits

This view visualizes recorded graph connectivity. It is not an exploit chain simulator, route-table evaluator, firewall/ACL validator, proof of end-to-end packet reachability, privilege-escalation sequence, or attacker-movement prediction. Missing relationships and direction metadata are not guessed. No active probing or network mutation is performed.

## Validation

Chromium tests cover validated/observed/inferred path status, evidence ranking, inferred-edge exclusion, explicit direction handling, intermediate finding context, path highlighting, responsive workspace layout and bookmarkable route navigation. Deterministic bundle validation and the required Chromium, Linux and Windows regression gates remain release requirements.
