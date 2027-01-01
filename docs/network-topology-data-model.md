# Network topology data model

## Status
This document defines the canonical data contract used by SpectraScan 3.0.0 for network discovery, evidence-backed inference, topology analysis, and visualization.

## Goals
- Provide one versioned interchange model for discovery, correlation, reporting, and visualization.
- Preserve observed, inferred, and unidentified classifications.
- Require provenance for every observed node and observed relationship.
- Keep topology independent from scan execution and rendering libraries.
- Produce deterministic identifiers and serialization.

## Schema identity
- Name: spectrascan-network-topology
- Version: 1.0.0
- JSON Schema: schemas/network-topology-v1.schema.json

This topology schema is separate from the existing spectrascan-report schema 1.0.0 and does not replace it.

## Graph structure
A snapshot contains a caller-provided snapshot ID, normalized nodes, relationships, and JSON-compatible metadata. Node kinds include network, subnet, host, interface, service, port, domain, gateway, device, finding, and unknown. This vocabulary does not claim that every scanner can discover every kind.

Each node has a stable ID, kind, display label, classification, optional confidence, optional canonical identity, evidence records, and JSON-compatible attributes. Each edge has stable identity, source and target node IDs, relationship type, classification, optional confidence, evidence, and attributes.

## Evidence and confidence
An evidence record identifies its source and method and may include a timestamp and structured details. Observed nodes and edges must contain at least one evidence record. Inferred entities and relationships must be explicitly classified as inferred; confidence is optional and constrained to 0–1.

An inferred router, switch, firewall, physical link, or other device must never be rendered as confirmed physical infrastructure. Classification is a claim about evidence quality, not a visual style decision.

## Stable identifiers
stable_entity_id(kind, identity) hashes the lower-cased identity together with its kind and returns a type-prefixed 24-hex-character identifier. It is deterministic and does not expose the original identity. Callers remain responsible for choosing a canonical identity.

## Validation
The Python models reject malformed IDs, unsupported node kinds, missing evidence on observed entities, invalid confidence values, non-JSON attributes, duplicate IDs, self-referencing edges, and edges that reference missing nodes. Serialization sorts nodes and edges by ID and rejects non-finite numbers.

## Compatibility
The topology schema is independently versioned. Breaking changes to required fields, classifications, identifiers, or relationship semantics require a new schema major version. Existing report schema 1.0.0 remains unchanged.

## Data-model boundaries
- Network scanning or device discovery.
- Inferring physical topology from IP reachability alone.
- Automatic router, switch, firewall, or device classification.
- 3D scene generation, Three.js integration, or browser UI.
- Historical diff algorithms and report export integration.
