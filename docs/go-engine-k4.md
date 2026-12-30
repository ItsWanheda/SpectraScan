# Go Engine K4 — Device Intelligence & Security Context

## Scope and compatibility

K4 adds a deterministic, offline device-profile stage after K2 discovery and K3 service validation. It sends no additional packets, runs no exploit checks, infers no physical links, and does not claim authenticated asset identity. Device type and OS family are explicitly `inferred`; raw reachability, service and TLS observations remain separately preserved.

The Go report remains `spectrascan-discovery/1.0`, and the canonical topology remains `spectrascan-network-topology/1.0.0`. K4 is additive: each target gains `device_profile`, and each host topology node exposes the same object under `attributes.device_profile`. No existing required fields or schemas are changed.

## Profile contract

```json
{
  "schema_version": "1.0.0",
  "device_type": "server",
  "os_family": "linux_unix",
  "classification": "inferred",
  "confidence": 0.87,
  "os_confidence": 0.38,
  "signals": ["server_service_fingerprint", "unix_service_banner"],
  "evidence": [{
    "source": "spectrascan_go_device_intelligence",
    "method": "conservative_fingerprint_correlation",
    "details": {
      "device_type": "server",
      "os_family": "linux_unix",
      "signals": ["server_service_fingerprint", "unix_service_banner"],
      "authoritative_identity": false
    }
  }]
}
```

Insufficient evidence produces `unknown`, not a guessed type. Only confirmed K3 service fingerprints contribute service/banner signals. Vendor attribution and reverse DNS are hints, not proof of device identity. OS family is a coarse hint, never an exact distribution or version. Conflicting platform hints remain unknown.

## Python and workbench integration contract

The Go engine is a collector/validator, not a replacement for Python. The intended integration path is:

1. Python launches or consumes the Go discovery report as an optional collector result.
2. Python validates the report envelope, authorization metadata, profile version, evidence shape, finite confidence values, and target/topology consistency.
3. Python converts K4 evidence into existing `ObservationEvidence` objects and maps profile hints into the existing `modules.topology.device_fingerprints` / intelligence pipeline. Python remains authoritative for cross-source correlation and final risk conclusions.
4. Python merges Go observations into the existing `DiscoveryResult` / `NetworkGraph` without discarding Python-collected observations, historical state, findings, or evidence.
5. Existing reporting and the 3D workbench consume canonical Python topology. Go-specific fields remain additive attributes and do not require a topology schema major version.

The profile contract mirrors the existing Python device-fingerprint vocabulary where possible. The versioned Protobuf message at `proto/spectrascan/engine/v1/device_intelligence.proto` is the typed service-integration contract for the eventual Go↔Python bridge; the current CLI JSON report remains a portable diagnostic/interchange artifact. Generated bindings and the gRPC service are deliberately deferred to the dedicated integration milestone so K4 does not introduce an unreviewed runtime dependency or bypass Python's existing orchestration. The Python bridge is not yet implemented. Python fallback remains available whenever the Go executable is absent, disabled, incompatible, or returns an invalid report.

## Safety and evidence semantics

- No active probing is added in K4.
- Device type and OS family are inferences, never observations.
- Unknown is a valid result, not a failure.
- Unconfirmed banners cannot influence device classification.
- Confidence is bounded to 0–1 and is not a vulnerability or risk score.
- No inferred device or relationship is promoted to a confirmed topology edge.

## Validation

Offline tests cover router platform hints, confirmed-service correlation, rejection of unconfirmed banners, conservative unknown handling, evidence provenance, and inferred classification. Existing K1–K3 authorization, rate, timeout, service, TLS and topology tests remain in force.
