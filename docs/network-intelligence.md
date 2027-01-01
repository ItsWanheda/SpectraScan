# network intelligence — Network Intelligence & Relationship Analysis

network intelligence consumes network discovery discovery results and optional independently collected service observations. It is an offline analysis layer: `analyze_network` does not initiate network connections or expand scan scope.

## API

```python
from modules.topology import (
    DiscoveryResult, DiscoveryObservation, ObservationEvidence,
    ServiceObservation, analyze_network,
)

evidence = ObservationEvidence("authorized-lab", "tcp-connect")
discovery = DiscoveryResult(
    networks=("192.0.2.0/24",),
    observations=(
        DiscoveryObservation(
            "192.0.2.20", "responsive", "tcp-connect", 0.98,
            hostname="lab-server-01", open_ports=(22, 443),
            evidence=(evidence,),
        ),
    ),
)
report = analyze_network(
    discovery,
    snapshot_id="lab-network-2026-01",
    services=(
        ServiceObservation("192.0.2.20", 22, banner="OpenSSH_9.6p1"),
        ServiceObservation("192.0.2.20", 443, banner="nginx/1.24.0"),
    ),
)
print(report.to_dict())
```

## Intelligence produced

- Explainable device fingerprints from hostnames, supplied vendor/OUI hints, and observed port combinations. Unsupported identities remain `unknown`; classifications are inferred and confidence-scored.
- Service inventory nodes and `provides_service` relationships, including recognized service categories and conservatively parsed versions when a banner is explicitly supplied.
- Gateway correlation and subnet relationships. Shared-gateway edges are inferred and carry lower confidence; they are not claims of direct host-to-host communication.
- IPv4/IPv6 CIDR overlap analysis.
- Findings for potentially risky cleartext remote access, reachable data/management services, conflicting service banners, and overlapping subnet ranges. Findings explain the evidence and remain leads for verification, not proof of compromise.
- Topology enrichment that preserves the topology data model schema version and existing discovery evidence.

## Service evidence boundaries

network discovery's TCP-connect observations establish reachability of a port, not the application protocol or version. Version extraction is only attempted from a separately supplied `ServiceObservation.banner`; network intelligence does not perform banner grabbing. Vendor hints are optional caller-supplied values; a small deterministic OUI hint table can derive a tentative vendor from caller-supplied MAC mappings. MAC/OUI-derived vendors remain hints, not verified asset ownership or device identity. Explicit service dependencies are accepted only when both endpoint services exist in supplied service observations; their TCP/UDP transport, observed/inferred classification and evidence are retained.

## Relationship semantics

- `provides_service`: observed service association when the caller supplies a service observation.
- `fingerprinted_as`: inferred device classification.
- `shares_subnet`: inferred co-residency based on CIDR membership; it does not claim direct host-to-host reachability.
- `shares_default_gateway`: inferred correlation based on known subnet membership and a local default route; not a measured forwarding path.
- `depends_on_service`: explicitly supplied TCP/UDP service dependency, with observed/inferred status and evidence.
- `overlapping_subnets`: finding describing overlapping CIDR ranges, not automatically a routing fault.

Every finding includes a stable ID, severity, confidence, related entity IDs, and evidence. Observed and inferred graph edges remain distinct.

## Validation

The independent network intelligence fixture suite is `tests/test_topology_intelligence.py`. It covers dual-stack addressing, classification, vendor hints, service/version parsing, service-only observations, gateway correlation, overlapping networks, conflicting banners, malformed inputs, and JSON output. Run it with:

```bash
python -m unittest tests.test_topology_intelligence
```

The complete project CI suite remains the final cross-platform validation gate.
