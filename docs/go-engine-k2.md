# Go Engine K2 — Concurrent Network Discovery

## Status

K2 adds the first Go collection subsystem while preserving the existing Python
discovery engine. The Go engine remains an optional, independently versioned
component. K2 does not perform service identification, vulnerability
validation, traffic capture, TLS inspection, or remediation.

## Authorization boundary

Every discovery run requires an explicit UTF-8 JSON authorization record.
The record must set authorized to true and include an owner, ticket, purpose,
timezone-aware RFC3339 expiry, and one or more exact IP/CIDR networks. Unknown
JSON fields are rejected. The file is size-bounded, must be a regular file,
and symlink paths are rejected.

Example:

```json
{
  "authorized": true,
  "authorized_by": "Network Operations",
  "ticket": "CHANGE-1234",
  "expires_at": "2099-01-01T00:00:00Z",
  "networks": ["192.0.2.0/24"],
  "purpose": "Approved asset inventory"
}
```

A requested scope must be fully contained by at least one approved network.
An authorization record does not expand the explicit requested scope.
Maximum target expansion is 4,096 addresses. IPv4 network and broadcast
addresses are excluded for prefixes up to /30; /31 and /32 targets are
retained. IPv6 subnet-router anycast network addresses are excluded. The scan
context is bounded by the authorization expiry and is cancelled when that
approval expires.

The approval file is an operator attestation, not a cryptographic proof of
ownership. Protect it and verify the referenced ticket and scope through the
organization's authorization process.

## Discovery signals

- ICMP: a single platform-native ping command is run with a finite timeout.
  An echo reply is positive evidence. A timeout is not proof that a host is
  offline.
- TCP reachability: a small explicitly configured list of TCP ports is tested
  with bounded connect timeouts. A completed connection or a TCP refusal from
  the target is recorded as a positive response. K2 does not identify services
  or classify vulnerabilities from these results.
- Active ARP: IPv4 targets are eligible only when they fall inside an
  enumerated, up local interface prefix. Linux and macOS may use an installed
  `arping` utility. If the utility is missing, permissions are insufficient,
  or the platform is unsupported, the result is reported as unavailable. No
  active ARP request is sent to off-link targets.
- Neighbor cache: the operating-system neighbor table is read after probing.
  Cached mappings are labelled `neighbor_cache_only` when no active response
  was confirmed. Cache age is unknown and the mapping does not prove current
  reachability.
- Reverse DNS: PTR lookup is performed only for responsive or neighbor-cache
  observations. The PTR name is supporting context, not an authoritative
  asset identity.
- OUI: an optional local CSV database maps the first 24 bits of a normalized
  MAC address to a vendor name. No online vendor lookup is performed.

## Result states

| State | Meaning |
| --- | --- |
| `responsive` | At least one active ARP, ICMP, or TCP response was confirmed |
| `neighbor_cache_only` | A MAC mapping was present in the OS cache, with no active response |
| `no_response_observed` | Probes did not produce positive evidence; this does not mean offline |
| `not_attempted` | Cancellation or authorization expiry prevented a probe from starting |

Only responsive and neighbor-cache-only observations are projected into the
canonical topology model. Each projected node is classified as observed and
contains evidence records. The status and evidence method distinguish active
responses from cached mappings. No inferred relationship is upgraded to
observed.

## Bounded execution

The collector uses a fixed-size worker pool, a bounded jobs channel, and one
global token bucket for all active probes. It does not create one goroutine per
target. Defaults are 32 workers, 128 queued jobs, 20 probe starts per second,
a burst of 5, and a 750 ms probe timeout. The command caps workers at 256,
queue size at 4,096, and target count at 4,096. Partial results are retained
and unstarted targets are explicitly marked when cancellation occurs.

## Command

Run from `engine/go`:

```sh
go run ./cmd/spectrascan-engine discover \
  --authorization ./approved-scope.json \
  --scope 192.0.2.0/29 \
  --output ./reports/discovery.json
```

The example range is reserved for documentation. Replace it only with a
network covered by a verified approval record.

Useful options:

- `--scope`: exact IP address or CIDR; repeat for multiple approved ranges.
- `--workers`, `--max-targets`: concurrency and expansion ceilings.
- `--rate`, `--burst`: global active-probe rate controls.
- `--timeout`: per-probe timeout from 50 ms to 10 seconds.
- `--tcp-ports`: up to 8 TCP reachability ports; default 443,80.
- `--no-icmp`, `--no-arp`, `--no-tcp`: disable individual active probe types.
- `--no-neighbor-cache`, `--no-reverse-dns`: disable passive enrichment.
- `--oui-db`: local CSV with OUI prefix and vendor columns.
- `--output -`: write the report to stdout.
- `--overwrite`: replace an existing report atomically.

File output is written with owner-only permissions through a temporary file.
Existing files are not overwritten unless `--overwrite` is supplied.
Symlink destinations are rejected.

## Report contract

The report uses `spectrascan-discovery/1.0` and embeds a topology object using
the existing `spectrascan-network-topology` schema version `1.0.0`. The
existing Python topology model and report schema are unchanged. The Go report
includes explicit authorization metadata, requested scopes, interface
inventory limited to interfaces intersecting the requested scope, per-target
states, probe methods, evidence, warnings, and the canonical topology view.

## Validation

Tests use injected probe, resolver, neighbor, interface, and clock providers.
They do not require a live network. Coverage includes authorization subset
enforcement, address expansion limits, network/broadcast handling, bounded
worker execution, cancellation and partial results, ARP link-local selection,
MAC normalization, neighbor-table parsing, OUI lookup, deterministic topology
output, and report file overwrite protections. CI runs unit tests and static
analysis on Windows, Linux, and macOS; the Linux job also runs the race
detector.
