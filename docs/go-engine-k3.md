# Go Engine K3 — Active Service Validation

## Scope

K3 extends K2 authorized discovery with bounded application-protocol identification and TLS evidence. It does not perform exploitation, credential testing, intrusive protocol negotiation, or remediation.

Service identification runs only against addresses and ports included in the K2 authorization scope and configured TCP port list. It is attempted only after a TCP connect probe confirms an established connection. A TCP refusal proves a host response, not a listening service.

## Confirmed service fingerprints

- HTTP: sends one `HEAD / HTTP/1.0` request and records an actual HTTP status line and optional `Server` response header.
- SSH: reads the server identification banner.
- FTP, SMTP and submission: reads a protocol greeting.
- POP3 and IMAP: reads a protocol greeting.
- TLS services: performs a TLS handshake on common TLS service ports and records negotiated protocol, cipher suite and peer certificate metadata.

Unknown ports are not assigned a service from their port number. A port with no recognized protocol response is retained as unidentified. Banner strings are bounded and control characters are sanitized. Each identification connection uses the configured probe timeout and shares the global active probe rate limiter. The existing bounded worker pool remains the concurrency ceiling.

A service is `confirmed` only when a protocol response or TLS handshake supports that classification. Confidence describes fingerprint strength; it is not a vulnerability score.

## TLS evidence

TLS observations include negotiated version and cipher suite; peer certificate subject and issuer; validity timestamps and SAN count; whether the presented leaf certificate chain verifies against system trust roots for the target IP; and a verification error when validation fails.

The TLS handshake is intentionally separated from certificate trust. A successful handshake with an expired, self-signed, mismatched, or otherwise untrusted certificate remains a confirmed TLS endpoint with `chain_verified=false`. K3 records machine-readable findings for legacy TLS versions, weak cipher suites, expired or not-yet-valid certificates, missing SANs, and untrusted certificate chains. These are configuration observations, not proof of exploitability. K3 does not silently treat an untrusted certificate as secure.

## Unexpected service exposure policy

Unexpected exposure can only be evaluated when an operator supplies a baseline. Without a baseline, every confirmed service has `exposure_status: "not_evaluated"`.

The optional service policy is an exact IP-address and TCP-port allowlist:

```json
{
  "version": "1.0",
  "allowed": [
    {"address": "192.0.2.10", "port": 443},
    {"address": "192.0.2.10", "port": 22}
  ]
}
```

Use `--service-policy ./expected-services.json`. A confirmed service on an allowlisted endpoint is `expected`; a confirmed service on any other endpoint is `unexpected`. Policy entries do not authorize scanning: the separate K2 authorization file and explicit `--scope` remain mandatory. Policy files are size-bounded, reject symlinks, unknown JSON fields and duplicate endpoints, and support exact IPv4 or IPv6 addresses. Wildcards and implicit subnet expansion are not supported.

An `unexpected` label is a baseline difference, not a vulnerability finding. Review the asset owner and change record before treating it as a security incident.

## Command

```sh
go run ./cmd/spectrascan-engine discover \
  --authorization ./approved-scope.json \
  --scope 192.0.2.0/29 \
  --tcp-ports 22,80,443,8443 \
  --service-policy ./expected-services.json \
  --output ./reports/active-validation.json
```

Service identification and TLS inspection are enabled by default for the Go CLI. Use `--no-service-identification` to disable the additional connections. `--no-tcp` disables TCP reachability and consequently leaves no TCP endpoints for service identification.

## Report contract

K3 is additive to `spectrascan-discovery/1.0`. Each target includes a `services` array. Service records carry port, transport, identified service, fingerprint, confidence, confirmed status, exposure-policy status, and optional TLS metadata. Evidence records identify the method and preserve observation provenance. Existing K2 target fields and the canonical `spectrascan-network-topology/1.0.0` topology schema remain unchanged.

TCP response states remain distinct: `connected` means the TCP handshake completed; `refused` means an explicit TCP refusal was received. A refused port is never added to the service list. Service and TLS evidence are projected into host node attributes without creating inferred topology edges.

## Validation

Offline tests use local loopback listeners and injected service identifiers. They cover HTTP status/server banners, SSH banners, TLS handshake and untrusted-certificate separation, unknown protocol refusal to guess, service identification only after successful TCP connection, service-policy exact matching, invalid policy rejection, and evidence provenance. No public or third-party hosts are contacted by tests.