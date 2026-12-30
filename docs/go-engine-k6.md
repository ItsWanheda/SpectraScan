# Go Engine K6 — Attack Surface Intelligence & Exposure Correlation

## Scope and architecture

K6 is an offline, deterministic projection over a K2–K5 discovery report. It does not
perform additional probes. Go emits evidence-backed endpoint/service/TLS exposure
records and conservative product/version correlation leads. Python remains the
authoritative cross-source security-intelligence layer and owns graph-wide
correlation, threat enrichment, persistence, history, suppression, reporting and
browser event delivery. K6 output is an additive interchange artifact, not a
replacement for `modules.topology.security_intelligence`.

## Run

Create the discovery report using the explicit K2 authorization and scope process.
Then run:

```sh
go run ./cmd/spectrascan-engine exposure --input ./reports/discovery.json \
  --vulnerability-feed ./reports/vulnerabilities.json \
  --output ./reports/exposure.json
```

The optional vulnerability feed shape is:

```json
{
  "version": "1.0",
  "vulnerabilities": [
    {"cve":"CVE-2024-12345","product":"nginx","version":"1.24.0",
     "severity":"high","source":"approved-feed"}
  ]
}
```

Feed rows require a valid CVE identifier, exact product and version strings,
severity (critical/high/medium/low/unknown), and source attribution. Input is
bounded. Matching is case-insensitive but requires exact token boundaries for
both product and version in a **confirmed service fingerprint**. A match is a
`suspected_version_correlation` lead only; it is not proof of vulnerability,
patch state, exploitability, or CVE applicability. Port-only matches and
unconfirmed services never produce vulnerability leads.

## Evidence semantics

- A confirmed service is backed by a successful TCP connection and protocol
  response/TLS handshake from the authorized validation runner.
- `unexpected_service_exposure` means a confirmed endpoint was absent from the
  supplied exact address/port allowlist. It is a baseline difference, not a
  security incident verdict.
- TLS findings are configuration observations, not exploitability claims.
- The collector's vantage point does not prove public internet reachability.
- No vulnerability is marked confirmed by K6. Unmatched feed records remain
  counted as unmatched intelligence, not findings.
- Device/OS profiles remain inferred in the source discovery report; the K6
  asset classification field does not upgrade those profiles to observed facts.

## Python integration contract

The output uses `spectrascan-go-exposure/1.0`, retains the source snapshot ID,
and includes deterministic finding IDs, classification, confidence, target,
port, evidence source/method and bounded details. A future Python adapter should
validate schema and snapshot identity, map service/TLS observations into the
existing security-intelligence input model, and preserve the distinction between
observed service evidence and suspected vulnerability correlation. Do not bypass
the canonical Python pipeline or directly publish to browser SSE.

## Safety and limits

K6 performs no network I/O, exploit validation, credential testing, packet
capture, remediation or suppression. It does not infer host reachability from
timeouts, topology edges, IP address class or port number. Discovery reports
marked partial remain marked partial in the output.
