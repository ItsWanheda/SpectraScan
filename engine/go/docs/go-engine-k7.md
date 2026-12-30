# K7 — Evidence-backed Reachability Graph

K7 adds deterministic graph projection over a versioned Go discovery report.

- A successful TCP connect creates a directed edge from the authorized scanner vantage to the target TCP endpoint.
- A refused connection is not represented as an open endpoint.
- The graph does not infer host-to-host reachability from a shared subnet, topology proximity, or co-discovery.
- A path in this report is an observed scanner-to-endpoint path, not an exploit path or proof of reachability from every Internet location.
- External reachability requires an explicitly identified external vantage and its own successful observation; the current discovery schema does not claim that.

Run:

```bash
go run ./cmd/spectrascan-engine reachability --input ./reports/discovery.json --output ./reports/reachability.json
```

K7 is an evidence graph foundation. Multi-vantage reachability matrices and cross-host path traversal require explicit directed source/target probe observations and are not fabricated from ordinary port scans.
