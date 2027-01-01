# active network validation — Active Network Security Validation

active network validation turns previously collected topology and security evidence into bounded
active validation. It is an opt-in, explicitly authorized TCP/TLS test engine.
It does not exploit vulnerabilities, authenticate to services, brute-force
credentials, change firewall rules, or alter hosts.

## J1 — Active service validation

```bash
python SpectraScan.py topology validate \
  --authorization ./authorization.json \
  --config ./validation-job.json \
  --timeout 2 --scan-timeout 300 --concurrency 8 --rate 4 \
  --output ./reports/active-validation.html
```

The service engine:
- Performs TCP connect checks against explicit target/port lists.
- Records open, timeout, and closed-or-filtered outcomes separately.
- Collects bounded service banners for a small set of safe protocols.
- Tests TLS 1.0–1.3 negotiation where supported by the local Python/OpenSSL
  runtime and records certificate verification and cipher details.
- Marks open services outside a supplied expected-service inventory as
  unexpected exposure evidence.
- Does not infer that a failed connection proves a firewall rule is effective.

## J2 — Segmentation validation

Add segmentation_paths to the job JSON. Each item must specify source,
destination, port, and expected (allowed or blocked). Both endpoints must be
inside the authorization record. The test is a TCP connection attempt from
the machine running SpectraScan to the destination. It does not emulate
traffic from the source host or claim to test every routing path. A successful
connection is confirmed from the execution point; a failed connection is
blocked_or_unreachable, not proof of firewall enforcement.

## J3 — Firewall and access-control validation

The segmentation path's expected state is treated as the declared access
expectation. Results are correlated into:
- ineffective_restriction when a deny expectation is reachable;
- unexpected_block when an allow expectation is not reachable; and
- consistent_or_unconfirmed otherwise.

The job file can also include firewall_rules in the defensive response planning FirewallRule
shape. active network validation runs the existing static rule analyzer for broad allows,
shadowing, redundancy and conflicts, then places those findings alongside
observed path results and matched rule IDs. This does not prove which device
enforced a rule or model every vendor's priority semantics.

## J4 — Vulnerability exposure validation

Optional vulnerability_intelligence records are correlated only when:
- the service is reachable;
- the product string matches the observed fingerprint; and
- the exact version string is present in the service banner/fingerprint.

Results remain suspected, never confirmed vulnerabilities. Port-only matches
are rejected. Supply trusted, locally curated intelligence with source,
product, version, CVE and severity fields. Asset criticality is an optional
0–1 map keyed by target.

## J5 — Controlled security testing

Every run requires a JSON authorization record:

```json
{
  "authorized": true,
  "authorized_by": "Network Security Owner",
  "ticket": "CHANGE-1234",
  "purpose": "Approved internal service exposure validation",
  "expires_at": "2027-01-15T18:00:00Z",
  "targets": ["192.0.2.10", "lab.example"],
  "networks": ["192.0.2.0/28"]
}
```

Use exact targets for hostnames or individual IPs, and networks for CIDR
ranges. Resolved addresses must remain inside an authorized CIDR unless the
exact hostname/IP is explicitly authorized. Expired records and out-of-scope
targets fail closed. Keep authorization records under change control.

Hard limits: 256 targets, 256 ports, 4,096 resolved probes, concurrency 1–32,
rate 0.1–100 probe starts/second, per-connection timeout 0.05–15 seconds, total CLI deadline 1–3600 seconds.
Ctrl+C requests cooperative cancellation. Authorization expiry is also a hard
deadline: new probes stop and in-flight socket operations are bounded by the
remaining authorization window. Every report records authorization
identity, ticket, purpose, expiry, exact authorized targets/networks, start and
completion timestamps, test counts, and per-probe TCP evidence. Security-intelligence
correlation accepts only successful TCP evidence whose endpoint is inside that
recorded scope and whose observation time falls within the report window.

## Job configuration

```json
{
  "targets": ["192.0.2.10"],
  "ports": "22,80,443,8080,8443",
  "expected_services": [
    {"target": "192.0.2.10", "port": 443}
  ],
  "firewall_rules": [
    {
      "id": "deny-database",
      "action": "deny",
      "source": "192.0.2.0/24",
      "destination": "192.0.2.11/32",
      "protocol": "tcp",
      "port_start": 5432,
      "port_end": 5432,
      "priority": 10
    }
  ],
  "segmentation_paths": [
    {
      "source": "192.0.2.10",
      "destination": "192.0.2.11",
      "port": 5432,
      "expected": "blocked",
      "policy": "deny"
    }
  ],
  "vulnerability_intelligence": [
    {
      "product": "openssh",
      "version": "9.2",
      "cve": "CVE-2099-0001",
      "severity": "high",
      "source": "approved internal intelligence feed"
    }
  ],
  "asset_criticality": {"192.0.2.10": 0.9}
}
```

## J6 — Unified 3D workbench

The canonical 3D viewer remains the shared visualization surface. Add one or
more JSON reports from Phases C–J to the canonical topology snapshot:

```bash
python SpectraScan.py topology 3d \
  --topology ./reports/topology.json \
  --reports ./reports/intelligence.json \
  --reports ./reports/threat.json \
  --reports ./reports/defense.json \
  --reports ./reports/security-operations.json \
  --reports ./reports/active-validation.json \
  --output ./reports/spectrascan-3d.html
```

Imported findings are normalized into the shared evidence review queue. The
3D viewer remains offline and does not execute report content or initiate
network activity. Reports with unknown schemas are retained as source metadata
but are not treated as verified findings.

## Expanded investigation workbench

The unified HTML workbench groups assets by supplied subnet, VLAN, network or gateway
attributes and renders common device classes with distinct geometry (router,
switch, firewall, server, printer, phone, access point, camera and workstation).
Classification and device type remain evidence-dependent; an unknown fingerprint
is not silently promoted to a confirmed device identity.

The workbench also supports:
- Layer filtering and network-zone outlines in the 3D scene.
- Directional communication-flow overlays when imported flow records contain
  source and destination identifiers, plus byte/packet counters and timestamps
  in the traffic review panel.
- Added, removed/not-observed and changed asset/relationship review when a
  snapshot-difference report is imported.
- Per-asset service/TLS evidence and linked security findings.
- Shortest recorded relationship-path tracing between selected assets.
- Responsive inventory and inspector panels on tablet and mobile layouts.

Traffic visualization requires actual flow observations. The viewer does not
synthesize packet data, and animated relationship indicators are not live traffic.
Likewise, discovery status displayed in an exported HTML file is the status
contained in the imported report. Continuous progress updates and newly found
assets require a running discovery event transport; the offline HTML export does
not itself keep a discovery process alive or connect to a scanner.

For best results, pass the canonical topology plus the available intelligence,
threat, defense, security-operations, active-validation, flow and historical
diff JSON reports through repeatable `--reports` arguments. Unsupported report
shapes are retained as source records rather than treated as verified evidence.

## Scope and limitations

- TCP connect and TLS checks only; no exploit payloads or credentials.
- No active UDP, ICMP, raw packet, or stealth scanning.
- Segmentation checks originate from the SpectraScan execution host.
- A TCP timeout cannot distinguish a firewall drop from routing failure,
  host outage, or service overload.
- TLS protocol availability depends on the platform's OpenSSL build and
  security policy; unsupported protocol versions are reported as such.
- Vulnerability matches are triage leads, not proof of exploitable software.
- active network validation does not change firewall, routing, endpoint, or service configuration.
