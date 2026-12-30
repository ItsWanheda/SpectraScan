# Attack Surface & Security Intelligence

SpectraScan's offline security intelligence command correlates canonical topology,
active TCP validation, imported vulnerability intelligence, threat indicators,
communication observations, historical configuration and analyst suppressions.

It does not exploit services, change firewall rules, execute containment, or infer
successful reachability from a topology edge alone.

## Run an analysis

First create an active validation report using the explicitly authorized topology
validate command. Then correlate it with the canonical topology:

    py -m uv run python -m modules.topology.cli security --topology .\reports\topology.json --validation .\reports\validation.json --vulnerability-intelligence .\reports\vulnerabilities.json --indicators .\reports\indicators.json --communications .\reports\communications.json --communication-baseline .\reports\communication-baseline.json --previous-topology .\reports\topology-previous.json --suppressions .\reports\suppressions.json --output .\reports\security-intelligence.html

JSON output can be selected with --format json or a .json output path.
Existing reports are not overwritten unless --overwrite is supplied.

Optional inputs may be omitted. Without an active-validation report, no vulnerability
is promoted to a reachable exposure. Unmatched vulnerability feed records remain
visible as unverified intelligence with zero exposure risk.

## Input formats

Each optional feed is a JSON object with the named array. For vulnerability input,
the command also accepts the existing SpectraScan/NVD report shape using a findings
or cves array. Its detected_version, id and ports fields are retained and correlated
against exact open service observations.

vulnerabilities.json:

    {
      "vulnerabilities": [
        {
          "cve": "CVE-2099-0001",
          "product": "nginx",
          "version": "1.24.0",
          "severity": "high",
          "source": "approved vulnerability feed"
        }
      ]
    }

indicators.json:

    {
      "indicators": [
        {
          "indicator_type": "ip",
          "value": "203.0.113.20",
          "source": "analyst-reviewed feed",
          "confidence": 0.9,
          "expires_at": "2027-01-30T00:00:00Z"
        }
      ]
    }

Supported indicator types include IP, domain, hostname and common file-hash
formats. Exact normalized matches are still not proof of malicious activity.

communications.json:

    {
      "communications": [
        {
          "source": "192.0.2.10",
          "destination": "203.0.113.20",
          "timestamp": "2026-12-29T10:00:00Z",
          "protocol": "tcp",
          "destination_port": 443,
          "bytes_sent": 4096
        }
      ]
    }

suppressions.json:

    {
      "suppressions": [
        {
          "rule_id": "SUP-104",
          "reason": "Accepted risk until the approved maintenance window",
          "analyst": "security-team",
          "ticket": "CHANGE-104",
          "expires_at": "2027-01-30T00:00:00Z",
          "finding_code": "reachable_vulnerability_lead",
          "asset_id": "host:0123456789abcdef01234567"
        }
      ]
    }

A suppression must target one exact finding ID, or a finding code plus asset ID.
It requires a reason, analyst, ticket and expiry. Expired suppressions do not apply.
Suppressed findings remain in the report's separate audit collection; they are not
deleted or treated as resolved.

## Security analysis coverage

| Capability | Analysis |
|---|---|
| S1 | Relationship graph combines canonical topology edges, observed communication relationships and verified TCP reachability edges. |
| S2 | Vulnerability intelligence is correlated with exact service/version observations and matching active-validation endpoint/port records. |
| S3 | Reachable vulnerability prioritization includes severity, verified reachability, asset criticality and correlation confidence. |
| S4 | Historical snapshots are compared for security-relevant TLS, certificate, encryption, exposure and authentication attributes. |
| S5 | Imported indicators are normalized and exactly matched against canonical asset attributes. |
| S6 | Expiring, ticketed, analyst-attributed suppression rules preserve the original finding and audit details. |
| S7 | Asset criticality uses explicit metadata, role baselines and relationship centrality. |
| S8 | A self-contained HTML workbench visualizes assets, relationships, findings, drift and exposure. |
| S9 | New peers, new services, external communication, DNS novelty, cross-segment traffic and activity surges are correlated. |
| S10 | Risk components, evidence, confidence, classifications and scoring formula are included in JSON and HTML output. |

## Interpretation rules

- verified_tcp_reachability means a TCP connection succeeded from the active
  validation runner to the exact address and port in the evidence record.
- observed_communication means a flow record was supplied. It is not proof of
  an inbound connection or of a network path from every vantage point.
- Existing topology edges retain their original observed/inferred classification.
  A topology relationship is not silently promoted to active reachability.
- suspected_version_correlation is not a confirmed vulnerability. A banner can
  be incomplete or misleading, and patch backports or vendor builds can change
  applicability.
- Threat indicator matches and behavioral anomalies are investigation leads,
  not compromise verdicts.
- A configuration drift record means a security-relevant attribute changed between
  supplied snapshots. It does not by itself establish a policy violation.
- A failed TCP connection is not proof that a firewall blocked the connection.
- No exploit validation, credential testing, payload capture or automatic
  remediation is performed.

## Scoring

Vulnerability exposure score (0–100):

    100 * (0.40 * V + 0.30 * R + 0.20 * C + 0.10 * Q)

Where V is normalized vulnerability severity or CVSS base score, R is verified
reachability, C is asset criticality, and Q is confidence in the service/version
correlation. R is 1 only for an exact open endpoint/port confirmed by active
validation; otherwise no reachable exposure is emitted.

The existing threat engine retains its separate score:

    100 * (0.35 * Q + 0.25 * A + 0.20 * E + 0.20 * I)

Where Q is evidence confidence, A is behavioral anomaly, E is exposure, and I is
asset importance. The report identifies which scoring model produced each finding;
the two formulas are not silently mixed.

## Resource and evidence boundaries

Input counts and report sizes are bounded. The analysis is offline and deterministic
for a fixed input set and now timestamp. It preserves source, method, timestamps,
snapshot IDs and endpoint/port details where supplied. Missing evidence remains
unknown rather than being filled with guessed values.
