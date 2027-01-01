# threat intelligence — Network Threat Intelligence & Detection

threat intelligence adds an offline-first analysis layer over canonical topology. It consumes caller-imported observations and indicators; it does not fetch feeds, resolve domains, scan ports or initiate network traffic.

## G1 Behavioural anomaly detection
- build_behavioral_baseline records peer, service, DNS and host observation baselines.
- analyze_threats(..., baseline=...) detects new peer, service and DNS relationships.
- Historical topology deltas retain added/missing node and edge context; service-node deltas separately detect newly observed service exposure. Host observation-count and byte-volume surges are compared with baseline values.
- Explicit segment metadata enables cross-segment communication leads.
- A prior collection baseline is required for novelty detection; a baseline built from the same events intentionally yields no novelty.

## G2 Threat indicator correlation
ThreatIndicator supports IP, domain, hostname, MD5, SHA-1, SHA-256 and SHA-512. Values are normalized and exactly matched against canonical node labels, identities and supported attributes. Source, confidence, first/last-seen, expiry, reference and evidence are retained. Expired and stale indicators are downgraded. Only exact current matches receive confirmed_indicator_match classification; this confirms a value match, not malicious activity.

## G3 Suspicious communication analysis
CommunicationObservation represents imported flow/DNS evidence. Analysis identifies new peers, novel destination service tuples, novel DNS relationships, external communication and explicit cross-segment communication. Public routability is not maliciousness; DNS novelty is not a reputation verdict.

## G4 Explainable prioritization
Each finding uses bounded components: signal confidence 35%, behavioural anomaly 25%, network exposure 20%, asset importance 20%. Scores range 0–100 and map to low/medium/high/critical. Scores prioritize investigation; they are not calibrated probabilities of compromise.

## G5 Cross-feature areanvestigation
analyze_threats accepts network intelligence intelligence and attack-surface analysis investigation reports or dictionaries and retains their source findings as context. previous_graph enables historical comparison historical service exposure comparison. Entity IDs and evidence provenance are retained. attack-surface analysis attack-path nodes are correlated with affected assets, while inferred paths remain labelled as leads. Prior findings are not treated as independent confirmation.

## G6 Threat Intelligence Workbench
ThreatReport.to_json produces bounded JSON. to_html and export_threat_workbench produce a self-contained HTML workbench with overview, affected-asset relationships, indicator matches, finding filters and timeline. Canvas relationships are schematic co-occurrence, not verified network paths. Export refuses to overwrite an existing file.

## API quick start
```python
from modules.topology import ThreatIndicator, CommunicationObservation, build_behavioral_baseline, analyze_threats, export_threat_workbench
baseline = build_behavioral_baseline(previous_flow_records)
indicators = [ThreatIndicator("domain", "suspicious.example", "analyst-import", 0.9)]
flows = [CommunicationObservation("10.0.0.10", "203.0.113.8", "2026-12-29T10:00:00Z", destination_port=443)]
report = analyze_threats(topology, indicators=indicators, observations=flows, baseline=baseline,
                         previous_graph=previous_topology, intelligence=phase_c_report, investigation=phase_f_report)
export_threat_workbench(report, "threat-investigation.html")
```

## Interpretation and limits
- All input is caller-supplied; no online threat-feed dependency exists.
- Observed data, imported indicators and derived heuristics remain distinguishable.
- Findings are leads, not proof of compromise, exploitability, command-and-control or attribution.
- Analysis is bounded by observation, indicator, finding and report size limits.
- Workbench report strings are escaped before DOM rendering.
