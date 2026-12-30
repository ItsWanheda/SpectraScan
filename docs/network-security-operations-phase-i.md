# Phase I — Network Security Operations & Continuous Assurance

Phase I consumes supplied topology snapshots, threat reports, policies and verification inputs. It does not initiate scans, run background polling, or mutate firewall/host configuration.

- **I1 Monitoring:** \`monitor_topology(baseline, current, expected_relationships=..., available_assets=...)\` emits stable events for newly observed assets/services, relationship changes, unexpected relationships and caller-supplied availability failures. Missing observations are not proof of outage or successful blocking.
- **I2 Posture:** \`assess_posture(graph, threat_report=..., policy_report=..., control_results=..., previous_reports=...)\` produces transparent risk-adjusted scores (not probabilities or certifications), asset-level findings, control coverage and score history.
- **I3 Compliance:** \`SecurityPolicy\` supports configurable node-kind and attribute selectors. \`evaluate_compliance\` reports pass/fail/not-applicable and accepts remediation state keyed by \`policy_id:asset_id\`. CIS-inspired baselines are policy collections, not a claim of formal certification.
- **I4 Attack surface:** \`inventory_attack_surface\` inventories hosts, devices, gateways, interfaces, services and ports; records addresses, ports, service relationships, external/internal classification, threat risk and newly observed assets. External classification is metadata/address based, not a reachability test.
- **I5 Verification:** \`verify_security_controls\` checks relationship present/absent, edge absent, attribute equality and external-exposure absence. Unknown remains unknown; verified-to-failed transitions are regressions. It does not prove firewall enforcement.
- **I6 Workbench:** \`build_security_operations_report\` assembles all domains; \`export_security_operations_report\` atomically publishes a standalone HTML report without overwriting existing files. JSON is available via \`to_json()\`.

Run:
\`\`\`bash
python -m compileall -q modules/topology/phase_i.py tests/test_topology_phase_i.py
python -m unittest discover -s tests -p "test_topology_phase_i.py" -v
python -m unittest discover -s tests -p "test_topology_*.py" -v
\`\`\`
