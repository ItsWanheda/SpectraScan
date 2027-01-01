# defensive response planning — Network Defense, Response & Remediation

defensive response planning converts threat intelligence findings into offline defensive planning and evidence-based remediation. It never changes live firewall, host, routing, or service state.

## API
- plan_response: maps findings to investigation, isolation, service restriction and policy-review recommendations. Both modes are planning-only.
- FirewallRule / analyze_firewall_rules: validates IPv4/IPv6 rules and flags broad allow rules, shadowing, redundancy and conflicting overlap. Priority is an ordering hint; confirm vendor semantics.
- plan_containment: computes topology dependency closure and blocks readiness for approval when critical dependencies are present.
- create_remediation_tasks / update_remediation_task: deterministic finding-linked tasks, risk priority, assignee, due date, status, evidence and recurrence.
- validate_defense: compares snapshots for removed/remaining suspicious edges and newly observed services.
- build_defense_report / export_defense_workbench: aggregated JSON and self-contained HTML workbench.

## Safety and interpretation
Recommendations do not authorize actions. No live controls are invoked. Containment requires owner review for critical dependencies. Missing edges in a later snapshot do not prove successful blocking; corroborate with fresh flow telemetry and independent service checks. Rule precedence is platform-specific. Findings remain investigation leads, not proof of compromise.

## Tests
Run python -m unittest discover -s tests -p "test_topology_defense.py" -v, followed by the network intelligence, E, F and G suites.
