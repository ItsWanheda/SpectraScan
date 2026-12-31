# K32 — Remediation Workspace

## Scope

K32 adds an evidence-linked planning and governance layer to the existing Phase H defensive analysis APIs. It does not replace plan_response, plan_containment, create_remediation_tasks, or defensive snapshot validation.

## Workspace behavior

- Create proposals from individual or bulk-loaded findings.
- Preserve finding ID, active snapshot, original classification, evidence count and bounded provenance summaries.
- Retain supplied asset IDs and show which resolve in the active topology without inventing relationships.
- Track proposed action, owner, target date, analyst notes and append-only status audit entries.
- Enforce status transitions: Proposed → In review → Approved / Rejected / Accepted risk → In progress → Completed → Verified.
- Require written decision rationale. Approval requires a different named reviewer from the proposal author. This is a local safeguard, not authentication.
- Require completion notes and a verification reference before the respective transitions.
- Export/import bounded, versioned JSON packages with duplicate-safe merge and schema validation.

## Safety and evidence semantics

Every record is planning_only. Approval does not trigger firewall, host, routing, service or network changes. A Verified status means an analyst recorded a reference; it is not independent technical validation. Imported names, approvals and verification references are unauthenticated. Original evidence classification is retained and missing evidence remains missing.

## Persistence and limits

Data is local to browser storage. Limits: 1,000 tasks, 200 audit events per task, 100 notes per task, 30 evidence summaries per finding and 4 MiB per package. Source scan artifacts are not embedded.

## Navigation and validation

Route: #remediation. The workspace is registered in the Workspaces menu and command palette. Contract tests cover bounds, approval separation, transitions, evidence retention and planning-only behavior. Full acceptance requires Python, Chromium, Linux and Windows CI gates.
