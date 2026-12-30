# K17 — Search & Command Palette

**Status: implementation committed; CI validation pending.**

K17 adds global search over the currently loaded workbench dataset and a keyboard-driven command palette. Search is local and deterministic; it does not issue network requests or trigger discovery.

## Search coverage

- Network entities: labels, identity, stable IDs, kinds, evidence classification and normalized attributes.
- Relationships: source/target labels, relationship type, stable ID and classification.
- Services: service name, address/target, port, protocol/transport, state and supplied fingerprint/banner fields.
- Security findings: title, ID, severity, description and classification.

Results are built from the currently loaded topology/report data only. No external search index or unobserved asset is introduced. Empty-query state offers navigation and workbench commands; a query filters command labels and indexed data.

## Command palette

- Opens from the global Search control or Ctrl+K / Cmd+K.
- Supports live filtering, Up/Down navigation, Enter execution and Escape dismissal.
- Includes safe navigation to Dashboard, Topology, Findings, Traffic, History and Reports, plus a command to focus the existing inventory search.
- Entity and relationship results open the existing inspector with the selected evidence record. Finding results navigate to the existing findings view. Service results select a matching loaded entity when one can be resolved; otherwise they open the existing traffic view.
- Uses native dialog semantics, labelled search input, listbox/option roles, live result status and visible keyboard guidance.

## Safety and compatibility

- Commands only navigate or focus existing UI. They do not start scans, send probes, modify data, or perform privileged operations.
- Search uses only the already-normalized workbench data. Existing evidence classifications and provenance are preserved.
- No new network access, external assets, runtime dependencies or frontend framework were added.
- The delivered HTML remains a deterministic single-file offline workbench.

## Validation

Chromium coverage checks keyboard opening, entity and finding search, Enter execution, Escape dismissal, and the visible open/close control. Frontend architecture coverage checks deterministic module assembly and the new module's presence. Existing Linux/Windows Python regression and browser validation remain phase gates.
