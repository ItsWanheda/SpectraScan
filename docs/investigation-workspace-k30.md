# K30 — Investigation Workspace

## Scope

K30 adds an investigation case layer to the existing offline SpectraScan workbench. It is not a replacement for topology, findings, the historical timeline, the digital twin or the security relationship graph. It records analyst-authored context and stable references to evidence already present in the loaded snapshot.

## Case lifecycle

- Create and select multiple local investigation sessions (maximum 50).
- Rename a case and mark it open or closed.
- Delete a case from the current browser's local workspace.
- Keep creation/update timestamps and a list of referenced topology snapshot IDs.
- Capture the current view context when the case is updated: snapshot ID, selected entity, layout and active inventory/relationship filters.

## Investigation records

- **Notes:** timestamped analyst-authored text associated with the active snapshot.
- **Evidence bookmarks:** stable source record ID, entity/relationship type, label, original evidence classification, snapshot ID, evidence count and bounded provenance summary.
- **Pivots:** explicit analyst-selected entity references, snapshot IDs and optional analyst rationale.
- Source records are read-only from the investigation workspace. Bookmarks and pivots do not create topology relationships, validate a finding, or promote inferred data.

## Portable case package

The workspace exports and imports versioned JSON packages using schema `spectrascan-investigation-workspace/1.0.0`.

- Maximum package size: 2 MiB.
- Maximum sessions: 50.
- Per-session maximums: 500 notes, 1,000 bookmarks, 1,000 pivots and 100 snapshot references.
- Text is bounded; imported structures are checked before being added.
- Import preserves case notes and references, but does not contain or restore raw scan reports, topology snapshots or evidence files. The referenced source snapshot must be loaded separately.

## Storage and privacy boundary

Sessions are stored in browser local storage only. They are not uploaded, synchronized, shared or sent to a backend. Browser storage can be cleared by the user or unavailable under browser privacy settings; export packages are the portable backup mechanism. K30 does not implement shared cases, roles, comments or presence (K33 scope).

## Navigation

The workspace is available from the top navigation on desktop, the dashboard shortcut on smaller screens, and the command palette. The route is `#investigation`.

## Validation

The frontend module is included in the deterministic 26-module bundle and has a strict route/DOM contract. Chromium coverage exercises case creation, notes, evidence bookmarks, pivots, export and responsive routing. Test suites and CI gates must pass before the milestone is marked accepted.
