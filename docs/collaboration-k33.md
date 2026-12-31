# K33 — Collaboration

## Scope

K33 adds a case-linked collaboration layer to the offline workbench. It complements K30 case management and K32 remediation planning.

## Capabilities

- A collaboration room is scoped to an existing K30 investigation case.
- Role-labelled participants: owner, editor, reviewer and viewer.
- Append-only comments and replies, with author display label, role label and timestamp.
- Activity audit entries for room creation, local profile changes, participant labels, comments, replies and package imports.
- Portable versioned JSON room export/import with bounded collections, schema validation and ID-based deduplication.
- Same-origin browser-tab presence using BroadcastChannel where available, plus a storage-event refresh fallback for room records.

## Important trust boundary

The generated viewer is offline and has no authenticated server. Participant names, role labels, approvals and imported comments are not authenticated. Role checks are UI workflow affordances, not security authorization. Presence represents other open tabs in the same browser origin/profile only—not remote collaborators. There are no remote invitations, server-side storage, or cross-device synchronization.

## Bounds

Maximum 50 participant labels, 500 comments, 2,000 audit entries and 2 MiB per package. Comment body is limited to 4,000 characters. Imported text is rendered through text nodes, not HTML.

## Navigation and validation

Route: #collaboration, available from the Workspaces menu and command palette. Contract tests cover room schema, role vocabulary, bounded collections, local-only transports, import/export, same-origin presence and explicit absence of server authentication.
