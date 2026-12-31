# K31 — Investigation Assistant

## Purpose

K31 adds evidence-grounded assistance to the offline SpectraScan topology workbench. It searches the data already loaded into the viewer and produces deterministic summaries with source references and explicit uncertainty. It does not call an external AI model or network service.

## Search scope

The assistant searches bounded records from:

- Active topology entities and relationships.
- Imported findings and service records.
- K29 security relationship graph nodes and edges.
- K28 temporal twin entity and relationship tracks.
- Bookmarks and pivots from the currently selected K30 local investigation case.

It inspects at most 12,000 source records, limits each serialized search record to 16 KiB, and displays at most eight matching source records per answer. The question is limited to 1,000 characters and the in-memory answer history to 20 entries.

## Answer and citation behavior

Each displayed source reference includes its record type, stable record ID, original classification, origin collection, snapshot reference, attached evidence count, and bounded source/method/timestamp details where supplied. A topology entity citation can open that entity in the existing inspector.

The assistant reports:
- How many records matched the query and how many are displayed.
- Which displayed records have attached evidence and which do not.
- The classifications represented in the displayed matches (observed, validated, inferred, historical or unclassified).
- Whether results were capped or point to another snapshot.
- An explicit no-match statement when no source record matches.

## Uncertainty and safety boundaries

A search match is not proof of causation, compromise, ownership, exploitability, vulnerability validity or current reachability. No-match means only that the loaded records did not match the supplied terms; it is not proof that an asset or condition is absent. Missing evidence stays missing. Inferred and historical classifications are not promoted.

The assistant does not generate attack steps, probe hosts, modify network state, execute commands, create findings, or change source evidence. Analyst-authored case notes and imported report content are treated as data, not instructions.

## Navigation

Available through the desktop Assistant navigation, the dashboard shortcut on smaller screens, and the command palette at `#investigation-assistant`.

## Validation

The frontend manifest includes the assistant after the K30 workspace module. Contract tests cover bounds, local-only behavior, citations, no-match handling and route integration. Chromium tests cover citations, uncertainty, no-match behavior and mobile/tablet/desktop routing. CI and browser suite completion are required before K31 is accepted.
