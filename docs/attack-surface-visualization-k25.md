# K25 — Attack Surface Visualization

**Status: implementation committed to `feat/network-intelligence-3.0.0`; CI acceptance pending.**

K25 adds a dedicated, bookmarkable Attack Surface workspace to the offline network investigation viewer. It is a read-only projection of imported or streamed service observations, graph service/port entities, and linked security findings.

## Surface inventory

The page displays service name, address, port, transport, linked host, attached evidence count, and linked finding count. It includes local search and filters for all services, reachable services, externally classified records, externally verified records, and services with evidence-backed leads.

When a separate service-observation list is absent, graph entities of kind `service` or `port` are used as the source, provided that address, port, transport and entity evidence can be associated.

## Exposure semantics

The visualization keeps three categories separate:

- **Network reachable:** the supplied service record explicitly reports an open/reachable state or a `network-reachable` exposure classification. The observation vantage is not inferred.
- **External-facing label:** the service record explicitly carries an external/public/Internet-facing classification or corresponding boolean. This classification alone does not prove that a scan was performed from outside the network.
- **External vantage verified:** the service is reported reachable and an evidence-bearing record explicitly identifies an external/Internet/public vantage through a vantage/observer field, external-vantage provenance phrase, or dedicated external-vantage flag.

A service with only a generic `network-reachable` classification is not counted as Internet-exposed. Missing vantage information stays unknown.

## Security leads

Findings are associated with a service only through its stable service entity ID or the linked host entity ID. A lead is counted as evidence-backed only when it is linked to the supplied host/service and the finding itself contains one or more evidence records. Findings without their own evidence remain visible as unqualified leads rather than being silently discarded or promoted to confirmed vulnerabilities.

Severity, classification and confidence remain the values supplied by the source report. Banner/CVE text correlation alone is not treated as vulnerability confirmation.

## Integration and safety

- Added the allowlisted `#attack-surface` route, top navigation, dashboard shortcut, and command-palette command.
- Existing advanced investigation filters are applied to services and linked findings.
- Responsive inventory cards and evidence panels support desktop, tablet and mobile; the narrow mobile header uses the dashboard shortcut to avoid crowding.
- Host, service and finding associations are indexed by stable graph IDs and endpoint keys.
- Imported values are rendered as text. The view does not probe targets, test authentication, infer Internet reachability, execute report content, or modify network state.

## Validation

Browser regression coverage includes external-vantage verification versus generic network reachability, an externally classified record without external-vantage evidence, evidence-backed versus unqualified findings, local filtering, responsive layout and bookmarkable route navigation. The frontend bundle/syntax tests, Chromium suite, and required Linux/Windows CI remain release gates.
