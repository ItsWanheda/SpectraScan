# K23 — Device Inspector

## Purpose

Provide a structured, evidence-aware view of a selected network device or entity. The inspector is read-only and presents the data supplied by the imported topology and intelligence reports.

## Inspector panels

- **Summary:** entity identity, device classification, evidence state, confidence, relationship and evidence counts, network snapshot, connected entities, and investigation path actions.
- **Network:** supplied primary/additional addresses, MAC address, hostname/FQDN, subnet/CIDR, VLAN, gateway, and network zone.
- **Hardware:** supplied vendor, model, serial number, operating system, interfaces, and port metadata.
- **Services:** imported service records associated by explicit identity/address matches. Active service filters are respected.
- **Security:** findings explicitly referencing the selected stable entity ID, plus its evidence provenance.

## Evidence and safety semantics

- Missing values are shown as not supplied; the inspector does not guess device properties.
- Service associations use supplied identity/address equality. They do not establish reachability or current service state beyond the imported record.
- Security findings are linked through their explicit entity references, not fuzzy labels.
- Imported values are escaped before HTML rendering and are displayed as inert text.
- No active probing, exploitation, or external network access is performed.

## Validation

Browser regression coverage verifies tab switching, network attributes, service matching, finding association, and responsive desktop/tablet/mobile viewports. Final acceptance requires the branch's frontend/bundle checks and Linux/Windows CI gates.
