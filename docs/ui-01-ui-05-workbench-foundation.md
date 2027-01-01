# UI-01 to UI-05 — Workbench foundations and report ingestion

## Delivery scope

This cycle builds on the existing K13/K15 design foundation. It preserves the self-contained offline HTML workbench, deterministic classic-script bundle, evidence classifications, and existing navigation route IDs.

### UI-01 — Design foundation

- Adds semantic hover/active surfaces, divider and state tokens, shadow levels, easing and motion tokens.
- Normalizes button, input, select and textarea interaction states around the canonical token system.
- Keeps evidence semantics independent from severity and confidence; color is not the only state cue.
- Retains system-first fonts, reduced-motion support and forced-colors behavior.

### UI-02 — Application shell

- Separates primary navigation from secondary tools.
- Groups less frequently used workspaces and export actions into an accessible More menu.
- Keeps search and mobile inventory/inspector controls available in the header.
- Preserves route button IDs and data-tab behavior.
- Adds compact-width menu positioning without external assets or dependencies.

### UI-03 — Explicit data states

- Adds a non-blank topology empty state with actions to import a report or open inventory.
- Exposes a document dataState attribute (empty or ready) for diagnostics and browser tests.
- Gives file imports explicit reading, validation, review, success, cancellation and error states.
- Presents a pre-apply preview with entity, relationship, subnet, service, finding and traffic-flow counts plus parser warnings.
- Requires an explicit Merge or Replace choice; cancellation and validation failure preserve the active Workbench dataset.
- Preserves the underlying report and topology if validation fails; invalid reports are not partially applied.
- Makes clear that an empty result is not evidence of a clean network.

### UI-04 — Dual-stack segment membership

- Replaces the browser importer's IPv4-only matcher with an address-family-aware IPv4/IPv6 CIDR matcher.
- Supports compressed and expanded IPv6, embedded IPv4 forms, IPv6 zone suffixes on host literals, and IPv4-mapped IPv6.
- Canonicalizes host IPs to avoid duplicate entities caused by alternate IPv6 notation.
- Enforces matching address families and prefix lengths; invalid addresses/CIDRs do not create membership links.
- Does not infer segments that are not explicitly present in the report.

### UI-05 — Explicit report adapters

Supported browser inputs:
- Native SpectraScan report-v1 JSON.
- Nmap XML (nmaprun).
- Masscan JSON array or masscan_results.
- Structured CSV with an IP/address/host/target column and optional hostname, MAC, OS, port, protocol, service and state columns.

All third-party adapters normalize into a report-v1 intermediate shape, then use the existing topology builder. Nmap script output is not promoted into findings. Unknown CSV columns and skipped rows are reported. XML document type/entity declarations are rejected. Arbitrary JSON, PCAP/PCAPNG and STIX/TAXII are not silently accepted or claimed as supported.

## Validation

Browser regressions cover empty-state behavior, mixed IPv4/IPv6 segment membership, Nmap XML, Masscan JSON and CSV. Architecture tests verify deterministic bundling and the new importer module dependency. The existing cross-platform and release regression workflows remain required.
