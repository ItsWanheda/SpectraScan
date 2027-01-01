## [3.0.0] — Network Intelligence & 3D Visualization

> **Release:** SpectraScan 3.0.0 adds network intelligence, evidence-led investigation, the interactive workbench and cross-platform release tooling. The tag-triggered release workflow validates the exact tagged source, runs regression and security checks, builds six reproducible Go platform packages, and publishes the source archive with SHA-256 checksums. The legacy report schema remains unchanged.

### Added — investigation workbench and release preparation
- Add evidence-linked remediation proposals with explicit status transitions, approval rationale, audit history, provenance retention and planning-only behavior.
- Add case-linked comments, replies, role-labelled participants, local activity audit, portable room packages and same-browser-tab presence; no authenticated remote collaboration server is claimed.
- Add named saved views, advanced filter restoration, configurable contrast/density/focus/reduced-motion settings and keyboard navigation.
- Add bounded inventory pagination, cached grouping, optional Blob-worker sorting with synchronous fallback, and route-scoped browser performance telemetry.
- Add a cross-platform security/regression workflow covering Python, Go authorization tests, Bandit, dependency audit and Chromium.
- Add a deterministic release-readiness checker and non-publishing release-candidate workflow for source archives and six Go package targets.

### Fixed — cross-platform and workbench integration
- Normalize POSIX unlimited-address-space sentinels before applying resource limits, preserving the inherited hard limit on Darwin and other POSIX runtimes.
- Report macOS hard per-process memory limiting as unsupported instead of using `RLIMIT_DATA` as a misleading whole-process fallback; document the platform limitation and verify the explicit failure behavior.
- Correct case-insensitive normalization of caller-supplied MAC OUI prefixes.
- Keep active-validation security-intelligence fixtures aligned with the required versioned report, authorization provenance and audit events.
- Consume bounded metadata-only traffic events in the live 3D workbench and allow traffic-only signal playback.
- Make the browser interaction suite safe for standard-library unittest discovery when Playwright is not installed.
- Import attack-surface risks into the shared evidence queue while retaining finding classification, confidence, reasons and evidence.
- Require explicit approval and authorization metadata on every defensive response recommendation; response plans remain planning-only.

### Added — authorized active network validation
- Add explicitly authorized, scope-checked TCP reachability and bounded service fingerprint validation.
- Add TLS 1.0–1.3 negotiation checks, certificate verification evidence, and cipher reporting where supported by the runtime.
- Add authorized segmentation path tests and correlation against caller-supplied ingress/egress expectations.
- Add conservative vulnerability exposure leads requiring reachable services and exact product/version evidence; findings remain suspected.
- Add expiry, target/CIDR authorization, cancellation, probe budgets, concurrency/rate limits, and audit records.
- Add a unified unified 3D workbench CLI that imports phase findings into a shared evidence review queue.
- Add a core SpectraScan topology command family, documentation, tests, and cross-platform cross-platform CI gate.

### Added — security operations and posture monitoring
- Add continuous topology snapshot monitoring, posture scoring, configurable compliance policies, attack-surface inventory, control verification, and a consolidated security-operations report.
- Feed verified/failed/unknown control outcomes into posture scoring.
- Add independent security-operations tests and cross-platform validation workflow.

### Added — defensive response planning
- Add evidence-linked defensive response planning, firewall-rule analysis, dependency-aware containment planning, remediation task tracking, and defensive snapshot validation.
- Keep response planning simulation-only and require external approval for real control-plane changes.

### Added — threat intelligence and anomaly analysis
- Add behavioural network anomaly detection, threat-indicator correlation, suspicious communication analysis, explainable risk scoring, and a standalone threat-intelligence workbench.
- Preserve observed versus inferred evidence and treat findings as leads rather than compromise verdicts.

### Added — attack-surface and path investigation
- Add offline attack-path analysis between caller-designated entry points and sensitive assets, with observed/inferred separation, confidence, evidence, impact, priority, and explicit trust-boundary crossings.
- Add segmentation intelligence using explicit segment metadata, gateway identification, and cross-segment relationship inventory without treating missing edges as proof of isolation.
- Add degree and Brandes betweenness centrality, connected components, articulation points, bridges, and explainable critical-node selection; large graphs use deterministic source sampling.
- Add risk correlation for observed management-service leads and management-to-sensitive-asset paths, with evidence and reasons; open ports alone are not vulnerability verdicts.
- Extend historical comparison with new/removed attack-path and risk tracking while retaining conservative absence semantics.
- Add standalone offline HTML investigation workbench and JSON export, with topology, critical nodes, segmentation, paths, risk reasoning, and historical data.
- Add independent attack-surface tests, documentation, and a Python 3.10–3.12 Ubuntu/Windows CI gate with Bandit.

### Added — topology data model
- Add a separately versioned network-topology schema, `spectrascan-network-topology` 1.0.0.
- Add canonical node, edge, graph, and observation-evidence models.
- Add deterministic, type-scoped entity identifiers and deterministic graph serialization.
- Require evidence provenance for observed nodes and relationships; distinguish inferred and unidentified entities.
- Validate graph references, duplicate identifiers, confidence bounds, and JSON-compatible metadata.
- Add topology-model regression tests and data-model documentation.

### Added — network discovery
- Add IPv4/IPv6 address validation, A/AAAA resolution, interface-address normalization, and deterministic subnet derivation.
- Add interface collection through optional psutil or the existing Scapy dependency, with a standard-library fallback.
- Parse Linux IPv4/IPv6 default routes and use Scapy routing-table fallback on supported non-Linux platforms to identify gateways and associated interfaces.
- Add explicit, bounded CIDR/IP scope normalization; discovery does not silently widen scope.
- Add asynchronous dual-stack TCP-connect host discovery with bounded concurrency, per-connection and global deadlines, and total-probe budgets; failed connections remain unknown, not offline assertions.
- Merge local and active discovery results and correlate responsive hosts to known subnets through evidence-backed inferred membership edges.
- Add conservative device classification with explicit reasons and confidence from hostname/vendor and observed service ports; unknown remains the default.
- Add evidence-preserving discovery observations and canonical graph conversion, including inferred classification edges.
- Add independent IPv4/IPv6 route fixtures, resolver fixtures, validation tests, and topology regression tests.
- Document provider boundaries and platform limitations.

### Added — network intelligence
- Add an offline intelligence engine that consumes discovery results and optional service observations without initiating additional network traffic.
- Add explainable device fingerprints using hostnames, caller-supplied vendor hints, MAC OUI hints, and observed port combinations, with conservative unknown defaults and confidence metadata.
- Add service inventory entities, observed host-to-service relationships, bounded banner-version parsing, and explicit TCP/UDP service-dependency edges.
- Add bounded inferred shared-subnet peer and shared-default-gateway relationships, IPv4/IPv6 subnet overlap analysis, and evidence-backed findings for potentially risky services, exposed data/management services, and conflicting service fingerprints.
- Preserve observed versus inferred semantics, stable identifiers, evidence provenance, confidence, and topology schema compatibility.
- Reconcile stronger stronger device fingerprints with weaker earlier inferred labels instead of retaining contradictory device nodes.
- Add independent fixtures for mixed device classes, OUI hints, service versions, dependency relationships, gateway correlations, overlapping subnets, conflicting banners, malformed inputs, and JSON serialization.
- Add an isolated network-intelligence CI workflow that runs network intelligence fixtures and Bandit without using network-discovery tests as the network-intelligence acceptance suite.

### Added — interactive topology visualization
- Add a self-contained, dependency-free interactive 3D topology workbench that runs offline from native topology JSON or intelligence reports.
- Add deterministic perspective layout, camera rotation/zoom/pan, node and relationship selection, observed/inferred visual distinction, searchable inventory, and entity/evidence inspection.
- Add finding review and snapshot overview panels, responsive mobile inventory/inspection drawers, keyboard shortcuts, focus states, and screen-reader announcements.
- Add full source-payload JSON export and current-scene PNG export.
- Add schema, duplicate-ID, dangling-edge, entity-count, payload-size, JSON-finiteness, script-injection, and safe-output validation.
- Add atomic output writing with overwrite protection and symlink rejection, plus a Python CLI for generating portable HTML workbenches.
- Add independent topology visualization regression fixtures and a dedicated Python 3.10–3.12 Linux/Windows CI gate with embedded JavaScript syntax validation and Bandit.

### Release verification
- The published release assets are generated from the tagged source commit. Verify each package against its accompanying SHA-256 file before installation.

---

## [2.6.0] — Bug Bounty Workbench (pre-release snapshot)

> **Status:** This entry documents the 2.6.0 source snapshot on the `2.6.0` branch. It is not an official stable release. Publication remains blocked until implementation review, full regression and cross-platform CI, security/dependency audits, and release metadata validation pass. Update `VERSION` and package metadata together only as part of that validated release.

### Implemented in the 2.6.0 snapshot (release verification pending)
- Add shared typed models for scan status/results, structured errors, service observations, and normalized vulnerability findings; integrate them into the legacy and asynchronous scanner paths.
- Reject fractional, boolean, and string-coerced port, timeout, concurrency, and target-count inputs at scanner/configuration API boundaries.
- Extend deterministic fuzz regressions to target, port-expression, and report-output validators.
- Generate a resolver-backed universal `uv.lock`; test clean locked installs on the existing Python 3.10–3.12 Ubuntu/Windows/macOS matrix.
- Gate release publication on matching tag/\`VERSION\`/changelog metadata, locked installation, regression tests, schema validation, and dependency auditing.

### Additional implementation in the 2.6.0 snapshot (release verification pending)
- Add optional hard per-process memory limits using POSIX `RLIMIT_AS` and Windows Job Objects, with strict CLI/config validation.
- Add a shared `--osint-timeout` deadline for one-shot domain, IP, email, phone and link lookups, including DNS zone-transfer operations; propagate the same bounded context into interactive OSINT routes.
- Bound DNS, WHOIS, HTTP, TLS and socket operations by remaining time; preserve partial/cancelled scan status and close response/socket resources.
- Add loopback Redis RESP and RTSP protocol integration tests for real exchanges, timeout behavior, interrupted responses and connection cleanup.
- Add a deterministic source-release ZIP builder and extracted-package CLI smoke test.
- Extend cooperative deadlines to the standalone Dark Web menu, including Tor, DNS, HTTP redirect, Ahmia and blockchain intelligence operations.

### Critical
- Add a scan-wide deadline and cooperative cancellation across scan stages, with predictable timeout and partial-result semantics.
- Standardize error handling and structured scan results, including scan identifiers, statuses, effective configuration, and per-operation errors.
- Bound concurrency, connection usage, and resource consumption; reuse pooled connections where appropriate.

### High
- Expand protocol regression coverage for valid and malformed frames, parser edge cases, interrupted connections, timeouts, and worker failures.
- Provide consistent JSON, HTML, Markdown, and CSV reporting with safe output handling and a versioned report schema.
- Validate targets, inputs, CIDR scope, configuration values, and report destinations before work begins.
- Centralize configuration and CLI validation so interactive and non-interactive entry points enforce the same constraints.

### Medium
- Add useful progress indicators for long-running scans.
- Provide concise scan summaries, including completion state, scope, duration, and partial failures.
- Improve error messages with actionable context while avoiding secret or sensitive-data disclosure.

### Findings and vulnerability detection
- Separate service observations from vulnerability findings; an open port or service banner alone is not a vulnerability.
- Use normalized, deduplicated findings with stable IDs, target/service context, evidence, confidence, and remediation.
- Support **Confirmed**, **Likely**, and **Informational** classifications. Require explicit verification evidence for Confirmed findings; treat uncertain CVE/version matches as leads.

### Scan profiles
- Add **Quick**, **Standard**, **Deep**, and **Custom** profiles with validated settings and effective-configuration visibility.
- Enforce target-scope, deadline, concurrency, and resource limits for every profile.

### Network intelligence
- Add host/service inventory, IPv4/IPv6 awareness, DNS relationships, and conservative OS-fingerprint hints with confidence metadata.
- Represent observed host/service/DNS relationships and compare historical reports for changes without overstating what a missing observation proves.

### Architecture, testing, and delivery
- Use layered components and shared models for configuration, scan results, findings, and reporting.
- Expand automated coverage and add fuzz testing for parsers, validators, and malformed inputs.
- Generate a genuine dependency lockfile using a resolver and validate it across supported platforms.
- Add release automation, report-schema versioning/compatibility policy, and clean-install tests on supported operating systems.
- Preserve `modules/brute_forcer.py` unchanged.
- At that stage, keep the 2.6.0 snapshot isolated from `main` and retain its original feature branch as the recovery reference.

### Release gates
- Complete implementation and documentation that matches actual CLI behavior.
- Pass the full regression suite, coverage/fuzz checks, security/dependency audits, and supported cross-platform CI.
- Review compatibility and security implications before updating `VERSION`, creating the release tag, or publishing the GitHub Release.

---

## [2.5.0] — Scan-engine reliability and reporting (historical source line)

> **Historical status:** This entry records the 2.5.0 source line. Publication status must be determined from the matching GitHub tag and Release entry. The 2.6.0 snapshot was the active development line at the time of that earlier entry and is superseded by 3.0.0.

### Added

- Add shared scan configuration and named \`quick\`, \`standard\`, \`deep\`, and \`custom\` profiles with validated connection limits, concurrency, and global deadlines.
- Add cooperative cancellation and a shared scan-wide deadline for the legacy port scanner, recursive web enumeration, and bounded NVD correlation.
- Add structured scan IDs, status values, partial-result reporting, per-port errors, and effective-configuration metadata.
- Add a canonical findings model with stable IDs, evidence, confidence, remediation, deduplication, and \`Confirmed\`, \`Likely\`, and \`Informational\` classifications.
- Add an informational service-observation record for open ports; port reachability alone is not represented as a vulnerability.
- Add versioned JSON (\`spectrascan-report\` schema \`1.0.0\`), executive-summary HTML, Markdown, and service/finding CSV exports.
- Add host and service inventory, IPv4/IPv6 family labels, OS-fingerprint confidence metadata, DNS relationships, and observed host-to-service graph data.
- Add service and DNS relationship comparison against an earlier JSON report.
- Add bounded pooled HTTP sessions for recursive web enumeration and wordlist size, entry-count, and path validation limits.
- Add regression tests for target/configuration validation, global deadlines, cancellation, report formats, scan comparisons, finding classification, and deterministic malformed protocol inputs.

### Changed

- Replace port-number-only vulnerability heuristics with evidence-first behavior. Legacy port checks no longer assert vulnerabilities based on an open port.
- Require explicit verification metadata before a finding can be classified as \`Confirmed\`. Evidence-backed but unverified matches remain \`Likely\`; unsupported claims remain \`Informational\`.
- Keep NVD version/CPE correlations as leads for review rather than treating correlation as proof of exploitability.
- Normalize protocol aggregator responses into a common target/module/port/status/error structure.
- Preserve empty host results in bounded CIDR inventory so “no responsive ports” is distinguishable from “host not scanned”.
- Update CLI reporting and documentation for the 2.5.0 application version and report schema.

### Fixed

- Bound report output paths and refuse parent-directory traversal, final-component symlinks, invalid file destinations, and conflicting report extensions.
- Convert malformed per-port, enrichment, and worker failures into structured report errors rather than silently dropping them.
- Preserve cancellation and timeout status when later enrichment stages consume the remaining scan budget.
- Escape report data in HTML output and neutralize spreadsheet formulas in CSV cells.
- Bound web-enumeration wordlists and close per-worker HTTP sessions after enumeration.

### Security and compatibility

- \`modules/brute_forcer.py\` is intentionally unchanged. Its implementation and credential-validation behavior are outside this release's change scope.
- SSH/FTP credential validation retains its existing explicit opt-in, host-key, FTPS, attempt-limit, and report safeguards.
- TLS verification remains enabled by default.
- An open port, service label, or unverified banner is not proof of a vulnerability.
- TTL-based OS hints remain heuristic and include confidence/limitation metadata.
- The topology graph describes observed host/service and DNS relationships; it is not a routed network map.
- Scan cancellation is cooperative. In-flight synchronous operations are bounded by the operation timeout; Python worker threads are not forcibly terminated. System DNS resolution may still be subject to platform resolver behavior.

### Validation

- Compile the application, modules, and tests; run the complete \`unittest\` regression suite.
- Run the existing nine-job GitHub Actions matrix on Ubuntu, Windows, and macOS with Python 3.10, 3.11, and 3.12.
- Run coverage checks on the shared scan configuration, findings, reporting, report storage, async scanner, web enumerator, and NVD correlation modules.
- Run Bandit and \`pip-audit\` on Linux CI.
- Live protocol interoperability against every supported service is not claimed by deterministic parser tests and must be validated in authorized lab environments.

### Known limitations

- The global deadline is cooperative around blocking synchronous operations. Platform name resolution and third-party libraries may have their own internal timing behavior.
- Versioned JSON schema \`1.0.0\` is additive but should be treated as a compatibility contract; future breaking report changes require a schema-version increment.
- A service missing from a subsequent scan may be filtered, unavailable, or outside the selected scan scope; absence is not proof that it was closed.
- The dependency set is not yet pinned to a fully hash-locked transitive requirements file. A lock file should be generated by a real dependency resolver and verified on all supported platforms rather than populated with assumed versions.

---

# 📝 Changelog

All notable changes to **SpectraScan** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Convention:**
> - `Added` for new features
> - `Changed` for changes in existing functionality
> - `Deprecated` for soon-to-be removed features
> - `Removed` for now-removed features
> - `Fixed` for any bug fixes
> - `Security` for vulnerability fixes or hardening
> - `Known` for known issues / caveats

------

## [2.4.0] — Reliability and feature-completion release (2026-12-15)

> **Release status:** Prepared on `release/2.4.0`; publish the tag and GitHub Release after review and merge.

### Added

- Add bounded recursive web enumeration with configurable depth, request rate, thread count, status-code filters, and a hard total path limit.
- Connect optional HTTP and TLS inspection to open-port scan results through `--http-enum` and `--tls-scan`.
- Expose ping sweep, ARP-cache inspection, traceroute, and firewall-reachability evidence through one-shot CLI options.
- Add regression tests for protocol framing, protocol dispatch, network discovery, HTTP/TLS integration, phone-provider failures, and Tor verification.
- Expand CI to macOS while retaining Ubuntu and Windows coverage across Python 3.10–3.12.

### Changed

- Consolidate Dark Web intelligence in `modules/darkweb.py`; remove the duplicated embedded implementation from `SpectraScan.py`.
- Use verified TLS connections for certificate inspection and Tor connectivity checks; require the Tor Project endpoint to confirm `IsTor: true`.
- Make UDP scans protocol-aware for DNS, SNMPv2c, NTP, and SIP; unconfigured services are left as `open|filtered` without sending generic payloads.
- Make OS fingerprint results conservative and explicitly heuristic.
- Use PATH-based executable discovery for image metadata and platform-sensitive helper commands.
- Propagate phone provider failure status through the phone CLI wrapper.
- Update the canonical project version to `2.4.0`.

### Fixed

- Correct VNC/RFB security-type parsing for RFB 3.3, 3.7, and 3.8, including exact reads and bounded ServerInit parsing.
- Correct SIP response header parsing and populate advertised methods without treating ordinary SIP methods as vulnerabilities.
- Correct LDAP BER bind framing, separate bind DN/password fields, parse Root DSE responses, and pass a scalar base DN into user/group enumeration.
- Correct DNS AXFR TCP length framing, exact reads, response correlation, answer parsing, and complete-transfer detection using opening/closing SOA records.
- Separate SMB dialect negotiation from anonymous authentication so failed anonymous login no longer suppresses version detection; fix SMB2 negotiation framing and share parsing.
- Implement MSSQL TDS PRELOGIN response parsing and SQL Server version extraction.
- Normalize traceroute socket peer tuples to IP strings and support IPv4/IPv6 raw ICMP hop checks.
- Bound network-discovery work and response sizes, add finite-value validation to new configuration paths, and close streamed HTTP responses.

### Security and compatibility

- Keep `modules/brute_forcer.py` unchanged in this release scope.
- Do not interpret SMB1 availability alone as proof of MS17-010/EternalBlue exposure.
- Do not interpret TTL heuristics, firewall-reachability checks, or UDP silence as definitive security conclusions.
- Keep TLS certificate verification enabled by default. A failed certificate check is reported as a failure rather than silently trusted.

### Validation

- Compile all Python sources and run the complete unittest discovery suite.
- Run the GitHub Actions matrix on Ubuntu, Windows, and macOS with Python 3.10, 3.11, and 3.12.
- Run Bandit and pip-audit in Linux CI jobs.



## [2.2.4] — Stable release preparation (2026-11-07)

> **Release status:** This branch prepares the 2.2.4 stable release. The version becomes an official published artifact when the release PR is merged and the corresponding GitHub tag/release is created.

### Security

- Validate SNMPv2c response version, request ID, community string, response PDU boundaries, and requested OID before accepting returned values.
- Require MongoDB OP_MSG `responseTo` to equal the outstanding request ID; reject zero and every other mismatched value.
- Remove the unsupported medium-severity RDP finding for disabled NLA. NLA negotiation without HYBRID/HYBRID_EX is retained as a configuration observation, not a confirmed vulnerability.
- Keep BlueKeep status explicitly unassessed unless product, OS, and patch-level evidence is available.

### Fixed

- Enforce exact TPKT length, X.224 Connection Confirm type/length, and RDP negotiation structure before reporting a server response or NLA capability.
- Validate RTSP status-line syntax and header structure; reject duplicate headers, malformed or oversized Content-Length values, and body-length mismatches.
- Enforce SMTP multiline reply grammar, consistent three-digit status codes, valid terminating lines, and explicit failure for incomplete responses.

### Tests

- Add regression coverage for SNMP request-ID/community mismatches.
- Add RDP malformed TPKT and negotiation-length cases.
- Add MongoDB response-correlation tests for matching and zero/mismatched `responseTo` values.
- Add RTSP malformed status, duplicate Content-Length, and declared-body-length tests.
- Add SMTP inconsistent-code, malformed-line, and unterminated multiline-response tests.

### Documentation

- Replace the stale 2.2.0/Beta status in the README with the 2.2.4 stable-release target and its protocol/security changes.
- Align supported-version guidance with the 2.2.4 release line.
- Add a canonical `VERSION` file containing `2.2.4`.

---

## [2.2.0] — 2026-10-22

This release records the feature and hardening work present on \`main\`. The release number follows Semantic Versioning: 2.2.0 is a backward-compatible minor release after 2.1.0.

### Added

- **Async TCP scanner:** additive \`AsyncPortScanner\` implementation using \`asyncio\` and \`aiohttp\`, with bounded concurrency and optional HTTP enrichment; the legacy scanner remains available.
- **Bounded NVD correlation:** optional \`--cve-correlate\` workflow, configurable lookup limits, product identifier validation, NVD pagination/rate-limit handling, and conservative potential-finding semantics.
- **CIDR scope controls:** explicit target caps, exclusion support, and confirmation for larger network ranges.
- **Automated quality checks:** test coverage for CLI validation, scanner scheduling, NVD lookup bounds, and report exports where present in the repository test suite.

### Changed

- Strict CLI parsing rejects unsupported options instead of silently ignoring them.
- Timing profiles now influence worker-count behavior.
- Async scan concurrency/timeouts and network scheduling are bounded.
- Documentation clarifies optional external API use, scan authorization, target limits, and the difference between CVE correlation and a confirmed vulnerability.

### Fixed

- Validate NVD lookup limits and product identifiers before making requests.
- Correct scanner test mocks and add regression coverage for bounded legacy scan scheduling and CVE/CLI behavior.
- Preserve UDP uncertainty (\`open|filtered\`) instead of misreporting silence as a confirmed open port.
- Improve safe report writing and CSV formula-injection handling in the report-export path.
- Tighten credential-checking behavior: bounded attempts, explicit acknowledgement, trusted SSH host keys or fingerprint pinning, and no plaintext password retention in results.

### Security

- Keep credential testing opt-in and require explicit acknowledgement.
- Bound scan scope, concurrency, and external CVE requests to reduce accidental load.
- Document secret handling, report sensitivity, authorization requirements, and conservative vulnerability classification in README and SECURITY policy.

### Known limitations

- Version comparison is conservative and may not correctly interpret every vendor-specific, epoch, or prerelease version scheme. Ambiguous versions must not be treated as confirmed affected versions.
- A matching service banner/CPE and CVE version range is not proof of exploitability; validate findings against authoritative vendor advisories and the actual target configuration.
- Optional protocol and OSINT modules may behave differently across platforms; interpret each module's output and errors accordingly.

---

## [2.2.4b] — Beta prerelease (unreleased)

> **Historical beta note:** At the time this prerelease was prepared, 2.2.4b was an unreleased testing candidate on `fix/2.2.4b-stabilization`; it was superseded by the 2.2.4 stable-release work documented above.

This beta concentrates on protocol wire-format correctness, evidence-based detection, CLI dispatch, and cross-platform regression coverage. No GitHub Release, tag, or PyPI distribution has been published for this candidate.

### Fixed
- Repair SNMP BER integer, OID, and response parsing; use cross-platform executable discovery for the optional snmpwalk fallback.
- Correct MongoDB OP_MSG framing and BSON lengths, nested documents, arrays, and boolean handling.
- Correct Redis RESP parsing and version extraction; only report unauthenticated INFO exposure when that command succeeds.
- Correct MySQL packet-length parsing and PostgreSQL SSLRequest/startup-message framing.
- Correct NFS RPC/XDR record lengths and export parsing; use PATH-based showmount discovery on Windows and POSIX.
- Parse RDP negotiation responses accurately and avoid inferring BlueKeep from an open port; parse RTSP status, headers, and SDP separately.
- Consume complete multiline SMTP responses and avoid claiming plaintext credential exposure solely because STARTTLS is unavailable.
- Route interactive protocol menu actions through their actual protocol modules and preserve per-port results for duplicate service names.
- Accept HTTP(S) URLs as legacy CLI scan targets and handle async scan exceptions without a missing import.

### Beta validation
- Add protocol parser and dispatch regression tests; the complete automated suite passes (48 tests).
- Extend Bandit checks to the modified protocol and aggregator modules.
- The six-job Linux/Windows matrix passes on Python 3.10, 3.11, and 3.12.
- Bandit at `-ll` reports zero medium/high findings; seven low-severity findings remain.
- The dependency audit passes on the Linux Python 3.12 job.
- CI validates automated coverage and static checks, not live interoperability with every real-world service. Continue authorized lab validation before treating the beta as production-ready.

## [Unreleased]

### Planned

- Named scope-aware scan profiles with effective-configuration preview and hard allowlist enforcement.
- Normalized evidence-based findings and unified JSON/CSV/HTML/Markdown/SARIF exports.
- Deeper read-only web/TLS checks, historical scan diffs, and a common plugin/protocol registry.
- IPv6 integration, passive subdomain/certificate-transparency discovery, DNS security checks, and a reproducible Docker workflow.

---

## [2.1.0] — 2026-06-24

### 🚀 Added

#### Protocol Modules Suite

A brand-new layer of protocol-level enumerators built from scratch with **pure-Python** implementations. No third-party libraries are required for core functionality — optional libraries are used opportunistically when available.

**13 new modules under `modules/`:**

| Module | Protocol | Capabilities |
|---|---|---|
| `smb_enum.py` | SMB/CIFS (445) | SMBv1/v2/v3 negotiation, share enumeration, anonymous auth detection, OS/hostname/domain via impacket |
| `snmp_enum.py` | SNMP (161) | Custom BER encoder/parser, default-community brute-force, system-info queries |
| `ldap_enum.py` | LDAP (389) / LDAPS (636) | Anonymous bind detection, root DSE, user/group enumeration via ldapsearch |
| `rdp_enum.py` | RDP (3389) | X.224/TPKT parsing, NLA detection, BlueKeep (CVE-2019-0708) heuristic |
| `smtp_enum.py` | SMTP (25) | Banner, VRFY, open-relay test, STARTTLS support |
| `dns_zone.py` | DNS (53) | AXFR zone-transfer attempts against all NS records |
| `nfs_enum.py` | NFS (2049) | RPC portmapper dump, MOUNTD EXPORT call, showmount fallback |
| `vnc_enum.py` | VNC (5900) | RFB handshake, auth-type enumeration, no-auth detection |
| `redis_enum.py` | Redis (6379) | RESP protocol client, INFO/DBSIZE/RANDOMKEY sampling |
| `mongodb_enum.py` | MongoDB (27017) | OP_MSG wire protocol, custom BSON encoder/parser, isMaster/listDatabases |
| `sip_enum.py` | SIP (5060) | UDP OPTIONS probe |
| `rtsp_enum.py` | RTSP (554) | DESCRIBE across common stream paths, SDP capture |
| `database_enum.py` | MySQL/PostgreSQL/MSSQL | Hand-rolled protocol clients with version detection |

#### Aggregator & Registry

- **`modules/network_services.py`** — Port-to-module dispatcher with parallel `deep_scan(ip, ports)` using `ThreadPoolExecutor`.
- **`modules/__init__.py`** — Centralised registry exposing every module as a library.

#### New CLI Integration

- **Option 3 — Protocol Modules (SMB / SNMP / LDAP / RDP / SMTP / DNS / NFS / VNC / Redis / MongoDB / SIP / RTSP / DBs)** in the main menu.
- Each enumerator can be invoked interactively with prompts for target, port, and credentials.
- Backward-compatible with Options 1 (Port Scanner) and 2 (Advanced Modules).
- Added a legacy-CLI short-circuit: `python SpectraScan.py -t <target>` runs a default scan.

### 🐛 Fixed

- **MySQL handshake length parsing** — `pkt_len` was computed by OR-ing the same byte three times; now correctly reads `header | (header << 8) | (header << 16)`.
- **LDAP method-name typo** — `hasattr(LDAPEnumerator, '_build_search_root_dSE')` no longer matches; replaced with a defensive fallback to the correct method name.
- **Duplicate file content** — `dns_zone.py`, `sip_enum.py`, and `rtsp_enum.py` had been overwritten with copies of unrelated modules during a prior paste operation; all three files now contain their intended implementations.
- **`ProtocolModuleScanner._print_result`** — Now uses Rich console for consistent output across the CLI.

### 🧹 Changed

- **`main()`** now detects legacy CLI arguments (`-t`) and exits cleanly after the scan, enabling non-interactive usage.
- All protocol-module calls in the menu are wrapped in `try/except` so a single failure cannot abort the whole run.
- `hacker_input()` helper supports default values for faster interaction.

### 📝 Documentation

- New **"Protocol Enumeration Modules"** section in `README.md`.
- Updated CLI menu table and project structure.
- Updated `requirements.txt` with the optional `shodan` entry for the IP scanner.

### 📂 New Files

**New:**
- `modules/smb_enum.py`
- `modules/snmp_enum.py`
- `modules/ldap_enum.py`
- `modules/rdp_enum.py`
- `modules/smtp_enum.py`
- `modules/dns_zone.py`
- `modules/nfs_enum.py`
- `modules/vnc_enum.py`
- `modules/redis_enum.py`
- `modules/mongodb_enum.py`
- `modules/sip_enum.py`
- `modules/rtsp_enum.py`
- `modules/database_enum.py`
- `modules/network_services.py`

**Modified:**
- `modules/__init__.py`
- `SpectraScan.py`
- `README.md`
- `CHANGELOG.md`
- `requirements.txt`

---

## [released]

---

## [2.0.0] — 2026-06-19

### 🚀 Added

#### SpectraScan Integration

Integrated a full **OSINT** suite:

- **Domain Scanner** — WHOIS, DNS lookup, host information.
- **IP Scanner** — GeoIP, WHOIS, Shodan integration.
- **Phone Scanner** — NumVerify API integration for carrier/location data.
- **Email Scanner** — Reputation checks via `emailrep.io`.
  - suspicious status
  - blacklisted status
  - breach data
- **Image EXIF Scanner** — Metadata extraction using `exiv2` or `exiftool`.
- **Link Sniffer** — URL extraction from domains via HackerTarget API.
- **Criminal Scanner** — State record search link generator.

#### Report Management System

Introduced a new `ReportManager` class for handling scan results:

- **Save / Append** — Stores outputs in `~/.local/share/SpectraScan/` and appends to existing reports.
- **Read / Delete** — CLI commands (`-r`, `-del`) for managing stored reports.

#### New CLI Flags

- `-d`, `--domain` — Domain scanning.
- `-i`, `--ip` — IP scanning.
- `--phone` — Phone number scanning.
- `-e`, `--email` — Email reputation scanning.
- `--img` — Image EXIF extraction.
- `-l`, `--link` — Link sniffing.
- `--crim` — Criminal record lookup.
- `-r`, `--read-report` — View saved reports.
- `-del`, `--delete-report` — Remove saved reports.

### 🐛 Fixed

- **Syntax Error** — Fixed incomplete statement `` `if response.status in:` `` in `HTTPEnumerator.check_methods`.
- **Path Portability** — Replaced hardcoded paths with relative module imports (`sys.path.append`) for cross-platform compatibility.
- **OS Compatibility** — Updated `ping` and `arp` command flags for:
  - **Windows:** `-n`, `-w`
  - **Linux/macOS:** `-c`, `-W`

### 🧹 Changed

- **Architecture** — Refactored the codebase into modular components. SpectraScan features now live in separate classes such as `DomainScanner`, `IPScanner`, and others.
- **Cleanup** — Removed bash-style comments and consolidated color definitions.
- **Dependencies** — Added graceful fallbacks for external tools like `exiv2`, `exiftool`, and `shodan-cli`.

### 📝 Documentation

- Expanded `argparse` help text with comprehensive examples for all new features.
- Added usage instructions for the new report management system.

### 📂 New File

- `modules/phone_locator.py`

---

## [v1.5.0] — 2026-06-12

### Added

#### Modular Architecture

Refactored the codebase to support external plugins for better maintainability and scalability.

#### Brute Forcing Module

`modules/brute_forcer.py`

- Dictionary-based brute forcing for SSH and FTP services.
- Support for custom wordlists via `--wordlist`.
- Multi-threaded credential testing for speed.

#### Vulnerability Scanner Module

`modules/vuln_scanner.py`

- Integrated NVD API queries for real-time CVE detection.
- Checks service versions against known vulnerability databases.
- Activated via `--vuln-scan`.

#### Web Enumerator Module

`modules/web_enumerator.py`

- Advanced directory and file fuzzing for HTTP/HTTPS services.
- Detects hidden paths, backups, and misconfigurations.
- Activated via `--web-enum`.

#### New CLI Arguments

- `--brute-force` — Enables credential testing.
- `--vuln-scan` — Enables detailed CVE scanning.
- `--web-enum` — Enables web directory enumeration.
- `--wordlist` — Specifies path to dictionary files.

### Changed

- Refactored `SpectraScan.py`:
  - Removed inline logic for brute forcing and web enumeration to reduce file size and complexity.
  - Improved import handling to support optional dependencies such as `paramiko` and `requests`.

### Fixed

- Resolved potential `ImportError` issues by adding graceful fallbacks for optional modules.

### Security

- Added rate limiting and timeout controls to brute-force attempts to reduce account lockouts and excessive noise.

---

## 🔖 Versioning Policy

- **Major (`X.0.0`)** — Breaking API changes, major new modules, architecture rewrites.
- **Minor (`x.Y.0`)** — Backwards-compatible feature additions, new modules.
- **Patch (`x.y.Z`)** — Backwards-compatible bug fixes, documentation updates.

---

## 📌 Links

- **Repository:** https://github.com/ItsWanheda/SpectraScan
- **Issue Tracker:** https://github.com/ItsWanheda/SpectraScan/issues
- **Releases:** https://github.com/ItsWanheda/SpectraScan/releases
- **License:** [MIT](LICENSE)

---

<div align="center">

**[⬆ back to top](#-changelog)**

</div>