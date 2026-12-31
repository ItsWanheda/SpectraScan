# SpectraScan K1–K38 Master Roadmap

**Canonical sequence:** K1 through K38, implemented in order. This document preserves the agreed phase names and scope. A feature implemented early as supporting infrastructure does not rename, replace, or automatically close its canonical phase.

## Engineering principles

- Preserve the existing Python application, public CLI behavior, report schemas, evidence contracts, and 3D workbench compatibility.
- The Go engine must integrate into the Python platform; it must not become a disconnected product. K10 is the explicit integration phase, and no runtime bridge is considered complete before it is implemented and tested.
- Keep observed, validated, inferred, and historical relationships distinct. Never promote an inference into a confirmed fact.
- Active discovery and validation require explicit authorization and bounded target scope. Public targets must be explicitly authorized.
- Public address classification is not proof of Internet reachability. Reachability evidence is tied to its scanner vantage and observation time.
- Security findings require reproducible evidence. CVE text correlation alone is a lead, not vulnerability confirmation.
- Keep Linux and Windows CI as release gates. macOS CI is not a blocker for this roadmap.
- Complete and validate each phase before moving to the next. Do not silently skip a phase.

## Go engine track

| Phase | Canonical scope | Planned outcome |
|---|---|---|
| K1 | Go Core Architecture | Stable Go module boundaries, lifecycle, configuration, limits, logging, health, contracts and test foundation. |
| K2 | Concurrent Discovery | Authorized, bounded IPv4/IPv6 host discovery with concurrency, cancellation, rate controls and evidence provenance. |
| K3 | Service Validation | TCP reachability validation, service identification, version evidence and TLS handshake observations. |
| K4 | Protocol Intelligence | Expand protocol-aware parsing and validation, structured protocol metadata, confidence, and evidence-backed protocol classification. |
| K5 | Traffic Intelligence | Real traffic/flow/event collection and normalized telemetry. Keep observed measurements distinct from inferred or replayed data. |
| K6 | TLS Intelligence | Certificate, protocol, cipher, trust, expiry, hostname and TLS posture analysis with evidence-backed findings. |
| K7 | Network Graph Engine | Canonical graph model, typed nodes and relationships, provenance, graph validation, deterministic queries and bounded path primitives. |
| K8 | Segmentation Intelligence | IPv4/IPv6 prefix, subnet, VLAN and gateway intelligence where supported by evidence; identify boundaries and policy evidence without guessing isolation. |
| K9 | Go Performance | Profile and optimize scanning, parsing, memory, scheduling and graph workloads; benchmark representative small/large networks. |
| K10 | Go/Python Integration | Versioned typed Go/Python bridge; preserve Python orchestration, persistence, correlation, reporting, CLI compatibility and event pipeline. |
| K11 | Go Security | Harden parsers, scope enforcement, filesystem handling, concurrency, secrets, dependency posture and adversarial input behavior. |
| K12 | Go Packaging | Reproducible cross-platform builds, installable artifacts, versioning, checksums, packaging and operational documentation. |

## UI/UX and investigation workbench track

| Phase | Canonical scope | Planned outcome |
|---|---|---|
| K13 | UI Design Foundation | Design tokens, typography, palette, spacing, component rules and evidence-state visual language. |
| K14 | Frontend Architecture | Modular frontend structure, state/data contracts, routing, rendering lifecycle and test architecture. |
| K15 | Main UI Layout | Main application shell, navigation, responsive panels, workspace layout and global interaction model. |
| K16 | Dashboard | Data-driven operational dashboard, asset/scan summaries, health, findings and recent activity. |
| K17 | Search & Command Palette | Global host/service/finding search and keyboard-driven, permission-aware command palette. |
| K18 | Three.js Engine | Production 3D scene, renderer lifecycle, camera, lighting, resource management and rendering performance foundation. |
| K19 | 3D Device Visualization | Evidence-backed device models, visual states, labels, selection and LOD. |
| K20 | Relationship Visualization | Typed observed, validated, inferred and historical relationship rendering with provenance. |
| K21 | Camera & Interaction | Navigation, selection, focus, picking, context actions, accessibility and interaction controls. |
| K22 | Layout Engine | Deterministic force, hierarchical, radial, subnet and other data-grounded layouts. |
| K23 | Device Inspector | Device identity, interfaces, ports, services, TLS, findings, relationships, evidence and history. |
| K24 | Network Intelligence Dashboard | Evidence-grounded network posture, asset/relationship composition, segmentation labels, service exposure, traffic summaries, evidence coverage and explicit data limits. |
| K25 | Attack Surface Visualization | Visualize confirmed exposed ports/services, external-vantage evidence and qualified vulnerability leads. |
| K26 | Attack Path Visualization | Evidence-backed reachability and security paths with explicit inferred/validated distinctions. |
| K27 | Historical Timeline | Event timeline, snapshot comparison, changes and investigation replay controls. |
| K28 | Network Digital Twin | Time-aware network model combining current and historical evidence with provenance. |
| K29 | Security Relationship Graph | Correlate assets, services, vulnerabilities, identities and threat intelligence without unsupported edges. |
| K30 | Investigation Workspace | Case/session management, notes, evidence, pivots, snapshots and reproducible investigations. |
| K31 | Investigation Assistant | Evidence-grounded assistance with citations to collected data and explicit uncertainty. |
| K32 | Remediation Workspace | Proposed remediation, approvals, impact, audit history and explicit authorization before actions. |
| K33 | Collaboration | Shared investigations, roles, comments, presence and auditable collaboration. |
| K34 | UI Advanced Features | Advanced filters, saved views, keyboard workflows, accessibility and configurable workspaces. |
| K35 | Performance Optimization | Large-network rendering, virtualization, worker offload, memory/resource controls and performance budgets. |
| K36 | Security & Regression | Full security review, authorization tests, compatibility, cross-platform and end-to-end regression gates. |
| K37 | Release Preparation | Release candidate, changelog, migration/compatibility review, packaging, documentation and release checks. |
| K38 | Final Release | Final acceptance, signed/versioned artifacts where supported, release publication and post-release verification. |

## K8–K9 execution record (2026-12-30)

- K8 source is present on `feat/network-intelligence-3.0.0`. Go Engine workflow run `52778873481` completed its Ubuntu and Windows jobs successfully; the queued macOS job is not a roadmap blocker.
- K9 adds profiling-ready benchmarks and measured hot-path coverage for discovery, scope expansion, event generation/encoding, device profiling, reachability, segmentation and exposure correlation.
- K9 optimizes indexed discovery result collection, bounded concurrent reverse-DNS enrichment, package-level compiled fingerprint expressions, logarithmic sorting of expanded target addresses, and product/version-indexed vulnerability matching.
- K9 phase gate passed on workflow run `52781409934`: Ubuntu and Windows jobs succeeded; Ubuntu unit tests, `go vet`, diagnostic benchmarks, CLI diagnostics and the race detector all passed. Windows unit tests, `go vet` and CLI diagnostics passed. macOS remained queued and is non-blocking under the project gate. Benchmark numbers are recorded as baselines, not cross-runner performance claims.

## K10 execution record (2026-12-30)

K10 implementation is complete on `feat/network-intelligence-3.0.0`:

- Added `modules/topology/go_engine.py` with bridge schema `spectrascan-python-go-bridge/1.0`, using the existing Go discovery report `spectrascan-discovery/1.0`.
- The Python adapter resolves and pins authorized hostname answers before launching Go, writes an ephemeral authorization file, invokes a pre-built executable without a shell, bounds report size/time, validates authorization and exact target coverage, and converts the report to existing Python `DiscoveryResult` and `ServiceObservation` types.
- The result flows through Python's existing `analyze_network` and canonical `NetworkGraph` builder. Local interface/gateway observations are merged by the Python discovery model. The existing `DiscoveryEventHub` receives a post-scan graph replay; an explicit `--history-dir` archives the graph through Python's existing immutable `SnapshotStore`. Go live per-probe streaming is not claimed.
- Added a JSON Schema for the Go discovery report, an integration guide, exported Python adapter APIs, fake-process contract tests, and a loopback-only real-executable integration test.
- The Python CI workflow now builds the Go executable on Linux and Windows and runs the real loopback bridge test in the existing Python 3.10/3.12 test matrix.
- **K10 phase gate passed:** Controlled Discovery/Go-Python Bridge workflow `52803178588` completed successfully on all four jobs (Python 3.10 and 3.12 on Ubuntu and Windows). This includes the real Go executable loopback test, strict bridge contract tests, existing topology/scan-engine regressions, CLI engine-selection and Python `SnapshotStore` archive tests. Go Engine workflow `52802405769` passed its required Ubuntu and Windows unit/vet jobs; macOS remained queued and non-blocking under the documented policy. Go still does not own Python persistence or provide a live per-probe event stream; Python remains authoritative, and those limitations are explicit.

## K11 execution record (2026-12-30)

K11 security hardening is implemented on `feat/network-intelligence-3.0.0`:

- Added shared `internal/secureio` bounded regular-file handling for authorization, service-policy, OUI, discovery-report and vulnerability-feed inputs. It rejects symlinks/non-regular files, verifies file identity across open, and reads through explicit byte ceilings.
- Added strict JSON pre-validation that rejects invalid UTF-8, duplicate keys (including nested and escaped-equivalent keys), excessive nesting and trailing values before typed decoding.
- Hardened OUI CSV handling with byte/record caps and exact six-hex-digit prefix parsing; arbitrary text is no longer stripped into a plausible OUI.
- Bounded protocol banner/header parsing and tightened SSH/HTTP/SMTP/FTP/POP3/IMAP response recognition. Invalid protocol strings are not promoted to confirmed services.
- Added direct probe argument validation, validated ARP interface names, synchronized bounded subprocess output and cancellation re-checks in the token bucket.
- Kept the Go module free of third-party dependencies and added CI checks for module integrity and the resolved module graph. Linux CI runs the race detector. The Go config surface contains operational controls only, with no credential fields; K11 documents that no Go-native secret store or global log-redaction layer exists.

**K11 phase gate passed:** Go Engine workflow [`52808622890`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52808622890) passed on Ubuntu and Windows. Ubuntu unit tests, `go vet`, diagnostic benchmarks, command/config checks and `go test -race ./...` passed. Windows unit tests, `go vet`, command and configuration checks passed. The Go macOS job was cancelled and is non-blocking under this roadmap's platform policy. The Controlled Discovery/Go-Python Bridge workflow [`52808623007`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52808623007) passed all four Python 3.10/3.12 Ubuntu/Windows jobs, confirming that K11 did not break the existing bridge.

Residual boundaries remain explicit: authorization JSON is operator-supplied and not cryptographically signed; portable file identity checks narrow, but do not eliminate, local path-swap races; no third-party Go dependency scan can establish toolchain/host security. Python remains the authorization and application authority.

## K12 execution record (2026-12-30)

K12 Go Packaging is implemented on `feat/network-intelligence-3.0.0`:

- Added linker-injected SemVer and full Git commit metadata. The CLI `--version` output displays the engine version and abbreviated commit; the source fallback remains `0.1.0-dev`, and the existing discovery report version field continues to carry the engine version.
- Added a standard-library packaging tool that creates deterministic tar.gz archives for Linux/macOS and ZIP archives for Windows. Each package includes the executable, engine README, MIT license, VERSION, BUILD-METADATA.json, and a platform-specific user-level installer.
- Added per-package SHA-256 sidecars and a tag-release workflow that aggregates checksums into SHA256SUMS. The package version is derived from a SemVer repository tag `vX.Y.Z`; development-branch packages use `0.1.0-dev`.
- Added a six-target matrix: Linux amd64/arm64, Windows amd64/arm64, and macOS amd64/arm64. Builds use pinned Go 1.27.5, CGO-disabled cross-compilation, trimpath, disabled VCS stamping, readonly modules, no injected wall-clock time, and stable linker metadata.
- Each target executable is built twice in the same release environment and byte-compared before packaging. Archive entry ordering, timestamps, ownership, file permissions and metadata are normalized. Four Python standard-library tests cover deterministic tar output, Windows ZIP contents, checksums, semantic versions, target validation and symlink rejection.
- Installers default to user-writable locations and do not require elevation or mutate PATH. No service, scheduled task, firewall rule or background process is installed.

**K12 phase gate passed:** Go Packaging workflow [`52811031175`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52811031175) completed successfully. Its validation job passed Go tests, `go vet`, all four packager tests and the native version/commit smoke test. All six target build/package jobs passed their two-build byte comparison and uploaded an archive plus SHA-256 sidecar. Outputs included Linux/macOS tar.gz and Windows ZIP packages for both amd64 and arm64. Native Go Engine workflow [`52811030725`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52811030725) passed Ubuntu, Windows and macOS. Controlled Discovery/Go-Python Bridge workflow [`52811030936`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52811030936) passed all four Python 3.10/3.12 Ubuntu/Windows jobs. Main CI workflow [`52811030967`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52811030967) passed all nine OS/Python jobs.

The tagged-release publishing job was skipped for this branch-push validation, by design; no public GitHub Release was created. It runs only for a SemVer `v*` tag. K12 produces checksums but does not claim artifact signing or provenance attestations; signing remains future release-hardening scope.

See `engine/go/docs/packaging.md` and `docs/go-security-k11.md` for package usage and retained security boundaries.

## K13 execution record (2026-12-30)

K13 UI Design Foundation is implemented on `feat/network-intelligence-3.0.0`:

- Consolidated the workbench presentation layer into semantic CSS tokens for canvas/surface layers, borders, text, focus/accent, risk, entity colors, typography, spacing, component radii, elevation and motion. Legacy short color variables remain as aliases so existing styles continue to work during the phased frontend migration.
- Added an explicit evidence-state presentation system. Observed, inferred and unidentified remain the only node classifications currently supported by the topology model; edge classifications remain observed/inferred. The validated appearance is reserved and is not accepted as topology data. Historical context is temporal, not a confidence level. A neutral current badge identifies the newest loaded snapshot without relabeling it as an evidence state.
- HTML badges use text plus distinct border/marker treatments, so evidence meaning is not communicated by color alone. Canvas colors are read from the same CSS token source used by the HTML interface.
- Added consistent component rules, visible focus rings, reduced-motion handling and a forced-colors fallback. The generated viewer remains self-contained/offline and adds no frontend framework, external asset, font download or runtime dependency.
- Added unit and Chromium assertions for the token contract, visual evidence semantics, historical/current snapshot labels and the rule that validated remains unsupported by the present data schema. Existing viewer input validation, CLI, reporting and Python orchestration contracts are unchanged.
- Detailed implementation and semantics: `docs/ui-design-foundation-k13.md`.

**K13 phase gate passed:** Main CI workflow [`52813907312`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52813907312) passed all required Ubuntu and Windows combinations (Python 3.10, 3.11 and 3.12); macOS Python 3.11 and 3.12 also passed. macOS Python 3.10 was still queued at closure and is non-blocking under the roadmap platform policy. Dedicated [3D Workbench Browser Validation](https://github.com/ItsWanheda/SpectraScan/actions/runs/52813907414) passed. [Phase D 3D Investigation Workbench Gate](https://github.com/ItsWanheda/SpectraScan/actions/runs/52813907626) passed all six Ubuntu/Windows Python 3.10/3.11/3.12 jobs. [Controlled Discovery Engine and Go/Python Bridge](https://github.com/ItsWanheda/SpectraScan/actions/runs/52813907411) passed all four Ubuntu/Windows Python 3.10/3.12 jobs. Phase C, E, F, G, H, I and J regression gates also completed without failures on the K13 code commit.

K13 is closed at code commit `f434e361f9a808f18f91972ed7034802b6c41301`. No topology evidence classification was added or promoted, and no Go/runtime integration contract changed.

## K14 execution record (2026-12-30)

K14 Frontend Architecture is implemented on `feat/network-intelligence-3.0.0`:

- Split the embedded workbench JavaScript into 11 explicit source modules under `modules/topology/frontend/`: contracts, state, router, lifecycle, DOM adapter, bootstrap, topology, renderer, panels, streams and interactions.
- Added a versioned manifest with explicit dependency order and entrypoint. A deterministic Python builder validates canonical IDs, dependency ordering, relative paths, regular-file identity, byte ceilings, UTF-8, script-termination hazards and forbidden runtime ES module imports/exports.
- Source modules are assembled into one strict IIFE script at HTML generation time. The delivered HTML remains a single self-contained offline file; no external scripts, remote assets, runtime module loader, frontend framework or network requirement was added. Local `file://` operation is preserved.
- Added a browser bootstrap contract for topology schema identity/version and collection limits. Python `_normalize_payload` remains the authoritative full report/topology validator; no topology schema, report format, evidence classification or Python orchestration contract was changed.
- Added an immutable application state store with typed transitions and revision tracking for selection, active panel, snapshot, stream status and lifecycle. Panel hash routes are allowlisted to Details, Security, Traffic, History, Reports and Overview, with browser back/forward support and safe fallback for unknown routes.
- Added a lifecycle owner for window listeners, EventSource streams and animation frames. Page teardown removes listeners, cancels every tracked animation frame, closes streams and disposes routing idempotently. Initialization and shell-control wiring are owned by the interactions module.
- Added a DOM adapter for required shell checks, safe nullable lookup and HTML escaping. A narrow read-only diagnostics API exposes only state and history-count access for testing/support; the application data and module internals remain scoped inside the strict closure.
- Added Python tests for manifest shape/dependency order, deterministic assembly, traversal and symlink rejection, script-termination protection and runtime-import rejection. Expanded Chromium tests cover state, route history, selection/snapshot transitions, lifecycle teardown, and existing mobile/tablet/desktop interactions.
- Architecture details and module responsibilities: `docs/frontend-architecture-k14.md`.

**K14 phase gate passed:** Main CI [`52819339207`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339207) passed all six required Linux/Windows combinations (Python 3.10, 3.11 and 3.12). The three macOS matrix jobs were queued at closure and remain non-blocking under the roadmap platform policy. Dedicated [3D Workbench Browser Validation](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339248) passed. [Phase D 3D Investigation Workbench Gate](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339204) passed all six Ubuntu/Windows Python 3.10/3.11/3.12 jobs. Additional compatibility regressions passed: Phase C [`52819339144`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339144), Phase E [`52819339081`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339081), Phase F [`52819339092`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339092), Phase G [`52819339069`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339069), Phase H [`52819339125`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339125), Phase I [`52819339177`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339177) and Phase J [`52819339187`](https://github.com/ItsWanheda/SpectraScan/actions/runs/52819339187), each completed successfully on its required jobs.

K14 is closed at implementation commit `c0d8dc11e227865a0a779990e87dc4aeb6e9f4ef`. The default branch was not modified.

## K15 execution record (2026-12-30)

- Reworked the application shell into a bounded three-region desktop workspace with inventory, topology stage and investigation inspector; the stage remains the flexible primary surface and cannot create horizontal overflow.
- Added an accessible skip-to-workspace link, persistent global header actions, and explicit panel toggle semantics (aria-controls/aria-expanded).
- Added mutually exclusive mobile/tablet drawers with a shared scrim, Escape dismissal and focus restoration. The inspector uses a bottom-sheet presentation on narrow phones; desktop panels remain in the workspace grid.
- Added modules/topology/frontend/layout.js as the owner of drawer state and viewport synchronization. It does not own domain selection, route state, or topology data. Reduced-motion and forced-colors behavior are covered.
- Added Chromium tests for 360, 768, 1024 and 1440 CSS-pixel viewports, drawer exclusivity, scrim dismissal, Escape behavior, accessibility attributes, workspace sizing and browser errors. The deterministic offline bundle now contains 12 modules.
- Implementation details: docs/main-ui-layout-k15.md.

**K15 implementation is committed; CI validation is pending.**

## K16 execution record (2026-12-30)

- Added a data-driven operational dashboard as the workbench landing route, occupying the main workspace rather than the narrow inspector. Dashboard and Topology are available from the global header; existing investigation routes remain intact.
- Added metrics for entities, relationships, services, open services, findings, critical/high findings, evidence records, directional flows, historical snapshots and imported analysis reports. Metric cards navigate to the corresponding investigation view.
- Added collection health for report status, live-stream state, snapshot identity and reported completion time. Imported snapshot state is not represented as an active scan.
- Added severity-prioritized findings and recent evidence activity from supplied timestamps only. Missing timestamps remain explicitly unavailable; no timestamps or scan status are invented.
- Added a separate dashboard frontend module and live refresh integration for discovery, asset, traffic and completion stream events. The deterministic offline bundle now contains 13 modules.
- Added Chromium coverage for dashboard landing, populated metrics, finding priority and navigation between dashboard and findings. Implementation details: docs/dashboard-k16.md.

**K16 implementation is committed; CI validation is pending.**

## K17 execution record (2026-12-30)

- Added local global search over loaded entities, relationships, services and findings. Results include only fields already present in the normalized workbench dataset.
- Added a native-dialog command palette opened by the global Search control or Ctrl+K / Cmd+K, with live filtering, arrow-key navigation, Enter execution and Escape dismissal.
- Added safe navigation commands for dashboard, topology, findings, traffic, history and analysis reports, plus focus of the existing inventory search. Search results route to existing inspectors/views; no scan, probe, mutation or privileged action is exposed.
- Added the commands.js frontend module, registered it in the deterministic manifest, and added accessible dialog/listbox semantics and responsive styling. The offline single-file delivery contract is unchanged.
- Added architecture and Chromium tests for the new module, keyboard operation, entity/finding search, execution and dismissal. Details: docs/search-command-palette-k17.md.

**K17 implementation is committed; CI validation is pending.**

## Advanced filtering early delivery (requested as K18, 2026-12-30)

- Implemented the requested advanced-filtering work package in modules/topology/frontend/advanced-filters.js, with AND/OR conditions across assets, services, findings and relationships; field/operator validation; removable filter chips; live matching/total summaries; and bounded local saved presets.
- Applied active conditions to the inventory, 3D relationship rendering, finding review, linked service exposure, dashboard metrics/evidence activity and K17 global search. Live updates and snapshot changes refresh the summaries.
- No missing status, OS, exposure, evidence state or relationship direction is inferred. Filters inspect only supplied workbench fields and do not initiate network activity.
- Added responsive filter-builder controls, preset management and Chromium/architecture regression coverage. Details: docs/advanced-filtering-investigation-views.md.
- **Canonical milestone note:** The canonical table above still defines K18 as Three.js Engine and K34 as UI Advanced Features. This is an early delivery of advanced-filtering capability from the K34 scope, requested in this conversation under the K18 label. It does not rename or close canonical K18 or K34.
- **Status: implementation committed; CI validation pending.**

## K18 execution record (2026-12-30)

K18 Three.js Engine is implemented on `feat/network-intelligence-3.0.0`:

- Vendored the official Three.js r160 UMD distribution into the offline frontend bundle; the generated viewer does not require a CDN or runtime network request.
- Added a WebGLRenderer scene, perspective camera, transparent rendering surface, hemisphere and directional lighting, shared sphere geometry, per-kind InstancedMesh batches, and batched relationship line geometry.
- Integrated resize, topology redraw, filter visibility, selection scaling, camera transforms and renderer diagnostics with the existing workbench.
- Added a capped device-pixel ratio, context-loss/restoration handling, WebGL-unavailable fallback and lifecycle-owned idempotent resource disposal.
- Preserved the existing 2D overlay for evidence annotations, labels, minimap and traffic overlays. K19 device-specific models are recorded in the following phase entry; K21 remains responsible for advanced camera and picking behavior.
- Added architecture and Chromium tests plus `docs/threejs-engine-k18.md`. Three.js source retains its upstream MIT license header.
- The deterministic bundle now includes 17 modules. The builder's per-module and total bundle ceilings were raised to accommodate the locally vendored engine without introducing runtime dependencies.

**Status: implementation committed; Linux/Windows and dedicated Chromium phase gates must pass before K18 is closed.**

## K19 execution record (2026-12-30)

K19 3D Device Visualization is implemented on `feat/network-intelligence-3.0.0`:

- Added `device-models.js`, a local Three.js model catalogue for routers, switches, firewalls, servers, workstations, phones, wireless access points, printers and cameras, plus neutral generic/unknown models.
- Device models are composed from shared primitive geometries and rendered through grouped `InstancedMesh` batches. Per-part geometry is shared across instances; material instances and geometry are owned and disposed by the scene lifecycle.
- Device type selection uses explicit `device_type`, `deviceType` or `device_class` metadata first, then the existing descriptive heuristic. A heuristic result is visually desaturated and remains identified as heuristic in renderer internals; it is not represented as confirmed inventory metadata. A host without a recognized type now receives a generic device model rather than an unsupported workstation assumption.
- Added three screen-space LOD tiers. Detailed antennas, ports, rack bays, screens, lenses and other secondary geometry are omitted at lower projected sizes. Model/LOD grouping keeps rendering instanced and reports visible device counts, model counts and LOD distribution through the read-only renderer diagnostics.
- Evidence appearance uses the existing node classification: observed retains the node-kind color, inferred is amber-tinted, and historical/unidentified states are neutral. Selection increases model scale and brightness. Existing 2D labels, risk rings, history annotations and minimap remain overlays; security risk is not conflated with device health.
- The generic 2D marker remains active when WebGL is unavailable. The 3D engine owns the model catalogue and disposes shared model geometries, instance materials, renderer resources and its canvas on teardown.
- Added K19 browser and deterministic-bundle assertions. The offline single-file viewer now contains 18 frontend modules; no CDN, runtime model downloads, external assets or additional network dependency were introduced.

**Status: implementation committed; K19 remains open until the dedicated Chromium suite and required Linux/Windows CI gates pass.** The current topology schema does not establish manufacturer-specific CAD accuracy, physical dimensions, exact hardware SKU, operating-system identity or a validated classification. Models are schematic visualizations, not claims of exact physical device identity.

See `docs/device-visualization-k19.md` for model selection, evidence semantics, LOD and lifecycle details.

## K20 execution record (2026-12-30)

K20 Relationship Visualization is implemented on `feat/network-intelligence-3.0.0`:

- Added `relationship-visualization.js` with deterministic, label/attribute-based relationship categories: physical, logical, routing, service, dependency and other/unclassified. Existing relationship labels and attributes remain the only source of classification; unrecognized relationships remain other.
- Replaced the K18 generic 3D relationship line with category-specific Three.js line batches. Observed relationships render as continuous lines; inferred relationships render as segmented/dashed lines. Batches are grouped by category, evidence class, confidence bucket and interaction state.
- Added direction arrows only when edge attributes explicitly contain `directed: true` or a recognized directed `directionality`/`direction` value. A source/target pair alone is not treated as proof of direction.
- Confidence is reflected in line/arrow opacity only when the edge supplies a finite 0–1 confidence value. Missing confidence retains the category's neutral base opacity and is not fabricated.
- Added a relationship-category selector for all, physical, logical, routing, service, dependency and other relationships. It filters the 3D relationship batches and the 2D fallback without changing topology records.
- Selecting or hovering a node highlights its connected relationships; selecting or hovering a relationship highlights that relationship. Unrelated relationships are dimmed while an investigation focus is active. Relationship hit-testing remains available through the existing projected canvas interaction path.
- Added lifecycle-managed shared arrow geometry, batched line buffers, per-group disposal and diagnostics for category counts, directed-edge counts and relationship draw calls. Existing traffic playback remains a separate data layer and is not conflated with topology relationships.
- Added browser coverage for category classification, explicit directionality, confidence-backed edge rendering, category filtering and the relationship diagnostics. The offline viewer now contains 19 frontend modules.

**Status: implementation committed; K20 remains open until the dedicated Chromium suite and required Linux/Windows regression gates pass.** Relationship categories are presentation groupings inferred from the supplied relationship label/attributes, not new validated network facts. Direction and confidence are displayed only when explicitly represented in edge attributes/fields.

See `docs/relationship-visualization-k20.md` for classification, visual semantics, interaction and lifecycle details.

## K21 execution record (2026-12-30)

K21 Advanced 3D Camera and Interaction is implemented on `feat/network-intelligence-3.0.0`:

- Added eased camera transitions for fit, reset and selection focus, with a bounded zoom range and visible-topology fit behavior.
- Added damped orbit inertia, wheel-delta normalization, Shift/middle-button panning, and cancellation-safe pointer lifecycle handling.
- Added keyboard navigation: arrow keys orbit, Shift+Arrow pans, Page Up/Down zoom, Home fits the visible topology, and existing +/- shortcuts remain available.
- Selecting an inventory node frames that node; selecting a relationship frames its endpoint midpoint. Double-click and right-click gestures select/focus the item under the pointer.
- Preserved the shared camera state for the Three.js renderer and 2D fallback. These operations change presentation only and do not modify topology evidence.
- Updated accessible canvas instructions and added browser regression coverage for keyboard orbit, selection focus, reset behavior and page errors. Added `docs/camera-interaction-k21.md`.

**Status: implementation committed; K21 remains open until the dedicated Chromium suite and required Linux/Windows regression gates pass.** Context gestures are selection/focus actions only; no destructive or unsupported context action is implied.

## Current implementation reconciliation

Some supporting capabilities were implemented before their canonical roadmap phase. They remain useful, but they do not redefine the phase names:

- Existing device-profile inference is supporting evidence for K4; it does not complete Protocol Intelligence.
- K5 currently has a deterministic collector-evidence event timeline and JSONL export. It does not yet provide full packet capture, flow telemetry or a live traffic feed.
- The current K6 exposure analyzer is an early attack-surface capability. It does not replace the canonical TLS Intelligence phase.
- The current K7 reachability projection is an early graph capability. It does not replace the full Network Graph Engine phase.
- K8 currently derives evidence-qualified IP-prefix groups and host membership. It does not claim VLAN, gateway, ACL or isolation discovery without the corresponding observations.

These distinctions are intentional. Existing code should be extended and integrated, not discarded or relabeled to make a phase appear complete.

## Phase gates

A phase is complete only when:
1. Its documented acceptance criteria are implemented.
2. Unit, integration, malformed-input and regression tests cover the behavior.
3. Linux and Windows CI pass.
4. Existing Python/report/CLI compatibility is checked where affected.
5. Documentation states actual capabilities and limitations.
6. The work is committed to `feat/network-intelligence-3.0.0`; `main` remains untouched.

**K9–K14 are closed. K15 and K16 implementation is committed; K16 CI validation is pending. K17 implementation is committed; CI validation is pending. K18 and K19 implementation is committed; their phase gates remain pending. K20 and K21 implementations are committed; both phase gates remain pending.**


## K22 — Layout Engine execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; validation remains subject to the branch CI run.

- Preserved deterministic, stable-ID ordering and existing layered, radial, subnet, clustered and force-directed layouts.
- Added **directed hierarchy** placement. Only explicitly directed relationships influence hierarchy; undirected or inferred directionless links do not create parent/child ordering. Cycles are bounded and deterministic.
- Added **relationship-degree concentric** placement, using observed graph connectivity counts without presenting degree as a security or trust score.
- Exposed both modes in the topology layout selector and expanded browser coverage to exercise every layout option.
- Existing layout changes recalculate positions and refit the camera; no graph evidence, node identity, or relationship provenance is mutated by layout selection.
- Large force-directed graphs use spatial buckets for repulsion; the layout remains deterministic for the same input and ordering.

**K22 acceptance still requires:** JavaScript bundle validation, browser interaction tests across supported viewport sizes, and Linux/Windows regression CI. A successful commit is not equivalent to a passing release gate.


## K23 — Device Inspector execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; final acceptance remains dependent on CI.

- Replaced the flat node-detail presentation with a structured device inspector and responsive Summary, Network, Hardware, Services, and Security tabs.
- Summary exposes stable identity, entity/device type, evidence classification, confidence, relationship/evidence counts, network snapshot, connected entities, and recorded investigation-path actions.
- Network and hardware panels surface supplied address, MAC, hostname, subnet, VLAN, gateway, zone, vendor, model, serial, OS, interface, and port attributes. Missing fields are explicitly shown as not supplied; no values are inferred.
- Services are joined only against supplied device identity/address fields and respect active service filters.
- Security panel joins findings by the entity's stable ID and retains evidence provenance.
- All imported values are escaped before rendering; report content remains inert text. No active probing, mutation, or external requests are introduced.
- Browser coverage exercises inspector navigation, supplied address display, service association, linked findings, and responsive viewport layouts.

**K23 acceptance still requires:** frontend bundle/syntax validation, browser tests, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K24 — Network Intelligence Dashboard execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; acceptance remains dependent on CI.

- Extended the K16 operational landing dashboard into a network-intelligence view while preserving the existing dashboard route and metric navigation.
- Added filtered entity composition, evidence-classification distribution, relationship-type summaries, supplied subnet/CIDR and VLAN labels, traffic protocol counts, and reported open-service summaries.
- Added evidence coverage indicators for records without attached evidence, entities without a supplied identity, unidentified entities, and reported open-service records.
- All summaries are computed from the active normalized snapshot and existing advanced filters. No synthetic traffic, inferred subnet/VLAN membership, reachability, segmentation enforcement, utilization, or vulnerability claims are generated.
- Responsive dashboard layouts cover desktop, tablet and mobile. Browser regression coverage checks populated intelligence panels, explicit missing-data states and the dashboard's data-limit disclosure.
- Existing K16 dashboard metrics, recent evidence activity, priority findings, and route navigation remain intact.

**K24 acceptance still requires:** frontend bundle/syntax validation, Chromium browser tests, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K25 — Attack Surface Visualization execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; formal acceptance remains dependent on CI.

- Added a dedicated bookmarkable `#attack-surface` workspace, top-level navigation, dashboard shortcut and command-palette route.
- Added a filterable service/port inventory with endpoint, transport, host association, evidence count and related finding count. If a separate service list is absent, typed graph service/port nodes are used when their endpoint attributes and evidence are supplied.
- Kept generic network reachability, explicit external-facing labels, and externally verified observations distinct. External-vantage verification requires a reachable record plus explicit external-vantage provenance on an evidence-bearing service record; a generic `network-reachable` label is never promoted to Internet exposure.
- Correlated findings only through host/service stable entity IDs. Findings count as evidence-backed leads only when the finding is linked to that surface and has its own evidence records; unqualified leads remain labelled as such.
- Integrated the existing advanced filters and local service search. Responsive styling covers desktop, tablet and mobile without crowding the narrow mobile header.
- Added frontend architecture and Chromium regression coverage for the route, filters, external-vantage semantics, missing vantage evidence, finding evidence qualification and responsive/bookmarkable navigation.
- No active probing, authentication checks, exploit validation, network mutation, or unsupported Internet reachability claims were added.

**K25 acceptance still requires:** deterministic offline bundle/syntax tests, Chromium browser tests, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K26 — Attack Path Visualization execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; formal acceptance remains dependent on CI.

- Added a bookmarkable `#attack-paths` workspace, top navigation, dashboard and attack-surface shortcuts, and command-palette navigation.
- Added endpoint selection, bounded simple-path enumeration, configurable maximum hops/results, and an inferred-relationship inclusion toggle.
- Directed relationships are traversed only source-to-target when direction is explicitly declared. Relationships without explicit direction are traversable both ways.
- Kept explicitly validated, observed and inferred edges distinct. A validated label requires an explicit validated marker and evidence. Paths are ranked by evidence class before hop count.
- Each path shows the ordered nodes, traversed relationship, direction, classification, confidence and supplied edge provenance. Linked findings and K25 service-exposure state appear as contextual annotations, not path proof.
- Added hard bounds of 12 hops maximum, 5 returned paths, 5,000 endpoint selector entities and 30,000 edge expansions. Truncated searches are explicitly disclosed.
- Added Chromium and frontend architecture coverage for path ranking, inferred-edge exclusion, directionality, evidence context, topology highlighting, mobile/tablet layout and route navigation.
- No active probing, exploit simulation, firewall/ACL validation, fabricated reachability or network mutation is introduced.

**K26 acceptance still requires:** deterministic offline bundle/syntax tests, Chromium browser tests, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K27 — Historical Timeline execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; formal acceptance remains dependent on CI.

- Replaced the basic snapshot slider presentation with a historical evidence timeline covering each loaded snapshot, node/relationship evidence observations, and supplied snapshot-diff changes.
- Event dates are read only from explicit snapshot metadata and evidence timestamps. Undated events remain labelled `Timestamp not supplied`; snapshot IDs and archive order are never treated as timestamps.
- Added independent baseline and comparison selectors. The client computes additions, absences and field-level changes between the selected stable-ID node and relationship records, using the same comparison field semantics as the Python snapshot comparator.
- Added bounded event indexing (5,000 events, 30,000 source records inspected), 240 rendered events, bounded per-section comparison rendering, and accessible previous/next, seek and replay controls. Replay advances in supplied archive order and stops at the end.
- Loading a comparison record can replay the later snapshot and inspect a matched asset. The UI describes missing records as absent from a later observation, not proof of deletion or outage.
- Added Chromium coverage for dated/undated events, snapshot changes, comparisons, replay completion, archive navigation and narrow-screen overflow. Expanded the deterministic frontend architecture test for the 23-module bundle.
- The feature is read-only: it does not alter snapshots, create synthetic timestamps, infer deleted assets, or trigger discovery/probing.

**K27 acceptance still requires:** deterministic offline bundle/syntax tests, Chromium browser tests, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K28 — Network Digital Twin execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; formal acceptance remains dependent on CI.

- Added `build_temporal_twin` to the topology history domain and exported it from the package. It consolidates ordered snapshots into stable-ID entity and relationship tracks with first/last appearance, per-snapshot material versions, changed fields, classification, confidence, attributes and full supplied evidence provenance.
- The viewer now builds a validated temporal twin from the historical archive plus the active topology when necessary, and validates its schema and bounds as part of the browser bootstrap contract.
- Added the dedicated bookmarkable `#digital-twin` workspace, timepoint selector, range slider, snapshot keyframes, temporal inventory, evidence-backed version histories and load/inspect actions. Added desktop navigation, a mobile-accessible dashboard shortcut and command-palette navigation.
- Historical versions are correlated by stable IDs only. The model preserves supplied observed/inferred/unidentified classifications and does not merge entities by label/address or promote inferred evidence.
- Explicit snapshot metadata timestamps and evidence timestamps are preserved. Missing timestamps remain unavailable; archive order is retained but never converted into a fabricated date. Absence is not interpreted as deletion, offline state or loss of reachability.
- Added a 51-snapshot bound (50 archived plus active when absent) and a 250,000 record-observation aggregation cap. The viewer retains its 32 MiB normalized input ceiling and separately caps the generated browser bootstrap (including temporal tracks and evidence copies) at 64 MiB.
- Added Python regression coverage for identity continuity, first/last observation, changed node/relationship fields, provenance, timestamp semantics, archive order and validation limits. Added Chromium tests for the temporal inventory, record history, timepoint loading and responsive route.
- No coordinate interpolation, traffic simulation, active probing, archive mutation, predictive behavior or unsupported historical services/findings are introduced.

**K28 acceptance still requires:** deterministic offline bundle/syntax tests, Python and Chromium browser suites, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K29 — Security Relationship Graph execution record

**Implementation state:** implemented on `feat/network-intelligence-3.0.0`; formal acceptance remains dependent on CI.

- Added `build_security_relationship_graph` in the topology domain and exported it from `modules.topology`. The graph joins topology assets/services with identity records, vulnerability leads, findings and threat indicators while retaining source record IDs, classifications, confidence, attributes and evidence.
- Cross-domain relationships are emitted only from explicit `asset_ids`/`entities` references, supported identity reference attributes or exact normalized threat-indicator matches. Indicator matches are independently rechecked against the referenced topology node. Stale indicator matches remain inferred.
- Unmatched vulnerability-feed records remain unlinked records. No joins are created from names, labels, fuzzy text, port-only similarity, similar addresses or inferred ownership. Unresolved references are counted; unsupported cross-domain edges are not generated.
- Each generated reference edge includes provenance recording the source record and the exact target/reference field. Existing topology relationships and evidence remain preserved.
- Added the versioned security graph to the viewer bootstrap payload and browser contract. Added the bookmarkable `#security-graph` node-link workspace with layered record types, search, type/classification/relationship filters, edge and node inspection, provenance, unresolved reference summaries, and topology-inspector pivots.
- Added desktop navigation, dashboard (mobile-compatible) navigation and command-palette navigation. The SVG renderer is bounded to 120 visible nodes and 240 edges per view while retaining the full graph summary.
- Added fail-closed graph limits (50,000 nodes / 100,000 edges), a 16 MiB security-intelligence input limit, and retained the viewer's 32 MiB normalized input / 64 MiB generated-output bounds.
- Added Python regression tests for topology/service edges, explicit identities, explicit finding/vulnerability references, threat findings, exact indicator revalidation, stale-indicator classification, unresolved references, bounds and viewer payload integration. Added Chromium coverage for graph navigation, provenance inspection, search and responsive layout. The frontend manifest now contains 25 modules.
- The graph is an evidence-navigation and correlation view, not proof of exploitability, identity ownership, compromise, or live reachability. It performs no probing, network mutation, remediation, or automatic external enrichment.

**K29 acceptance still requires:** deterministic offline bundle/syntax tests, Python and Chromium browser suites, and Linux/Windows regression CI. Implementation commits alone do not constitute release-gate success.


## K30 execution record (2026-12-31)

K30 Investigation Workspace is implemented on `feat/network-intelligence-3.0.0`:

- Added a dedicated case workspace route, dashboard shortcut and command-palette action.
- Added local-first investigation sessions with create/select/rename/delete, open/closed status, timestamped analyst notes, evidence bookmarks and pivot records. Sessions retain the topology snapshot IDs they reference.
- Evidence bookmarks retain stable record IDs, record type, classification, source snapshot, evidence count and a bounded summary of provenance. They do not rewrite or promote the source evidence.
- Added portable JSON case export/import with schema/version checks, a 2 MiB package limit, bounded session/note/bookmark/pivot counts, and explicit snapshot-reference limitations. Current view context captures the selected entity, layout, snapshot and active filters.
- Local persistence uses browser storage only. Case notes and references are not uploaded, synchronized or shared automatically. Exported packages do not contain raw scan artifacts and importing a package does not recreate the original network snapshot.
- Added responsive workspace styles, command navigation, frontend route contract, required DOM checks and Chromium coverage for case creation, rename/delete, status changes, notes, evidence bookmarks, pivots, export/import and mobile/tablet/desktop layout.
- Detailed behavior and limitations: `docs/investigation-workspace-k30.md`.

**K30 implementation status:** code and regression coverage are committed; Python/browser suites and the required GitHub Actions gates must complete before K30 can be marked accepted. The local browser-storage implementation is intentionally scoped to this offline viewer; cross-device collaboration and server-side case persistence remain out of scope for K30.


## K31 execution record (2026-12-31)

K31 Investigation Assistant is implemented on `feat/network-intelligence-3.0.0`:

- Added a deterministic local assistant that searches the active topology, findings, services, K29 security relationship graph, K28 temporal twin and selected K30 case references. It makes no external model calls or network requests.
- Answers include source record IDs, record types, original evidence classifications, source collection, snapshot references, attached-evidence counts and bounded source/method/timestamp provenance summaries.
- Search indexing is bounded to 12,000 records, 16 KiB of selected scalar/summary text per record and eight displayed source references per answer. Query length and in-memory answer history are also bounded.
- Results distinguish observed, validated, inferred, historical and unclassified records. The assistant explicitly reports no-match states, missing attached evidence, capped results and cross-snapshot references; it does not turn a search match into proof of compromise, causation, ownership, exploitability or reachability.
- Added a dedicated `#investigation-assistant` route, desktop navigation, mobile dashboard shortcut and command-palette entry. Source citations can open topology entities in the existing inspector.
- Added responsive assistant/source inspection UI, Python contract tests and Chromium coverage for evidence citations, provenance, uncertainty, no-match behavior and mobile/tablet/desktop routing.
- Detailed behavior and limitations: `docs/investigation-assistant-k31.md`.

**K31 implementation status:** code and regression coverage are committed; Python, Chromium and required GitHub Actions gates must complete before acceptance. The assistant is deliberately deterministic and local-first; it is not an LLM, does not infer missing facts, and does not replace analyst judgment.


## K32 — Remediation Workspace execution record (2026-12-31)

K32 adds a finding-linked planning and governance workspace on feat/network-intelligence-3.0.0:

- Creates proposals from individual or bulk-loaded findings while preserving finding ID, active snapshot, original classification, source evidence count and bounded provenance summaries.
- Retains supplied asset references and shows which resolve in the active topology without inventing missing relationships.
- Adds proposed action, owner, target date, analyst notes, decision records and bounded append-only audit history.
- Enforces explicit status transitions and rationale. Approval requires a separately named reviewer from the proposal author; this local guard does not authenticate identity.
- Requires completion notes and a verification reference. Verified means an analyst recorded a reference, not independent technical validation.
- Adds bounded, schema-validated JSON import/export and duplicate-safe merge.
- Reuses Phase H as the defensive-analysis foundation. All records are planning-only; approval never changes firewall, routing, host, service or network state.

**K32 implementation status:** source, documentation and contract tests are committed. Python/Chromium suites and Linux/Windows workflow gates remain to be run for the exact milestone commit.


## K33 — Collaboration execution record (2026-12-31)

K33 adds case-linked collaboration records to the offline workbench:

- Adds owner/editor/reviewer/viewer role labels, append-only comments and replies, activity audit entries, and bounded portable JSON room packages.
- Rooms are keyed to K30 investigation case IDs. Comment and audit records preserve display name, role label and timestamps; imported records are deduplicated by ID.
- Adds same-origin presence messages over BroadcastChannel when supported, with a storage-event refresh fallback for room data. Presence expires after a bounded timeout and is limited to same-browser tabs.
- All user-provided text is rendered as text nodes. Room imports are schema-validated and capped at 50 participants, 500 comments, 2,000 audit records and 2 MiB.
- **Explicit limitation:** this offline viewer has no authenticated server, remote invitation mechanism, cross-device synchronization or server-enforced role authorization. Role labels and participant identity are self-asserted workflow metadata, not a security boundary.

**K33 implementation status:** source, docs and contract tests are committed. Cross-browser multi-tab behavior and the full regression gates remain to be run.


## K34 — UI Advanced Features execution record (2026-12-31)

K34 adds a saved-view and accessible workspace-customization layer:

- Adds 50 bounded, named saved views capturing query, base filters, advanced filter conditions/logic, relationship filter, layout and selected stable entity ID.
- Restoring a view updates only UI state. Selection is restored only when the entity exists in the active snapshot; no source data is mutated.
- Adds standard/high contrast, comfortable/compact density, focus mode and opt-in reduced-motion preferences, persisted locally.
- Adds a visible keyboard reference and Alt+1 through Alt+7 workspace navigation, plus ? to open the reference. Existing command palette and search shortcuts remain.
- Saved view data is schema-validated and limited to 20 conditions/view, bounded text and local browser storage.

**K34 implementation status:** source, docs and contract tests are committed. Browser accessibility checks, keyboard behavior and full regression gates remain to be run.


## K35 — Performance Optimization execution record (2026-12-31)

K35 adds large-inventory rendering controls and route-scoped runtime observability:

- Replaces full inventory DOM rendering with a filter-revision cache, grouped data reuse, and accessible 180-record pagination.
- For more than 4,000 visible entities, sorting uses a data-only Blob Web Worker when browser policy allows. Worker construction, posting or runtime errors use deterministic synchronous sorting; worker resources are disposed on workbench teardown.
- Adds an Alt+8 shortcut and #performance command-palette destination, plus a #performance dashboard with a bounded 180-sample rolling p50/p95 animation-frame callback interval, loaded entity/relationship counts, renderer state, worker mode and optional browser memory/device hints.
- Monitoring runs only while the performance route is open. Measurements are explicitly labelled as browser callback cadence, not GPU frame time or total process memory. Thresholds are observational, not certification benchmarks.

**K35 implementation status:** source, docs and Python/Chromium contract coverage are committed. Browser execution, representative large-network profiling and full Linux/Windows regression gates remain to be run.


## K36 — Security & Regression execution record (2026-12-31)

K36 adds a dedicated release-critical regression workflow and hardens local workspace lifecycle/validation:

- Added a cross-platform Python matrix (Ubuntu/Windows, Python 3.10/3.12) running the full unittest suite, locked dependency checks, compile checks and CLI compatibility smoke tests.
- Added Bandit and pip-audit jobs; added Ubuntu/Windows Go module verification, unit/vet tests and the Linux race detector. Go tests include the discovery authorization package.
- Added a Chromium end-to-end job for the offline 3D workbench, K32 remediation approvals, K33 case comments/roles, K34 saved views/accessibility and K35 pagination/performance route.
- Added static security regression checks for bounded frontend assembly, offline/local-only workspace APIs, safe DOM sinks, K32 planning-only import validation, K33 unauthenticated role semantics and K35 worker/resource cleanup.
- Fixed K33 presence identity to be tab-scoped so same-origin tabs can observe one another; remove the previous case storage listener when switching rooms.
- Hardened K32 imported task validation for the planning-only invariant, bounded evidence metadata, approvals, owner, due date and verification reference.

**K36 implementation status:** workflow, contract tests, hardening changes and documentation are committed. The phase is not accepted until its full matrix passes on one exact commit SHA.


## K37 — Release Preparation execution record (2026-12-31)

K37 adds repeatable release-readiness checks and a non-publishing release-candidate workflow:

- Added scripts/release_readiness.py to validate SemVer consistency across VERSION and pyproject.toml, required release assets and K32–K36 docs, frontend assembly/size limits, development-only README/changelog messaging, and separation between candidate and tag-publishing workflows.
- Added optional full unittest execution and strict local branch/clean-worktree checks to the readiness tool.
- Added a branch/manual release-candidate workflow with Python 3.10/3.12 Linux/Windows regression and CLI/schema checks.
- Added six reproducible Go package builds for Linux/Windows/macOS on amd64/arm64, with build byte comparison, package checksums and short-lived workflow artifacts.
- Added a source archive and SHA-256 manifest. Candidate artifacts are not public releases or signed attestations.
- Updated README and CHANGELOG with K32–K37 capabilities and explicit development status.

**K37 implementation status:** source, tests, docs and candidate workflow are committed. K36/K37 Actions gates, package reproducibility, source archive verification and the complete release-readiness report must pass on the final candidate SHA before K37 can be accepted. K38 final acceptance/publication remains separate.
