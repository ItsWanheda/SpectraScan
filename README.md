<div align="center">

# 🕵️ SpectraScan

### ⚡ Network Reconnaissance · Protocol Enumeration · OSINT

<p>
  <a href="https://github.com/ItsWanheda/SpectraScan/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License">
  </a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg" alt="Linux, Windows and macOS">
  <img src="https://img.shields.io/badge/Snapshot-3.0.0-dev-blue.svg" alt="SpectraScan 3.0.0 development branch">
  <img src="https://img.shields.io/badge/CLI-Rich-8A2BE2.svg" alt="Rich CLI">
</p>

**A modular Python framework that brings network scanning, service enumeration, OSINT, web discovery, and security research together in one CLI.**

<p>
  <a href="#-features">✨ Features</a> ·
  <a href="#-installation">📦 Installation</a> ·
  <a href="#-quick-start">🚀 Quick Start</a> ·
  <a href="#-cli-usage">⌨️ CLI Usage</a> ·
  <a href="#-testing">🧪 Testing</a> ·
  <a href="#-security--responsible-use">🛡️ Security</a>
</p>

</div>

---

## 🧭 SpectraScan 3.0.0 development — Network Intelligence

The feat/network-intelligence-3.0.0 branch integrates the A–J network-intelligence work while preserving the original reconnaissance, protocol, OSINT, reporting and CLI modules:

- **Phase A:** versioned topology models, stable graph identities and evidence provenance.
- **Phase B:** bounded IPv4/IPv6 discovery, subnet and gateway context, and explicit scope controls.
- **Phase C:** explainable device/service intelligence, findings and observed-versus-inferred relationships.
- **Phase D:** offline interactive 3D investigation workbench.
- **Phase E:** immutable topology snapshots, historical diffs and graph-path analysis.
- **Phase F:** attack-path, segmentation, graph-centrality and risk investigation.
- **Phase G:** behavioural anomaly and threat-intelligence correlation.
- **Phase H:** approval-gated defensive planning, firewall analysis, dependency-aware containment and remediation tracking.
- **Phase I:** continuous security assurance, posture, compliance and control verification.
- **Phase J:** explicitly authorized active service validation, TLS checks and segmentation tests.
- **K32:** evidence-linked remediation planning, human approval workflow, impact references and audit history; all changes remain planning-only.
- **K33:** case-linked collaboration records, comments, role labels and same-browser-tab presence. This offline viewer does not provide authenticated remote collaboration or cross-device synchronization.
- **K34:** saved views, workspace preferences, keyboard workflows and accessibility controls.
- **K35:** cached and paged large-network inventory, optional worker sorting and bounded performance telemetry.
- **K36:** cross-platform security and regression gates for Python, Go authorization, Chromium, Bandit and dependency auditing.
- **K37:** release readiness checks, reproducible Go package preparation and source/checksum artifacts. No release tag or public release is created by this workflow.

The VERSION file, package metadata and CLI identify this branch as 3.0.0. It remains a development build and is not an official release until the complete cross-platform, browser, regression and security gates pass and an official GitHub Release is published. See the topology documentation, individual Phase A–J documents and CHANGELOG.md.
---

## 📖 About SpectraScan

SpectraScan is a modular reconnaissance and network-enumeration framework designed to make common security assessment workflows easier to run, inspect, and extend.

It combines an interactive terminal interface with one-shot CLI commands, protocol-aware modules, and reusable scan reports.

### 🎯 Project principles

- 🧩 **Modular by design** — focused modules for scanning, protocols, and intelligence gathering.
- 🔍 **Evidence-driven** — open ports remain observations; vulnerability classifications require supporting evidence.
- ⚙️ **Controlled execution** — explicit limits, timeouts, and opt-in active operations.
- 📊 **Useful output** — versioned JSON, CSV, HTML, and Markdown reports with scan IDs and comparison support.
- 💻 **Cross-platform** — Linux, Windows, and macOS support.

| Project detail | Value |
|---|---|
| 🏷️ Development version | `3.0.0` (not yet an official release) |
| 🐍 Python | `3.10+` |
| 🖥️ Entry point | `SpectraScan.py` |
| 📄 License | MIT |

## ✨ Features

### 🌐 Network scanning

- TCP connect, SYN/raw-socket, and UDP probing.
- Port ranges, lists, all-port scans, and common-port selections.
- Timing profiles from `T0` to `T5`.
- Bounded concurrent scanning with per-operation timeouts and a scan-wide deadline.
- Cooperative cancellation and partial-result reporting.
- Named profiles: `quick`, `standard`, `deep`, and `custom`.
- Service and banner identification.
- TTL-based OS hints, reported as heuristics rather than definitive identification.
- Optional asynchronous TCP scanning.

### 🔬 Protocol enumeration

Protocol-aware inspection for commonly encountered network services.

| Protocol / service | Capabilities |
|---|---|
| 🗂️ SMB/CIFS | Dialect negotiation, anonymous-login status, optional share discovery |
| 📡 SNMP | BER handling, community checks, system information |
| 📒 LDAP/LDAPS | Bind checks, Root DSE, user/group parsing |
| 🖥️ RDP | X.224/TPKT handshake and NLA-related inspection |
| ✉️ SMTP | Banner, VRFY/EXPN, relay checks, STARTTLS |
| 🌍 DNS | Name-server discovery and AXFR checks |
| 📁 NFS | RPC/MOUNTD inspection and export checks |
| 🖧 VNC/RFB | Handshake and security-type inspection |
| 🟥 Redis | RESP inspection and selected INFO/database queries |
| 🍃 MongoDB | OP_MSG/BSON parsing and access checks |
| ☎️ SIP | UDP OPTIONS probing |
| 🎥 RTSP | DESCRIBE requests and SDP inspection |
| 🛢️ MySQL / PostgreSQL / MSSQL | Database handshake and protocol inspection |

Results depend on service configuration, network reachability, and the permissions available to the scanner.

### 🕵️ OSINT intelligence

- 🌐 Domain registration and DNS record lookups.
- 📍 IP address, ASN, and optional Shodan enrichment.
- 📧 Email reputation and breach-indicator lookups through supported providers.
- 📱 Phone-number lookup through a configured provider.
- 🖼️ Image metadata extraction.
- 🔗 Link and subdomain discovery helpers.
- 📚 Publicly accessible information sources.

External services may require API keys and may enforce rate limits or availability restrictions.

### 🕸️ Web & vulnerability inspection

- 🌐 HTTP response headers and server information.
- 🔎 GET, HEAD, and OPTIONS method checks.
- 📂 Common-path and wordlist-based web discovery.
- 🔁 Bounded recursive enumeration.
- 🔐 TLS certificate and protocol inspection.
- 🧭 Optional NVD CVE correlation using detected product/version evidence.
- 🧾 Canonical findings with `Confirmed`, `Likely`, and `Informational` classifications, evidence, confidence, and remediation.

> An open port or an unverified service banner is never sufficient proof of a vulnerability. CPE/version matches remain leads until product identity, patch level, and preconditions are independently verified.

### 🔑 Credential validation

An opt-in SSH/FTP credential-validation mode is available for authorized systems.

- Requires an explicit target, service, port, wordlist, and `--yes` acknowledgement.
- Supports a bounded number of attempts.
- SSH requires trusted host-key validation or an explicitly pinned SHA-256 host fingerprint.
- FTP uses FTPS by default. Plaintext FTP requires the explicit `--allow-insecure-ftp` option.
- The current implementation uses the username `admin`; there is no CLI username option.
- Passwords are not written to the resulting report.

⚠️ Use credential validation only against systems you own or are explicitly authorized to test.

### 🧅 Passive dark-web utilities

The dark-web module provides passive research helpers for supported targets and public information.

- Onion-service banner collection through an existing Tor SOCKS proxy.
- TLS and selected HTTP metadata inspection.
- Onion-link extraction from text.
- Clearnet Ahmia search.
- Tor connectivity and exit verification.
- Public Bitcoin address information from supported public APIs.

The module does not automatically launch Tor, interact with marketplaces, or execute payloads.

### 📊 Reporting

Export and review scan results in common formats.

- 📄 Versioned JSON (`spectrascan-report` schema `1.0.0`).
- 🌐 HTML with executive summaries, findings, evidence, and inventory.
- 📝 Markdown reports for documentation and review.
- 📑 CSV containing service observations and findings.
- 🆔 Scan IDs, timestamps, duration, status, and structured errors.
- 🧭 Host/service inventory, DNS relationships, and observed topology edges.
- 🔁 Scan-to-scan service and DNS relationship comparison.
- 🗃️ Report listing and inspection through the CLI.
- ⚙️ Configurable report storage directory.

Default report location:

```text
~/.local/share/SpectraScan/
```

Set `SPECTRASCAN_HOME` to use a different directory.

## 🆕 What's new in 2.6.0?

**SpectraScan 2.6.0 — Bug Bounty Workbench**

This section records the earlier 2.6.0 Bug Bounty Workbench snapshot for historical context. It is not the active version represented by this branch. The current branch is version 3.0.0 and remains a development build until its release gates pass and an official GitHub Release is published.

### Scan engine and reliability
- ⏱️ Shared scan-wide deadlines and cooperative cancellation across supported scan workflows.
- 🧾 Structured scan results, stable scan identifiers, explicit completion states, normalized errors, and partial-result preservation.
- 🧵 Bounded concurrency, connection usage, queues, and configurable resource limits.
- 🛑 Predictable handling of timeouts, cancellation, interrupted operations, and adapter failures.

### Security and validation
- 🔐 Strict validation for scan configuration, targets, ports, timeouts, concurrency, target counts, and report destinations.
- 🧪 Deterministic malformed-input and protocol regression coverage.
- 🧠 Optional per-process memory limits using platform-specific operating-system controls (Windows Job Objects and supported POSIX `RLIMIT_AS` implementations). macOS explicitly reports hard per-process memory limiting as unsupported by the standard `resource.setrlimit` API; do not set `memory_limit_mb` there.
- 🧅 Shared OSINT and Dark Web deadlines, bounded HTTP response handling, and cleanup of network resources.

### Protocol and network integration
- 🌐 Bounded protocol dispatch with explicit outcomes for completed, failed, skipped, timed-out, and cancelled operations.
- 🔬 Expanded protocol parser and loopback integration tests, including malformed and interrupted responses.
- 🔗 More consistent timeout propagation and structured adapter results.

### Reporting and findings
- 📊 Consistent JSON, HTML, Markdown, and CSV report exports.
- 🔎 Severity filtering, searchable HTML reports, canonical findings, evidence, confidence, and remediation metadata.
- 🗃️ Atomic report storage, output-size limits, safe paths, and overwrite protection.
- 🧭 Host/service inventory and observed DNS relationships, with conservative interpretation of scan comparisons.

### CLI, configuration, and delivery
- 🖥️ JSON scan configuration and quiet, verbose, severity, and explicit overwrite controls.
- 📦 Reproducible source-release archive tooling and package smoke tests.
- 📚 Expanded documentation, examples, benchmarks, regression tests, and CI validation.

### Compatibility and release status
- Python **3.10 or newer** is required.
- Linux, Windows, and macOS are covered by the project's cross-platform CI matrix.
- `modules/brute_forcer.py` remains unchanged in this development scope.
- This branch records 3.0.0 in VERSION, pyproject.toml and the CLI; those identifiers do not by themselves make it an official release.
- See [SECURITY.md](SECURITY.md) for supported release lines and the security-support policy, and [CHANGELOG.md](CHANGELOG.md) for the detailed change record.

---

## 📦 Installation

### ✅ Requirements

- Python 3.10 or newer.
- Administrator/root privileges only for operations that require raw sockets, such as SYN scanning.
- Optional external services or tools for selected enrichment features.

### 1️⃣ Clone the repository

```bash
git clone https://github.com/ItsWanheda/SpectraScan.git
cd SpectraScan
```

### 2️⃣ Create a virtual environment

**🐧 Linux / 🍎 macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**🪟 Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3️⃣ Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4️⃣ Verify the installation

```bash
python SpectraScan.py --help
```

### 🧰 Optional system tools

Install only the tools needed for your workflow.

| Tool | Purpose |
|---|---|
| 🧅 Tor | Onion-service connectivity |
| 🖼️ ExifTool / Exiv2 | Additional image metadata extraction |
| 🗺️ Nmap | Optional service/version enrichment |
| 🪟 Npcap (Windows) | Raw-packet features where supported |

## 🚀 Quick start

### 🖥️ Launch interactive mode

```bash
python SpectraScan.py
```

### 🔍 Run a basic TCP scan

```bash
python SpectraScan.py -t 192.168.1.1 -p 1-1000 -T T3
```

### 🎛️ Run a named scan profile

```bash
python SpectraScan.py -t 192.168.1.1 --profile quick --scan-timeout 45
python SpectraScan.py -t 192.168.1.1 --profile standard
python SpectraScan.py -t 192.168.1.1 --profile deep
```

`quick` checks common ports with a shorter deadline. `standard` uses balanced timing. `deep` performs TCP inspection over ports 1–1024 and enables HTTP/TLS and bounded NVD correlation.

### 📝 Save a Markdown report

```bash
python SpectraScan.py -t 192.168.1.1 -p 22,80,443 -o scan.md
```

> 🛡️ Only scan systems you own or have explicit permission to assess.

## ⌨️ CLI usage

Run `python SpectraScan.py --help` to see the options supported by your checked-out version.

### 📡 Network discovery

```bash
# Find responsive hosts on a local subnet
python SpectraScan.py -t 192.168.1.0/24 --ping-sweep --max-targets 1024

# Inspect the local network using ARP
python SpectraScan.py -t 192.168.1.0/24 --arp-scan

# Traceroute and firewall behavior checks
python SpectraScan.py -t example.com --traceroute
python SpectraScan.py -t example.com --firewall-check
```

CIDR scans are bounded by `--max-targets`. Larger scans require explicit confirmation with `--yes`.

### 🎛️ Profiles, deadlines and report comparison

```bash
# Quick, balanced, or deeper TCP inspection
python SpectraScan.py -t 192.168.1.10 --profile quick --scan-timeout 45
python SpectraScan.py -t 192.168.1.10 --profile standard
python SpectraScan.py -t 192.168.1.10 --profile deep

# Custom settings with a global deadline
python SpectraScan.py -t 192.168.1.10 -p 22,80,443 --threads 16 --timeout 1.5 --scan-timeout 90

# Compare against an earlier JSON report
python SpectraScan.py -t 192.168.1.10 -p 22,80,443 --compare-report previous-scan.json -o comparison.html
```

`--scan-timeout` is a scan-wide deadline in seconds. Timeouts and cancellations are recorded in the report together with any partial results.

### 🌐 HTTP, TLS & web discovery

```bash
# Inspect a local HTTP service
python SpectraScan.py -t http://127.0.0.1:8000 -p 8000 --http-enum

# Inspect TLS
python SpectraScan.py -t example.com -p 443 --tls-scan

# Run bounded wordlist-based web discovery
python SpectraScan.py -t http://127.0.0.1:8000 --web-enum \
  --wordlist ./paths.txt \
  --web-recursive-depth 1 \
  --web-request-rate 2 \
  --web-max-paths 100
```

Use a small wordlist and conservative request rate when validating the feature against a local test server.

### 🕵️ OSINT commands

```bash
# Domain intelligence
python SpectraScan.py -d example.com -o domain.json

# IP intelligence
python SpectraScan.py -i 8.8.8.8 -o ip.json

# Email intelligence
python SpectraScan.py -e user@example.com -o email.json

# Phone lookup
python SpectraScan.py --phone "+14155552671" -o phone.json

# Image metadata
python SpectraScan.py --image ./sample.jpg -o image.json

# Link discovery and DNS zone checks
python SpectraScan.py -d example.com --links --dns-zone -o domain-recon.json
```

### 🔬 Protocol enumeration

```bash
python SpectraScan.py -t 192.168.1.10 --smb -o smb.json
python SpectraScan.py -t 192.168.1.10 --ldap -o ldap.json
```

Other protocol modules are available through the interactive menu and the corresponding one-shot CLI options.

### 🔑 Authorized SSH / FTP credential validation

Prepare a local wordlist with one candidate password per line:

```text
candidate-one
candidate-two
candidate-three
```

**SSH example**

```bash
python SpectraScan.py -t 192.168.1.10 \
  --brute-force --service ssh --port 22 \
  --wordlist ./lab-passwords.txt \
  --max-attempts 5 --yes \
  -o ssh-validation.json
```

SSH host keys must be trusted. Provide a known-hosts file or pin a SHA-256 host fingerprint using `--ssh-known-hosts` or `--ssh-host-fingerprint`.

**FTPS example**

```bash
python SpectraScan.py -t 192.168.1.10 \
  --brute-force --service ftp --port 21 \
  --wordlist ./lab-passwords.txt \
  --max-attempts 5 --yes \
  -o ftp-validation.json
```

Plaintext FTP is disabled unless explicitly enabled with `--allow-insecure-ftp` and the required `--yes` acknowledgement. Keep credential-validation tests inside a controlled lab or another explicitly authorized environment.

### ⚡ Async scanning

The asynchronous scanner is additive; it does not replace the existing scanner interface.

```bash
python SpectraScan.py -t scanme.nmap.org --async-scan
python SpectraScan.py -t scanme.nmap.org --async-scan --async-concurrency 200 --async-timeout 0.75
```

### 📁 Reports

```bash
# Export the versioned JSON schema
python SpectraScan.py -t example.com -o report.json

# Export HTML, Markdown, or CSV
python SpectraScan.py -t example.com -o report.html
python SpectraScan.py -t example.com -o report.md
python SpectraScan.py -t example.com -o report.csv

# Compare with an earlier versioned JSON report
python SpectraScan.py -t example.com --compare-report previous.json -o comparison.html
```

A service missing from a later scan is not automatically classified as closed; scan scope and reachability can change.

## ⚙️ Configuration

### ⏱️ Timing and scan profiles

Legacy timing profiles:

| Profile | Description |
|---|---|
| `T0` | Very slow |
| `T1` | Slow |
| `T2` | Conservative |
| `T3` | Balanced default |
| `T4` | Aggressive |
| `T5` | Fastest / noisiest |

Named scan profiles:

| Profile | Defaults |
|---|---|
| `quick` | Common ports, T4 timing, shorter scan deadline |
| `standard` | Common ports, T3 timing, balanced deadline |
| `deep` | TCP ports 1–1024, HTTP/TLS inspection, bounded NVD correlation |
| `custom` | Existing CLI options control each setting |

The global `--scan-timeout` accepts 1–3600 seconds. Per-connection and global deadlines are separate limits. Faster settings can increase network load and trigger monitoring systems.

### 🔐 Environment variables

| Variable | Purpose |
|---|---|
| `SPECTRASCAN_HOME` | Report storage directory |
| `TOR_HOST` | Tor SOCKS5 host (default: `127.0.0.1`) |
| `TOR_PORT` | Tor SOCKS5 port (default: `9050`) |
| `NUMVERIFY_KEY` | NumVerify API access |
| `SHODAN_API_KEY` / `SHODAN_KEY` | Shodan enrichment |
| `NVD_API_KEY` | NVD API access |
| `EMAILREP_KEY` | emailrep.io access |
| `HTTP_PROXY` | Outbound HTTP proxy, where supported |

🔒 Keep API keys and other secrets in environment variables or a secrets manager. Never commit them to the repository.

## 🗂️ Project structure

```text
SpectraScan/
├── SpectraScan.py
├── core/
├── modules/
│   ├── brute_forcer.py
│   ├── darkweb.py
│   ├── database_enum.py
│   ├── dns_zone.py
│   ├── ldap_enum.py
│   ├── smb_enum.py
│   ├── sip_enum.py
│   ├── vnc_enum.py
│   ├── web_enumerator.py
│   ├── scan_config.py
│   ├── models.py
│   ├── findings.py
│   ├── reporting.py
│   └── ...
├── tests/
├── .github/
│   └── workflows/
├── schemas/
│   └── report-v1.schema.json
├── CHANGELOG.md
├── LICENSE
├── README.md
├── SECURITY.md
├── VERSION
├── pyproject.toml
├── uv.lock
└── requirements.txt
```

## 🧭 3D network investigation workbench

Generate an offline, interactive 3D topology viewer from a Phase A topology JSON file, then aggregate additional Phase C–J reports through the unified topology CLI:

```bash
python SpectraScan.py topology 3d --topology topology.json --reports phase-c.json --reports phase-g.json --reports phase-i.json --reports phase-j.json --output network-workbench.html
```

Open the generated HTML file in a modern browser. It includes searchable inventory, observed/inferred relationship styling, node and edge evidence inspection, findings and overview panels, camera rotation/zoom/pan, and JSON/PNG export. The viewer does not make network requests or initiate scans. See [Phase D documentation](docs/network-visualization-phase-d.md) for the API, controls, input limits, and security boundaries.


### Phase J — Active Network Security Validation

Phase J adds explicitly authorized TCP reachability and bounded service fingerprint checks, TLS protocol/certificate validation, segmentation path tests, firewall expectation correlation, and conservative vulnerability exposure leads. Every active run requires a time-limited authorization JSON file with exact targets and/or CIDR scope. The engine is capped by target, port, concurrency, rate, and timeout limits; it does not exploit, authenticate, brute-force, or change network configuration.

Run the unified topology CLI through the main application entrypoint:

```bash
# Inspect topology commands
python SpectraScan.py topology --help

# Run authorized TCP/TLS and segmentation validation
python SpectraScan.py topology validate \
  --authorization ./authorization.json \
  --config ./validation-job.json \
  --timeout 2 --scan-timeout 300 --concurrency 8 --rate 4 \
  --output ./reports/active-validation.json --format json

# Combine the canonical topology with Phase C–J reports in one 3D workbench
python SpectraScan.py topology 3d \
  --topology ./reports/topology.json \
  --reports ./reports/intelligence.json \
  --reports ./reports/threat.json \
  --reports ./reports/defense.json \
  --reports ./reports/security-operations.json \
  --reports ./reports/active-validation.json \
  --output ./reports/spectrascan-3d.html
```

See [Phase J documentation](docs/active-network-validation-phase-j.md). The 3D viewer is the shared visualization surface; imported phase findings are normalized into its evidence review queue. Active validation reports retain observed, inferred, and suspected distinctions.

## 🧪 Testing

Install the resolver-locked development environment and run the regression suite from the repository root:

```bash
uv sync --locked --group dev
uv run python -m compileall -q SpectraScan.py modules tests
uv run python -m unittest discover -s tests -p "test_*.py"
uv run coverage run --branch --source=modules.topology,modules.models,modules.scan_config,modules.findings,modules.reporting,modules.report_store,modules.web_enumerator,modules.async_scanner,modules.vuln_scanner -m unittest discover -s tests -p "test_*.py"
uv run coverage report --fail-under=35
```

The resolver-generated `uv.lock` pins the complete dependency graph for reproducible clean installs. `requirements.txt` remains available for direct pip-based runtime installation. CI tests Python 3.10, 3.11, and 3.12 on Ubuntu, Windows, and macOS. It also checks a minimum coverage threshold. Linux CI additionally runs Bandit and a dependency audit. Deterministic malformed-protocol and validator fuzz regressions are included in unittest discovery.

Automated tests do not replace integration testing. Validate protocol behavior against services in a controlled environment before relying on results in production assessments.

## 🧭 SpectraScan 3.0.0 development branch

The current development line builds on the original SpectraScan modules rather than replacing them. The canonical Phase A topology schema is the shared evidence model; Phases B and C collect and interpret scoped discovery evidence; Phases D–I provide visualization, history, investigation, threat, defense and assurance; and Phase J adds time-limited, explicitly authorized active validation. Phase reports can be reviewed together in the unified offline 3D workbench. Active operations remain bounded and authorization-scoped; inferred relationships, heuristic risk leads and suspected vulnerability correlations retain those distinctions.

See the network topology data model, topology JSON Schema, Phase B discovery design, Phase C network intelligence design, Phase D 3D investigation workbench and the Phase E–J documents linked above. Development branch: feat/network-intelligence-3.0.0.
## 🛡️ Security & responsible use

SpectraScan is intended for education, research, and authorized security assessments.

- ✅ Obtain permission before scanning or enumerating any system.
- 🎯 Define target scope and exclusions before running active checks.
- 🐢 Use conservative timeouts, concurrency, request rates, and attempt limits.
- 🔑 Do not use credential testing against systems without explicit authorization.
- 🧭 Treat OS fingerprints and CVE correlations as evidence to investigate, not definitive conclusions.
- 📂 Protect generated reports; they may contain internal addresses, service banners, and other sensitive information.
- 🔒 Never commit credentials, API keys, private reports, or other secrets.
- ⚖️ Respect applicable laws, service terms, and network policies.

For vulnerability disclosure instructions, see [SECURITY.md](SECURITY.md).

## 🤝 Contributing

Contributions are welcome — especially bug reports, reproducible test cases, documentation improvements, and carefully scoped feature work.

1. 🔎 Open or review an issue describing the proposed change.
2. 🌿 Create a focused feature or fix branch.
3. 🧪 Include regression tests for behavior changes.
4. ✅ Run the test commands in the [Testing](#-testing) section.
5. 🚀 Open a pull request describing the change, validation performed, and any limitations.

Use clear, focused commits and avoid unrelated formatting or generated files.

## 📜 License

SpectraScan is distributed under the [MIT License](LICENSE).

---

<div align="center">

### 🕵️ SpectraScan

**Recon. Enumerate. Understand.**

Made with ☕ by **ItsWanheda & An0nym0us**

[⬆️ Back to top](#-spectrascan)

</div>


### Phase F — Network Investigation Intelligence

The Phase F investigation engine analyses supplied topology evidence offline. It adds evidence-labelled attack-path ranking, explicit-metadata segmentation analysis, degree and betweenness centrality, articulation points and bridges, connected components, management-service risk correlation, and historical path/risk comparison. Management ports are treated as investigation leads, not proof of vulnerability. Observed and inferred paths remain distinct.

Generate an investigation report and standalone workbench through the Python API:

```python
from modules.topology import investigate, export_workbench

report = investigate(graph, entry_points=[entry_id], sensitive_assets=[asset_id])
export_workbench(report, "investigation.html")
```

See [Phase F documentation](docs/network-investigation-phase-f.md) and the dedicated [Phase F CI gate](.github/workflows/phase-f.yml).


### Phase I — Network Security Operations & Continuous Assurance

Phase I adds offline continuous-assurance APIs for comparing topology snapshots, generating security events, scoring asset posture, evaluating configurable security policies, inventorying attack surface, verifying defensive-control assertions and producing a consolidated HTML/JSON security-operations workbench. It consumes supplied evidence and does not silently run scans, background polling or live remediation. Missing observations remain unknown rather than being treated as proof of outage or successful blocking.

See [Phase I documentation](docs/network-security-operations-phase-i.md) and the [Phase I CI gate](.github/workflows/phase-i.yml). Public APIs are exported from `modules.topology`.
