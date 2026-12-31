<div align="center">

# 🕵️ SpectraScan

### Network Reconnaissance · Network Intelligence · Security Investigation

<p>
  <img src="https://img.shields.io/badge/Version-3.0.0-2563EB?style=for-the-badge" alt="Version 3.0.0">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/Go-Platform%20Tools-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go platform tools">
  <img src="https://img.shields.io/badge/License-MIT-16A34A?style=for-the-badge" alt="MIT License">
</p>

**An evidence-driven security assessment toolkit that combines network discovery, protocol intelligence, topology analysis, 3D investigation, historical context, and authorized validation.**

[✨ Capabilities](#-capabilities) · [🚀 Quick start](#-quick-start) · [📦 Installation](#-installation) · [🧭 Network intelligence](#-network-intelligence-in-v30) · [🛡️ Responsible use](#️-security--responsible-use)

<br>

[Releases](https://github.com/ItsWanheda/SpectraScan/releases) ·
[Documentation](docs/) ·
[Changelog](CHANGELOG.md) ·
[Security policy](SECURITY.md)

</div>

---

## 📌 Overview

SpectraScan is a modular Python toolkit for reconnaissance and authorized security assessments. It brings the original scanner, protocol-enumeration modules, OSINT utilities, web inspection, and structured reporting together with a network-intelligence platform.

Version **3.0.0** introduces a unified topology and evidence foundation. Discovery data, service observations, relationships, findings, historical snapshots, and investigation results can be examined through a shared workflow and an offline interactive 3D workbench.

The project is designed around three principles:

- **Evidence before conclusions:** observed facts, inferred relationships, heuristics, and suspected issues remain distinguishable.
- **Controlled operations:** explicit authorization, bounded execution, timeouts, cancellation, and resource limits.
- **Reviewable results:** structured reports, provenance, historical comparisons, and human-readable investigation views.

> [!IMPORTANT]
> SpectraScan is intended for systems and networks you own or are explicitly authorized to assess. A scan result is evidence for review—not, by itself, proof that a system is vulnerable or compromised.

## ✨ Capabilities

<table>
<tr>
<td width="50%" valign="top">

### 🌐 Network reconnaissance
- TCP connect, SYN/raw-socket, and UDP probing
- Port ranges, lists, and common-port selections
- IPv4 and IPv6 discovery context
- Host and service inventory
- Bounded concurrency and scan deadlines
- Cooperative cancellation and partial results
- Quick, Standard, Deep, and Custom profiles

</td>
<td width="50%" valign="top">

### 🔬 Protocol intelligence
- SMB/CIFS and SNMP
- LDAP/LDAPS and RDP
- SMTP, DNS, and NFS
- VNC/RFB, Redis, and MongoDB
- SIP and RTSP
- MySQL, PostgreSQL, and MSSQL
- Structured protocol outcomes and errors

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🕵️ OSINT and web inspection
- Domain, DNS, IP, and ASN lookups
- Supported email and phone intelligence providers
- Image metadata and link discovery
- HTTP method and header inspection
- Bounded recursive web enumeration
- TLS certificate and protocol inspection
- Optional NVD/CVE correlation

</td>
<td width="50%" valign="top">

### 🧭 Network intelligence
- Canonical topology and asset identities
- Device and service intelligence
- Observed and inferred relationships
- Historical topology snapshots and diffs
- Attack-path and segmentation analysis
- Security posture and control verification
- Interactive offline 3D investigation

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🧪 Authorized validation
- Scope-bound TCP reachability checks
- Bounded service fingerprint validation
- TLS protocol and certificate checks
- Segmentation-path tests
- Firewall expectation correlation
- Time, target, rate, and concurrency limits
- Audit-friendly validation reports

</td>
<td width="50%" valign="top">

### 📊 Investigation and reporting
- Evidence-linked findings and provenance
- JSON, HTML, Markdown, and CSV reports
- Searchable topology inventory
- Case workspace and investigation history
- Human-reviewed remediation proposals
- Exportable offline workbench
- Release archives and SHA-256 checksums

</td>
</tr>
</table>

## 🧭 Network intelligence in V3.0

V3.0 builds on the existing SpectraScan application rather than replacing its established scanner and protocol modules. Its network-intelligence work is organized into the following layers.

| Layer | Focus | What it contributes |
|---|---|---|
| **Phase A** | Topology foundation | Versioned topology models, stable identifiers, validation, and evidence provenance. |
| **Phase B** | Network discovery | Bounded IPv4/IPv6 discovery, subnet and gateway context, host inventory, and graph conversion. |
| **Phase C** | Network intelligence | Device fingerprints, service inventory, observed relationships, findings, and evidence-aware enrichment. |
| **Phase D** | 3D visualization | Offline interactive network workbench, searchable inventory, evidence inspection, camera controls, and exports. |
| **Phase E** | Historical intelligence | Topology snapshots, historical comparisons, graph changes, and path analysis. |
| **Phase F** | Investigation analysis | Attack-path ranking, segmentation analysis, graph centrality, bridges, articulation points, and risk context. |
| **Phase G** | Threat intelligence | Behavioural anomaly signals and threat-indicator correlation with conservative evidence labels. |
| **Phase H** | Defensive planning | Firewall analysis, containment planning, dependency-aware response proposals, and remediation tracking. |
| **Phase I** | Security assurance | Asset posture, policy evaluation, attack-surface inventory, security events, and defensive-control verification. |
| **Phase J** | Active validation | Explicitly authorized TCP/TLS and segmentation checks under bounded scope and execution limits. |

### Investigation workbench milestones

The K18–K37 work added the visualization and investigation capabilities around the Phase A–J foundation:

- **K18–K21 — 3D engine and interaction:** Three.js/WebGL rendering foundation, device-aware 3D representations, relationship visualization, and advanced camera interaction.
- **K22–K25 — Workspace and intelligence views:** layout management, asset inspection, intelligence dashboards, and attack-surface exploration.
- **K26–K29 — Graph and temporal analysis:** attack-path visualization, historical timeline, network digital-twin concepts, and security relationship graph.
- **K30–K31 — Investigation experience:** case-oriented investigation workspace and evidence-grounded assistance that references collected data, preserves provenance, and communicates uncertainty.
- **K32 — Remediation planning:** evidence-linked proposals, human approval, impact references, and audit history. Proposals are planning artifacts; they do not silently change network controls.
- **K33 — Collaboration records:** case comments, role labels, local audit history, portable room packages, and same-browser presence. This offline viewer does not provide authenticated remote collaboration or cross-device synchronization.
- **K34 — Workspace usability:** saved views, filters, display preferences, keyboard workflows, and accessibility controls.
- **K35 — Scale and performance:** paged inventory, cached grouping, optional worker sorting, and bounded performance telemetry.
- **K36 — Security and regression gates:** cross-platform regression, browser, authorization, and dependency/security checks.
- **K37 — Release readiness:** release validation, source archive generation, Go platform packages, and SHA-256 checksum artifacts.

> [!NOTE]
> The 3D workbench is an investigation and visualization surface. Imported topology and reports are analyzed locally; opening the generated HTML does not initiate a scan or contact the assessed network.

## 🚀 Quick start

### 1. Clone the repository

```bash
git clone https://github.com/ItsWanheda/SpectraScan.git
cd SpectraScan
```

### 2. Create and activate a virtual environment

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

For a reproducible development install:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If you use the project's uv-based development workflow:

```bash
uv sync --locked --group dev
```

### 4. Verify the installation

```bash
python SpectraScan.py --help
```

> [!TIP]
> Start with a local lab or a small authorized target set. Confirm that the selected interface, privileges, and optional external providers are available before running broader discovery.

## 🧰 Requirements and optional tools

| Requirement / tool | Purpose |
|---|---|
| Python **3.10+** | Runtime |
| Administrator/root privileges | Required only for operations that need raw sockets, such as some SYN scans |
| Tor + an existing SOCKS proxy | Optional onion-service connectivity features |
| ExifTool / Exiv2 | Optional additional image metadata extraction |
| Nmap | Optional service/version enrichment where supported |
| Npcap (Windows) | Optional raw-packet capabilities on Windows |

External intelligence providers may require API credentials and may apply their own rate limits, quotas, or availability restrictions.

## ⚡ Common workflows

### Start the interactive CLI

```bash
python SpectraScan.py
```

### Run a bounded TCP scan

```bash
python SpectraScan.py -t 192.168.1.10 -p 22,80,443 --profile standard
```

### Use a scan profile

```bash
python SpectraScan.py -t 192.168.1.10 --profile quick --scan-timeout 45
python SpectraScan.py -t 192.168.1.10 --profile standard
python SpectraScan.py -t 192.168.1.10 --profile deep
```

- **quick** — common ports and a shorter deadline.
- **standard** — balanced defaults for routine inspection.
- **deep** — broader TCP inspection with supported HTTP/TLS and bounded NVD correlation.
- **custom** — configure individual scan options explicitly.

### Discover hosts on an authorized subnet

```bash
python SpectraScan.py -t 192.168.1.0/24 --ping-sweep --max-targets 1024
python SpectraScan.py -t 192.168.1.0/24 --arp-scan
```

CIDR discovery is bounded by `--max-targets`. Larger scopes require the applicable explicit confirmation.

### Inspect HTTP and TLS

```bash
python SpectraScan.py -t https://example.com -p 443 --tls-scan
python SpectraScan.py -t http://127.0.0.1:8000 -p 8000 --http-enum
```

### Run bounded web discovery

```bash
python SpectraScan.py -t http://127.0.0.1:8000 --web-enum \
  --wordlist ./paths.txt \
  --web-recursive-depth 1 \
  --web-request-rate 2 \
  --web-max-paths 100
```

Use conservative request rates and a small wordlist when testing against a local service.

### Run OSINT lookups

```bash
# Domain intelligence
python SpectraScan.py -d example.com -o domain.json

# IP intelligence
python SpectraScan.py -i 8.8.8.8 -o ip.json

# Email intelligence
python SpectraScan.py -e user@example.com -o email.json

# Image metadata
python SpectraScan.py --image ./sample.jpg -o image.json
```

Some OSINT features require provider credentials configured in the environment.

### Enumerate a protocol

```bash
python SpectraScan.py -t 192.168.1.10 --smb -o smb.json
python SpectraScan.py -t 192.168.1.10 --ldap -o ldap.json
```

Other protocol modules are available through the interactive menu and supported one-shot CLI options. Run `--help` for the exact options available in your checkout.

## 🧩 Topology and 3D investigation

The topology command family works with structured topology data and supported phase reports.

### Inspect topology commands

```bash
python SpectraScan.py topology --help
python SpectraScan.py topology 3d --help
```

### Generate an offline 3D workbench

```bash
python SpectraScan.py topology 3d \
  --topology ./reports/topology.json \
  --reports ./reports/intelligence.json \
  --reports ./reports/threat.json \
  --reports ./reports/defense.json \
  --output ./reports/spectrascan-3d.html
```

Open the generated HTML file in a modern browser. Depending on the imported data, the workbench provides network inventory, relationship views, evidence inspection, findings, overview panels, camera interaction, and export tools.

See the [Phase D visualization guide](docs/network-visualization-phase-d.md) and the [Phase J validation guide](docs/active-network-validation-phase-j.md) for detailed workflows and constraints.

### Run authorized active validation

Phase J active checks require an authorization JSON file defining the permitted targets and/or CIDR scope. The validation engine applies target, port, concurrency, rate, and timeout limits.

```bash
python SpectraScan.py topology validate \
  --authorization ./authorization.json \
  --config ./validation-job.json \
  --timeout 2 \
  --scan-timeout 300 \
  --concurrency 8 \
  --rate 4 \
  --output ./reports/active-validation.json \
  --format json
```

> [!WARNING]
> Active validation sends traffic to target systems. Only run it with explicit authorization, within the exact approved scope, and in accordance with the applicable rules of engagement. It does not provide permission to exploit, brute-force, or alter target systems.

## 📊 Reports and evidence

SpectraScan supports structured outputs for review and downstream workflows:

| Format | Typical use |
|---|---|
| **JSON** | Machine-readable scan data, topology, and findings |
| **HTML** | Browser-based report and investigation review |
| **Markdown** | Documentation and human-readable summaries |
| **CSV** | Tabular service observations and findings |
| **PNG** | Image export from supported visualization views |

Reports can include scan identifiers, timestamps, duration, completion status, structured errors, service observations, findings, evidence, confidence, and remediation context.

The versioned JSON report format is `spectrascan-report` schema `1.0.0`. Treat the schema as a compatibility contract; consult the schema and changelog when integrating reports into external systems.

Default report storage:

```text
~/.local/share/SpectraScan/
```

Set `SPECTRASCAN_HOME` to select a different report directory.

> [!TIP]
> Preserve the original JSON evidence alongside exported HTML or CSV views. A rendered report is useful for review, while structured source data supports reproducibility and later comparisons.

## ⚙️ Configuration

### Timing profiles

| Profile | Description |
|---|---|
| `T0` | Very slow |
| `T1` | Slow |
| `T2` | Conservative |
| `T3` | Balanced default |
| `T4` | Aggressive |
| `T5` | Fastest / noisiest |

Named profiles (`quick`, `standard`, `deep`, and `custom`) provide higher-level scan configurations. The global `--scan-timeout` accepts 1–3600 seconds. Per-connection timeouts and the scan-wide deadline are separate controls.

### Environment variables

| Variable | Purpose |
|---|---|
| `SPECTRASCAN_HOME` | Report storage directory |
| `TOR_HOST` | Tor SOCKS5 host; defaults to `127.0.0.1` |
| `TOR_PORT` | Tor SOCKS5 port; defaults to `9050` |
| `NUMVERIFY_KEY` | NumVerify provider access |
| `SHODAN_API_KEY` / `SHODAN_KEY` | Shodan enrichment |
| `NVD_API_KEY` | NVD API access |
| `EMAILREP_KEY` | emailrep.io access |
| `HTTP_PROXY` | Outbound HTTP proxy where supported |

🔐 Keep API keys and other secrets in environment variables or a secrets manager. Never commit credentials, tokens, or private assessment data.

## 🧪 Development and testing

Install the locked development environment and run the core regression checks from the repository root:

```bash
uv sync --locked --group dev
uv run python -m compileall -q SpectraScan.py modules tests
uv run python -m unittest discover -s tests -p "test_*.py"
uv run coverage run --branch --source=modules.topology,modules.models,modules.scan_config,modules.findings,modules.reporting,modules.report_store,modules.web_enumerator,modules.async_scanner,modules.vuln_scanner -m unittest discover -s tests -p "test_*.py"
uv run coverage report --fail-under=35
```

The V3 release workflow also performs release-readiness checks, security/dependency auditing, browser regression checks, and Go platform builds. Review the workflow files for the exact current matrix and release gates.

Automated tests cannot prove that every protocol behaves identically against every real-world service. Validate integrations in a controlled lab before relying on them in production assessments.

## 🗂️ Project layout

```text
SpectraScan/
├── SpectraScan.py
├── core/                  # Shared application foundations
├── modules/               # Scanner, protocol, OSINT and topology modules
├── tests/                 # Regression and integration tests
├── schemas/               # Versioned report and topology schemas
├── docs/                  # Phase and feature documentation
├── .github/workflows/     # CI and release automation
├── CHANGELOG.md
├── SECURITY.md
├── VERSION
├── pyproject.toml
├── uv.lock
└── requirements.txt
```

## 🛡️ Security & responsible use

SpectraScan is a dual-use security assessment tool. You are responsible for ensuring that every operation is lawful and authorized.

- ✅ Obtain explicit permission before scanning, enumerating, or validating a system.
- 🎯 Define permitted targets, exclusions, and rules of engagement before active checks.
- 🐢 Use conservative timeouts, concurrency, request rates, and attempt limits.
- 🔐 Protect credentials, API keys, topology files, and generated reports.
- 🧭 Treat OS fingerprints, inferred relationships, and CVE correlations as leads—not definitive conclusions.
- 🧾 Keep evidence and provenance intact when sharing findings.
- 🚫 Do not use the tool for unauthorized access, disruption, or destructive activity.

For vulnerability disclosure instructions and supported release lines, read [SECURITY.md](SECURITY.md).

## 🤝 Contributing

Contributions are welcome, particularly reproducible bug reports, regression tests, documentation improvements, and focused feature work.

1. Open an issue describing the problem or proposed change.
2. Create a focused branch.
3. Add regression tests for behavior changes.
4. Run the relevant test commands.
5. Submit a pull request with implementation details, validation results, and known limitations.

Keep changes scoped and avoid committing secrets, private reports, or generated assessment data.

## 📜 License

SpectraScan is distributed under the [MIT License](LICENSE).

---

<div align="center">

**SpectraScan 3.0.0**

*Recon. Discover. Investigate. Understand.*

Made with ☕ by **ItsWanheda & An0nym0us**

[⬆ Back to top](#-spectrascan)

</div>
