<div align="center">

<img src="assets/spectrascan-wordmark.svg" alt="SpectraScan" width="520">

### 🟢 RECONNAISSANCE · NETWORK INTELLIGENCE · SECURITY INVESTIGATION

<p>
  <img src="https://img.shields.io/badge/Version-3.0.0-brightgreen?style=for-the-badge&logo=hackthebox&logoColor=00FF9C&labelColor=101820" alt="SpectraScan 3.0.0 stable">
  <img src="https://img.shields.io/badge/OPERATOR-TOOLKIT-00FF9C?style=for-the-badge&logo=gnubash&logoColor=00FF9C&labelColor=101820" alt="Operator toolkit">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/Go-Platform%20Tools-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go platform tools">
  <img src="https://img.shields.io/badge/License-MIT-16A34A?style=for-the-badge" alt="MIT License">
</p>

**A modular security assessment platform for discovering assets, understanding services, investigating network relationships, and producing evidence-backed results.**

<p>
  <a href="#-what-is-spectrascan">Overview</a> ·
  <a href="#-feature-map">Features</a> ·
  <a href="#-installation--first-run">Install</a> ·
  <a href="#-command-line-handbook">CLI</a> ·
  <a href="#-topology--3d-workbench">3D Workbench</a> ·
  <a href="#-project-layout">Project Layout</a>
</p>

<p>
  <a href="https://github.com/ItsWanheda/SpectraScan/releases">📦 Releases</a> ·
  <a href="docs/">📚 Documentation</a> ·
  <a href="CHANGELOG.md">📝 Changelog</a> ·
  <a href="SECURITY.md">🔐 Security Policy</a>
</p>

</div>

---

| Metadata | Value |
|---|---|
| 🏷️ Release version | `3.0.0` |

## 🧭 Contents

| | Section | | Section |
|:--|:--|:--|:--|
| 🎯 | [What is SpectraScan?](#-what-is-spectrascan) | 🧰 | [Installation & first run](#-installation--first-run) |
| 🧩 | [Feature map](#-feature-map) | ⌨️ | [Command-line handbook](#-command-line-handbook) |
| 🗺️ | [Topology & 3D workbench](#-topology--3d-workbench) | 📁 | [Project layout](#-project-layout) |
| 📑 | [Reports & evidence](#-reports--evidence) | ⚙️ | [Configuration](#-configuration) |
| 🧪 | [Development & testing](#-development--testing) | 🛡️ | [Security & responsible use](#-security--responsible-use) |

## 🎯 What is SpectraScan?

SpectraScan combines network reconnaissance, protocol enumeration, OSINT utilities, web inspection, topology analysis, and investigation workflows in one Python application.

It helps operators move from **discovery → inspection → correlation → investigation → reporting**. Results are collected in structured form so that observations can be reviewed, compared, and used as evidence in later investigation steps.

### 🔍 Operating principles

| Principle | How it is applied |
|---|---|
| 🧾 Evidence first | Findings retain supporting observations and provenance. A port or banner alone is not treated as proof of a vulnerability. |
| 🎛️ Bounded execution | Supported scans expose timeouts, concurrency, target limits, cancellation, and request-rate controls. |
| 🧠 Investigation context | Assets, services, relationships, history, and findings can be explored together. |
| 🧱 Modular architecture | Scanning, protocol, OSINT, topology, and reporting capabilities are organized into focused modules. |
| 🖥️ Local-first workbench | The generated 3D investigation view can be opened locally in a modern browser. |

> [!IMPORTANT]
> 🔐 **Authorization is required.** Use SpectraScan only against systems you own or have explicit permission to assess. Define the approved scope, exclusions, and rules of engagement before running active checks.

## 🧩 Feature map

SpectraScan's capabilities are grouped by the type of assessment work they support.

### 🌐 1. Network reconnaissance

Discover hosts and identify exposed network services.

| Capability | What it does |
|---|---|
| 🔌 TCP scanning | Checks selected TCP ports using connection-based probes. |
| 🛰️ SYN scanning | Performs half-open SYN checks where raw-packet privileges and platform support are available. |
| 📡 UDP scanning | Probes UDP services; silent responses are treated cautiously as `open|filtered`. |
| 🧭 Host discovery | Uses supported ping-sweep and ARP discovery workflows to identify active hosts. |
| 🧾 Service fingerprinting | Collects service banners and performs basic service identification. |
| 🖥️ OS fingerprinting | Attempts operating-system identification where supported. |
| 🛣️ Route inspection | Traceroute and firewall reachability checks help explain network paths and filtering. |
| 🎚️ Scan profiles | Quick, Standard, Deep, and Custom profiles provide different starting configurations. |
| ⏱️ Execution controls | Concurrency, connection timeout, global deadline, target limits, and cancellation constrain supported scans. |

### 🧬 2. Protocol & service intelligence

Collect protocol-specific details from reachable services.

- 🗂️ **File and directory services:** SMB/CIFS and NFS.
- 🪪 **Directory and identity services:** LDAP.
- 📟 **Infrastructure management:** SNMP.
- 🖥️ **Remote access:** RDP and VNC/RFB.
- ✉️ **Messaging services:** SMTP.
- 🌍 **Name services:** DNS and DNS zone inspection.
- 🗄️ **Data services:** supported database protocols, Redis, and MongoDB.
- 📞 **Communications and media:** SIP and RTSP.
- 🧪 **Module results:** structured output and error details for supported enumerators.
- 🔑 **Credential validation:** optional, bounded validation workflows where explicitly configured and authorized.

### 🕵️ 3. OSINT & domain intelligence

Collect publicly available context and enrich an assessment.

- 🌐 Domain and DNS intelligence.
- 🧭 IP address intelligence.
- 🔎 Optional Shodan enrichment.
- ✉️ Email intelligence through supported providers.
- 📱 Phone intelligence through supported providers.
- 🧷 Link discovery.
- 🖼️ Image metadata extraction.
- 🧬 DNS zone inspection where supported.
- 🧩 Optional NVD/CVE correlation for observed services.

> [!NOTE]
> 🌐 Provider-backed features may need internet access, API keys, and compliance with third-party quotas and terms. An enrichment result is context for investigation, not independent proof that a system is vulnerable.

### 🕸️ 4. Web & TLS inspection

Inspect web-facing services using bounded requests.

- 🌍 HTTP response and header inspection.
- 🧰 HTTP method inspection.
- 🔒 TLS certificate and protocol checks.
- 📂 Wordlist-based web path enumeration.
- 🧭 Optional recursive path discovery.
- 🚦 Request-rate, recursion-depth, and maximum-path controls.
- 🧾 Structured results and enumeration error reporting.

### 🗺️ 5. Network topology & security intelligence

Transform collected data into a model that can be explored and compared.

- 🧱 Normalized asset and service inventory.
- 🧩 Canonical topology data and validation.
- 🖥️ Device and service intelligence.
- 🔗 Observed and inferred network relationships.
- 🕸️ Security relationship graph.
- 🎯 Attack-surface analysis.
- 🧭 Attack-path visualization.
- 🧱 Segmentation and network-path analysis.
- 🕰️ Historical snapshots and topology comparisons.
- 🚩 Threat-indicator correlation and anomaly signals.
- 🛡️ Security posture and defensive-control context.

### 🧊 6. Interactive 3D investigation workbench

Explore topology and investigation data in a local browser-based interface.

- 🎮 Three.js/WebGL scene, camera, lighting, and rendering lifecycle.
- 🖥️ Device-aware 3D representations.
- 🕸️ Relationship and graph visualization.
- 🔎 Searchable asset inventory and inspection panels.
- 🧭 Camera navigation and interaction controls.
- 🧩 Investigation layouts, saved views, and filters.
- 🕰️ Historical and attack-path context when supplied by imported data.
- 🧾 Evidence inspection and findings review.
- 🖼️ Export support for supported visualization views.

> [!TIP]
> 🧊 The 3D workbench visualizes imported data. Opening its generated HTML file does not launch a scan or connect to the assessed network.

### 🧾 7. Evidence, investigations & reporting

Keep assessment results reviewable and reproducible.

- 📑 Structured scan reports and findings.
- 🔗 Evidence references, confidence, and provenance.
- 🗃️ Case-oriented investigation workspace.
- 🕰️ Historical investigation context.
- 🧠 Evidence-grounded assistance with explicit uncertainty.
- 🛠️ Human-reviewed remediation proposals and audit records.
- 📦 JSON, HTML, Markdown, and CSV reporting where supported.
- 🔏 Release archives and SHA-256 checksum artifacts.

## 🧰 Installation & first run

### 📋 Requirements

| Requirement | Details |
|---|---|
| 🐍 Python | **3.10 or newer** |
| 📥 Git | Required to clone the repository |
| 💻 Operating system | Linux, Windows, and macOS; low-level features may be platform-dependent |
| 🔐 Elevated privileges | Needed for selected raw-packet operations, such as some SYN/ARP workflows |
| 🧩 Optional tools | Nmap, Npcap on Windows, ExifTool, Exiv2, and Tor depending on the feature |

### 1️⃣ Clone the repository

```bash
git clone https://github.com/ItsWanheda/SpectraScan.git
cd SpectraScan
```

### 2️⃣ Create and activate a virtual environment

**🐧 Linux / 🍎 macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**🪟 Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run pip through the environment's Python executable:

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
```

### 3️⃣ Install dependencies

**Using pip**

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**Using uv**

```bash
uv sync --locked --group dev
```

### 4️⃣ Launch the application

Start the interactive terminal interface:

```bash
python SpectraScan.py
```

Display concise or expanded command-line help:

```bash
python SpectraScan.py --help
```

> [!TIP]
> 🧪 Start with a local lab host or a small authorized target. Confirm the selected network interface, permissions, and provider credentials before expanding the scope.

## ⌨️ Command-line handbook

SpectraScan supports an interactive terminal menu and one-shot CLI commands. The examples below illustrate common workflows. Use `python SpectraScan.py --help` for concise descriptions, `python SpectraScan.py -Doc` for the expanded purpose/scope/defaults guide, and the relevant subcommand help for topology commands.

### 🆘 Help & discovery

```bash
python SpectraScan.py --help
python SpectraScan.py topology --help
python SpectraScan.py topology 3d --help
python SpectraScan.py topology validate --help
```

### 🔌 Port scanning

**Scan selected ports**

```bash
python SpectraScan.py -t 192.168.1.10 -p 22,80,443
```

**Scan a port range**

```bash
python SpectraScan.py -t 192.168.1.10 -p 1-1000
```

**Choose a scan profile**

```bash
python SpectraScan.py -t 192.168.1.10 --profile quick
python SpectraScan.py -t 192.168.1.10 --profile standard
python SpectraScan.py -t 192.168.1.10 --profile deep
```

**Choose a scan type**

```bash
python SpectraScan.py -t 192.168.1.10 --scan-type tcp
python SpectraScan.py -t 192.168.1.10 --scan-type syn
python SpectraScan.py -t 192.168.1.10 --scan-type udp
```

**Set execution boundaries**

```bash
python SpectraScan.py -t 192.168.1.10 \
  --profile standard \
  --scan-timeout 120 \
  --max-targets 64
```

> [!WARNING]
> 🛰️ SYN scanning needs the relevant raw-packet privileges and platform support. UDP silence may be reported as `open|filtered`; it is not proof that a port is open.

### 🧭 Network discovery

Discover hosts on an explicitly authorized IPv4 subnet:

```bash
python SpectraScan.py -t 192.168.1.0/24 --ping-sweep --max-targets 1024
python SpectraScan.py -t 192.168.1.0/24 --arp-scan
```

Large network or port ranges may require explicit confirmation. Respect the configured target limits.

### 🌍 HTTP & TLS inspection

```bash
python SpectraScan.py -t https://example.com -p 443 --tls-scan
python SpectraScan.py -t http://127.0.0.1:8000 -p 8000 --http-enum
```

### 📂 Web path enumeration

Run bounded enumeration against a test service:

```bash
python SpectraScan.py -t http://127.0.0.1:8000 --web-enum \
  --wordlist ./paths.txt \
  --web-recursive-depth 1 \
  --web-request-rate 2 \
  --web-max-paths 100
```

Keep request rates and wordlists small unless the approved scope explicitly permits more traffic.

### 🕵️ OSINT commands

| Task | Command |
|---|---|
| 🌐 Domain intelligence | `python SpectraScan.py -d example.com -o domain.json` |
| 🧭 IP intelligence | `python SpectraScan.py -i 8.8.8.8 -o ip.json` |
| ✉️ Email intelligence | `python SpectraScan.py -e user@example.com -o email.json` |
| 📱 Phone intelligence | `python SpectraScan.py --phone "+12025550123" -o phone.json` |
| 🖼️ Image metadata | `python SpectraScan.py --image ./sample.jpg -o image.json` |

Some OSINT commands depend on third-party services and may require API credentials.

### 🧬 Protocol enumeration

Examples of protocol-specific workflows:

```bash
python SpectraScan.py -t 192.168.1.10 --smb -o smb.json
python SpectraScan.py -t 192.168.1.10 --ldap -o ldap.json
```

Other protocol modules are available through the interactive interface and supported CLI options. Use `--help` for exact flags and required arguments.

## 🗺️ Topology & 3D workbench

### 🔎 Inspect topology commands

```bash
python SpectraScan.py topology --help
python SpectraScan.py topology 3d --help
```

### 🧊 Generate an offline 3D workbench

Generate a workbench from topology and supported report inputs:

```bash
python SpectraScan.py topology 3d \
  --topology ./reports/topology.json \
  --reports ./reports/intelligence.json \
  --reports ./reports/threat.json \
  --reports ./reports/defense.json \
  --output ./reports/spectrascan-3d.html
```

Open the generated HTML file in a modern browser. Available panels and analysis views depend on the data imported into the workbench.

### 🛡️ Authorized active validation

Active validation must be constrained by an authorization document and a validation configuration. Review the [active validation guide](docs/active-network-validation-phase-j.md) and command help before running a job.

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

> [!CAUTION]
> 🚨 Active validation sends traffic to target systems. Run it only with explicit authorization, within the approved scope, and under the applicable rules of engagement. These features are not permission to exploit, brute-force, disrupt, or modify systems.

## 📁 Project layout

```text
SpectraScan/
├── SpectraScan.py           # 🚀 Main application and CLI entry point
├── core/                    # 🧱 Shared application foundations
├── modules/                 # 🧩 Scanner, protocol, OSINT and topology modules
│   ├── async_scanner.py     # ⚡ Asynchronous port scanning
│   ├── scan_config.py       # 🎛️ Scan configuration and execution controls
│   ├── models.py            # 🧾 Shared result and error models
│   ├── findings.py          # 🔎 Finding and observation utilities
│   ├── reporting.py         # 📑 Report preparation and output
│   ├── report_store.py      # 🗃️ Local report storage
│   ├── web_enumerator.py    # 🌍 Bounded web path enumeration
│   ├── smb_enum.py          # 🗂️ SMB enumeration
│   ├── ldap_enum.py         # 🪪 LDAP enumeration
│   ├── snmp_enum.py         # 📟 SNMP enumeration
│   ├── dns_zone.py          # 🌐 DNS zone intelligence
│   └── ...                  # ➕ Additional protocol, OSINT and topology modules
├── schemas/                 # 📐 Versioned data and report schemas
├── tests/                   # 🧪 Automated regression and integration tests
├── docs/                    # 📚 Feature guides and operational documentation
├── .github/workflows/       # 🤖 CI, security and release automation
├── CHANGELOG.md             # 📝 Release history
├── SECURITY.md              # 🔐 Vulnerability reporting and support policy
├── VERSION                  # 🏷️ Project version
├── pyproject.toml           # ⚙️ Project metadata and dependencies
├── uv.lock                  # 🔒 Locked uv dependency resolution
├── requirements.txt         # 📦 pip dependency list
└── LICENSE                  # 📜 MIT license
```

The tree highlights important entry points; the repository contains additional protocol, OSINT, topology, and reporting modules.

## 📑 Reports & evidence

SpectraScan produces structured output for machine processing and human review.

| Format | Typical use |
|---|---|
| 🧾 JSON | Scan results, topology, findings, and evidence data |
| 🌐 HTML | Browser-based report and investigation views |
| 📝 Markdown | Human-readable summaries and documentation |
| 📊 CSV | Tabular observations and findings |
| 🖼️ PNG | Export from supported visualization views |

The exact formats depend on the command and module. Keep the original structured output when exporting a report to another format.

**📂 Default report storage**

```text
~/.local/share/SpectraScan/
```

Set `SPECTRASCAN_HOME` to use a different report directory.

> [!TIP]
> 🧷 Keep raw JSON reports alongside exported HTML or CSV files. Structured source data is more useful for reproducibility, comparisons, and automated processing.

## ⚙️ Configuration

### 🎚️ Scan profiles

| Profile | Intended use |
|---|---|
| `quick` | ⚡ Fast, limited initial inspection |
| `standard` | ⚖️ Balanced routine assessment |
| `deep` | 🔬 Broader inspection with supported enrichment |
| `custom` | 🛠️ Explicitly configured scan parameters |

### ⏱️ Timing templates

| Template | Behaviour |
|---|---|
| `T0` | 🐢 Very slow |
| `T1` | 🚶 Slow |
| `T2` | 🧘 Conservative |
| `T3` | ⚖️ Balanced |
| `T4` | ⚡ Aggressive |
| `T5` | 🚀 Fastest and noisiest |

Use conservative timing and request rates on production systems. The scan-wide deadline and per-connection timeout are separate controls.

### 🔑 Environment variables

| Variable | Purpose |
|---|---|
| `SPECTRASCAN_HOME` | 📂 Report storage directory |
| `TOR_HOST` | 🧅 Tor SOCKS5 host; defaults to `127.0.0.1` |
| `TOR_PORT` | 🔌 Tor SOCKS5 port; defaults to `9050` |
| `NUMVERIFY_KEY` | 📱 NumVerify provider access |
| `SHODAN_API_KEY` / `SHODAN_KEY` | 🔎 Shodan enrichment |
| `NVD_API_KEY` | 🧬 NVD API access |
| `EMAILREP_KEY` | ✉️ emailrep.io access |
| `HTTP_PROXY` | 🌐 Outbound HTTP proxy where supported |

> [!WARNING]
> 🔒 Store credentials in environment variables or a secrets manager. Never commit API keys, tokens, or private assessment data.

## 🧪 Development & testing

### 📦 Install development dependencies

```bash
uv sync --locked --group dev
```

### 🧹 Compile Python sources

```bash
uv run python -m compileall -q SpectraScan.py modules tests
```

### 🧪 Run the test suite

```bash
uv run python -m unittest discover -s tests -p "test_*.py"
```

### 📊 Run coverage

```bash
uv run coverage run --branch --source=modules.topology,modules.models,modules.scan_config,modules.findings,modules.reporting,modules.report_store,modules.web_enumerator,modules.async_scanner,modules.vuln_scanner -m unittest discover -s tests -p "test_*.py"
uv run coverage report --fail-under=35
```

### 🔐 Run security checks

```bash
uv run bandit -r SpectraScan.py modules
uv run pip-audit
```

CI and release workflows perform additional platform, browser, and release-artifact checks. See `.github/workflows/` for the current workflow definitions.

## 🛡️ Security & responsible use

SpectraScan is a dual-use security assessment toolkit. Every operation must be lawful and authorized.

- 📝 Obtain explicit permission before scanning, enumerating, or validating a system.
- 🎯 Define approved targets, exclusions, and rules of engagement before active checks.
- 🚦 Use conservative timeouts, concurrency, request rates, and target limits.
- 🔑 Protect credentials, API keys, topology files, and generated reports.
- 🧠 Treat fingerprints, inferred relationships, and CVE correlations as investigation leads—not definitive conclusions.
- 🧾 Preserve evidence and provenance when sharing findings.
- ⛔ Do not use the toolkit for unauthorized access, disruption, or destructive activity.

For vulnerability disclosure instructions and supported release lines, see [SECURITY.md](SECURITY.md).

## 🤝 Contributing

Contributions are welcome, especially reproducible bug reports, regression tests, documentation improvements, and focused feature work.

1. 🐛 Open an issue describing the problem or proposed change.
2. 🌿 Create a focused branch.
3. 🧪 Add regression tests for behaviour changes.
4. 🔍 Run the relevant checks.
5. 📬 Submit a pull request with implementation details, validation results, and known limitations.

Do not commit credentials, private reports, or generated assessment data.

## 📜 License

SpectraScan is distributed under the [MIT License](LICENSE).

---

<div align="center">

### 🟢 SpectraScan 3.0.0

**Recon. Discover. Investigate. Understand.**

Made with ☕ by **ItsWanheda & An0nym0us**

[⬆️ Back to top](#-spectrascan)

</div>
