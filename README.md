<div align="center">

# 🕵️ SpectraScan

### ⚡ Network Reconnaissance · Protocol Enumeration · OSINT

<p>
  <a href="https://github.com/ItsWanheda/SpectraScan/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License">
  </a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg" alt="Linux, Windows and macOS">
  <img src="https://img.shields.io/badge/Release-2.5.0-2ea44f.svg" alt="Release 2.5.0">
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
| 🏷️ Current version | `2.5.0` |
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

## 🆕 What's new in 2.5.0?

This release continues the 2.4.0 line with scan-engine reliability, evidence-driven results, and report intelligence.

- ⏱️ **Global scan deadlines:** one scan-wide time budget is shared across legacy port scanning, web enumeration, and NVD correlation.
- 🛑 **Cooperative cancellation:** queued work stops when a scan is cancelled or times out; completed results remain labelled as partial.
- 🧵 **Bounded execution:** fixed worker pools, bounded queues, and per-worker HTTP sessions prevent unbounded task and connection growth.
- 🧾 **Structured results:** unique scan IDs, status values, normalized errors, evidence, confidence, and remediation metadata.
- 🔍 **Lower false-positive risk:** port-number-only vulnerability heuristics are disabled; service reachability is recorded as an observation.
- 🎛️ **Scan profiles:** `quick`, `standard`, `deep`, and `custom`, with effective configuration in reports.
- 📊 **Professional reports:** JSON schema `1.0.0`, HTML, Markdown, and CSV with executive summaries and service inventory.
- 🧭 **Network intelligence:** IPv4/IPv6 inventory, OS-fingerprint confidence, DNS relationships, and service-graph data.
- 🔁 **Scan comparisons:** compare service and DNS relationship changes against an earlier JSON report.
- 🧪 **Quality gates:** expanded protocol regressions, deterministic malformed-input fuzz cases, coverage reporting, and the 9-job cross-platform CI matrix.

The SSH/FTP credential-validation module is intentionally unchanged in this release.

See [CHANGELOG.md](CHANGELOG.md) for release details.

## 🧭 2.6.0 development

**SpectraScan 2.6.0 — Bug Bounty Workbench (Unreleased)**

This is the continuation of the 2.4.0 development line. Implementation is in progress on the dedicated feature branch; individual capabilities are considered complete only when their regression tests and release gates pass. The canonical version remains `2.5.0` until the 2.6.0 release is ready.

### Highest-priority improvements

| Priority | Area | Requirement |
|---|---|---|
| Critical | Scan engine | Global scan deadline, cooperative cancellation, and predictable handling of timed-out work |
| Critical | Reliability | Consistent error handling, structured results, explicit scan status, and partial-result reporting |
| Critical | Performance | Bounded concurrency, connection pooling, and resource limits |
| High | Protocol reliability | Regression tests for protocol parsers, malformed responses, interrupted operations, and failure paths |
| High | Reporting | Consistent JSON, HTML, Markdown, and CSV reports |
| High | Validation | Strict target, input, and output-path validation |
| High | Configuration | Centralized configuration and consistent CLI validation |
| Medium | User experience | Progress indicators, useful scan summaries, and clearer actionable errors |

### Findings and vulnerability intelligence

- Keep service observations separate from vulnerability findings; an open port or detected service is not itself a vulnerability.
- Use evidence-backed findings with stable identifiers, affected service/target, evidence, confidence, remediation guidance, and deduplication.
- Support the confidence classifications **Confirmed**, **Likely**, and **Informational**.
- Require explicit verification evidence for **Confirmed** findings. Treat version/CPE/CVE correlations as leads unless sufficient evidence supports a stronger conclusion.
- Avoid unsupported vulnerability claims and preserve uncertainty in reports.

### Scan profiles

Provide named **Quick**, **Standard**, **Deep**, and **Custom** profiles. Profiles must use validated settings, expose their effective configuration, and respect target scope, concurrency, timeout, and resource limits.

### Network inventory and change intelligence

- Build host and service inventory from observed scan results.
- Include IPv4/IPv6 awareness and DNS relationships.
- Include conservative OS-identification hints with confidence and limitations.
- Represent observed topology relationships without implying an authoritative routed-network map.
- Compare compatible historical reports to identify host, service, and DNS relationship changes; absence from a later scan must not automatically be interpreted as proof that a service was closed.

### Architecture and quality

- Keep a layered architecture with shared configuration, result, finding, and reporting models.
- Add meaningful automated coverage and fuzz testing for parsers, validators, and malformed protocol inputs.
- Produce a real, resolver-generated dependency lockfile and verify it across supported platforms; do not invent pinned transitive versions.
- Add release automation and a versioned report schema with compatibility rules.
- Test clean installation and execution on supported operating systems and Python versions.

### Release and safety requirements

- Keep `modules/brute_forcer.py` unchanged throughout this work.
- Preserve backward compatibility where practical and document any intentional behavior changes.
- Run the full regression suite, coverage and fuzz checks, dependency/security audits, and supported cross-platform CI before release.
- Keep this work isolated to `feat/bug-bounty-workbench-2.6.0`; do not commit these changes to `main`.
- Update the canonical version and publish a 2.6.0 tag/release only after implementation, review, and validation are complete.

**Status:** No 2.6.0 release artifact is published. Until the implementation and release gates are complete, use the currently published version and do not treat this roadmap as available functionality.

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

## 🧪 Testing

Install the resolver-locked development environment and run the regression suite from the repository root:

```bash
uv sync --locked --group dev
uv run python -m compileall -q SpectraScan.py modules tests
uv run python -m unittest discover -s tests -p "test_*.py"
uv run coverage run --branch --source=modules.models,modules.scan_config,modules.findings,modules.reporting,modules.report_store,modules.web_enumerator,modules.async_scanner,modules.vuln_scanner -m unittest discover -s tests -p "test_*.py"
uv run coverage report --fail-under=35
```

The resolver-generated `uv.lock` pins the complete dependency graph for reproducible clean installs. `requirements.txt` remains available for direct pip-based runtime installation. CI tests Python 3.10, 3.11, and 3.12 on Ubuntu, Windows, and macOS. It also checks a minimum coverage threshold. Linux CI additionally runs Bandit and a dependency audit. Deterministic malformed-protocol and validator fuzz regressions are included in unittest discovery.

Automated tests do not replace integration testing. Validate protocol behavior against services in a controlled environment before relying on results in production assessments.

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
