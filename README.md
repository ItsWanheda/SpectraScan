<div align="center">

# 🕵️ SpectraScan

### ⚡ Network Reconnaissance · Protocol Enumeration · OSINT

<p>
  <a href="https://github.com/ItsWanheda/SpectraScan/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License">
  </a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg" alt="Linux, Windows and macOS">
  <img src="https://img.shields.io/badge/Release-2.4.0-2ea44f.svg" alt="Release 2.4.0">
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
- 🔍 **Evidence-driven** — distinguish observed behavior from assumptions and heuristics.
- ⚙️ **Controlled execution** — explicit limits, timeouts, and opt-in active operations.
- 📊 **Useful output** — reusable JSON, CSV, and HTML reports.
- 💻 **Cross-platform** — Linux, Windows, and macOS support.

| Project detail | Value |
|---|---|
| 🏷️ Current version | `2.4.0` |
| 🐍 Python | `3.10+` |
| 🖥️ Entry point | `SpectraScan.py` |
| 📄 License | MIT |

## ✨ Features

### 🌐 Network scanning

- TCP connect, SYN/raw-socket, and UDP probing.
- Port ranges, lists, all-port scans, and common-port selections.
- Timing profiles from `T0` to `T5`.
- Concurrent scanning with configurable limits.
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

> A version or CPE match is a lead for investigation — not proof that a system is vulnerable.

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

- 📄 JSON
- 📑 CSV
- 🌐 HTML
- 🕒 Timestamped scan records
- 🗃️ Report listing and inspection through the CLI
- ⚙️ Configurable report storage directory

Default report location:

```text
~/.local/share/SpectraScan/
```

Set `SPECTRASCAN_HOME` to use a different directory.

## 🆕 What's new in 2.4.0?

This release focuses on reliability, protocol correctness, and feature integration.

- 🛠️ **Protocol reliability:** fixes and hardening across VNC/RFB, SIP, LDAP, DNS zone transfers, SMB negotiation, and MSSQL TDS PRELOGIN parsing.
- 🧱 **Network handling:** bounded reads, response validation, timeouts, and more consistent error handling.
- 🔐 **HTTP and TLS:** optional HTTP method/header inspection and TLS certificate analysis.
- 🕸️ **Web discovery:** configurable recursive enumeration with depth, request-rate, worker, and path limits.
- 📡 **Network discovery:** ping sweep, ARP scan, traceroute, and firewall-check operations.
- ⚡ **Async scanning:** an additive asyncio-based TCP scanner alongside the existing scanner.
- 🧅 **Dark-web recon:** a dedicated passive module with Tor connectivity checks and public-data utilities.
- 🧪 **Regression coverage:** automated tests and a GitHub Actions matrix for Python 3.10–3.12 on Linux, Windows, and macOS.

See [CHANGELOG.md](CHANGELOG.md) for release details.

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

### 📊 Save a JSON report

```bash
python SpectraScan.py -t 192.168.1.1 -p 22,80,443 -o scan.json -f json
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
# List saved reports
python SpectraScan.py -r

# Export HTML
python SpectraScan.py -t example.com -o report.html -f html

# Export JSON
python SpectraScan.py -t example.com -o report.json -f json
```

## ⚙️ Configuration

### ⏱️ Timing profiles

| Profile | Description |
|---|---|
| `T0` | Very slow |
| `T1` | Slow |
| `T2` | Conservative |
| `T3` | Balanced default |
| `T4` | Aggressive |
| `T5` | Fastest / noisiest |

Faster profiles can increase network load and the chance of triggering monitoring systems.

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
│   └── ...
├── tests/
├── .github/
│   └── workflows/
├── CHANGELOG.md
├── LICENSE
├── README.md
├── SECURITY.md
├── VERSION
└── requirements.txt
```

## 🧪 Testing

Run the regression suite from the repository root:

```bash
python -m compileall -q SpectraScan.py modules tests
python -m unittest discover -s tests -p "test_*.py"
```

The CI workflow tests Python 3.10, 3.11, and 3.12 on Ubuntu, Windows, and macOS. Linux CI additionally runs Bandit and a dependency audit.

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
