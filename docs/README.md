# SpectraScan documentation

SpectraScan is a modular security assessment application for authorized network reconnaissance, service and protocol inspection, OSINT enrichment, topology analysis, evidence review, and reporting.

## What it is for

Use SpectraScan to discover assets within an approved scope, inspect services, collect supporting observations, correlate network relationships, review security leads, and preserve structured reports. It includes a local browser-based 3D workbench for exploring imported topology and investigation data.

A discovered port, banner, inferred relationship, CVE correlation, or suspected exposure is not by itself proof of a vulnerability or public reachability. Preserve evidence provenance and verify important conclusions independently.

## Installation

Requirements: Python 3.10+, Git, and a supported Linux, Windows, or macOS environment. Some raw-packet operations need elevated privileges or platform-specific support. Optional providers and tools may require separate installation or API credentials.

```bash
git clone https://github.com/ItsWanheda/SpectraScan.git
cd SpectraScan
python -m venv .venv
```

Activate the environment:

- Linux/macOS: `source .venv/bin/activate`
- Windows PowerShell: `.\.venv\Scripts\Activate.ps1`

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For a locked development environment, install `uv` and run `uv sync --locked --group dev`.

## Usage

Start the interactive terminal:

```bash
python SpectraScan.py
```

Show concise command help:

```bash
python SpectraScan.py --help
python SpectraScan.py -help
```

Show expanded descriptions, defaults, usage scope, and operational guidance for every root CLI option:

```bash
python SpectraScan.py -Doc
```

Example authorized TCP scan:

```bash
python SpectraScan.py -t 192.0.2.10 -p 22,80,443 --profile standard -o report.json
```

Example bounded host discovery:

```bash
python SpectraScan.py -t 192.0.2.0/24 --ping-sweep --max-targets 256 -o discovery.json
```

Generate a local 3D workbench from supported topology/report inputs:

```bash
python SpectraScan.py topology 3d --help
```

Topology subcommands have their own help pages. Use `python SpectraScan.py topology --help` to list them.

## Guides

- [Scan engine and execution controls](scan-engine.md)
- [Reporting and report formats](reporting.md)
- [Network topology data model](network-topology-data-model.md)
- [Network discovery](network-discovery.md)
- [Network intelligence](network-intelligence.md)
- [Topology visualization](topology-visualization.md)
- [Historical topology comparison](topology-history.md)
- [Attack-surface investigation](attack-surface-investigation.md)
- [Threat intelligence](threat-intelligence.md)
- [Defensive response planning](defensive-response-planning.md)
- [Security operations](security-operations.md)
- [Active network validation](active-network-validation.md)
- [Security policy](../SECURITY.md)
- [Change history](../CHANGELOG.md)

## Authorization and responsible use

Only assess systems you own or have explicit permission to assess. Define approved targets, exclusions, rate limits, test windows, and rules of engagement before active checks. Credential validation and active network validation are intrusive and require explicit authorization. Never treat inferred data or automated correlation as a confirmed security finding.

## License

SpectraScan is distributed under the MIT License. See the repository's [LICENSE](../LICENSE) file for the complete, unchanged license text.
