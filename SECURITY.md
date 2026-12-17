# Security Policy

SpectraScan is a network reconnaissance and security-assessment toolkit. Its active probes can affect systems, generate alerts, or expose sensitive asset information. Use it only within an explicitly authorized scope.

## Supported SpectraScan versions

SpectraScan follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Security fixes are prioritized for the latest stable version published on the GitHub Releases page. A branch, tag candidate, or source snapshot is not an official release merely because its files identify a version number.

| Version line | Support status | Guidance |
|---|---|---|
| **2.6.x** | 🧪 Current development / pre-release line | The 2.6.0 snapshot is under validation. Stable security support begins when the version is published as an official GitHub Release. Do not treat this snapshot as a stable release yet. |
| **2.5.x** | ⚠️ Legacy / best effort | No guaranteed security backports or maintenance window. Upgrade to the stable 2.6.x release when it is published. |
| **2.4.x** | ⚠️ Legacy / best effort | No guaranteed security backports. Upgrade to the latest stable release. |
| **2.3.x and earlier** | ❌ Unsupported | No security fixes or maintenance are promised. Upgrade to the latest stable release. |

The repository has historical published releases (including 2.0.0, 1.5.0, and 1.0.0). Older release lines are unsupported. The 2.5.x and 2.4.x source/version lines should not be mistaken for published GitHub Releases unless a corresponding release entry and tag exist.

Only versions listed on the [GitHub Releases page](https://github.com/ItsWanheda/SpectraScan/releases) are official release artifacts. When a new stable release is published, this table and the release notes will be updated to identify the supported current and previous lines.

## Supported Python versions

- **Python 3.10 and newer:** supported runtime range, subject to the platform and dependency constraints documented by the project.
- **Python versions earlier than 3.10:** unsupported; upgrade Python before installing or running SpectraScan.

The project CI matrix currently targets Python 3.10, 3.11, and 3.12 on supported operating systems. A Python version being newer than the minimum does not guarantee that every optional third-party integration is available on every platform.

## Reporting a vulnerability

Please report suspected vulnerabilities privately:

**Email:** [wanheda.work@gmail.com](mailto:wanheda.work@gmail.com)

Do not disclose exploitable details in a public issue or pull request before coordinating a fix. Do not test a suspected issue against systems you do not own or have permission to assess.

Include, where practical:

- Affected SpectraScan version or commit, operating system, and Python version
- The relevant module/command and concise reproduction steps
- Expected versus actual behavior and potential impact
- Minimal proof-of-concept output, with credentials, tokens, personal data, and sensitive target details removed
- A suggested mitigation, if known

Do not include live secrets or unnecessary personal or third-party data in the report.

## Response process

We aim to acknowledge reports within **48 hours** and provide an initial assessment or next steps within **72 hours**. These are response targets, not a guarantee of a fix within that period. Severity, reproducibility, and maintainer availability may affect the remediation timeline.

## Security expectations for users

- Obtain authorization and define permitted targets before scanning.
- Treat banners, hostnames, IPs, paths, and scan reports as potentially sensitive.
- Keep API keys and credentials in environment variables or a secrets manager; never commit them.
- Use explicit target limits, exclusions, timeouts, and concurrency caps. Do not interpret a timeout or UDP silence as proof that a service is safe or closed.
- Treat CVE matches as leads unless product identity, version range, configuration, and advisory evidence support a stronger conclusion.
- Keep dependencies updated and review the changelog when upgrading.
- Use the latest stable GitHub Release for production assessments; development snapshots may contain incomplete or changing behavior.

## Scope

This policy covers security defects in SpectraScan code and its documented packaging/configuration. It does not authorize testing third-party systems, guarantee that external data providers are accurate, or replace the security policies of dependencies and external services.

Thank you for reporting responsibly and helping improve SpectraScan.
