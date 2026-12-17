# Scan engine and resource limits

This document describes the scan-control and resource-management behavior in the SpectraScan 2.6.0 development snapshot. The snapshot is pre-release; verify the matching branch and tests before relying on behavior in production.

SpectraScan keeps scan-wide control state in `modules.scan_config.ScanContext`. A context records its monotonic start time, global deadline, cancellation event and stop reason. Use one context for all work that belongs to the same scan.

## Lifecycle

1. Validate the target and scan configuration before opening sockets.
2. Start the context once and derive each operation timeout from the remaining deadline with `bounded_timeout()`.
3. Check the context before submitting work and between operations.
4. On cancellation or deadline expiry, stop submitting work, cancel queued futures, close owned sessions and sockets, and preserve completed results.
5. Return an explicit scan status rather than silently treating a partial scan as complete.

The shared context raises `ScanCancelled` or `ScanTimedOut`, both derived from `ScanControlError`. Callers should catch these separately from protocol or operating-system failures.

Python threads are cooperative: a running thread cannot be safely force-killed. Protocol adapters should therefore accept a finite `timeout` and use it for every socket or subprocess operation. The protocol scheduler waits for active adapters to return after cancellation; queued work is cancelled. Avoid adapters that ignore their timeout.

## Current bounds

| Resource | Bound |
|---|---:|
| Global scan deadline | 1–3,600 seconds when enabled |
| Connection timeout | Up to 120 seconds |
| Legacy port workers | Up to 128 |
| Async TCP connections | Up to 512 |
| Protocol adapter workers | Up to 32 |
| Protocol ports per dispatch | 256 |
| Web enumeration workers | Up to 64 |
| Web paths per enumeration | Up to 10,000 |
| Web recursion depth | Up to 5 |
| Wordlist size | 2 MiB / 10,000 entries |
| Process memory cap | Opt-in 128–65,536 MiB per process |

The asynchronous TCP scanner uses a bounded producer queue, a semaphore, and an `aiohttp.TCPConnector` connection limit. The web enumerator uses per-worker `requests.Session` objects with bounded connection pools and closes all sessions when its run ends.

## OSINT deadlines

One-shot domain, IP, email and phone lookups share a global deadline. Set it with \`--osint-timeout\`; the default is 120 seconds and the accepted range is 1–3600 seconds. Domain DNS/HTTP/TLS/WHOIS work, certificate transparency, subdomain resolution, Shodan/GeoIP, email reputation, phone lookup subprocesses, link lookups and DNS zone-transfer checks use the remaining deadline where supported.

\`\`\`bash
python SpectraScan.py --domain example.com --osint-timeout 90
python SpectraScan.py --ip 203.0.113.10 --osint-timeout 30
\`\`\`

The interactive domain/IP/email/phone/link modules use the same cancellation-aware scanner APIs with a 120-second default. Synchronous socket and subprocess operations are bounded by finite operation timeouts; the context does not forcibly kill arbitrary Python threads. The standalone Dark Web menu also shares a 120-second context across Tor connectivity/banner checks, DNS, HTTP redirects, Ahmia search and public blockchain lookups; interrupting a menu operation cancels the context.

## Hard process memory limits

The CLI can install an operating-system-enforced per-process limit before starting a scan:

```bash
python SpectraScan.py --target 127.0.0.1 --memory-limit-mb 1024
```

The same `memory_limit_mb` value is accepted in a validated JSON scan configuration. On Windows the implementation uses a Job Object process-memory limit; on POSIX systems exposing `RLIMIT_AS`, it sets both the soft and hard address-space limits. This is a per-process limit, not a promise about total machine or container memory. On POSIX, address-space limits measure virtual address space rather than resident set size. The cap is opt-in and irreversible for the current process. If the operating system refuses the limit, the CLI stops with an error instead of silently continuing without it.

## Protocol result contract

Each selected protocol port has a result row with `module`, `target`, `port`, `status`, `errors`, and `duration_seconds`. Status is one of:

- `completed`: adapter ran without reported errors.
- `failed`: adapter raised or returned an error.
- `skipped`: no real adapter is registered for the selected service.
- `timed_out`: the global deadline or an operation deadline elapsed.
- `cancelled`: the caller cancelled the scan.

The aggregate result includes a scan-level status, duration, configuration and counts by outcome. A skipped service is never reported as a successful protocol enumeration.

## Example

```python
from modules.network_services import deep_scan
from modules.scan_config import ScanContext

context = ScanContext(timeout=30.0)
report = deep_scan(
    "192.0.2.10",
    ports=[25, 389, 445, 3306],
    max_workers=4,
    timeout=5.0,
    scan_context=context,
)
print(report["status"], report["summary"])
```

Only scan systems and services that you own or are explicitly authorized to assess.

## Source release archive

Build a reproducible source bundle after the release gates pass:

```bash
python scripts/build_release.py --output-dir dist
```


Run the focused package and network-integration regressions independently when debugging:

```bash
python -m unittest discover -s tests -p "test_release_package.py"
python -m unittest discover -s tests -p "test_protocol_integration.py"
python -m unittest discover -s tests -p "test_darkweb_context.py"
```

The archive contains the application modules, documentation, examples, schemas, dependency files and a SHA-256 manifest. The CI package test builds the archive twice to verify reproducibility, verifies every manifest entry, extracts it into a clean temporary directory and runs the packaged CLI version smoke test. This is a source distribution bundle, not a wheel or independently installable Python package.
