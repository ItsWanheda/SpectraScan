"""Run a bounded protocol scan and save a unique JSON report."""
from __future__ import annotations

import argparse
import uuid
from pathlib import Path

from modules.network_services import deep_scan
from modules.reporting import write_report
from modules.scan_config import ScanContext


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Authorized hostname or IP address")
    parser.add_argument(
        "--ports",
        nargs="+",
        type=int,
        default=[25, 389, 445, 3306, 5432],
        help="Protocol ports to enumerate",
    )
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--scan-timeout", type=float, default=60.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()

    context = ScanContext(timeout=args.scan_timeout)
    report = deep_scan(
        args.target,
        ports=args.ports,
        max_workers=args.workers,
        timeout=args.timeout,
        scan_context=context,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / f"spectrascan-{uuid.uuid4().hex}.json"
    write_report(report, output, "json")
    print(f"Status: {report['status']}")
    print(f"Report: {output}")
    print(f"Module summary: {report['summary']}")
    return 0 if report["status"] == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
