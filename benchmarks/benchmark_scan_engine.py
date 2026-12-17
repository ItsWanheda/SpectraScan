"""Benchmark bounded async scanning against loopback only.

This benchmark deliberately targets 127.0.0.1. It does not scan remote systems.
Run it manually; it is not part of the CI test suite.
"""
from __future__ import annotations

import argparse
import asyncio
import time
import tracemalloc

from modules.async_scanner import AsyncPortScanner


async def run(port_count: int, concurrency: int, timeout: float) -> None:
    scanner = AsyncPortScanner(
        "127.0.0.1",
        ports=range(1, port_count + 1),
        timeout=timeout,
        concurrency=concurrency,
        check_http=False,
        scan_timeout=300.0,
    )
    tracemalloc.start()
    started = time.perf_counter()
    results = await scanner.scan_async()
    elapsed = time.perf_counter() - started
    _, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"Ports attempted: {port_count}")
    print(f"Open ports observed: {len(results)}")
    print(f"Elapsed seconds: {elapsed:.3f}")
    print(f"Probe rate per second: {port_count / elapsed:.1f}" if elapsed else "Probe rate: n/a")
    print(f"Peak traced Python memory: {peak_memory / (1024 * 1024):.2f} MiB")
    print(f"Final scan status: {scanner.status}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", type=int, default=65535)
    parser.add_argument("--concurrency", type=int, default=256)
    parser.add_argument("--timeout", type=float, default=0.1)
    args = parser.parse_args()
    if not 1 <= args.ports <= 65535:
        parser.error("--ports must be between 1 and 65535")
    if not 1 <= args.concurrency <= 512:
        parser.error("--concurrency must be between 1 and 512")
    if not 0 < args.timeout <= 120:
        parser.error("--timeout must be greater than 0 and at most 120")
    asyncio.run(run(args.ports, args.concurrency, args.timeout))


if __name__ == "__main__":
    main()
