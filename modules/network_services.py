"""Bounded protocol-service orchestration with explicit scan outcomes."""
from __future__ import annotations

import concurrent.futures
import inspect
import time
from typing import Any, Dict, Iterable, List, Optional

from . import (
    database_enum, dns_zone, ldap_enum, mongodb_enum, nfs_enum, rdp_enum,
    redis_enum, rtsp_enum, sip_enum, smb_enum, smtp_enum, snmp_enum, vnc_enum,
)
from .scan_config import (
    ScanCancelled, ScanContext, ScanControlError, ScanTimedOut,
    validate_scan_target,
)

MAX_PROTOCOL_WORKERS = 32
MAX_PROTOCOL_SELECTION = 256
DEFAULT_MODULE_TIMEOUT = 5.0
MAX_MODULE_TIMEOUT = 120.0

SERVICE_MAP = {
    21: ("ftp_banner", None),
    22: ("ssh_banner", None),
    25: ("smtp", smtp_enum.SMTPEnumerator.scan),
    53: ("dns_zone", None),
    110: ("pop3", None),
    139: ("smb", smb_enum.SMBEnumerator.scan),
    143: ("imap", None),
    161: ("snmp", snmp_enum.SNMPEnumerator.scan),
    389: ("ldap", ldap_enum.LDAPEnumerator.scan),
    445: ("smb", smb_enum.SMBEnumerator.scan),
    514: ("syslog", None),
    554: ("rtsp", rtsp_enum.RTSPEnumerator.scan),
    636: ("ldaps", ldap_enum.LDAPEnumerator.scan),
    1433: ("mssql", database_enum.MSSQLEnumerator.scan),
    2049: ("nfs", nfs_enum.NFSEnumerator.scan),
    3306: ("mysql", database_enum.MySQLEnumerator.scan),
    3389: ("rdp", rdp_enum.RDPEnumerator.scan),
    5060: ("sip", sip_enum.SIPEnumerator.scan),
    5432: ("postgresql", database_enum.PostgreSQLEnumerator.scan),
    5900: ("vnc", vnc_enum.VNCEnumerator.scan),
    6379: ("redis", redis_enum.RedisEnumerator.scan),
    27017: ("mongodb", mongodb_enum.MongoDBEnumerator.scan),
}


def _error(category: str, message: str, module: str, target: str, port: int) -> Dict[str, Any]:
    return {
        "category": category,
        "message": str(message)[:500],
        "module": module,
        "target": target,
        "port": port,
    }


def _control_status(exc: ScanControlError) -> str:
    return "timed_out" if isinstance(exc, ScanTimedOut) else "cancelled"


def _module_accepts(func: Any, name: str) -> bool:
    try:
        parameters = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        parameter.name == name or parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in parameters
    )


def scan_port_with_service(
    ip: str,
    port: int,
    *,
    scan_context: Optional[ScanContext] = None,
    timeout: float = DEFAULT_MODULE_TIMEOUT,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Run one real protocol adapter and normalize its result and lifecycle status."""
    name, func = SERVICE_MAP.get(port, (None, None))
    result: Dict[str, Any] = {
        "module": name or "unknown",
        "target": ip,
        "port": port,
        "status": "skipped" if func is None else "pending",
        "errors": [],
    }
    started = time.monotonic()
    if func is None:
        result["skipped"] = True
        result["duration_seconds"] = 0.0
        return result

    try:
        if scan_context is not None:
            scan_context.check()
            effective_timeout = scan_context.bounded_timeout(timeout)
        else:
            effective_timeout = timeout

        call_kwargs = dict(kwargs)
        if _module_accepts(func, "timeout") and "timeout" not in call_kwargs:
            call_kwargs["timeout"] = effective_timeout
        if scan_context is not None and _module_accepts(func, "scan_context"):
            call_kwargs["scan_context"] = scan_context

        if port in (161, 2049):
            raw = func(ip, **call_kwargs)
        else:
            raw = func(ip, port=port, **call_kwargs)

        if isinstance(raw, dict):
            result.update(raw)
        else:
            result["result"] = raw
        result["module"] = name or result.get("module", "unknown")
        result["target"] = ip
        result["port"] = port

        if scan_context is not None:
            scan_context.check()

        module_errors = result.get("errors")
        if result.get("error") or (isinstance(module_errors, list) and module_errors):
            result["status"] = "failed"
            if not isinstance(module_errors, list):
                module_errors = []
            result["errors"] = list(module_errors)
            if result.get("error"):
                result["errors"].append(_error(
                    "protocol_error", result["error"], name or "unknown", ip, port
                ))
        else:
            result["status"] = "completed"
    except ScanControlError as exc:
        result["status"] = _control_status(exc)
        result["errors"] = [_error(result["status"], exc, name or "unknown", ip, port)]
    except Exception as exc:
        result["status"] = "failed"
        result["error"] = type(exc).__name__
        result["errors"] = [_error(
            "protocol_exception", f"{type(exc).__name__}: {exc}",
            name or "unknown", ip, port,
        )]
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    return result


def deep_scan(
    ip: str,
    ports: Optional[Iterable[int]] = None,
    max_workers: int = 5,
    *,
    timeout: float = DEFAULT_MODULE_TIMEOUT,
    scan_timeout: Optional[float] = 300.0,
    scan_context: Optional[ScanContext] = None,
) -> Dict[str, Any]:
    """Run protocol adapters with a bounded worker pool and cooperative deadlines.

    Each adapter receives the remaining per-module timeout when its signature
    supports it. In-flight synchronous adapters finish within that bounded
    socket/subprocess timeout; queued work is cancelled when the scan stops.
    """
    validate_scan_target(ip, allow_cidr=False)
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError(f"max_workers must be an integer between 1 and {MAX_PROTOCOL_WORKERS}")
    if not 1 <= max_workers <= MAX_PROTOCOL_WORKERS:
        raise ValueError(f"max_workers must be between 1 and {MAX_PROTOCOL_WORKERS}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    timeout = float(timeout)
    if not 0 < timeout <= MAX_MODULE_TIMEOUT:
        raise ValueError(f"timeout must be between 0 and {MAX_MODULE_TIMEOUT:g} seconds")
    if scan_context is not None and not isinstance(scan_context, ScanContext):
        raise TypeError("scan_context must be a ScanContext")
    context = scan_context or ScanContext(timeout=scan_timeout)
    context.start()

    if ports is None:
        selected = list(SERVICE_MAP)
    else:
        try:
            selected = list(ports)
        except TypeError as exc:
            raise ValueError("ports must be an iterable of integers") from exc
    if len(selected) > MAX_PROTOCOL_SELECTION:
        raise ValueError(f"protocol selection is limited to {MAX_PROTOCOL_SELECTION} ports")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
           for port in selected):
        raise ValueError("ports must contain integers between 1 and 65535")
    selected = list(dict.fromkeys(selected))

    started = time.monotonic()
    result: Dict[str, Any] = {
        "target": ip,
        "timestamp": time.time(),
        "status": "completed",
        "scans": {},
        "vulnerabilities": [],
        "errors": [],
        "configuration": {
            "max_workers": max_workers,
            "module_timeout": timeout,
            "global_timeout": context.timeout,
            "selected_ports": selected,
        },
    }
    supported = [
        port for port in selected
        if port in SERVICE_MAP and callable(SERVICE_MAP[port][1])
    ]
    for port in selected:
        if port not in supported:
            row = scan_port_with_service(ip, port)
            name = row["module"]
            result["scans"][f"{name}:{port}"] = row

    futures: Dict[concurrent.futures.Future, int] = {}
    executor = concurrent.futures.ThreadPoolExecutor(
        max_workers=min(max_workers, max(1, len(supported))),
        thread_name_prefix="spectrascan-protocol",
    )
    stop_error: Optional[ScanControlError] = None
    try:
        for port in supported:
            try:
                context.check()
            except ScanControlError as exc:
                stop_error = exc
                break
            futures[executor.submit(
                scan_port_with_service, ip, port,
                scan_context=context, timeout=timeout,
            )] = port

        pending = set(futures)
        while pending and stop_error is None:
            try:
                context.check()
            except ScanControlError as exc:
                stop_error = exc
                break
            remaining = context.remaining()
            interval = 0.1 if remaining is None else min(0.1, remaining)
            done, pending = concurrent.futures.wait(
                pending,
                timeout=max(0.0, interval),
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for future in done:
                port = futures[future]
                name = SERVICE_MAP[port][0]
                key = f"{name}:{port}"
                try:
                    row = future.result()
                except concurrent.futures.CancelledError:
                    row = {
                        "module": name, "target": ip, "port": port,
                        "status": "cancelled", "errors": [],
                    }
                except Exception as exc:
                    row = {
                        "module": name, "target": ip, "port": port,
                        "status": "failed",
                        "errors": [_error(
                            "protocol_exception", f"{type(exc).__name__}: {exc}",
                            name, ip, port,
                        )],
                    }
                result["scans"][key] = row
    finally:
        if stop_error is not None:
            for future in futures:
                future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)

    if stop_error is None and context.cancel_event.is_set():
        stop_error = (
            ScanTimedOut("Global scan deadline exceeded")
            if context.reason == "timed_out"
            else ScanCancelled("Scan cancelled")
        )

    submitted_ports = set(futures.values())
    if stop_error is not None:
        for port in supported:
            if port not in submitted_ports:
                name = SERVICE_MAP[port][0]
                result["scans"][f"{name}:{port}"] = {
                    "module": name, "target": ip, "port": port,
                    "status": _control_status(stop_error), "errors": [],
                }

    for future, port in futures.items():
        name = SERVICE_MAP[port][0]
        key = f"{name}:{port}"
        if key in result["scans"]:
            continue
        if future.done() and not future.cancelled():
            try:
                result["scans"][key] = future.result()
            except Exception as exc:
                result["scans"][key] = {
                    "module": name, "target": ip, "port": port,
                    "status": "failed",
                    "errors": [_error(
                        "protocol_exception", f"{type(exc).__name__}: {exc}",
                        name, ip, port,
                    )],
                }
        else:
            status = _control_status(stop_error) if stop_error else "cancelled"
            result["scans"][key] = {
                "module": name, "target": ip, "port": port,
                "status": status, "errors": [],
            }

    for key, row in result["scans"].items():
        port = row.get("port")
        name = row.get("module") or "unknown"
        for error in row.get("errors", []) if isinstance(row.get("errors"), list) else []:
            if isinstance(error, dict):
                result["errors"].append({"module": name, "port": port, **error})
        if isinstance(row, dict) and row.get("vulnerabilities"):
            result["vulnerabilities"].extend(row["vulnerabilities"])

    if stop_error is not None:
        result["status"] = _control_status(stop_error)
        result["errors"].append({
            "category": result["status"],
            "message": str(stop_error)[:500],
            "module": "protocol_scan",
            "target": ip,
        })
    elif result["errors"]:
        result["status"] = "completed_with_errors"
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    result["summary"] = {
        "completed": sum(row["status"] == "completed" for row in result["scans"].values()),
        "failed": sum(row["status"] == "failed" for row in result["scans"].values()),
        "skipped": sum(row["status"] == "skipped" for row in result["scans"].values()),
        "timed_out": sum(row["status"] == "timed_out" for row in result["scans"].values()),
        "cancelled": sum(row["status"] == "cancelled" for row in result["scans"].values()),
    }
    return result
