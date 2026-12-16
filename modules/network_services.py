"""Protocol-service aggregator retaining a distinct result per port."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor,as_completed
from typing import Any,Dict,List
from . import database_enum,dns_zone,ldap_enum,mongodb_enum,nfs_enum,rdp_enum,redis_enum,rtsp_enum,sip_enum,smb_enum,smtp_enum,snmp_enum,vnc_enum

SERVICE_MAP={
 21:("ftp_banner",None),22:("ssh_banner",None),25:("smtp",smtp_enum.SMTPEnumerator.scan),
 53:("dns_zone",None),110:("pop3",None),139:("smb",smb_enum.SMBEnumerator.scan),
 143:("imap",None),161:("snmp",snmp_enum.SNMPEnumerator.scan),389:("ldap",ldap_enum.LDAPEnumerator.scan),
 445:("smb",smb_enum.SMBEnumerator.scan),514:("syslog",None),554:("rtsp",rtsp_enum.RTSPEnumerator.scan),
 636:("ldaps",ldap_enum.LDAPEnumerator.scan),1433:("mssql",database_enum.MSSQLEnumerator.scan),
 2049:("nfs",nfs_enum.NFSEnumerator.scan),3306:("mysql",database_enum.MySQLEnumerator.scan),
 3389:("rdp",rdp_enum.RDPEnumerator.scan),5060:("sip",sip_enum.SIPEnumerator.scan),
 5432:("postgresql",database_enum.PostgreSQLEnumerator.scan),5900:("vnc",vnc_enum.VNCEnumerator.scan),
 6379:("redis",redis_enum.RedisEnumerator.scan),27017:("mongodb",mongodb_enum.MongoDBEnumerator.scan)
}

def scan_port_with_service(ip: str, port: int, **kwargs: Any) -> Dict[str, Any]:
    """Run one protocol adapter and return the shared structured-result contract."""
    name, func = SERVICE_MAP.get(port, (None, None))
    result: Dict[str, Any] = {
        "module": name or "unknown",
        "target": ip,
        "port": port,
        "status": "skipped" if func is None else "pending",
        "errors": [],
    }
    if func is None:
        result["skipped"] = True
        return result
    try:
        if port in (161, 2049):
            raw = func(ip, **kwargs)
        else:
            raw = func(ip, port=port, **kwargs)
        if isinstance(raw, dict):
            result.update(raw)
        else:
            result["result"] = raw
        result.setdefault("module", name)
        result.setdefault("target", ip)
        result.setdefault("port", port)
        if result.get("error"):
            result["status"] = "completed_with_errors"
            result["errors"].append({
                "category": "protocol_error",
                "message": str(result["error"])[:500],
            })
        else:
            result["status"] = "completed"
        return result
    except Exception as exc:
        result["status"] = "completed_with_errors"
        result["error"] = type(exc).__name__
        result["errors"].append({
            "category": "protocol_exception",
            "message": f"{type(exc).__name__}: {exc}"[:500],
        })
        return result


def deep_scan(ip: str, ports: List[int] = None, max_workers: int = 5) -> Dict[str, Any]:
    """Run selected protocol adapters using a bounded pool and normalized results."""
    if isinstance(max_workers, bool):
        raise ValueError("max_workers must be an integer between 1 and 32")
    try:
        max_workers = int(max_workers)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("max_workers must be an integer between 1 and 32") from exc
    if not 1 <= max_workers <= 32:
        raise ValueError("max_workers must be an integer between 1 and 32")

    if ports is None:
        selected = list(SERVICE_MAP)
    else:
        selected = []
        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("ports must contain integers between 1 and 65535")
            if port not in selected:
                selected.append(port)

    result: Dict[str, Any] = {
        "target": ip,
        "status": "completed",
        "scans": {},
        "vulnerabilities": [],
        "errors": [],
    }
    targets = [
        port for port in selected
        if port in SERVICE_MAP and SERVICE_MAP[port][1] is not None
    ]
    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(targets)))) as pool:
        futures = {pool.submit(scan_port_with_service, ip, port): port for port in targets}
        for future in as_completed(futures):
            port = futures[future]
            name = SERVICE_MAP[port][0]
            key = f"{name}:{port}"
            try:
                row = future.result()
            except Exception as exc:
                row = {
                    "module": name,
                    "target": ip,
                    "port": port,
                    "status": "completed_with_errors",
                    "error": type(exc).__name__,
                    "errors": [{
                        "category": "protocol_exception",
                        "message": f"{type(exc).__name__}: {exc}"[:500],
                    }],
                }
            result["scans"][key] = row
            module_errors = row.get("errors")
            if isinstance(module_errors, list):
                for error in module_errors:
                    if isinstance(error, dict):
                        result["errors"].append({"module": name, "port": port, **error})
                    else:
                        result["errors"].append({
                            "module": name, "port": port,
                            "category": "protocol_error", "message": str(error)[:500],
                        })
            elif module_errors:
                result["errors"].append({
                    "module": name, "port": port,
                    "category": "protocol_error", "message": str(module_errors)[:500],
                })
            if isinstance(row, dict) and row.get("vulnerabilities"):
                result["vulnerabilities"].extend(row["vulnerabilities"])

    if result["errors"]:
        result["status"] = "completed_with_errors"
    return result
