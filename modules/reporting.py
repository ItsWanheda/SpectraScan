"""Versioned JSON, HTML, Markdown and CSV reporting for SpectraScan."""
from __future__ import annotations

import copy
import csv
import html
import io
import ipaddress
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .findings import deduplicate_findings, normalize_finding
from .report_store import atomic_write_json, atomic_write_text, safe_csv_cell

REPORT_SCHEMA_NAME = "spectrascan-report"
REPORT_SCHEMA_VERSION = "1.0.0"
SUPPORTED_FORMATS = {"json", "html", "csv", "markdown", "md"}


def validate_output_destination(output_path: Any, report_format: Optional[str] = None, overwrite: bool = False) -> Tuple[Path, str]:
    """Validate a report destination without creating directories or following a file symlink."""
    if output_path is None:
        raise ValueError("an output path is required")
    raw = os.fspath(output_path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("output path must be a non-empty path without control characters")
    if not isinstance(overwrite, bool):
        raise ValueError("overwrite must be a boolean")
    # pathlib normalizes some platform-specific trailing characters during suffix handling.
    # Validate the user-supplied final component before Path.with_suffix() can erase them.
    raw_name = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if raw_name.endswith((".", " ")):
        raise ValueError("output filename contains characters or a name that is not portable")
    path = Path(raw).expanduser()
    if ".." in path.parts:
        raise ValueError("output path must not contain parent-directory traversal")
    if path.name in {"", ".", ".."}:
        raise ValueError("output path must include a filename")
    if path.is_symlink():
        raise ValueError("refusing to write through a symbolic link")
    parent = path.parent
    if not parent.exists():
        raise ValueError("output directory must already exist")
    if not parent.is_dir():
        raise ValueError("output directory must identify a directory")
    # macOS exposes its temporary-directory tree through the OS-managed /var -> /private/var alias.
    # Permit that single system alias while continuing to reject caller-controlled symlink traversal.
    if any(
        part.is_symlink()
        and not (sys.platform == "darwin" and part == Path("/var"))
        for part in (parent, *parent.parents)
        if part.exists()
    ):
        raise ValueError("output directory path must not traverse symbolic links")
    if not os.access(parent, os.W_OK):
        raise ValueError("output directory is not writable")
    if path.exists() and not path.is_file():
        raise ValueError("output path must identify a file")
    inferred = path.suffix.lower().lstrip(".")
    if report_format is not None and not isinstance(report_format, str):
        raise ValueError("report format must be a string")
    fmt = (report_format or inferred).lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError("report format must be json, html, csv, or markdown")
    expected = ".md" if fmt == "markdown" else "." + fmt
    if inferred and path.suffix.lower() != expected:
        raise ValueError("report format conflicts with output file extension")
    if not inferred:
        path = path.with_suffix(expected)
    if path.is_symlink():
        raise ValueError("refusing to write through a symbolic link")
    name = path.name
    reserved_stem = name.split(".", 1)[0].upper()
    reserved_names = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}
    if (len(name) > 240 or name.endswith((".", " "))
            or any(char in name for char in '<>:"|?*\\') or reserved_stem in reserved_names):
        raise ValueError("output filename contains characters or a name that is not portable")
    if path.exists():
        if not path.is_file():
            raise ValueError("output path must identify a regular file")
        if not overwrite:
            raise FileExistsError(f"report already exists: {path}; use --overwrite-output to replace it")
    return path, fmt


def _collect_findings(value: Any, output: List[Any]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"vulnerabilities", "findings"} and isinstance(child, list):
                output.extend(item for item in child if isinstance(item, (dict, str)))
            elif key not in {
                "executive_summary", "network_inventory", "network_topology",
                "comparison", "findings",
            }:
                _collect_findings(child, output)
    elif isinstance(value, list):
        for child in value:
            _collect_findings(child, output)


def _port_sort_value(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def _service_rows(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for item in report.get("open_ports", []) or []:
        if isinstance(item, dict):
            row = dict(item)
            row["target"] = row.get("target") or report.get("resolved_ip") or report.get("target")
            rows.append(row)
    for host in report.get("hosts", []) or []:
        if not isinstance(host, dict):
            continue
        for item in host.get("ports", []) or []:
            if isinstance(item, dict):
                row = dict(item)
                row["target"] = row.get("target") or host.get("ip")
                rows.append(row)
    unique: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        key = "|".join((
            str(row.get("target") or ""),
            str(row.get("protocol") or report.get("scan_type") or "tcp"),
            str(row.get("port") or ""),
        ))
        unique[key] = row
    return sorted(unique.values(), key=lambda row: (
        str(row.get("target") or ""),
        str(row.get("protocol") or ""),
        _port_sort_value(row.get("port")),
    ))


def _domain_intelligence(report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    nested = report.get("domain_intelligence")
    if isinstance(nested, dict):
        return nested
    if report.get("module") == "Domain Intelligence" or isinstance(report.get("dns"), dict):
        return report
    return None


def _dns_relationships(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract explicit DNS owner-to-record relationships from domain reports."""
    domain_data = _domain_intelligence(report)
    if not domain_data:
        return []
    domain = str(domain_data.get("domain") or domain_data.get("target") or "").strip().rstrip(".")
    dns = domain_data.get("dns")
    records = dns.get("records", {}) if isinstance(dns, dict) else {}
    if not domain or not isinstance(records, dict):
        return []
    relationships = []
    for record_type in ("A", "AAAA", "CNAME", "NS", "MX", "SRV"):
        values = records.get(record_type, [])
        if not isinstance(values, list):
            continue
        for raw in values:
            value = str(raw).strip().rstrip(".")
            if not value:
                continue
            parts = value.split()
            target = parts[3] if record_type == "SRV" and len(parts) >= 4 else parts[0]
            target = target.rstrip(".")
            relationships.append({
                "source": domain,
                "target": target,
                "record_type": record_type,
                "value": value,
            })
    return sorted(
        relationships,
        key=lambda row: (row["record_type"], row["target"].casefold(), row["value"].casefold()),
    )


def _address_family(value: str) -> str:
    try:
        return "IPv6" if ipaddress.ip_address(value).version == 6 else "IPv4"
    except ValueError:
        return "hostname"


def build_network_inventory(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build a host/service inventory, DNS graph and evidence-based OS metadata."""
    services = _service_rows(report)
    grouped: Dict[str, Dict[str, Any]] = {}
    targets = [
        str(host["ip"]) for host in report.get("hosts", []) or []
        if isinstance(host, dict) and host.get("ip")
    ]
    if not targets:
        target = report.get("resolved_ip") or report.get("target")
        if target:
            targets.append(str(target))

    os_fingerprint = report.get("os_fingerprint")
    if not isinstance(os_fingerprint, dict):
        os_fingerprint = None
    for target in sorted(set(targets)):
        confidence = os_fingerprint.get("confidence") if os_fingerprint else None
        grouped[target] = {
            "ip": target,
            "address_family": _address_family(target),
            "services": [],
            "os_fingerprint": os_fingerprint if len(set(targets)) == 1 else None,
            "os_confidence": confidence if len(set(targets)) == 1 else None,
            "os_method": os_fingerprint.get("method") if os_fingerprint else None,
            "os_is_heuristic": bool(
                os_fingerprint and "heuristic" in str(os_fingerprint.get("method", "")).lower()
            ),
        }
    for service in services:
        target = str(service.get("target") or report.get("resolved_ip") or report.get("target") or "unknown")
        host = grouped.setdefault(target, {
            "ip": target,
            "address_family": _address_family(target),
            "services": [],
            "os_fingerprint": None,
            "os_confidence": None,
            "os_method": None,
            "os_is_heuristic": False,
        })
        version = service.get("version_info") or {}
        if not isinstance(version, dict):
            version = {}
        host["services"].append({
            "port": service.get("port"),
            "protocol": service.get("protocol") or report.get("scan_type") or "tcp",
            "state": service.get("state"),
            "service": service.get("service") or "unknown",
            "version": version.get("version"),
            "banner": str(service.get("banner") or "")[:500],
        })

    hosts = sorted(grouped.values(), key=lambda row: row["ip"])
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    for host in hosts:
        nodes[host["ip"]] = {"id": host["ip"], "type": "host", "label": host["ip"]}
        for service in host["services"]:
            node_id = f"{host['ip']}:{service['protocol']}/{service['port']}"
            nodes[node_id] = {
                "id": node_id,
                "type": "service",
                "label": f"{service['protocol']}/{service['port']} {service['service']}",
            }
            edges.append({"source": host["ip"], "target": node_id, "relationship": "hosts"})

    dns_relationships = _dns_relationships(report)
    for relationship in dns_relationships:
        source, target = relationship["source"], relationship["target"]
        nodes.setdefault(source, {"id": source, "type": "domain", "label": source})
        nodes.setdefault(target, {
            "id": target,
            "type": "address" if _address_family(target) in {"IPv4", "IPv6"} else "dns-host",
            "label": target,
        })
        edges.append({
            "source": source,
            "target": target,
            "relationship": relationship["record_type"],
        })

    return {
        "hosts": hosts,
        "nodes": sorted(nodes.values(), key=lambda row: (row["type"], row["id"])),
        "edges": edges,
        "dns_relationships": dns_relationships,
    }


def prepare_report(report: Dict[str, Any], configuration: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Add schema metadata, unique scan identity, summary, normalized findings and inventory."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary")
    result = copy.deepcopy(report)
    normalized_errors = result.get("errors")
    if not isinstance(normalized_errors, list):
        normalized_errors = []
    error_sources = [
        result.get("web_enumeration_errors"),
        (result.get("cve_correlation") or {}).get("errors")
        if isinstance(result.get("cve_correlation"), dict) else None,
    ]
    for source in error_sources:
        if isinstance(source, list):
            normalized_errors.extend(item for item in source if item not in normalized_errors)
    result["errors"] = normalized_errors
    if not result.get("target") and result.get("domain"):
        result["target"] = result["domain"]
    target = str(result.get("resolved_ip") or result.get("target") or "") or None
    raw_findings: List[Any] = []
    _collect_findings(result, raw_findings)
    result["findings"] = deduplicate_findings(raw_findings, default_target=target)
    result["report_schema"] = {"name": REPORT_SCHEMA_NAME, "version": REPORT_SCHEMA_VERSION}
    result.setdefault("scan_id", uuid.uuid4().hex)
    result.setdefault("generated_at", datetime.now(timezone.utc).isoformat())
    if not result.get("status"):
        result["status"] = "completed_with_errors" if result.get("errors") else "completed"
    if result.get("errors") and result["status"] == "completed":
        result["status"] = "completed_with_errors"
    if result["status"] not in {"completed", "completed_with_errors", "timed_out", "cancelled", "partial"}:
        result["status"] = "partial"
    if configuration is not None:
        result["configuration"] = copy.deepcopy(configuration)
    inventory = build_network_inventory(result)
    result["network_inventory"] = inventory
    result["network_topology"] = {
        "nodes": inventory["nodes"],
        "edges": inventory["edges"],
        "dns_relationships": inventory["dns_relationships"],
        "description": "Observed host-to-service and DNS record relationships; not a routed network map.",
    }
    services = _service_rows(result)
    severity_counts: Dict[str, int] = {}
    classification_counts: Dict[str, int] = {}
    for finding in result["findings"]:
        severity = finding.get("severity", "UNKNOWN")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        classification = finding.get("classification", "Informational")
        classification_counts[classification] = classification_counts.get(classification, 0) + 1
    try:
        duration_value = float(result.get("duration") or 0.0)
        if duration_value < 0 or duration_value != duration_value or duration_value in {float("inf"), float("-inf")}:
            duration_value = 0.0
    except (TypeError, ValueError, OverflowError):
        duration_value = 0.0
    result["executive_summary"] = {
        "target": result.get("target"),
        "status": result["status"],
        "duration_seconds": round(duration_value, 3),
        "hosts_observed": len(inventory["hosts"]),
        "services_observed": len(services),
        "findings_total": len(result["findings"]),
        "findings_by_severity": severity_counts,
        "findings_by_classification": classification_counts,
        "errors_total": len(result.get("errors") or []),
    }
    return result


def compare_reports(previous: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Compare service inventory snapshots without treating missing data as closed ports."""
    old = prepare_report(previous)
    new = prepare_report(current)

    def index(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        output = {}
        for host in report["network_inventory"]["hosts"]:
            for service in host["services"]:
                key = f"{host['ip']}|{service['protocol']}|{service['port']}"
                output[key] = service
        return output

    old_rows, new_rows = index(old), index(new)
    added = [new_rows[key] for key in sorted(new_rows.keys() - old_rows.keys())]
    removed = [old_rows[key] for key in sorted(old_rows.keys() - new_rows.keys())]
    changed = []
    for key in sorted(old_rows.keys() & new_rows.keys()):
        before, after = old_rows[key], new_rows[key]
        fields = [name for name in ("service", "version", "banner", "state") if before.get(name) != after.get(name)]
        if fields:
            changed.append({"before": before, "after": after, "changed_fields": fields})
    def dns_index(report: Dict[str, Any]) -> set:
        return {
            (row.get("source"), row.get("record_type"), row.get("target"), row.get("value"))
            for row in report["network_inventory"].get("dns_relationships", [])
        }

    old_dns, new_dns = dns_index(old), dns_index(new)
    added_dns = [
        {"source": source, "record_type": record_type, "target": target, "value": value}
        for source, record_type, target, value in sorted(new_dns - old_dns)
    ]
    removed_dns = [
        {"source": source, "record_type": record_type, "target": target, "value": value}
        for source, record_type, target, value in sorted(old_dns - new_dns)
    ]
    return {
        "previous_scan_id": old.get("scan_id"),
        "current_scan_id": new.get("scan_id"),
        "added_services": added,
        "removed_services": removed,
        "changed_services": changed,
        "added_dns_relationships": added_dns,
        "removed_dns_relationships": removed_dns,
        "note": "A service or DNS record absent from a scan may be filtered, unavailable, changed, or outside the selected scope; absence is not proof that the service was closed or the record was deleted.",
    }


def _markdown(report: Dict[str, Any]) -> str:
    summary = report["executive_summary"]
    lines = [
        "# SpectraScan Security Assessment", "",
        f"- **Scan ID:** {report['scan_id']}",
        f"- **Target:** {report.get('target', 'N/A')}",
        f"- **Status:** {report.get('status', 'unknown')}",
        f"- **Started:** {report.get('timestamp', 'N/A')}",
        f"- **Duration:** {summary['duration_seconds']} seconds", "",
        "## Executive summary", "",
        f"- Hosts observed: **{summary['hosts_observed']}**",
        f"- Services observed: **{summary['services_observed']}**",
        f"- Findings: **{summary['findings_total']}**",
        f"- Errors: **{summary['errors_total']}**", "",
        "## Findings", "",
    ]
    if report["findings"]:
        lines += [
            "| Severity | Classification | Target | Port | Finding | CVE |",
            "|---|---|---|---:|---|---|",
        ]
        for row in report["findings"]:
            title = str(row["title"]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {row['severity']} | {row['classification']} | {row['target']} | "
                f"{row.get('port') or ''} | {title} | {row.get('cve') or ''} |"
            )
        for row in report["findings"]:
            lines += [
                "", f"### {row['title']}", "",
                f"- **Confidence:** {row['confidence']}",
                f"- **Evidence:** {json.dumps(row['evidence'], ensure_ascii=False, default=str)}",
                f"- **Remediation:** {row['remediation']}",
            ]
    else:
        lines.append("No security findings were produced by the enabled checks.")
    lines += ["", "## Network inventory", ""]
    if report["network_inventory"]["hosts"]:
        for host in report["network_inventory"]["hosts"]:
            lines += [f"### {host['ip']}", "", "| Port | Protocol | Service | Version | State |", "|---:|---|---|---|---|"]
            for service in host["services"]:
                lines.append(
                    f"| {service.get('port', '')} | {service.get('protocol', '')} | "
                    f"{service.get('service', '')} | {service.get('version') or ''} | "
                    f"{service.get('state') or ''} |"
                )
            if not host["services"]:
                lines.append("No responsive services were recorded.")
            lines.append("")
    else:
        lines.append("No host inventory was recorded.")
    comparison = report.get("comparison")
    if isinstance(comparison, dict):
        lines += [
            "## Scan comparison", "",
            f"- Added services: {len(comparison.get('added_services', []))}",
            f"- Removed services: {len(comparison.get('removed_services', []))}",
            f"- Changed services: {len(comparison.get('changed_services', []))}",
            f"- Added DNS relationships: {len(comparison.get('added_dns_relationships', []))}",
            f"- Removed DNS relationships: {len(comparison.get('removed_dns_relationships', []))}",
            "", comparison.get("note", ""), "",
        ]
    errors = report.get("errors") or []
    if errors:
        lines += ["## Errors and limitations", ""]
        for error in errors:
            if isinstance(error, dict):
                category = error.get("category", "error")
                message = error.get("message", str(error))
            else:
                category, message = "error", str(error)
            lines.append(f"- {category}: {message}")
    dns_rows = report["network_inventory"].get("dns_relationships", [])
    if dns_rows:
        lines += [
            "", "## DNS relationships", "",
            "| Owner | Record | Target | Value |",
            "|---|---|---|---|",
        ]
        for row in dns_rows:
            values = [
                str(row.get("source", "")).replace("|", "\\|"),
                str(row.get("record_type", "")).replace("|", "\\|"),
                str(row.get("target", "")).replace("|", "\\|"),
                str(row.get("value", "")).replace("|", "\\|"),
            ]
            lines.append("| " + " | ".join(values) + " |")
    lines += ["", "---", "", "Generated by SpectraScan.", ""]
    return "\n".join(lines)


def _html(report: Dict[str, Any]) -> str:
    def esc(value: Any) -> str:
        return html.escape(str(value if value is not None else ""), quote=True)

    summary = report["executive_summary"]
    finding_rows = []
    for row in report["findings"]:
        evidence = "<ul>" + "".join(
            f"<li>{esc(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False, default=str))}</li>"
            for item in row["evidence"]
        ) + "</ul>"
        finding_rows.append(
            "<tr>" + "".join((
                f"<td>{esc(row['severity'])}</td><td>{esc(row['classification'])}</td>",
                f"<td>{esc(row['target'])}</td><td>{esc(row.get('port') or '')}</td>",
                f"<td><strong>{esc(row['title'])}</strong><br>{evidence}",
                f"<p><b>Remediation:</b> {esc(row['remediation'])}</p></td>",
                f"<td>{esc(row.get('cve') or '')}</td>",
            )) + "</tr>"
        )
    service_rows = []
    for host in report["network_inventory"]["hosts"]:
        for service in host["services"]:
            service_rows.append(
                "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
                    host["ip"], service.get("port"), service.get("protocol"),
                    service.get("service"), service.get("version"), service.get("state"),
                )) + "</tr>"
            )
    if not service_rows:
        service_rows.append('<tr><td colspan="6">No responsive services were recorded.</td></tr>')
    if not finding_rows:
        finding_rows.append('<tr><td colspan="6">No security findings were produced by the enabled checks.</td></tr>')
    raw = esc(json.dumps(report, indent=2, ensure_ascii=False, default=str))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SpectraScan Report - {esc(report.get('target', 'Assessment'))}</title>
<style>
:root{{color-scheme:light}}body{{font:15px/1.55 system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#f4f6fa;color:#172033}}
main{{max-width:1180px;margin:32px auto;padding:0 20px}}header,.card{{background:#fff;border:1px solid #e1e6ef;border-radius:12px;padding:22px;margin-bottom:18px}}
h1{{margin:0 0 8px}}h2{{margin:0 0 14px}}.muted{{color:#64748b}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}}
.metric{{font-size:26px;font-weight:700}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{padding:11px;text-align:left;vertical-align:top;border-bottom:1px solid #e6eaf0}}th{{background:#172033;color:#fff}}
td ul{{margin:6px 0;padding-left:22px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}details{{margin-top:12px}}.toolbar{{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;margin:0 0 14px}}.toolbar input{{min-width:220px;flex:1;padding:8px;border:1px solid #cbd5e1;border-radius:6px}}.toolbar select{{padding:8px;border:1px solid #cbd5e1;border-radius:6px}}
</style></head><body><main>
<header><h1>SpectraScan Security Assessment</h1>
<p class="muted">Scan ID: {esc(report['scan_id'])} · Target: {esc(report.get('target', 'N/A'))}</p>
<p>Status: <b>{esc(report.get('status', 'unknown'))}</b> · Started: {esc(report.get('timestamp', 'N/A'))} · Duration: {summary['duration_seconds']}s</p></header>
<section class="grid">
<div class="card"><div class="muted">Hosts observed</div><div class="metric">{summary['hosts_observed']}</div></div>
<div class="card"><div class="muted">Services observed</div><div class="metric">{summary['services_observed']}</div></div>
<div class="card"><div class="muted">Findings</div><div class="metric">{summary['findings_total']}</div></div>
<div class="card"><div class="muted">Errors</div><div class="metric">{summary['errors_total']}</div></div>
</section>
<section class="card"><h2>Findings</h2><div class="toolbar"><label for="finding-search">Search findings</label><input id="finding-search" type="search" placeholder="Search title, target, evidence or CVE"><label for="severity-filter">Severity</label><select id="severity-filter"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option><option>UNKNOWN</option></select></div><table id="findings-table"><thead><tr><th>Severity</th><th>Classification</th><th>Target</th><th>Port</th><th>Evidence &amp; remediation</th><th>CVE</th></tr></thead><tbody>{''.join(finding_rows)}</tbody></table></section>
<script>
const searchBox=document.getElementById("finding-search");
const severityBox=document.getElementById("severity-filter");
const findingRows=[...document.querySelectorAll("#findings-table tbody tr")];
function filterFindings() {{
  const query=searchBox.value.trim().toLowerCase();
  const severity=severityBox.value;
  for (const row of findingRows) {{
    const matchesText=row.textContent.toLowerCase().includes(query);
    const matchesSeverity=!severity || row.cells[0]?.textContent.trim()===severity;
    row.hidden=!(matchesText && matchesSeverity);
  }}
}}
searchBox.addEventListener("input",filterFindings);
severityBox.addEventListener("change",filterFindings);
</script>
<section class="card"><h2>Network inventory</h2><table><thead><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th><th>Version</th><th>State</th></tr></thead><tbody>{''.join(service_rows)}</tbody></table>
<p class="muted">Observed host-to-service relationships are not a routed network topology.</p></section>
<section class="card"><h2>DNS relationships</h2><table><thead><tr><th>Owner</th><th>Record</th><th>Target</th><th>Value</th></tr></thead><tbody>{''.join(
    "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
        row.get("source"), row.get("record_type"), row.get("target"), row.get("value")
    )) + "</tr>" for row in report["network_inventory"].get("dns_relationships", [])
) or '<tr><td colspan="4">No DNS relationships were recorded.</td></tr>'}</tbody></table></section>
<details class="card"><summary>Full machine-readable report</summary><pre>{raw}</pre></details>
</main></body></html>"""


def _filter_report_findings(report: Dict[str, Any], severities: Optional[Iterable[str]]) -> Dict[str, Any]:
    """Apply one validated severity filter to the canonical finding list."""
    if severities is None:
        return report
    try:
        values = [severities] if isinstance(severities, str) else list(severities)
    except TypeError as exc:
        raise ValueError("severities must be an iterable of severity names") from exc
    allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
    normalized = {str(value).strip().upper() for value in values}
    if not normalized or not normalized.issubset(allowed):
        raise ValueError("severities must contain one or more of CRITICAL, HIGH, MEDIUM, LOW, INFO, or UNKNOWN")
    def filter_nested(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in list(value.items()):
                if key in {"findings", "vulnerabilities"} and isinstance(child, list):
                    value[key] = [
                        item for item in child
                        if normalize_finding(item).get("severity", "UNKNOWN") in normalized
                    ]
                else:
                    filter_nested(child)
        elif isinstance(value, list):
            for child in value:
                filter_nested(child)

    filter_nested(report)
    report["findings"] = [
        row for row in report.get("findings", [])
        if str(row.get("severity", "UNKNOWN")).upper() in normalized
    ]
    summary = report.setdefault("executive_summary", {})
    by_severity: Dict[str, int] = {}
    by_classification: Dict[str, int] = {}
    for row in report["findings"]:
        severity = str(row.get("severity", "UNKNOWN"))
        classification = str(row.get("classification", "Informational"))
        by_severity[severity] = by_severity.get(severity, 0) + 1
        by_classification[classification] = by_classification.get(classification, 0) + 1
    summary["findings_total"] = len(report["findings"])
    summary["findings_by_severity"] = by_severity
    summary["findings_by_classification"] = by_classification
    report["export_filter"] = {"severity": sorted(normalized)}
    return report


def write_report(
    report: Dict[str, Any],
    output_path: Any,
    report_format: Optional[str] = None,
    *,
    severities: Optional[Iterable[str]] = None,
    overwrite: bool = False,
) -> str:
    path, fmt = validate_output_destination(output_path, report_format, overwrite=overwrite)
    prepared = _filter_report_findings(prepare_report(report), severities)
    if fmt == "json":
        return atomic_write_json(path, prepared, overwrite=overwrite)
    if fmt == "html":
        return atomic_write_text(path, _html(prepared), overwrite=overwrite)
    if fmt == "markdown":
        return atomic_write_text(path, _markdown(prepared), overwrite=overwrite)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["Record Type", "Target", "Port", "Protocol", "Service", "Severity", "Classification", "Finding", "CVE", "Evidence", "Remediation"])
    for row in _service_rows(prepared):
        writer.writerow([
            "service", safe_csv_cell(row.get("target")), safe_csv_cell(row.get("port")),
            safe_csv_cell(row.get("protocol") or prepared.get("scan_type")),
            safe_csv_cell(row.get("service")), "", "", "", "", "", "",
        ])
    for row in prepared["findings"]:
        writer.writerow([
            "finding", safe_csv_cell(row.get("target")), safe_csv_cell(row.get("port")),
            "", safe_csv_cell(row.get("service")), safe_csv_cell(row.get("severity")),
            safe_csv_cell(row.get("classification")), safe_csv_cell(row.get("title")),
            safe_csv_cell(row.get("cve")),
            safe_csv_cell(json.dumps(row.get("evidence"), ensure_ascii=False, default=str)),
            safe_csv_cell(row.get("remediation")),
        ])
    return atomic_write_text(path, stream.getvalue(), overwrite=overwrite)
