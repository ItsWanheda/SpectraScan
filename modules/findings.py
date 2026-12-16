"""Canonical finding and observation normalization for SpectraScan."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

_REMEDIATION = (
    "Validate the service identity and exposure, review vendor security guidance, "
    "and apply supported updates or compensating controls as appropriate."
)


def _text(value: Any, limit: int = 2000) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _evidence_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return [item for item in value if item not in (None, "", [], {})][:50]
    if isinstance(value, tuple):
        return [item for item in value if item not in (None, "", [], {})][:50]
    if isinstance(value, dict):
        return [value]
    text = _text(value)
    return [text] if text else []


def _classification(value: Any, evidence: List[Any], verified: bool = False) -> str:
    raw = _text(value).lower().replace("-", "_")
    if raw in {"confirmed", "verified"} and evidence and verified:
        return "Confirmed"
    if raw in {"likely", "potential", "probable", "suspected", "confirmed", "verified"} and evidence:
        return "Likely"
    return "Informational"


def _stable_id(target: str, port: Any, cve: str, title: str) -> str:
    seed = "|".join((target.lower(), str(port or ""), cve.lower(), title.casefold()))
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:20]


def normalize_finding(finding: Any, default_target: Optional[str] = None) -> Dict[str, Any]:
    """Normalize legacy module findings without upgrading weak evidence."""
    raw = dict(finding) if isinstance(finding, dict) else {"title": _text(finding)}
    title = _text(
        raw.get("title") or raw.get("vulnerability") or raw.get("name")
        or raw.get("description") or "Unclassified security observation",
        500,
    )
    target = _text(raw.get("target") or default_target, 500)
    port = raw.get("port")
    try:
        port = int(port) if port is not None else None
        if port is not None and not 1 <= port <= 65535:
            port = None
    except (TypeError, ValueError, OverflowError):
        port = None
    cve = _text(raw.get("cve"), 80)
    evidence = _evidence_list(raw.get("evidence"))
    verification = raw.get("verification")
    verified = (
        raw.get("verified") is True
        or (isinstance(verification, dict) and verification.get("verified") is True)
        or any(isinstance(item, dict) and item.get("verified") is True for item in evidence)
    )
    classification = _classification(
        raw.get("classification") or raw.get("status"),
        evidence,
        verified=verified,
    )

    severity = _text(raw.get("severity") or "INFO", 20).upper()
    if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}:
        severity = "UNKNOWN"
    if classification == "Informational":
        severity = "INFO"

    remediation = _text(raw.get("remediation") or raw.get("recommendation"), 2000) or _REMEDIATION
    raw_ports = raw.get("ports")
    if not isinstance(raw_ports, (list, tuple, set)):
        raw_ports = []
    affected_ports = {port} if port is not None else set()
    for candidate in raw_ports:
        try:
            candidate_port = int(candidate)
        except (TypeError, ValueError, OverflowError):
            continue
        if not isinstance(candidate, bool) and 1 <= candidate_port <= 65535:
            affected_ports.add(candidate_port)
    normalized = dict(raw)
    normalized.update({
        "id": _text(raw.get("id") or raw.get("finding_id"))
              or _stable_id(target, None, cve, title),
        "ports": sorted(affected_ports),
        "title": title,
        "target": target,
        "port": port,
        "service": _text(raw.get("service"), 200),
        "cve": cve or None,
        "severity": severity,
        "classification": classification,
        "confidence": "high" if classification == "Confirmed" else (
            "medium" if classification == "Likely" else "low"
        ),
        "evidence": evidence or [
            "The source module did not provide verifiable evidence; treat this as an informational lead."
        ],
        "remediation": remediation,
        "source": _text(raw.get("source") or raw.get("module") or "protocol-module", 120),
    })
    return normalized


def deduplicate_findings(findings: Iterable[Any], default_target: Optional[str] = None) -> List[Dict[str, Any]]:
    """Deduplicate equivalent findings and merge their distinct evidence."""
    merged: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        row = normalize_finding(item, default_target=default_target)
        key = "|".join((
            row["target"].lower(),
            str(row.get("cve") or "").lower(),
            row["title"].casefold(),
        ))
        row["ports"] = sorted(set(row.get("ports") or []))
        existing = merged.get(key)
        if existing is None:
            merged[key] = row
            continue
        ports = set(existing.get("ports", [])) | set(row.get("ports", []))
        existing["ports"] = sorted(ports)
        if existing.get("port") is None and existing["ports"]:
            existing["port"] = existing["ports"][0]
        evidence = existing["evidence"]
        markers = {json.dumps(value, sort_keys=True, default=str) for value in evidence}
        for entry in row["evidence"]:
            marker = json.dumps(entry, sort_keys=True, default=str)
            if marker not in markers:
                evidence.append(entry)
                markers.add(marker)
        if existing["classification"] != "Confirmed" and row["classification"] == "Confirmed":
            existing["classification"] = "Confirmed"
            existing["confidence"] = "high"
            existing["severity"] = row["severity"]
        elif existing["classification"] == "Informational" and row["classification"] == "Likely":
            existing["classification"] = "Likely"
            existing["confidence"] = "medium"
            existing["severity"] = row["severity"]
    return sorted(merged.values(), key=lambda row: (
        row["target"], row.get("port") or 0, row["title"].casefold()
    ))


def create_port_observation(target: str, port: int, protocol: str, service_hint: str, banner: str = "") -> Dict[str, Any]:
    """Represent an open port as an observation, never as a vulnerability."""
    evidence: List[Any] = [{
        "type": "connection",
        "protocol": protocol.lower(),
        "port": int(port),
        "state": "open",
        "meaning": "The target accepted a connection on this port.",
    }]
    if banner:
        evidence.append({
            "type": "banner",
            "value": _text(banner, 500),
            "meaning": "Unverified service banner supplied by the remote endpoint.",
        })
    identity = _text(service_hint, 120) or "unknown"
    return {
        "id": _stable_id(_text(target), port, "", f"{protocol.upper()} port {port}"),
        "type": "service_observation",
        "title": f"{protocol.upper()} port {port} reachable",
        "target": _text(target, 500),
        "port": int(port),
        "service_hint": identity,
        "classification": "Informational",
        "confidence": "low" if not banner else "medium",
        "evidence": evidence,
        "vulnerability_asserted": False,
    }
