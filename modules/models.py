"""Shared domain models for scan results, observations, findings and errors."""
from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    PARTIAL = "partial"


class FindingClassification(str, Enum):
    CONFIRMED = "Confirmed"
    LIKELY = "Likely"
    INFORMATIONAL = "Informational"


@dataclass(frozen=True)
class ScanError:
    category: str
    message: str
    target: Optional[str] = None
    port: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.category, str) or not self.category.strip():
            raise ValueError("scan error category must be a non-empty string")
        if not isinstance(self.message, str) or not self.message.strip():
            raise ValueError("scan error message must be a non-empty string")
        if self.port is not None and (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("scan error port must be an integer between 1 and 65535")

    def to_dict(self) -> Dict[str, Any]:
        row: Dict[str, Any] = {
            "category": self.category.strip()[:80],
            "message": self.message.strip()[:500],
        }
        if self.target:
            row["target"] = str(self.target)[:500]
        if self.port is not None:
            row["port"] = self.port
        return row


@dataclass(frozen=True)
class ServiceObservation:
    target: str
    port: int
    protocol: str = "tcp"
    service_hint: str = "unknown"
    banner: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("observation target must be a non-empty string")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError("observation port must be an integer between 1 and 65535")
        if not isinstance(self.protocol, str) or self.protocol.lower() not in {"tcp", "udp"}:
            raise ValueError("observation protocol must be tcp or udp")

    def to_dict(self) -> Dict[str, Any]:
        target = self.target.strip()[:500]
        protocol = self.protocol.lower()
        title = f"{protocol.upper()} port {self.port}"
        seed = "|".join((target.lower(), str(self.port), "", title.casefold()))
        identifier = hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:20]
        evidence: List[Any] = [{
            "type": "connection",
            "protocol": protocol,
            "port": self.port,
            "state": "open",
            "meaning": "The target accepted a connection on this port.",
        }]
        banner = str(self.banner or "").strip()[:500]
        if banner:
            evidence.append({
                "type": "banner",
                "value": banner,
                "meaning": "Unverified service banner supplied by the remote endpoint.",
            })
        return {
            "id": identifier,
            "type": "service_observation",
            "title": f"{protocol.upper()} port {self.port} reachable",
            "target": target,
            "port": self.port,
            "service_hint": str(self.service_hint or "unknown").strip()[:120] or "unknown",
            "classification": FindingClassification.INFORMATIONAL.value,
            "confidence": "low" if not banner else "medium",
            "evidence": evidence,
            "vulnerability_asserted": False,
        }


@dataclass(frozen=True)
class VulnerabilityFinding:
    id: str
    title: str
    target: str
    port: Optional[int]
    service: str
    cve: Optional[str]
    severity: str
    classification: str
    confidence: str
    evidence: List[Any]
    remediation: str
    source: str
    ports: List[int]
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "VulnerabilityFinding":
        standard = {
            "id", "title", "target", "port", "service", "cve", "severity",
            "classification", "confidence", "evidence", "remediation", "source", "ports",
        }
        return cls(
            id=str(value.get("id") or ""),
            title=str(value.get("title") or ""),
            target=str(value.get("target") or ""),
            port=value.get("port"),
            service=str(value.get("service") or ""),
            cve=str(value["cve"]) if value.get("cve") else None,
            severity=str(value.get("severity") or "INFO"),
            classification=str(value.get("classification") or FindingClassification.INFORMATIONAL.value),
            confidence=str(value.get("confidence") or "low"),
            evidence=list(value.get("evidence") or []),
            remediation=str(value.get("remediation") or ""),
            source=str(value.get("source") or ""),
            ports=list(value.get("ports") or []),
            metadata={key: item for key, item in value.items() if key not in standard},
        )

    def to_dict(self) -> Dict[str, Any]:
        row = dict(self.metadata)
        row.update({
            "id": self.id,
            "title": self.title,
            "target": self.target,
            "port": self.port,
            "service": self.service,
            "cve": self.cve,
            "severity": self.severity,
            "classification": self.classification,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
            "source": self.source,
            "ports": list(self.ports),
        })
        return row


@dataclass(frozen=True)
class ScanResult:
    target: str
    scan_type: str
    scan_id: str
    status: str | ScanStatus
    resolved_ip: Optional[str] = None
    timestamp: float | str = field(default_factory=time.time)
    duration: float = 0.0
    errors: List[Dict[str, Any]] = field(default_factory=list)
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        status = self.status.value if isinstance(self.status, ScanStatus) else str(self.status)
        try:
            duration = float(self.duration)
        except (TypeError, ValueError, OverflowError):
            duration = 0.0
        if not math.isfinite(duration) or duration < 0:
            duration = 0.0
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "scan_type": self.scan_type,
            "timestamp": self.timestamp,
            "duration": duration,
            "scan_id": self.scan_id,
            "status": status,
            "errors": list(self.errors),
            "open_ports": list(self.open_ports),
            "vulnerabilities": list(self.vulnerabilities),
        }
