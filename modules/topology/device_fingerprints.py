"""Explainable device classification from independent network fingerprints."""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional


def classify_device_fingerprint(*, hostname: Optional[str] = None,
                                vendor: Optional[str] = None,
                                mac_address: Optional[str] = None,
                                services: tuple[str, ...] | list[str] = (),
                                banners: tuple[str, ...] | list[str] = (),
                                protocols: tuple[str, ...] | list[str] = (),
                                oui_vendors: Optional[Mapping[str, str]] = None) -> tuple[str, float, tuple[str, ...]]:
    """Return a conservative class, confidence and human-readable evidence rules.

    OUI attribution is only performed against a caller-supplied, locally trusted
    mapping; the module does not claim that a partial built-in vendor table is
    authoritative or fetch MAC databases at runtime.
    """
    if not isinstance(services, (tuple, list)) or not isinstance(banners, (tuple, list)) or not isinstance(protocols, (tuple, list)):
        raise ValueError("service, banner and protocol fingerprints must be arrays")
    normalized_mac = re.sub(r"[^0-9a-f]", "", str(mac_address or "").lower())
    mac_vendor = None
    if len(normalized_mac) == 12 and oui_vendors:
        prefix = normalized_mac[:6].upper()
        normalized_ouis = {re.sub(r"[^0-9a-f]", "", str(key)).upper()[:6]: value
                           for key, value in oui_vendors.items() if isinstance(value, str)}
        mac_vendor = normalized_ouis.get(prefix)
    vendor_text = " ".join(str(x) for x in (vendor, mac_vendor) if x).lower()
    host_text = str(hostname or "").lower()
    service_text = " ".join(str(x).lower() for x in services)
    banner_text = " ".join(str(x).lower() for x in banners)
    protocol_text = " ".join(str(x).lower() for x in protocols)
    evidence: list[str] = []
    scores: dict[str, float] = {}

    def add(kind: str, score: float, reason: str) -> None:
        scores[kind] = scores.get(kind, 0.0) + score
        evidence.append(reason)

    combined = " ".join((host_text, vendor_text, service_text, banner_text, protocol_text))
    rules = (
        ("firewall", r"firewall|palo alto|fortinet|fortigate|checkpoint|opnsense|pfsense", 0.88, "firewall product fingerprint"),
        ("router", r"router|gateway|mikrotik|routeros|cisco ios|juniper junos", 0.86, "routing platform fingerprint"),
        ("switch", r"switch|catalyst|arubaos|procurve|ethernet switch", 0.84, "switch platform fingerprint"),
        ("access_point", r"access.?point|wireless controller|ubiquiti|unifi|aironet|wlan", 0.83, "wireless infrastructure fingerprint"),
        ("printer", r"printer|ipp|jetdirect|printer.?status|pjl", 0.86, "printing protocol fingerprint"),
        ("camera", r"camera|onvif|rtsp|hikvision|dahua|axis communications", 0.82, "video surveillance fingerprint"),
        ("phone", r"voip|sip phone|polycom|yealink|grandstream|smartphone", 0.82, "voice endpoint fingerprint"),
        ("server", r"server|openssh|microsoft-iis|apache/|nginx/|postgresql|mysql|redis", 0.72, "server service/banner fingerprint"),
        ("workstation", r"windows workstation|desktop|laptop|workstation|smb workstation", 0.70, "endpoint operating-system fingerprint"),
    )
    for kind, pattern, score, reason in rules:
        if re.search(pattern, combined):
            add(kind, score, reason)
    if "snmp" in protocol_text or "161/udp" in service_text:
        add("network_appliance", 0.55, "SNMP management protocol")
    if "ssh" in service_text and any(x in service_text for x in ("http", "https")):
        add("server", 0.15, "SSH and web service combination")
    if mac_vendor:
        evidence.append("MAC OUI vendor: " + str(mac_vendor)[:100])
    if not scores:
        return "unknown", 0.0, ("insufficient independent fingerprints",)
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    best, score = ranked[0]
    # Require either two independent indicators or one high-specificity protocol.
    unique_rules = len(set(evidence))
    confidence = min(0.97, score / (1.0 + max(0, len(ranked) - 1) * 0.18))
    if confidence < 0.62 or (unique_rules < 2 and score < 0.82):
        return "unknown", round(confidence, 2), tuple(dict.fromkeys(evidence))
    return best, round(confidence, 2), tuple(dict.fromkeys(evidence))


def classify_os_fingerprint(*, ttl: Optional[int] = None,
                            tcp_window: Optional[int] = None,
                            tcp_options: tuple[str, ...] | list[str] = (),
                            service_banners: tuple[str, ...] | list[str] = ()) -> tuple[str, float, tuple[str, ...]]:
    """Infer a broad OS family only when independent observations agree.

    TTL and TCP-window defaults are shared by many stacks and may be changed by
    middleboxes. This is a confidence-scored hint, never a definitive OS claim.
    """
    if ttl is not None and (isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 255):
        raise ValueError("ttl must be an integer between 1 and 255")
    if tcp_window is not None and (isinstance(tcp_window, bool) or not isinstance(tcp_window, int)
                                   or not 0 <= tcp_window <= 0xFFFFFFFF):
        raise ValueError("tcp_window must be an unsigned 32-bit integer")
    if not isinstance(tcp_options, (tuple, list)) or not isinstance(service_banners, (tuple, list)):
        raise ValueError("TCP options and service banners must be arrays")
    if any(not isinstance(item, str) or len(item) > 256 for item in (*tcp_options, *service_banners)):
        raise ValueError("fingerprint strings must be bounded strings")

    scores: dict[str, float] = {}
    evidence: list[str] = []

    def add(family: str, weight: float, reason: str) -> None:
        scores[family] = scores.get(family, 0.0) + weight
        evidence.append(reason)

    if ttl is not None:
        if ttl <= 64:
            add("linux_unix", 0.30, "TTL is consistent with a 64-hop initial TTL")
        elif ttl <= 128:
            add("windows", 0.30, "TTL is consistent with a 128-hop initial TTL")
        else:
            add("network_appliance_or_unix", 0.25, "TTL is consistent with a 255-hop initial TTL")
    if tcp_window is not None:
        if tcp_window in {64240, 8192}:
            add("windows", 0.28, "TCP window is common in Windows network stacks")
        elif tcp_window in {29200, 5840}:
            add("linux_unix", 0.28, "TCP window is common in Linux/Unix network stacks")
    option_text = " ".join(x.casefold() for x in tcp_options)
    banner_text = " ".join(x.casefold() for x in service_banners)
    if "sack" in option_text and "timestamp" in option_text and "nop" in option_text:
        add("linux_unix", 0.20, "TCP option ordering is compatible with common Linux stacks")
    for index, banner in enumerate(service_banners):
        normalized_banner = banner.casefold()
        if any(marker in normalized_banner for marker in ("microsoft-iis", "windows server", "microsoft windows")):
            add("windows", 0.45, f"service banner {index + 1} identifies Microsoft Windows")
        if any(marker in normalized_banner for marker in ("ubuntu", "debian", "openssh", "linux", "freebsd")):
            add("linux_unix", 0.38, f"service banner {index + 1} identifies a Unix-like platform")
    if not scores:
        return "unknown", 0.0, ("insufficient OS fingerprint data",)
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    family, score = ranked[0]
    if len(set(evidence)) < 2 or score < 0.48:
        return "unknown", round(min(0.55, score), 2), tuple(dict.fromkeys(evidence))
    confidence = min(0.85, score / (1.0 + max(0, len(ranked) - 1) * 0.2))
    return family, round(confidence, 2), tuple(dict.fromkeys(evidence))


__all__ = ["classify_device_fingerprint", "classify_os_fingerprint"]

