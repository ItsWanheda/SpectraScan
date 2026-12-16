"""Read-only SIP OPTIONS discovery with explicit response parsing."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, List, Optional

MAX_RESPONSE_BYTES = 65536
STATUS_RE = re.compile(r"^SIP/2\.0\s+(\d{3})(?:\s+(.*))?$", re.IGNORECASE)


def _parse_sip_response(data: bytes) -> Dict[str, Any]:
    if not data or len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("Empty or oversized SIP response")
    text = data.decode("latin-1")
    if "\r\n\r\n" not in text:
        raise ValueError("SIP response is missing its header terminator")
    header_text = text.split("\r\n\r\n", 1)[0]
    lines = header_text.split("\r\n")
    match = STATUS_RE.fullmatch(lines[0].strip()) if lines else None
    if not match:
        raise ValueError("Malformed SIP status line")
    headers: Dict[str, List[str]] = {}
    for line in lines[1:]:
        if not line or line[0] in " \t":
            raise ValueError("Malformed SIP header line")
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise ValueError("Malformed SIP header")
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    allow_values = headers.get("allow", [])
    methods = []
    for value in allow_values:
        methods.extend(item.strip().upper() for item in value.split(",") if item.strip())
    return {
        "status_code": int(match.group(1)),
        "reason": match.group(2) or "",
        "headers": headers,
        "server": (headers.get("server") or [None])[0],
        "methods": sorted(set(methods)),
        "supported": sorted(set(
            item.strip() for value in headers.get("supported", [])
            for item in value.split(",") if item.strip()
        )),
        "auth_required": int(match.group(1)) == 401 or int(match.group(1)) == 407,
    }


class SIPEnumerator:
    DEFAULT_PORT = 5060

    @staticmethod
    def check_vulnerabilities(methods: List[str], auth_required: bool = False) -> List[Dict[str, Any]]:
        """Report unusual advertised methods as informational attack-surface evidence only."""
        advertised = sorted({str(method).upper() for method in methods})
        review_methods = {"PUBLISH", "REFER", "MESSAGE", "SUBSCRIBE", "NOTIFY", "INFO", "UPDATE"}
        exposed = sorted(review_methods.intersection(advertised))
        if not exposed:
            return []
        return [{
            "name": "Additional SIP request methods advertised",
            "severity": "INFO",
            "confidence": "low",
            "status": "potential",
            "evidence": (
                "SIP OPTIONS advertised: " + ", ".join(exposed)
                + ". Method advertisement does not prove the server accepts unauthenticated requests."
            ),
            "authentication_challenged": bool(auth_required),
        }]

    @staticmethod
    def _request(ip: str, port: int, transport: str) -> bytes:
        try:
            address = ipaddress.ip_address(ip)
            host = f"[{ip}]" if address.version == 6 else ip
        except ValueError:
            host = ip
        branch = "z9hG4bK-spectrascan"
        return (
            f"OPTIONS sip:{host} SIP/2.0\r\n"
            f"Via: SIP/2.0/{transport} {host}:{port};branch={branch}\r\n"
            "Max-Forwards: 1\r\n"
            f"To: <sip:{host}>\r\n"
            f"From: <sip:spectrascan@{host}>;tag=spectrascan\r\n"
            f"Call-ID: spectrascan-{port}@{host}\r\n"
            "CSeq: 1 OPTIONS\r\n"
            f"Contact: <sip:spectrascan@{host}:{port}>\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode("ascii", errors="replace")

    @staticmethod
    def check_open(ip: str, port: int = 5060, timeout: float = 3.0) -> bool:
        return bool(SIPEnumerator.options_request(ip, port, use_tcp=False, timeout=timeout).get("open"))

    @staticmethod
    def options_request(
        ip: str, port: int = 5060, use_tcp: bool = False, timeout: float = 5.0
    ) -> Dict[str, Any]:
        transport = "TCP" if use_tcp else "UDP"
        result: Dict[str, Any] = {
            "open": False, "transport": transport, "status_code": None,
            "server": None, "methods": [], "supported": [], "headers": {},
            "auth_required": None,
        }
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock_type = socket.SOCK_STREAM if use_tcp else socket.SOCK_DGRAM
        request = SIPEnumerator._request(ip, port, transport)
        try:
            with socket.socket(family, sock_type) as sock:
                sock.settimeout(timeout)
                if use_tcp:
                    sock.connect((ip, port))
                    sock.sendall(request)
                    chunks = bytearray()
                    while len(chunks) < MAX_RESPONSE_BYTES and b"\r\n\r\n" not in chunks:
                        part = sock.recv(min(4096, MAX_RESPONSE_BYTES - len(chunks)))
                        if not part:
                            break
                        chunks.extend(part)
                    response = bytes(chunks)
                else:
                    sock.sendto(request, (ip, port))
                    response, _ = sock.recvfrom(MAX_RESPONSE_BYTES)
            parsed = _parse_sip_response(response)
            result.update(parsed)
            result["open"] = True
        except (OSError, ValueError) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    @staticmethod
    def scan(ip: str, port: int = 5060, timeout: float = 5.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "module": "sip", "target": ip, "port": port, "open": False,
            "server": None, "methods": [], "supported": [], "vulnerabilities": [],
            "observations": [],
        }
        response = SIPEnumerator.options_request(ip, port, use_tcp=False, timeout=timeout)
        if not response.get("open"):
            response = SIPEnumerator.options_request(ip, port, use_tcp=True, timeout=timeout)
        if not response.get("open"):
            result["error"] = response.get("error", "No valid SIP OPTIONS response")
            return result
        result.update({
            "open": True, "transport": response["transport"],
            "status_code": response["status_code"], "server": response.get("server"),
            "methods": response.get("methods", []), "supported": response.get("supported", []),
            "auth_required": response.get("auth_required", False),
        })
        if result["methods"]:
            result["observations"].append(
                "SIP Allow header advertised: " + ", ".join(result["methods"])
            )
        result["vulnerabilities"] = SIPEnumerator.check_vulnerabilities(
            result["methods"], auth_required=bool(result["auth_required"])
        )
        return result
