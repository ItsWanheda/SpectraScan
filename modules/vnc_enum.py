"""VNC/RFB service discovery with bounded, exact protocol reads."""
from __future__ import annotations

import re
import socket
import struct
from typing import Any, Dict

MAX_REASON_BYTES = 4096
MAX_DESKTOP_NAME = 4096
MAX_RFB_BANNER = 12

AUTH_TYPES = {
    1: "None", 2: "VNC", 5: "RA2", 6: "Tight", 16: "Ultra",
    18: "TLS", 19: "VeNCrypt", 20: "GTK-VNC_SASL",
    21: "MD5_NS_Auth", 30: "Apple30", 35: "RSA-AES", 36: "RSA-AES-256",
}


def _recv_exact(sock: socket.socket, size: int, maximum: int = MAX_DESKTOP_NAME + 24) -> bytes:
    if isinstance(size, bool) or size < 0 or size > maximum:
        raise ValueError("Invalid or oversized RFB read length")
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("RFB peer closed the connection mid-message")
        data.extend(chunk)
    return bytes(data)


def _read_server_init(sock: socket.socket) -> Dict[str, Any]:
    """Read the fixed ServerInit structure and its bounded desktop name."""
    header = _recv_exact(sock, 24, 24)
    width, height = struct.unpack_from(">HH", header, 0)
    name_length = struct.unpack_from(">I", header, 20)[0]
    if name_length > MAX_DESKTOP_NAME:
        raise ValueError("RFB desktop name exceeds the configured limit")
    name = _recv_exact(sock, name_length, MAX_DESKTOP_NAME).decode("utf-8", errors="replace")
    return {"desktop_width": width, "desktop_height": height, "desktop_name": name}


class VNCEnumerator:
    DEFAULT_PORT = 5900

    @staticmethod
    def check_open(ip: str, port: int = 5900, timeout: float = 3.0) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False

    @staticmethod
    def scan(ip: str, port: int = 5900, timeout: float = 5.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "module": "vnc", "target": ip, "port": port, "open": False,
            "version": None, "auth_types": [], "no_auth": False,
            "desktop_width": None, "desktop_height": None, "desktop_name": None,
            "vulnerabilities": [], "observations": [],
        }
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                result["open"] = True
                banner = _recv_exact(sock, MAX_RFB_BANNER, MAX_RFB_BANNER)
                if not re.fullmatch(rb"RFB [0-9]{3}\.[0-9]{3}\n", banner):
                    raise ValueError("Invalid RFB server banner")
                result["version"] = banner.decode("ascii")
                major, minor = (int(value) for value in re.findall(rb"[0-9]+", banner))
                # Negotiate the highest protocol version supported by this client.
                if major != 3 or minor < 3:
                    raise ValueError("Unsupported RFB protocol version")
                negotiated_minor = 8 if minor >= 8 else 7 if minor >= 7 else 3
                client_version = f"RFB 003.{negotiated_minor:03d}\n".encode("ascii")
                sock.sendall(client_version)

                if negotiated_minor == 3:
                    security_type = struct.unpack(">I", _recv_exact(sock, 4, 4))[0]
                    security_types = [] if security_type == 0 else [security_type]
                    if security_type == 0:
                        reason_size = struct.unpack(">I", _recv_exact(sock, 4, 4))[0]
                        if reason_size > MAX_REASON_BYTES:
                            raise ValueError("RFB rejection reason is oversized")
                        result["connection_error"] = _recv_exact(sock, reason_size, MAX_REASON_BYTES).decode(
                            "utf-8", errors="replace"
                        )
                        return result
                else:
                    count = _recv_exact(sock, 1, 1)[0]
                    if count == 0:
                        reason_size = struct.unpack(">I", _recv_exact(sock, 4, 4))[0]
                        if reason_size > MAX_REASON_BYTES:
                            raise ValueError("RFB rejection reason is oversized")
                        result["connection_error"] = _recv_exact(sock, reason_size, MAX_REASON_BYTES).decode(
                            "utf-8", errors="replace"
                        )
                        return result
                    security_types = list(_recv_exact(sock, count, 255))

                result["auth_types"] = [AUTH_TYPES.get(value, f"Unknown({value})") for value in security_types]
                result["no_auth"] = 1 in security_types
                if result["no_auth"]:
                    result["vulnerabilities"].append({
                        "name": "VNC server offers unauthenticated RFB access",
                        "severity": "CRITICAL", "cve": "N/A",
                        "evidence": "The server advertised security type None (1).",
                    })
                    if negotiated_minor != 3:
                        sock.sendall(b"\x01")  # Select None security; no credentials are sent.
                        security_result = struct.unpack(">I", _recv_exact(sock, 4, 4))[0]
                        if security_result != 0:
                            raise PermissionError("RFB server rejected None security")
                    # RFB 3.3 sends ServerInit immediately for None security.
                    sock.sendall(b"\x01")   # ClientInit: shared desktop.
                    desktop = _read_server_init(sock)
                    result.update(desktop)
                else:
                    result["observations"].append("The server requires an authentication method; no credentials were attempted.")
        except (OSError, ValueError, ConnectionError, struct.error) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        return result
