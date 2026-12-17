"""SMB1/SMB2/SMB3 negotiation and optional anonymous share discovery."""
from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
from typing import Any, Dict, List, Optional

MAX_SMB_FRAME = 1024 * 1024
SMB2_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    if size < 0 or size > MAX_SMB_FRAME:
        raise ValueError("Invalid SMB read length")
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("SMB peer closed connection mid-frame")
        data.extend(chunk)
    return bytes(data)


def _nbss_packet(payload: bytes) -> bytes:
    if len(payload) > 0xFFFFFF:
        raise ValueError("SMB NetBIOS frame is too large")
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _recv_nbss(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 4)
    if header[0] != 0x00:
        raise ValueError("Unexpected NetBIOS Session Service packet type")
    size = int.from_bytes(header[1:4], "big")
    if size < 32 or size > MAX_SMB_FRAME:
        raise ValueError("Invalid SMB NetBIOS frame size")
    return _recv_exact(sock, size)


def _smb1_negotiate_request() -> bytes:
    dialects = b"".join(b"\x02" + name + b"\x00" for name in (
        b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???"
    ))
    header = (
        b"\xffSMB" + b"\x72" + b"\x00" * 4 + b"\x18"
        + struct.pack("<H", 0xC853) + b"\x00\x00" + b"\x00" * 8
        + b"\x00\x00" + b"\xff\xff" + b"\x00\x00" + b"\x00\x00" + b"\x01\x00"
    )
    body = b"\x00" + struct.pack("<H", len(dialects)) + dialects
    if len(header) != 32:
        raise AssertionError("Invalid SMB1 header size")
    return _nbss_packet(header + body)


def _parse_smb1_negotiate_response(packet: bytes) -> bool:
    if len(packet) < 35 or packet[:4] != b"\xffSMB" or packet[4] != 0x72:
        return False
    status = struct.unpack_from("<I", packet, 5)[0]
    flags = packet[9]
    return status == 0 and bool(flags & 0x80)


def _smb2_negotiate_request() -> bytes:
    header = struct.pack(
        "<4sHHIHHIIQIIQ16s",
        b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 1, 0xFEFF, 0, 0, b"\x00" * 16,
    )
    dialects = b"".join(struct.pack("<H", value) for value in SMB2_DIALECTS)
    needs_context = 0x0311 in SMB2_DIALECTS
    if needs_context:
        salt = os.urandom(32)
        preauth_data = struct.pack("<HHH", 1, len(salt), 1) + salt
        negotiate_context = struct.pack("<HHI", 0x0001, len(preauth_data), 0) + preauth_data
        base_offset = 64 + 36 + len(dialects)
        context_offset = (base_offset + 7) & ~7
        padding = b"\x00" * (context_offset - base_offset)
        context_count = 1
    else:
        negotiate_context = b""
        padding = b""
        context_offset = 0
        context_count = 0
    body = struct.pack(
        "<HHHHI16sIHH",
        36, len(SMB2_DIALECTS), 0x0001, 0, 0, b"SpectraScan-1234",
        context_offset, context_count, 0,
    )
    return _nbss_packet(header + body + dialects + padding + negotiate_context)


def _parse_smb2_negotiate_response(packet: bytes) -> Optional[int]:
    """Return the selected dialect, or None for a malformed/error response."""
    if len(packet) < 4 + 64 + 2 or packet[:4] != b"\xfeSMB":
        return None
    structure_size = struct.unpack_from("<H", packet, 4)[0]
    status = struct.unpack_from("<I", packet, 8)[0]
    command = struct.unpack_from("<H", packet, 12)[0]
    if structure_size != 64 or status != 0 or command != 0:
        return None
    body_offset = 64
    body_size = struct.unpack_from("<H", packet, body_offset)[0]
    if body_size != 65 or len(packet) < body_offset + body_size:
        return None
    return struct.unpack_from("<H", packet, body_offset + 4)[0]


class SMBEnumerator:
    DEFAULT_PORTS = [139, 445]

    @staticmethod
    def check_open(ip: str, port: int = 445, timeout: float = 3.0) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False

    @staticmethod
    def negotiate_smb(ip: str, port: int = 445, timeout: float = 5.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "port": port, "open": False, "smb1": False, "smb2": False, "smb3": False,
            "dialect": None, "os": "Unknown", "hostname": "Unknown",
            "domain": "Unknown", "anonymous": False,
        }
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                result["open"] = True
                sock.sendall(_smb1_negotiate_request())
                response = _recv_nbss(sock)
                result["smb1"] = _parse_smb1_negotiate_response(response)
        except (OSError, ValueError, ConnectionError):
            pass
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                result["open"] = True
                sock.sendall(_smb2_negotiate_request())
                response = _recv_nbss(sock)
                dialect = _parse_smb2_negotiate_response(response)
                if dialect is not None:
                    result["dialect"] = f"0x{dialect:04x}"
                    result["smb2"] = dialect in (0x0202, 0x0210)
                    result["smb3"] = dialect in (0x0300, 0x0302, 0x0311)
        except (OSError, ValueError, ConnectionError, struct.error):
            pass
        return result

    @staticmethod
    def enumerate_with_impacket(ip: str, port: int = 445, timeout: float = 5.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "method": "impacket", "shares": [], "users": [], "groups": [],
            "anonymous": False,
        }
        try:
            from impacket.smbconnection import SMBConnection
        except ImportError:
            result["error"] = "impacket not installed"
            return result
        connection = None
        try:
            connection = SMBConnection(ip, ip, sess_port=port, timeout=timeout)
            connection.login("", "")
            result["anonymous"] = True
            result["hostname"] = connection.getRemoteName()
            result["os"] = connection.getServerOS()
            result["domain"] = connection.getServerDomain()
            shares = connection.listShares()
            result["shares"] = [
                str(item.get("shi1_netname", "")).rstrip("\x00")
                for item in shares if item.get("shi1_netname")
            ]
            try:
                result["users"] = list(connection.listUsers())
            except Exception:
                result["users"] = []
        except Exception as exc:
            result["error"] = type(exc).__name__
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
        return result

    @staticmethod
    def enumerate_with_tools(ip: str, timeout: float = 30.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {"method": "subprocess", "shares": [], "os": "Unknown"}
        enum4linux = shutil.which("enum4linux")
        if enum4linux:
            try:
                proc = subprocess.run(
                    [enum4linux, "-a", ip], capture_output=True, text=True,
                    timeout=min(timeout, 120), check=False,
                )
                for line in proc.stdout.splitlines():
                    if "OS:" in line and result["os"] == "Unknown":
                        result["os"] = line.partition("OS:")[2].strip() or "Unknown"
                    if "Domain:" in line and result["os"] == "Unknown":
                        result["os"] = line.strip()
                    if "|" in line:
                        candidate = line.partition("|")[0].strip()
                        if candidate and candidate.lower() not in {"sharename", "workgroup"} and set(candidate) != {"-"}:
                            result["shares"].append(candidate)
            except (OSError, subprocess.TimeoutExpired) as exc:
                result["enum4linux_error"] = type(exc).__name__

        smbclient = shutil.which("smbclient")
        if not result["shares"] and smbclient:
            try:
                proc = subprocess.run(
                    [smbclient, "-L", ip, "-N"], capture_output=True, text=True,
                    timeout=min(timeout, 30), check=False,
                )
                in_table = False
                for line in proc.stdout.splitlines():
                    if "Sharename" in line and "Type" in line:
                        in_table = True
                        continue
                    if in_table:
                        stripped = line.strip()
                        if not stripped or set(stripped) <= {"-", " "}:
                            continue
                        parts = stripped.split()
                        if len(parts) >= 2 and parts[1].lower() in {"disk", "ipc", "print"}:
                            result["shares"].append(parts[0])
            except (OSError, subprocess.TimeoutExpired) as exc:
                result["smbclient_error"] = type(exc).__name__
        result["shares"] = list(dict.fromkeys(result["shares"]))
        return result

    @staticmethod
    def scan(ip: str, port: int = 445, timeout: float = 5.0) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "module": "smb", "target": ip, "port": port, "open": False,
            "versions": [], "dialect": None, "os": "Unknown", "shares": [],
            "anonymous": False, "vulnerabilities": [], "observations": [],
        }
        if not SMBEnumerator.check_open(ip, port, timeout=min(timeout, 3.0)):
            return result
        result["open"] = True

        # Always negotiate the wire protocol: an anonymous-login failure must not
        # suppress SMB version and dialect detection.
        if port == 445:
            negotiation = SMBEnumerator.negotiate_smb(ip, port, timeout)
            result["dialect"] = negotiation.get("dialect")
            for key, label in (("smb1", "SMB1"), ("smb2", "SMB2"), ("smb3", "SMB3")):
                if negotiation.get(key):
                    result["versions"].append(label)

        impacket_result = SMBEnumerator.enumerate_with_impacket(ip, port, timeout)
        if impacket_result.get("anonymous"):
            result.update({
                "anonymous": True, "shares": impacket_result.get("shares", []),
                "os": impacket_result.get("os") or result["os"],
                "hostname": impacket_result.get("hostname"),
                "domain": impacket_result.get("domain"),
            })
        else:
            if impacket_result.get("error") not in (None, "impacket not installed"):
                result["impacket_note"] = impacket_result["error"]
            fallback = SMBEnumerator.enumerate_with_tools(ip)
            result["shares"] = fallback.get("shares", [])
            if fallback.get("os") and fallback["os"] != "Unknown":
                result["os"] = fallback["os"]
            if result["versions"]:
                result["observations"].append("SMB dialect negotiation completed; anonymous session setup was not accepted.")

        if result["anonymous"]:
            result["vulnerabilities"].append({
                "name": "Anonymous SMB access allowed", "severity": "HIGH", "cve": "N/A",
            })
        sensitive_tokens = ("BACKUP", "C$", "ADMIN$", "ROOT")
        for share in result["shares"]:
            share_name = str(share)
            upper = share_name.upper()
            if any(token in upper for token in sensitive_tokens):
                result["observations"].append(
                    f"Potentially sensitive share name observed: {share_name}. Share permissions were not verified."
                )
        if "SMB1" in result["versions"]:
            result["observations"].append(
                "SMB1 is enabled. Protocol availability alone does not confirm MS17-010/EternalBlue exposure."
            )
        return result
