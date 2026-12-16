"""Read-only MySQL, PostgreSQL and Microsoft SQL Server handshakes."""
from __future__ import annotations

import socket
import ssl
import struct
from typing import Any, Dict, Tuple

MAX_DB_FRAME = 1024 * 1024


def _recv_exact(sock: socket.socket, size: int, maximum: int = MAX_DB_FRAME) -> bytes:
    if isinstance(size, bool) or size < 0 or size > maximum:
        raise ValueError("Invalid or oversized database frame length")
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Database peer closed connection mid-frame")
        data.extend(chunk)
    return bytes(data)


class MySQLEnumerator:
    DEFAULT_PORT = 3306

    @staticmethod
    def parse_handshake(packet: bytes):
        if len(packet) < 6 or packet[0] not in (9, 10):
            return None
        end = packet.find(b"\x00", 1)
        return packet[1:end].decode("ascii", errors="replace") if end > 1 else None

    @staticmethod
    def scan(ip: str, port: int = 3306) -> Dict[str, Any]:
        result = {"module": "mysql", "target": ip, "port": port, "open": False,
                  "version": None, "vulnerabilities": [], "observations": []}
        try:
            with socket.create_connection((ip, port), timeout=5) as sock:
                sock.settimeout(5)
                header = _recv_exact(sock, 4, 4)
                size = int.from_bytes(header[:3], "little")
                if not 6 <= size <= MAX_DB_FRAME:
                    raise ValueError("Invalid MySQL handshake length")
                packet = _recv_exact(sock, size)
            version = MySQLEnumerator.parse_handshake(packet)
            if version is None:
                raise ValueError("Unrecognized MySQL handshake")
            result["open"] = True
            result["version"] = version
            result["observations"].append("MySQL handshake detected; network exposure alone is not a confirmed vulnerability.")
        except (OSError, ValueError, ConnectionError) as exc:
            result["error"] = type(exc).__name__
        return result


class PostgreSQLEnumerator:
    DEFAULT_PORT = 5432

    @staticmethod
    def startup_message(user: str = "spectrascan", database: str = "postgres") -> bytes:
        body = struct.pack(">I", 196608) + (
            f"user\x00{user}\x00database\x00{database}\x00client_encoding\x00UTF8\x00\x00"
        ).encode()
        return struct.pack(">I", len(body) + 4) + body

    @staticmethod
    def scan(ip: str, port: int = 5432) -> Dict[str, Any]:
        result = {"module": "postgresql", "target": ip, "port": port, "open": False,
                  "ssl_supported": None, "tls_negotiated": False, "auth_required": None,
                  "version": None, "vulnerabilities": []}
        try:
            with socket.create_connection((ip, port), timeout=5) as raw:
                raw.settimeout(5)
                raw.sendall(struct.pack(">II", 8, 80877103))
                response = _recv_exact(raw, 1, 1)
                result["open"] = True
                result["ssl_supported"] = response == b"S"
                channel = raw
                if response == b"S":
                    context = ssl.create_default_context()
                    channel = context.wrap_socket(raw, server_hostname=ip)
                    result["tls_negotiated"] = True
                elif response != b"N":
                    result["error"] = "unexpected_ssl_response"
                    return result
                channel.sendall(PostgreSQLEnumerator.startup_message())
                kind = _recv_exact(channel, 1, 1)
                size = struct.unpack(">I", _recv_exact(channel, 4, 4))[0]
                if not 4 <= size <= MAX_DB_FRAME:
                    raise ValueError("Invalid PostgreSQL response length")
                payload = _recv_exact(channel, size - 4)
                if kind == b"R":
                    if len(payload) < 4:
                        raise ValueError("Truncated PostgreSQL authentication response")
                    result["auth_required"] = struct.unpack(">I", payload[:4])[0] != 0
                    result["auth_method_code"] = struct.unpack(">I", payload[:4])[0]
                elif kind == b"E":
                    result["auth_required"] = b"authentication" in payload.lower() or b"password" in payload.lower()
                    result["error_response_sample"] = payload.decode("utf-8", errors="replace")[:200]
                elif kind == b"Z":
                    result["auth_required"] = False
                else:
                    result["response_type"] = kind.decode("ascii", errors="replace")
        except (OSError, ValueError, ConnectionError, struct.error, ssl.SSLError) as exc:
            result["error"] = type(exc).__name__
        return result


class MSSQLEnumerator:
    """TDS PRELOGIN handshake with packet reassembly and version extraction."""
    DEFAULT_PORT = 1433
    ENCRYPTION = {0: "OFF", 1: "ON", 2: "NOT_SUP", 3: "REQUIRED", 4: "UNKNOWN"}

    @staticmethod
    def _build_prelogin_request() -> bytes:
        version = bytes((16, 0, 0, 0, 0, 0))
        encryption = b"\x00"
        thread_id = b"\x00\x00\x00\x01"
        table_size = 5 * 3 + 1
        version_offset = table_size
        encryption_offset = version_offset + len(version)
        thread_offset = encryption_offset + len(encryption)
        option_table = (
            b"\x00" + struct.pack(">HH", version_offset, len(version))
            + b"\x01" + struct.pack(">HH", encryption_offset, len(encryption))
            + b"\x03" + struct.pack(">HH", thread_offset, len(thread_id))
            + b"\xff"
        )
        payload = option_table + version + encryption + thread_id
        packet_length = 8 + len(payload)
        header = struct.pack(">BBHHBB", 0x12, 0x01, packet_length, 0, 1, 0)
        return header + payload

    @staticmethod
    def _parse_prelogin_response(payload: bytes) -> Dict[str, Any]:
        if not payload or len(payload) > MAX_DB_FRAME:
            raise ValueError("Empty or oversized TDS PRELOGIN response")
        options: Dict[int, bytes] = {}
        pos = 0
        while pos < len(payload):
            token = payload[pos]
            pos += 1
            if token == 0xFF:
                break
            if pos + 4 > len(payload):
                raise ValueError("Truncated TDS PRELOGIN option table")
            offset, length = struct.unpack_from(">HH", payload, pos)
            pos += 4
            if offset > len(payload) or length > len(payload) - offset:
                raise ValueError("TDS PRELOGIN option points outside the response")
            if token in options:
                raise ValueError("Duplicate TDS PRELOGIN option")
            options[token] = payload[offset:offset + length]
        result: Dict[str, Any] = {"version": None, "encryption": None, "instance_name": None}
        version = options.get(0x00)
        if version is not None:
            if len(version) != 6:
                raise ValueError("Invalid TDS PRELOGIN version length")
            major, minor, build, subbuild = struct.unpack(">BBHH", version)
            result["version"] = f"{major}.{minor}.{build}.{subbuild}"
            result["version_components"] = {
                "major": major, "minor": minor, "build": build, "subbuild": subbuild,
            }
        instance = options.get(0x02)
        if instance is not None:
            instance_name = instance.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            if len(instance_name) > 128 or any(ord(char) < 32 for char in instance_name):
                raise ValueError("Invalid TDS PRELOGIN instance name")
            result["instance_name"] = instance_name or None
        encryption = options.get(0x01)
        if encryption is not None:
            if len(encryption) != 1:
                raise ValueError("Invalid TDS encryption option length")
            result["encryption"] = MSSQLEnumerator.ENCRYPTION.get(encryption[0], f"UNKNOWN({encryption[0]})")
        return result

    @staticmethod
    def _recv_response(sock: socket.socket) -> bytes:
        payload = bytearray()
        packet_count = 0
        while True:
            header = _recv_exact(sock, 8, 8)
            packet_type, status, length = struct.unpack_from(">BBH", header, 0)
            if packet_type != 0x04:
                raise ValueError("Unexpected TDS response packet type")
            if length < 8 or length > 65535:
                raise ValueError("Invalid TDS packet length")
            packet_count += 1
            if packet_count > 32 or len(payload) + length - 8 > MAX_DB_FRAME:
                raise ValueError("TDS response exceeds configured limits")
            payload.extend(_recv_exact(sock, length - 8, 65535))
            if status & 0x01:
                break
        return bytes(payload)

    @staticmethod
    def scan(ip: str, port: int = 1433) -> Dict[str, Any]:
        result = {"module": "mssql", "target": ip, "port": port, "open": False,
                  "version": None, "instance_name": None, "encryption": None,
                  "vulnerabilities": [], "observations": []}
        try:
            with socket.create_connection((ip, port), timeout=5) as sock:
                sock.settimeout(5)
                sock.sendall(MSSQLEnumerator._build_prelogin_request())
                payload = MSSQLEnumerator._recv_response(sock)
            result.update(MSSQLEnumerator._parse_prelogin_response(payload))
            result["open"] = True
            result["observations"].append(
                "TDS PRELOGIN handshake detected; SQL Server version metadata is not proof of a vulnerability."
            )
        except (OSError, ValueError, ConnectionError, struct.error) as exc:
            result["error"] = type(exc).__name__
        return result


def scan_all_databases(ip: str) -> Dict[str, Any]:
    return {
        "mysql": MySQLEnumerator.scan(ip),
        "postgresql": PostgreSQLEnumerator.scan(ip),
        "mssql": MSSQLEnumerator.scan(ip),
    }
