"""LDAP/LDAPS enumeration with bounded BER framing and explicit bind results."""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_LDAP_MESSAGE = 1024 * 1024
MAX_SEARCH_MESSAGES = 1000


def _encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("Negative BER length")
    if length < 128:
        return bytes((length,))
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    if len(raw) > 4:
        raise ValueError("BER length is too large")
    return bytes((0x80 | len(raw),)) + raw


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes((tag,)) + _encode_length(len(value)) + value


def _ber_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Negative LDAP message identifier")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _read_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("Truncated BER element")
    tag = data[offset]
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("Invalid BER length encoding")
        if data[pos] == 0:
            raise ValueError("Non-canonical BER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
        if length < 128:
            raise ValueError("Non-canonical BER long-form length")
    end = pos + length
    if end > len(data):
        raise ValueError("BER element extends beyond its containing message")
    return tag, data[pos:end], end


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    if size < 0 or size > MAX_LDAP_MESSAGE:
        raise ValueError("Invalid LDAP read length")
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("LDAP peer closed connection mid-message")
        data.extend(chunk)
    return bytes(data)


def _recv_message(sock: socket.socket) -> bytes:
    """Read one complete LDAPMessage sequence without relying on recv boundaries."""
    prefix = _recv_exact(sock, 2)
    if prefix[0] != 0x30:
        raise ValueError("LDAP response is not a BER sequence")
    first = prefix[1]
    if first < 0x80:
        length_bytes = b""
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise ValueError("Invalid LDAP message length")
        length_bytes = _recv_exact(sock, count)
        if length_bytes[0] == 0:
            raise ValueError("Non-canonical LDAP message length")
        length = int.from_bytes(length_bytes, "big")
        if length < 128:
            raise ValueError("Non-canonical LDAP message length")
    if length < 2 or length > MAX_LDAP_MESSAGE - 6:
        raise ValueError("LDAP message exceeds configured bounds")
    return prefix + length_bytes + _recv_exact(sock, length)


def _parse_message(message: bytes) -> Tuple[int, int, bytes]:
    tag, envelope, end = _read_tlv(message, 0)
    if tag != 0x30 or end != len(message):
        raise ValueError("Invalid LDAPMessage envelope")
    id_tag, message_id_raw, pos = _read_tlv(envelope, 0)
    if id_tag != 0x02 or not message_id_raw:
        raise ValueError("Invalid LDAP message identifier")
    message_id = int.from_bytes(message_id_raw, "big", signed=True)
    op_tag, op_value, op_end = _read_tlv(envelope, pos)
    if op_end != len(envelope):
        raise ValueError("Unexpected trailing LDAPMessage fields")
    return message_id, op_tag, op_value


def _result_code(op_value: bytes) -> int:
    tag, value, _ = _read_tlv(op_value, 0)
    if tag != 0x0A or not value:
        raise ValueError("LDAP response is missing its result code")
    return int.from_bytes(value, "big", signed=True)


def _parse_search_entry(op_value: bytes) -> Tuple[str, Dict[str, List[str]]]:
    name_tag, name_raw, pos = _read_tlv(op_value, 0)
    attrs_tag, attrs_raw, end = _read_tlv(op_value, pos)
    if name_tag != 0x04 or attrs_tag != 0x30 or end != len(op_value):
        raise ValueError("Malformed LDAP SearchResultEntry")
    attributes: Dict[str, List[str]] = {}
    cursor = 0
    while cursor < len(attrs_raw):
        item_tag, item_raw, cursor = _read_tlv(attrs_raw, cursor)
        if item_tag != 0x30:
            raise ValueError("Malformed LDAP PartialAttribute")
        type_tag, type_raw, item_pos = _read_tlv(item_raw, 0)
        values_tag, values_raw, item_end = _read_tlv(item_raw, item_pos)
        if type_tag != 0x04 or values_tag != 0x31 or item_end != len(item_raw):
            raise ValueError("Malformed LDAP PartialAttribute values")
        key = type_raw.decode("utf-8", errors="replace")
        values = []
        value_pos = 0
        while value_pos < len(values_raw):
            value_tag, value_raw, value_pos = _read_tlv(values_raw, value_pos)
            if value_tag != 0x04:
                raise ValueError("Malformed LDAP attribute value")
            values.append(value_raw.decode("utf-8", errors="replace"))
        attributes[key] = values
    return name_raw.decode("utf-8", errors="replace"), attributes


class LDAPEnumerator:
    DEFAULT_PORTS = [389, 636]

    @staticmethod
    def _build_bind_request(username: str = "", password: str = "", message_id: int = 1) -> bytes:
        name = (username or "").encode("utf-8")
        secret = (password or "").encode("utf-8")
        bind_content = _tlv(0x02, b"\x03") + _tlv(0x04, name) + _tlv(0x80, secret)
        bind_request = _tlv(0x60, bind_content)
        return _tlv(0x30, _ber_integer(message_id) + bind_request)

    @staticmethod
    def _build_search_request(
        base_dn: str = "",
        filter_attribute: str = "objectClass",
        filter_value: Optional[str] = None,
        attributes: Iterable[str] = (),
        message_id: int = 2,
        scope: int = 0,
    ) -> bytes:
        if scope not in (0, 1, 2):
            raise ValueError("LDAP search scope must be 0, 1 or 2")
        if filter_value is None:
            filter_bytes = _tlv(0x87, filter_attribute.encode("utf-8"))
        else:
            filter_bytes = _tlv(
                0xA3,
                _tlv(0x04, filter_attribute.encode("utf-8"))
                + _tlv(0x04, filter_value.encode("utf-8")),
            )
        attr_list = _tlv(0x30, b"".join(_tlv(0x04, str(item).encode("utf-8")) for item in attributes))
        content = (
            _tlv(0x04, base_dn.encode("utf-8"))
            + _tlv(0x0A, bytes((scope,)))
            + _tlv(0x0A, b"\x00")
            + _tlv(0x02, b"\x00")
            + _tlv(0x02, b"\x05")
            + _tlv(0x01, b"\x00")
            + filter_bytes + attr_list
        )
        return _tlv(0x30, _ber_integer(message_id) + _tlv(0x63, content))

    @staticmethod
    def _connect(ip: str, port: int, timeout: float):
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)
        if port == 636:
            context = ssl.create_default_context()
            try:
                return context.wrap_socket(sock, server_hostname=ip)
            except Exception:
                sock.close()
                raise
        return sock

    @staticmethod
    def _bind(sock: socket.socket, username: str = "", password: str = "", message_id: int = 1) -> bool:
        sock.sendall(LDAPEnumerator._build_bind_request(username, password, message_id))
        response = _recv_message(sock)
        response_id, op_tag, op_value = _parse_message(response)
        if response_id != message_id or op_tag != 0x61:
            raise ValueError("Unexpected LDAP BindResponse")
        return _result_code(op_value) == 0

    @staticmethod
    def check_open(ip: str, port: int = 389, timeout: float = 3.0) -> bool:
        try:
            with LDAPEnumerator._connect(ip, port, timeout):
                return True
        except (OSError, ssl.SSLError):
            return False

    @staticmethod
    def try_bind(
        ip: str, port: int = 389, username: str = "", password: str = "", timeout: float = 5.0
    ) -> Dict[str, Any]:
        result = {"open": False, "authenticated": False, "error": None}
        try:
            with LDAPEnumerator._connect(ip, port, timeout) as sock:
                result["open"] = True
                result["authenticated"] = LDAPEnumerator._bind(sock, username, password)
        except (OSError, ValueError, ConnectionError, ssl.SSLError) as exc:
            result["error"] = type(exc).__name__
        return result

    @staticmethod
    def try_anonymous_bind(ip: str, port: int = 389, timeout: float = 5.0) -> Dict[str, Any]:
        result = LDAPEnumerator.try_bind(ip, port, timeout=timeout)
        result["anonymous"] = bool(result.get("authenticated"))
        return result

    @staticmethod
    def _search(
        sock: socket.socket,
        base_dn: str,
        filter_attribute: str,
        filter_value: Optional[str],
        attributes: Iterable[str],
        message_id: int = 2,
        scope: int = 0,
    ) -> List[Dict[str, Any]]:
        sock.sendall(LDAPEnumerator._build_search_request(
            base_dn, filter_attribute, filter_value, attributes, message_id, scope
        ))
        entries = []
        total_bytes = 0
        for _ in range(MAX_SEARCH_MESSAGES):
            message = _recv_message(sock)
            total_bytes += len(message)
            if total_bytes > MAX_LDAP_MESSAGE:
                raise ValueError("LDAP search response exceeds configured limit")
            response_id, op_tag, op_value = _parse_message(message)
            if response_id != message_id:
                raise ValueError("LDAP response message identifier mismatch")
            if op_tag == 0x64:
                dn, values = _parse_search_entry(op_value)
                entries.append({"dn": dn, "attributes": values})
            elif op_tag == 0x65:
                if _result_code(op_value) != 0:
                    raise PermissionError("LDAP search was rejected")
                return entries
            elif op_tag == 0x73:
                continue  # SearchResultReference
            else:
                raise ValueError(f"Unexpected LDAP search response tag {op_tag:#x}")
        raise ValueError("LDAP search exceeded the response-count limit")

    @staticmethod
    def get_root_dse(
        ip: str, port: int = 389, timeout: float = 5.0, username: str = "", password: str = ""
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {"naming_contexts": [], "server_name": None, "raw": ""}
        try:
            with LDAPEnumerator._connect(ip, port, timeout) as sock:
                if not LDAPEnumerator._bind(sock, username, password, 1):
                    raise PermissionError("LDAP bind was rejected")
                entries = LDAPEnumerator._search(
                    sock, "", "objectClass", None,
                    ("namingContexts", "dnsHostName", "vendorName", "vendorVersion", "supportedLDAPVersion"),
                    message_id=2, scope=0,
                )
            if entries:
                values = entries[0]["attributes"]
                result["naming_contexts"] = values.get("namingContexts", [])
                result["server_name"] = (values.get("dnsHostName") or [None])[0]
                result["attributes"] = values
        except (OSError, ValueError, ConnectionError, PermissionError, ssl.SSLError) as exc:
            result["error"] = type(exc).__name__
        return result

    @staticmethod
    def scan_with_ldapsearch(
        ip: str, port: int = 389, base_dn: Optional[str] = None,
        username: str = "", password: str = "", timeout: float = 30.0,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {"method": "ldapsearch", "users": [], "groups": []}
        executable = shutil.which("ldapsearch")
        if not executable:
            result["error"] = "ldapsearch not installed"
            return result
        if not base_dn:
            result["error"] = "A base DN is required for user/group enumeration"
            return result
        scheme = "ldaps" if port == 636 else "ldap"
        uri = f"{scheme}://{ip}:{port}"
        password_file = None
        try:
            auth_args: List[str] = []
            if username:
                handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False)
                password_file = handle.name
                try:
                    os.chmod(password_file, 0o600)
                except OSError:
                    pass
                with handle:
                    handle.write(password)
                auth_args = ["-D", username, "-y", password_file]
            common = [executable, "-x", "-LLL", "-o", "ldif-wrap=no", "-H", uri]
            users = subprocess.run(
                common + auth_args + ["-b", base_dn, "(objectClass=user)", "sAMAccountName"],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            groups = subprocess.run(
                common + auth_args + ["-b", base_dn, "(objectClass=group)", "cn"],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if users.returncode != 0:
                result["user_error"] = f"ldapsearch exited with status {users.returncode}"
            else:
                result["users"] = [
                    line.partition(":")[2].strip()
                    for line in users.stdout.splitlines()
                    if line.lower().startswith("samaccountname:")
                ]
            if groups.returncode != 0:
                result["group_error"] = f"ldapsearch exited with status {groups.returncode}"
            else:
                result["groups"] = [
                    line.partition(":")[2].strip()
                    for line in groups.stdout.splitlines()
                    if line.lower().startswith("cn:")
                ]
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["error"] = type(exc).__name__
        finally:
            if password_file:
                try:
                    os.unlink(password_file)
                except OSError:
                    pass
        return result

    @staticmethod
    def scan(
        ip: str, port: int = 389, username: str = "", password: str = "", timeout: float = 5.0
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "module": "ldap", "target": ip, "port": port, "open": False,
            "anonymous": False, "authenticated": False, "base_dn": None,
            "naming_contexts": [], "users": [], "groups": [], "vulnerabilities": [],
            "observations": [],
        }
        if not LDAPEnumerator.check_open(ip, port, timeout=min(timeout, 3.0)):
            return result
        result["open"] = True
        anonymous = LDAPEnumerator.try_anonymous_bind(ip, port, timeout=timeout)
        result["anonymous"] = bool(anonymous.get("anonymous"))
        if result["anonymous"]:
            result["authenticated"] = True
            result["observations"].append("Anonymous LDAP bind is accepted.")
            result["vulnerabilities"].append({
                "name": "LDAP anonymous bind enabled", "severity": "HIGH", "cve": "N/A"
            })
            bind_user, bind_password = "", ""
        elif username:
            credentials = LDAPEnumerator.try_bind(ip, port, username, password, timeout)
            result["authenticated"] = bool(credentials.get("authenticated"))
            if not result["authenticated"]:
                result["auth_error"] = credentials.get("error") or "invalid_credentials"
                return result
            bind_user, bind_password = username, password
        else:
            result["observations"].append("LDAP requires credentials; user/group enumeration was not attempted.")
            return result

        dse = LDAPEnumerator.get_root_dse(ip, port, timeout, bind_user, bind_password)
        result["naming_contexts"] = dse.get("naming_contexts", [])
        if result["naming_contexts"]:
            result["base_dn"] = result["naming_contexts"][0]
        if dse.get("error"):
            result["root_dse_error"] = dse["error"]
            return result
        if result["base_dn"]:
            try:
                with LDAPEnumerator._connect(ip, port, timeout) as sock:
                    if not LDAPEnumerator._bind(sock, bind_user, bind_password, 1):
                        raise PermissionError("LDAP bind was rejected before subtree search")
                    user_entries = LDAPEnumerator._search(
                        sock, result["base_dn"], "objectClass", "user",
                        ("sAMAccountName", "uid", "cn", "mail"),
                        message_id=3, scope=2,
                    )
                    group_entries = LDAPEnumerator._search(
                        sock, result["base_dn"], "objectClass", "group",
                        ("cn", "description", "member"),
                        message_id=4, scope=2,
                    )
                users = []
                for entry in user_entries:
                    attrs = entry.get("attributes", {})
                    values = attrs.get("sAMAccountName") or attrs.get("uid") or attrs.get("cn") or []
                    users.extend(values)
                groups = []
                for entry in group_entries:
                    attrs = entry.get("attributes", {})
                    groups.extend(attrs.get("cn", []))
                result["users"] = list(dict.fromkeys(users))
                result["groups"] = list(dict.fromkeys(groups))
            except (OSError, ValueError, ConnectionError, PermissionError, ssl.SSLError) as exc:
                result["enumeration_error"] = type(exc).__name__
        else:
            result["observations"].append("The server did not disclose a naming context in Root DSE.")
        return result
