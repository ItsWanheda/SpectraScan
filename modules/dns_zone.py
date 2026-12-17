"""DNS AXFR checks with DNS-over-TCP framing and bounded message parsing."""
from __future__ import annotations

import random
import shutil
import socket
import struct
import subprocess
from typing import Any, Dict, List, Optional, Tuple

MAX_DNS_MESSAGE = 65535
MAX_AXFR_BYTES = 4 * 1024 * 1024
MAX_AXFR_MESSAGES = 128
DNS_TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 257: "CAA",
}


def _recv_exact(sock: socket.socket, size: int, scan_context=None) -> bytes:
    if isinstance(size, bool) or size < 0 or size > MAX_DNS_MESSAGE:
        raise ValueError("Invalid DNS TCP frame length")
    data = bytearray()
    while len(data) < size:
        if scan_context is not None:
            sock.settimeout(scan_context.bounded_timeout(sock.gettimeout() or 5.0))
        chunk = sock.recv(size - len(data))
        if scan_context is not None:
            scan_context.check()
        if not chunk:
            raise ConnectionError("DNS peer closed the connection mid-frame")
        data.extend(chunk)
    return bytes(data)


def _encode_name(domain: str) -> bytes:
    normalized = domain.rstrip(".").encode("idna")
    if not normalized or len(normalized) > 253:
        raise ValueError("Invalid DNS domain name")
    labels = normalized.split(b".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid DNS label length")
    return b"".join(bytes((len(label),)) + label for label in labels) + b"\x00"


def _parse_response_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    return_pos: Optional[int] = None
    visited = set()
    for _ in range(128):
        if pos >= len(data):
            raise ValueError("Truncated DNS name")
        length = data[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if pointer >= len(data) or pointer in visited:
                raise ValueError("Invalid or cyclic DNS compression pointer")
            visited.add(pointer)
            if return_pos is None:
                return_pos = pos + 2
            pos = pointer
            continue
        if length & 0xC0:
            raise ValueError("Unsupported DNS label encoding")
        pos += 1
        if length == 0:
            return ".".join(labels), return_pos if return_pos is not None else pos
        if length > 63 or pos + length > len(data):
            raise ValueError("Invalid DNS label length")
        labels.append(data[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    raise ValueError("DNS name exceeds the label limit")


def _parse_dns_message(
    data: bytes, expected_id: Optional[int] = None
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    if len(data) < 12 or len(data) > MAX_DNS_MESSAGE:
        raise ValueError("Invalid DNS message size")
    request_id, flags, qd_raw, an_raw, ns_raw, ar_raw = struct.unpack_from(">6H", data, 0)
    if expected_id is not None and request_id != expected_id:
        raise ValueError("DNS response identifier mismatch")
    if not flags & 0x8000:
        raise ValueError("DNS message is not a response")
    if flags & 0x000F:
        raise ValueError(f"DNS response returned RCODE {flags & 0x000F}")
    if flags & 0x0200:
        raise ValueError("DNS response is truncated and cannot be accepted as a complete AXFR frame")
    qdcount, ancount, nscount, arcount = qd_raw, an_raw, ns_raw, ar_raw
    if qdcount > 16 or ancount > 4096 or nscount > 4096 or arcount > 4096:
        raise ValueError("DNS section count exceeds parser limits")
    pos = 12
    questions = []
    for _ in range(qdcount):
        name, pos = _parse_response_name(data, pos)
        if pos + 4 > len(data):
            raise ValueError("Truncated DNS question")
        qtype, qclass = struct.unpack_from(">HH", data, pos)
        pos += 4
        questions.append({"name": name, "type": qtype, "class": qclass})
    records: List[Dict[str, Any]] = []
    for section, count in (("answer", ancount), ("authority", nscount), ("additional", arcount)):
        for _ in range(count):
            name, pos = _parse_response_name(data, pos)
            if pos + 10 > len(data):
                raise ValueError("Truncated DNS resource-record header")
            rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", data, pos)
            pos += 10
            end = pos + rdlength
            if end > len(data):
                raise ValueError("DNS RDATA exceeds message boundary")
            rdata = data[pos:end]
            value: Any = rdata.hex()
            if rtype == 1 and rdlength == 4:
                value = socket.inet_ntop(socket.AF_INET, rdata)
            elif rtype == 28 and rdlength == 16:
                value = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (2, 5, 12):
                value, _ = _parse_response_name(data, pos)
            elif rtype == 15:
                if rdlength < 3:
                    raise ValueError("Truncated DNS MX RDATA")
                preference = struct.unpack_from(">H", rdata, 0)[0]
                exchange, _ = _parse_response_name(data, pos + 2)
                value = {"preference": preference, "exchange": exchange}
            elif rtype == 6:
                mname, soa_pos = _parse_response_name(data, pos)
                rname, soa_pos = _parse_response_name(data, soa_pos)
                if soa_pos + 20 != end:
                    raise ValueError("Invalid DNS SOA RDATA length")
                serial, refresh, retry, expire, minimum = struct.unpack_from(">5I", data, soa_pos)
                value = {
                    "mname": mname, "rname": rname, "serial": serial,
                    "refresh": refresh, "retry": retry, "expire": expire,
                    "minimum": minimum,
                }
            elif rtype == 16:
                strings = []
                cursor = 0
                while cursor < len(rdata):
                    length = rdata[cursor]
                    cursor += 1
                    if cursor + length > len(rdata):
                        raise ValueError("Invalid DNS TXT string length")
                    strings.append(rdata[cursor:cursor + length].decode("utf-8", errors="replace"))
                    cursor += length
                value = "".join(strings)
            records.append({
                "section": section, "name": name, "type": rtype,
                "type_name": DNS_TYPE_NAMES.get(rtype, f"TYPE{rtype}"),
                "class": rclass, "ttl": ttl, "value": value, "raw": rdata.hex(),
            })
            pos = end
    if pos != len(data):
        raise ValueError("Unexpected trailing bytes in DNS response")
    return {"id": request_id, "flags": flags, "questions": questions}, records


class DNSZone:
    @staticmethod
    def _build_axfr_request(domain: str, request_id: Optional[int] = None) -> bytes:
        request_id = random.randint(1, 65535) if request_id is None else int(request_id)
        if not 0 <= request_id <= 65535:
            raise ValueError("DNS request ID must be between 0 and 65535")
        header = struct.pack(">HHHHHH", request_id, 0x0100, 1, 0, 0, 0)
        question = _encode_name(domain) + struct.pack(">HH", 252, 1)  # AXFR, IN
        return header + question

    @staticmethod
    def _parse_response_name(data: bytes, offset: int):
        return _parse_response_name(data, offset)

    @staticmethod
    def _parse_axfr_response(data: bytes) -> List[Dict[str, Any]]:
        _header, records = _parse_dns_message(data)
        return [row for row in records if row["section"] == "answer"]

    @staticmethod
    def _read_tcp_message(sock: socket.socket, scan_context=None) -> bytes:
        length = struct.unpack(">H", _recv_exact(sock, 2, scan_context))[0]
        if length < 12 or length > MAX_DNS_MESSAGE:
            raise ValueError("Invalid DNS TCP message length")
        return _recv_exact(sock, length, scan_context)

    @staticmethod
    def try_transfer(
        nameserver: str, domain: str, port: int = 53, timeout: float = 10.0,
        max_bytes: int = MAX_AXFR_BYTES, max_messages: int = MAX_AXFR_MESSAGES,
        scan_context=None,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "nameserver": nameserver, "domain": domain, "success": False,
            "records": [], "messages_received": 0, "complete": False,
        }
        request_id = random.randint(1, 65535)
        request = DNSZone._build_axfr_request(domain, request_id)
        total_bytes = 0
        try:
            if scan_context is not None:
                scan_context.check()
                timeout = scan_context.bounded_timeout(timeout)
            with socket.create_connection((nameserver, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(struct.pack(">H", len(request)) + request)
                for _ in range(max_messages):
                    if scan_context is not None:
                        scan_context.check()
                        sock.settimeout(scan_context.bounded_timeout(timeout))
                    frame = DNSZone._read_tcp_message(sock, scan_context=scan_context)
                    total_bytes += len(frame) + 2
                    if total_bytes > max_bytes:
                        raise ValueError("DNS AXFR response exceeds configured size limit")
                    header, records = _parse_dns_message(frame, expected_id=request_id)
                    if header["questions"]:
                        question = header["questions"][0]
                        if (
                            question["type"] != 252
                            or question["name"].lower().rstrip(".") != domain.lower().rstrip(".")
                        ):
                            raise ValueError("DNS AXFR response question does not match request")
                    result["messages_received"] += 1
                    answers = [row for row in records if row["section"] == "answer"]
                    result["records"].extend(answers)
                    soa_records = [
                        row for row in result["records"] if row["type"] == 6
                    ]
                    if len(soa_records) >= 2:
                        opening, closing = soa_records[0], soa_records[-1]
                        opening_soa = opening.get("value", {})
                        closing_soa = closing.get("value", {})
                        same_zone = (
                            opening.get("name", "").lower().rstrip(".")
                            == domain.lower().rstrip(".")
                            and closing.get("name", "").lower().rstrip(".")
                            == domain.lower().rstrip(".")
                        )
                        same_serial = opening_soa.get("serial") == closing_soa.get("serial")
                        if same_zone and same_serial:
                            result["success"] = True
                            result["complete"] = True
                            break
                else:
                    raise ValueError("DNS AXFR exceeded the response-message limit")
            if not result["complete"]:
                raise ConnectionError("DNS AXFR stream ended before the closing SOA record")
        except (OSError, ValueError, ConnectionError, struct.error) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
            result["records"] = result["records"][:4096]
        return result

    @staticmethod
    def _discover_nameservers(domain: str, timeout: float = 5.0, scan_context=None) -> List[str]:
        dig = shutil.which("dig")
        if dig:
            try:
                if scan_context is not None:
                    scan_context.check()
                    timeout = scan_context.bounded_timeout(timeout)
                proc = subprocess.run(
                    [dig, "+short", "NS", domain], capture_output=True,
                    text=True, timeout=timeout, check=False,
                )
                if scan_context is not None:
                    scan_context.check()
                values = [line.strip().rstrip(".") for line in proc.stdout.splitlines() if line.strip()]
                if values:
                    return list(dict.fromkeys(values))
            except (OSError, subprocess.TimeoutExpired):
                if scan_context is not None:
                    scan_context.check()
        try:
            import dns.resolver
            if scan_context is not None:
                scan_context.check()
                timeout = scan_context.bounded_timeout(timeout)
            answers = dns.resolver.resolve(domain, "NS", lifetime=timeout)
            if scan_context is not None:
                scan_context.check()
            return list(dict.fromkeys(str(row.target).rstrip(".") for row in answers))
        except Exception:
            if scan_context is not None:
                scan_context.check()
            return []

    @staticmethod
    def scan(
        domain: str, timeout: float = 10.0, scan_context=None,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "module": "dns_zone", "domain": domain, "nameservers": [],
            "transfers": [], "vulnerabilities": [], "observations": [],
        }

        def bounded(requested: float) -> float:
            if scan_context is None:
                return requested
            scan_context.check()
            return scan_context.bounded_timeout(requested)

        try:
            domain = domain.strip().rstrip(".")
            _encode_name(domain)
        except (AttributeError, UnicodeError, ValueError) as exc:
            result["error"] = f"Invalid domain: {type(exc).__name__}"
            return result
        try:
            nameservers = DNSZone._discover_nameservers(
                domain, timeout=bounded(min(timeout, 5.0)),
                scan_context=scan_context,
            )
            result["nameservers"] = nameservers[:20]
            if not nameservers:
                result["observations"].append("No authoritative nameservers could be discovered.")
                return result
            import dns.resolver
            resolver = dns.resolver.Resolver()
            for hostname in nameservers[:20]:
                bounded(timeout)
                unique_ips = []
                for record_type in ("A", "AAAA"):
                    try:
                        operation_timeout = bounded(min(timeout, 3.0))
                        resolver.timeout = min(1.0, operation_timeout)
                        addresses = resolver.resolve(
                            hostname, record_type, lifetime=operation_timeout
                        )
                        unique_ips.extend(str(answer) for answer in addresses)
                    except Exception:
                        if scan_context is not None:
                            scan_context.check()
                for address in dict.fromkeys(unique_ips):
                    operation_timeout = bounded(timeout)
                    transfer = DNSZone.try_transfer(
                        address, domain, timeout=operation_timeout,
                        scan_context=scan_context,
                    )
                    if scan_context is not None:
                        scan_context.check()
                    transfer["hostname"] = hostname
                    result["transfers"].append(transfer)
                    if transfer.get("success"):
                        result["vulnerabilities"].append({
                            "name": f"DNS zone transfer allowed on {hostname}",
                            "severity": "HIGH", "cve": "N/A",
                            "evidence": "A complete AXFR response bounded by opening and closing SOA records was received.",
                        })
                        break
        except Exception as exc:
            if scan_context is not None:
                scan_context.check()
            result["error"] = type(exc).__name__
        return result
