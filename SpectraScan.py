"""
SpectraScann - Optimized Edition
Features: SYN, UDP, OS Detection, SSL/TLS, HTTP Enum, Firewall Detection,
          Ping Sweep, ARP Scan, Proxy Support, IDS Evasion, Rate Limiting,
          Domain/IP/Phone/Email Scanning, EXIF Extraction, Link Sniffing.
"""
import builtins
import socket
import errno
import uuid
import concurrent.futures
import inspect
import argparse
import asyncio
import sys
import time
import json
import random
import struct
import os
import logging
import math
import queue
import threading
import ssl
import subprocess
import shutil
import hashlib
import re
import csv
import ipaddress
import html
import urllib.parse
from functools import wraps
from datetime import datetime
from typing import Any, Iterable, List, Dict, Optional, Tuple
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich import print as rprint
from rich.markdown import Markdown
from rich.live import Live
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn, TimeElapsedColumn

from modules.async_scanner import AsyncPortScanner
from modules.report_store import ReportStore, atomic_write_text, atomic_write_json, safe_csv_cell
from modules.web_enumerator import WebEnumerator
from modules.brute_forcer import BruteForcer
from modules.vuln_scanner import VulnScanner
from modules.smb_enum import SMBEnumerator
from modules.ldap_enum import LDAPEnumerator
from modules.dns_zone import DNSZone
from modules.snmp_enum import SNMPEnumerator, _parse_response as _parse_snmp_response
from modules.sip_enum import SIPEnumerator, _parse_sip_response
from modules.darkweb import EMAIL_REGEX, detect_target_type, normalize_target, run_darkweb_menu
from modules.resource_limits import apply_process_memory_limit
from modules.scan_config import (
    ScanConfig, ScanContext, ScanControlError, ScanCancelled, ScanTimedOut,
    profile_defaults, validate_scan_target, load_scan_config_file,
)
from modules.findings import create_port_observation, deduplicate_findings
from modules.models import ScanError, ScanResult
from modules.reporting import (
    compare_reports, prepare_report, validate_output_destination, write_report,
)

PROJECT_VERSION = "3.0.0"
import io

sys.path.append(os.path.join(os.path.dirname(__file__), "modules"))

# Initialize Rich Console
console = Console()
_QUIET_MODE = False


def print(*args, **kwargs):
    """Respect the CLI quiet mode for legacy code paths using built-in print."""
    if not _QUIET_MODE:
        builtins.print(*args, **kwargs)


CYAN = "\033[96m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
BOLD = "\033[1m"

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

PORT_DESCRIPTIONS = {
    21: "File Transfer Protocol",
    22: "Secure Shell",
    23: "Telnet",
    25: "Mail Server",
    53: "Domain Name System",
    80: "Web Server",
    110: "Mail Retrieval",
    143: "Mail Access",
    443: "Secure Web",
    445: "SMB/CIFS",
    993: "Secure IMAP",
    995: "Secure POP",
    1433: "MS SQL Server",
    1521: "Oracle DB",
    3306: "MySQL Server",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "Alt HTTP",
    8443: "Alt HTTPS",
    27017: "MongoDB",
}

VULNERABILITIES = {}  # Port-only heuristics are intentionally disabled.

TIMING_PROFILES = {
    "T0": {"threads": 1, "timeout": 5.0, "delay": 300, "name": "Paranoid"},
    "T1": {"threads": 5, "timeout": 3.0, "delay": 100, "name": "Sneaky"},
    "T2": {"threads": 10, "timeout": 2.0, "delay": 50, "name": "Polite"},
    "T3": {"threads": 50, "timeout": 1.0, "delay": 10, "name": "Normal"},
    "T4": {"threads": 100, "timeout": 0.5, "delay": 0, "name": "Aggressive"},
    "T5": {"threads": 200, "timeout": 0.2, "delay": 0, "name": "Insane"},
}

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "blog", "dev", "test", "api", "cdn",
    "smtp", "pop", "imap", "ssh", "vpn", "cloud", "backup", "staging",
    "demo", "old", "new",
]

HTTP_PATHS = [
    "/", "/admin", "/login", "/wp-admin", "/phpmyadmin", "/api", "/api-docs",
    "/swagger", "/console", "/manager", "/backup", "/wp-login.php",
    "/admin/login", "/administrator", "/.env", "/config", "/config.php",
    "/settings", "/dashboard", "/robots.txt", "/sitemap.xml", "/.git/config",
    "/.htaccess",
]

# Colors
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
BOLD = "\033[1m"

# ============== Report Manager ==============

# ============== Report Manager ==============
class ReportManager:
    """Console report manager backed by the shared atomic report store."""
    def __init__(self):
        self.store = ReportStore()
        self.report_dir = str(self.store.directory)
        self.current_file = None
        self.append_file = False
        self._buffer: List[str] = []

    def save_output(self):
        if not self._buffer:
            console.print("[yellow]No report output to save.[/yellow]")
            return None
        filename = f"SS-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
        path = self.store.save_text(filename, "\n".join(self._buffer) + "\n")
        console.print(f"[green][+] Report saved: {path}[/green]")
        return path

    def write(self, text):
        value = str(text)
        self._buffer.append(value)
        console.print(value, markup=False)

    def read_report(self):
        reports = self.store.list_reports()
        if not reports:
            console.print("[yellow]No reports found.[/yellow]")
            return
        for index, filename in enumerate(reports, 1):
            console.print(f"{index}. {filename}")
        try:
            selection = int(input("Select report number: ").strip())
            if not 1 <= selection <= len(reports):
                raise ValueError
            console.print(self.store.read_text(reports[selection - 1]), markup=False)
        except (ValueError, OSError, UnicodeError):
            console.print("[red]Invalid selection or report could not be read.[/red]")

    def delete_report(self):
        reports = self.store.list_reports()
        if not reports:
            console.print("[yellow]No reports found.[/yellow]")
            return
        for index, filename in enumerate(reports, 1):
            console.print(f"{index}. {filename}")
        try:
            selection = int(input("Select report number to delete: ").strip())
            if not 1 <= selection <= len(reports):
                raise ValueError
            filename = reports[selection - 1]
            if Confirm.ask(f"Delete {filename}?", default=False):
                self.store.delete(filename)
                console.print("[green][+] Deleted.[/green]")
        except (ValueError, OSError):
            console.print("[red]Invalid selection or report could not be deleted.[/red]")


# ============== Utility Functions ==============
def normalize_target(target: str) -> str:
    """Normalize an IP, CIDR, hostname, host:port, or HTTP(S) URL."""
    if not target:
        return ""

    target = target.strip()
    target = target.strip("\"'")

    if not target:
        return ""

    try:
        ipaddress.ip_network(target, strict=False)
        return target
    except ValueError:
        pass

    if "://" in target:
        try:
            parsed = urllib.parse.urlparse(target)
            if parsed.hostname:
                return parsed.hostname
        except Exception:
            pass

    try:
        if target.startswith("["):
            closing = target.find("]")
            if closing != -1:
                return target[1:closing]

        parsed = urllib.parse.urlparse("//" + target)
        if parsed.hostname:
            return parsed.hostname
    except Exception:
        pass

    return target.rstrip("/")


def build_web_base_url(target: str) -> str:
    """Preserve a validated HTTP(S) URL or host:port when building web-enum scope."""
    value = validate_scan_target(str(target).strip(), allow_cidr=False)
    if "://" in value:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("web enumeration requires a valid HTTP(S) target")
        return value

    try:
        ipv6 = ipaddress.IPv6Address(value)
    except ValueError:
        ipv6 = None
    if ipv6 is not None:
        return f"http://[{ipv6.compressed}]"

    try:
        parsed = urllib.parse.urlsplit("//" + value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("web enumeration target is malformed") from exc
    if not hostname:
        hostname = normalize_target(value)
    formatted = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    suffix = f":{port}" if port is not None else ""
    return f"http://{formatted}{suffix}"


def resolve_host(hostname: str) -> str:
    """Resolve an IP, hostname, host:port, or HTTP(S) URL to IPv4 or IPv6."""
    target = normalize_target(hostname)
    if not target:
        raise ValueError("Target cannot be empty")
    if "://" in target:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Only valid HTTP(S) URLs can be used as scan targets")
        host = parsed.hostname
    else:
        host = target
        if host.startswith("[") and "]" in host:
            host = host[1:host.index("]")]
        elif host.count(":") == 1:
            candidate, port = host.rsplit(":", 1)
            if port.isdigit() and candidate:
                host = candidate
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if "/" in host:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            pass
        else:
            raise ValueError(f"CIDR network detected: {network}")
    try:
        addresses = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not addresses:
            raise socket.gaierror("No address records returned")
        # Prefer the resolver's first usable address; the scanner selects its socket family.
        for family, _socktype, _proto, _canonname, sockaddr in addresses:
            if family in (socket.AF_INET, socket.AF_INET6):
                return str(ipaddress.ip_address(sockaddr[0]))
        raise socket.gaierror("No IPv4 or IPv6 address returned")
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve target host: {host}") from exc


def target_hostname(value: str) -> str:
    """Extract a host from an IP, hostname, host:port, or HTTP(S) URL."""
    candidate = str(value or "").strip()
    if not candidate:
        raise ValueError("Target cannot be empty")
    for literal in (candidate, candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate):
        try:
            return str(ipaddress.ip_address(literal))
        except ValueError:
            pass
    parsed = urllib.parse.urlsplit(candidate if "://" in candidate else f"//{candidate}")
    if not parsed.hostname:
        raise ValueError("Target does not contain a valid hostname")
    return parsed.hostname


def reverse_dns(ip: str) -> str:
    """Return a hostname string or Unknown when reverse lookup is unavailable."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        return "Unknown"

def get_local_ip() -> str:
    """Return the local IPv4 address selected for the default route."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        sock.connect(("8.8.8.8", 80))
        return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"
    finally:
        if sock is not None:
            sock.close()

def generate_decoys(count: int) -> list:
    """Generate random decoy IP addresses"""
    decoys = []
    for _ in range(count):
        ip_type = random.randint(1, 3)
        if ip_type == 1:
            decoy = f"10.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        elif ip_type == 2:
            decoy = f"172.{random.randint(16,31)}.{random.randint(1,255)}.{random.randint(1,255)}"
        else:
            decoy = f"192.168.{random.randint(1,255)}.{random.randint(1,255)}"
        decoys.append(decoy)
    return decoys

def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str:
    """Read a bounded service banner using the address family returned by the resolver."""
    tls_ports = {443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 8443, 9443, 10443}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            stream = raw
            if port in tls_ports:
                context = ssl.create_default_context()
                stream = context.wrap_socket(raw, server_hostname=ip)
            try:
                probes = {
                    22: b"SSH-2.0-SpectraScan\r\n",
                    80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                }
                probe = probes.get(port)
                if probe:
                    stream.sendall(probe)
                banner = stream.recv(4096).decode("utf-8", errors="replace").strip()
                return banner[:4096]
            finally:
                if stream is not raw:
                    stream.close()
    except (OSError, ssl.SSLError, ValueError):
        return ""

def identify_service(banner: str) -> Dict:
    """Identify service from banner"""
    if not banner:
        return {"type": "unknown", "version": "unknown"}
    signatures = {
        "SSH": ["SSH", "OpenSSH", "Dropbear"],
        "FTP": ["220", "FTP", "vsftpd", "ProFTPD"],
        "HTTP": ["HTTP", "Apache", "nginx", "IIS"],
        "MySQL": ["mysql", "MariaDB"],
        "Redis": ["REDIS", "-ERR"],
    }
    for service, sigs in signatures.items():
        for sig in sigs:
            if sig.lower() in banner.lower():
                ver = re.search(r"(\d+\.\d+(?:\.\d+)?)", banner)
                return {"type": service, "version": ver.group(1) if ver else "unknown"}
    return {"type": "unknown", "version": "unknown"}

def check_vulnerabilities(port: int, service: str, banner: str = "") -> List[Dict]:
    """Return no vulnerability claims without protocol-specific supporting evidence.

    Open ports and service-name hints are recorded separately as informational
    observations. Version/CPE leads remain potential until independently verified.
    """
    return []

# ============== Rate Limiter ==============
class RateLimiter:
    __slots__ = ("pps", "delay", "last_request", "lock")
    
    def __init__(self, packets_per_second: int = 100):
        self.pps = packets_per_second
        self.delay = 1.0 / packets_per_second if packets_per_second > 0 else 0
        self.last_request = 0.0
        self.lock = threading.Lock()

    def wait(self, scan_context: Optional[ScanContext] = None):
        if self.delay <= 0:
            return
        with self.lock:
            now = time.monotonic()
            remaining_delay = max(0.0, self.delay - (now - self.last_request))
            if remaining_delay:
                if scan_context is not None:
                    scan_context.check()
                    if scan_context.cancel_event.wait(remaining_delay):
                        scan_context.check()
                else:
                    time.sleep(remaining_delay)
            if scan_context is not None:
                scan_context.check()
            self.last_request = time.monotonic()

# ============== SYN Scanner ==============
class SYNScan:
    def __init__(self):
        self.is_admin = os.geteuid() == 0 if hasattr(os, "geteuid") else False
        if sys.platform == "win32":
            try:
                import ctypes
                self.is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                self.is_admin = False

    def create_packet(self, src_ip: str, dst_ip: str, dst_port: int) -> bytes:
        ip_header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 40, random.randint(1, 65535),
            0, 64, 6, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        )
        tcp_header = struct.pack(
            "!HHLLBBHHH", random.randint(1024, 65535), dst_port,
            random.randint(0, 4294967295), 0, 0x50, 0x02, 65535, 0, 0,
        )
        return ip_header + tcp_header

    def scan(self, target_ip: str, port: int, timeout: float = 2.0) -> str:
        """Perform a real half-open SYN probe; never silently fall back to TCP connect."""
        if not self.is_admin:
            return "error"
        try:
            from scapy.all import IP, TCP, RandShort, sr1, send
            source_port = int(RandShort())
            probe = IP(dst=target_ip) / TCP(sport=source_port, dport=port, flags="S")
            reply = sr1(probe, timeout=timeout, verbose=0)
            if reply is None:
                return "filtered"
            if not reply.haslayer(TCP):
                return "filtered"
            flags = int(reply[TCP].flags)
            if flags & 0x12 == 0x12:
                # Reset the half-open connection after observing a SYN-ACK.
                try:
                    reset = IP(dst=target_ip) / TCP(
                        sport=source_port, dport=port, flags="R", seq=int(reply[TCP].ack)
                    )
                    send(reset, verbose=0)
                except Exception:
                    pass
                return "open"
            if flags & 0x04 or flags & 0x14:
                return "closed"
            return "filtered"
        except ImportError:
            return "error"
        except PermissionError:
            return "error"
        except OSError:
            return "error"
        except Exception:
            return "error"

# ============== UDP Scanner ==============
class UDPScan:
    """Conservative UDP probes; unsupported services remain open|filtered."""
    __slots__ = ("common_udp_ports",)

    def __init__(self):
        self.common_udp_ports = {
            53: ("DNS", "DNS Query"), 67: ("DHCP", "DHCP Server"),
            68: ("DHCP", "DHCP Client"), 69: ("TFTP", "Trivial FTP"),
            123: ("NTP", "Network Time Protocol"), 161: ("SNMP", "Simple Network Management"),
            162: ("SNMPTRAP", "SNMP Trap"), 389: ("LDAP", "Lightweight Directory Access"),
            500: ("ISAKMP", "Internet Security"), 514: ("Syslog", "System Logging"),
            520: ("RIP", "Routing Information"), 1194: ("OpenVPN", "VPN"),
            1701: ("L2TP", "Layer 2 Tunneling"), 1812: ("RADIUS", "Authentication"),
            1813: ("RADIUS", "Accounting"), 4500: ("IPSec", "NAT Traversal"),
            5060: ("SIP", "Session Initiation Protocol"),
        }

    def scan(self, target_ip: str, port: int, timeout: float = 3.0) -> Dict:
        service = self.common_udp_ports.get(port, ("unknown", ""))
        result = {
            "port": port, "protocol": "udp", "state": "open|filtered",
            "service": service, "info": service, "probe": None,
        }
        request_id = random.randint(1, 65535)
        expected_oid = "1.3.6.1.2.1.1.1.0"
        community = "public"
        probe = None
        validator = None
        try:
            if port == 53:
                qname = b"\x07example\x03com\x00"
                probe = struct.pack(">HHHHHH", request_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
                result["probe"] = "dns-a-query"
                validator = lambda data: (
                    len(data) >= 12 and struct.unpack_from(">H", data, 0)[0] == request_id
                    and bool(struct.unpack_from(">H", data, 2)[0] & 0x8000)
                )
            elif port == 161:
                probe = SNMPEnumerator._build_get_request(community, expected_oid, request_id)
                result["probe"] = "snmpv2c-get"
                validator = lambda data: _parse_snmp_response(
                    data, expected_oid, request_id, community
                )
            elif port == 123:
                probe = b"\x1b" + b"\x00" * 47  # NTP client mode 3 request.
                result["probe"] = "ntp-client"
                validator = lambda data: (
                    len(data) >= 48 and ((data[0] & 0x07) in (4, 5))
                )
            elif port == 5060:
                probe = SIPEnumerator._request(target_ip, port, "UDP")
                result["probe"] = "sip-options"
                validator = _parse_sip_response
            else:
                result["observations"] = [
                    "No protocol-safe probe is configured for this UDP service; silence is inconclusive."
                ]
                return result

            family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(probe, (target_ip, port))
                data, peer = sock.recvfrom(65535)
            parsed = validator(data)
            if parsed is False or parsed is None:
                raise ValueError("UDP response did not match the probe")
            result["state"] = "open"
            result["response"] = data.hex()[:512]
            result["responder"] = peer[0]
            if isinstance(parsed, dict):
                result["protocol_response"] = parsed
            elif isinstance(parsed, str):
                result["protocol_response"] = parsed
            elif port == 123:
                result["ntp"] = {
                    "leap": (data[0] >> 6) & 0x03,
                    "version": (data[0] >> 3) & 0x07,
                    "mode": data[0] & 0x07,
                    "stratum": data[1],
                }
        except socket.timeout:
            result["state"] = "open|filtered"
        except (OSError, ValueError, struct.error) as exc:
            result["state"] = "error" if isinstance(exc, OSError) else "open|filtered"
            result["error"] = f"{type(exc).__name__}: {exc}"
        return result


# ============== OS Fingerprinting ==============
class OSFingerprint:
    """Conservative TTL-based fingerprinting with explicit confidence limits."""
    @staticmethod
    def get_ttl(ip: str, timeout: float = 3.0) -> Optional[int]:
        try:
            if isinstance(timeout, bool) or not math.isfinite(float(timeout)) or float(timeout) <= 0:
                return None
            timeout = float(timeout)
            wait_ms = max(1, min(int(timeout * 1000), 3000))
            wait_seconds = max(1, min(int(math.ceil(timeout)), 3))
            if sys.platform == "win32":
                cmd = ["ping", "-n", "1", "-w", str(wait_ms), ip]
            elif sys.platform == "darwin":
                cmd = ["ping", "-c", "1", "-W", str(wait_ms), ip]
            else:
                cmd = ["ping", "-c", "1", "-W", str(wait_seconds), ip]
            output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout).decode(
                "utf-8", errors="replace"
            )
            match = re.search(r"ttl[= ](\d+)", output, re.IGNORECASE)
            return int(match.group(1)) if match else None
        except (OSError, subprocess.SubprocessError, ValueError):
            return None

    @staticmethod
    def detect_os(ip: str, timeout: float = 3.0) -> Dict:
        result = {
            "os": "Unknown", "confidence": 0, "ttl": None,
            "details": [], "method": "icmp-ttl-heuristic",
        }
        ttl = OSFingerprint.get_ttl(ip, timeout=timeout)
        if ttl is None:
            result["details"].append("No ICMP TTL evidence was available.")
            return result
        result["ttl"] = ttl
        result["details"].append(f"Observed IP TTL: {ttl}")
        if 1 <= ttl <= 64:
            result["os"] = "Linux/Unix/macOS (heuristic)"
            result["confidence"] = 45
            result["details"].append("The observed TTL is consistent with a common initial TTL of 64.")
        elif 65 <= ttl <= 128:
            result["os"] = "Windows (heuristic)"
            result["confidence"] = 45
            result["details"].append("The observed TTL is consistent with a common initial TTL of 128.")
        elif 129 <= ttl <= 255:
            result["os"] = "Network device / Unix (heuristic)"
            result["confidence"] = 30
            result["details"].append("The observed TTL is consistent with a high initial TTL such as 255.")
        else:
            result["details"].append("The TTL value is outside expected IP ranges.")
        result["details"].append(
            "TTL alone cannot identify an operating system; routing distance and network devices affect this estimate."
        )
        return result


# ============== SSL/TLS Analyzer ==============
class SSLAnalyzer:
    """Verified TLS inspection with leaf-certificate and negotiated-suite details."""
    @staticmethod
    def _connect_tls(ip: str, port: int, timeout: float, server_hostname: str, context):
        raw = socket.create_connection((ip, port), timeout=timeout)
        raw.settimeout(timeout)
        try:
            return context.wrap_socket(raw, server_hostname=server_hostname)
        except Exception:
            raw.close()
            raise

    @staticmethod
    def analyze(
        ip: str, port: int = 443, timeout: float = 5.0,
        server_hostname: Optional[str] = None, enumerate_ciphers: bool = False,
    ) -> Dict:
        hostname = server_hostname or ip
        result = {
            "target": ip, "port": port, "server_hostname": hostname,
            "supports_ssl": False, "verified": False, "versions": [],
            "cipher_suites": [], "negotiated_cipher": None,
            "certificate": {}, "certificate_chain_count": None,
            "chain_note": None, "vulnerabilities": [], "errors": [],
            "observations": [], "grade": "N/A",
        }
        try:
            context = ssl.create_default_context()
            with SSLAnalyzer._connect_tls(ip, port, min(max(timeout, 0.2), 10.0), hostname, context) as tls:
                result["supports_ssl"] = True
                result["verified"] = True
                version = tls.version()
                result["versions"] = [version] if version else []
                cipher = tls.cipher()
                if cipher:
                    result["negotiated_cipher"] = {
                        "name": cipher[0], "protocol": cipher[1], "bits": cipher[2],
                    }
                    result["cipher_suites"] = [cipher[0]]
                certificate = tls.getpeercert() or {}
                result["certificate"] = {
                    "subject": certificate.get("subject", ()),
                    "issuer": certificate.get("issuer", ()),
                    "subject_alt_name": certificate.get("subjectAltName", ()),
                    "not_before": certificate.get("notBefore"),
                    "not_after": certificate.get("notAfter"),
                    "serial_number": certificate.get("serialNumber"),
                    "sha256_fingerprint": hashlib.sha256(
                        tls.getpeercert(binary_form=True) or b""
                    ).hexdigest(),
                }
                not_after = certificate.get("notAfter")
                if not_after:
                    try:
                        expiry_epoch = ssl.cert_time_to_seconds(not_after)
                        days_remaining = int((expiry_epoch - time.time()) // 86400)
                        result["certificate"]["days_until_expiry"] = days_remaining
                        if days_remaining < 0:
                            result["vulnerabilities"].append({
                                "name": "TLS certificate is expired",
                                "severity": "HIGH", "cve": "N/A",
                            })
                        elif days_remaining <= 30:
                            result["observations"].append(
                                f"TLS certificate expires in {days_remaining} days."
                            )
                    except (ValueError, OverflowError):
                        result["observations"].append("Certificate expiry date could not be parsed.")

                chain_getter = getattr(tls, "get_verified_chain", None)
                if callable(chain_getter):
                    try:
                        chain = chain_getter()
                        result["certificate_chain_count"] = len(chain) if chain is not None else 0
                    except Exception:
                        result["chain_note"] = "The TLS runtime did not expose the verified certificate chain."
                else:
                    result["certificate_chain_count"] = 1
                    result["chain_note"] = "This Python/OpenSSL runtime exposes the verified leaf certificate only."
        except ssl.SSLCertVerificationError as exc:
            result["supports_ssl"] = True
            result["verified"] = False
            result["errors"].append({
                "category": "certificate_verification_failed",
                "message": str(exc)[:300],
            })
        except (OSError, ssl.SSLError, ValueError) as exc:
            result["errors"].append({
                "category": "tls_handshake_failed",
                "message": f"{type(exc).__name__}: {exc}",
            })

        # Probe each current TLS protocol version independently; certificate
        # verification remains enabled for every handshake.
        if result["supports_ssl"]:
            for version_name in ("TLSv1_2", "TLSv1_3"):
                version_value = getattr(ssl.TLSVersion, version_name, None)
                if version_value is None:
                    continue
                try:
                    probe_context = ssl.create_default_context()
                    probe_context.minimum_version = version_value
                    probe_context.maximum_version = version_value
                    with SSLAnalyzer._connect_tls(
                        ip, port, min(max(timeout, 0.2), 2.0), hostname, probe_context
                    ) as probe_tls:
                        negotiated = probe_tls.version()
                        if negotiated and negotiated not in result["versions"]:
                            result["versions"].append(negotiated)
                        if probe_tls.cipher():
                            name = probe_tls.cipher()[0]
                            if name not in result["cipher_suites"]:
                                result["cipher_suites"].append(name)
                except (OSError, ssl.SSLError, ValueError):
                    continue

        if enumerate_ciphers and result["supports_ssl"]:
            candidate_context = ssl.create_default_context()
            candidates = [
                cipher["name"] for cipher in candidate_context.get_ciphers()
                if cipher.get("protocol") == "TLSv1.2"
            ][:8]
            for cipher_name in candidates:
                try:
                    cipher_context = ssl.create_default_context()
                    cipher_context.minimum_version = ssl.TLSVersion.TLSv1_2
                    cipher_context.maximum_version = ssl.TLSVersion.TLSv1_2
                    cipher_context.set_ciphers(cipher_name)
                    with SSLAnalyzer._connect_tls(
                        ip, port, min(max(timeout, 0.2), 1.0), hostname, cipher_context
                    ) as cipher_tls:
                        selected = cipher_tls.cipher()
                        if selected and selected[0] not in result["cipher_suites"]:
                            result["cipher_suites"].append(selected[0])
                except (OSError, ssl.SSLError, ValueError):
                    continue

        if "TLSv1.3" in result["versions"]:
            result["grade"] = "A"
        elif "TLSv1.2" in result["versions"]:
            result["grade"] = "B"
        elif result["supports_ssl"]:
            result["grade"] = "C"
            result["vulnerabilities"].append({
                "name": "Legacy TLS protocol negotiated",
                "severity": "MEDIUM", "cve": "N/A",
            })
        if result["supports_ssl"] and not result["verified"]:
            result["grade"] = "F"
        return result


# ============== HTTP Enumerator ==============
class HTTPEnumerator:
    """HTTP metadata and safe-method/path discovery (GET, HEAD and OPTIONS only)."""
    HTTP_PATHS = (
        "admin", "login", "dashboard", "api", "api/v1", "health",
        "robots.txt", "sitemap.xml", ".well-known/security.txt",
        "backup", "uploads", "static", "assets", "docs", "status",
    )
    SECURITY_HEADERS = (
        "Strict-Transport-Security", "Content-Security-Policy",
        "X-Frame-Options", "X-Content-Type-Options",
        "Referrer-Policy", "Permissions-Policy",
    )

    @staticmethod
    def _url(ip: str, port: int, use_ssl: bool = False, path: str = "/") -> str:
        scheme = "https" if use_ssl else "http"
        host = f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip
        return f"{scheme}://{host}:{port}{path if path.startswith('/') else '/' + path}"

    @staticmethod
    def get_headers(
        ip: str, port: int = 80, use_ssl: bool = False, timeout: float = 5.0
    ) -> Dict:
        import requests
        result = {
            "server": "Unknown", "content_type": None,
            "security_headers": {}, "methods": [], "allow_header": [],
            "status_code": None, "final_url": None, "error": None,
        }
        try:
            response = requests.get(
                HTTPEnumerator._url(ip, port, use_ssl), timeout=timeout,
                allow_redirects=False, verify=True, stream=True,
                headers={"User-Agent": f"SpectraScan/{PROJECT_VERSION}"},
            )
            try:
                result["status_code"] = response.status_code
                result["final_url"] = response.url
                result["server"] = response.headers.get("Server", "Unknown")
                result["content_type"] = response.headers.get("Content-Type")
                result["security_headers"] = {
                    name: response.headers.get(name) for name in HTTPEnumerator.SECURITY_HEADERS
                }
                result["allow_header"] = [
                    value.strip().upper() for value in response.headers.get("Allow", "").split(",")
                    if value.strip()
                ]
            finally:
                response.close()
            result["methods"] = HTTPEnumerator.check_methods(ip, port, use_ssl, timeout)
        except requests.RequestException as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    @staticmethod
    def check_methods(
        ip: str, port: int = 80, use_ssl: bool = False, timeout: float = 3.0
    ) -> List[str]:
        import requests
        supported = []
        url = HTTPEnumerator._url(ip, port, use_ssl)
        for method in ("GET", "HEAD", "OPTIONS"):
            try:
                response = requests.request(
                    method, url, timeout=timeout, allow_redirects=False,
                    verify=True, stream=True,
                    headers={"User-Agent": f"SpectraScan/{PROJECT_VERSION}"},
                )
                try:
                    if response.status_code not in {405, 501}:
                        supported.append(method)
                finally:
                    response.close()
            except requests.RequestException:
                continue
        return supported

    @staticmethod
    def enumerate_paths(
        ip: str, port: int = 80, use_ssl: bool = False,
        paths: Optional[List[str]] = None, timeout: float = 3.0,
    ) -> List[Dict]:
        import requests
        found = []
        for path in paths or HTTPEnumerator.HTTP_PATHS:
            try:
                response = requests.get(
                    HTTPEnumerator._url(ip, port, use_ssl, path),
                    timeout=timeout, allow_redirects=False, verify=True, stream=True,
                    headers={"User-Agent": f"SpectraScan/{PROJECT_VERSION}"},
                )
                try:
                    if response.status_code in {200, 201, 202, 204, 301, 302, 307, 308, 401, 403}:
                        found.append({
                            "path": path, "status": response.status_code,
                            "size": response.headers.get("Content-Length", "Unknown"),
                        })
                finally:
                    response.close()
            except requests.RequestException:
                continue
        return found


# ============== DNS Enumerator ==============
class DNSEnumerator:
    @staticmethod
    def get_records(domain: str) -> Dict:
        result = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}
        try:
            import dns.resolver
            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
                try:
                    answers = dns.resolver.resolve(domain, rtype)
                    for rdata in answers:
                        if rtype == "MX":
                            result["MX"].append(
                                f"{rdata.exchange} (pref: {rdata.preference})"
                            )
                        else:
                            result[rtype].append(str(rdata))
                except:
                    pass
        except ImportError:
            try:
                ip = socket.gethostbyname(domain)
                result["A"].append(ip)
            except:
                pass
        except:
            pass
        return result

    @staticmethod
    def enumerate_subdomains(domain: str, wordlist: List[str] = None) -> List[str]:
        found = []
        subdomains = wordlist or COMMON_SUBDOMAINS
        for sub in subdomains:
            hostname = f"{sub}.{domain}"
            try:
                ip = socket.gethostbyname(hostname)
                found.append({"subdomain": hostname, "ip": ip})
            except:
                pass
        return found

# ============== Service Enumerator ==============
class ServiceEnumerator:
    @staticmethod
    def enumerate_ftp(ip: str, port: int = 21) -> Dict:
        result = {"anonymous": False, "features": [], "version": None}
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            result["version"] = banner
            sock.send(b"USER anonymous\r\n")
            resp = sock.recv(1024).decode("utf-8", errors="ignore")
            if "331" in resp:
                sock.send(b"PASS anonymous@example.com\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="ignore")
                if "230" in resp:
                    result["anonymous"] = True
            sock.send(b"FEAT\r\n")
            resp = sock.recv(4096).decode("utf-8", errors="ignore")
            if "211" in resp:
                result["features"] = resp.split("\n")[1:-1]
            sock.close()
        except Exception as e:
            result["error"] = str(e)
        return result

    @staticmethod
    def enumerate_ssh(ip: str, port: int = 22) -> Dict:
        result = {"version": None, "algorithms": {}}
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
            result["version"] = banner
            if "OpenSSH" in banner:
                match = re.search(r"OpenSSH_([\d.]+)", banner)
                if match:
                    result["version"] = f"OpenSSH {match.group(1)}"
            sock.close()
        except Exception as e:
            result["error"] = str(e)
        return result

    @staticmethod
    def enumerate_smb(ip: str, port: int = 445) -> Dict:
        result = {"version": None, "signing": None, "shares": []}
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))
            sock.close()
        except:
            pass
        return result

# ============== Firewall Detector ==============
class FirewallDetector:
    """Collect ICMP/TCP reachability evidence without claiming firewall certainty."""
    @staticmethod
    def detect(ip: str, port: int = 80, timeout: float = 2.0) -> Dict:
        result = {
            "has_firewall": "Unknown", "evidence": [],
            "icmp_reachable": None, "tcp_reachable": None,
            "assessment": "indeterminate",
        }
        try:
            if sys.platform == "win32":
                cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
            elif sys.platform == "darwin":
                cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
            else:
                cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 1, check=False)
            result["icmp_reachable"] = proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            result["evidence"].append("ICMP probe was unavailable on this platform.")
        if result["icmp_reachable"] is True:
            result["evidence"].append("The target responded to ICMP echo.")
        elif result["icmp_reachable"] is False:
            result["evidence"].append("No ICMP echo response was observed; filtering and host policy are both possible.")
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                result["tcp_reachable"] = True
                result["evidence"].append(f"TCP connection to port {port} succeeded.")
        except OSError:
            result["tcp_reachable"] = False
            result["evidence"].append(f"TCP connection to port {port} did not succeed.")
        if result["icmp_reachable"] is False and result["tcp_reachable"] is True:
            result["assessment"] = "possible_icmp_filtering"
            result["has_firewall"] = "Possible"
        elif result["icmp_reachable"] is True and result["tcp_reachable"] is True:
            result["assessment"] = "no_filtering_observed"
            result["has_firewall"] = "No evidence"
        else:
            result["assessment"] = "indeterminate"
        result["evidence"].append(
            "These reachability checks cannot determine whether a firewall is present or identify its policy."
        )
        return result


# ============== Ping Sweep ==============
class PingSweep:
    """Bounded cross-platform ICMP sweep; only responsive hosts are returned."""
    @staticmethod
    def sweep(
        network: str, timeout: float = 1.0,
        max_hosts: int = 4096, workers: int = 64,
    ) -> List[Dict]:
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid network: {exc}") from exc
        if not math.isfinite(float(timeout)) or not 0.1 <= float(timeout) <= 10:
            raise ValueError("timeout must be between 0.1 and 10 seconds")
        if isinstance(max_hosts, bool) or not 1 <= int(max_hosts) <= 65536:
            raise ValueError("max_hosts must be between 1 and 65536")
        if isinstance(workers, bool) or not 1 <= int(workers) <= 128:
            raise ValueError("workers must be between 1 and 128")
        if net.num_addresses > int(max_hosts):
            raise ValueError(
                f"Network contains {net.num_addresses} addresses; configured maximum is {max_hosts}."
            )

        def ping_host(address):
            try:
                if sys.platform == "win32":
                    cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), str(address)]
                elif sys.platform == "darwin":
                    cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), str(address)]
                else:
                    cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), str(address)]
                proc = subprocess.run(
                    cmd, capture_output=True, timeout=timeout + 1, check=False
                )
                return {"ip": str(address), "alive": proc.returncode == 0}
            except (OSError, subprocess.SubprocessError):
                return {"ip": str(address), "alive": False}

        addresses = list(net.hosts())
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(int(workers), max(1, len(addresses)))
        ) as executor:
            rows = list(executor.map(ping_host, addresses))
        return [row for row in rows if row["alive"]]


# ============== ARP Scanner ==============
class ARPScanner:
    """Read the local ARP/neighbor cache with platform-independent command lookup."""
    @staticmethod
    def scan(network: str) -> List[Dict]:
        try:
            network_obj = ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid network: {exc}") from exc
        if network_obj.version != 4:
            raise ValueError("ARP cache scanning is IPv4-only; use an IPv4 CIDR")
        executable = shutil.which("arp")
        if executable:
            cmd = [executable, "-a"] if sys.platform == "win32" else [executable, "-an"]
        elif sys.platform.startswith("linux") and shutil.which("ip"):
            cmd = [shutil.which("ip"), "neigh", "show"]
        else:
            raise RuntimeError("No supported ARP/neighbor-cache command was found")
        try:
            output = subprocess.check_output(
                cmd, stderr=subprocess.DEVNULL, text=True, timeout=5
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"ARP cache query failed: {type(exc).__name__}") from exc
        results = []
        patterns = (
            re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<mac>[0-9a-f:-]{11,})\s+(?P<state>\w+)", re.I),
            re.compile(r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>[0-9a-f:]{11,})", re.I),
            re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+\S+\s+lladdr\s+(?P<mac>[0-9a-f:]{11,})", re.I),
        )
        seen = set()
        for line in output.splitlines():
            for pattern in patterns:
                match = pattern.search(line)
                if not match:
                    continue
                ip = match.group("ip")
                try:
                    if ipaddress.ip_address(ip) not in network_obj:
                        break
                except ValueError:
                    break
                mac = match.group("mac")
                if ip not in seen:
                    seen.add(ip)
                    results.append({"ip": ip, "mac": mac, "state": match.groupdict().get("state")})
                break
        return sorted(results, key=lambda row: ipaddress.ip_address(row["ip"]))


# ============== Traceroute ==============
def traceroute(target: str, max_hops: int = 30, timeout: float = 2.0) -> List[Dict]:
    """Trace IPv4/IPv6 hops with raw ICMP receive sockets and normalized peer IPs."""
    if isinstance(max_hops, bool) or not 1 <= int(max_hops) <= 64:
        raise ValueError("max_hops must be between 1 and 64")
    if not math.isfinite(float(timeout)) or not 0.1 <= float(timeout) <= 10:
        raise ValueError("timeout must be between 0.1 and 10 seconds")
    try:
        info = socket.getaddrinfo(target, None, type=socket.SOCK_DGRAM)[0]
    except OSError as exc:
        return [{"ttl": 0, "ip": None, "error": f"DNS resolution failed: {type(exc).__name__}"}]
    family, destination = info[0], info[4][0]
    protocol = socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6
    ttl_option = socket.IP_TTL if family == socket.AF_INET else socket.IPV6_UNICAST_HOPS
    destination_port = 33434
    hops: List[Dict] = []
    try:
        with socket.socket(family, socket.SOCK_RAW, protocol) as receiver, socket.socket(
            family, socket.SOCK_DGRAM, socket.IPPROTO_UDP
        ) as sender:
            receiver.settimeout(timeout)
            for ttl in range(1, int(max_hops) + 1):
                sender.setsockopt(socket.IPPROTO_IP if family == socket.AF_INET else socket.IPPROTO_IPV6, ttl_option, ttl)
                try:
                    sender.sendto(b"SpectraScan-traceroute", (destination, destination_port + ttl))
                    packet, address = receiver.recvfrom(2048)
                    hop_ip = address[0] if isinstance(address, tuple) else str(address)
                    hops.append({
                        "ttl": ttl, "ip": hop_ip,
                        "hostname": None,
                        "destination_reached": ipaddress.ip_address(hop_ip) == ipaddress.ip_address(destination),
                    })
                    if hops[-1]["destination_reached"]:
                        break
                except socket.timeout:
                    hops.append({"ttl": ttl, "ip": "*", "hostname": "Timeout", "destination_reached": False})
    except PermissionError:
        return [{"ttl": 0, "ip": None, "error": "Traceroute requires permission to create raw ICMP sockets."}]
    except OSError as exc:
        return [{"ttl": 0, "ip": None, "error": f"{type(exc).__name__}: {exc}"}]
    return hops


# ============== Main Port Scanner ==============
class PortScanner:
    __slots__ = (
        "target", "timeout", "threads", "scan_type", "timing", "ports", "decoys",
        "check_vulns", "http_enum", "tls_scan", "rate_limit", "resolved_ip",
        "results", "vulnerabilities", "observations", "errors", "start_time",
        "start_timestamp", "end_time", "rate_limiter", "result_lock", "error_lock",
        "scan_context", "scan_id", "status", "show_progress",
    )

    def __init__(self, target: str, **kwargs):
        if not isinstance(target, str) or not target.strip():
            raise ValueError("target must be a non-empty string")
        self.target = validate_scan_target(target.strip(), allow_cidr=False)
        raw_timeout = kwargs.get("timeout", 1.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise ValueError("timeout must be a finite positive number")
        self.timeout = float(raw_timeout)
        if not math.isfinite(self.timeout) or not 0 < self.timeout <= 120:
            raise ValueError("timeout must be between 0 and 120 seconds")

        raw_threads = kwargs.get("threads", 100)
        if isinstance(raw_threads, bool) or not isinstance(raw_threads, int):
            raise ValueError("threads must be an integer between 1 and 128")
        self.threads = raw_threads
        if not 1 <= self.threads <= 128:
            raise ValueError("threads must be between 1 and 128")

        self.scan_type = kwargs.get("scan_type", "tcp")
        if not isinstance(self.scan_type, str) or self.scan_type not in {"tcp", "syn", "udp"}:
            raise ValueError("scan_type must be tcp, syn, or udp")
        self.timing = kwargs.get("timing", "T3")
        if not isinstance(self.timing, str) or (
            self.timing not in TIMING_PROFILES and self.timing != "custom"
        ):
            raise ValueError("timing must be a supported timing profile or custom")

        raw_ports = kwargs.get("ports", list(COMMON_PORTS.keys()))
        try:
            self.ports = list(raw_ports)
        except TypeError as exc:
            raise ValueError("ports must be an iterable of integers") from exc
        if not self.ports or any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in self.ports
        ):
            raise ValueError("ports must contain integers between 1 and 65535")
        self.ports = sorted(set(self.ports))
        self.decoys = list(kwargs.get("decoys", []) or [])
        for flag_name in ("check_vulns", "http_enum", "tls_scan", "show_progress"):
            flag_value = kwargs.get(flag_name, False)
            if not isinstance(flag_value, bool):
                raise ValueError(f"{flag_name} must be a boolean")
        self.check_vulns = kwargs.get("check_vulns", False)
        self.http_enum = kwargs.get("http_enum", False)
        self.tls_scan = kwargs.get("tls_scan", False)

        raw_rate = kwargs.get("rate_limit", 0)
        if isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)):
            raise ValueError("rate_limit must be a finite non-negative number")
        self.rate_limit = float(raw_rate)
        if not math.isfinite(self.rate_limit) or self.rate_limit < 0:
            raise ValueError("rate_limit must be a finite non-negative number")

        self.resolved_ip = None
        self.results = []
        self.vulnerabilities = []
        self.observations = []
        self.errors = []
        self.start_time = None
        self.start_timestamp = None
        self.end_time = None
        self.rate_limiter = RateLimiter(self.rate_limit) if self.rate_limit else None
        self.result_lock = threading.Lock()
        self.error_lock = threading.Lock()
        context = kwargs.get("scan_context")
        if context is not None and not isinstance(context, ScanContext):
            raise TypeError("scan_context must be a ScanContext")
        self.scan_context = context or ScanContext(kwargs.get("scan_timeout", 300.0))
        self.scan_id = uuid.uuid4().hex
        self.status = "pending"
        self.show_progress = kwargs.get("show_progress", False)

        if self.timing in TIMING_PROFILES:
            profile = TIMING_PROFILES[self.timing]
            self.threads = profile["threads"]
            self.timeout = profile["timeout"]

    def cancel(self) -> None:
        """Request cooperative cancellation of this scan."""
        self.scan_context.cancel("cancelled")

    def _operation_timeout(self) -> float:
        return self.scan_context.bounded_timeout(self.timeout)

    def initialize(self):
        print(f"\n{BOLD}{CYAN}{'='*60}")
        print(f"{BOLD}{CYAN}[*] SpectraScan - Enhanced Edition")
        print(f"{CYAN}{'='*60}{RESET}")
        self.resolved_ip = resolve_host(self.target)
        hostname = reverse_dns(self.resolved_ip)
        print(f"{CYAN}[*] Target: {self.target} ({self.resolved_ip})")
        print(f"[*] Hostname: {hostname}")
        print(f"[*] Scan Type: {self.scan_type.upper()}")
        print(f"[*] Ports: {len(self.ports)}")
        print(f"[*] Threads: {self.threads}")
        print(f"[*] Timing: {self.timing} ({TIMING_PROFILES[self.timing]['name']})")
        if self.decoys:
            print(f"{YELLOW}[*] Decoys: {len(self.decoys)} IPs active")
        if self.rate_limit:
            print(f"{YELLOW}[*] Rate Limit: {self.rate_limit} pps")
        print(f"{CYAN}{'='*60}{RESET}\n")

    def _record_error(self, category: str, message: str, port: Optional[int] = None) -> None:
        row = ScanError(
            category=str(category)[:80],
            message=str(message)[:500] or "Unspecified scan error",
            port=port,
        ).to_dict()
        with self.error_lock:
            if category in {"scan_timeout", "scan_cancelled"}:
                if any(item.get("category") == category for item in self.errors):
                    return
            self.errors.append(row)

    def _enrich_open_result(self, result: Dict) -> None:
        """Attach requested HTTP/TLS evidence using the remaining scan budget."""
        port = int(result["port"])
        try:
            parsed = urllib.parse.urlsplit(
                self.target if "://" in self.target else f"//{self.target}"
            )
            server_hostname = parsed.hostname or self.target
        except ValueError:
            server_hostname = self.resolved_ip or self.target

        if self.http_enum and port in {80, 443, 8000, 8080, 8081, 8443, 8888, 9443}:
            use_ssl = port in {443, 8443, 9443}
            timeout = min(self._operation_timeout(), 5.0)
            http_result = HTTPEnumerator.get_headers(
                self.resolved_ip, port, use_ssl=use_ssl, timeout=timeout
            )
            timeout = min(self._operation_timeout(), 3.0)
            http_result["paths"] = HTTPEnumerator.enumerate_paths(
                self.resolved_ip, port, use_ssl=use_ssl, timeout=timeout
            )
            result["http"] = http_result

        tls_ports = {
            443, 465, 636, 853, 989, 990, 992, 993, 994, 995,
            8443, 9443, 10443,
        }
        if self.tls_scan and port in tls_ports:
            result["tls"] = SSLAnalyzer.analyze(
                self.resolved_ip, port, timeout=min(self._operation_timeout(), 5.0),
                server_hostname=server_hostname, enumerate_ciphers=True,
            )

    def scan_port(self, port: int) -> Dict:
        self.scan_context.check()
        if self.rate_limiter:
            self.rate_limiter.wait(self.scan_context)
        service_value = COMMON_PORTS.get(port, "unknown")

        if self.scan_type == "udp":
            udp_result = UDPScan().scan(
                self.resolved_ip, port, timeout=self._operation_timeout()
            )
            service = udp_result.get("service", (service_value, ""))
            if isinstance(service, tuple):
                service = service[0] if service else "unknown"
            return {
                "port": port, "protocol": "udp", "state": udp_result.get("state", "error"),
                "service": service, "description": PORT_DESCRIPTIONS.get(port, ""),
                "banner": "", "response": udp_result.get("response", ""),
                "error": udp_result.get("error"),
                "version_info": {"type": "unknown", "version": "unknown"},
                "vulnerabilities": [],
            }

        if self.scan_type == "syn":
            state = SYNScan().scan(
                self.resolved_ip, port, timeout=self._operation_timeout()
            )
            result = {
                "port": port, "protocol": "tcp", "state": state, "service": service_value,
                "description": PORT_DESCRIPTIONS.get(port, ""), "banner": "",
                "version_info": {"type": "unknown", "version": "unknown"},
                "vulnerabilities": [],
            }
            if state == "open":
                result["banner"] = grab_banner(
                    self.resolved_ip, port, self._operation_timeout()
                )
                result["version_info"] = identify_service(result["banner"])
                if self.check_vulns:
                    result["vulnerabilities"] = check_vulnerabilities(
                        port, service_value, result["banner"]
                    )
                try:
                    self._enrich_open_result(result)
                except ScanControlError as exc:
                    category = "scan_timeout" if isinstance(exc, ScanTimedOut) else "scan_cancelled"
                    result["enrichment_error"] = {"category": category, "message": str(exc)}
            return result

        result = {
            "port": port, "protocol": "tcp", "state": "closed",
            "service": service_value, "description": PORT_DESCRIPTIONS.get(port, ""),
            "banner": "", "version_info": {"type": "unknown", "version": "unknown"},
            "vulnerabilities": [],
        }
        sock = None
        try:
            family = socket.AF_INET6 if ipaddress.ip_address(self.resolved_ip).version == 6 else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(self._operation_timeout())
            address = (
                (self.resolved_ip, port, 0, 0)
                if family == socket.AF_INET6 else (self.resolved_ip, port)
            )
            connect_result = sock.connect_ex(address)
            if connect_result == 0:
                result["state"] = "open"
                result["banner"] = grab_banner(
                    self.resolved_ip, port, self._operation_timeout()
                )
                result["version_info"] = identify_service(result["banner"])
                if self.check_vulns:
                    result["vulnerabilities"] = check_vulnerabilities(
                        port, result["service"], result["banner"]
                    )
                try:
                    self._enrich_open_result(result)
                except ScanControlError as exc:
                    category = "scan_timeout" if isinstance(exc, ScanTimedOut) else "scan_cancelled"
                    result["enrichment_error"] = {"category": category, "message": str(exc)}
            elif connect_result in {errno.ECONNREFUSED, 10061}:
                result["state"] = "closed"
            elif connect_result in {
                errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH,
                getattr(errno, "EHOSTDOWN", errno.EHOSTUNREACH), 10060, 10051, 10065,
            }:
                result["state"] = "filtered"
            else:
                result["state"] = "error"
                result["error"] = f"connect_ex: {connect_result} ({os.strerror(connect_result) if connect_result < 256 else 'socket error'})"
        except ScanControlError:
            raise
        except socket.timeout:
            result["state"] = "filtered"
        except OSError as exc:
            result["state"] = "error"
            result["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        return result

    def scan(self) -> List[Dict]:
        """Run a bounded worker pool under one cooperative global deadline."""
        self.scan_context.start()
        self.start_time = time.monotonic()
        self.start_timestamp = datetime.now().astimezone().isoformat()
        self.end_time = None
        self.status = "running"
        self.results = []
        self.vulnerabilities = []
        self.observations = []
        self.errors = []
        sentinel = object()
        work_queue = queue.Queue(maxsize=max(2, self.threads * 2))

        def worker(progress=None, task_id=None):
            while True:
                port = work_queue.get()
                try:
                    if port is sentinel:
                        return
                    try:
                        self.scan_context.check()
                        result = self.scan_port(port)
                    except ScanTimedOut as exc:
                        self.scan_context.cancel("timed_out")
                        self._record_error("scan_timeout", str(exc))
                        result = None
                    except ScanCancelled as exc:
                        self._record_error("scan_cancelled", str(exc))
                        result = None
                    except Exception as exc:
                        result = {
                            "port": port,
                            "protocol": "udp" if self.scan_type == "udp" else "tcp",
                            "state": "error",
                            "service": COMMON_PORTS.get(port, "unknown"),
                            "banner": "",
                            "error": f"{type(exc).__name__}: {exc}",
                            "vulnerabilities": [],
                        }
                    if result is not None:
                        if result.get("state") == "error":
                            self._record_error(
                                "port_probe_error",
                                result.get("error") or "Probe returned an error state",
                                port,
                            )
                        enrichment_error = result.get("enrichment_error")
                        if enrichment_error:
                            self._record_error(
                                enrichment_error.get("category", "enrichment_error"),
                                enrichment_error.get("message", "Enrichment incomplete"),
                                port,
                            )
                        if result.get("vulnerabilities"):
                            with self.result_lock:
                                self.vulnerabilities.extend(result["vulnerabilities"])
                        if result.get("state") == "open" or (
                            self.scan_type == "udp" and result.get("state") == "open|filtered"
                        ):
                            with self.result_lock:
                                self.results.append(result)
                                if result.get("state") == "open":
                                    self.observations.append(create_port_observation(
                                        self.resolved_ip or self.target,
                                        port,
                                        result.get("protocol", self.scan_type),
                                        str(result.get("service") or "unknown"),
                                        result.get("banner") or "",
                                    ))
                            try:
                                self._print_result(result)
                            except Exception as exc:
                                self._record_error(
                                    "display_error",
                                    f"{type(exc).__name__}: {exc}",
                                    port,
                                )
                finally:
                    work_queue.task_done()
                    if progress is not None:
                        try:
                            progress.advance(task_id)
                        except Exception as exc:
                            self._record_error(
                                "progress_error",
                                f"{type(exc).__name__}: {exc}",
                            )

        def execute(progress=None):
            task_id = None
            if progress is not None:
                task_id = progress.add_task("Scanning ports", total=len(self.ports))
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                workers = [
                    executor.submit(worker, progress, task_id)
                    for _ in range(self.threads)
                ]
                try:
                    for port in self.ports:
                        work_queue.put(port)
                except KeyboardInterrupt:
                    self.scan_context.cancel("cancelled")
                finally:
                    for _ in workers:
                        work_queue.put(sentinel)
                try:
                    work_queue.join()
                except KeyboardInterrupt:
                    self.scan_context.cancel("cancelled")
                    work_queue.join()
                for future in workers:
                    try:
                        future.result()
                    except Exception as exc:
                        self._record_error(
                            "worker_error",
                            f"{type(exc).__name__}: {exc}",
                        )

        try:
            if self.show_progress:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    MofNCompleteColumn(),
                    TimeElapsedColumn(),
                    transient=True,
                ) as progress:
                    execute(progress)
            else:
                execute()
        except KeyboardInterrupt:
            self.scan_context.cancel("cancelled")
            self._record_error("scan_cancelled", "Scan cancelled by user")
        finally:
            self.end_time = time.monotonic()

        if self.scan_context.reason == "timed_out":
            self.status = "timed_out"
        elif self.scan_context.cancel_event.is_set():
            self.status = "cancelled"
        elif self.errors:
            self.status = "completed_with_errors"
        else:
            self.status = "completed"
        self.results.sort(key=lambda item: item["port"])
        self.vulnerabilities = deduplicate_findings(
            self.vulnerabilities, default_target=self.resolved_ip or self.target
        )
        return self.results

    def _print_result(self, result: Dict):
        vuln_count = len(result.get("vulnerabilities", []))
        vuln_str = f" {RED}[!]{vuln_count} vulns{RESET}" if vuln_count else ""
        banner = result.get("banner", "") or ""
        banner_display = banner[:50] if len(banner) > 50 else banner

        # Handle service being either a tuple or string
        service = result.get("service", "unknown")
        if isinstance(service, tuple):
            service = service if service else "unknown"
        service_display = service or "unknown"

        # Description fallback chain: description field -> PORT_DESCRIPTIONS -> service
        description = result.get("description", "") or PORT_DESCRIPTIONS.get(
            result.get("port"), service_display
        )
        if isinstance(description, tuple):
            description_display = description if description else ""
        else:
            description_display = description

        print(
            f"{GREEN}[+] Port {result['port']:>5}/{result.get('protocol', 'tcp')}  "
            f"{result['state']:<10} {service_display:<12} "
            f"{CYAN}| {banner_display}{vuln_str}{RESET}"
        )

    def print_summary(self):
        duration = (
            max(0.0, self.end_time - self.start_time)
            if self.start_time is not None and self.end_time is not None else 0.0
        )
        print(f"\n{CYAN}{'='*60}")
        print(f"{GREEN}[✓] Scan {self.status} in {duration:.2f} seconds")
        print(f"[+] Found {len(self.results)} responsive ports")
        print(f"[!] Recorded {len(self.errors)} scan error(s)")
        if self.results:
            print(f"\n{YELLOW}Responsive Ports Summary:{RESET}")
            print(f"{'Port':<10}{'Service':<15}{'State':<15}{'Version'}")
            print(f"{'-'*50}")
            for row in sorted(self.results, key=lambda item: item["port"]):
                service = row.get("service", "unknown")
                if isinstance(service, tuple):
                    service = " ".join(str(part) for part in service if part)
                version = (row.get("version_info") or {}).get("version", "N/A")
                print(f"{row['port']:<10}{service:<15}{row.get('state', ''):<15}{version}")
        if self.vulnerabilities:
            print(f"\n{RED}[!] Evidence-backed findings: {len(self.vulnerabilities)}{RESET}")
            for finding in self.vulnerabilities:
                print(
                    f"  {RED}•{RESET} {finding.get('title') or finding.get('vulnerability')} "
                    f"[{finding.get('classification', 'Informational')}]"
                )
        if self.status in {"timed_out", "cancelled", "completed_with_errors"}:
            print(f"{YELLOW}[!] Results are partial or contain errors; review the report status and errors.{RESET}")
        print(f"{CYAN}{'='*60}{RESET}")

    def get_results(self) -> Dict:
        duration = (
            max(0.0, self.end_time - self.start_time)
            if self.start_time is not None and self.end_time is not None else 0.0
        )
        report = ScanResult(
            target=self.target,
            resolved_ip=self.resolved_ip,
            scan_type=self.scan_type,
            timestamp=self.start_timestamp or datetime.now().astimezone().isoformat(),
            duration=duration,
            scan_id=self.scan_id,
            status=self.status,
            errors=list(self.errors),
            open_ports=list(self.results),
            vulnerabilities=list(self.vulnerabilities),
        ).to_dict()
        report.update({
            "observations": list(self.observations),
            "http_enumeration_enabled": self.http_enum,
            "tls_analysis_enabled": self.tls_scan,
        })
        return report

    def export_json(self, filename: str):
        path = write_report(self.get_results(), filename, "json")
        print(f"{GREEN}[+] JSON report saved: {path}")

    def export_html(self, filename: str):
        path = write_report(self.get_results(), filename, "html")
        print(f"{GREEN}[+] HTML report saved: {path}")

    def export_csv(self, filename: str):
        path = write_report(self.get_results(), filename, "csv")
        print(f"{GREEN}[+] CSV report saved: {path}")

    def export_markdown(self, filename: str):
        path = write_report(self.get_results(), filename, "markdown")
        print(f"{GREEN}[+] Markdown report saved: {path}")


# ============== Network Scanner ==============
class NetworkScanner:
    @staticmethod
    def scan_network(network: str, ports: List[int] = None, **kwargs) -> List[Dict]:
        max_targets = int(kwargs.pop("max_targets", 1024))
        exclusions = kwargs.pop("exclusions", None)
        host_workers = int(kwargs.pop("host_workers", 4))
        confirmed = bool(kwargs.pop("large_scan_confirmed", False))
        rows = run_network_port_scan(
            network, {"ports": ports or list(COMMON_PORTS.keys()), **kwargs},
            exclusions=exclusions, max_targets=max_targets,
            host_workers=host_workers, large_scan_confirmed=confirmed,
        )
        return [
            {"ip": row["ip"], "hostname": reverse_dns(row["ip"]), "ports": row["ports"]}
            for row in rows
        ]


# ============== Protocol Module Scanner ==============
class ProtocolModuleScanner:
    """Interactive-menu adapter that dispatches to the real protocol modules."""

    @staticmethod
    def _print_result(name: str, result: Dict):
        console.print(f"\n[bold cyan]--- {name} ---[/bold cyan]")
        console.print(json.dumps(result, indent=2, ensure_ascii=False, default=str), markup=False)

    @staticmethod
    def _ip(target: str) -> str:
        if not target or "/" in target:
            raise ValueError("Protocol enumeration requires one authorized host")
        return resolve_host(target)

    @staticmethod
    def _invoke(
        adapter,
        *args,
        scan_context: Optional[ScanContext] = None,
        timeout: float = 10.0,
        **kwargs,
    ):
        """Invoke a protocol adapter with shared cancellation and bounded timeout."""
        context = scan_context or ScanContext(timeout=60.0)
        started = time.monotonic()
        result = {}
        try:
            context.start()
            context.check()
            try:
                parameters = inspect.signature(adapter).parameters
            except (TypeError, ValueError):
                parameters = {}
            if "timeout" in parameters and "timeout" not in kwargs:
                kwargs["timeout"] = context.bounded_timeout(timeout)
            if "scan_context" in parameters:
                kwargs["scan_context"] = context
            raw = adapter(*args, **kwargs)
            context.check()
            if isinstance(raw, dict):
                result = dict(raw)
                result.setdefault(
                    "status",
                    "failed" if result.get("error") or result.get("errors") else "completed",
                )
            else:
                result = {"status": "completed", "result": raw}
        except ScanControlError as exc:
            result = {
                "status": "timed_out" if isinstance(exc, ScanTimedOut) else "cancelled",
                "errors": [{"category": "scan_control", "message": str(exc)}],
            }
        except Exception as exc:
            result = {
                "status": "failed",
                "errors": [{
                    "category": "protocol_exception",
                    "message": f"{type(exc).__name__}: {exc}"[:500],
                }],
            }
        result.setdefault("duration_seconds", round(time.monotonic() - started, 3))
        return result

    @staticmethod
    def run_smb(target: str):
        result = ProtocolModuleScanner._invoke(SMBEnumerator.scan, ProtocolModuleScanner._ip(target))
        ProtocolModuleScanner._print_result("SMB Enumerator", result)
        return result

    @staticmethod
    def run_snmp(target: str):
        from modules.snmp_enum import SNMPEnumerator
        result = ProtocolModuleScanner._invoke(SNMPEnumerator.scan, ProtocolModuleScanner._ip(target))
        ProtocolModuleScanner._print_result("SNMP Enumerator", result)
        return result

    @staticmethod
    def run_ldap(target: str, port: int = 389):
        result = ProtocolModuleScanner._invoke(LDAPEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("LDAP Enumerator", result)
        return result

    @staticmethod
    def run_rdp(target: str):
        from modules.rdp_enum import RDPEnumerator
        result = ProtocolModuleScanner._invoke(RDPEnumerator.scan, ProtocolModuleScanner._ip(target))
        ProtocolModuleScanner._print_result("RDP Enumerator", result)
        return result

    @staticmethod
    def run_smtp(target: str, port: int = 25, test_relay: bool = True):
        from modules.smtp_enum import SMTPEnumerator
        result = ProtocolModuleScanner._invoke(SMTPEnumerator.scan, ProtocolModuleScanner._ip(target), port=port, test_relay=test_relay)
        ProtocolModuleScanner._print_result("SMTP Enumerator", result)
        return result

    @staticmethod
    def run_dns_zone(domain: str):
        result = ProtocolModuleScanner._invoke(DNSZone.scan, domain)
        ProtocolModuleScanner._print_result("DNS Zone Transfer", result)
        return result

    @staticmethod
    def run_nfs(target: str):
        from modules.nfs_enum import NFSEnumerator
        result = ProtocolModuleScanner._invoke(NFSEnumerator.scan, ProtocolModuleScanner._ip(target))
        ProtocolModuleScanner._print_result("NFS Enumerator", result)
        return result

    @staticmethod
    def run_vnc(target: str, port: int = 5900):
        from modules.vnc_enum import VNCEnumerator
        result = ProtocolModuleScanner._invoke(VNCEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("VNC Enumerator", result)
        return result

    @staticmethod
    def run_redis(target: str, port: int = 6379):
        from modules.redis_enum import RedisEnumerator
        result = ProtocolModuleScanner._invoke(RedisEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("Redis Enumerator", result)
        return result

    @staticmethod
    def run_mongodb(target: str, port: int = 27017):
        from modules.mongodb_enum import MongoDBEnumerator
        result = ProtocolModuleScanner._invoke(MongoDBEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("MongoDB Enumerator", result)
        return result

    @staticmethod
    def run_sip(target: str, port: int = 5060):
        from modules.sip_enum import SIPEnumerator
        result = ProtocolModuleScanner._invoke(SIPEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("SIP Enumerator", result)
        return result

    @staticmethod
    def run_rtsp(target: str, port: int = 554):
        from modules.rtsp_enum import RTSPEnumerator
        result = ProtocolModuleScanner._invoke(RTSPEnumerator.scan, ProtocolModuleScanner._ip(target), port=port)
        ProtocolModuleScanner._print_result("RTSP Enumerator", result)
        return result

    @staticmethod
    def run_databases(target: str):
        from modules.database_enum import scan_all_databases
        result = ProtocolModuleScanner._invoke(scan_all_databases, ProtocolModuleScanner._ip(target))
        ProtocolModuleScanner._print_result("Database Enumerator", result)
        return result


def run_protocol_modules():
    """Interactive menu for protocol modules."""
    console.print("\n[bold cyan]--- PROTOCOL ENUMERATION MODULES ---[/bold cyan]")
    console.print("[bold green]1.[/bold green] SMB Enumerator")
    console.print("[bold green]2.[/bold green] SNMP Enumerator")
    console.print("[bold green]3.[/bold green] LDAP Enumerator")
    console.print("[bold green]4.[/bold green] RDP Enumerator")
    console.print("[bold green]5.[/bold green] SMTP Enumerator")
    console.print("[bold green]6.[/bold green] DNS Zone Transfer")
    console.print("[bold green]7.[/bold green] NFS Enumerator")
    console.print("[bold green]8.[/bold green] VNC Enumerator")
    console.print("[bold green]9.[/bold green] Redis Enumerator")
    console.print("[bold green]10.[/bold green] MongoDB Enumerator")
    console.print("[bold green]11.[/bold green] SIP Enumerator")
    console.print("[bold green]12.[/bold green] RTSP Enumerator")
    console.print("[bold green]13.[/bold green] Database Scan (MySQL/Postgres/MSSQL)")
    console.print("[bold blue]14.[/bold blue] Dark Web Recon")
    console.print("[bold red]15.[/bold red] Back to main menu")

    choice = hacker_input("Select module")

    def _safe_int(prompt: str, default: int) -> int:
        raw = hacker_input(prompt, str(default))
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    try:
        if choice == "1":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_smb(target)
        elif choice == "2":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_snmp(target)
        elif choice == "3":
            target = hacker_input("Enter target IP/hostname")
            port = _safe_int("Port (default 389)", 389)
            if target:
                ProtocolModuleScanner.run_ldap(target, port)
        elif choice == "4":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_rdp(target)
        elif choice == "5":
            target = hacker_input("Enter target IP/hostname")
            relay = Confirm.ask("Test open relay?", default=True)
            if target:
                ProtocolModuleScanner.run_smtp(target, test_relay=relay)
        elif choice == "6":
            domain = hacker_input("Enter domain (e.g., example.com)")
            if domain:
                ProtocolModuleScanner.run_dns_zone(domain)
        elif choice == "7":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_nfs(target)
        elif choice == "8":
            target = hacker_input("Enter target IP/hostname")
            port = _safe_int("Port (default 5900)", 5900)
            if target:
                ProtocolModuleScanner.run_vnc(target, port)
        elif choice == "9":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_redis(target)
        elif choice == "10":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_mongodb(target)
        elif choice == "11":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_sip(target)
        elif choice == "12":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_rtsp(target)
        elif choice == "13":
            target = hacker_input("Enter target IP/hostname")
            if target:
                ProtocolModuleScanner.run_databases(target)
        elif choice == "14":
            # ---- Dark Web Recon ----
            try:
                run_darkweb_menu()
            except KeyboardInterrupt:
                console.print(
                    "[*] Dark Web module interrupted.",
                    style="yellow")
            except Exception as e:
                console.print(
                    f"[!] Dark Web module error: {e}",
                    style="bold red")
        elif choice == "15":
            return
        else:
            console.print("[!] Invalid option.", style="red")
    except Exception as e:
        console.print(f"{RED}[!] Error: {e}{RESET}", style="red")


# ============== Domain Intelligence Scanner ==============
class DomainScanner:
    """Passive-first domain intelligence for SpectraScan.

    Keeps the existing DomainScanner.scan(domain, report_manager) API while
    adding WHOIS, DNS, SPF, DMARC, DKIM selector checks, CAA, DNSSEC evidence,
    Certificate Transparency, passive subdomain discovery, HTTP/TLS metadata,
    security headers, technology/CDN hints, robots.txt, sitemap and scoring.
    """

    VERSION = PROJECT_VERSION
    HTTP_TIMEOUT = 12
    DNS_TIMEOUT = 4
    CT_TIMEOUT = 20
    USER_AGENT = f"SpectraScan-DomainIntelligence/{VERSION}"

    DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV")
    SECURITY_HEADERS = (
        "strict-transport-security", "content-security-policy",
        "x-content-type-options", "x-frame-options", "referrer-policy",
        "permissions-policy", "cross-origin-opener-policy",
        "cross-origin-resource-policy",
    )
    DKIM_SELECTORS = (
        "default", "selector1", "selector2", "google", "k1", "k2",
        "mail", "dkim", "s1", "s2", "smtp", "mandrill", "zoho",
        "sendgrid", "mailjet", "amazonses", "protonmail",
    )
    TECH_PATTERNS = {
        "WordPress": (r"/wp-content/", r"/wp-includes/", r"wp-json"),
        "Drupal": (r"drupalSettings", r"/sites/default/"),
        "Joomla": (r"/media/system/", r"joomla"),
        "Next.js": (r"__NEXT_DATA__", r"/_next/"),
        "Nuxt": (r"__NUXT__", r"/_nuxt/"),
        "React": (r"react(?:dom)?",),
        "Vue.js": (r"vue(?:\.router)?",),
        "Angular": (r"ng-version", r"angular"),
        "jQuery": (r"jquery",),
        "Bootstrap": (r"bootstrap",),
        "Tailwind CSS": (r"tailwind",),
        "Google Analytics": (r"google-analytics", r"gtag", r"googletagmanager"),
        "Google Tag Manager": (r"googletagmanager", r"gtm\.js"),
        "Cloudflare": (r"cf-ray", r"cloudflare"),
    }
    CDN_PATTERNS = {
        "Cloudflare": ("cf-ray", "cf-cache-status", "cloudflare"),
        "Akamai": ("akamai", "x-akamai"),
        "Fastly": ("fastly", "x-served-by"),
        "Amazon CloudFront": ("cloudfront", "x-amz-cf-id", "x-amz-cf-pop"),
        "Imperva": ("imperva", "incap_ses", "visid_incap"),
        "Azure Front Door": ("x-azure-ref", "azure"),
    }

    @staticmethod
    def normalize_domain(value: str) -> str:
        value = (value or "").strip()
        if not value:
            return ""
        if "://" not in value:
            value = "https://" + value
        try:
            host = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(value).hostname or ""
        except Exception:
            host = ""
        return host.lower().rstrip(".")

    @staticmethod
    def _unique(values):
        seen, out = set(), []
        for value in values or []:
            if value is None:
                continue
            value = str(value).strip().rstrip(".")
            if value and value.lower() not in seen:
                seen.add(value.lower())
                out.append(value)
        return out

    @staticmethod
    def _write(report_manager, text):
        try:
            report_manager.write(str(text))
        except Exception:
            pass

    MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024

    @staticmethod
    def _bounded_timeout(scan_context, requested):
        if scan_context is None:
            return requested
        scan_context.check()
        return scan_context.bounded_timeout(requested)

    @classmethod
    def _http(cls, url, timeout=None, scan_context=None, params=None):
        """Fetch a bounded UTF-8/HTTP body without buffering untrusted responses."""
        response = None
        try:
            import requests
            effective_timeout = cls._bounded_timeout(
                scan_context, timeout or cls.HTTP_TIMEOUT
            )
            response = requests.get(
                url,
                params=params,
                headers={"User-Agent": cls.USER_AGENT, "Accept": "*/*"},
                timeout=(min(3.0, effective_timeout), min(4.0, effective_timeout)),
                allow_redirects=True,
                verify=True,
                stream=True,
            )
            declared_length = response.headers.get("Content-Length")
            if declared_length is not None:
                try:
                    if int(declared_length) > cls.MAX_HTTP_RESPONSE_BYTES:
                        response.close()
                        return None
                except (TypeError, ValueError, OverflowError):
                    response.close()
                    return None

            chunks = []
            received = 0
            for chunk in response.iter_content(chunk_size=65536):
                if scan_context is not None:
                    scan_context.check()
                if not chunk:
                    continue
                received += len(chunk)
                if received > cls.MAX_HTTP_RESPONSE_BYTES:
                    response.close()
                    return None
                chunks.append(chunk)

            response._content = b"".join(chunks)
            response._content_consumed = True
            response.close()
            return response
        except ScanControlError:
            if response is not None:
                response.close()
            raise
        except requests.RequestException:
            if response is not None:
                response.close()
            return None
        except Exception:
            if response is not None:
                response.close()
            return None

    @classmethod
    def _whois(cls, domain, scan_context=None):
        result = {"available": False, "source": None, "registrar": None,
                  "organization": None, "creation_date": None,
                  "expiration_date": None, "updated_date": None,
                  "name_servers": [], "status": [], "emails": [], "raw": None}
        script = (
            "import json, sys, whois\n"
            "data = whois.whois(sys.argv[1])\n"
            "fields = ('registrar', 'org', 'creation_date', 'expiration_date', "
            "'updated_date', 'name_servers', 'status', 'emails')\n"
            "print(json.dumps({key: getattr(data, key, None) for key in fields}, default=str))\n"
        )
        try:
            timeout = cls._bounded_timeout(scan_context, 20.0)
            proc = subprocess.run(
                [sys.executable, "-c", script, domain],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                result["available"] = True
                result["source"] = "python-whois"
                result["registrar"] = str(payload.get("registrar") or "") or None
                result["organization"] = str(payload.get("org") or "") or None
                for key in ("creation_date", "expiration_date", "updated_date"):
                    result[key] = str(payload.get(key)) if payload.get(key) else None
                for key in ("name_servers", "status", "emails"):
                    value = payload.get(key) or []
                    if not isinstance(value, list):
                        value = [value]
                    result[key] = cls._unique(value)[:100]
                return result
            result["error"] = "python-whois lookup returned no structured result"
        except ScanControlError:
            raise
        except subprocess.TimeoutExpired:
            if scan_context is not None:
                scan_context.check()
            result["error"] = "WHOIS lookup timed out"
        except Exception as exc:
            result["error"] = type(exc).__name__

        try:
            timeout = cls._bounded_timeout(scan_context, 20.0)
            proc = subprocess.run(
                ["whois", domain], capture_output=True, text=True,
                timeout=timeout, check=False,
            )
            raw = (proc.stdout or proc.stderr or "").strip()
            if raw:
                result["available"] = True
                result["source"] = "system-whois"
                result["raw"] = raw[:cls.MAX_HTTP_RESPONSE_BYTES]
                patterns = {
                    "registrar": r"(?im)^Registrar(?: Name)?:\s*(.+)$",
                    "organization": r"(?im)^(?:Registrant Organization|Organization):\s*(.+)$",
                    "creation_date": r"(?im)^(?:Creation Date|Created|Registered On):\s*(.+)$",
                    "expiration_date": r"(?im)^(?:Registry Expiry Date|Expiration Date|Expiry Date):\s*(.+)$",
                    "updated_date": r"(?im)^(?:Updated Date|Last Updated):\s*(.+)$",
                }
                for key, pattern in patterns.items():
                    match = re.search(pattern, raw)
                    if match:
                        result[key] = match.group(1).strip()
                result["name_servers"] = cls._unique(
                    re.findall(r"(?im)^(?:Name Server|Nameserver|nserver):\s*([^\s]+)", raw)
                )[:100]
        except ScanControlError:
            raise
        except subprocess.TimeoutExpired:
            if scan_context is not None:
                scan_context.check()
            result["error"] = "WHOIS command timed out"
        except Exception as exc:
            result["error"] = type(exc).__name__
        return result

    @classmethod
    def _dns(cls, domain, scan_context=None):
        result = {"records": {}, "errors": {}, "resolved_ips": []}
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            for rtype in cls.DNS_TYPES:
                if scan_context is not None:
                    scan_context.check()
                values = []
                try:
                    timeout = cls._bounded_timeout(scan_context, cls.DNS_TIMEOUT)
                    resolver.timeout = min(2.0, timeout)
                    answers = resolver.resolve(
                        domain, rtype, raise_on_no_answer=False, lifetime=timeout
                    )
                    for answer in answers:
                        if rtype == "MX":
                            values.append(f"{answer.exchange} (pref: {answer.preference})")
                        elif rtype == "SOA":
                            values.append(str(answer))
                        else:
                            values.append(str(answer).strip('"').rstrip('.'))
                except ScanControlError:
                    raise
                except Exception as exc:
                    result["errors"][rtype] = type(exc).__name__
                result["records"][rtype] = cls._unique(values)
        except ScanControlError:
            raise
        except ImportError:
            result["errors"]["dns"] = "dnspython is not installed"
        except Exception as exc:
            result["errors"]["dns"] = type(exc).__name__
        result["resolved_ips"] = cls._unique(
            result["records"].get("A", []) + result["records"].get("AAAA", [])
        )
        return result

    @classmethod
    def _spf(cls, dns_data):
        records = [x for x in dns_data.get("records", {}).get("TXT", []) if x.lower().startswith("v=spf1")]
        return {"present": bool(records), "records": records, "mechanisms": cls._unique(" ".join(records).split()[1:])}

    @classmethod
    def _dmarc(cls, domain, scan_context=None):
        result = {"present": False, "record": None, "policy": None}
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            timeout = cls._bounded_timeout(scan_context, cls.DNS_TIMEOUT + 1)
            resolver.timeout = min(2.0, timeout)
            values = [str(x).strip('"') for x in resolver.resolve(
                f"_dmarc.{domain}", "TXT", lifetime=timeout
            )]
            record = next((x for x in values if x.lower().startswith("v=dmarc1")), None)
            if record:
                result["present"] = True
                result["record"] = record
                match = re.search(r"(?:^|;)\s*p=([^;]+)", record, re.I)
                result["policy"] = match.group(1).strip().lower() if match else None
        except ScanControlError:
            raise
        except Exception as exc:
            result["error"] = type(exc).__name__
        return result

    @classmethod
    def _dkim(cls, domain, scan_context=None):
        result = {"tested": list(cls.DKIM_SELECTORS), "found": []}
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            for selector in cls.DKIM_SELECTORS:
                if scan_context is not None:
                    scan_context.check()
                try:
                    timeout = cls._bounded_timeout(scan_context, 3.0)
                    resolver.timeout = min(1.0, timeout)
                    values = [str(x).strip('"') for x in resolver.resolve(
                        f"{selector}._domainkey.{domain}", "TXT", lifetime=timeout
                    )]
                    if values:
                        result["found"].append({"selector": selector, "records": values[:20]})
                except ScanControlError:
                    raise
                except Exception:
                    continue
        except ScanControlError:
            raise
        except ImportError:
            result["error"] = "dnspython is not installed"
        return result

    @staticmethod
    def _security_headers(headers):
        normalized = {str(k).lower(): str(v) for k, v in headers.items()}
        return {key: normalized.get(key) for key in DomainScanner.SECURITY_HEADERS}

    @classmethod
    def _technologies(cls, response):
        body = (response.text or "")[:1500000]
        blob = body + "\n" + "\n".join(f"{k}: {v}" for k, v in response.headers.items())
        found = set()
        for name, patterns in cls.TECH_PATTERNS.items():
            if any(re.search(p, blob, re.I) for p in patterns):
                found.add(name)
        if response.headers.get("Server"):
            found.add("Server: " + response.headers["Server"].strip())
        if response.headers.get("X-Powered-By"):
            found.add("Powered-By: " + response.headers["X-Powered-By"].strip())
        return sorted(found)

    @classmethod
    def _cdn(cls, headers):
        blob = "\n".join(f"{k}: {v}" for k, v in headers.items()).lower()
        return sorted(name for name, patterns in cls.CDN_PATTERNS.items() if any(p.lower() in blob for p in patterns))

    @staticmethod
    def _title(body):
        match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I | re.S)
        return re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()[:300] if match else None

    @classmethod
    def _web(cls, domain, scan_context=None):
        result = {"preferred_url": None, "http": {}, "https": {}, "redirect_chain": [],
                  "headers": {}, "security_headers": {}, "server": None,
                  "content_type": None, "title": None, "technologies": [], "cdn": []}
        responses = {}
        for scheme in ("https", "http"):
            response = cls._http(
                f"{scheme}://{domain}/", scan_context=scan_context
            )
            if response is not None:
                responses[scheme] = response
                result[scheme] = {
                    "available": True, "status": response.status_code,
                    "final_url": response.url,
                    "history": [{"status": x.status_code, "url": x.url, "location": x.headers.get("Location")} for x in response.history],
                    "headers": dict(response.headers),
                }
            else:
                result[scheme] = {"available": False}
        response = responses.get("https") or responses.get("http")
        if response is not None:
            result["preferred_url"] = response.url
            result["redirect_chain"] = [x.url for x in response.history] + [response.url]
            result["headers"] = dict(response.headers)
            result["security_headers"] = cls._security_headers(response.headers)
            result["server"] = response.headers.get("Server")
            result["content_type"] = response.headers.get("Content-Type")
            result["title"] = cls._title(response.text)
            result["technologies"] = cls._technologies(response)
            result["cdn"] = cls._cdn(response.headers)
        return result

    @classmethod
    def _tls(cls, domain, scan_context=None):
        result = {"available": False, "version": None, "cipher": None, "subject": {}, "issuer": {}, "san": [], "not_before": None, "not_after": None}
        try:
            context = ssl.create_default_context()
            timeout = cls._bounded_timeout(scan_context, 8.0)
            with socket.create_connection((domain, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as tls:
                    cert = tls.getpeercert()
                    result["available"] = True
                    result["version"] = tls.version()
                    result["cipher"] = tls.cipher()
                    result["subject"] = dict(x[0] for x in cert.get("subject", ()))
                    result["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
                    result["not_before"] = cert.get("notBefore")
                    result["not_after"] = cert.get("notAfter")
                    result["san"] = cls._unique(v for k, v in cert.get("subjectAltName", ()) if k.lower() == "dns")
        except ScanControlError:
            raise
        except Exception as exc:
            result["error"] = type(exc).__name__
        return result

    @classmethod
    def _ct(cls, domain, scan_context=None):
        result = {"available": False, "source": "crt.sh", "certificates": 0, "names": []}
        try:
            response = cls._http(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=cls.CT_TIMEOUT,
                scan_context=scan_context,
            )
            if response is None:
                result["error"] = "certificate transparency request failed"
                return result
            if response.status_code != 200:
                result["error"] = f"HTTP {response.status_code}"
                return result
            records = response.json()
            names = set()
            for record in records:
                for name in str(record.get("name_value", "")).splitlines():
                    name = name.strip().lower().replace("*.", "")
                    if name == domain or name.endswith("." + domain):
                        names.add(name)
            result.update({"available": True, "certificates": len(records), "names": sorted(names)})
        except ScanControlError:
            raise
        except Exception as exc:
            result["error"] = type(exc).__name__
        return result

    @classmethod
    def _subdomains(cls, domain, ct, scan_context=None):
        candidates = set(x for x in ct.get("names", []) if x != domain and x.endswith("." + domain))
        for prefix in COMMON_SUBDOMAINS:
            candidates.add(f"{prefix}.{domain}")
        candidates = set(sorted(candidates)[:500])
        resolved = []
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
        except ImportError:
            resolver = None
        for host in sorted(candidates):
            if scan_context is not None:
                scan_context.check()
            if resolver is None:
                break
            ips = []
            for record_type in ("A", "AAAA"):
                try:
                    timeout = cls._bounded_timeout(scan_context, 2.0)
                    resolver.timeout = min(1.0, timeout)
                    answers = resolver.resolve(host, record_type, lifetime=timeout)
                    ips.extend(str(answer) for answer in answers)
                except ScanControlError:
                    raise
                except Exception:
                    continue
            if ips:
                resolved.append({"hostname": host, "ips": cls._unique(ips)})
        return {"candidates": sorted(candidates), "resolved": resolved, "count": len(resolved)}

    @classmethod
    def _robots(cls, domain, scan_context=None):
        result = {"found": False, "status": None, "url": None, "sitemaps": [], "disallow": [], "allow": []}
        for scheme in ("https", "http"):
            response = cls._http(
                f"{scheme}://{domain}/robots.txt", scan_context=scan_context
            )
            if response is not None and response.status_code == 200:
                result.update({"found": True, "status": response.status_code, "url": response.url})
                for line in response.text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    value = value.strip()
                    if key.lower() == "sitemap": result["sitemaps"].append(value)
                    elif key.lower() == "disallow" and value: result["disallow"].append(value)
                    elif key.lower() == "allow" and value: result["allow"].append(value)
                result["sitemaps"] = cls._unique(result["sitemaps"])
                result["disallow"] = cls._unique(result["disallow"])
                result["allow"] = cls._unique(result["allow"])
                return result
        return result

    @classmethod
    def _sitemap(cls, domain, robots, scan_context=None):
        candidates = cls._unique(robots.get("sitemaps", []) + [f"https://{domain}/sitemap.xml", f"https://{domain}/sitemap_index.xml"])
        for url in candidates:
            response = cls._http(url, scan_context=scan_context)
            if response is None or response.status_code != 200:
                continue
            body = response.text
            if "<urlset" not in body.lower() and "<sitemapindex" not in body.lower() and "xml" not in response.headers.get("Content-Type", "").lower():
                continue
            urls = cls._unique(html.unescape(x.strip()) for x in re.findall(r"<loc>\s*(.*?)\s*</loc>", body, re.I | re.S))
            return {"found": True, "url": response.url, "status": response.status_code, "urls": urls[:5000]}
        return {"found": False, "url": None, "status": None, "urls": []}

    @classmethod
    def _reverse_dns(cls, ips, scan_context=None):
        result = {}
        try:
            import dns.resolver
            import dns.reversename
            resolver = dns.resolver.Resolver()
        except ImportError:
            return {ip: None for ip in ips}
        for ip in ips:
            if scan_context is not None:
                scan_context.check()
            try:
                timeout = cls._bounded_timeout(scan_context, 2.0)
                resolver.timeout = min(1.0, timeout)
                query_name = dns.reversename.from_address(ip)
                answers = resolver.resolve(query_name, "PTR", lifetime=timeout)
                result[ip] = str(next(iter(answers))).rstrip(".") if answers else None
            except ScanControlError:
                raise
            except Exception:
                result[ip] = None
        return result

    @classmethod
    def _infrastructure(cls, dns_data, scan_context=None):
        ips = dns_data.get("resolved_ips", [])
        result = {
            "ips": ips,
            "reverse_dns": cls._reverse_dns(ips, scan_context=scan_context),
        }
        api_key = os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY")
        if api_key and ips:
            try:
                response = cls._http(
                    f"https://api.shodan.io/shodan/host/{ips[0]}",
                    params={"key": api_key},
                    timeout=10,
                    scan_context=scan_context,
                )
                if response is not None and response.status_code == 200:
                    data = response.json()
                    result["shodan"] = {
                        "ip": data.get("ip_str"), "organization": data.get("org"),
                        "isp": data.get("isp"), "asn": data.get("asn"),
                        "os": data.get("os"), "ports": data.get("ports", []),
                    }
            except ScanControlError:
                raise
            except Exception as exc:
                result["shodan_error"] = type(exc).__name__
        return result

    @classmethod
    def _score(cls, dns_data, spf, dmarc, dkim, web, tls):
        score = 0
        if dns_data.get("records", {}).get("A") or dns_data.get("records", {}).get("AAAA"): score += 10
        if dns_data.get("records", {}).get("NS"): score += 5
        if dns_data.get("records", {}).get("SOA"): score += 5
        if dns_data.get("records", {}).get("CAA"): score += 5
        if spf.get("present"): score += 8
        if dmarc.get("present"): score += 8
        if dmarc.get("policy") in ("quarantine", "reject"): score += 4
        if dkim.get("found"): score += 5
        if tls.get("available"): score += 15
        if tls.get("version") in ("TLSv1.2", "TLSv1.3"): score += 5
        if web.get("https", {}).get("available"): score += 8
        headers = web.get("security_headers", {})
        score += min(17, sum(2 for value in headers.values() if value))
        score = min(100, score)
        rating = "EXCELLENT" if score >= 90 else "STRONG" if score >= 75 else "MODERATE" if score >= 60 else "WEAK" if score >= 40 else "HIGH EXPOSURE"
        return {"score": score, "rating": rating}

    @classmethod
    def _findings(cls, spf, dmarc, caa, dnssec, web, tls, robots, ct):
        findings = []
        if not spf.get("present"): findings.append({"severity": "MEDIUM", "category": "Email", "message": "No SPF record observed."})
        if not dmarc.get("present"): findings.append({"severity": "MEDIUM", "category": "Email", "message": "No DMARC record observed."})
        elif dmarc.get("policy") == "none": findings.append({"severity": "LOW", "category": "Email", "message": "DMARC policy is set to none."})
        if not caa.get("records"): findings.append({"severity": "LOW", "category": "DNS", "message": "No CAA record observed."})
        if not dnssec.get("present"): findings.append({"severity": "LOW", "category": "DNS", "message": "DNSSEC evidence was not observed."})
        missing = [k for k, v in web.get("security_headers", {}).items() if not v]
        if missing: findings.append({"severity": "LOW", "category": "Web", "message": f"{len(missing)} recommended security headers were not observed.", "details": missing})
        if web.get("https", {}).get("available") and not web.get("security_headers", {}).get("strict-transport-security"):
            findings.append({"severity": "LOW", "category": "TLS", "message": "HTTPS is available but HSTS was not observed."})
        if not tls.get("available"): findings.append({"severity": "MEDIUM", "category": "TLS", "message": "TLS certificate inspection failed."})
        if robots.get("disallow"): findings.append({"severity": "INFO", "category": "Web", "message": "robots.txt exposes disallowed paths.", "details": robots["disallow"][:50]})
        if ct.get("names"): findings.append({"severity": "INFO", "category": "CT", "message": f"{len(ct['names'])} certificate names discovered."})
        return findings

    @classmethod
    def scan(
        cls, domain: str, report_manager: ReportManager,
        scan_context: Optional[ScanContext] = None,
    ):
        started = time.time()
        domain = cls.normalize_domain(domain)
        if not domain or len(domain) > 253 or " " in domain:
            cls._write(report_manager, "[-] Invalid domain.")
            return None

        cls._write(report_manager, f"\n-----DOMAIN INTELLIGENCE SCAN: {domain}-----\n")
        data = {"module": "Domain Intelligence", "version": cls.VERSION, "domain": domain,
                "timestamp": datetime.now().isoformat(), "whois": {}, "dns": {}, "spf": {},
                "dmarc": {}, "dkim": {}, "caa": {}, "dnssec": {}, "certificate_transparency": {},
                "subdomains": {}, "infrastructure": {}, "web": {}, "tls": {}, "robots": {},
                "sitemap": {}, "findings": [], "score": {}}

        data["errors"] = []
        data["status"] = "completed"

        def execute(key, operation, fallback):
            try:
                if scan_context is not None:
                    scan_context.check()
                value = operation()
                if scan_context is not None:
                    scan_context.check()
                data[key] = value
                return True
            except ScanControlError as exc:
                status = "timed_out" if isinstance(exc, ScanTimedOut) else "cancelled"
                data["status"] = status
                data["errors"].append({
                    "category": status,
                    "module": "Domain Intelligence",
                    "message": str(exc),
                })
                data[key] = fallback
                return False
            except Exception as exc:
                data[key] = {"error": type(exc).__name__}
                data["errors"].append({
                    "category": "osint_error",
                    "module": "Domain Intelligence",
                    "message": type(exc).__name__,
                })
                return True

        operations = (
            ("whois", lambda: cls._whois(domain, scan_context), {}),
            ("dns", lambda: cls._dns(domain, scan_context), {"records": {}, "errors": {}, "resolved_ips": []}),
            ("spf", lambda: cls._spf(data["dns"]), {"present": False, "records": [], "mechanisms": []}),
            ("dmarc", lambda: cls._dmarc(domain, scan_context), {"present": False, "record": None, "policy": None}),
            ("dkim", lambda: cls._dkim(domain, scan_context), {"tested": [], "found": []}),
            ("certificate_transparency", lambda: cls._ct(domain, scan_context), {"available": False, "source": "crt.sh", "certificates": 0, "names": []}),
            ("subdomains", lambda: cls._subdomains(domain, data["certificate_transparency"], scan_context), {"candidates": [], "resolved": [], "count": 0}),
            ("web", lambda: cls._web(domain, scan_context), {"preferred_url": None, "http": {"available": False}, "https": {"available": False}, "redirect_chain": [], "headers": {}, "security_headers": {}, "technologies": [], "cdn": []}),
            ("tls", lambda: cls._tls(domain, scan_context), {"available": False, "version": None, "cipher": None, "subject": {}, "issuer": {}, "san": []}),
            ("robots", lambda: cls._robots(domain, scan_context), {"found": False, "status": None, "url": None, "sitemaps": [], "disallow": [], "allow": []}),
            ("sitemap", lambda: cls._sitemap(domain, data["robots"], scan_context), {"found": False, "url": None, "status": None, "urls": []}),
            ("infrastructure", lambda: cls._infrastructure(data["dns"], scan_context), {"ips": data["dns"].get("resolved_ips", []), "reverse_dns": {}}),
        )
        for key, operation, fallback in operations:
            label = key.replace("_", " ").upper()
            cls._write(report_manager, f"[*] Collecting {label}...")
            if not execute(key, operation, fallback):
                break

        data.setdefault("whois", {})
        data.setdefault("dns", {"records": {}, "errors": {}, "resolved_ips": []})
        data.setdefault("spf", {"present": False, "records": [], "mechanisms": []})
        data.setdefault("dmarc", {"present": False, "record": None, "policy": None})
        data.setdefault("dkim", {"tested": [], "found": []})
        data.setdefault("certificate_transparency", {"available": False, "source": "crt.sh", "certificates": 0, "names": []})
        data.setdefault("subdomains", {"candidates": [], "resolved": [], "count": 0})
        data.setdefault("web", {"preferred_url": None, "http": {"available": False}, "https": {"available": False}, "redirect_chain": [], "headers": {}, "security_headers": {}, "technologies": [], "cdn": []})
        data.setdefault("tls", {"available": False, "version": None, "cipher": None, "subject": {}, "issuer": {}, "san": []})
        data.setdefault("robots", {"found": False, "status": None, "url": None, "sitemaps": [], "disallow": [], "allow": []})
        data.setdefault("sitemap", {"found": False, "url": None, "status": None, "urls": []})
        data.setdefault("infrastructure", {"ips": data["dns"].get("resolved_ips", []), "reverse_dns": {}})

        records = data["dns"].get("records", {})
        data["caa"] = {"present": bool(records.get("CAA")), "records": records.get("CAA", [])}
        data["dnssec"] = {
            "present": bool(records.get("DS") or records.get("DNSKEY")),
            "records": {"DS": records.get("DS", []), "DNSKEY": records.get("DNSKEY", [])},
        }
        data["related_hosts"] = cls._unique(
            records.get("NS", []) + records.get("CNAME", []) + records.get("MX", [])
        )
        data["findings"] = cls._findings(
            data["spf"], data["dmarc"], data["caa"], data["dnssec"],
            data["web"], data["tls"], data["robots"], data["certificate_transparency"],
        )
        data["score"] = cls._score(
            data["dns"], data["spf"], data["dmarc"], data["dkim"], data["web"], data["tls"]
        )
        data["runtime_seconds"] = round(time.time() - started, 2)
        data["partial"] = data["status"] in {"timed_out", "cancelled"}
        cls._write(report_manager, "\n[ WHOIS ]")
        whois_data = data["whois"]
        for key in ("registrar", "organization", "creation_date", "updated_date", "expiration_date"):
            cls._write(report_manager, f"{key.replace('_', ' ').title()}: {whois_data.get(key) or 'Unknown'}")
        cls._write(report_manager, "Name Servers: " + (", ".join(whois_data.get("name_servers", [])) or "Unknown"))

        cls._write(report_manager, "\n[ DNS ]")
        for rtype in cls.DNS_TYPES:
            values = records.get(rtype, [])
            if values: cls._write(report_manager, f"{rtype}: {', '.join(values[:25])}")

        cls._write(report_manager, "\n[ EMAIL SECURITY ]")
        cls._write(report_manager, f"SPF: {'FOUND' if data['spf'].get('present') else 'NOT FOUND'}")
        cls._write(report_manager, f"DMARC: {data['dmarc'].get('policy') or 'NOT FOUND'}")
        cls._write(report_manager, f"DKIM selectors found: {len(data['dkim'].get('found', []))}")

        cls._write(report_manager, "\n[ WEB / TLS ]")
        cls._write(report_manager, f"URL: {data['web'].get('preferred_url') or 'Unavailable'}")
        cls._write(report_manager, f"Title: {data['web'].get('title') or 'Unknown'}")
        cls._write(report_manager, f"Server: {data['web'].get('server') or 'Unknown'}")
        cls._write(report_manager, "Technologies: " + (", ".join(data['web'].get('technologies', [])) or "None detected"))
        cls._write(report_manager, "CDN/WAF: " + (", ".join(data['web'].get('cdn', [])) or "None detected"))
        cls._write(report_manager, f"TLS: {data['tls'].get('version') or 'Unavailable'}")
        cls._write(report_manager, f"TLS SANs: {len(data['tls'].get('san', []))}")

        cls._write(report_manager, "\n[ CERTIFICATE TRANSPARENCY / SUBDOMAINS ]")
        cls._write(report_manager, f"Certificates: {data['certificate_transparency'].get('certificates', 0)}")
        cls._write(report_manager, f"Resolved subdomains: {data['subdomains'].get('count', 0)}")
        for item in data["subdomains"].get("resolved", [])[:100]:
            cls._write(report_manager, f"  {item['hostname']} -> {', '.join(item['ips'])}")

        cls._write(report_manager, "\n[ PUBLIC RESOURCES ]")
        cls._write(report_manager, f"robots.txt: {'FOUND' if data['robots'].get('found') else 'NOT FOUND'}")
        cls._write(report_manager, f"sitemap: {'FOUND' if data['sitemap'].get('found') else 'NOT FOUND'}")

        cls._write(report_manager, "\n[ FINDINGS ]")
        for finding in data["findings"] or [{"severity": "INFO", "category": "General", "message": "No notable findings."}]:
            cls._write(report_manager, f"[{finding['severity']}] {finding['category']}: {finding['message']}")

        cls._write(report_manager, f"\n[ INTELLIGENCE SCORE ] {data['score']['score']}/100 — {data['score']['rating']}")
        cls._write(report_manager, f"[*] DOMAIN INTELLIGENCE COMPLETE in {data['runtime_seconds']:.2f}s")
        return data

# ============== IP Scanner ==============
class IPScanner:
    """Integrates SpectraScan IP Scanner features."""
    @staticmethod
    def scan(
        ip: str, report_manager: ReportManager,
        include_shodan: Optional[bool] = None,
        scan_context: Optional[ScanContext] = None,
    ):
        report_manager.write(f"\n-----IP SCAN OF {ip}-----\n")

        report_manager.write("[*] LOCALISATION")
        try:
            response = DomainScanner._http(
                "https://api.hackertarget.com/geoip/",
                params={"q": ip}, timeout=15, scan_context=scan_context,
            )
            if response is not None:
                report_manager.write(response.text[:100000])
            else:
                report_manager.write("[-] GeoIP lookup failed or exceeded its response limit.")
        except ScanControlError as exc:
            report_manager.write(f"[-] GeoIP lookup {type(exc).__name__}.")
            return

        report_manager.write("\n[*] ADMIN INFO (WHOIS)")
        try:
            whois_result = DomainScanner._whois(ip, scan_context=scan_context)
            for key in ("registrar", "organization", "creation_date", "expiration_date", "updated_date"):
                if whois_result.get(key):
                    report_manager.write(f"{key.replace('_', ' ').title()}: {whois_result[key]}")
            if not whois_result.get("available"):
                report_manager.write(whois_result.get("error", "WHOIS information unavailable."))
        except ScanControlError as exc:
            report_manager.write(f"[-] WHOIS lookup {type(exc).__name__}.")
            return

        if include_shodan is False:
            report_manager.write("\n[*] SHODAN RESULTS")
            report_manager.write("[*] Shodan lookup disabled. Pass --shodan to request enrichment.")
        else:
            report_manager.write("\n[*] SHODAN RESULTS")
            api_key = os.environ.get("SHODAN_API_KEY")
            if not api_key:
                report_manager.write("[-] SHODAN_API_KEY environment variable not set. Skipping Shodan lookup.")
            else:
                try:
                    response = DomainScanner._http(
                        f"https://api.shodan.io/shodan/host/{ip}",
                        params={"key": api_key}, timeout=10,
                        scan_context=scan_context,
                    )
                    if response is not None and response.status_code == 200:
                        result = response.json()
                        ports = result.get("ports", [])
                        report_manager.write(f"Open Ports: {len(ports)}")
                        for port in ports[:256]:
                            banner = next(
                                (entry.get("product", "Unknown")
                                 for entry in result.get("data", [])
                                 if entry.get("port") == port),
                                "Unknown",
                            )
                            report_manager.write(f"  Port {port}: {banner}")
                    else:
                        report_manager.write("[-] Shodan lookup returned no usable response.")
                except ScanControlError as exc:
                    report_manager.write(f"[-] Shodan lookup {type(exc).__name__}.")
                    return
                except Exception as exc:
                    report_manager.write(f"Error with Shodan: {type(exc).__name__}")

        report_manager.write("\n[*] DONE")

# ============== Phone Scanner ==============
class PhoneScanner:
    """Run the provider-backed phone lookup and propagate its real outcome."""
    @staticmethod
    def scan(
        phone: str, report_manager: ReportManager,
        scan_context: Optional[ScanContext] = None,
    ) -> bool:
        report_manager.write(f"\nScan of {phone}\n")
        report_manager.write("Gathering Information...")
        report_manager.write(f"\n[*] PHONE {phone}")
        report_manager.write("-------------------------------------------------------------------------------")
        script_path = os.path.join(os.path.dirname(__file__), "modules", "phone_locator.py")
        if not os.path.isfile(script_path):
            report_manager.write("Phone lookup module not found.")
            return False
        try:
            timeout = DomainScanner._bounded_timeout(scan_context, 60.0)
            result = subprocess.run(
                [sys.executable, script_path, phone],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if scan_context is not None:
                scan_context.check()
            if result.stdout:
                report_manager.write(result.stdout)
            if result.stderr:
                report_manager.write(result.stderr[:1500])
            if result.returncode != 0:
                report_manager.write(f"Phone lookup failed (exit code {result.returncode}).")
                return False
            report_manager.write("\n[*] DONE")
            return True
        except ScanControlError as exc:
            report_manager.write(f"Phone lookup {type(exc).__name__}.")
            return False
        except (OSError, subprocess.SubprocessError) as exc:
            if isinstance(exc, subprocess.TimeoutExpired) and scan_context is not None:
                try:
                    scan_context.check()
                except ScanControlError as stopped:
                    report_manager.write(f"Phone lookup {type(stopped).__name__}.")
                    return False
            report_manager.write(f"Phone lookup failed: {type(exc).__name__}")
            return False


# ============== Email Scanner ==============
class EmailScanner:
    """Fetch bounded email reputation data under the shared scan deadline."""
    @staticmethod
    def scan(
        email: str, report_manager: ReportManager,
        scan_context: Optional[ScanContext] = None,
    ):
        report_manager.write(f"\n[*] Gathering informations for {email}...")
        try:
            response = DomainScanner._http(
                f"https://emailrep.io/{urllib.parse.quote(email, safe='@.')}",
                timeout=15, scan_context=scan_context,
            )
            if response is None:
                report_manager.write("Email reputation service returned no usable response.")
                return
            json_data = response.json()
            if not isinstance(json_data, dict):
                report_manager.write("Email reputation service returned an invalid response.")
                return
            details = json_data.get("details", {}) or {}
            report_manager.write("\n_____FULL REPORT_____")
            report_manager.write(f"-Email: {email}")
            report_manager.write(f"-Suspicious: {json_data.get('suspicious')}")
            report_manager.write(f"-Reputation: {json_data.get('reputation')}")
            report_manager.write(f"-Blacklisted: {details.get('blacklisted')}")
            report_manager.write(f"-Malicious Activity: {details.get('malicious_activity')}")
            report_manager.write(f"-Data Breach: {details.get('data_breach')}")
            report_manager.write(f"-First Seen: {details.get('first_seen')}")
            report_manager.write(f"-Last Seen: {details.get('last_seen')}")
            report_manager.write(f"-Domain Exists: {details.get('domain_exists')}")
            report_manager.write(f"-Free Provider: {details.get('free_provider')}")
            report_manager.write(f"-Disposable: {details.get('disposable')}")
            report_manager.write(f"-Deliverable: {details.get('deliverable')}")
            report_manager.write(f"-Spoofable: {details.get('spoofable')}")
        except ScanControlError as exc:
            report_manager.write(f"Email reputation lookup {type(exc).__name__}.")
        except Exception as exc:
            report_manager.write(f"Error scraping email reputation: {type(exc).__name__}")
        report_manager.write("\n[*] DONE")

# ============== Image Scanner ==============
class ImageScanner:
    """Cross-platform image metadata extraction through tools found on PATH."""
    @staticmethod
    def scan(image_path: str, report_manager: ReportManager):
        report_manager.write(f"\nEXIF data from: {image_path}")
        if not os.path.isfile(image_path):
            report_manager.write(f"[-] File not found: {image_path}")
            report_manager.write("\n[*] DONE")
            return False
        tool = shutil.which("exiv2") or shutil.which("exiftool")
        if not tool:
            report_manager.write("No EXIF tool found on PATH (install exiv2 or exiftool).")
            report_manager.write("\n[*] DONE")
            return False
        try:
            command = [tool, image_path] if os.path.basename(tool).lower().startswith("exiv2") else [tool, "-json", image_path]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
            if result.returncode != 0:
                report_manager.write(f"Metadata tool failed with exit code {result.returncode}.")
                if result.stderr:
                    report_manager.write(result.stderr[:1000])
                return False
            report_manager.write(result.stdout or "No metadata fields were returned.")
            if result.stderr:
                report_manager.write(result.stderr[:1000])
            report_manager.write("\n[*] DONE")
            return True
        except (OSError, subprocess.SubprocessError) as exc:
            report_manager.write(f"Error reading metadata: {type(exc).__name__}")
            report_manager.write("\n[*] DONE")
            return False


# ============== Link Scanner ==============
class LinkScanner:
    """Use a bounded public link-collection endpoint."""
    @staticmethod
    def scan(
        domain: str, report_manager: ReportManager,
        scan_context: Optional[ScanContext] = None,
    ):
        report_manager.write(f"\n__________Link Sniffing__________\n")
        report_manager.write(f"[*] SNIFFING LINKS for {domain}")
        report_manager.write("-------------------------------------------------------------------------------")
        try:
            response = DomainScanner._http(
                "https://api.hackertarget.com/pagelinks/",
                params={"q": domain}, timeout=20, scan_context=scan_context,
            )
            report_manager.write(
                response.text[:100000] if response is not None
                else "[-] No response from API."
            )
        except ScanControlError as exc:
            report_manager.write(f"Link lookup {type(exc).__name__}.")
        except Exception as exc:
            report_manager.write(f"Error with link sniffing: {type(exc).__name__}")
        report_manager.write("\n[*] DONE")

# ============== Criminal Scanner ==============
class CriminalScanner:
    """Integrates SpectraScan Criminal Scanner features"""
    @staticmethod
    def scan(first_name: str, last_name: str, state: str, city: str, report_manager: ReportManager):
        state_prefix = f"{state}." if state else ""
        link = f"https://{state_prefix}staterecords.org/search.php?firstname={first_name}&lastname={last_name}&city={city}"
        report_manager.write("\n[*] Generating Link...")
        report_manager.write(f"\n\nCTRL + click on this link to get your report: [{link}]")
        report_manager.write("\n[*] DONE")

# ============== CLI ==============
def print_banner():
    """Prints the SpectraScan Title Banner"""
    banner_text = """
    ================================================
             SPECTRASCAN - ENHANCED EDITION
    ================================================
    """
    console.print(Panel(banner_text, border_style="cyan", style="bold cyan"))
    console.print("[*] Initializing SpectraScan Core...", style="green")
    time.sleep(0.5)
    console.print("[+] Core Loaded. Awaiting Input.\n", style="green")
 
 
def guard_interrupt(fn):
    """Decorator: catch Ctrl+C / Ctrl+D inside a submenu and bounce
    back to the caller instead of killing the whole program."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (KeyboardInterrupt, EOFError):
            console.print("\n[!] Cancelled. Returning to previous menu.", style="yellow")
            return None
    return wrapper
 
 
def hacker_input(prompt_text: str, default: str = "") -> str:
    """Simulates a terminal input with nice formatting"""
    if default:
        prompt = f"{CYAN}root@spectra:~#{RESET} {prompt_text} [{default}]: "
    else:
        prompt = f"{CYAN}root@spectra:~#{RESET} {prompt_text}: "
 
    user_input = input(prompt).strip()
    return user_input if user_input else default
 
 
def parse_ports(ports_input: str):
    """Turn a ports string into a list[int], or None if invalid.
    Supports comma lists, ranges (80-100), 'all', and 'common'."""
    ports_input = ports_input.lower().strip()
 
    if ports_input == "all":
        return list(range(1, 65536))
    if ports_input == "common":
        return list(COMMON_PORTS.keys())
 
    ports = set()
    try:
        for chunk in ports_input.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                start, end = chunk.split("-", 1)
                start, end = int(start), int(end)
                if not (1 <= start <= end <= 65535):
                    raise ValueError
                ports.update(range(start, end + 1))
            else:
                p = int(chunk)
                if not (1 <= p <= 65535):
                    raise ValueError
                ports.add(p)
    except ValueError:
        return None
 
    return sorted(ports) if ports else None
 
 
def run_network_port_scan(
    network_target: str, scan_kwargs: dict, exclusions=None,
    max_targets: int = 1024, host_workers: int = 4,
    large_scan_confirmed: bool = False,
    return_errors: bool = False,
):
    """Scan a bounded CIDR using a producer thread and fixed worker pool."""
    try:
        network = ipaddress.ip_network(network_target, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid network: {exc}") from exc
    if isinstance(max_targets, bool) or not 1 <= int(max_targets) <= 65536:
        raise ValueError("max_targets must be between 1 and 65536")
    if isinstance(host_workers, bool) or not 1 <= int(host_workers) <= 16:
        raise ValueError("host_workers must be between 1 and 16")
    if network.num_addresses > int(max_targets):
        raise ValueError(f"Network contains {network.num_addresses} addresses; configured maximum is {max_targets}.")
    if network.num_addresses > 64 and not large_scan_confirmed:
        raise ValueError("Large network scan requires explicit confirmation (--yes).")
    excluded_networks = []
    for value in exclusions or []:
        try:
            excluded_networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid exclusion network: {value}") from exc
    for excluded in excluded_networks:
        if excluded.version != network.version:
            raise ValueError(f"Exclusion {excluded} uses a different IP version from {network}.")
    # Avoid multiplying host workers by a full-size port pool per host.
    bounded_scan_kwargs = dict(scan_kwargs)
    bounded_scan_kwargs["threads"] = min(
        max(1, int(bounded_scan_kwargs.get("threads", 100))),
        max(1, 128 // int(host_workers)),
    )
    bounded_scan_kwargs["show_progress"] = False
    scan_context = bounded_scan_kwargs.get("scan_context")
    work_queue = queue.Queue(maxsize=max(2, host_workers * 2))
    sentinel = object()
    results = []
    errors = []
    result_lock = threading.Lock()

    def producer():
        try:
            for address in network.hosts():
                if scan_context is not None:
                    try:
                        scan_context.check()
                    except ScanControlError as exc:
                        errors.append({"category": "scan_control", "message": str(exc)})
                        break
                if any(address in excluded for excluded in excluded_networks):
                    continue
                work_queue.put(str(address))
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            for _ in range(host_workers):
                work_queue.put(sentinel)

    def worker():
        while True:
            item = work_queue.get()
            try:
                if item is sentinel:
                    return
                ip_text = str(item)
                try:
                    if scan_context is not None:
                        scan_context.check()
                    scanner = PortScanner(ip_text, **bounded_scan_kwargs)
                    scanner.resolved_ip = ip_text
                    scanner.scan()
                    host_ports = list(getattr(scanner, "results", []) or [])
                    host_errors = list(getattr(scanner, "errors", []) or [])
                    host_status = getattr(scanner, "status", "completed")
                    with result_lock:
                        results.append({
                            "ip": ip_text,
                            "ports": host_ports,
                            "errors": host_errors,
                            "status": host_status,
                        })
                    if host_ports:
                        print(f"{GREEN}[+] {ip_text}: {len(host_ports)} responsive ports")
                except ScanControlError as exc:
                    with result_lock:
                        errors.append({"target": ip_text, "category": "scan_control", "message": str(exc)})
                except Exception as exc:
                    with result_lock:
                        errors.append({
                            "target": ip_text, "category": "host_scan_error",
                            "message": f"{type(exc).__name__}: {exc}",
                        })
            finally:
                work_queue.task_done()

    workers = [
        threading.Thread(target=worker, name=f"spectrascan-host-{i}", daemon=True)
        for i in range(host_workers)
    ]
    for thread in workers:
        thread.start()
    producer_thread = threading.Thread(target=producer, name="spectrascan-host-producer", daemon=True)
    producer_thread.start()
    try:
        producer_thread.join()
        work_queue.join()
    except KeyboardInterrupt:
        if scan_context is not None:
            scan_context.cancel("cancelled")
        producer_thread.join()
        work_queue.join()
    finally:
        for thread in workers:
            thread.join()
    if errors:
        console.print(f"[yellow][!] {len(errors)} host scan error(s) occurred.[/yellow]")
    results.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    if return_errors:
        return {"hosts": results, "errors": errors}
    return results


@guard_interrupt
def run_port_scan_cli():
    """Interactive Port Scan Menu."""

    console.print(
        "\n[bold cyan]--- PORT SCANNER MODULE ---[/bold cyan]"
    )

    target = hacker_input(
        "Enter Target IP, CIDR, Hostname, or URL"
    )

    if not target:
        console.print(
            "[!] Target required. Returning to menu.",
            style="red",
        )
        return

    target = normalize_target(target)

    if not target:
        console.print(
            "[!] Invalid target.",
            style="red",
        )
        return

    scan_type = Prompt.ask(
        "Scan Type",
        choices=["tcp", "syn", "udp"],
        default="tcp",
    )

    if scan_type == "syn" and not SYNScan().is_admin:
        console.print("[!] SYN scans require root/administrator privileges. Returning to menu.", style="bold red")
        return

    timing = Prompt.ask(
        "Timing Profile",
        choices=["T0", "T1", "T2", "T3", "T4", "T5"],
        default="T3",
    )

    ports_input = hacker_input(
        "Enter Ports (e.g. 80,443,8080 or 1-1024), "
        "'common', or 'all'",
        "common",
    )

    ports = parse_ports(ports_input)

    if ports is None:
        console.print(
            "[!] Invalid port format. Returning to menu.",
            style="red",
        )
        return

    if len(ports) > 5000:
        proceed = Confirm.ask(
            f"[!] {len(ports)} ports selected — this may take a while. Continue?",
            default=True,
        )
        if not proceed:
            console.print(
                "[*] Scan cancelled.",
                style="yellow",
            )
            return

    check_vulns = Confirm.ask(
        "Check for Vulnerabilities?",
        default=False,
    )

    console.print(
        f"\n[+] Spectra Starting Scan on {target}...",
        style="bold yellow",
    )

    interactive_scan_context = ScanContext(timeout=300.0)
    scan_kwargs = {
        "timeout": 1.0,
        "threads": 50,
        "scan_type": scan_type,
        "timing": timing,
        "ports": ports,
        "decoys": [],
        "check_vulns": check_vulns,
        "rate_limit": 0,
        "scan_context": interactive_scan_context,
        "show_progress": True,
    }

    try:
        network = ipaddress.ip_network(
            target,
            strict=False,
        )

        console.print(
            f"[cyan][*] CIDR network detected: {network}[/cyan]"
        )

        run_network_port_scan(
            str(network),
            scan_kwargs,
        )
        return

    except ValueError:
        pass

    try:
        resolved_ip = resolve_host(target)

        console.print(
            f"[cyan][*] Resolved: "
            f"{target} -> {resolved_ip}[/cyan]"
        )
    except Exception as exc:
        console.print(
            f"[!] Cannot resolve target: {exc}",
            style="bold red",
        )
        return

    try:
        scanner = PortScanner(
            target,
            **scan_kwargs,
        )

        scanner.resolved_ip = resolved_ip
        scanner.scan()

    except KeyboardInterrupt:
        console.print(
            "[!] Scan interrupted by user.",
            style="yellow",
        )
        return

    except Exception as exc:
        console.print(
            f"[!] Scan failed: {exc}",
            style="bold red",
        )
        return

    scanner.print_summary()

    if not scanner.results:
        console.print(
            "[*] No results to export.",
            style="yellow",
        )
        return

    if not Confirm.ask(
        "Export Results?",
        default=True,
    ):
        return

    fmt = Prompt.ask(
        "Format",
        choices=["json", "html", "csv"],
        default="json",
    )

    filename = hacker_input(
        "Filename (without extension)",
        "scan_report",
    )

    filename = "".join(
        char
        for char in filename
        if char.isalnum() or char in ("_", "-")
    ) or "scan_report"

    full_path = f"{filename}.{fmt}"

    try:
        if fmt == "json":
            scanner.export_json(full_path)
        elif fmt == "html":
            scanner.export_html(full_path)
        else:
            scanner.export_csv(full_path)

        console.print(
            f"[+] Results exported to {full_path}",
            style="green",
        )

    except Exception as exc:
        console.print(
            f"[!] Export failed: {exc}",
            style="bold red",
        )

@guard_interrupt
def run_other_scanners():
    """Interactive menu for Domain, IP, Email, etc."""
    console.print("\n[bold cyan]--- ADVANCED MODULES ---[/bold cyan]")
    mode = Prompt.ask("Select Module", choices=[
        "domain", "ip", "phone", "email", "image", "link", "criminal", "reports"
    ])
 
    rm = ReportManager()
 
    module_map = {
        "domain": ("Enter Domain", DomainScanner),
        "ip": ("Enter IP Address", IPScanner),
        "phone": ("Enter Phone Number", PhoneScanner),
        "email": ("Enter Email Address", EmailScanner),
        "image": ("Enter Image Path", ImageScanner),
        "link": ("Enter Domain for Link Sniffing", LinkScanner),
    }
 
    if mode in module_map:
        prompt_text, scanner_cls = module_map[mode]
        value = hacker_input(prompt_text)
        if not value:
            console.print("[!] Input required. Returning to menu.", style="red")
            return
        try:
            if mode == "image":
                scanner_cls.scan(value, rm)
            else:
                scan_context = ScanContext(timeout=120.0)
                scan_context.start()
                scanner_cls.scan(value, rm, scan_context=scan_context)
        except ScanControlError as exc:
            console.print(f"[!] {mode.capitalize()} scan {type(exc).__name__}.", style="yellow")
        except Exception as e:
            console.print(f"[!] {mode.capitalize()} scan failed: {e}", style="bold red")
 
    elif mode == "criminal":
        first = hacker_input("First Name")
        last = hacker_input("Last Name")
        if not first or not last:
            console.print("[!] First and last name are required.", style="red")
            return
        state = hacker_input("State (Optional)")
        city = hacker_input("City")
        try:
            CriminalScanner.scan(first, last, state, city, rm)
        except Exception as e:
            console.print(f"[!] Criminal lookup failed: {e}", style="bold red")
 
    elif mode == "reports":
        action = Prompt.ask("Action", choices=["read", "delete"])
        try:
            if action == "read":
                rm.read_report()
            elif action == "delete":
                if Confirm.ask("Are you sure you want to delete a report?", default=False):
                    rm.delete_report()
                else:
                    console.print("[*] Delete cancelled.", style="yellow")
        except Exception as e:
            console.print(f"[!] Report action failed: {e}", style="bold red")
 
 
MENU_ACTIONS = {
    "1": ("Port Scanner", run_port_scan_cli),
    "2": ("Advanced Modules (Domain/IP/Email/etc)", run_other_scanners),
    "3": ("Protocol Modules (SMB/SNMP/LDAP/RDP/etc)", lambda: run_protocol_modules()),
}
 
 
def print_main_menu():
    console.print("\n[bold]MAIN MENU[/bold]")
    for key, (label, _) in MENU_ACTIONS.items():
        style = "bold green" if key in ("1", "2") else "bold magenta"
        console.print(f"[{style}]{key}.[/{style}] {label}")
    console.print("[bold red]4.[/bold red] Exit")
 
 
def _print_cli_documentation(parser):
    """Print expanded, operator-oriented documentation for every root CLI option."""
    console.print(Panel.fit(
        "[bold cyan]SpectraScan CLI — expanded reference[/bold cyan]\n"
        "Use only on assets you own or are explicitly authorized to assess. "
        "Choose one target mode, define scope, then add only the checks you need.",
        border_style="cyan",
    ))
    console.print("\n[bold]Quick start[/bold]")
    console.print("  python SpectraScan.py -t 192.0.2.10 -p 22,80,443 -o report.json")
    console.print("  python SpectraScan.py -t 192.0.2.0/24 --ping-sweep --max-targets 256")
    console.print("  python SpectraScan.py topology --help")
    console.print("\n[bold]How to read this reference[/bold]")
    console.print("Each entry lists the exact switch, its purpose, where it applies, and important defaults or constraints.")
    console.print("Target selectors are mutually exclusive. Scan switches apply to -t/--target unless stated otherwise.")
    console.print("OSINT selectors use their own target mode. Topology commands are documented by the topology subcommand.")
    console.print("\n[bold cyan]Options[/bold cyan]")
    for action in parser._actions:
        if action.dest in {"help", "show_documentation"}:
            continue
        flags = ", ".join(action.option_strings) if action.option_strings else action.dest
        description = action.help or "No short description is available."
        details = {
            "target": "Use for an IP address, hostname, HTTP(S) URL, or CIDR. This is the primary selector for host, port, protocol and web checks.",
            "domain": "Use instead of --target for domain/DNS intelligence. Add --links or --dns-zone only when those domain operations are intended.",
            "ip": "Use instead of --target for IP intelligence. --shodan can enrich this mode when SHODAN_API_KEY is configured.",
            "email": "Use instead of --target to query supported public email-reputation sources. Provider availability and quotas apply.",
            "phone": "Use instead of --target for supported phone-number intelligence. Supply the number in international format when possible.",
            "image": "Use instead of --target to extract metadata from a local image file; the path must be readable.",
            "ports": "Applies to a port scan. Accepts comma-separated ports, ranges, common, or all; large ranges require --yes.",
            "timing": "Controls the built-in worker/timeout profile. T0 is slowest and T5 is fastest/noisiest; use conservatively on production systems.",
            "profile": "Selects a named scan configuration. Explicit CLI values override profile defaults; custom leaves parameters under direct control.",
            "scan_timeout": "Sets the overall wall-clock budget for a scan, separate from the per-connection --timeout.",
            "osint_timeout": "Sets one shared deadline for a one-shot OSINT operation so provider calls do not run indefinitely.",
            "memory_limit_mb": "Requests a process memory cap. Platform support differs; unsupported hard-limit behavior is reported rather than silently substituted.",
            "compare_report": "Compares current output with a prior native SpectraScan JSON report; use this to identify changes between assessments.",
            "scan_type": "Selects TCP connect, raw SYN, or UDP probing. SYN requires suitable privileges/platform support; UDP silence is not proof of an open port.",
            "timeout": "Sets the timeout for an individual connection/probe. It does not replace the global scan deadline.",
            "threads": "Sets bounded workers for synchronous port scanning. Higher values increase load and may trigger rate limits.",
            "async_scan": "Uses the asynchronous TCP-connect scanner instead of the synchronous scanner; useful for bounded high-concurrency connection checks.",
            "async_concurrency": "Sets the maximum simultaneous asynchronous connections. Keep it within the authorized target's capacity.",
            "async_timeout": "Sets the per-connection timeout for --async-scan, in seconds.",
            "vuln_scan": "Enables evidence-backed vulnerability checks where supported. An open port or banner alone is never a vulnerability verdict.",
            "cve_correlate": "Queries NVD for detected product/version correlations. Results are leads for review, not confirmation that the target is vulnerable.",
            "max_cve_lookups": "Caps distinct NVD product/version lookups to bound external requests and execution time.",
            "os_detect": "Collects conservative operating-system fingerprint evidence from a single target.",
            "http_enum": "Collects HTTP headers, safe methods and common paths on detected web services.",
            "tls_scan": "Inspects TLS negotiation, certificate verification and cipher details on supported TLS services.",
            "web_enum": "Runs wordlist-based web path discovery. Pair with --wordlist and keep rate/depth/path limits appropriate to scope.",
            "web_recursive_depth": "Caps recursive discovery depth; zero disables recursion beyond the supplied paths.",
            "web_request_rate": "Caps web enumeration requests per second. Reduce this on fragile or production services.",
            "web_max_paths": "Caps the total number of web paths requested, preventing an unexpectedly large crawl.",
            "web_threads": "Sets worker count for web path enumeration; it is separate from port-scan concurrency.",
            "ping_sweep": "Discovers responsive hosts in an IPv4 CIDR supplied through --target.",
            "arp_scan": "Reads local ARP-cache evidence for an IPv4 CIDR. It is local-network context, not a remote internet scan.",
            "traceroute": "Collects hop/path evidence toward --target; raw ICMP privileges and network policy may affect results.",
            "firewall_check": "Collects ICMP/TCP reachability evidence. Results describe observed filtering/reachability, not definitive firewall configuration.",
            "wordlist": "Path to a local wordlist used by --web-enum. Use a curated, appropriately sized list.",
            "links": "Collects links for a domain selected with -d/--domain.",
            "shodan": "Requests optional Shodan enrichment in -i/--ip mode and requires SHODAN_API_KEY.",
            "brute_force": "Runs bounded credential validation for an explicitly authorized SSH/FTP service. This is intrusive; use only with written permission and strict attempt limits.",
            "service": "Selects ssh or ftp for --brute-force; required to identify the protocol being validated.",
            "port": "Selects the service port for --brute-force; use the actual authorized service port.",
            "max_attempts": "Caps candidate passwords tested by --brute-force. Keep this low and within written rules of engagement.",
            "ssh_known_hosts": "Optional known_hosts file used to validate SSH host identity during credential validation.",
            "ssh_host_fingerprint": "Pins the expected SSH host-key SHA256 fingerprint to reduce the risk of validating credentials against an impersonated host.",
            "allow_insecure_ftp": "Explicitly permits plaintext FTP credentials; requires --yes and --service ftp. Avoid unless the authorized test specifically requires it.",
            "smb": "Runs SMB enumeration against a single host selected with --target.",
            "ldap": "Runs LDAP enumeration against a single host selected with --target.",
            "dns_zone": "Checks DNS zone-transfer behavior for the domain selected with -d/--domain.",
            "output": "Writes the resulting report to the supplied path. Parent directory must be writable; existing files are protected unless --overwrite-output is supplied.",
            "format": "Selects JSON, HTML, CSV or Markdown output. If omitted, the format is inferred from the output extension where supported.",
            "overwrite_output": "Allows replacement of an existing report at --output. Without this flag, existing output is preserved.",
            "severity": "Filters exported findings by severity. Repeat the switch to include multiple severity levels.",
            "exclude": "Excludes an IP address or CIDR from a network scan. Repeat for multiple exclusions.",
            "max_targets": "Hard cap on addresses in a CIDR scan. Increase only when the approved scope and resource budget justify it.",
            "yes": "Confirms large scans/ranges and the explicitly unsafe plaintext FTP mode. It does not grant authorization or bypass scope checks.",
            "config": "Loads validated options from a UTF-8 JSON configuration file. Explicit CLI options take precedence where supported.",
            "quiet": "Suppresses routine output and progress while preserving the command's exit status and report output.",
            "verbose": "Enables diagnostic logging to help troubleshoot configuration and execution.",
            "version": "Prints the installed SpectraScan version and exits.",
        }.get(action.dest, "Use this option only with the command mode described by its short help. Check the listed default and choices before running.")
        console.print(f"\n[bold cyan]{flags}[/bold cyan]")
        console.print(f"  [bold]Purpose:[/bold] {description}")
        console.print(f"  [bold]Usage:[/bold] {details}")
        if action.default not in (None, False, argparse.SUPPRESS):
            console.print(f"  [bold]Default:[/bold] {action.default}")
        if action.choices:
            console.print(f"  [bold]Accepted values:[/bold] {', '.join(map(str, action.choices))}")
    console.print("\n[bold yellow]Safety and evidence[/bold yellow]")
    console.print("Only assess authorized targets. Suspected CVEs, inferred relationships and service fingerprints remain leads until independently verified.")
    console.print("Use --help for the compact synopsis, -Doc for this reference, and topology --help for topology-specific commands.")


def _cli_parser():
    parser = argparse.ArgumentParser(
        description="SpectraScan 3.0 — authorized network reconnaissance, topology intelligence and active validation",
        epilog="Use -Doc for the expanded option handbook. Topology: python SpectraScan.py topology --help",
        allow_abbrev=False,
        add_help=False,
    )
    parser.add_argument("-h", "--help", "-help", action="help", help="Show the concise option list and exit")
    parser.add_argument("-Doc", "--doc", dest="show_documentation", action="store_true",
                        help="Show the expanded CLI handbook: purpose, scope, defaults and usage guidance for every option")
    parser.add_argument("--version", action="version", version=f"SpectraScan {PROJECT_VERSION}")
    parser.add_argument("--config", help="Load validated scan options from a UTF-8 JSON configuration file")
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("--quiet", action="store_true", help="Suppress normal CLI output and progress")
    verbosity.add_argument("--verbose", action="store_true", help="Enable diagnostic logging")
    targets = parser.add_mutually_exclusive_group(required=False)
    targets.add_argument("-t", "--target", help="IP address, hostname, URL, or CIDR network")
    targets.add_argument("-d", "--domain", help="Run passive-first domain intelligence")
    targets.add_argument("-i", "--ip", help="Run IP intelligence")
    targets.add_argument("-e", "--email", help="Check public email reputation")
    targets.add_argument("--phone", help="Look up a phone number")
    targets.add_argument("--image", help="Extract metadata from a local image")
    parser.add_argument("-p", "--ports", default="common", help="Ports: comma list, range (1-1024), common, or all")
    parser.add_argument("-T", "--timing", choices=sorted(TIMING_PROFILES), default="T3", help="Port-scan timing profile")
    parser.add_argument("--profile", choices=("quick", "standard", "deep", "custom"), default="custom", help="Named scan profile; explicit options override profile defaults")
    parser.add_argument("--scan-timeout", type=float, default=None, help="Global scan deadline in seconds (1-3600)")
    parser.add_argument("--osint-timeout", type=float, default=120.0, help="Global deadline for one-shot domain/IP/email/phone OSINT workflows (1-3600 seconds)")
    parser.add_argument("--memory-limit-mb", type=int, default=None, help="Apply a hard per-process memory cap (128-65536 MiB)")
    parser.add_argument("--compare-report", help="Compare this scan against a previous SpectraScan JSON report")
    parser.add_argument("--scan-type", choices=("tcp", "syn", "udp"), default="tcp", help="Select TCP connect, SYN, or UDP probing")
    parser.add_argument("--timeout", type=float, default=None, help="Override connection timeout in seconds")
    parser.add_argument("--threads", type=int, default=None, help="Override timing-profile port worker count (1-128)")
    parser.add_argument("--async-scan", action="store_true", help="Use the bounded asyncio TCP scanner")
    parser.add_argument("--async-concurrency", type=int, default=100, help="Async connections (1-512)")
    parser.add_argument("--async-timeout", type=float, default=1.0, help="Async connection timeout (0-120 seconds)")
    parser.add_argument("--vuln-scan", action="store_true", help="Enable evidence-backed checks; port numbers alone are never vulnerabilities")
    parser.add_argument("--cve-correlate", action="store_true", help="Query NVD for version/CPE correlation on a bounded number of detected services") 
    parser.add_argument("--max-cve-lookups", type=int, default=3, help="Maximum distinct product/version NVD lookups (1-20)")
    parser.add_argument("--os-detect", action="store_true", help="Collect conservative OS fingerprint evidence")
    parser.add_argument("--http-enum", action="store_true", help="Collect HTTP headers, safe methods and common paths on open web ports")
    parser.add_argument("--tls-scan", action="store_true", help="Inspect verified TLS versions, certificate details and cipher suites")
    parser.add_argument("--web-enum", action="store_true", help="Run bounded recursive web path enumeration using --wordlist")
    parser.add_argument("--web-recursive-depth", type=int, default=1, help="Maximum web-enumeration recursion depth (0-5)")
    parser.add_argument("--web-request-rate", type=float, default=10.0, help="Maximum web-enumeration request rate per second (0.1-100)")
    parser.add_argument("--web-max-paths", type=int, default=2000, help="Maximum total web paths to request (1-10000)")
    parser.add_argument("--web-threads", type=int, default=20, help="Web-enumeration workers (1-64)")
    parser.add_argument("--ping-sweep", action="store_true", help="Ping-sweep a CIDR using --target")
    parser.add_argument("--arp-scan", action="store_true", help="Read the local ARP cache for an IPv4 CIDR using --target")
    parser.add_argument("--traceroute", action="store_true", help="Trace network hops to --target (raw ICMP privileges may be required)")
    parser.add_argument("--firewall-check", action="store_true", help="Collect ICMP/TCP reachability evidence for --target")
    parser.add_argument("--wordlist", help="Wordlist for --web-enum")
    parser.add_argument("-l", "--links", action="store_true", help="Collect links for a domain target")
    parser.add_argument("--shodan", action="store_true", help="Request Shodan enrichment (requires -i/--ip and SHODAN_API_KEY)")
    parser.add_argument("--brute-force", action="store_true", help="Run bounded SSH/FTP credential validation against an authorized target")
    parser.add_argument("--service", choices=("ssh", "ftp"), help="Service for --brute-force")
    parser.add_argument("--port", type=int, help="Service port for --brute-force")
    parser.add_argument("--max-attempts", type=int, default=None, help="Maximum passwords from the wordlist (1-1000; only for --brute-force)")
    parser.add_argument("--ssh-known-hosts", help="Optional SSH known_hosts file")
    parser.add_argument("--ssh-host-fingerprint", help="Pin SSH host key using OpenSSH SHA256: fingerprint")
    parser.add_argument("--allow-insecure-ftp", action="store_true", help="Allow plaintext FTP credentials (unsafe; requires --yes and --service ftp)")
    parser.add_argument("--smb", action="store_true", help="Run SMB enumeration against --target")
    parser.add_argument("--ldap", action="store_true", help="Run LDAP enumeration against --target")
    parser.add_argument("--dns-zone", action="store_true", help="Check DNS zone transfer against --domain")
    parser.add_argument("-o", "--output", help="Write a report to this path")
    parser.add_argument("-f", "--format", choices=("json", "html", "csv", "markdown"), help="Report format; inferred from output extension if omitted")
    parser.add_argument("--overwrite-output", action="store_true", help="Replace an existing report file (default: refuse)")
    parser.add_argument("--severity", action="append", choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"), help="Filter exported findings by severity; repeat for multiple severities")
    parser.add_argument("--exclude", action="append", default=[], help="Exclude an IP/CIDR from a network scan; repeatable")
    parser.add_argument("--max-targets", type=int, default=1024, help="Hard cap on CIDR address count (1-65536)")
    parser.add_argument("--yes", action="store_true", help="Confirm large scans and port ranges explicitly")
    return parser


def correlate_open_port_cves(open_ports, max_lookups=3, api_key=None, scan_context=None):
    """Correlate unique detected service versions with NVD within the scan deadline."""
    if isinstance(max_lookups, bool) or not 1 <= int(max_lookups) <= 20:
        raise ValueError("max_lookups must be between 1 and 20")
    if api_key is None:
        api_key = os.environ.get("NVD_API_KEY")
    identity_rules = (
        ("openssh", "openbsd", "openssh"),
        ("dropbear", "dropbear_ssh_project", "dropbear_ssh"),
        ("nginx", "nginx", "nginx"),
        ("apache httpd", "apache", "http_server"),
        ("apache/", "apache", "http_server"),
        ("mariadb", "mariadb", "mariadb"),
        ("mysql", "oracle", "mysql"),
        ("redis", "redis", "redis"),
        ("vsftpd", "vsftpd_project", "vsftpd"),
        ("proftpd", "proftpd_project", "proftpd"),
    )
    unique = {}
    for item in open_ports:
        banner = str(item.get("banner") or "")
        version_info = item.get("version_info") or {}
        version = str(version_info.get("version") or "").strip()
        if not version or version.lower() == "unknown":
            continue
        combined = (banner + " " + str(item.get("service") or "") + " " + str(version_info.get("type") or "")).lower()
        identity = next((rule for rule in identity_rules if rule[0] in combined), None)
        if identity:
            _, vendor, product = identity
        else:
            service = str(version_info.get("type") or item.get("service") or "").lower()
            if not service or service == "unknown":
                continue
            vendor = ""
            product = re.sub(r"[^a-z0-9_.-]+", "_", service).strip("_.-")
            if not product:
                continue
        key = (vendor, product, version)
        unique.setdefault(key, []).append(item)

    findings = []
    errors = []
    attempted = 0
    for (vendor, product, version), ports_for_product in list(unique.items())[:int(max_lookups)]:
        try:
            timeout = 8.0
            if scan_context is not None:
                scan_context.check()
                timeout = scan_context.bounded_timeout(timeout)
            attempted += 1
            scanner = VulnScanner(
                product, version, vendor=vendor, product=product,
                api_key=api_key, timeout=timeout, max_records=100,
                scan_context=scan_context,
            )
            matches = scanner.check_nvd_api()
            for finding in matches:
                findings.append({
                    **finding,
                    "vendor": vendor or None,
                    "product": product,
                    "detected_version": version,
                    "ports": sorted({int(item["port"]) for item in ports_for_product if item.get("port") is not None}),
                })
            if scanner.errors:
                errors.extend({
                    "vendor": vendor or None, "product": product, "version": version, **error
                } for error in scanner.errors)
        except ScanControlError as exc:
            errors.append({
                "category": "scan_timeout" if isinstance(exc, ScanTimedOut) else "scan_cancelled",
                "vendor": vendor or None, "product": product, "version": version,
                "message": str(exc),
            })
            break
        except Exception as exc:
            errors.append({
                "category": "correlation_error", "vendor": vendor or None,
                "product": product, "version": version, "message": type(exc).__name__,
            })
    skipped = max(0, len(unique) - attempted)
    return {
        "source": "NVD",
        "queries_attempted": attempted,
        "unique_detected_products": len(unique),
        "queries_skipped_by_limit": skipped,
        "findings": findings,
        "errors": errors,
        "note": "Version/CPE correlations are static evidence and are not proof that a target is exploitable. Verify patch level and exploit preconditions.",
    }


def _write_cli_report(report, output_path, fmt, *, overwrite=False, severities=None):
    """Compatibility wrapper around the canonical versioned report writer."""
    return write_report(
        report, output_path, fmt, overwrite=overwrite, severities=severities
    )


def main(argv: Optional[List[str]] = None):
    global console, _QUIET_MODE
    _QUIET_MODE = False
    if argv is None:
        argv = sys.argv[1:]
    # The topology command family is implemented as a focused sub-CLI while
    # remaining directly accessible through the canonical SpectraScan entrypoint.
    if argv and argv[0] in {"topology", "network"}:
        from modules.topology.cli import main as topology_main
        return topology_main(argv[1:])
    # Keep the interactive menu for an argument-free launch.
    if argv:
        parser = _cli_parser()
        args = parser.parse_args(argv)
        if args.show_documentation:
            _print_cli_documentation(parser)
            return 0

        def option_was_provided(*names):
            return any(
                token == name
                or (name.startswith("--") and token.startswith(name + "="))
                or (name in {"-p", "-T", "-o", "-f"} and token.startswith(name) and len(token) > len(name))
                for token in argv
                for name in names
            )

        if args.config:
            try:
                config_values = load_scan_config_file(args.config)
            except (TypeError, ValueError, OSError) as exc:
                parser.error(f"invalid scan configuration: {exc}")
            config_options = {
                "profile": ("--profile",),
                "scan_type": ("--scan-type",),
                "timing": ("-T", "--timing"),
                "ports": ("-p", "--ports"),
                "scan_timeout": ("--scan-timeout",),
                "timeout": ("--timeout",),
                "threads": ("--threads",),
                "async_scan": ("--async-scan",),
                "async_concurrency": ("--async-concurrency",),
                "async_timeout": ("--async-timeout",),
                "vuln_scan": ("--vuln-scan",),
                "cve_correlate": ("--cve-correlate",),
                "max_cve_lookups": ("--max-cve-lookups",),
                "os_detect": ("--os-detect",),
                "http_enum": ("--http-enum",),
                "tls_scan": ("--tls-scan",),
                "web_enum": ("--web-enum",),
                "web_recursive_depth": ("--web-recursive-depth",),
                "web_request_rate": ("--web-request-rate",),
                "web_max_paths": ("--web-max-paths",),
                "web_threads": ("--web-threads",),
                "max_targets": ("--max-targets",),
                "memory_limit_mb": ("--memory-limit-mb",),
            }
            for key, value in config_values.items():
                option_names = config_options[key]
                if not option_was_provided(*option_names):
                    setattr(args, key, value)

        if args.memory_limit_mb is not None:
            try:
                apply_process_memory_limit(args.memory_limit_mb)
            except (ValueError, RuntimeError, OSError) as exc:
                parser.error(f"unable to apply process memory limit: {exc}")

        _QUIET_MODE = args.quiet
        console = Console(quiet=args.quiet)
        if args.verbose:
            logging.basicConfig(level=logging.DEBUG)
            logging.getLogger().setLevel(logging.DEBUG)
        if args.severity and not args.output:
            parser.error("--severity requires --output so the filtered report can be exported")
        if args.overwrite_output and not args.output:
            parser.error("--overwrite-output requires --output")

        if args.profile != "custom":
            defaults = profile_defaults(args.profile)
            if not option_was_provided("-p", "--ports"):
                args.ports = defaults["ports"]
            if not option_was_provided("-T", "--timing"):
                args.timing = defaults["timing"]
            if not option_was_provided("--threads"):
                args.threads = defaults["threads"]
            if not option_was_provided("--timeout"):
                args.timeout = defaults["timeout"]
            if not option_was_provided("--scan-timeout"):
                args.scan_timeout = defaults["scan_timeout"]
            if args.async_scan:
                if not option_was_provided("--async-timeout"):
                    args.async_timeout = defaults["timeout"]
                if not option_was_provided("--async-concurrency"):
                    args.async_concurrency = defaults["threads"]
            if args.profile == "deep":
                if args.scan_type != "tcp":
                    parser.error("--profile deep currently requires --scan-type tcp")
                args.http_enum = True
                args.tls_scan = True
                args.cve_correlate = True

        if args.scan_timeout is None:
            args.scan_timeout = 300.0
        if (
            isinstance(args.scan_timeout, bool)
            or not math.isfinite(args.scan_timeout)
            or not 1 <= args.scan_timeout <= 3600
        ):
            parser.error("--scan-timeout must be between 1 and 3600 seconds")

        if (
            isinstance(args.osint_timeout, bool)
            or not math.isfinite(args.osint_timeout)
            or not 1 <= args.osint_timeout <= 3600
        ):
            parser.error("--osint-timeout must be between 1 and 3600 seconds")

        port_options = (
            option_was_provided(
                "-p", "--ports", "-T", "--timing", "--timeout", "--profile",
                "--scan-timeout", "--compare-report",
                "--async-scan", "--async-concurrency", "--async-timeout",
                "--scan-type", "--vuln-scan", "--cve-correlate", "--max-cve-lookups", "--os-detect",
                "--http-enum", "--tls-scan", "--web-enum", "--web-recursive-depth",
                "--web-request-rate", "--web-max-paths", "--web-threads",
                "--max-targets", "--exclude"
            )
        )
        non_port_target = any((args.domain, args.ip, args.email, args.phone, args.image))
        osint_target = any((args.domain, args.ip, args.email, args.phone))
        if option_was_provided("--osint-timeout") and not osint_target:
            parser.error("--osint-timeout requires a domain, IP, email, or phone target")
        module_target = any((args.smb, args.ldap, args.brute_force))
        if args.config and (non_port_target or module_target):
            parser.error("--config is supported for port-scan workflows only")
        if non_port_target and port_options:
            parser.error("port-scan options cannot be combined with domain, IP, email, phone, or image modes")
        if module_target and port_options:
            parser.error("port-scan options cannot be combined with SMB/LDAP/credential-validation modes")
        if args.web_enum and not args.target:
            parser.error("--web-enum requires -t/--target")
        if any((args.http_enum, args.tls_scan)) and not args.target:
            parser.error("--http-enum and --tls-scan require -t/--target")
        if (args.http_enum or args.tls_scan) and args.scan_type == "udp":
            parser.error("--http-enum and --tls-scan require a TCP scan")
        if not 0 <= args.web_recursive_depth <= 5:
            parser.error("--web-recursive-depth must be between 0 and 5")
        if not math.isfinite(args.web_request_rate) or not 0.1 <= args.web_request_rate <= 100:
            parser.error("--web-request-rate must be between 0.1 and 100 requests per second")
        if not 1 <= args.web_max_paths <= 10000:
            parser.error("--web-max-paths must be between 1 and 10000")
        if not 1 <= args.web_threads <= 64:
            parser.error("--web-threads must be between 1 and 64")
        if any((args.web_recursive_depth != 1, args.web_request_rate != 10.0,
                args.web_max_paths != 2000, args.web_threads != 20)) and not args.web_enum:
            parser.error("web-enumeration limits require --web-enum")
        discovery_modes = [args.ping_sweep, args.arp_scan, args.traceroute, args.firewall_check]
        if sum(bool(value) for value in discovery_modes) > 1:
            parser.error("Choose only one network-discovery operation per invocation")
        discovery_requested = any(discovery_modes)
        if discovery_requested and not args.target:
            parser.error("Network-discovery options require -t/--target")
        if discovery_requested and option_was_provided(
            "-p", "--ports", "-T", "--timing", "--timeout", "--async-scan",
            "--scan-type", "--vuln-scan", "--cve-correlate", "--os-detect",
            "--http-enum", "--tls-scan", "--web-enum"
        ):
            parser.error("Network-discovery operations cannot be combined with port-scan options")
        if args.web_enum and args.brute_force:
            parser.error("--web-enum and --brute-force must run separately")
        if args.vuln_scan and args.async_scan:
            parser.error("--vuln-scan is not supported by --async-scan yet")
        if (args.http_enum or args.tls_scan) and args.async_scan:
            parser.error("--http-enum and --tls-scan currently require the legacy TCP scanner")
        if args.cve_correlate and args.async_scan:
            parser.error("--cve-correlate requires legacy service/version detection; remove --async-scan")
        if not 1 <= args.max_cve_lookups <= 20:
            parser.error("--max-cve-lookups must be between 1 and 20")
        if args.max_cve_lookups != 3 and not args.cve_correlate:
            parser.error("--max-cve-lookups requires --cve-correlate")
        if args.vuln_scan and args.scan_type == "udp":
            parser.error("--vuln-scan is not supported by UDP probes")
        if args.wordlist and not (args.web_enum or args.brute_force):
            parser.error("--wordlist requires --web-enum or --brute-force")
        if not any((args.target, args.domain, args.ip, args.email, args.phone, args.image)):
            parser.error("choose one target using -t/--target, -d/--domain, -i/--ip, -e/--email, --phone, or --image")
        if args.shodan and not args.ip:
            parser.error("--shodan requires -i/--ip")
        if args.links and not args.domain:
            parser.error("--links requires -d/--domain")
        if args.dns_zone and not args.domain:
            parser.error("--dns-zone requires -d/--domain")
        if (args.smb or args.ldap or args.brute_force) and not args.target:
            parser.error("--smb, --ldap, and --brute-force require -t/--target")
        if args.brute_force:
            if not args.wordlist or not args.service or args.port is None:
                parser.error("--brute-force requires --wordlist, --service ssh|ftp, and --port")
            if not args.yes:
                parser.error("--brute-force requires explicit confirmation with --yes")
            if not 1 <= args.port <= 65535:
                parser.error("--port must be between 1 and 65535")
            if args.max_attempts is None:
                args.max_attempts = 100
            if not 1 <= args.max_attempts <= 1000:
                parser.error("--max-attempts must be between 1 and 1000")
            if args.service != "ssh" and args.ssh_host_fingerprint:
                parser.error("--ssh-host-fingerprint is only valid with --service ssh")
            if args.allow_insecure_ftp and args.service != "ftp":
                parser.error("--allow-insecure-ftp requires --service ftp")
        elif args.service or args.port is not None or args.ssh_known_hosts or args.ssh_host_fingerprint or args.allow_insecure_ftp or args.max_attempts is not None:
            parser.error("--service, --port, SSH host-key options, --allow-insecure-ftp, and --max-attempts require --brute-force")
        if args.email and not EMAIL_REGEX.fullmatch(args.email):
            parser.error("--email must be a valid email address")
        if args.phone and detect_target_type(args.phone).get("type") != "phone":
            parser.error("--phone must be a phone number in a recognized format")
        if not 1 <= args.max_targets <= 65536:
            parser.error("--max-targets must be between 1 and 65536")
        if args.threads is not None and not 1 <= args.threads <= 128:
            parser.error("--threads must be between 1 and 128")
        if args.timeout is not None and (not math.isfinite(args.timeout) or not 0 < args.timeout <= 120):
            parser.error("--timeout must be greater than 0 and at most 120 seconds")
        if args.async_scan and args.scan_type != "tcp":
            parser.error("--async-scan supports only --scan-type tcp")
        if args.async_scan and args.timeout is not None:
            parser.error("use --async-timeout with --async-scan instead of --timeout")
        if args.scan_type == "syn" and not SYNScan().is_admin:
            parser.error("--scan-type syn requires root/administrator privileges; no TCP-connect fallback is performed")
        if args.web_enum and not args.wordlist:
            parser.error("--web-enum requires --wordlist")
        if args.format and not args.output:
            parser.error("--format requires --output")
        if args.output:
            try:
                validated_path, inferred_format = validate_output_destination(
                    args.output, args.format, overwrite=args.overwrite_output
                )
                args.output = str(validated_path)
                args.format = inferred_format
            except (TypeError, ValueError, OSError) as exc:
                parser.error(f"invalid report destination: {exc}")

        if args.compare_report and not args.target:
            parser.error("--compare-report requires a single-host or CIDR port scan target")
        previous_report = None
        if args.compare_report:
            if os.path.islink(args.compare_report) or not os.path.isfile(args.compare_report):
                parser.error("--compare-report must reference an existing regular JSON report file")
            try:
                if os.path.getsize(args.compare_report) > 50 * 1024 * 1024:
                    parser.error("--compare-report must be 50 MiB or smaller")
                with open(args.compare_report, "r", encoding="utf-8") as stream:
                    previous_report = json.load(stream)
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                parser.error(f"cannot read comparison report: {type(exc).__name__}")
            if not isinstance(previous_report, dict):
                parser.error("--compare-report must contain a JSON object")

        effective_configuration = {
            "profile": args.profile,
            "scan_timeout": args.scan_timeout,
        } if option_was_provided("--profile", "--scan-timeout") else None
        manager = ReportManager()
        osint_context = ScanContext(timeout=args.osint_timeout)
        osint_context.start()

        def finish_report(report, exit_code=0):
            prepared = prepare_report(report, configuration=effective_configuration)
            if previous_report is not None:
                prepared["comparison"] = compare_reports(previous_report, prepared)
            if args.output:
                saved = _write_cli_report(
                    prepared, args.output, args.format,
                    overwrite=args.overwrite_output, severities=args.severity,
                )
                console.print(f"[green][+] Report saved: {saved}[/green]")
            else:
                console.print(json.dumps(prepared, indent=2, ensure_ascii=False, default=str), markup=False)
            summary = prepared.get("executive_summary", {})
            console.print(
                f"[bold]Scan status:[/bold] {prepared.get('status', 'completed')} · "
                f"Hosts: {summary.get('hosts_observed', 0)} · "
                f"Services: {summary.get('services_observed', 0)} · "
                f"Findings: {summary.get('findings_total', 0)} · "
                f"Errors: {summary.get('errors_total', 0)}"
            )
            return exit_code

        if discovery_requested:
            if args.ping_sweep:
                report = {
                    "module": "Ping Sweep", "target": args.target,
                    "hosts": PingSweep.sweep(args.target, max_hosts=args.max_targets),
                }
            elif args.arp_scan:
                report = {
                    "module": "ARP Cache Scan", "target": args.target,
                    "hosts": ARPScanner.scan(args.target),
                }
            elif args.traceroute:
                trace_target = target_hostname(args.target)
                report = {"module": "Traceroute", "target": args.target, "hops": traceroute(trace_target)}
            else:
                firewall_target = target_hostname(args.target)
                report = {
                    "module": "Firewall Reachability Check", "target": args.target,
                    "evidence": FirewallDetector.detect(firewall_target),
                }
            return finish_report(report)

        if args.email:
            EmailScanner.scan(args.email, manager, scan_context=osint_context)
            return finish_report({
                "module": "Email Intelligence", "target": args.email,
                "status": "timed_out" if osint_context.reason == "timed_out" else "cancelled" if osint_context.cancel_event.is_set() else "completed",
                "timestamp": datetime.now().isoformat(), "output": manager._buffer,
            })
        if args.phone:
            if not PhoneScanner.scan(args.phone, manager, scan_context=osint_context):
                return 2
            return finish_report({
                "module": "Phone Intelligence", "target": args.phone,
                "status": "timed_out" if osint_context.reason == "timed_out" else "cancelled" if osint_context.cancel_event.is_set() else "completed",
                "timestamp": datetime.now().isoformat(), "output": manager._buffer,
            })
        if args.image:
            if not ImageScanner.scan(args.image, manager):
                return 2
            return finish_report({
                "module": "Image Metadata", "target": args.image,
                "timestamp": datetime.now().isoformat(), "output": manager._buffer,
            })
        if args.domain:
            domain_report = DomainScanner.scan(
                args.domain, manager, scan_context=osint_context
            )
            if domain_report is None:
                parser.error("domain scan could not validate the requested domain")
            report = domain_report
            if args.links:
                LinkScanner.scan(args.domain, manager, scan_context=osint_context)
                report = {
                    "target": args.domain,
                    "status": osint_context.reason if osint_context.cancel_event.is_set() else domain_report.get("status", "completed"),
                    "domain_intelligence": domain_report,
                    "link_output": manager._buffer,
                }
            if args.dns_zone:
                try:
                    zone_report = DNSZone.scan(
                        args.domain, timeout=10.0, scan_context=osint_context
                    )
                except ScanControlError as exc:
                    zone_report = {
                        "module": "dns_zone", "domain": args.domain,
                        "status": osint_context.reason,
                        "errors": [{"category": osint_context.reason, "message": str(exc)}],
                    }
                report = {
                    "target": args.domain,
                    "status": osint_context.reason if osint_context.cancel_event.is_set() else domain_report.get("status", "completed"),
                    "domain_intelligence": domain_report,
                    "dns_zone": zone_report, "output": manager._buffer,
                }
            return finish_report(report)
        if args.ip:
            try:
                ipaddress.ip_address(args.ip)
            except ValueError:
                parser.error("--ip must be a valid IPv4 or IPv6 address")
            IPScanner.scan(
                args.ip, manager, include_shodan=args.shodan,
                scan_context=osint_context,
            )
            return finish_report({
                "module": "IP Intelligence", "target": args.ip,
                "shodan_requested": args.shodan,
                "status": "timed_out" if osint_context.reason == "timed_out" else "cancelled" if osint_context.cancel_event.is_set() else "completed",
                "timestamp": datetime.now().isoformat(), "output": manager._buffer,
            })

        try:
            validate_scan_target(args.target, allow_cidr=True)
        except ValueError as exc:
            parser.error(str(exc))
        target = normalize_target(args.target)
        if args.smb or args.ldap or args.brute_force:
            if "/" in target:
                parser.error("protocol enumeration and credential validation require a single host, not a CIDR")
            try:
                resolved_ip = resolve_host(target)
            except (ValueError, socket.gaierror) as exc:
                parser.error(str(exc))
            modules = {}
            module_context = ScanContext(timeout=args.scan_timeout or 300.0)
            module_context.start()
            if args.smb:
                modules["smb"] = ProtocolModuleScanner._invoke(
                    SMBEnumerator.scan, resolved_ip, scan_context=module_context
                )
            if args.ldap:
                module_context.check()
                modules["ldap"] = ProtocolModuleScanner._invoke(
                    LDAPEnumerator.scan, resolved_ip, scan_context=module_context
                )
            if args.brute_force:
                module_context.check()
                brute = BruteForcer(
                    resolved_ip, args.port, args.service, args.wordlist,
                    max_threads=min(args.threads or 10, 32),
                    known_hosts_path=args.ssh_known_hosts,
                    expected_host_fingerprint=args.ssh_host_fingerprint,
                    max_passwords=args.max_attempts,
                    allow_insecure_ftp=args.allow_insecure_ftp,
                )
                modules["credential_validation"] = {
                    "target": resolved_ip, "port": args.port, "service": args.service,
                    "passwords_checked_per_username": len(brute.load_wordlist()),
                    "results": brute.run(),
                    "error_counts": dict(brute.error_counts),
                }
            module_errors = [
                error
                for module_result in modules.values()
                if isinstance(module_result, dict)
                and module_result.get("status") in {"failed", "timed_out", "cancelled"}
                for error in module_result.get("errors", [])
                if isinstance(error, dict)
            ]
            return finish_report({
                "target": target, "resolved_ip": resolved_ip, "modules": modules,
                "errors": module_errors,
                "timestamp": datetime.now().isoformat(),
            })
        if not target:
            parser.error("target cannot be empty")
        try:
            network = ipaddress.ip_network(target, strict=False)
            is_network = "/" in target
        except ValueError:
            network = None
            is_network = False
        if args.links:
            parser.error("--links is supported with --domain; use -d/--domain")
        if args.shodan or args.dns_zone or args.smb or args.ldap or args.brute_force:
            parser.error("the selected module option is incompatible with this scan")
        if args.phone or args.image or args.email:
            parser.error("OSINT options cannot be combined with a port scan")
        if args.scan_type == "udp" and str(args.ports).strip().lower() == "common":
            ports = sorted(UDPScan().common_udp_ports)
        else:
            ports = parse_ports(str(args.ports))
        if ports is None:
            parser.error(f"invalid --ports value: {args.ports!r}; use comma-separated ports, ranges, common, or all")
        if len(ports) > 5000 and not args.yes:
            parser.error("large port ranges require explicit confirmation; add --yes")
        if args.async_scan:
            if not 1 <= args.async_concurrency <= 512:
                parser.error("--async-concurrency must be between 1 and 512")
            if not math.isfinite(args.async_timeout) or not 0 < args.async_timeout <= 120:
                parser.error("--async-timeout must be greater than 0 and at most 120 seconds")
            if len(ports) > 10000 and not args.yes:
                parser.error("async scans over 10000 ports require --yes")

        connect_timeout = (
            args.async_timeout if args.async_scan else
            args.timeout if args.timeout is not None else
            TIMING_PROFILES[args.timing]["timeout"]
        )
        configured_concurrency = (
            args.async_concurrency if args.async_scan else
            args.threads if args.threads is not None else
            TIMING_PROFILES[args.timing]["threads"]
        )
        try:
            scan_config = ScanConfig(
                profile=args.profile,
                scan_type=args.scan_type,
                ports=tuple(ports),
                connect_timeout=connect_timeout,
                scan_timeout=args.scan_timeout,
                concurrency=configured_concurrency,
                max_targets=args.max_targets,
            )
        except (TypeError, ValueError) as exc:
            parser.error(f"invalid scan configuration: {exc}")

        scan_context = ScanContext(scan_config.scan_timeout)
        scan_context.start()
        effective_configuration = {
            "profile": scan_config.profile,
            "scan_type": scan_config.scan_type,
            "ports": list(scan_config.ports),
            "connection_timeout": scan_config.connect_timeout,
            "global_timeout": scan_config.scan_timeout,
            "concurrency": scan_config.concurrency,
            "max_targets": scan_config.max_targets,
        }

        scan_kwargs = {
            "timeout": scan_config.connect_timeout,
            "threads": (
                min(scan_config.concurrency, 128)
                if not args.async_scan else TIMING_PROFILES[args.timing]["threads"]
            ),
            "scan_type": args.scan_type,
            "timing": "custom",
            "ports": ports,
            "decoys": [],
            "check_vulns": args.vuln_scan,
            "rate_limit": 0,
            "http_enum": args.http_enum,
            "tls_scan": args.tls_scan,
            "scan_context": scan_context,
            "show_progress": not args.quiet,
        }
        if is_network and args.cve_correlate:
            parser.error("--cve-correlate is restricted to a single host to bound NVD API requests")
        if is_network and (args.web_enum or args.os_detect):
            parser.error("--web-enum and --os-detect require a single host target, not a CIDR network")
        if is_network:
            if network.version != 4:
                parser.error("CIDR port sweeps currently support IPv4 only; use a single IPv6 target")
            if network.num_addresses > args.max_targets:
                parser.error(f"network has {network.num_addresses} addresses, exceeding --max-targets={args.max_targets}")
            if network.num_addresses > 64 and not args.yes:
                parser.error("large network scan requires explicit confirmation; add --yes")
            network_result = run_network_port_scan(
                str(network), scan_kwargs, exclusions=args.exclude,
                max_targets=args.max_targets, large_scan_confirmed=args.yes,
                return_errors=True,
            )
            results = network_result["hosts"]
            network_errors = list(network_result["errors"])
            network_errors.extend(
                error
                for host in results if isinstance(host, dict)
                for error in host.get("errors", []) if isinstance(error, dict)
            )
            report = {
                "target": str(network),
                "scan_type": args.scan_type,
                "timestamp": datetime.now().astimezone().isoformat(),
                "duration": (
                    max(0.0, time.monotonic() - scan_context.started_at)
                    if scan_context.started_at is not None else 0.0
                ),
                "status": (
                    "timed_out" if scan_context.reason == "timed_out"
                    else "cancelled" if scan_context.cancel_event.is_set()
                    else "completed_with_errors" if network_errors
                    else "completed"
                ),
                "errors": network_errors,
                "hosts": results,
                "open_ports": [],
            }
        else:
            resolved_ip = None
            if args.async_scan:
                remaining = scan_context.remaining()
                if remaining is None or remaining <= 0:
                    parser.error("global scan deadline expired before scanning began")
                scanner = AsyncPortScanner(
                    target,
                    ports=ports,
                    timeout=args.async_timeout,
                    concurrency=args.async_concurrency,
                    scan_timeout=remaining,
                )
                try:
                    scanner.scan()
                except asyncio.TimeoutError:
                    scan_context.cancel("timed_out")
                except KeyboardInterrupt:
                    scan_context.cancel("cancelled")
                except (ValueError, OSError) as exc:
                    parser.error(f"async scan failed: {exc}")
                if scanner.status == "timed_out":
                    scan_context.cancel("timed_out")
                elif scanner.status == "cancelled":
                    scan_context.cancel("cancelled")
                resolved_ip = scanner.resolved_ip
                report = scanner.get_results()
            else:
                try:
                    resolved_ip = resolve_host(target)
                    if args.scan_type == "syn" and ipaddress.ip_address(resolved_ip).version == 6:
                        parser.error("--scan-type syn currently supports IPv4 only; use tcp, udp, or --async-scan for IPv6")
                except ValueError as exc:
                    parser.error(str(exc))
                scanner = PortScanner(target, **scan_kwargs)
                scanner.resolved_ip = resolved_ip
                scanner.scan()
                report = scanner.get_results()

            if args.cve_correlate:
                report["cve_correlation"] = correlate_open_port_cves(
                    report.get("open_ports", []),
                    max_lookups=args.max_cve_lookups,
                    api_key=os.environ.get("NVD_API_KEY"),
                    scan_context=scan_context,
                )
            if args.os_detect:
                try:
                    scan_context.check()
                    report["os_fingerprint"] = OSFingerprint.detect_os(
                        resolved_ip, timeout=scan_context.bounded_timeout(3.0)
                    )
                except ScanControlError as exc:
                    report.setdefault("errors", []).append({
                        "category": "scan_control",
                        "message": str(exc),
                    })
            if args.web_enum:
                try:
                    base_url = build_web_base_url(args.target)
                except ValueError as exc:
                    parser.error(str(exc))
                enumerator = WebEnumerator(
                    base_url,
                    args.wordlist,
                    max_threads=args.web_threads,
                    max_depth=args.web_recursive_depth,
                    request_rate=args.web_request_rate,
                    max_paths=args.web_max_paths,
                    scan_context=scan_context,
                )
                report["web_enumeration"] = enumerator.run()
                report["web_enumeration_errors"] = enumerator.errors

        report.setdefault("configuration", effective_configuration)
        if args.scan_type == "udp":
            console.print("[yellow]UDP silence is reported as open|filtered; it is not proof of an open port.[/yellow]")
        if scan_context.reason == "timed_out":
            report["status"] = "timed_out"
        elif scan_context.cancel_event.is_set():
            report["status"] = "cancelled"
        all_errors = list(report.get("errors") or [])
        all_errors.extend(report.get("web_enumeration_errors") or [])
        cve_data = report.get("cve_correlation")
        if isinstance(cve_data, dict):
            all_errors.extend(cve_data.get("errors") or [])
        wordlist_failed = any(
            isinstance(error, dict)
            and error.get("category") in {"wordlist_error", "wordlist_too_large", "wordlist_encoding_error"}
            for error in report.get("web_enumeration_errors", [])
        )
        partial = report.get("status") in {"timed_out", "cancelled", "completed_with_errors"}
        exit_code = 2 if wordlist_failed or partial or all_errors else 0
        return finish_report(report, exit_code=exit_code)

    print_banner()
    while True:
        print_main_menu()
        try:
            choice = input(f"{CYAN}root@spectra:~#{RESET} Select Option: ").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[*] Exiting SpectraScan. Stay Anonymous.", style="yellow")
            break
        if choice == "4":
            console.print("[*] Exiting SpectraScan. Stay Anonymous.", style="yellow")
            break
        elif choice in MENU_ACTIONS:
            MENU_ACTIONS[choice][1]()
        else:
            console.print("[!] Invalid Option. Please try again.", style="red")
    return 0


if __name__ == "__main__":
    main()