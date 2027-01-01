"""Phase J: bounded, explicitly authorized active network validation.

All probes are TCP connect/TLS/banner checks. No exploit, credential, UDP,
raw-packet, or state-changing operation is performed.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import ipaddress
import json
import math
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

MAX_TARGETS = 256
MAX_PORTS = 256
MAX_TESTS = 4096
MAX_CONCURRENCY = 32
MAX_TIMEOUT = 15.0
DEADLINE_SAFETY_MARGIN = 0.001  # avoid scheduling new work at a timer/clock boundary
MAX_REPORT_BYTES = 16 * 1024 * 1024
_TLS_VERSIONS = {
    "TLSv1": getattr(ssl.TLSVersion, "TLSv1", None),
    "TLSv1.1": getattr(ssl.TLSVersion, "TLSv1_1", None),
    "TLSv1.2": getattr(ssl.TLSVersion, "TLSv1_2", None),
    "TLSv1.3": getattr(ssl.TLSVersion, "TLSv1_3", None),
}
_PORT_SERVICES = {21:"ftp",22:"ssh",25:"smtp",53:"dns",80:"http",110:"pop3",143:"imap",443:"https",445:"smb",465:"smtps",587:"smtp",636:"ldaps",993:"imaps",995:"pop3s",1433:"mssql",1521:"oracle",2049:"nfs",3306:"mysql",3389:"rdp",5432:"postgresql",5900:"vnc",6379:"redis",8080:"http",8443:"https",9200:"elasticsearch",27017:"mongodb"}

def _utc(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("authorization expires_at must be an ISO-8601 timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("authorization expires_at must be an ISO-8601 timestamp") from exc
    if result.tzinfo is None:
        raise ValueError("authorization expires_at must include a timezone")
    return result.astimezone(timezone.utc)

def _host(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        raise ValueError("target host must be non-empty and bounded")
    value = value.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("target host contains whitespace or control characters")
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("only HTTP(S) target URLs are accepted")
        value = parsed.hostname
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" in value:
        raise ValueError("IPv6 zone identifiers are not supported by active validation")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if not name or len(name) > 253 or any(not x or len(x) > 63 or not x[0].isalnum() or not x[-1].isalnum() or any(not (c.isalnum() or c == "-") for c in x) for x in labels):
        raise ValueError("invalid target hostname")
    return name

@dataclass(frozen=True)
class AuthorizationScope:
    authorized_by: str
    ticket: str
    expires_at: datetime
    targets: tuple[str, ...] = ()
    networks: tuple[str, ...] = ()
    purpose: str = "authorized security validation"

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "AuthorizationScope":
        if not isinstance(raw, Mapping) or raw.get("authorized") is not True:
            raise ValueError("an explicit authorization record with authorized=true is required")
        owner, ticket = raw.get("authorized_by"), raw.get("ticket")
        purpose = raw.get("purpose", "authorized security validation")
        for label, value, limit in (("authorized_by", owner, 120), ("ticket", ticket, 120),
                                    ("purpose", purpose, 300)):
            if (not isinstance(value, str) or not value.strip() or len(value) > limit
                    or any(ord(char) < 32 or ord(char) == 127 for char in value)):
                raise ValueError(f"authorization {label} must be bounded non-empty text")
        targets, networks = raw.get("targets", []), raw.get("networks", [])
        if (not isinstance(targets, list) or not isinstance(networks, list)
                or len(targets) + len(networks) > MAX_TARGETS
                or any(not isinstance(value, str) for value in networks)):
            raise ValueError("authorization targets/networks must be bounded string arrays")
        normalized_targets = tuple(sorted({_host(x) for x in targets}))
        normalized_networks = tuple(sorted({str(ipaddress.ip_network(x, strict=False)) for x in networks}))
        if not normalized_targets and not normalized_networks:
            raise ValueError("authorization must include exact targets or CIDR networks")
        return cls(owner.strip(), ticket.strip(), _utc(raw.get("expires_at")),
                   normalized_targets, normalized_networks, purpose.strip())

    @classmethod
    def load(cls, path: str | Path) -> "AuthorizationScope":
        p = Path(path)
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 65536:
            raise ValueError("authorization file must be a regular file no larger than 64 KiB")
        try:
            raw = json.loads(p.read_text(encoding="utf-8"), parse_constant=lambda x: (_ for _ in ()).throw(ValueError("non-finite JSON")))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("cannot read authorization JSON") from exc
        return cls.from_mapping(raw)

    def check(self, target: str, resolved: Iterable[str] = ()) -> tuple[str, ...]:
        if datetime.now(timezone.utc) >= self.expires_at:
            raise PermissionError("authorization record has expired")
        host = _host(target)
        if host not in self.targets and not any(host == n for n in self.targets):
            try:
                ipaddress.ip_address(host)
                exact = False
            except ValueError:
                exact = host in self.targets
            if not exact and not self.networks:
                raise PermissionError(f"target {host} is outside the authorized scope")
        allowed_networks = tuple(ipaddress.ip_network(x) for x in self.networks)
        resolved_values = tuple(resolved)
        if not resolved_values:
            if _is_ip(host):
                resolved_values = (host,)
            else:
                try:
                    resolved_values = tuple(
                        item[4][0] for item in socket.getaddrinfo(
                            host, None, type=socket.SOCK_STREAM
                        )
                    )
                except OSError as exc:
                    raise ValueError(f"DNS resolution failed for {host}") from exc
        address_set = set()
        for value in resolved_values:
            if not isinstance(value, str):
                raise ValueError("resolved addresses must be IP address strings")
            try:
                if "%" in value:
                    raise ValueError("scoped IPv6 address")
                address = str(ipaddress.ip_address(value))
            except ValueError as exc:
                raise ValueError("DNS returned an unsupported or invalid IP address") from exc
            address_set.add(address)
            if len(address_set) > MAX_TARGETS:
                raise PermissionError(f"target {host} resolved to more than {MAX_TARGETS} addresses")
        addresses = tuple(sorted(address_set))
        if not addresses:
            raise ValueError(f"DNS resolution returned no addresses for {host}")
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if host in self.targets:
                continue
            if not any(ip.version == net.version and ip in net for net in allowed_networks):
                raise PermissionError(f"resolved address {address} is outside the authorized CIDR scope")
        return addresses

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value); return True
    except ValueError:
        return False

@dataclass(frozen=True)
class ProbeResult:
    target: str
    address: str
    port: int
    state: str
    service: str
    fingerprint: str
    banner: str
    latency_ms: Optional[float]
    tls: Mapping[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    evidence: tuple[Mapping[str, Any], ...] = ()
    def to_dict(self):
        return {"target":self.target,"address":self.address,"port":self.port,"state":self.state,"service":self.service,"fingerprint":self.fingerprint,"banner":self.banner,"latency_ms":self.latency_ms,"tls":dict(self.tls),"error":self.error,"evidence":[dict(x) for x in self.evidence]}

@dataclass(frozen=True)
class SegmentationResult:
    source: str
    destination: str
    port: int
    expected: str
    observed: str
    violation: bool
    evidence: Mapping[str, Any]
    def to_dict(self): return {**self.__dict__,"evidence":dict(self.evidence)}

@dataclass(frozen=True)
class ValidationReport:
    schema: str
    started_at: str
    completed_at: str
    authorization: Mapping[str, Any]
    services: tuple[ProbeResult, ...]
    segmentation: tuple[SegmentationResult, ...]
    firewall: tuple[Mapping[str, Any], ...]
    vulnerabilities: tuple[Mapping[str, Any], ...]
    audit: tuple[Mapping[str, Any], ...]
    status: str = "completed"
    stop_reason: Optional[str] = None
    def to_dict(self):
        return {"schema":self.schema,"started_at":self.started_at,"completed_at":self.completed_at,"authorization":dict(self.authorization),"services":[x.to_dict() for x in self.services],"segmentation":[x.to_dict() for x in self.segmentation],"firewall":[dict(x) for x in self.firewall],"vulnerabilities":[dict(x) for x in self.vulnerabilities],"audit":[dict(x) for x in self.audit],"status":self.status,"stop_reason":self.stop_reason}
    def to_json(self):
        data=json.dumps(self.to_dict(),sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)
        if len(data.encode("utf-8")) > MAX_REPORT_BYTES: raise ValueError("validation report exceeds size limit")
        return data+"\n"
    def to_html(self):
        payload=json.dumps(self.to_dict(),ensure_ascii=False,separators=(",",":"),allow_nan=False).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
        return _HTML.replace("__DATA__",payload)

def _tls_check(address: str, host: str, port: int, timeout: float) -> dict[str, Any]:
    result={"attempted":True,"versions":{},"certificate":None,"verified":False,"cipher":None}
    for name,version in _TLS_VERSIONS.items():
        if version is None:
            result["versions"][name]="unsupported_by_runtime"; continue
        try:
            context=ssl.create_default_context()
            context.minimum_version=version; context.maximum_version=version
            with socket.create_connection((address,port),timeout=timeout) as raw:
                with context.wrap_socket(raw,server_hostname=host) as stream:
                    result["versions"][name]="accepted"
                    result["verified"]=True
                    result["cipher"]=stream.cipher()
                    cert=stream.getpeercert()
                    result["certificate"]={"subject":cert.get("subject"),"issuer":cert.get("issuer"),"not_before":cert.get("notBefore"),"not_after":cert.get("notAfter"),"subject_alt_name":cert.get("subjectAltName",())}
        except ssl.SSLCertVerificationError as exc:
            result["versions"][name]="certificate_verification_failed"
            result["certificate"]={"verification_error":type(exc).__name__}
        except (ssl.SSLError, OSError, ValueError) as exc:
            result["versions"][name]="not_negotiated"
    result["legacy_protocols_enabled"]=any(result["versions"].get(v)=="accepted" for v in ("TLSv1","TLSv1.1"))
    result["modern_protocol_available"]=any(result["versions"].get(v)=="accepted" for v in ("TLSv1.2","TLSv1.3"))
    return result

def _probe_one(
    host: str, address: str, port: int, timeout: float, tls: bool,
    cancel: threading.Event, deadline: Optional[float] = None,
) -> ProbeResult:
    def remaining_time() -> float:
        return timeout if deadline is None else max(0.0, min(timeout, deadline - time.monotonic() - DEADLINE_SAFETY_MARGIN))

    if cancel.is_set() or remaining_time() <= 0:
        raise InterruptedError("validation cancelled or authorization expired")
    service = _PORT_SERVICES.get(port, "unknown")
    started = time.monotonic()
    try:
        connect_timeout = remaining_time()
        if connect_timeout <= 0:
            raise InterruptedError("authorization expired before TCP connection")
        with socket.create_connection((address, port), timeout=connect_timeout) as stream:
            if cancel.is_set() or remaining_time() <= 0:
                raise InterruptedError("authorization expired during TCP connection")
            latency = round((time.monotonic() - started) * 1000, 2)
            stream_timeout = min(remaining_time(), 0.6)
            if stream_timeout <= 0:
                raise InterruptedError("authorization expired before service inspection")
            stream.settimeout(stream_timeout)
            banner = ""
            tls_info = {}
            if tls and port in {443, 465, 636, 853, 993, 995, 8443, 9443, 10443}:
                tls_timeout = remaining_time()
                if tls_timeout <= 0:
                    raise InterruptedError("authorization expired before TLS inspection")
                tls_info = _tls_check(address, host, port, tls_timeout)
                if cancel.is_set() or remaining_time() <= 0:
                    raise InterruptedError("authorization expired during TLS inspection")
                if tls_info.get("verified"):
                    fingerprint = f"{service}/TLS {tls_info['cipher'][0] if tls_info.get('cipher') else 'negotiated'}"
                else:
                    fingerprint = f"{service}/TLS handshake or certificate not verified"
            else:
                if port in {80, 8080, 8000, 8888}:
                    try:
                        stream.sendall(
                            f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii", "ignore")
                        )
                    except OSError:
                        pass
                    if cancel.is_set() or remaining_time() <= 0:
                        raise InterruptedError("authorization expired during HTTP probe")
                    stream_timeout = min(remaining_time(), 0.6)
                    if stream_timeout <= 0:
                        raise InterruptedError("authorization expired before HTTP response read")
                    stream.settimeout(stream_timeout)
                try:
                    banner = stream.recv(2048).decode("utf-8", "replace").strip()[:1024]
                except (OSError, TimeoutError):
                    pass
                if cancel.is_set() or remaining_time() <= 0:
                    raise InterruptedError("authorization expired during service inspection")
                first = banner.splitlines()[0][:200] if banner else ""
                fingerprint = f"{service}: {first}" if first else service
            if cancel.is_set() or remaining_time() <= 0:
                raise InterruptedError("authorization expired before recording TCP evidence")
            evidence = ({
                "method": "tcp_connect", "address": address, "port": port,
                "latency_ms": latency, "observed_at": datetime.now(timezone.utc).isoformat(),
            },)
            if banner:
                evidence += ({"method": "service_banner", "value": banner[:512]},)
            if tls_info:
                evidence += ({"method": "tls_negotiation", "result": tls_info},)
            return ProbeResult(host, address, port, "open", service, fingerprint,
                               banner, latency, tls_info, None, evidence)
    except InterruptedError:
        raise
    except (OSError, TimeoutError) as exc:
        if cancel.is_set() or (deadline is not None and time.monotonic() >= deadline - DEADLINE_SAFETY_MARGIN):
            raise InterruptedError("authorization expired during active validation") from exc
        state = "timeout" if isinstance(exc, TimeoutError) or isinstance(exc, socket.timeout) else "closed_or_filtered"
        return ProbeResult(host, address, port, state, service, "", "", None, {},
                           type(exc).__name__,
                           ({"method": "tcp_connect", "result": state,
                             "address": address, "port": port},))


def validate_services(
    targets: Iterable[str], ports: Iterable[int], authorization: AuthorizationScope, *,
    timeout: float = 2.0, concurrency: int = 8, rate: float = 4.0,
    tls: bool = True, cancel_event: Optional[threading.Event] = None,
    expected_services: Iterable[Mapping[str, Any]] = (),
    scan_deadline: Optional[float] = None,
) -> tuple[ProbeResult, ...]:
    hosts = tuple(dict.fromkeys(_host(x) for x in targets))
    port_list = tuple(sorted(set(ports)))
    if not hosts or len(hosts) > MAX_TARGETS:
        raise ValueError("target count must be between 1 and 256")
    if (not port_list or len(port_list) > MAX_PORTS or
            any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535
                for p in port_list)):
        raise ValueError("ports must contain 1-256 valid TCP ports")
    if len(hosts) * len(port_list) > MAX_TESTS:
        raise ValueError("service test budget exceeds 4096 probes")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or
            not math.isfinite(float(timeout)) or not 0.05 <= float(timeout) <= MAX_TIMEOUT):
        raise ValueError("timeout must be between 0.05 and 15 seconds")
    if (isinstance(concurrency, bool) or not isinstance(concurrency, int) or
            not 1 <= concurrency <= MAX_CONCURRENCY):
        raise ValueError("concurrency must be between 1 and 32")
    if (isinstance(rate, bool) or not isinstance(rate, (int, float)) or
            not math.isfinite(float(rate)) or not 0.1 <= float(rate) <= 100):
        raise ValueError("rate must be between 0.1 and 100 probes per second")
    if (scan_deadline is not None and
            (isinstance(scan_deadline, bool) or not isinstance(scan_deadline, (int, float))
             or not math.isfinite(float(scan_deadline)))):
        raise ValueError("scan_deadline must be a finite monotonic timestamp")
    expected_rows = tuple(expected_services)
    if len(expected_rows) > MAX_TESTS or any(
        not isinstance(x, Mapping) or not isinstance(x.get("target"), str) or
        isinstance(x.get("port"), bool) or not isinstance(x.get("port"), int) or
        not 1 <= x["port"] <= 65535 for x in expected_rows
    ):
        raise ValueError("expected_services must contain at most 4096 target/port objects")

    cancel = cancel_event or threading.Event()
    expected = {(_host(x["target"]), x["port"]) for x in expected_rows}
    jobs = []
    for host in hosts:
        if cancel.is_set():
            break
        addresses = authorization.check(host)
        for address in addresses:
            for port in port_list:
                jobs.append((host, address, port))
    if len(jobs) > MAX_TESTS:
        raise ValueError("resolved probe budget exceeds 4096")

    remaining = (authorization.expires_at - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise PermissionError("authorization record has expired")
    authorization_deadline = time.monotonic() + remaining
    deadline = min(authorization_deadline, float(scan_deadline)) if scan_deadline is not None else authorization_deadline
    deadline_wait = max(0.0, deadline - time.monotonic() - DEADLINE_SAFETY_MARGIN)
    deadline_timer = threading.Timer(deadline_wait, cancel.set)
    deadline_timer.daemon = True
    deadline_timer.start()
    results = []
    next_allowed = 0.0
    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=concurrency, thread_name_prefix="spectrascan-j"
        ) as pool:
            futures = {}
            for host, address, port in jobs:
                if cancel.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= DEADLINE_SAFETY_MARGIN:
                    cancel.set()
                    break
                wait = max(0.0, next_allowed - time.monotonic())
                if wait:
                    cancel.wait(min(wait, remaining))
                if cancel.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    cancel.set()
                    break
                next_allowed = time.monotonic() + 1.0 / float(rate)
                future = pool.submit(
                    _probe_one, host, address, port, min(float(timeout), remaining),
                    tls, cancel, deadline,
                )
                futures[future] = (host, address, port)
            for future in concurrent.futures.as_completed(futures):
                if cancel.is_set():
                    for pending in futures:
                        if not pending.done():
                            pending.cancel()
                if future.cancelled():
                    continue
                try:
                    result = future.result()
                except InterruptedError:
                    cancel.set()
                    continue
                is_expected = (result.target, result.port) in expected
                if result.state == "open" and expected and not is_expected:
                    result = ProbeResult(
                        result.target, result.address, result.port, result.state,
                        result.service, result.fingerprint, result.banner, result.latency_ms,
                        result.tls, result.error,
                        result.evidence + ({
                            "method": "exposure_policy", "unexpected": True,
                            "interpretation": "Reachable service was not present in the supplied expected-service inventory.",
                        },),
                    )
                results.append(result)
    finally:
        deadline_timer.cancel()
    if (time.monotonic() >= authorization_deadline - DEADLINE_SAFETY_MARGIN or
            datetime.now(timezone.utc) >= authorization.expires_at):
        raise PermissionError("authorization expired during active validation")
    return tuple(sorted(results, key=lambda x: (x.target, x.port, x.address)))

def test_segmentation_paths(
    paths: Iterable[Mapping[str, Any]], authorization: AuthorizationScope, *,
    timeout: float = 2.0, cancel_event: Optional[threading.Event] = None,
    scan_deadline: Optional[float] = None,
) -> tuple[SegmentationResult, ...]:
    rows = tuple(paths)
    if len(rows) > MAX_TESTS:
        raise ValueError("segmentation test count exceeds limit")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or
            not math.isfinite(float(timeout)) or not 0.05 <= float(timeout) <= MAX_TIMEOUT):
        raise ValueError("timeout must be between 0.05 and 15 seconds")
    if (scan_deadline is not None and
            (isinstance(scan_deadline, bool) or not isinstance(scan_deadline, (int, float))
             or not math.isfinite(float(scan_deadline)))):
        raise ValueError("scan_deadline must be a finite monotonic timestamp")
    if any(not isinstance(row, Mapping) for row in rows):
        raise ValueError("segmentation paths must be objects")

    cancel = cancel_event or threading.Event()
    remaining = (authorization.expires_at - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise PermissionError("authorization record has expired")
    authorization_deadline = time.monotonic() + remaining
    deadline = min(authorization_deadline, float(scan_deadline)) if scan_deadline is not None else authorization_deadline
    out = []
    for row in rows:
        if cancel.is_set() or time.monotonic() >= deadline - DEADLINE_SAFETY_MARGIN:
            break
        source = _host(row.get("source"))
        destination = _host(row.get("destination"))
        port = row.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("segmentation path port must be 1-65535")
        expected = row.get("expected", "blocked")
        if not isinstance(expected, str) or expected not in {"allowed", "blocked"}:
            raise ValueError("segmentation expected must be allowed or blocked")
        # Both endpoints must be inside the authorization record.
        authorization.check(source)
        addresses = authorization.check(destination)
        observed = "blocked"
        started = time.monotonic()
        path_completed = True
        for address in addresses:
            if cancel.is_set() or time.monotonic() >= deadline:
                path_completed = False
                break
            remaining = deadline - time.monotonic()
            if remaining <= DEADLINE_SAFETY_MARGIN:
                path_completed = False
                break
            try:
                with socket.create_connection((address, port), timeout=min(float(timeout), remaining)):
                    if cancel.is_set() or time.monotonic() >= deadline:
                        path_completed = False
                        break
                    observed = "allowed"
                    break
            except InterruptedError:
                path_completed = False
                break
            except (OSError, TimeoutError):
                if datetime.now(timezone.utc) >= authorization.expires_at:
                    raise PermissionError("authorization expired during segmentation validation")
                if cancel.is_set() or time.monotonic() >= deadline:
                    path_completed = False
                    break
                continue
        if (datetime.now(timezone.utc) >= authorization.expires_at or
                time.monotonic() >= authorization_deadline - DEADLINE_SAFETY_MARGIN):
            raise PermissionError("authorization expired during segmentation validation")
        if not path_completed:
            break
        violation = observed != expected
        out.append(SegmentationResult(
            source, destination, port, expected, observed, violation,
            {"method": "tcp_connect", "destination_addresses": list(addresses),
             "duration_ms": round((time.monotonic() - started) * 1000, 2),
             "interpretation": "A successful connection confirms reachability from the execution point; a failed connection is blocked_or_unreachable, not proof of firewall enforcement."},
        ))
    if datetime.now(timezone.utc) >= authorization.expires_at or time.monotonic() >= authorization_deadline:
        raise PermissionError("authorization expired during segmentation validation")
    return tuple(out)

# This is a production API, not a pytest test function. Several test modules
# import it directly, so prevent pytest from collecting the imported callable.
test_segmentation_paths.__test__ = False


def evaluate_firewall_expectations(paths: Iterable[Mapping[str,Any]], segmentation: Iterable[SegmentationResult]) -> tuple[Mapping[str,Any],...]:
    results=tuple(segmentation); out=[]
    for path,result in zip(paths,results):
        policy=path.get("policy","allow" if path.get("expected")=="allowed" else "deny")
        if not isinstance(policy,str) or policy not in {"allow","deny"}: raise ValueError("firewall policy must be allow or deny")
        out.append({"source":result.source,"destination":result.destination,"port":result.port,"configured_policy":policy,"observed_connectivity":result.observed,"finding":"ineffective_restriction" if policy=="deny" and result.observed=="allowed" else "unexpected_block" if policy=="allow" and result.observed=="blocked" else "consistent_or_unconfirmed","confirmed":result.observed=="allowed" if policy=="deny" else False,"matched_rule_ids":[x for x in path.get("rule_ids",[]) if isinstance(x,str)] if isinstance(path.get("rule_ids",[]),list) else [],"evidence":dict(result.evidence)})
    return tuple(out)

def correlate_vulnerability_intelligence(services: Iterable[ProbeResult], intelligence: Iterable[Mapping[str,Any]], *, asset_criticality: Optional[Mapping[str,float]]=None) -> tuple[Mapping[str,Any],...]:
    feed=tuple(intelligence)
    if len(feed)>10000 or any(not isinstance(item,Mapping) for item in feed): raise ValueError("vulnerability intelligence feed must contain at most 10000 objects")
    criticality=asset_criticality or {}; out=[]
    for service in services:
        if service.state!="open": continue
        for item in feed:
            product=str(item.get("product") or item.get("service") or "").casefold()
            version=str(item.get("version") or item.get("detected_version") or "").strip()
            if not product or not version or product not in service.fingerprint.casefold(): continue
            # Existing SpectraScan/NVD reports may carry a host and a list of
            # ports; enforce those constraints before exact banner correlation.
            target=item.get("target")
            if isinstance(target,str) and target.strip() and _host(target)!=service.target: continue
            item_ports=item.get("ports")
            if isinstance(item_ports,list) and item_ports and service.port not in item_ports: continue
            item_port=item.get("port")
            if isinstance(item_port,int) and not isinstance(item_port,bool) and item_port!=service.port: continue
            # Exact version text is required; port-only matches are never vulnerabilities.
            if version not in service.banner and version not in service.fingerprint: continue
            severity=str(item.get("severity","unknown")).lower()
            if severity not in {"critical","high","medium","low","unknown"}: severity="unknown"
            score=criticality.get(service.target,0.5)
            if isinstance(score,bool) or not isinstance(score,(int,float)) or not 0<=score<=1: score=0.5
            out.append({"target":service.target,"address":service.address,"port":service.port,"product":product,"detected_version":version,"cve":str(item.get("cve") or item.get("id") or "unreferenced"),"severity":severity,
                    "cvss_score":item.get("cvss_score"),"cvss_vector":item.get("cvss_vector"),
                    "asset_criticality":float(score),"confidence":"suspected","reachable":True,"evidence":{"service_fingerprint":service.fingerprint,"banner":service.banner[:512],"source":str(item.get("source","user-supplied intelligence"))[:200]},"limitations":"Exact banner/version string correlation is a lead, not proof of vulnerable build, patch state, or exploitability."})
    return tuple(sorted(out,key=lambda x:({"critical":0,"high":1,"medium":2,"low":3,"unknown":4}[x["severity"]],-x["asset_criticality"],x["target"],x["port"])))

def build_validation_report(
    authorization: AuthorizationScope, services: Iterable[ProbeResult], *,
    segmentation_paths=(), firewall_rules=(), vulnerability_intelligence=(),
    asset_criticality=None, started_at=None, status: str = "completed",
    stop_reason: Optional[str] = None,
) -> ValidationReport:
    if not isinstance(status, str) or status not in {"completed", "partial"}:
        raise ValueError("validation status must be completed or partial")
    if (status == "completed" and stop_reason is not None) or (
        status == "partial" and (
            not isinstance(stop_reason, str) or
            stop_reason not in {"scan_timeout", "user_cancelled"}
        )
    ):
        raise ValueError("partial validation requires a supported stop reason")
    start_time = _utc(started_at) if started_at is not None else datetime.now(timezone.utc)
    completed_time = datetime.now(timezone.utc)
    if start_time > completed_time:
        raise ValueError("validation started_at cannot be in the future")
    if completed_time >= authorization.expires_at:
        raise PermissionError("authorization expired before validation report finalization")
    seg = tuple(segmentation_paths)
    observed_firewall = evaluate_firewall_expectations(
        (x[0] for x in seg), (x[1] for x in seg)
    ) if seg else ()
    static_firewall = ()
    if firewall_rules:
        from .defense import FirewallRule, analyze_firewall_rules
        rules = tuple(x if isinstance(x, FirewallRule) else FirewallRule(**x) for x in firewall_rules)
        static_firewall = tuple(
            {"source": "configured_rule_analysis", **x.to_dict()}
            for x in analyze_firewall_rules(rules).findings
        )
    firewall = static_firewall + tuple(observed_firewall)
    service_rows = tuple(services)
    audit = (
        {"event": "authorization_validated", "authorized_by": authorization.authorized_by,
         "ticket": authorization.ticket, "expires_at": authorization.expires_at.isoformat(),
         "scope_targets": list(authorization.targets), "scope_networks": list(authorization.networks)},
        {"event": "validation_completed", "service_probes": len(service_rows),
         "segmentation_tests": len(seg), "status": status, "stop_reason": stop_reason},
    )
    return ValidationReport(
        "spectrascan-active-validation/1.0", start_time.isoformat(), completed_time.isoformat(),
        {"authorized_by": authorization.authorized_by, "ticket": authorization.ticket,
         "purpose": authorization.purpose, "expires_at": authorization.expires_at.isoformat()},
        service_rows, tuple(x[1] for x in seg), tuple(firewall),
        correlate_vulnerability_intelligence(
            service_rows, vulnerability_intelligence, asset_criticality=asset_criticality
        ),
        audit, status, stop_reason,
    )

def export_validation_report(report: ValidationReport, destination: str | Path, *, format: str="html", overwrite: bool=False) -> Path:
    target=Path(destination)
    if format not in {"html","json"}: raise ValueError("format must be html or json")
    if target.is_symlink(): raise ValueError("report destination must not be a symlink")
    if target.exists() and not overwrite: raise FileExistsError(str(target))
    target.parent.mkdir(parents=True,exist_ok=True)
    data=report.to_html() if format=="html" else report.to_json()
    mode="w" if overwrite else "x"
    with target.open(mode,encoding="utf-8",newline="\n") as stream: stream.write(data)
    return target

_HTML="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SpectraScan Active Validation</title><style>body{font:15px/1.5 system-ui;background:#0d1520;color:#e7edf5;margin:2rem}main{max-width:1200px;margin:auto}section{background:#172536;border:1px solid #30445b;border-radius:10px;padding:1rem;margin:1rem 0}pre{white-space:pre-wrap;overflow-wrap:anywhere}button{padding:.6rem 1rem;background:#31516d;color:white;border:0;border-radius:6px;cursor:pointer}.metric{display:inline-block;margin:.4rem;padding:.7rem 1rem;background:#20354a;border-radius:8px}</style><main><h1>SpectraScan · Active Validation</h1><p>Authorized, bounded TCP/TLS validation. No exploitation or configuration changes.</p><div id="reportStatus" class="metric"></div><div id="metrics"></div><section><h2>Service reachability &amp; fingerprints</h2><pre id="services"></pre></section><section><h2>Segmentation</h2><pre id="segmentation"></pre></section><section><h2>Firewall expectations</h2><pre id="firewall"></pre></section><section><h2>Vulnerability exposure leads</h2><pre id="vulnerabilities"></pre></section><section><h2>Authorization audit</h2><pre id="audit"></pre></section><button id="export">Export JSON</button></main><script type="application/json" id="data">__DATA__</script><script>const d=JSON.parse(document.getElementById('data').textContent),e=id=>document.getElementById(id);e('reportStatus').textContent=(d.status==='partial'?'PARTIAL · '+String(d.stop_reason||'stopped'):'COMPLETED');e('metrics').innerHTML=[['TCP probes',d.services.length],['Open',d.services.filter(x=>x.state==='open').length],['Segmentation violations',d.segmentation.filter(x=>x.violation).length],['Vulnerability leads',d.vulnerabilities.length]].map(x=>'<span class="metric">'+x[0]+': <b>'+x[1]+'</b></span>').join('');for(const id of ['services','segmentation','firewall','vulnerabilities','audit'])e(id).textContent=JSON.stringify(d[id],null,2);e('export').onclick=()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:'application/json'})),a=document.createElement('a');a.href=u;a.download='spectrascan-active-validation.json';a.click();URL.revokeObjectURL(u)};</script></main></html>"""

__all__=["AuthorizationScope","ProbeResult","SegmentationResult","ValidationReport","validate_services","test_segmentation_paths","evaluate_firewall_expectations","correlate_vulnerability_intelligence","build_validation_report","export_validation_report"]
