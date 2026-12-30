"""Phase C network intelligence: explainable fingerprints, relationships and findings.

All conclusions retain evidence and distinguish observed facts from inference.
This module performs offline analysis of supplied discovery data; it does not
initiate additional network traffic.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from .discovery import DiscoveryObservation, DiscoveryResult, build_topology
from .models import NetworkEdge, NetworkGraph, NetworkNode, ObservationEvidence, stable_entity_id

_PORTS = {
    20: ("ftp-data", "file_transfer"), 21: ("ftp", "file_transfer"),
    22: ("ssh", "remote_access"), 23: ("telnet", "remote_access"),
    25: ("smtp", "mail"), 53: ("dns", "name_service"),
    80: ("http", "web"), 110: ("pop3", "mail"), 123: ("ntp", "time"),
    135: ("msrpc", "windows_rpc"), 139: ("netbios", "windows_file_sharing"),
    143: ("imap", "mail"), 161: ("snmp", "management"), 389: ("ldap", "directory"),
    443: ("https", "web"), 445: ("smb", "windows_file_sharing"),
    465: ("smtps", "mail"), 587: ("submission", "mail"), 631: ("ipp", "printing"),
    636: ("ldaps", "directory"), 993: ("imaps", "mail"), 995: ("pop3s", "mail"),
    1433: ("mssql", "database"), 1521: ("oracle", "database"), 2049: ("nfs", "file_sharing"),
    2375: ("docker-api", "container_management"), 2376: ("docker-api-tls", "container_management"),
    3306: ("mysql", "database"), 3389: ("rdp", "remote_access"), 5432: ("postgresql", "database"),
    5900: ("vnc", "remote_access"), 5985: ("winrm", "remote_management"),
    5986: ("winrm-tls", "remote_management"), 6379: ("redis", "database"),
    8080: ("http-alt", "web"), 8443: ("https-alt", "web"),
    9100: ("jetdirect", "printing"), 9200: ("elasticsearch", "database"),
    27017: ("mongodb", "database"),
}
_RISKY_PORTS = {
    23: ("cleartext_remote_access", "Telnet exposes a remote-access service without transport encryption."),
    2375: ("container_api_exposure_review", "A Docker API endpoint may be exposed without TLS; verify authentication and network access controls."),
 }
# Vendor prefixes are deliberately limited to well-known, deterministic OUI hints.
_OUI_HINTS = {
    "000c29": "VMware", "005056": "VMware", "080027": "VirtualBox",
    "001c42": "Parallels", "b827eb": "Raspberry Pi", "dca632": "Raspberry Pi",
    "00163e": "Xen",
}
_DEVICE_PATTERNS = (
    ("security_appliance", re.compile(r"\b(firewall|utm|ids|ips|waf|vpn[- ]?gateway)\b", re.I), 0.88),
    ("router", re.compile(r"\b(router|gateway)\b", re.I), 0.86),
    ("switch", re.compile(r"\b(switch|sw[-_]?[0-9])\b", re.I), 0.84),
    ("printer", re.compile(r"\b(printer|print[- ]?server)\b", re.I), 0.88),
    ("iot", re.compile(r"\b(camera|sensor|thermostat|smart[- ]?(tv|device))\b", re.I), 0.78),
    ("workstation", re.compile(r"\b(workstation|desktop|laptop|pc)\b", re.I), 0.82),
    ("server", re.compile(r"\b(server|hypervisor|domain[- ]?controller)\b", re.I), 0.82),
)
@dataclass(frozen=True)
class ServiceObservation:
    address: str
    port: int
    transport: str = "tcp"
    banner: Optional[str] = None
    observed_at: Optional[str] = None
    evidence: tuple[ObservationEvidence, ...] = ()
    def __post_init__(self):
        if not isinstance(self.address, str):
            raise ValueError("service address must be an IP address")
        ipaddress.ip_address(self.address.split("%", 1)[0])
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError("service port must be an integer in 1..65535")
        if self.transport not in {"tcp", "udp"}:
            raise ValueError("transport must be tcp or udp")
        if self.banner is not None and (not isinstance(self.banner, str) or len(self.banner) > 2048 or any(ord(c)<32 and c not in "\t" for c in self.banner)):
            raise ValueError("banner must be bounded printable text")
        if self.observed_at is not None and (not isinstance(self.observed_at, str) or not self.observed_at.strip() or len(self.observed_at) > 80):
            raise ValueError("observed_at must be bounded non-empty text")
        if not isinstance(self.evidence, (tuple, list)) or any(not isinstance(e, ObservationEvidence) for e in self.evidence):
            raise ValueError("service evidence must contain ObservationEvidence")
        object.__setattr__(self, "evidence", tuple(self.evidence))
@dataclass(frozen=True)
class ServiceDependencyObservation:
    source_address: str
    source_port: int
    target_address: str
    target_port: int
    source_transport: str = "tcp"
    target_transport: str = "tcp"
    confidence: float = 0.6
    classification: str = "inferred"
    evidence: tuple[ObservationEvidence, ...] = ()
    def __post_init__(self):
        try:
            ipaddress.ip_address(self.source_address.split("%", 1)[0])
            ipaddress.ip_address(self.target_address.split("%", 1)[0])
        except (AttributeError, ValueError) as exc:
            raise ValueError("dependency endpoints must be IP addresses") from exc
        for port in (self.source_port, self.target_port):
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("dependency ports must be integers in 1..65535")
        if self.source_transport not in {"tcp", "udp"} or self.target_transport not in {"tcp", "udp"}:
            raise ValueError("dependency transports must be tcp or udp")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)) or not 0 <= self.confidence <= 1:
            raise ValueError("dependency confidence must be between 0 and 1")
        if self.classification not in {"observed", "inferred"}:
            raise ValueError("dependency classification must be observed or inferred")
        if not isinstance(self.evidence, (tuple, list)) or any(not isinstance(e, ObservationEvidence) for e in self.evidence):
            raise ValueError("dependency evidence must contain ObservationEvidence")
        if self.classification == "observed" and not self.evidence:
            raise ValueError("observed dependencies require evidence")
        object.__setattr__(self, "evidence", tuple(self.evidence))
@dataclass(frozen=True)
class IntelligenceFinding:
    id: str
    code: str
    severity: str
    title: str
    description: str
    confidence: float
    entities: tuple[str, ...]
    evidence: tuple[ObservationEvidence, ...]
    classification: str = "inferred"
    def to_dict(self):
        return {"id":self.id,"code":self.code,"severity":self.severity,"title":self.title,
                "description":self.description,"confidence":self.confidence,"entities":list(self.entities),
                "classification":self.classification,"evidence":[e.to_dict() for e in self.evidence]}
@dataclass(frozen=True)
class ServiceIntel:
    address: str
    port: int
    transport: str
    name: str
    category: str
    version: Optional[str]
    exposure: str
    evidence: tuple[ObservationEvidence, ...]
    def to_dict(self):
        return {"address":self.address,"port":self.port,"transport":self.transport,"name":self.name,
                "category":self.category,"version":self.version,"exposure":self.exposure,
                "evidence":[e.to_dict() for e in self.evidence]}
@dataclass(frozen=True)
class IntelligenceReport:
    graph: NetworkGraph
    services: tuple[ServiceIntel, ...]
    findings: tuple[IntelligenceFinding, ...]
    device_fingerprints: Mapping[str, Mapping[str, Any]]
    network_overlaps: tuple[tuple[str, str], ...]
    def to_dict(self):
        return {"topology":self.graph.to_dict(),"services":[s.to_dict() for s in self.services],
                "findings":[f.to_dict() for f in self.findings],
                "device_fingerprints":{k:dict(v) for k,v in self.device_fingerprints.items()},
                "network_overlaps":[list(x) for x in self.network_overlaps]}

def _version(banner: Optional[str]) -> Optional[str]:
    if not banner: return None
    match = re.search(r"(?i)\b(?:openssh|apache|nginx|microsoft-iis|mysql|postgresql|redis)\s*[_/ ]\s*([0-9]+(?:\.[0-9A-Za-z_-]+){0,3})", banner[:2048])
    return match.group(1) if match else None

def _fingerprint(observation: DiscoveryObservation, vendor: Optional[str] = None) -> dict[str, Any]:
    hostname = observation.hostname or ""
    ports = set(observation.open_ports)
    candidates = []
    for kind, pattern, score in _DEVICE_PATTERNS:
        if pattern.search(hostname):
            candidates.append((kind, score, "hostname_pattern"))
            break
    if not candidates and vendor:
        lowered = vendor.casefold()
        if "cisco" in lowered or "juniper" in lowered or "netgear" in lowered:
            candidates.append(("network_appliance", 0.61, "vendor_hint"))
        elif "raspberry pi" in lowered:
            candidates.append(("iot", 0.60, "vendor_hint"))
    if not candidates:
        if 9100 in ports or 631 in ports: candidates.append(("printer", 0.76, "printing_ports"))
        elif 161 in ports and ({22,80,443,8080} & ports): candidates.append(("network_appliance", 0.58, "management_service_combination"))
        elif 445 in ports and ({135,139,3389} & ports): candidates.append(("workstation", 0.60, "windows_service_combination"))
        elif 22 in ports and ({80,443,8080,8443} & ports): candidates.append(("server", 0.58, "service_combination"))
        elif 554 in ports and ({80,443,8000,8080} & ports): candidates.append(("iot", 0.62, "camera_service_combination"))
    if candidates:
        kind, confidence, reason = candidates[0]
    else:
        kind, confidence, reason = "unknown", 0.0, "insufficient_evidence"
    return {"device_type":kind,"confidence":confidence,"reason":reason,
            "hostname":observation.hostname,"vendor_hint":vendor,
            "open_ports":list(sorted(ports)),"classification":"inferred" if kind != "unknown" else "unidentified"}

def analyze_network(discovery: DiscoveryResult, *, snapshot_id: str,
                    services: Iterable[ServiceObservation] = (),
                    vendor_by_address: Optional[Mapping[str, str]] = None,
                    mac_by_address: Optional[Mapping[str, str]] = None,
                    dependencies: Iterable[ServiceDependencyObservation] = ()) -> IntelligenceReport:
    """Build explainable intelligence from supplied observations; no active probes."""
    if not isinstance(discovery, DiscoveryResult): raise ValueError("discovery must be DiscoveryResult")
    supplied = tuple(services)
    if any(not isinstance(s, ServiceObservation) for s in supplied): raise ValueError("services must contain ServiceObservation")
    dependency_rows = tuple(dependencies)
    if any(not isinstance(d, ServiceDependencyObservation) for d in dependency_rows): raise ValueError("dependencies must contain ServiceDependencyObservation")
    vendors = dict(vendor_by_address or {})
    macs = dict(mac_by_address or {})
    if any(not isinstance(k,str) or not isinstance(v,str) or len(v)>120 for k,v in vendors.items()):
        raise ValueError("vendor hints must map addresses to bounded strings")
    for address, mac in macs.items():
        try:
            ipaddress.ip_address(address.split("%", 1)[0])
        except (AttributeError, ValueError) as exc:
            raise ValueError("MAC hint keys must be IP addresses") from exc
        if not isinstance(mac, str) or not re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", mac):
            raise ValueError("MAC hints must use six hexadecimal octets")
        oui = re.sub(r"[:-]", "", mac).lower()[:6]
        if address not in vendors and oui in _OUI_HINTS:
            vendors[address] = _OUI_HINTS[oui]
    base = build_topology(discovery, snapshot_id=snapshot_id)
    nodes = {n.id:n for n in base.nodes}; edges = {e.id:e for e in base.edges}
    host_ids_by_address = {}
    for node in nodes.values():
        if node.kind != "host":
            continue
        addresses = node.attributes.get("addresses", [])
        if isinstance(addresses, list):
            for address in addresses:
                if isinstance(address, str):
                    host_ids_by_address[address] = node.id
        address = node.attributes.get("address")
        if isinstance(address, str):
            host_ids_by_address[address] = node.id
        if isinstance(node.identity, str):
            identity_address = node.identity[3:] if node.identity.startswith("ip:") else node.identity
            try:
                ipaddress.ip_address(identity_address)
                host_ids_by_address.setdefault(identity_address, node.id)
            except ValueError:
                pass
    def host_id_for(address):
        return host_ids_by_address.get(address, stable_entity_id("host", address))
    fingerprints = {}; findings = []; service_intel = []; service_evidence = {}
    observations = {o.address:o for o in discovery.observations if o.status == "responsive"}
    for address, obs in observations.items():
        vendor = vendors.get(address)
        fp = _fingerprint(obs, vendor)
        fingerprints[address] = fp
        host_id = host_id_for(address)
        if host_id in nodes:
            old = nodes[host_id]
            attrs = dict(old.attributes); attrs["fingerprint"] = fp
            nodes[host_id] = NetworkNode(old.id,old.kind,old.label,old.classification,old.confidence,
                                         old.identity,old.evidence,attrs)
        if fp["device_type"] != "unknown":
            # Replace a weaker Phase B inferred label when Phase C has a more
            # specific fingerprint; never leave contradictory device nodes.
            obsolete = [
                node_id for node_id, node in nodes.items()
                if node.kind == "device" and node.classification == "inferred"
                and node.identity and node.identity.startswith(f"{host_id}:")
                and node.identity != f"{host_id}:{fp['device_type']}"
            ]
            for node_id in obsolete:
                nodes.pop(node_id, None)
                edges = {edge_id: edge for edge_id, edge in edges.items()
                         if edge.source != node_id and edge.target != node_id}
            device_id = stable_entity_id("device", f"{host_id}:{fp['device_type']}")
            if device_id not in nodes:
                evidence = obs.evidence or (ObservationEvidence("network intelligence","device fingerprint",details={"reason":fp["reason"]}),)
                nodes[device_id] = NetworkNode(device_id,"device",obs.hostname or fp["device_type"],
                    "inferred",fp["confidence"],f"{address}:{fp['device_type']}",evidence,fp)
            else:
                old_device = nodes[device_id]
                device_attributes = dict(old_device.attributes)
                device_attributes["phase_c_fingerprint"] = fp
                nodes[device_id] = NetworkNode(old_device.id, old_device.kind, old_device.label,
                    old_device.classification, max(old_device.confidence or 0.0, fp["confidence"]),
                    old_device.identity, old_device.evidence, device_attributes)
            edge_id = stable_entity_id("fingerprint",f"{host_id}:{device_id}")
            if edge_id not in edges:
                edges[edge_id] = NetworkEdge(edge_id,host_id,device_id,"fingerprinted_as",
                    "inferred",fp["confidence"],obs.evidence,{"reason":fp["reason"]})
    for item in supplied:
        name, category = _PORTS.get(item.port,(f"unknown-{item.port}","unknown"))
        version = _version(item.banner)
        evidence = item.evidence or (ObservationEvidence("service observation","port/banner",item.observed_at,
                         {"address":item.address,"port":item.port,"banner_present":bool(item.banner)}),)
        service_evidence[(item.address,item.port,item.transport)] = evidence
        service_intel.append(ServiceIntel(item.address,item.port,item.transport,name,category,version,
                                           "network-reachable",evidence))
        host_id = host_id_for(item.address)
        if host_id not in nodes:
            host_evidence = evidence[0]
            nodes[host_id] = NetworkNode(host_id,"host",item.address,"observed",0.9,item.address,(host_evidence,),
                                         {"address":item.address,"addresses":[item.address],"service_only_observation":True})
            host_ids_by_address[item.address] = host_id
        service_id = stable_entity_id("service",f"{item.address}:{item.transport}:{item.port}")
        if service_id not in nodes:
            nodes[service_id] = NetworkNode(service_id,"service",f"{name} ({item.port}/{item.transport})",
                "observed",0.95,f"{item.address}:{item.transport}:{item.port}",evidence,
                {"port":item.port,"transport":item.transport,"name":name,"category":category,"version":version})
        edge_id = stable_entity_id("provides",f"{host_id}:{service_id}")
        if edge_id not in edges:
            edges[edge_id] = NetworkEdge(edge_id,host_id,service_id,"provides_service","observed",0.95,evidence)
        if item.port in _RISKY_PORTS:
            code, description = _RISKY_PORTS[item.port]
            findings.append(_finding(code,"medium" if item.port == 2375 else "high",f"Potentially risky service: {name}",description,0.82,
                                     (host_id,service_id),evidence))
        if item.port in {6379,9200,27017,5432,3306,1433}:
            findings.append(_finding("exposed_data_or_management_service","medium",
                f"Review exposed {name} service","A database or management service is reachable; verify authentication, network ACLs and intended exposure.",
                0.72,(host_id,service_id),evidence))
    networks = sorted({ipaddress.ip_network(n,strict=False) for n in discovery.networks},key=lambda n:(n.version,int(n.network_address),n.prefixlen))
    overlaps=[]
    for i,left in enumerate(networks):
        for right in networks[i+1:]:
            if left.version == right.version and left.overlaps(right) and left != right:
                pair=(str(left),str(right)); overlaps.append(pair)
                evidence=(ObservationEvidence("CIDR analysis","network overlap",details={"left":pair[0],"right":pair[1]}),)
                findings.append(_finding("overlapping_subnets","medium","Overlapping network ranges",
                    f"{pair[0]} overlaps {pair[1]}; confirm whether this is intentional address-space design.",
                    0.98,(),evidence))
    for dependency in dependency_rows:
        source_id = stable_entity_id("service", f"{dependency.source_address}:{dependency.source_transport}:{dependency.source_port}")
        target_id = stable_entity_id("service", f"{dependency.target_address}:{dependency.target_transport}:{dependency.target_port}")
        if source_id not in nodes or target_id not in nodes:
            raise ValueError("dependency endpoints must exist in supplied service observations")
        evidence = dependency.evidence or (ObservationEvidence("service dependency analysis", "caller-supplied dependency correlation", details={"source": f"{dependency.source_address}:{dependency.source_port}", "target": f"{dependency.target_address}:{dependency.target_port}"}),)
        edge_id = stable_entity_id("depends", f"{source_id}:{target_id}")
        if edge_id not in edges:
            edges[edge_id] = NetworkEdge(edge_id, source_id, target_id, "depends_on_service", dependency.classification, dependency.confidence, evidence)
    # Conflicting service observations are retained and surfaced rather than silently resolved.
    seen={}
    for item in supplied:
        key=(item.address,item.port,item.transport)
        if key in seen and seen[key].banner != item.banner:
            evidence=service_evidence.get(key,())
            findings.append(_finding("conflicting_service_fingerprint","low","Conflicting service observations",
                f"Different banners were recorded for {item.address}:{item.port}/{item.transport}; service identity may have changed or been intermediated.",
                0.65,(stable_entity_id("host",item.address),),evidence))
        else: seen[key]=item
    # Infer co-residency only from explicit subnet membership. This is not a
    # claim that two hosts can directly communicate; cap pair generation.
    relationship_count = 0
    relationship_edges_truncated = False
    for network in networks:
        members = sorted(address for address in observations
            if ipaddress.ip_address(address).version == network.version and ipaddress.ip_address(address) in network)
        for index, left in enumerate(members):
            for right in members[index + 1:]:
                if relationship_count >= 4096:
                    relationship_edges_truncated = True
                    break
                left_id = host_id_for(left)
                right_id = host_id_for(right)
                edge_id = stable_entity_id("co-resident", f"{left_id}:{right_id}:{network}")
                evidence = (ObservationEvidence("CIDR membership analysis", "shared subnet inference", details={"network": str(network), "left": left, "right": right}),)
                if edge_id not in edges:
                    edges[edge_id] = NetworkEdge(edge_id, left_id, right_id, "shares_subnet", "inferred", 0.4, evidence)
                    relationship_count += 1
            if relationship_edges_truncated:
                break
        if relationship_edges_truncated:
            break
    # Link hosts to gateways only when their address is inside a locally observed subnet.
    for address, obs in observations.items():
        ip=ipaddress.ip_address(address)
        host_id=host_id_for(address)
        for network in networks:
            if ip.version==network.version and ip in network:
                for route in discovery.gateways:
                    if route.family == (socket.AF_INET if ip.version==4 else socket.AF_INET6):
                        gateway_id=stable_entity_id("gateway",route.gateway)
                        if gateway_id in nodes:
                            edge_id=stable_entity_id("gatewaypath",f"{host_id}:{gateway_id}")
                            if edge_id not in edges:
                                evidence=(ObservationEvidence("CIDR and route correlation","shared gateway inference",
                                    details={"subnet":str(network),"gateway":route.gateway}),)
                                edges[edge_id]=NetworkEdge(edge_id,host_id,gateway_id,"shares_default_gateway",
                                    "inferred",0.55,evidence)
                break
    graph=NetworkGraph(snapshot_id,tuple(nodes.values()),tuple(edges.values()),
        {**dict(base.metadata),"intelligence_version":"1.0.0","fingerprinted_devices":len(fingerprints),
         "service_observations":len(service_intel),"service_dependencies":len(dependency_rows),"inferred_peer_edges":relationship_count,
         "relationship_edges_truncated":relationship_edges_truncated,"finding_count":len(findings)})
    return IntelligenceReport(graph,tuple(service_intel),tuple(findings),fingerprints,tuple(overlaps))

def _finding(code,severity,title,description,confidence,entities,evidence):
    return IntelligenceFinding(stable_entity_id("finding",f"{code}:{'|'.join(entities)}:{title}"),
        code,severity,title,description,confidence,tuple(entities),tuple(evidence),"inferred")

__all__=["ServiceObservation","ServiceDependencyObservation","ServiceIntel","IntelligenceFinding","IntelligenceReport","analyze_network"]
