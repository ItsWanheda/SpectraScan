# network discovery — Advanced network discovery

network discovery adds deterministic discovery primitives on top of the topology data model topology contract. It does not change the 2.6.0 report schema or silently expand scan scope.

## Capabilities

- IPv4 and IPv6 address normalization and DNS A/AAAA resolution.
- Interface enumeration through optional psutil, then Scapy (already a project dependency), with a standard-library name-only fallback.
- Interface metadata, MAC addresses, address families, prefix lengths and derived subnets where the provider exposes them.
- Linux IPv4 and IPv6 default-gateway parsing from /proc route tables, with Scapy routing-table fallback for supported Windows, macOS and BSD systems. Missing or malformed route data is reported as unavailable, never guessed.
- Conservative, explainable device classification. Unknown is the default.
- Evidence and confidence carried into the canonical graph; heuristic classifications are represented as inferred relationships.
- Explicit CIDR/IP scope validation with a hard address-count limit.

## Safety and scope

normalize_scope() requires explicit targets and rejects scopes larger than its configured limit (4096 by default). It never discovers adjacent networks or widens a target. discover_local() only reads local interface and routing metadata; it does not send packets. discover_hosts() performs bounded asynchronous TCP-connect discovery over the explicit scope and selected ports. It limits concurrency, per-connection timeouts, a global scan deadline and the aggregate probe budget. A successful connection is positive reachability evidence; failed connections remain unknown, not proof that a host is offline. merge_discovery_results() combines local and active results, and build_topology() correlates responsive hosts with known CIDR subnets using explicitly inferred membership edges.

## API sketch

    import asyncio
    from modules.topology.discovery import (
        discover_local, discover_hosts, merge_discovery_results, build_topology,
    )

    async def main():
        facts = discover_local()
        hosts = await discover_hosts(["192.0.2.0/28"], ports=(22, 80, 443))
        combined = merge_discovery_results(facts, hosts)
        graph = build_topology(combined, snapshot_id="authorized-assessment-01")
        print(graph.to_json())

    asyncio.run(main())

For deterministic tests and platform adapters, inject an interface provider into collect_interfaces() and a route-file reader into collect_gateways(). The parsers parse_linux_ipv4_routes() and parse_linux_ipv6_routes() accept fixture text and do not read the host filesystem.

## Known platform boundary

Linux uses /proc route tables first; Scapy routing-table data is the cross-platform fallback. Missing route data is never guessed. Interface enumeration degrades gracefully when optional metadata providers are absent. The discovery model is platform-neutral so additional providers can be added without changing graph consumers.

## Regression coverage

tests/test_topology_discovery.py covers IPv4/IPv6 addressing, independent Linux route fixtures, scope bounds, A/AAAA resolution, interface provider normalization, conservative hostname/vendor and service-port classification, active IPv4/IPv6 TCP discovery against a loopback fixture, probe-budget validation, result merging, host-to-subnet correlation and evidence-backed topology conversion.
