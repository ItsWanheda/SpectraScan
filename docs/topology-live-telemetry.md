# Live topology, legacy evidence and traffic telemetry

## Live discovery and 3D workbench

Run discovery only against networks for which you have explicit authorization:

```powershell
py -m uv run python SpectraScan.py topology discover `
  --scope 192.168.1.0/24 `
  --ports 22,80,443,445,3389,8080,8443 `
  --workbench .\reports\live-topology.html `
  --output .\reports\topology.json `
  --overwrite
```

The command creates the HTML workbench before scanning starts. Open that file
while discovery is running. It subscribes to the loopback SSE endpoint and
receives progress and canonical host-entity events. The final JSON snapshot and
HTML workbench are refreshed after discovery completes. The event hub keeps a
bounded replay window so a browser opened shortly after scanning begins can
catch up. The SSE server binds to loopback by default.

For a non-loopback bind, supply a high-entropy token with
`--events-token`. Prefer a same-origin reverse proxy for remote browser
access; the generated viewer intentionally accepts cross-origin connections
only from its own origin or a local file page connecting to a loopback server.

## Legacy report ingestion

The 3D command imports host, service, port, MAC/interface and explicit
communication records from supplied legacy JSON reports into the canonical
topology graph. Original report records and source names are preserved as
evidence; duplicate entities are merged by stable identity and evidence is
appended rather than overwritten.

```powershell
py -m uv run python SpectraScan.py topology 3d `
  --topology .\reports\topology.json `
  --reports .\reports\ping-sweep.json `
  --reports .\reports\arp-scan.json `
  --reports .\reports\service-scan.json `
  --output .\reports\spectrascan-3d.html `
  --overwrite
```

Supported legacy fields include `hosts`, `results`, `devices`,
`services`, `open_ports`, `ports`, `relationships` and `connections`.
Records without a valid IP endpoint or valid port are ignored rather than
invented as topology entities. Imported observations are labeled as observed
because they are present in the report; their report provenance remains
visible so users can assess the quality and age of that evidence.

## Traffic metadata capture

Traffic capture is separate from active discovery and must be explicitly
started with a capture interface and one or more CIDR scopes:

```powershell
py -m uv run python SpectraScan.py topology capture `
  --interface "Ethernet" `
  --scope 192.168.1.0/24 `
  --duration 30 `
  --max-packets 100000 `
  --output .\reports\traffic.json
```

On Windows, packet capture requires a supported capture driver such as Npcap
and appropriate privileges. On Linux, capture commonly requires elevated
packet-capture capability. Captures are time- and packet-bounded. The collector
aggregates source/destination/protocol/port/packet/byte/timestamp metadata and
does not store packet payloads. The resulting flow report can be added to the
3D workbench with `--reports .\reports\traffic.json`.

## Device classification

Classification combines available hostname, vendor, service, banner and
protocol signals. It is conservative: weak or conflicting evidence stays
unknown. Supply an optional trusted OUI JSON mapping with
`--oui-database .\\data\\oui-vendors.json`; keys may be six hexadecimal digits
or colon-separated prefixes, and values are vendor names. SpectraScan does not
treat an incomplete hard-coded OUI list as authoritative. Classification
reasons and confidence are stored with inferred device entities.

## Historical scene markers

Removed entities supplied as full historical records are drawn as red dashed
ghost markers. If the comparison contains prior 3D coordinates, those
coordinates are used; otherwise the viewer uses a deterministic fallback
position. String-only removed IDs are still rendered and listed in History.
“Not observed” is not treated as proof of deletion, shutdown or compromise.

## Browser validation

`tests/test_topology_viewer_browser.py` runs Chromium at 360×800, 390×844,
768×1024, 1024×768 and 1440×900. It checks canvas dimensions, layout switching,
signal toggling, mobile inventory opening, asset selection and inspector
behavior. The dedicated GitHub Actions workflow installs Chromium and runs
these interaction checks independently of the Python-only test matrix.

## Current limitations

- Active TCP discovery reports positive reachability only; filtered or silent
  targets remain unknown, not offline.
- MAC addresses are not reliably available across routed networks. Device
  classification can use MAC vendor evidence only when the source report
  contains a MAC/vendor or a trusted OUI mapping is supplied.
- Flow capture is metadata-only and bounded; it is not deep packet inspection,
  TLS decryption, protocol payload analysis or a full-time packet sensor.
- Historical ghost placement is exact only when the comparison supplies prior
  coordinates. Fallback placement is visual context, not recovered topology.


## Live traffic workbench

The capture command can publish aggregated flow updates to an authenticated, loopback-first SSE stream while capture is running. Open a workbench generated from a canonical topology so both endpoints can be resolved to visible assets:

```bash
python -m modules.topology.cli capture \
  --interface "Ethernet" \
  --scope 192.168.1.0/24 \
  --duration 30 \
  --max-packets 100000 \
  --topology reports/topology.json \
  --workbench reports/live-traffic.html \
  --output reports/traffic.json
```

Open `reports/live-traffic.html` while the capture command is running. The workbench receives `traffic` events and updates directional flow overlays, byte/packet totals, protocol distribution, and the traffic inventory without reloading. Each event contains metadata only: source/destination, protocol, ports, counters, and timestamps. Packet payloads are never collected or streamed.

The stream binds to `127.0.0.1:8766` by default. A non-loopback bind requires a bearer token of at least 24 characters. Keep the stream on loopback unless remote viewing is explicitly required and protected. The browser connection is same-origin or local-file-to-loopback only.

Without `--topology`, a workbench can still display incoming counters but cannot map flow endpoints onto known network entities. The exported JSON report remains the final aggregated capture result. The viewer labels this as live capture while connected and captured-flow playback when opened later from a static report.\n\nWhen both endpoints match assets in the loaded topology and Signals are enabled, the WebGL layer visualizes the aggregated flow with protocol-colored packet markers, short light trails and endpoint pulses. The effect is deliberately bounded to the strongest 64 mapped flow records (up to 128 markers) to keep frame cost predictable. It is a visual representation of flow metadata and counters, not a reconstruction of raw packets or payloads. The 2D overlay continues to show flow direction and remains the fallback when WebGL is unavailable.
