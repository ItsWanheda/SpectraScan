# Controlled discovery engine

This document describes the reusable discovery-engine primitives introduced for
SpectraScan 3.x. All active collection remains opt-in and requires an explicit
IP/CIDR scope. A profile never supplies or widens authorization scope.

## Scan profiles

`modules.topology.scan_engine` exposes three validated profiles:

- `quiet`: lower concurrency and request rate for fragile links and devices.
- `balanced`: default bounded operating profile.
- `fast`: higher resource ceilings for environments where the operator has
  verified that the network can tolerate the load.

Profiles constrain connect timeout, concurrency bounds, request rate, burst,
target count and overall deadline. They can be serialized with
`ScanProfile.to_dict()` and reconstructed with `ScanProfile.from_dict()`.
Custom profiles must pass the same validation.

## Adaptive scheduling and resource controls

`AdaptiveConcurrency` implements additive increase / multiplicative decrease
based on measured latency and failure ratio. `run_bounded()` processes a
bounded batch at a time instead of creating one asyncio task for every target.
It applies a token-bucket rate limiter and per-probe and whole-run deadlines.
The generic probe callback is intentionally injected: protocol-specific
fingerprinting and authorization checks remain in their owning collectors.

## Cancellation and resume

Pass a `CancellationToken` to `run_bounded()`. A cancellation or deadline
writes completed target IDs and mapping-shaped observations to a
`CheckpointStore` before propagating the stop condition. Resume by loading the
checkpoint and passing it back with the exact same scope and profile. Scope or
profile changes are rejected; a checkpoint cannot authorize new targets.

Checkpoint files are size-bounded, UTF-8 JSON, written atomically, and reject
symlink destinations. Store them in an access-controlled directory because
observations may contain internal asset information.

## Identity correlation

`correlate_identities()` compares stable identifiers (MAC, DHCP client ID,
machine ID, certificate fingerprint and agent ID). IP address and hostname
alone never produce a merge. Any conflicting stable identifier vetoes a match.
The returned pairwise match includes its evidence reasons and a confidence
score; callers should retain the source observations and avoid treating a
candidate match as an irreversible database merge.

## OS fingerprinting

`classify_os_fingerprint()` combines observed TTL, TCP window, TCP option
ordering and service banners. Shared or middlebox-modified network defaults
are treated as weak signals. A broad family is returned only when multiple
signals agree; otherwise the result is `unknown`. This is not a substitute
for an authenticated host agent or a definitive OS identification.

## Recurring snapshots

`RecurringSchedule` calculates due times and skips missed intervals rather
than launching a burst of catch-up jobs. `RecurringSnapshotCollector` invokes
an injected async collector and archives returned canonical graphs through
the existing immutable `SnapshotStore`. The process owner is responsible for
supervision, restart policy and securely persisting schedule configuration.

## Distributed collection security boundary

`AgentAuthenticator` supplies expiring registrations, exact CIDR-subset
authorization, HMAC-SHA256 message authentication, timestamp checks and
per-agent nonce replay rejection. Secrets must be generated with a
cryptographically secure random source, stored outside the repository, and
rotated. Never reuse an agent secret across installations.

This is the security/protocol foundation, **not a deployed remote-agent
transport or management service**. A production distributed deployment still
needs a mutually authenticated transport, agent lifecycle/health management,
durable task leasing, result schema validation, bounded message sizes, key
provisioning/rotation and integration tests across real agent processes.
Do not expose an agent listener to untrusted networks.

## Current integration boundary

These APIs are independently testable engine primitives. The `topology discover` CLI now exposes `--profile quiet|balanced|fast`
and global `--rate`, `--concurrency`, `--min-concurrency` and `--max-targets`
overrides. The
selected profile supplies default ports, connection timeout, adaptive
concurrency bounds, rate and total deadline; explicit CLI values override
those defaults. Host discovery now executes bounded batches and adjusts
concurrency from observed per-host latency. The checkpoint/resume runner
remains a separate provider-driven API and is not yet the execution backend
for this discovery command. The agent authentication layer is not a deployed
remote transport. Likewise, OS fingerprint hints do not silently claim that
an unprobed service or operating system has been confirmed.

Example, restricted to an explicitly authorized test subnet:

```powershell
py -m uv run python -m modules.topology.cli discover `
  --authorization .\\reports\\approved-scope.json `
  --scope 192.0.2.0/24 `
  --profile quiet `
  --rate 20 `
  --workbench .\\reports\\discovery.html `
  --output .\\reports\\topology.json
```
