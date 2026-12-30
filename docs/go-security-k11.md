# K11 — Go Security

## Security boundary and status

K11 hardens the Go engine's file, JSON, protocol-parser, subprocess-output and runtime boundaries. It does not expand authorization authority: Python remains the policy owner, the Go CLI still requires the operator-provided authorization record and explicit scopes, and the K10 bridge still resolves and pins hostnames before Go receives numeric targets.

The report schema remains `spectrascan-discovery/1.0`. The Go engine remains an optional bounded collector, not an application authority or an authorization issuer.

## Implemented controls

### Bounded, ambiguity-resistant input

- `internal/secureio.ReadRegularFile` centralizes bounded regular-file reads for authorization records, service policy, OUI data, discovery reports and vulnerability feeds.
- Input paths are rejected when they refer to symlinks or non-regular files. File identity is checked across the initial path metadata, opened descriptor and post-open path metadata, and bytes are read through a strict size limit.
- `secureio.ValidateJSON` rejects invalid UTF-8, duplicate object keys (including escaped-equivalent keys and nested objects), nesting deeper than 128 levels, malformed JSON and trailing JSON values.
- Authorization and service-policy JSON keep their strict unknown-field checks. Analysis report and feed decoders also run the ambiguity validator before typed decoding.
- OUI CSV processing is size- and record-bounded. OUI prefixes must be exactly six hexadecimal digits with conventional separators; unrelated text is not stripped into an apparently valid hardware-vendor key.

### Network protocol parsing

- Service banner lines are read with a fixed 1 KiB maximum. Header lines are limited to 2 KiB, 64 lines, and a 16 KiB aggregate header budget.
- HTTP banners are confirmed only for recognized HTTP version tokens and a three-digit 100–599 response status. SSH, SMTP/FTP, POP3 and IMAP banners use explicit protocol prefixes rather than loose substring matches.
- Invalid contexts, ports and probe timeouts are rejected at the direct system-prober/service-identification boundaries, not only through the normal scanner configuration path.
- TLS evidence collection intentionally permits a handshake with an untrusted endpoint so the scanner can inspect its presented certificate. The leaf certificate is then separately verified against system roots and the target IP; a completed handshake is not treated as a trusted chain.

### Process and concurrency behavior

- The shared process-output buffer is mutex-protected because `exec.Cmd` may copy stdout and stderr concurrently. Captured data remains capped.
- Ping and ARP commands continue to use argument vectors without a shell. Target addresses are parsed as IP literals; ARP interface names are validated before being passed as arguments.
- The token-bucket wait path re-checks cancellation after consuming a token so an already-cancelled scan does not start another probe when both select cases are ready.
- Existing target, worker, queue, rate, burst, timeout and port ceilings remain unchanged.

### Credential and secret posture

The Go engine's current environment-backed configuration contains operational limits, shutdown timeout and log level only; it has no password, API-key, session-token or credential fields. The `--check-config` command serializes only that configuration struct. Authorization records are approval/audit metadata, not a credential transport, and file-read/decode errors do not print raw input contents.

There is no Go-native secret store or global structured-log redaction layer. Do not place credentials in authorization ticket/purpose metadata or attach secrets to arbitrary log attributes. Any future credential-bearing integration must use the host application's established secret provider and must define explicit redaction before it is introduced.

### Dependency posture

The Go module currently declares no third-party module dependencies. CI now verifies module integrity with `go mod verify`, prints the resolved module graph with `go list -m all`, and runs unit tests, `go vet`, and the Linux race detector. This is an inventory/verification gate, not a claim that vulnerability scanning of the Go toolchain or host OS has been performed.

## Tests added

- Duplicate JSON keys at top level, nested levels and escaped-equivalent names.
- Invalid UTF-8, trailing JSON values, malformed trailing content, excessive nesting, symlink/non-regular/oversized file handling.
- Authorization duplicate-key rejection and service-policy duplicate-key rejection.
- OUI prefix normalization rejects arbitrary text and truncated/extended assignments.
- Oversized banners, malformed HTTP status lines, aggregate header budget and malformed HTTP service non-confirmation.
- Invalid direct probe inputs and concurrent writes to the bounded process-output buffer (exercised by the race-enabled test job).

## Deliberate limitations

- Authorization records remain operator-supplied JSON; K11 does not add cryptographic signatures or establish the identity of the person who created an authorization file.
- Portable path identity checks narrow local path-swap races but are not an OS-specific descriptor-anchored, no-follow open primitive. The input directory and authorization file must remain under trusted local control.
- The Go engine still accepts only explicit approved IP/CIDR targets, and it retains the 4,096-target and eight-TCP-port ceilings.
- No third-party Go module is currently required; this does not remove the need to review future dependency additions and Go toolchain updates.
- Python continues to own authorization policy, domain models, intelligence correlation, application persistence/history, reporting and workbench/event integration.
