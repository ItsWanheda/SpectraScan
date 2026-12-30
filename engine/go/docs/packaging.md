# SpectraScan Go Engine Packaging (K12)

## Supported release targets

The release pipeline cross-compiles the Go engine with CGO disabled for:

| Operating system | Architectures | Archive |
|---|---|---|
| Linux | amd64, arm64 | .tar.gz |
| Windows | amd64, arm64 | .zip |
| macOS (Darwin) | amd64, arm64 | .tar.gz |

This is the build/package support matrix, not a claim that every runtime discovery method behaves identically across operating systems. Active ARP support remains platform- and utility-dependent. Linux and Windows are the required CI release gates.

## Reproducible build contract

Release builds use the pinned Go toolchain 1.27.5, CGO_ENABLED=0, trimpath, buildvcs=false, module-readonly mode, and linker-injected SemVer and full Git commit metadata. No wall-clock timestamp is embedded in the executable.

Each target is built twice from the same source, toolchain and flags. CI compares the executable bytes before packaging. The archive writer uses sorted entries, fixed timestamps, normalized ownership and permissions, stable JSON metadata, and SHA-256 sidecars.

Reproducibility means byte-identical output for the same source revision, Go toolchain, target and build environment. It does not promise identical binaries across different Go toolchain versions.

## Package contents

Every archive contains:

- The engine executable (spectrascan-engine or spectrascan-engine.exe).
- README.md and the repository MIT LICENSE.
- VERSION.
- BUILD-METADATA.json containing the schema, version, full commit, toolchain and target.
- A platform-specific installer (install.sh or install.ps1).

The installer copies the executable into a user-writable bin directory by default. It does not require administrator/root privileges and does not modify PATH automatically.

### Linux and macOS

Extract the target archive, then run:

~~~sh
./install.sh
~~~

The default destination is $HOME/.local/bin. An alternate absolute prefix can be supplied:

~~~sh
./install.sh /opt/spectrascan
~~~

Ensure the resulting bin directory is on PATH. The executable can also be used directly without installing.

### Windows

Extract the matching Windows ZIP and run from PowerShell:

~~~powershell
.\install.ps1
~~~

The default destination is $HOME\bin. An alternate destination can be supplied:

~~~powershell
.\install.ps1 -Destination 'D:\Tools\SpectraScan'
~~~

Add that directory to the user PATH separately if desired. No service, scheduled task, firewall rule or background agent is installed.

## Local package build

From the repository root, after building the desired target:

~~~sh
cd engine/go
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=readonly \
  -ldflags="-s -w -buildid= -X github.com/itswanheda/spectrascan/engine/go/internal/buildinfo.Version=3.0.0 -X github.com/itswanheda/spectrascan/engine/go/internal/buildinfo.Commit=0123456789abcdef0123456789abcdef01234567" \
  -o dist/spectrascan-engine ./cmd/spectrascan-engine
python tools/package.py --binary dist/spectrascan-engine --version 3.0.0 \
  --commit 0123456789abcdef0123456789abcdef01234567 --os linux --arch amd64 \
  --go-version go1.27.5 --output-dir dist/packages
~~~

For a tagged project release, the workflow derives the engine package version from repository tag vX.Y.Z. Feature-branch builds use 0.1.0-dev and still embed the full commit SHA. The Go engine's source fallback remains 0.1.0-dev; a tagged build does not change the module's source default.

## Checksums and release publication

Each archive has a neighboring <archive>.sha256 file in standard sha256sum format. A tagged build aggregates the six target package hashes into SHA256SUMS and publishes archives, sidecars and the aggregate manifest as GitHub release assets.

Verify an individual file with:

~~~sh
sha256sum -c spectrascan-engine_3.0.0_linux_amd64.tar.gz.sha256
~~~

On Windows, use Get-FileHash -Algorithm SHA256 and compare the result with the sidecar.

K12 produces checksums but does not claim artifact signing or provenance attestations. Those remain separate release-hardening work for the final release phase.
