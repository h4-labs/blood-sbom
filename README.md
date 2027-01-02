# blood-sbom

**Generate SBOM/CBOM/OpenVEX documents, audit capability & FFI privilege escalation, and inspect native binaries in [Blood](https://github.com/anomalyco/blood) workspaces.**

Zero dependencies, pure Blood `0.0.30` — scored **`94/100 (A)`** by `blood-scanner` (`gate: clear`).

**[Open Browser Studio](https://h4-labs.github.io/blood-sbom/)** · **[Releases](https://github.com/h4-labs/blood-sbom/releases/latest)**

![blood-sbom browser studio auditing synthetic package.blood capabilities offline](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/blood-sbom/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/blood-sbom

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../blood-sbom)
```

## Quick Start

```bash
blood-sbom scan . --format text
blood-sbom scan . --format cyclonedx > sbom.cdx.json
blood-sbom diff base.json head.json --format svg > delta.svg
blood-sbom fix-caps .                         # suggest least-privilege package caps
blood-sbom mcp                                # 9-tool read-only stdio MCP server
```

## What It Does

- **Manifest & Lockfile Auditing:** parses `workspace.blood`, `package.blood`, `package.lock`, and `thorn.lock` for capability drift, `Ffi.links`/`Ffi.archives`, `Link.exports` (`0.0.30`), and `allow_ffi` forwarding.
- **Reachability & Least Privilege:** cross-file call-graph reachability from `pub`/`@export` entrypoints (`BSBOM-REACH-001`) plus automated `fix-caps` recommendations.
- **Crypto & Binary Inspection:** detects unaudited TLS/crypto backends (`tls.awslc`, `crypto.awslc`, Argon2, removed `0.0.27` OpenSSL remnants), inspects TAR/TAR.GZ/TAR.ZST/ZIP/`ar` archives (with PAX hardening), and checks ELF64 / Mach-O 64 / PE32+ mitigations (`BSBOM-BIN-004..013`).
- **Exports:** CycloneDX 1.5–1.7, SPDX 3.0.1, OpenVEX, SARIF 2.1.0, JUnit XML, capability-graph SVG, `in-toto` Statement v1, and offline browser studio.
- **Isolated Core:** `core/` and `wasm/` declare `caps: []` and `deps: []`, enforced by the Blood compiler.

## Limitations

- Focuses on Blood workspaces, archives, and native binaries; does not replace ecosystem-wide CVE feeds for npm/PyPI/Maven.
- Prebuilt release archives target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used for integrity checks only.

## License

Apache-2.0
