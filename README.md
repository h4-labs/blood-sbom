# blood-sbom

Supply-chain SBOM, OpenVEX, AST least-privilege auditor, archive & binary hardening inspector, declarative policy engine, and read-only stdio MCP server for the [Blood](https://github.com/anomalyco/blood) ecosystem — written in pure Blood (`0.0.27`).

- **Zero external Blood dependencies:** `core/` declares `deps: []`, `caps: []`, and `test_caps: []`.
- **Compiler-enforced minimal CLI & MCP server:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`). Zero `.Net`, zero `.Process`, zero `allow_ffi`. Proven by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Freestanding zero-import WebAssembly workbench:** `wasm/` compiles bit-for-bit reproducibly to `blood-sbom.wasm` (**0 host imports**, `774,343 B` raw / `279,461 B` gzip `-9`), powering the 7-tab offline workbench at [h4-labs.github.io/blood-sbom](https://h4-labs.github.io/blood-sbom/) (`web/index.html`, strict CSP, zero external requests).
- **Reusable GitHub Action & SHA-pinned CI:** drop-in `action.yml` supporting declarative `--policy` JSON and `--today` expiry enforcement, pinned to immutable 40-hex commit SHAs.
- **Day-0 Blood `0.0.27` alignment:** recognizes explicit `tls.Unaudited`, `tls.Disabled`, `tls.openssl`, and `crypto.openssl` capability selections, plus Unix `ar` (`.a`) symbol tables for `Ffi.archives`.

> **Note:** Blood `0.0.27` is pre-alpha and its `std.crypto` has not been independently audited. Integrity digests emitted by `blood-sbom` are for provenance and change detection, not cryptographic compliance certification.

## Measured footprint (Linux x86-64, Blood `0.0.27`)

| Metric | Value |
| --- | --- |
| Codebase size | `8,457` LOC pure Blood (`core/`, `cli/`, `wasm/`) + `1,264` LOC web/scripts/tests |
| Release binary (`blood-sbom`) | `1,191,752 B` (`1.14 MiB`), `libc.so.6` only, `PIE=true`, `NX=true`, `ASLR=true`, `RWX=false`, `min_glibc=2.34` |
| WebAssembly (`blood-sbom.wasm`) | `774,343 B` raw / `279,461 B` gzip `-9`, **0 host imports**, reproducible SHA-256 `db8521bc51b61c3e8970fe3cd7e6133a2d43de2993912f580a38710346d85ada` |
| Scan latency (`tests/fixtures` -> CycloneDX 1.6) | `1.13 ms` average across 20 runs (`22.5 ms` total) |
| Lint (`blood lint`) | **`0` errors, `0` warnings** (`2` style advice) |
| Unit & seeded property tests | `28/28` pass (`blood test`) + `4/4` × 100 seeds (`blood test --seeds 100`) |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |
| MCP stdio test suite | `12/12` checks pass (all 6 read-only tools, 31 rules, error codes) |
| Node.js `wasm32` runtime tests | `6/6` pass (incl. `.blood` AST, `.tar.gz`, self-scan, SARIF 31 rules) |

## What it does

- **Manifest, lockfile & drift verification (`BSBOM-DRIFT-001..004`):** parses `workspace.blood`, `package.blood`, `package.lock`, and `thorn.lock` (JSON v1). Detects conflicting duplicate lock entries, missing external deps, lockfile caps exceeding manifest `Dep.caps`, and malformed digests.
- **Function-level AST & least-privilege audit (`BSBOM-CAP-002`):** extracts `fn`/`pub fn` signatures (`needs`, `fails`, `@export`, `@c_fn`), `extern service` C symbols, and Blood `0.0.27` TLS/crypto backends (`tls.Unaudited`, `tls.Disabled`, `tls.openssl`, `crypto.openssl`). Compares declared `caps` against observed non-test source usage.
- **Transitive capability & risk graph:** bidirectional fixed-point propagation over `std.SecureMap` (SipHash-1-3, HashDoS-hardened), cycle detection, omitted `caps` ceilings, mutable branch pins, `allow_ffi` grants, and reachability to pre-alpha unaudited Blood crypto/TLS. When `tls.Disabled` is explicitly wired in non-test source, `BSBOM-TLS-002` severity is accurately annotated and downgraded to `info`.
- **Source escape-hatch scan:** strips `//` comments, `"..."` strings, and multi-line `"""` block strings before matching `std.Unsafe`, `std.os.Libc`, `extern service` / `@c_fn` / `@export`, `std.crypto`, `std.hash.Blake3`, Blood TLS, and unseeded `std.Map` (separating test files).
- **Archive inspection (`BSBOM-ARCH-001`, pure Blood `caps: []`):** inspects **TAR** (USTAR/PAX/GNU), **TAR.GZ/TGZ**, **TAR.ZST/TZST**, **ZIP** (STORE + DEFLATE), and **Unix `ar` (`.a`)** static libraries (including GNU `/` symbol indexes and nested binaries), enforcing `MAX_DECOMP_RATIO=25`, `MAX_ARCHIVE_UNCOMPRESSED=64 MiB`, `MAX_ARCHIVE_ENTRIES=2048`, and path-traversal/link rejection.
- **Binary hardening & native symbol risk classification (`BSBOM-SYM-001`):**
  - **ELF64:** `DT_NEEDED`, `DT_SONAME`, `PT_INTERP`, `DT_RPATH`/`DT_RUNPATH`, RWX `PT_LOAD`, `PT_GNU_STACK` NX, `ET_DYN` PIE, `GLIBC_*`, `.note.gnu.property` (`x86-64-v2/v3/v4`), plus `.dynsym`/`.symtab` undefined imports & global exports.
  - **Mach-O 64:** `MH_PIE`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`, and `LC_SYMTAB` symbols.
  - **PE32 / PE32+:** architecture, RWX sections, `DYNAMIC_BASE` (ASLR), `NX_COMPAT` (DEP), Export Directory, Import Directory DLLs + IAT/ILT function names, Authenticode directory presence.
  - **WebAssembly v1:** exact Import section `(module, field)` list & count, Export names, linear memory max pages.
  - Classifies native symbols into `process_exec`, `dynamic_load`, `memory_exec`, `network_raw`, `crypto_native`, and `anti_debug` (normalizing Mach-O leading `_` and ELF `@GLIBC_*`).
- **Declarative OrgPolicy engine (`--policy`, `--today`):** JSON policy supporting `allowed_caps`, `denied_packages`, `require_pinned_sha`, `require_toolchain_min`, `deny_rwx`, `deny_non_pie`, `deny_unsigned`, `deny_unaudited_tls`, `deny_unaudited_crypto`, `deny_ffi`, `deny_wasm_imports`, `deny_native_risks`, and date-bounded `allow_exceptions` (fail-closed when `--today` is omitted).
- **Advisory & OpenVEX v0.2.0 correlation:** supports both HOL `blood-advisories.json` and native OSV v1.6 JSON (single object, array, or `{"vulns":[...]}` batch envelope).
- **Cross-SBOM Diff (`diff`):** compares either `blood-sbom-snapshot/v1` JSON **or CycloneDX 1.5/1.6/1.7 JSON** for added/removed deps, version/commit changes, capability widening/narrowing, new FFI, new unaudited exposure, new binary imports, and new high/critical findings.
- **31 documented rules (`rules` / `explain <RULE_ID>`):** full rationale and remediation emitted dynamically in SARIF 2.1.0, CLI, and MCP.
- **Read-only MCP server (`blood-sbom mcp`):** newline-delimited JSON-RPC 2.0 over stdio exposing 6 tools: `sbom_scan`, `sbom_inspect_binary`, `sbom_least_privilege`, `sbom_check_advisories`, `sbom_diff`, and `sbom_explain_rule`.
- **Standard deterministic outputs:** CycloneDX 1.6 (`cdx`), SPDX 3.0.1 JSON-LD (`spdx`), OpenVEX v0.2.0 (`vex`), SARIF 2.1.0 (`sarif`), snapshot JSON (`json`), Markdown (`md`), Mermaid (`mermaid`), Graphviz DOT (`dot`).

## Observed results (verified `2026-12-30`)

| Target | Key measured output |
| --- | --- |
| `blood 0.0.27` compiler (`51.9 MB` ELF64) | `x86_64`, `PIE=true`, `NX=true`, `RWX=false`, `min_glibc=2.27`, `isa=x86-64-v3`, `imports=4`, risks: `mmap`, `mprotect`, `dlopen`, `dlsym`, `execve`, `connect`, `socket` |
| `blood-sbom` self-binary (`1.19 MB` ELF64) | `x86_64`, `PIE=true`, `NX=true`, `RWX=false`, `min_glibc=2.34`, `imports=["libc.so.6"]`, risks: `mmap`, `mprotect`, `dlsym` |
| `blood-sbom/core` AST self-audit | `138 fn` (`85 pub`), `effective=none`, `observed=none`, `extern=0` (5 findings = `std.crypto` digest calls in `sha256_util.blood`) |
| `blood-sbom/cli` AST self-audit | `31 fn` (`8 pub`), `effective=Env,Fs,Stdio`, `observed=Env,Fs,Stdio`, `extern=0`, `0` findings |
| `/bin/ls` ELF64 | `x86_64`, `PIE=true`, `NX=true`, `min_glibc=2.38`, `risks=[]` |
| System `libmono-2.0.a` Unix `ar` | `321` members, `4,096` indexed symbols (bounded), `64` nested binaries (bounded) |

## GitHub Action

```yaml
- uses: h4-labs/blood-sbom@v0.4.0
  with:
    path: .
    format: cdx
    output: blood-sbom.cdx.json
    policy: .blood-sbom-policy.json
    today: "2026-12-30"
    deny-unaudited-tls: "true"
    fail-on: high
```

Downloads the matching `v0.4.0` release archive (`linux-x86_64`, `linux-arm64`), verifies SHA-256 against `SHA256SUMS.txt` fail-closed, writes a Markdown step summary, and gates CI on policy violations.

## Quickstart

Requires Blood `0.0.27` and Clang 16+ (plus `lld`/`wasm-ld` for WebAssembly):

```sh
blood check
blood lint
blood test
blood test --seeds 100
blood build main --release -o blood-sbom

# Generate CycloneDX 1.6 / SPDX 3.0.1 / SARIF 2.1.0 / OpenVEX v0.2.0
./blood-sbom scan . --format cdx --pretty -o sbom.cdx.json
./blood-sbom scan . --format spdx -o sbom.spdx.json
./blood-sbom scan . --format sarif -o results.sarif
./blood-sbom vex . --advisories tests/fixtures/sample_osv.json --pretty -o report.vex.json

# Inspect binaries & archives (ELF64, Mach-O 64, PE32/PE32+, WASM32, .tar, .tar.gz, .tar.zst, .zip, .a)
./blood-sbom bin blood-sbom --pretty
./blood-sbom archive path/to/libfoo.a --pretty
./blood-sbom gate web/blood-sbom.wasm --deny-wasm-imports

# Enforce declarative OrgPolicy JSON with date-bounded exceptions
./blood-sbom gate . --policy org-policy.json --today 2026-12-30

# Diff two snapshots OR two CycloneDX 1.5/1.6/1.7 SBOMs
./blood-sbom diff base.cdx.json head.cdx.json --max-new-caps 0 --deny-ffi --deny-unaudited-tls

# List or explain all 31 rules
./blood-sbom rules
./blood-sbom explain BSBOM-DRIFT-001

# Run read-only stdio MCP server (6 tools)
./blood-sbom mcp
```

## Build & verify zero-import WebAssembly

```sh
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-sbom.wasm)
python3 scripts/verify_schemas.py . tests/fixtures/sample_advisories.json
python3 scripts/verify_schemas.py tests/fixtures tests/fixtures/sample_osv.json
python3 scripts/test_mcp_stdio.py ./blood-sbom
node scripts/test_wasm_node.mjs
bash tests/run_leak_controls.sh
```

## Exit codes

- `0`: success / policy gate passed
- `1`: I/O or input parse error
- `2`: CLI usage error
- `3`: policy gate failed (`--policy`, `--fail-on`, `--deny-unaudited-tls`, `--deny-unaudited-crypto`, `--deny-ffi`, `--deny-wasm-imports`, `--max-new-caps`)

## License

Apache-2.0
