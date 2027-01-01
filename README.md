# blood-sbom

Supply-chain SBOM, CBOM, OpenVEX, cross-file call-graph reachability, per-package AST least-privilege auditor, archive & binary hardening inspector, declarative policy engine, SARIF baseline gating, and read-only stdio MCP server for the [Blood](https://github.com/anomalyco/blood) ecosystem — written in pure Blood (`0.0.29`).

- **Zero external Blood dependencies:** `core/` declares `deps: []`, `caps: []`, and `test_caps: []`.
- **Compiler-enforced minimal CLI & MCP server:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`). Zero `.Net`, zero `.Process`, zero `allow_ffi`. Proven by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Freestanding zero-import WebAssembly workbench:** `wasm/` compiles bit-for-bit reproducibly to `blood-sbom.wasm` (**0 host imports**, `990,938 B` local raw), powering the 8-tab offline workbench at [h4-labs.github.io/blood-sbom](https://h4-labs.github.io/blood-sbom/) (`web/index.html`, strict CSP, zero external requests, `HTML Dossier` export).
- **Reusable GitHub Action & SHA-pinned CI:** drop-in `action.yml` supporting `--policy`, `--baseline`, and `--today` expiry enforcement, pinned to immutable 40-hex commit SHAs.
- **Day-0 Blood `0.0.29`, `0.0.28`, & `0.0.27` alignment:** parses Blood `0.0.29` `Ffi.links` (`Link { target, c_sources, libs, frameworks }`) and structured `Archive { target, sha256 }` entries (incl. canonical musl triples), flags `crypto.awslc` `Dep`/`Grant` entries missing `caps: [.Random]` (`BSBOM-CRYPTO-005`, #13352), flags workspace root `Grant` chains forwarding `allow_ffi: true` through unauthorized parents (`BSBOM-FFI-007`, #13542), classifies Blood `0.0.29` `crypto.Crypto` RSA / P-256 / P-384 ECDSA operations and `s3.sigv4` dependencies in CycloneDX 1.6 CBOM (`primitive: "signature"`, `blood:audited: "false"`), detects Blood `0.0.28` `tls.awslc` / `crypto.awslc` and `anomaly_awslc_*` / `anomaly_argon2_*` native symbols, flags removed `0.0.27` `tls.openssl` / `crypto.openssl` (`BSBOM-CRYPTO-003`), recognizes `tls.Unaudited` / `tls.Disabled`, and flags root `Grant` entries missing `source:` (`BSBOM-GRANT-001`).

> **Note:** Blood `0.0.29` is pre-alpha and its `std.crypto` / `crypto.Crypto` (incl. RSA, P-256, P-384) have not been independently audited. Integrity digests emitted by `blood-sbom` are for provenance and change detection, not cryptographic compliance certification.

## Measured footprint (Linux x86-64, Blood `0.0.29`)

| Metric | Value |
| --- | --- |
| Release binary (`blood-sbom`) | `1,342,552 B` (`1.28 MiB`), `libc.so.6` only, `PIE=true`, `NX=true`, `ASLR=true`, `RWX=false`, `min_glibc=2.34` |
| WebAssembly (`blood-sbom.wasm`) | `1,026,964 B` local raw, **0 host imports**, reproducible SHA-256 `2edd4cb44472a5687edd17cb128a79a92ab4c968b4f3f5717f96bbbb772428a2` |
| Lint (`blood lint`) | **`0` errors, `0` warnings** |
| Unit & seeded property tests | `47/47` pass (`blood test`, incl. Blood `0.0.29` `Ffi.links` / musl `Archive`, `BSBOM-CRYPTO-005`, `BSBOM-FFI-007`, RSA/P-256/P-384 CBOM, `s3.sigv4`, zero-script SVG HTML dossier XSS tests) + `4/4` × 20 seeds (`blood test --seeds 20`) |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |
| MCP stdio test suite | `16/16` checks pass (all **9** read-only tools, **47** rules, `html`, `tags`, `exclude`, reachability, fix-caps, CDX/SPDX diff, errors) |
| Node.js `wasm32` runtime tests | `7/7` pass (`0` imports, `.blood` AST, `.tar.gz`, self-scan, SARIF **47** rules, HTML dossier XSS escape) |
| Real-world `.tar.zst` (Python 3.14 PEP 784) | `PASS` (pure-Blood `std.compress.zstd.decompress`, `caps: []`) |

## What it does

- **Cross-file call-graph reachability (`reach`, `BSBOM-REACH-001`):** bounded BFS from every `pub fn` and `@export` entrypoint across non-test `.blood` files, producing shortest witness chains (`entry -> helper -> sink`) to `std.Unsafe`, `std.os.Libc`, `tls.*`, `std.crypto`, `std.hash.Blake3`, `extern service` C symbols, `std.sys.Process`, and `std.sys.Net`, separating reachable from unreachable sinks.
- **Per-package least-privilege attribution (`fix-caps`, `BSBOM-CAP-002`):** assigns each source file to its longest-matching `package.blood` directory prefix, comparing declared vs observed caps per member package with zero mixed-workspace false positives.
- **Manifest, lockfile & drift verification (`BSBOM-DRIFT-001..004`):** parses `workspace.blood`, `package.blood`, `package.lock`, and `thorn.lock` (JSON v1). Detects conflicting duplicate lock entries, missing external deps, lockfile caps exceeding manifest `Dep.caps`, and malformed digests.
- **CycloneDX 1.6 SBOM + CBOM:** emits `type: "cryptographic-asset"` components with `cryptoProperties` (`algorithm` / `protocol`, `blood:audited`) for Blood crypto/TLS **and** native binary OpenSSL imports (`SSL_CTX_new`, `EVP_DigestInit_ex`) alongside components, dependency DAG, hashes, and VEX vulnerabilities.
- **SARIF 2.1.0 baseline suppression (`--baseline`):** attaches line-number-independent SHA-256 `partialFingerprints` (`blood-sbom/v1`) to every result so CI gates only fail on newly introduced findings.
- **Cross-format SBOM diff (`diff`):** compares `blood-sbom-snapshot/v1`, **CycloneDX 1.5/1.6/1.7 JSON**, **and SPDX 3.0.1 JSON-LD** interchangeably for added/removed deps, version/commit changes, capability widening/narrowing, new FFI, new unaudited exposure, new binary imports, and new high/critical findings.
- **Archive inspection (`BSBOM-ARCH-001`, pure Blood `caps: []`):** inspects **TAR** (with POSIX PAX `tar-minefield` hardening: duplicate keys, global `'g'` `path`/`size`/`linkpath` overrides, empty values, USTAR/PAX size disagreements, and masked traversal paths), **TAR.GZ/TGZ**, **TAR.ZST/TZST**, **ZIP** (`STORE` + `DEFLATE`), and **Unix `ar` (`.a`)** static libraries (with GNU `/` symbol indexes and nested binaries), enforcing `MAX_DECOMP_RATIO=25`, `MAX_ARCHIVE_UNCOMPRESSED=64 MiB`, `MAX_ARCHIVE_ENTRIES=2048`, and path-traversal/link rejection.
- **Binary hardening & native symbol risk classification (`BSBOM-SYM-001`):** inspects ELF64 (`.dynsym`/`.symtab`, `DT_SONAME`, `DT_FLAGS_1` `DF_1_INITFIRST`/`DF_1_INTERPOSE` -> `BSBOM-BIN-004`, `x86-64-v2/v3/v4`, `GLIBC_*`), Mach-O 64 (`LC_SYMTAB`, `MH_PIE`, `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO(_64)` -> `BSBOM-BIN-005`), PE32/PE32+ (Export Directory, IAT/ILT DLL+function names, ASLR/DEP/RWX), and WASM32 (imports/exports/memory pages).
- **Declarative OrgPolicy engine (`--policy`, `--today`):** JSON policy with `allowed_caps`, `denied_packages`, `require_pinned_sha`, `require_toolchain_min`, `deny_rwx`, `deny_non_pie`, `deny_unsigned`, `deny_unaudited_tls`, `deny_unaudited_crypto`, `deny_ffi`, `deny_wasm_imports`, `deny_native_risks`, and date-bounded `allow_exceptions` (fail-closed when `--today` is omitted).
- **47 documented rules (`rules`, `explain <RULE_ID>`):** rationale and remediation emitted dynamically in SARIF 2.1.0, CLI, and MCP. Supports repeatable `--exclude <PREFIX>` (CLI + MCP `sbom_scan`).
- **Read-only MCP server (`blood-sbom mcp`):** newline-delimited JSON-RPC 2.0 over stdio exposing **9** tools: `sbom_scan`, `sbom_inspect_binary`, `sbom_least_privilege`, `sbom_check_advisories`, `sbom_diff`, `sbom_explain_rule`, `sbom_reachability`, `sbom_fix_caps`, and `sbom_tags`.

## Observed corpus results (verified `2026-12-30`, `17,033` public Blood functions)

Full source + manifest/lockfile scans correlated against `hashgraph-online/blood-scanner`'s published `blood-advisories.json` (16 advisories):

| Repository | Pinned toolchain | Nodes | Functions | Reachable / Unreachable sinks | VEX affected | Packages omitting `caps` | Over-privileged packages |
| --- | --- | ---: | ---: | --- | ---: | --- | --- |
| `hashgraph-online/blood-scanner` | `0.0.26` | `11` | `403` | `11 / 0` | `0` | `repo_rules` | none |
| `context-dot-dev/blood-browser` | `0.0.21` | `54` | `7,441` | `4 / 0` | `16` | `app`, `avif.probe`, `fontcheck`, `raster.probe`, `jsnum`, `layout.probe`, `rxcheck` | `tls12` (`Fs`), `uniconf` (`Clock`) |
| `G-man3207/Hemoglobin` | `0.0.25` | `12` | `9,109` | `33 / 90` | `0` | `hemo` | none |
| `anomalyco/thorn` | unpinned | `4` | `80` | `1 / 0` | `0` | none | `thorn_cli`, `demo`, `embedding` |

## GitHub Action

```yaml
- uses: h4-labs/blood-sbom@v1.6.0
  with:
    path: .
    format: sarif
    output: blood-sbom.sarif
    exclude: tests/fixtures
    baseline: baseline.sarif
    policy: .blood-sbom-policy.json
    today: "2026-12-30"
    deny-unaudited-tls: "true"
    fail-on: high
```

Downloads the matching `v1.6.0` release archive (`linux-x86_64`, `linux-arm64`), verifies SHA-256 against `SHA256SUMS.txt` fail-closed, writes a Markdown step summary, and gates CI on policy violations.

## Quickstart

```sh
blood check
blood lint
blood test
blood test --seeds 100
blood build main --release -o blood-sbom

# Generate CycloneDX 1.6 (+ CBOM), SPDX 3.0.1, SARIF 2.1.0, OpenVEX v0.2.0, or zero-script SVG HTML dossier
./blood-sbom scan . --format cdx --pretty -o sbom.cdx.json
./blood-sbom scan . --format html --exclude tests/fixtures -o report.html
./blood-sbom scan . --format spdx -o sbom.spdx.json
./blood-sbom scan . --format sarif -o results.sarif
./blood-sbom vex . --advisories tests/fixtures/sample_osv.json --pretty -o report.vex.json

# Call-graph reachability & per-package least-privilege recommendations
./blood-sbom reach . --pretty
./blood-sbom fix-caps .

# SARIF baseline gating (fail only on newly introduced findings)
./blood-sbom gate . --baseline results.sarif --fail-on high

# Inspect binaries & archives (ELF64, Mach-O 64, PE32/PE32+, WASM32, .tar, .tar.gz, .tar.zst, .zip, .a)
./blood-sbom bin blood-sbom --pretty
./blood-sbom archive path/to/libfoo.a --pretty

# Diff snapshots, CycloneDX 1.5–1.7, OR SPDX 3.0.1 JSON-LD
./blood-sbom diff base.spdx.json head.cdx.json --max-new-caps 0 --deny-ffi

# Read-only stdio MCP server (9 tools) & rule docs (47 rules)
./blood-sbom rules
./blood-sbom explain BSBOM-REACH-001
./blood-sbom mcp
```

## Build & verify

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
