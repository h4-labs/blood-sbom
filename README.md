# blood-sbom

Supply-chain SBOM, OpenVEX, transitive capability/FFI lineage, unaudited crypto/TLS detector, and binary hardening inspector for the [Blood](https://github.com/anomalyco/blood) ecosystem — written in pure Blood (`0.0.26`).

- **Zero external Blood dependencies:** `core/` declares `deps: []`, `caps: []`, and `test_caps: []`.
- **Compiler-enforced minimal CLI:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`). Zero `.Net`, zero `.Process`, zero `allow_ffi`. Proven by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Freestanding zero-import WebAssembly:** `wasm/` compiles reproducibly to `blood-sbom.wasm` (**0 host imports**, `496,765 B` raw / `163,794 B` gzip `-9`), powering the offline viewer at [h4-labs.github.io/blood-sbom](https://h4-labs.github.io/blood-sbom/) (`web/index.html`, zero network calls).
- **Reusable GitHub Action & SHA-pinned CI:** drop-in `action.yml` plus workflows pinned to exact 40-hex commit SHAs.
- **Complementary to static scanners:** focuses on CycloneDX 1.6, SPDX 3.0.1 JSON-LD, OpenVEX v0.2.0, native OSV v1.6 JSON, `thorn.lock`, ELF64/Mach-O 64/PE32+/WASM32 binary & hardening inspection, and PR privilege-creep diffs.

> **Note:** Blood `0.0.26` is pre-alpha and its `std.crypto` has not been independently audited. Integrity digests emitted by `blood-sbom` are for provenance and change detection, not cryptographic compliance certification.

## Measured footprint (Linux x86-64, Blood `0.0.26`)

| Metric | Value |
| --- | --- |
| Release binary (`blood-sbom`) | `868,344 B` (`848 KiB`), `libc.so.6` only, `PIE=true`, `NX=true`, `ASLR=true`, `RWX=false` |
| WebAssembly (`blood-sbom.wasm`) | `496,765 B` raw / `163,794 B` gzip `-9`, **0 host imports**, bit-for-bit reproducible |
| Scan latency (`blood-browser` manifests + lockfile -> CycloneDX 1.6) | `3 ms` average across 20 runs (`64 ms` total) |
| Lint (`blood lint`) | **`0` errors, `0` warnings** (`4` style advice) |
| Unit & seeded property tests | `16/16` pass (`blood test` + `blood test --seeds 50`) |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |

## What it does

- **Manifest & lockfile parsing:** `workspace.blood`, `package.blood` (`Dep`, `Grant`, `caps`, `test_caps`, `ffi`, `allow_ffi`, `allow_callbacks`, `toolchain`), `package.lock`, and `thorn.lock` (JSON v1).
- **Transitive capability & risk graph:** bidirectional fixed-point propagation over `std.SecureMap` (SipHash-1-3, HashDoS-hardened), cycle detection, omitted `caps` ceilings, mutable branch pins, `allow_ffi` grants, and reachability to pre-alpha unaudited Blood crypto/TLS (`std.crypto`, `std.hash.Blake3`, `tls`, `tls.io`, `http.tls`, `jwt`, `bls`, `kzg`, `merkle`, `secp256k1`).
- **Source escape-hatch scan:** strips `//` comments, `"..."` strings, and multi-line `"""` block strings before matching `std.Unsafe`, `std.os.Libc`, `extern service` / `@c_fn` / `@export`, `std.crypto`, `std.hash.Blake3`, Blood TLS, and unseeded `std.Map` (separating test files).
- **Advisory & OpenVEX v0.2.0 correlation:** supports both HOL `blood-advisories.json` and **native OSV v1.6 JSON** (single object, array, or `{"vulns":[...]}` batch envelope).
- **Binary & hardening inspection (bounds-checked, zero-panic):**
  - **ELF64:** `DT_NEEDED`, `DT_SONAME`, `PT_INTERP`, `DT_RPATH`/`DT_RUNPATH` warnings, RWX `PT_LOAD`, `PT_GNU_STACK` NX check, `ET_DYN` PIE check, `GLIBC_*` minimum version hint, and `.note.gnu.property` (`x86-64-v2/v3/v4` ISA).
  - **Mach-O 64:** `MH_PIE`, `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`.
  - **PE32 / PE32+:** architecture, RWX sections, `DYNAMIC_BASE` (ASLR), `NX_COMPAT` (DEP), Import Directory DLL names, Authenticode directory presence.
  - **WebAssembly v1:** exact Import section `(module, field)` list & count, Export names, linear memory max pages.
- **Standard outputs (deterministic):** CycloneDX 1.6 JSON (`cdx`), SPDX 3.0.1 JSON-LD (`spdx`), OpenVEX v0.2.0 (`vex`), SARIF 2.1.0 (`sarif`), snapshot JSON (`json`), Markdown (`md`), Mermaid (`mermaid`), Graphviz DOT (`dot`).
- **CI gates & PR diffs:** compare saved snapshots (`diff base.json head.json`) to catch added dependencies, widened capabilities, new FFI exposure, new unaudited crypto/TLS, new binary imports, and new high/critical findings.

## Observed results on public Blood repositories (`2026-12-30`)

Manifests/lockfiles only (`--no-source-scan`), correlated against `hashgraph-online/blood-scanner`'s published `blood-advisories.json` (16 advisories):

| Repository | Pinned toolchain | Components | Non-test effective caps | Key findings |
| --- | --- | ---: | --- | --- |
| `context-dot-dev/blood-browser` | `0.0.21` | `11` | `Clock,Fs,Net,Process,Random,Scheduler` | `16` toolchain advisories (`affected` in VEX, fixed in `0.0.23`/`0.0.24`), `2` unaudited TLS deps (`tls`, `tls.io`) |
| `G-man3207/Hemoglobin` | `0.0.25` | `8` | all 10 (`hemo` omits `caps`) | `0` toolchain advisories (`fixed` in VEX), `native_c_link` FFI, `allow_ffi: true` (`cocoa`, `user32`), `tls`/`tls.io` |
| `anomalyco/thorn` | unpinned | `2` (`thorn.lock`) | `none` | `0` findings |
| `hashgraph-online/blood-scanner` | `0.0.26` | `4` | `Fs` | `0` findings (`--deny-unaudited-tls` exits `0`) |
| `anomalyco/blood` (root) | unpinned | `1` | all 10 | `0` findings |

## GitHub Action

```yaml
- uses: h4-labs/blood-sbom@v0.2.0
  with:
    path: .
    format: cdx
    output: blood-sbom.cdx.json
    deny-unaudited-tls: "true"
    fail-on: high
```

Downloads the matching `v0.2.0` release archive (`linux-x86_64`, `linux-arm64`), verifies SHA-256 against `SHA256SUMS.txt` fail-closed, writes a Markdown step summary, and gates CI on policy violations. (On macOS arm64, build from source in seconds with `blood build main --release -o blood-sbom`.)

## Quickstart

Requires Blood `0.0.26` and Clang 16+ (plus `lld`/`wasm-ld` for WebAssembly):

```sh
blood check
blood test
blood test --seeds 50
blood build main --release -o blood-sbom

# Generate CycloneDX 1.6 SBOM
./blood-sbom scan . --format cdx --pretty -o sbom.cdx.json

# Generate SPDX 3.0.1 JSON-LD or SARIF 2.1.0
./blood-sbom scan . --format spdx -o sbom.spdx.json
./blood-sbom scan . --format sarif -o results.sarif

# Correlate HOL advisories or OSV v1.6 JSON -> OpenVEX v0.2.0
./blood-sbom vex . --advisories blood-advisories.json --pretty -o report.vex.json
./blood-sbom vex . --advisories tests/fixtures/sample_osv.json --pretty

# Inspect binaries & hardening flags (ELF64, Mach-O 64, PE32/PE32+, WASM32)
./blood-sbom bin blood-sbom --pretty
./blood-sbom gate web/blood-sbom.wasm --deny-wasm-imports

# Privilege-creep diff between two snapshots
./blood-sbom scan ./base --format json -o base.json
./blood-sbom scan ./head --format json -o head.json
./blood-sbom diff base.json head.json --max-new-caps 0 --deny-ffi --deny-unaudited-tls
```

## Build & verify zero-import WebAssembly

```sh
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-sbom.wasm)
python3 scripts/verify_schemas.py . tests/fixtures/sample_advisories.json
python3 scripts/verify_schemas.py tests/fixtures tests/fixtures/sample_osv.json
node scripts/test_wasm_node.mjs
bash tests/run_leak_controls.sh
```

## Exit codes

- `0`: success / policy gate passed
- `1`: I/O or input parse error
- `2`: CLI usage error
- `3`: policy gate failed (`--fail-on`, `--deny-unaudited-tls`, `--deny-unaudited-crypto`, `--deny-ffi`, `--deny-wasm-imports`, `--max-new-caps`)

## License

Apache-2.0
