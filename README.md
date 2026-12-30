# blood-sbom

Supply-chain SBOM, OpenVEX, transitive capability/FFI lineage, unaudited crypto/TLS detector, and binary inspector for the [Blood](https://github.com/anomalyco/blood) ecosystem — written in pure Blood (`0.0.26`).

- **Zero external Blood dependencies:** `core/` declares `deps: []`, `caps: []`, and `test_caps: []`.
- **Compiler-enforced minimal CLI:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`). Zero `.Net`, zero `.Process`, zero `allow_ffi`. Proven by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Freestanding zero-import WebAssembly:** `wasm/` compiles reproducibly to `blood-sbom.wasm` (**0 host imports**, `513,840 B` raw / `168,119 B` gzip `-9`), powering the offline viewer in `web/index.html`.
- **Complementary to static scanners:** focuses on CycloneDX 1.6, SPDX 3.0.1 JSON-LD, OpenVEX v0.2.0, `thorn.lock`, ELF64/Mach-O 64/PE32+/WASM32 binary inspection, and PR privilege-creep diffs (not duplicating SAST/secret/trust-score linting).

> **Note:** Blood `0.0.26` is pre-alpha and its `std.crypto` has not been independently audited. Integrity digests emitted by `blood-sbom` are for provenance and change detection, not cryptographic compliance certification.

## Measured footprint (Linux x86-64, Blood `0.0.26`)

| Metric | Value |
| --- | --- |
| Release binary (`blood-sbom`) | `888,824 B` (`868 KiB`), dynamic deps: `libc.so.6` only, `has_rwx: false` |
| WebAssembly (`blood-sbom.wasm`) | `513,840 B` raw / `168,119 B` gzip `-9`, **0 host imports**, bit-for-bit reproducible |
| Scan latency (`blood-browser` manifests + lockfile -> CycloneDX 1.6) | `3 ms` average across 20 runs (`64 ms` total) |
| Unit & property tests | `11/11` pass (`blood test` + `blood test --seeds 25`) |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |

## What it does

- **Manifest & lockfile parsing:** `workspace.blood`, `package.blood` (`Dep`, `Grant`, `caps`, `test_caps`, `ffi`, `allow_ffi`, `allow_callbacks`, `toolchain`), `package.lock`, and `thorn.lock` (JSON v1).
- **Transitive capability & risk graph:** fixed-point propagation over `std.SecureMap` (SipHash-1-3, HashDoS-hardened), cycle detection, omitted `caps` ceilings, mutable branch pins, `allow_ffi` grants, and reachability to pre-alpha unaudited Blood crypto/TLS (`std.crypto`, `std.hash.Blake3`, `tls`, `tls.io`, `http.tls`, `jwt`, `bls`, `kzg`, `merkle`, `secp256k1`).
- **Source escape-hatch scan:** comment- and string-stripped detection for `std.Unsafe`, `std.os.Libc`, `extern service` / `@c_fn` / `@export`, `std.crypto`, `std.hash.Blake3`, Blood TLS, and unseeded `std.Map` (separating test files).
- **Binary inspection (bounds-checked, zero-panic):**
  - **ELF64:** `DT_NEEDED`, `PT_INTERP`, `DT_RPATH`/`DT_RUNPATH` warnings, RWX `PT_LOAD` / executable `PT_GNU_STACK`, `GLIBC_*` minimum version hint.
  - **Mach-O 64:** `LC_LOAD_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`.
  - **PE32 / PE32+:** architecture, RWX sections, Import Directory DLL names, Authenticode directory presence.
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

## Quickstart

Requires Blood `0.0.26` and Clang 16+ (plus `lld`/`wasm-ld` for WebAssembly):

```sh
blood check
blood test
blood test --seeds 25
blood build main --release -o blood-sbom

# Generate CycloneDX 1.6 SBOM
./blood-sbom scan . --format cdx --pretty -o sbom.cdx.json

# Generate SPDX 3.0.1 JSON-LD or SARIF 2.1.0
./blood-sbom scan . --format spdx -o sbom.spdx.json
./blood-sbom scan . --format sarif -o results.sarif

# Correlate advisories -> OpenVEX v0.2.0
./blood-sbom vex . --advisories blood-advisories.json --pretty -o report.vex.json

# Inspect a binary (ELF64, Mach-O 64, PE32/PE32+, WASM32)
./blood-sbom bin web/blood-sbom.wasm --pretty
./blood-sbom gate web/blood-sbom.wasm --deny-wasm-imports

# Privilege-creep diff between two snapshots
./blood-sbom scan ./base --format json -o base.json
./blood-sbom scan ./head --format json -o head.json
./blood-sbom diff base.json head.json --max-new-caps 0 --deny-ffi --deny-unaudited-tls

# Visualize capability graph
./blood-sbom graph . --format mermaid
```

## Build & verify zero-import WebAssembly

```sh
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-sbom.wasm)
python3 scripts/verify_schemas.py .
node scripts/test_wasm_node.mjs
bash tests/run_leak_controls.sh
```

Serve `web/` from any local static server (or open locally) to inspect manifests, lockfiles, and binaries completely offline in the browser.

## Exit codes

- `0`: success / policy gate passed
- `1`: I/O or input parse error
- `2`: CLI usage error
- `3`: policy gate failed (`--fail-on`, `--deny-unaudited-tls`, `--deny-unaudited-crypto`, `--deny-ffi`, `--deny-wasm-imports`, `--max-new-caps`)

## License

Apache-2.0
