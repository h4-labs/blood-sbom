---
name: blood-supply-chain-eng
description: Combined engineering skill for Blood 0.0.26 supply-chain security tools: official Blood syntax & traps, capability-ceiling gates with compile-time negative controls, tear-style property testing with planted-bug proof, and reproducible 0-import freestanding wasm32 builds.
---

# Blood Supply-Chain Engineering Skill (v0.0.26)

Synthesizes verified rules from:
1. Official `anomalyco/blood` (`v0.0.26`) skill, `std.sig`, `pkg.sig`, and `traps.md`
2. `anomalyco/tear` pass-based property testing & planted-bug verification
3. `build-on-blood/blood-skills` (`blood-capability-gate`, `blood-wasm-build`, `blood-bench-repro`)
4. H4-Labs supply-chain hardening (CycloneDX 1.6, SPDX 3.0, OpenVEX v0.2.0, SARIF 2.1.0, HashDoS safety)

## 1. Compiler-Enforced Capability Law
- Always declare explicit `caps: [...]` and `test_caps: [...]` in every `package.blood`. Never omit `caps`.
- Keep parsing, graph resolution, binary inspection, and format emission in a `caps: []`, `deps: []` core package.
- Restrict the CLI strictly to minimal host access (`[.Fs, .Stdio, .Env]` where `.Env` is only for `std.os.args()`; zero `.Net`, `.Process`, `.Db`, `.Random`, `allow_ffi`).
- Maintain compile-time negative-control packages (`tests/leak_controls/`) that attempt `.Net`, `.Process`, `.Env` (on `caps: []`), and `std.Unsafe`, verifying `blood check --json` exits non-zero with `service_wiring` (not `no_project` or `syntax_error`).
- Always run `blood` with `cwd` inside the workspace/package root.

## 2. Verified Blood `v0.0.26` Syntax & Traps
- Comments: `//` and `///` only (`/* */` is a `syntax_error`).
- Mutability & loops: `let i: u64 = 0; i += 1` (no `let mut`); `loop (i: u64 = 0) { ... continue(i + 1) }` (no tail-call recursion guarantee for unbounded inputs).
- Visibility: `pub` on exported items/fields; `priv` for internals; no trailing `;`.
- Ownership: bare params borrow, `mut` exclusive, `move` consumes. `s[a..b]` returns `view str` (traps off UTF-8 boundaries — guard with byte indexing `.byte(i)` or `.is_char_boundary(i)`). Use `.clone()` / `.to_owned()` to store owned values.
- Struct/variant patterns (v0.0.26 silent change #7118): `{ CONST }` binds a local variable; use `{ CONST: CONST }` to match a constant.
- Maps on untrusted input: **always use `std.SecureMap<K, V>`** (keyed SipHash-1-3) for external identifiers, dependency names, DLL/ELF symbols, or JSON keys. `std.Map`/`std.Set` are unseeded and HashDoS-vulnerable.
- Strings & bytes: `s.len()`, `v.len()`, `m.len()` (methods, not fields). String concat uses `s.push(t)` or `"$a$b"`. Prefer `std.bytes.Bytes` for binary/JSON emission with `.clear()` reuse.
- Errors & panics: no trapping `[i]` on untrusted indices without explicit bounds checks (`if i < bs.len()`); prefer `.get_view(i)` / `Option` / `fails { Error }`. `main() -> u8` returns exit code. `std.os.args()[0]` is the FIRST user arg (not argv[0] program name!).
- `std.sys.Stdio` has no `println`; write with `std.sys.Stdio.write_out(bytes)` or `std.sys.Stdio.eprintln(s)`.
- Pre-alpha crypto/TLS: never use `std.crypto` / `pkg/tls` for production TLS or FIPS claims; label SHA-256 digests honestly as integrity/change-detection hashes.

## 3. Property Testing & Planted-Bug Proof (`std.Tape` + Tear Discipline)
- Write pass-based unit + property tests (`test "name" (seed: u64, mut random: std.Tape)`) for every parser, SemVer matcher, cap-graph resolver, binary reader, and emitter.
- Keep generator ranges small and adversarial (truncation, oversized length fields, deep nesting, duplicate keys, cyclic graphs, integer overflow boundaries, embedded NUL/control bytes, invalid UTF-8).
- Prove critical invariants catch real bugs (planted-bug check during development, reverted afterward).
- Run `--seeds 20` on parser/graph properties before finishing.

## 4. Freestanding 0-Import `wasm32-unknown-unknown` Builds
- Select Wasm with `--target wasm32-unknown-unknown` (not `--emit`).
- Keep the Wasm crate `caps: []`, `deps: [pure_core]`, exporting narrow C-ABI integer/slice entrypoints.
- Verify with an independent Python/Node parser that the produced `.wasm` has **0 imports** (`import section absent or empty`), runs inside a sandboxed Node `WebAssembly.instantiate(bytes, {})` call with empty import object `{}`, and reproduces identically across dual builds.

## 5. Verification Gate (Run Before Every Release)
1. `blood check`
2. `blood lint`
3. `blood test --seeds 20`
4. `blood build --release -o blood-sbom`
5. `blood build --target wasm32-unknown-unknown -o blood-sbom.wasm`
6. Negative-control compile rejections (`tests/leak_controls/`)
7. Independent external schema validation (`scripts/verify_schemas.py`)
8. Real-world corpus scan (`anomalyco/blood`, `blood-browser`, `Hemoglobin`, `thorn`, `blood-scanner`)
