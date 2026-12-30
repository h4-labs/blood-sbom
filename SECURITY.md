# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for `h4-labs/blood-sbom` instead of opening a public issue. Include the version (`blood-sbom version`), target OS/architecture, and a minimal synthetic input that reproduces the issue.

## Trust boundaries and honest limits

- **Zero network, zero subprocesses, zero FFI:**
  - `blood_sbom_core` and `blood_sbom_wasm` declare `caps: []` and `test_caps: []`.
  - The CLI (`blood_sbom`) declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for reading CLI arguments via `std.os.args()`). It cannot open sockets, spawn subprocesses, or execute analyzed repository code.
  - All claims are verified by compile-time negative-control packages in `tests/leak_controls/`.
- **Untrusted input hardening:**
  - `blood-sbom` never executes, imports, or builds the repositories it scans.
  - Parsers enforce explicit byte, file-count, directory-depth, nesting-depth, and output-size bounds.
  - Lookups over untrusted identifier keys use `std.SecureMap` (SipHash-1-3) rather than unseeded `std.Map`.
- **Blood pre-alpha caveats:**
  - Blood `0.0.27` is pre-alpha; its ownership checker has known gaps and `std.crypto.sha256` has not been independently audited. Integrity digests emitted by `blood-sbom` are for provenance and change detection, not cryptographic compliance certification.
  - Archive inspection enforces `MAX_DECOMP_RATIO=25`, `MAX_ARCHIVE_UNCOMPRESSED=64 MiB`, `MAX_ARCHIVE_ENTRY_BYTES=32 MiB`, `MAX_ARCHIVE_ENTRIES=2048`, and never extracts members to disk.
  - Capability ceilings constrain safe Blood code; they do not replace OS-level sandboxing (containers, Landlock, seccomp, Seatbelt) for hostile host environments.
