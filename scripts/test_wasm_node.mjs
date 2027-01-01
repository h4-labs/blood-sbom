import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(here, "..", "web", "blood-sbom.wasm");

const raw = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(raw);
const imps = WebAssembly.Module.imports(mod);
if (imps.length !== 0) {
  throw new Error(`expected 0 host imports, got ${JSON.stringify(imps)}`);
}
const inst = await WebAssembly.instantiate(mod, {});
const w = inst.exports;
if (typeof w.__wasm_call_ctors === "function") {
  w.__wasm_call_ctors();
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function callScan(inputBytes, fname, fmt) {
  const fn = enc.encode(fname);
  const fm = enc.encode(fmt);
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const fmLen = Math.max(1, fm.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  const fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = 65536;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.bsbom_scan(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bsbom_scan(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    }
    if (n < 0) throw new Error(`bsbom_scan failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    // Blood 0.0.27+ retires a wasm32 instance after a trap; skip blood_free on trap.
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      w.blood_free(fmP, fmLen);
      w.blood_free(outP, outCap);
    }
  }
}

// 1. Real package.lock scan inside 0-import WASM -> CycloneDX 1.6
const sampleLock = `Lock {
  deps: [
    LockedDep {
      name: "tls.io"
      url: "https://github.com/anomalyco/blood.git"
      version: "0.1.0"
      commit: "427981f4d5a53da52eaa1f70b75170bd23c2de46"
      hash: "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      path: "pkg/tls/io"
      caps: [.Fs, .Net]
    }
  ]
}`;
const cdx = JSON.parse(callScan(enc.encode(sampleLock), "package.lock", "cdx"));
if (cdx.specVersion !== "1.6" || cdx.components.length !== 1) {
  throw new Error("unexpected CycloneDX output");
}
const tlsProp = cdx.components[0].properties.find((p) => p.name === "blood:unaudited_tls");
if (!tlsProp || tlsProp.value !== "true") {
  throw new Error("expected blood:unaudited_tls=true");
}
console.log("PASS [wasm-node 1]: package.lock -> CycloneDX 1.6, unaudited_tls=true");

// 2. Self-inspect blood-sbom.wasm INSIDE blood-sbom.wasm!
const selfSnap = JSON.parse(callScan(raw, "blood-sbom.wasm", "json"));
if (selfSnap.binaries[0].format !== "wasm32" || selfSnap.binaries[0].wasm_import_count !== 0) {
  throw new Error("self-scan failed");
}
console.log(
  `PASS [wasm-node 2]: self-scan inside wasm32, imports=0, exports=${selfSnap.binaries[0].exports.join(",")}`
);

// 3. Scan thorn.lock inside WASM
const thorn = JSON.stringify({
  version: 1,
  packages: {
    "registry:abc:ripgrep": {
      recipe: "default.js",
      bundle: "aaa",
      revision: "427981f4d5a53da52eaa1f70b75170bd23c2de46",
      version: "14.1.0",
    },
  },
  sources: {
    "https://example.com/rg.tgz":
      "1ed9c1a22f26a5de04901a0cd2ac4e5dc86fc74dc1151231d30cc01f88a1b9c8",
  },
});
const tsnap = JSON.parse(callScan(enc.encode(thorn), "thorn.lock", "json"));
if (tsnap.thorn_packages.length !== 1 || tsnap.thorn_packages[0].name !== "ripgrep") {
  throw new Error("thorn.lock scan failed");
}
console.log("PASS [wasm-node 3]: thorn.lock -> ripgrep@14.1.0");

// 4. Scan Blood source AST + Blood 0.0.27 explicit tls.Disabled inside 0-import WASM
const src = `
extern service LibZ { fn z_exec() = "z_exec" }
pub fn fetch() needs { std.sys.Fs, std.sys.Net } {
  let _ = tls.Disabled
  let _ = std.sys.Fs.read_text("a")
}
`;
const astSnap = JSON.parse(callScan(enc.encode(src), "sample.blood", "json"));
if (astSnap.fn_count !== 1 || astSnap.pub_fn_count !== 1 || !astSnap.tls_disabled_explicit || astSnap.extern_syms.length !== 1) {
  throw new Error("AST scan inside WASM failed: " + JSON.stringify(astSnap));
}
console.log("PASS [wasm-node 4]: .blood AST -> fn=1, pub=1, extern_syms=1, tls_disabled=true");

// 5. Scan real gzip-compressed archive (.tar.gz) inside 0-import WASM via Node zlib
const tarBuf = new Uint8Array(1536);
const fname = "../evil.txt";
for (let i = 0; i < fname.length; i++) tarBuf[i] = fname.charCodeAt(i);
const szStr = "00000000005";
for (let i = 0; i < szStr.length; i++) tarBuf[124 + i] = szStr.charCodeAt(i);
tarBuf[156] = 48; // '0'
"ustar".split("").forEach((c, i) => { tarBuf[257 + i] = c.charCodeAt(0); });
"hello".split("").forEach((c, i) => { tarBuf[512 + i] = c.charCodeAt(0); });
const tgz = new Uint8Array(zlib.gzipSync(Buffer.from(tarBuf)));
const archSnap = JSON.parse(callScan(tgz, "evil.tar.gz", "json"));
if (!archSnap.archives || archSnap.archives.length !== 1 || archSnap.archives[0].format !== "tar.gz" || archSnap.archives[0].warnings.length === 0) {
  throw new Error("tar.gz scan inside WASM failed: " + JSON.stringify(archSnap));
}
console.log(`PASS [wasm-node 5]: .tar.gz inside wasm32 -> entries=${archSnap.archives[0].entry_count}, warnings=${archSnap.archives[0].warnings.length}`);

// 6. Verify SARIF 2.1.0 exposes all 49 rules from WASM
const sarif = JSON.parse(callScan(enc.encode(sampleLock), "package.lock", "sarif"));
if (sarif.runs[0].tool.driver.rules.length !== 49) {
  throw new Error(`expected 49 SARIF rules in WASM, got ${sarif.runs[0].tool.driver.rules.length}`);
}
console.log("PASS [wasm-node 6]: SARIF 2.1.0 rules=49 inside wasm32");

// 7. Verify zero-script SVG HTML dossier & XSS escaping inside 0-import WASM
const xssSrc = `pub fn f() {\n  let _ = tls.awslc\n}\n`;
const htmlDoc = callScan(enc.encode(xssSrc), "<img src=x onerror=1>.blood", "html");
if (!htmlDoc.startsWith("<!DOCTYPE html>") || !htmlDoc.includes("default-src 'none'") || htmlDoc.toLowerCase().includes("<script") || !htmlDoc.includes("<svg") || !htmlDoc.includes("capability-authority graph") || !htmlDoc.includes("&lt;img src=x onerror=1&gt;.blood") || !htmlDoc.includes("tls.awslc: true")) {
  throw new Error("HTML dossier failed inside WASM: " + htmlDoc.slice(0, 300));
}
const cgSvg = callScan(enc.encode(sampleLock), "package.lock", "capgraph-svg");
if (!cgSvg.includes("aria-label=\"capability-authority graph\"") || cgSvg.toLowerCase().includes("<script")) {
  throw new Error("capgraph-svg failed inside WASM: " + cgSvg.slice(0, 200));
}
console.log("PASS [wasm-node 7]: HTML dossier + capgraph-svg zero-script SVG + strict CSP + XSS escape inside wasm32");

function callDiff(baseBytes, headBytes, fmt) {
  const fm = enc.encode(fmt);
  const bLen = Math.max(1, baseBytes.length);
  const hLen = Math.max(1, headBytes.length);
  const fmLen = Math.max(1, fm.length);
  const bP = w.blood_alloc(bLen, 16) >>> 0;
  const hP = w.blood_alloc(hLen, 16) >>> 0;
  const fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = 65536;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, baseBytes.length).set(baseBytes);
    new Uint8Array(w.memory.buffer, hP, headBytes.length).set(headBytes);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.bsbom_diff(bP, baseBytes.length, hP, headBytes.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bsbom_diff(bP, baseBytes.length, hP, headBytes.length, fmP, fm.length, outP, outCap);
    }
    if (n < 0) throw new Error(`bsbom_diff failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(bP, bLen);
      w.blood_free(hP, hLen);
      w.blood_free(fmP, fmLen);
      w.blood_free(outP, outCap);
    }
  }
}

// 8. Verify bsbom_diff JSON + zero-script Delta SVG + XSS escaping + invalid JSON handling inside 0-import WASM
const baseCdx = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  metadata: { component: { name: "app<1>", version: "1.0.0" } },
  components: [
    { type: "library", name: "http", version: "0.1.0", properties: [{ name: "blood:effective_caps", value: "Net" }] },
  ],
});
const headCdx = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  metadata: { component: { name: "app<2>", version: "1.1.0" } },
  components: [
    { type: "library", name: "http", version: "0.2.0", properties: [{ name: "blood:effective_caps", value: "Fs,Net" }, { name: "blood:allow_ffi", value: "true" }] },
    { type: "library", name: "<script>alert(1)</script>", version: "0.1.0", properties: [{ name: "blood:effective_caps", value: "Net" }] },
  ],
});
const diffObj = JSON.parse(callDiff(enc.encode(baseCdx), enc.encode(headCdx), "json"));
if (diffObj.net_new_caps_count !== 2 || diffObj.widened_caps.length !== 1 || diffObj.new_ffi.length !== 1 || diffObj.added_deps.length !== 1) {
  throw new Error("bsbom_diff JSON unexpected: " + JSON.stringify(diffObj));
}
const diffSvg = callDiff(enc.encode(baseCdx), enc.encode(headCdx), "svg");
if (!diffSvg.startsWith("<svg ") || !diffSvg.includes('data-verdict="regressed"') || diffSvg.toLowerCase().includes("<script") || !diffSvg.includes("&lt;script&gt;alert(1)&lt;/script&gt;")) {
  throw new Error("bsbom_diff SVG failed: " + diffSvg.slice(0, 240));
}
const diffSarif = JSON.parse(callDiff(enc.encode(baseCdx), enc.encode(headCdx), "sarif"));
if (diffSarif.version !== "2.1.0" || diffSarif.runs[0].results.length < 2 || !/^[0-9a-f]{64}$/.test(diffSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash)) {
  throw new Error("bsbom_diff SARIF failed: " + JSON.stringify(diffSarif).slice(0, 240));
}
const diffJunit = callDiff(enc.encode(baseCdx), enc.encode(headCdx), "junit");
if (!diffJunit.includes('<testsuites name="blood-sbom-diff"') || diffJunit.includes("<script>")) {
  throw new Error("bsbom_diff JUnit failed: " + diffJunit.slice(0, 240));
}
const diffErr = JSON.parse(callDiff(enc.encode("{bad"), enc.encode(headCdx), "svg"));
if (!diffErr.error) {
  throw new Error("expected JSON error for bad base SBOM");
}
console.log("PASS [wasm-node 8]: bsbom_diff JSON + SVG + SARIF 2.1.0 + JUnit XML + XSS escape + error handling inside wasm32");
const scanIntoto = JSON.parse(callScan(enc.encode('Package {\n  name: "wapp"\n  version: "0.2.0"\n  caps: [.Fs]\n}\n'), "package.blood", "intoto"));
if (scanIntoto._type !== "https://in-toto.io/Statement/v1" || scanIntoto.predicateType !== "https://h4-labs.github.io/blood-sbom/predicates/sbom-scan/v1" || !/^[0-9a-f]{64}$/.test(scanIntoto.subject[0].digest.sha256)) {
  throw new Error("bsbom_scan intoto failed: " + JSON.stringify(scanIntoto));
}
const diffIntoto = JSON.parse(callDiff(enc.encode(baseCdx), enc.encode(headCdx), "intoto"));
if (diffIntoto._type !== "https://in-toto.io/Statement/v1" || diffIntoto.predicateType !== "https://h4-labs.github.io/blood-sbom/predicates/sbom-diff/v1" || diffIntoto.predicate.netNewCapsCount !== 2 || !/^[0-9a-f]{64}$/.test(diffIntoto.subject[0].digest.sha256)) {
  throw new Error("bsbom_diff intoto failed: " + JSON.stringify(diffIntoto));
}
console.log("PASS [wasm-node 9]: bsbom_scan + bsbom_diff in-toto Statement v1 verified inside 0-import wasm32");
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
