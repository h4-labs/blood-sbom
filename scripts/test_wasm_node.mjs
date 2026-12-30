import fs from "node:fs";
import path from "node:path";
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
  } finally {
    w.blood_free(inP, inLen);
    w.blood_free(fnP, fnLen);
    w.blood_free(fmP, fmLen);
    w.blood_free(outP, outCap);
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
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
