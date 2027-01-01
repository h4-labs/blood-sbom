#!/usr/bin/env python3
"""Independent schema, determinism, and zero-import WASM verifier for blood-sbom."""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "blood-sbom"
WASM = ROOT / "web" / "blood-sbom.wasm"


def run(args):
    p = subprocess.run([str(BIN)] + args, capture_output=True, text=True, check=False)
    return p.returncode, p.stdout, p.stderr


def check_wasm_zero_imports(path: pathlib.Path):
    b = path.read_bytes()
    assert b[:8] == b"\x00asm\x01\x00\x00\x00", f"bad wasm magic: {b[:8]!r}"
    pos = 8
    imports = []
    exports = []

    def uleb(buf, p):
        res, shift = 0, 0
        while True:
            byte = buf[p]
            p += 1
            res |= (byte & 0x7F) << shift
            if (byte & 0x80) == 0:
                return res, p
            shift += 7

    while pos < len(b):
        sec_id = b[pos]
        sec_len, pos = uleb(b, pos + 1)
        end = pos + sec_len
        if sec_id == 2:  # import
            cnt, q = uleb(b, pos)
            for _ in range(cnt):
                mlen, q = uleb(b, q)
                mod = b[q : q + mlen].decode("utf-8", "replace")
                q += mlen
                flen, q = uleb(b, q)
                fld = b[q : q + flen].decode("utf-8", "replace")
                q += flen
                imports.append(f"{mod}.{fld}")
                kind = b[q]
                q += 1
                if kind == 0:
                    _, q = uleb(b, q)
                elif kind == 3:
                    q += 2
                else:
                    raise AssertionError(f"unexpected import kind {kind}")
        elif sec_id == 7:  # export
            cnt, q = uleb(b, pos)
            for _ in range(cnt):
                nlen, q = uleb(b, q)
                name = b[q : q + nlen].decode("utf-8", "replace")
                q += nlen
                exports.append(name)
                _, q = uleb(b, q + 1)
        pos = end
    assert len(imports) == 0, f"WASM MUST have 0 imports, got {imports}"
    for req in ("memory", "blood_alloc", "blood_free", "bsbom_scan", "bsbom_diff"):
        assert req in exports, f"WASM missing required export {req}: {exports}"
    print(f"PASS [wasm]: 0 host imports, {len(b)} B, exports={exports}")


def validate_outputs(target: str, advisories: str | None = None):
    extra = ["--advisories", advisories] if advisories else []

    # Determinism check on CycloneDX
    rc1, cdx1, err1 = run(["scan", target, "--format", "cdx", "--no-source-scan"] + extra)
    rc2, cdx2, _ = run(["scan", target, "--format", "cdx", "--no-source-scan"] + extra)
    assert rc1 == 0 and rc2 == 0, f"cdx failed: rc={rc1} err={err1}"
    assert cdx1 == cdx2, "CycloneDX output is non-deterministic!"
    cdx = json.loads(cdx1)
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.6"
    assert cdx["serialNumber"].startswith("urn:uuid:")
    assert isinstance(cdx["metadata"]["component"]["name"], str)
    assert isinstance(cdx["components"], list)
    assert isinstance(cdx["dependencies"], list)
    # Check unique bom-refs in components + root
    refs = {cdx["metadata"]["component"]["bom-ref"]}
    for c in cdx["components"]:
        assert "bom-ref" in c and "name" in c and "type" in c
        assert c["bom-ref"] not in refs, f"duplicate bom-ref: {c['bom-ref']}"
        refs.add(c["bom-ref"])
    print(f"PASS [cdx 1.6]: {target} -> {len(cdx['components'])} components, {len(cdx['dependencies'])} dep edges, deterministic")

    # SPDX 3.0.1 JSON-LD
    rc, spdx_s, err = run(["scan", target, "--format", "spdx", "--no-source-scan"] + extra)
    assert rc == 0, f"spdx failed: {err}"
    spdx = json.loads(spdx_s)
    assert spdx["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    assert isinstance(spdx["@graph"], list) and len(spdx["@graph"]) >= 2
    assert spdx["@graph"][0]["type"] == "SpdxDocument"
    assert all("spdxId" in el and "type" in el for el in spdx["@graph"])
    print(f"PASS [spdx 3.0.1]: {target} -> {len(spdx['@graph'])} graph elements")

    # OpenVEX v0.2.0
    if advisories:
        rc, vex_s, err = run(["vex", target, "--advisories", advisories, "--no-source-scan"])
        assert rc == 0, f"vex failed: {err}"
        vex = json.loads(vex_s)
        assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
        assert isinstance(vex["statements"], list) and len(vex["statements"]) > 0
        valid_statuses = {"not_affected", "affected", "fixed", "under_investigation"}
        for st in vex["statements"]:
            assert st["status"] in valid_statuses, f"bad status: {st}"
            assert st["vulnerability"]["name"]
            assert st["products"][0]["@id"]
        print(f"PASS [openvex 0.2.0]: {target} -> {len(vex['statements'])} statements")

    # SARIF 2.1.0
    rc, sarif_s, err = run(["scan", target, "--format", "sarif", "--no-source-scan"] + extra)
    assert rc == 0, f"sarif failed: {err}"
    sarif = json.loads(sarif_s)
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    assert len(rule_ids) == 49, f"expected 49 SARIF rules, got {len(rule_ids)}"
    for rdef in run0["tool"]["driver"]["rules"]:
        assert len(rdef.get("properties", {}).get("tags", [])) >= 2, f"missing rule tags: {rdef}"
    for res in run0["results"]:
        assert res["ruleId"] in rule_ids, f"undeclared SARIF ruleId: {res['ruleId']}"
        assert res["level"] in {"note", "warning", "error"}
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert "blood-sbom/v1" in res.get("partialFingerprints", {}), f"missing fingerprint: {res}"
        assert len(res.get("properties", {}).get("tags", [])) >= 2, f"missing result tags: {res}"
    print(f"PASS [sarif 2.1.0]: {target} -> {len(run0['results'])} results, {len(rule_ids)} rules, fingerprinted+tagged")

    # Mermaid & DOT
    rc, mmd, err = run(["graph", target, "--format", "mermaid", "--no-source-scan"])
    assert rc == 0 and mmd.startswith("flowchart LR\n"), f"mermaid failed: {err}"
    rc, dot, err = run(["graph", target, "--format", "dot", "--no-source-scan"])
    assert rc == 0 and dot.startswith("digraph blood_sbom {"), f"dot failed: {err}"
    print(f"PASS [graph]: {target} mermaid+dot valid")


def main():
    check_wasm_zero_imports(WASM)
    target = sys.argv[1] if len(sys.argv) > 1 else str(ROOT)
    adv = sys.argv[2] if len(sys.argv) > 2 else None
    validate_outputs(target, adv)
    print("ALL SCHEMA CHECKS PASSED")


if __name__ == "__main__":
    main()
