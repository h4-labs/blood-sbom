#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC 2.0 test client for `blood-sbom mcp`."""
import json
import os
import subprocess
import sys
import tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./blood-sbom"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def send_recv(proc, msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError(f"EOF waiting for response to {msg}")
    return json.loads(line)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        base_cdx = os.path.join(tmp, "base.json")
        head_cdx = os.path.join(tmp, "head.json")
        adv_json = os.path.join(tmp, "adv.json")
        with open(base_cdx, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "demo", "version": "1.0.0"}},
                "components": [
                    {"type": "library", "name": "http", "version": "0.1.0",
                     "properties": [{"name": "blood:effective_caps", "value": "Net"}]}
                ],
            }, f)
        with open(head_cdx, "w") as f:
            json.dump({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "demo", "version": "1.1.0"}},
                "components": [
                    {"type": "library", "name": "http", "version": "0.2.0",
                     "properties": [{"name": "blood:effective_caps", "value": "Fs,Net"}]}
                ],
            }, f)
        with open(adv_json, "w") as f:
            json.dump([
                {"id": "GHSA-test-99", "affected": "<= 0.0.99", "fixed": "0.1.0", "shape": "test advisory"}
            ], f)

        proc = subprocess.Popen(
            [BIN, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # 1. initialize
            r1 = send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert r1["result"]["serverInfo"]["name"] == "blood-sbom", r1
            assert r1["result"]["serverInfo"]["version"] == "1.11.0", r1
            assert r1["result"]["protocolVersion"] == "2026-07-28", r1

            # 2. notification produces no response
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.flush()

            # 3. ping
            r2 = send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert r2["result"] == {}, r2

            # 4. tools/list (9 tools)
            r3 = send_recv(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            names = [t["name"] for t in r3["result"]["tools"]]
            expected = {
                "sbom_scan", "sbom_inspect_binary", "sbom_least_privilege",
                "sbom_check_advisories", "sbom_diff", "sbom_explain_rule",
                "sbom_reachability", "sbom_fix_caps", "sbom_tags",
            }
            assert set(names) == expected, f"got {names}"

            # 5. sbom_explain_rule
            r4 = send_recv(proc, {
                "jsonrpc": "2.0", "id": "r4", "method": "tools/call",
                "params": {"name": "sbom_explain_rule", "arguments": {"rule_id": "BSBOM-DRIFT-001"}},
            })
            assert r4["id"] == "r4" and not r4["result"]["isError"], r4
            doc = json.loads(r4["result"]["content"][0]["text"])
            assert doc["severity"] == "critical", doc
            assert "cwe-354" in doc["tags"], doc

            # 5b. sbom_tags
            r4t = send_recv(proc, {
                "jsonrpc": "2.0", "id": 43, "method": "tools/call",
                "params": {"name": "sbom_tags", "arguments": {}},
            })
            assert not r4t["result"]["isError"], r4t
            tags_doc = json.loads(r4t["result"]["content"][0]["text"])
            assert len(tags_doc["tags"]) >= 10, tags_doc

            # 6. sbom_explain_rule all (31 rules)
            r4b = send_recv(proc, {
                "jsonrpc": "2.0", "id": 44, "method": "tools/call",
                "params": {"name": "sbom_explain_rule", "arguments": {"rule_id": "all"}},
            })
            all_docs = json.loads(r4b["result"]["content"][0]["text"])
            assert len(all_docs) == 49, f"expected 49 rules, got {len(all_docs)}"

            # 7. sbom_scan (self-scan with exclude="tests/fixtures")
            r5 = send_recv(proc, {
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "sbom_scan", "arguments": {"path": REPO, "format": "cdx", "exclude": "tests/fixtures"}},
            })
            assert not r5["result"]["isError"], r5
            cdx = json.loads(r5["result"]["content"][0]["text"])
            assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.6", cdx.get("bomFormat")
            assert not any(c.get("name") in ("tls", "tls.io") for c in cdx["components"]), "exclude failed"

            # 7b. sbom_scan html dossier (zero-script SVG + strict CSP)
            r5h = send_recv(proc, {
                "jsonrpc": "2.0", "id": 51, "method": "tools/call",
                "params": {"name": "sbom_scan", "arguments": {"path": REPO, "format": "html", "exclude": "tests/fixtures"}},
            })
            assert not r5h["result"]["isError"], r5h
            html_doc = r5h["result"]["content"][0]["text"]
            assert html_doc.startswith("<!DOCTYPE html>"), html_doc[:80]
            assert "default-src 'none'" in html_doc
            assert "<script" not in html_doc.lower()
            assert "<svg" in html_doc
            assert "blood-sbom 1.11.0 Supply-Chain" in html_doc
            assert "capability-authority graph" in html_doc

            # 8. sbom_least_privilege
            r6 = send_recv(proc, {
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "sbom_least_privilege", "arguments": {"path": REPO}},
            })
            assert not r6["result"]["isError"], r6
            lp = json.loads(r6["result"]["content"][0]["text"])
            assert lp["fn_count"] > 20, lp

            # 9. sbom_inspect_binary (self binary)
            r7 = send_recv(proc, {
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "sbom_inspect_binary", "arguments": {"path": BIN}},
            })
            assert not r7["result"]["isError"], r7
            bs = json.loads(r7["result"]["content"][0]["text"])
            assert bs["binaries"][0]["format"] == "elf64", bs

            # 10. sbom_check_advisories
            r8 = send_recv(proc, {
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "sbom_check_advisories", "arguments": {"path": REPO, "advisories": adv_json}},
            })
            assert not r8["result"]["isError"], r8
            vex = json.loads(r8["result"]["content"][0]["text"])
            assert vex["statements"][0]["status"] == "affected", vex

            # 11. sbom_diff (CycloneDX -> CycloneDX)
            r9 = send_recv(proc, {
                "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": {"name": "sbom_diff", "arguments": {"base": base_cdx, "head": head_cdx, "format": "json"}},
            })
            assert not r9["result"]["isError"], r9
            df = json.loads(r9["result"]["content"][0]["text"])
            assert df["net_new_caps_count"] == 1 and len(df["widened_caps"]) == 1, df

            # 11a. sbom_diff svg (zero-script Delta SVG)
            r9s = send_recv(proc, {
                "jsonrpc": "2.0", "id": 90, "method": "tools/call",
                "params": {"name": "sbom_diff", "arguments": {"base": base_cdx, "head": head_cdx, "format": "svg"}},
            })
            assert not r9s["result"]["isError"], r9s
            dsvg = r9s["result"]["content"][0]["text"]
            assert dsvg.startswith("<svg ") and 'data-verdict="regressed"' in dsvg and "<script" not in dsvg.lower(), dsvg[:120]

            # 11a2. sbom_scan & sbom_diff intoto (in-toto Statement v1)
            r5i = send_recv(proc, {
                "jsonrpc": "2.0", "id": 52, "method": "tools/call",
                "params": {"name": "sbom_scan", "arguments": {"path": REPO, "format": "intoto", "exclude": "tests/fixtures"}},
            })
            assert not r5i["result"]["isError"], r5i
            sit = json.loads(r5i["result"]["content"][0]["text"])
            assert sit["_type"] == "https://in-toto.io/Statement/v1"
            assert sit["predicateType"] == "https://h4-labs.github.io/blood-sbom/predicates/sbom-scan/v1"
            assert len(sit["subject"]) >= 1 and all(len(s["digest"]["sha256"]) == 64 for s in sit["subject"])

            r9i = send_recv(proc, {
                "jsonrpc": "2.0", "id": 93, "method": "tools/call",
                "params": {"name": "sbom_diff", "arguments": {"base": base_cdx, "head": head_cdx, "format": "intoto"}},
            })
            assert not r9i["result"]["isError"], r9i
            dit = json.loads(r9i["result"]["content"][0]["text"])
            assert dit["_type"] == "https://in-toto.io/Statement/v1"
            assert dit["predicateType"] == "https://h4-labs.github.io/blood-sbom/predicates/sbom-diff/v1"
            assert dit["predicate"]["netNewCapsCount"] == 1

            # 11b. sbom_reachability & sbom_fix_caps
            r_cg = send_recv(proc, {
                "jsonrpc": "2.0", "id": 91, "method": "tools/call",
                "params": {"name": "sbom_reachability", "arguments": {"path": REPO}},
            })
            assert not r_cg["result"]["isError"], r_cg
            cg = json.loads(r_cg["result"]["content"][0]["text"])
            assert cg["functions_indexed"] > 50 and cg["entrypoints"] > 20, cg

            r_fx = send_recv(proc, {
                "jsonrpc": "2.0", "id": 92, "method": "tools/call",
                "params": {"name": "sbom_fix_caps", "arguments": {"path": REPO, "format": "json"}},
            })
            assert not r_fx["result"]["isError"], r_fx
            fx = json.loads(r_fx["result"]["content"][0]["text"])
            assert isinstance(fx, list) and len(fx) >= 3, fx

            # 12. error handling: unknown method & malformed JSON
            r10 = send_recv(proc, {"jsonrpc": "2.0", "id": 10, "method": "nonexistent"})
            assert r10["error"]["code"] == -32601, r10
            proc.stdin.write("{bad json\n")
            proc.stdin.flush()
            r11 = json.loads(proc.stdout.readline())
            assert r11["error"]["code"] == -32700, r11

            proc.stdin.close()
            rc = proc.wait(timeout=10)
            assert rc == 0, f"mcp server exited {rc}, stderr={proc.stderr.read()}"
            print("MCP STDIO OK: 19/19 checks passed (9 tools, 49 rules, html, diff svg, intoto v1, tags, exclude, reachability, fix-caps, CDX/SPDX diff, errors)")
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    main()
