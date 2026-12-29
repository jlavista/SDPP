"""Reference-side helper for interop.test.mjs: runs the Python implementation (python/sdpp 0.4.0-preview.10) on files from Node.

Usage: python python_helper.py verify MANIFEST.json | sign OUT_DIR | key FILE PASSPHRASE | tsa MANIFEST.json
"""

import base64
from dataclasses import asdict
import json
from pathlib import Path
import sys

import sdpp

FIX = Path(__file__).resolve().parents[3] / "fixtures"
T = 1795284000


def no_network(*_):
    raise AssertionError("Unexpected network access")


def verify(manifest: str) -> None:
    """Verify every listed file with a DNS table hook (all answers DNSSEC-secure); print the reports as JSON."""
    m = json.loads(Path(manifest).read_text("utf-8"))

    def resolve(name):
        return {"txt": m["dns"].get(name, []), "state": "secure"}

    roots = m.get("tsa_root")
    out = []
    for f in m["files"]:
        sidecar = Path(f["sidecar"]).read_bytes() if f.get("sidecar") else None
        report = sdpp.verify(Path(f["path"]).read_bytes(), sidecar=sidecar, filename=f.get("filename"),
                             lookup_txt=resolve, fetch_https_key=no_network,
                             tsa_roots=roots.encode("ascii") if roots else None)
        records = []
        for r in report.records:
            e = r.time_evidence
            records.append({
                "status": r.status, "reason": r.reason, "domain": r.domain, "selector": r.selector,
                "algorithm": r.algorithm, "time": r.time,
                "time_evidence": None if e is None else {
                    "proofs": [asdict(p) for p in e.proofs],
                    "status": e.status, "tokens": e.tokens, "trusted_time": e.trusted_time, "authority": e.authority,
                    "renewed_time": e.renewed_time, "renewed_authority": e.renewed_authority,
                    "renew_before": e.renew_before, "warnings": list(e.warnings),
                },
            })
        out.append({"binding": report.binding, "records": records})
    print(json.dumps(out))


def sign(out_dir: str) -> None:
    """Sign a detached file and the 16 embedded samples with fresh Python keys (exported encrypted)."""
    out = Path(out_dir)
    key87, key65 = sdpp.generate_key("mldsa87"), sdpp.generate_key("mldsa65")
    (out / "py87.pem").write_bytes(sdpp.export_private_key(key87, "example.com", "py87", "py pass").encode("ascii"))
    (out / "py65.pem").write_bytes(sdpp.export_private_key(key65, "example.com", "py65", "py pass").encode("ascii"))
    files = []
    detached = out / "py.txt"
    detached.write_bytes(b"signed by python")
    sidecar = sdpp.sign_detached(b"signed by python", "example.com", "py87", key87, time=T,
                                 source="https://example.com/py.txt")
    sidecar = sdpp.sign_detached(b"signed by python", "example.com", "py65", key65, time=T,
                                 existing_sidecar=sidecar)
    (out / "py.txt.sdpp").write_bytes(sidecar)
    files.append({"path": str(detached), "sidecar": str(detached) + ".sdpp"})
    seen = set()
    for case in json.loads((FIX / "sdpp-embedded-vectors-00.json").read_bytes())["cases"]:
        if case.get("expect") or case["binding"] in seen:
            continue
        seen.add(case["binding"])
        name = case["filename"]
        unsigned = out / ("unsigned-" + name)
        unsigned.write_bytes(base64.b64decode(case["unsigned_base64"]))
        signed = out / ("py-" + name)
        result = sdpp.sign_file(unsigned.read_bytes(), "example.com", "py87", key87, time=T, filename=name, embed=True)
        assert result.mode == "embedded", case["binding"]
        signed.write_bytes(result.file)
        files.append({"path": str(signed), "filename": name, "unsigned": str(unsigned), "format": case["binding"]})
    print(json.dumps({"dns": {"py87._sdpp.example.com": [sdpp.dns_txt_record(sdpp.public_key(key87))],
                              "py65._sdpp.example.com": [sdpp.dns_txt_record(sdpp.public_key(key65))]},
                      "files": files}))


def key(path: str, passphrase: str) -> None:
    """Load a key file; print the name it signs for, its algorithm and its Base64 public key."""
    loaded = sdpp.load_key_file(Path(path).read_bytes(), passphrase)
    print(json.dumps({"domain": loaded.domain, "selector": loaded.selector, "algorithm": sdpp.key_algorithm(loaded.key),
                      "public_key": base64.b64encode(sdpp.public_key(loaded.key)).decode("ascii")}))


def tsa(manifest: str) -> None:
    """Answer each listed request ({"request", "response", "epoch"}) with one fresh test-only TSA; print its root."""
    from tsa_helper import issue_chain
    m = json.loads(Path(manifest).read_text("utf-8"))
    root, reply = issue_chain(label=m.get("label", "SDPP TEST ONLY"))
    for item in m["requests"]:
        Path(item["response"]).write_bytes(reply(Path(item["request"]).read_bytes(), epoch=item["epoch"]))
    sys.stdout.write(root.decode("ascii"))


if __name__ == "__main__":
    {"verify": verify, "sign": sign, "key": key, "tsa": tsa}[sys.argv[1]](*sys.argv[2:])
