"""Reference-side helper for interop.test.mjs: runs the Python implementation (python/sdpp) on files from Node.

Usage: python python_helper.py verify MANIFEST.json | sign OUT_DIR | key PEM PASSPHRASE | tsa REQUEST...
"""

import base64
import json
from pathlib import Path
import sys

import sdpp

FIX = Path(__file__).resolve().parents[3] / "fixtures"
NAMES = {"html": "page.html", "js": "app.js", "css": "site.css", "json": "data.json"}
T = 1795284000


def no_network(*_):
    raise AssertionError("Unexpected network access")


def verify(manifest: str) -> None:
    """Verify every listed file with a DNS table hook; print statuses as JSON."""
    m = json.loads(Path(manifest).read_text("utf-8"))

    def resolve(name):
        txt = m["dns"].get(name)
        return sdpp.Answer((txt,) if txt else (), "secure")

    roots = m.get("tsa_root")
    out = []
    for f in m["files"]:
        sidecar = Path(f["sidecar"]).read_bytes() if f.get("sidecar") else None
        report = sdpp.verify(Path(f["path"]).read_bytes(), sidecar=sidecar, filename=f.get("filename"), lookup_txt=resolve,
                             fetch_https_key=no_network, tsa_roots=roots.encode() if roots else None)
        out.append({"binding": report.binding, "records": [
            {"status": r.status, "domain": r.domain, "selector": r.selector, "time": r.time,
             "trusted_time": r.time_evidence.trusted_time if r.time_evidence else None} for r in report.records]})
    print(json.dumps(out))


def sign(out_dir: str) -> None:
    """Sign the embedded vectors and a detached file with a fresh Python key (exported encrypted)."""
    out = Path(out_dir)
    key = sdpp.generate_key()
    (out / "py.pem").write_text(sdpp.export_private_key(key, "py pass"), "ascii")
    files = []
    detached = out / "py.txt"
    detached.write_bytes(b"signed by python")
    (out / "py.txt.sdpp").write_bytes(sdpp.sign_detached(b"signed by python", "example.com", "py1", key, time=T,
                                                         source="https://example.com/py.txt"))
    files.append({"path": str(detached), "sidecar": str(detached) + ".sdpp", "unsigned": str(detached)})
    for case in json.loads((FIX / "sdpp-embedded-vectors-00.json").read_bytes())["cases"]:
        name = NAMES.get(case["binding"], "vector." + case["binding"])
        unsigned = out / ("unsigned-" + name)
        unsigned.write_bytes(base64.b64decode(case["unsigned_base64"]))
        signed = out / ("py-" + name)
        result = sdpp.sign_file(unsigned.read_bytes(), "example.com", "py1", key, time=T, filename=name)
        assert result.mode == "embedded", case["binding"]
        signed.write_bytes(result.file)
        files.append({"path": str(signed), "filename": name, "unsigned": str(unsigned), "format": case["binding"]})
    print(json.dumps({"txt": sdpp.dns_txt_record(sdpp.public_key(key)), "files": files}))


def key(pem: str, passphrase: str) -> None:
    print(base64.b64encode(sdpp.public_key(sdpp.load_private_key(Path(pem).read_bytes(), passphrase))).decode())


def tsa(*requests: str) -> None:
    """Answer each request file with a test-only TSA (written to <request>.tsr); print the root PEM."""
    from timestamp_fixture import issue_chain
    root, reply = issue_chain()
    for request in requests:
        Path(request + ".tsr").write_bytes(reply(Path(request).read_bytes()))
    sys.stdout.write(root.decode("ascii"))


if __name__ == "__main__":
    {"verify": verify, "sign": sign, "key": key, "tsa": tsa}[sys.argv[1]](*sys.argv[2:])
