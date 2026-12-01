"""Interop helper for the Go tests: runs the Python reference (python/sdpp) on JSON from stdin."""

import base64
import json
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import sdpp
from sdpp import timestamps


def b(value):
    return None if value is None else base64.b64decode(value)


def e(value):
    return None if value is None else base64.b64encode(value).decode("ascii")


def no_network(*_):
    raise AssertionError("Unexpected network access")


def run(req):
    op = req["op"]
    if op == "sign":
        key = sdpp.load_private_key(bytes.fromhex(req["seed"]))
        result = sdpp.sign_file(b(req["data"]), req["domain"], req["selector"], key, embed=req.get("embed", True),
                                time=req["time"], filename=req.get("filename"), source=req.get("source"))
        return {"mode": result.mode, "format": result.format, "file": e(result.file), "sidecar": e(result.sidecar)}
    if op == "verify":
        txt = tuple(req["txt"])
        report = sdpp.verify(b(req["data"]), sidecar=b(req.get("sidecar")), filename=req.get("filename"),
                             tsa_roots=req.get("tsa_roots"), lookup_txt=lambda _name: sdpp.Answer(txt, "secure"),
                             fetch_https_key=no_network)
        return {"binding": report.binding, "records": [
            {"status": r.status, "reason": r.reason, "domain": r.domain, "selector": r.selector, "time": r.time,
             "evidence": None if r.time_evidence is None else [r.time_evidence.status, r.time_evidence.trusted_time,
                                                               r.time_evidence.authority]}
            for r in report.records]}
    if op == "tsa":
        from timestamp_fixture import GEN_TIME, issue_chain
        root, reply = issue_chain(eku_critical=req.get("eku_critical", True))
        return {"root": root.decode("ascii"),
                "reply": e(reply(b(req["request"]), req.get("epoch") or GEN_TIME, req.get("v2", True)))}
    if op == "load_key":
        key = sdpp.load_private_key(req["pem"].encode("ascii"), req.get("passphrase"))
        return {"public": sdpp.public_key(key).hex()}
    if op == "export_key":
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(req["seed"]))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(req["passphrase"].encode()))
        return {"pem": pem.decode("ascii")}
    if op == "request_check":
        from asn1crypto import tsp
        raw = b(req["request"])
        parsed = tsp.TimeStampReq.load(raw)
        ours = tsp.TimeStampReq.load(timestamps.request(b(req["signature"])))
        ours["nonce"] = parsed["nonce"].native
        return {"same": ours.dump(force=True) == raw}
    if op == "verify_timestamp":
        proof = sdpp.verify_timestamp(b(req["token"]), b(req["signature"]), req["roots"])
        return {"time": proof.time, "authority": proof.authority}
    if op == "opt_out":
        from wire_fixture import opt_out_packets
        denial, keys = opt_out_packets(req["algorithm"])
        return {"denial": e(denial.to_wire()), "keys": e(keys.to_wire())}
    raise ValueError(op)


if __name__ == "__main__":
    try:
        out = run(json.load(sys.stdin))
    except Exception as exc:  # reported to the Go test
        out = {"error": f"{type(exc).__name__}: {exc}"}
    json.dump(out, sys.stdout)
