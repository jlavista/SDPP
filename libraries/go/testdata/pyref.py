"""Interop helper for the Go tests (interop_test.go): runs the Python library (python/sdpp 0.2.2) on a JSON request
read from stdin and writes a JSON reply to stdout. A request {"batch": [...]} runs several independent requests and
replies {"results": [...]}. Binary values are standard Base64; a failed request replies {"error": "Type: text"}."""

import base64
import json
import sys

import sdpp
from sdpp import keys, timestamps


def b(value):
    return None if value is None else base64.b64decode(value)


def e(value):
    return None if value is None else base64.b64encode(value).decode("ascii")


def no_network(*_):
    raise AssertionError("unexpected HTTPS key fetch")


def evidence(ev):
    if ev is None:
        return None
    return {"status": ev.status, "tokens": ev.tokens, "trusted_time": ev.trusted_time, "authority": ev.authority,
            "renewed_time": ev.renewed_time, "renewed_authority": ev.renewed_authority,
            "renew_before": ev.renew_before, "warnings": list(ev.warnings), "accuracy_ms": ev.accuracy_ms}


def run(req):
    op = req["op"]
    if op == "load_key":
        key = sdpp.load_private_key(req["pem"].encode("ascii"), req.get("passphrase"))
        return {"algorithm": sdpp.key_algorithm(key), "public": sdpp.public_key(key).hex()}
    if op == "export_key":
        key = keys.key_from_seed(bytes.fromhex(req["seed"]), req["algorithm"])
        return {"pem": sdpp.export_private_key(key, req.get("passphrase"))}
    if op == "sign":
        key = keys.key_from_seed(bytes.fromhex(req["seed"]), req["algorithm"])
        result = sdpp.sign_file(b(req["data"]), req["domain"], req["selector"], key, embed=req.get("embed", True),
                                time=req["time"], filename=req.get("filename"), source=req.get("source"))
        return {"mode": result.mode, "format": result.format, "file": e(result.file), "sidecar": e(result.sidecar)}
    if op == "verify":
        dns = req.get("dns") or {}
        report = sdpp.verify(b(req["data"]), sidecar=b(req.get("sidecar")), filename=req.get("filename"),
                             tsa_roots=req.get("tsa_roots"),
                             lookup_txt=lambda name: sdpp.Answer(tuple(dns.get(name, [])), "secure"),
                             fetch_https_key=no_network)
        return {"binding": report.binding,
                "records": [{"status": r.status, "reason": r.reason, "domain": r.domain, "selector": r.selector,
                             "algorithm": r.algorithm, "time": r.time, "time_evidence": evidence(r.time_evidence)}
                            for r in report.records],
                "key_lookups": report.key_lookups, "https_lookups": report.https_lookups}
    if op == "tsa":
        from tsa_helper import GEN_TIME, issue_chain
        root, reply = issue_chain(eku_critical=req.get("eku_critical", True))
        return {"root": root.decode("ascii"),
                "reply": e(reply(b(req["request"]), req.get("epoch") or GEN_TIME, req.get("v2", True)))}
    if op == "request_check":
        from asn1crypto import tsp
        raw = b(req["request"])
        ours = tsp.TimeStampReq.load(timestamps.request(b(req["covered"])))
        ours["nonce"] = tsp.TimeStampReq.load(raw)["nonce"].native
        return {"same": ours.dump(force=True) == raw}
    if op == "request":
        return {"request": e(sdpp.timestamp_request(b(req["target"]), record=req.get("record", 1),
                                                    filename=req.get("filename"), renew=req.get("renew", False)))}
    if op == "attach":
        return {"out": e(sdpp.timestamp_attach(b(req["target"]), b(req["request"]), b(req["response"]), req["roots"],
                                               record=req.get("record", 1), filename=req.get("filename")))}
    if op == "verify_timestamp":
        proof = sdpp.verify_timestamp(b(req["token"]), b(req["target"]), req["roots"])
        return {"time": proof.time, "authority": proof.authority, "not_after": proof.not_after}
    if op == "opt_out":
        from wire_fixture import opt_out_packets
        denial, parent_keys = opt_out_packets(req["algorithm"])
        return {"denial": e(denial.to_wire()), "keys": e(parent_keys.to_wire())}
    raise ValueError(f"unknown op {op!r}")


def reply(req):
    try:
        return run(req)
    except Exception as exc:  # reported to the Go test
        return {"error": f"{type(exc).__name__}: {exc}"}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    if "batch" in request:
        json.dump({"results": [reply(r) for r in request["batch"]]}, sys.stdout)
    else:
        json.dump(reply(request), sys.stdout)