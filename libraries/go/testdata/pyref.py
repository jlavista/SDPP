"""Interop helper for the Go tests (interop_test.go): runs the Python library (python/sdpp 0.4.0-preview.10) on a JSON request
read from stdin and writes a JSON reply to stdout. A request {"batch": [...]} runs several independent requests and
replies {"results": [...]}. Binary values are standard Base64; a failed request replies {"error": "Type: text"}."""

import base64
from dataclasses import asdict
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


def run(req):
    op = req["op"]
    if op == "load_key":
        key = sdpp.load_key_file(req["file"].encode("ascii"), req.get("passphrase"))
        return {"domain": key.domain, "selector": key.selector, "algorithm": sdpp.key_algorithm(key.key),
                "public": sdpp.public_key(key.key).hex()}
    if op == "export_key":
        key = keys.key_from_seed(bytes.fromhex(req["seed"]), req["algorithm"])
        return {"file": sdpp.export_private_key(key, req["domain"], req["selector"], req.get("passphrase"))}
    if op == "publication":
        info = sdpp.inspect_key_file(req["body"].encode("ascii"))
        return {"url": sdpp.https_key_url(info.domain, info.selector, info.ph),
                "active": sdpp.https_key_file(info.public_key, info.domain, info.selector),
                "retired": sdpp.https_key_file(info.public_key, info.domain, info.selector, req["cutoff"]),
                "revoked": sdpp.https_revocation_file(info.domain, info.selector, info.algorithm)}
    if op == "sign":
        key = keys.key_from_seed(bytes.fromhex(req["seed"]), req["algorithm"])
        result = sdpp.sign_file(b(req["data"]), req["domain"], req["selector"], key, embed=req.get("embed", True),
                                time=req["time"], filename=req.get("filename"), source=req.get("source"))
        return {"mode": result.mode, "format": result.format, "file": e(result.file), "sidecar": e(result.sidecar)}
    if op == "verify":
        dns = req.get("dns") or {}
        if "witness_indexes" in req:
            def replay(identifier, url, *_):
                if "cdx?" in url:
                    index = req["witness_indexes"][identifier]
                    return (json.dumps(index) if identifier == "ia" else index).encode()
                if not url.endswith("id_/" + req["witness_url"]):
                    raise AssertionError(f"unexpected replay: {url}")
                return (req["witness_line"] + "\n").encode()

            options = dict(lookup_provider=lambda name, _: sdpp.Answer(tuple(dns[name]), "insecure"),
                           witness_get=replay, min_witnesses=2, threshold=0)
        else:
            options = dict(lookup_txt=lambda name: sdpp.Answer(tuple(dns.get(name, [])), "secure"),
                           witness_get=no_network)
        report = sdpp.verify(b(req["data"]), sidecar=b(req.get("sidecar")), filename=req.get("filename"),
                             tsa_roots=req.get("tsa_roots"), fetch_https_key=no_network, **options)
        doc = asdict(report)
        # Absent fields must not instantiate Go's optional embedded WitnessReport.
        doc["records"] = [{k: v for k, v in row.items() if v is not None and v != ()} for row in doc["records"]]
        return doc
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