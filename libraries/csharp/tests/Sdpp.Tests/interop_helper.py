"""Interop helper for the C# tests: reads one JSON command on stdin, writes JSON on stdout (bytes as base64)."""

import base64
import json
import sys

import sdpp

B = base64.b64decode


def E(b):
    return None if b is None else base64.b64encode(b).decode()


def main():
    cmd = json.load(sys.stdin)
    op = cmd["op"]
    if op == "sign":
        key = sdpp.load_private_key(bytes.fromhex(cmd["seed_hex"]))
        out = []
        for job in cmd["jobs"]:
            r = sdpp.sign_file(B(job["data"]), cmd["domain"], cmd["selector"], key, embed=job["embed"],
                               source=cmd.get("source"), time=cmd["time"], filename=job.get("filename"))
            out.append({"mode": r.mode, "format": r.format, "file": E(r.file), "sidecar": E(r.sidecar)})
        print(json.dumps(out))
    elif op == "verify":
        answers = cmd["txt"]

        def lookup(name):
            return sdpp.Answer(tuple(answers.get(name, [])), "secure")

        def no_https(*_):
            raise sdpp.DiscoveryError("no https in interop test")
        out = []
        for job in cmd["jobs"]:
            report = sdpp.verify(B(job["data"]), sidecar=B(job["sidecar"]) if job.get("sidecar") else None,
                                 filename=job.get("filename"), lookup_txt=lookup, fetch_https_key=no_https,
                                 tsa_roots=cmd.get("tsa_roots") or "public")
            out.append({"binding": report.binding,
                        "records": [{"status": r.status, "domain": r.domain, "selector": r.selector, "time": r.time,
                                     "time_evidence": r.time_evidence.status if r.time_evidence else None,
                                     "trusted_time": r.time_evidence.trusted_time if r.time_evidence else None}
                                    for r in report.records]})
        print(json.dumps(out))
    elif op == "keys":
        key = sdpp.load_private_key(bytes.fromhex(cmd["seed_hex"]))
        from cryptography.hazmat.primitives import serialization as ser
        legacy = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                   ser.BestAvailableEncryption(cmd["passphrase"].encode())).decode()
        loaded = sdpp.load_private_key(cmd["csharp_encrypted"], cmd["passphrase"])
        plain = sdpp.load_private_key(cmd["csharp_plain"])
        print(json.dumps({"python_encrypted": sdpp.export_private_key(key, cmd["passphrase"]), "cryptography_encrypted": legacy,
                          "python_plain": sdpp.export_private_key(key),
                          "csharp_encrypted_public": E(sdpp.public_key(loaded)), "csharp_plain_public": E(sdpp.public_key(plain))}))
    elif op == "tsa":
        from timestamp_fixture import issue_chain
        root, reply = issue_chain()
        print(json.dumps({"root": root.decode(), "replies": [E(reply(B(q))) for q in cmd["requests"]]}))
    else:
        raise SystemExit("unknown op " + op)


if __name__ == "__main__":
    main()
