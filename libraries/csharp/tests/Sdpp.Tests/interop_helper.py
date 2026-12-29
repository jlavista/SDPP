"""Interop helper for the C# tests: reads one JSON command on stdin and writes JSON on stdout (bytes as Base64).

Uses the Python SDPP 0.4.0-preview.10 API; PYTHONPATH must contain the repository's python/ and python/tests/ folders.
"""

import base64
import json
import sys

from cryptography.hazmat.primitives import serialization

import sdpp

B = base64.b64decode


def E(b):
    return None if b is None else base64.b64encode(b).decode()


def evidence(r):
    e = r.time_evidence
    return {"time_evidence": e.status if e else None, "trusted_time": e.trusted_time if e else None,
            "renewed_time": e.renewed_time if e else None}


def verify(cmd):
    answers = cmd["txt"]

    def lookup(name):
        return sdpp.Answer(tuple(answers.get(name, [])), "secure")

    def no_https(*_):
        raise sdpp.DiscoveryError("no HTTPS in the interop test")

    out = []
    for job in cmd["jobs"]:
        report = sdpp.verify(B(job["data"]), sidecar=B(job["sidecar"]) if job.get("sidecar") else None,
                             filename=job.get("filename"), tsa_roots=cmd.get("tsa_roots"), lookup_txt=lookup,
                             fetch_https_key=no_https)
        out.append({"binding": report.binding, "key_lookups": report.key_lookups,
                    "records": [{"status": r.status, "reason": r.reason, "algorithm": r.algorithm,
                                 "domain": r.domain, "selector": r.selector, "time": r.time, **evidence(r)}
                                for r in report.records]})
    return out


def sign(cmd):
    file = sdpp.load_key_file(cmd["key_file"])
    out = []
    for job in cmd["jobs"]:
        r = sdpp.sign_file(B(job["data"]), file.domain, file.selector, file.key, embed=job["embed"],
                           source=cmd.get("source"), time=cmd["time"], filename=job.get("filename"))
        out.append({"mode": r.mode, "format": r.format, "file": E(r.file), "sidecar": E(r.sidecar)})
    return out


def keys(cmd):
    passphrase = cmd["passphrase"]
    plain = sdpp.load_key_file(cmd["csharp_plain"])
    encrypted = sdpp.load_key_file(cmd["csharp_encrypted"], passphrase)
    key = plain.key
    library = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(passphrase.encode()))
    # cryptography's own PKCS#8 reader is its bundled OpenSSL (python/sdpp parses PBES2 itself); like OpenSSL, it skips
    # the label lines before the PEM block.
    openssl = serialization.load_pem_private_key(cmd["csharp_encrypted"].encode(), passphrase.encode())
    out = {"algorithm": sdpp.key_algorithm(key), "cryptography_encrypted": library.decode(),
           "python_plain": sdpp.export_private_key(key, plain.domain, plain.selector),
           "python_encrypted": sdpp.export_private_key(key, plain.domain, plain.selector, passphrase),
           "openssl_encrypted_public": E(openssl.public_key().public_bytes_raw())}
    for name, file in (("csharp_plain", plain), ("csharp_encrypted", encrypted)):
        out |= {name + "_public": E(sdpp.public_key(file.key)), name + "_domain": file.domain,
                name + "_selector": file.selector}
    return out


def tsa(cmd):
    from tsa_helper import issue_chain

    root, reply = issue_chain()
    return {"root": root.decode(), "replies": [E(reply(B(job["request"]), job["epoch"])) for job in cmd["jobs"]]}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    cmd = json.load(sys.stdin)
    ops = {"verify": verify, "sign": sign, "keys": keys, "tsa": tsa}
    if cmd["op"] not in ops:
        raise SystemExit("unknown op " + cmd["op"])
    print(json.dumps(ops[cmd["op"]](cmd)))


if __name__ == "__main__":
    main()
