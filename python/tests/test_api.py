"""Conformance tests for the public API facade (libraries/API.md)."""

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import sdpp
from sdpp import core
from timestamp_fixture import GEN_TIME, issue_chain

FIX = Path(__file__).resolve().parents[2] / "fixtures"
V = json.loads((FIX / "sdpp-test-vectors-00.json").read_bytes())
P = V["positive"]
CONTENT = bytes.fromhex(P["content_hex"])
SIDECAR = (P["record"] + "\n").encode()
KEY = sdpp.load_private_key(bytes.fromhex(P["seed_hex"]))
T = 1795284000
SECURE = sdpp.Answer((P["dns_txt"],), "secure")
EMBEDDED = json.loads((FIX / "sdpp-embedded-vectors-00.json").read_bytes())["cases"]
STAMP = json.loads((FIX / "sdpp-timestamp-example-00.json").read_bytes())
NAMES = {"html": "page.html", "js": "app.js", "css": "site.css", "json": "data.json"}
# Offsets of one content byte per format (as in test_embedded.py).
FLIP = {
    "png": lambda u, s: 40, "jpeg": lambda u, s: len(s) - 40, "webp": lambda u, s: 24, "gif": lambda u, s: 24,
    "pdf": lambda u, s: 200, "mov": lambda u, s: len(u) - 40, "mp4": lambda u, s: len(u) - 40, "webm": lambda u, s: 80,
    "mp3": lambda u, s: 600, "docx": lambda u, s: 100, "xlsx": lambda u, s: 100, "pptx": lambda u, s: 100,
    "html": lambda u, s: 60, "js": lambda u, s: 20, "css": lambda u, s: 15, "json": lambda u, s: 12,
}


def no_network(*_):
    raise AssertionError("Unexpected network access")


def secure(_name):
    return SECURE


class Keys(unittest.TestCase):
    def test_key_formats_and_dns_helpers(self):
        self.assertEqual(base64.b64encode(sdpp.public_key(KEY)).decode(), P["public_key_base64"])
        self.assertEqual(sdpp.dns_name("example.org", "key1") + ".", P["dns_owner"])
        self.assertEqual(sdpp.dns_txt_record(sdpp.public_key(KEY)), P["dns_txt"])
        self.assertEqual(sdpp.revocation_txt_record(), "v=SDPP1; k=ed25519; p=")
        self.assertEqual(sdpp.https_key_url("example.org", "key1"), P["https_url"])
        self.assertEqual(sdpp.https_key_file(sdpp.public_key(KEY)), P["https_body"])
        for bad in [("example", "key1"), ("Example.org", "key1"), ("example.123", "k"), ("example.org", "_k")]:
            with self.assertRaises(sdpp.FormatError):
                sdpp.dns_name(*bad)
        plain = sdpp.export_private_key(KEY)
        self.assertTrue(plain.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertEqual(sdpp.public_key(sdpp.load_private_key(plain)), sdpp.public_key(KEY))
        locked = sdpp.export_private_key(KEY, "correct horse")
        self.assertTrue(locked.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertEqual(sdpp.public_key(sdpp.load_private_key(locked.encode(), "correct horse")), sdpp.public_key(KEY))
        reread = serialization.load_pem_private_key(locked.encode(), b"correct horse")
        self.assertEqual(reread.public_key().public_bytes_raw(), sdpp.public_key(KEY))
        for passphrase in (None, "wrong"):
            with self.assertRaises(ValueError):
                sdpp.load_private_key(locked, passphrase)
        # The format `sdpp keygen` writes.
        keygen = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.BestAvailableEncryption(b"pw"))
        self.assertEqual(sdpp.public_key(sdpp.load_private_key(keygen, "pw")), sdpp.public_key(KEY))
        from cryptography.hazmat.primitives.asymmetric import ec
        other = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        with self.assertRaises(ValueError):
            sdpp.load_private_key(other)
        self.assertEqual(len(sdpp.public_key(sdpp.generate_key())), 32)


class Vectors(unittest.TestCase):
    def test_positive_vector_and_strict_ed25519(self):
        self.assertEqual(sdpp.sign_detached(CONTENT, "example.org", "key1", KEY, time=T), SIDECAR)
        record = sdpp.parse_record(P["record"])
        self.assertEqual((record.domain, record.selector, record.time, record.source, record.timestamp_tokens),
                         ("example.org", "key1", T, None, ()))
        self.assertEqual(base64.b64encode(record.signature).decode(), P["signature_base64"])
        self.assertEqual(record.unsigned.encode().hex(), P["signature_input_hex"][len("SDPP1\0detached\0".encode().hex()):])
        self.assertEqual(sdpp.verify_offline(CONTENT, sidecar=SIDECAR)[0].valid, True)
        for t in V["strict_ed25519_negative_tests"]:
            with self.subTest(case=t["id"]):
                self.assertFalse(sdpp.strict_verify(base64.b64decode(t["public_key_base64"]),
                                                    base64.b64decode(t["signature_base64"]), bytes.fromhex(t["message_hex"])))
        for t in json.loads((FIX / "ed25519-boundaries.json").read_bytes())["tests"]:
            with self.subTest(case=t["name"]):
                self.assertEqual(sdpp.strict_verify(bytes.fromhex(t["key"]), bytes.fromhex(t["sig"]), t["msg"].encode()),
                                 t["accept"])

    def test_version_envelopes(self):
        for case in V["version_envelopes"]:
            with self.subTest(record=case["record"]):
                expected = case["expected"]
                error = sdpp.Unsupported if expected == "Unable to verify" else sdpp.FormatError
                with self.assertRaises(error):
                    sdpp.parse_record(case["record"])
                report = sdpp.verify(CONTENT, sidecar=(case["record"] + "\n").encode(), lookup_txt=no_network,
                                     fetch_https_key=no_network)
                self.assertEqual(report.records[0].status, expected)

    def test_protocol_negative_cases(self):
        def status(content, sidecar, resolve=secure, **kw):
            return sdpp.verify(content, sidecar=sidecar, lookup_txt=resolve, fetch_https_key=no_network, **kw).records[0]
        self.assertEqual(status(CONTENT + b"x", SIDECAR, no_network).status, "Invalid")
        moved = SIDECAR.replace(b"t=1795284000", b"t=1795284001")
        self.assertEqual(status(CONTENT, moved, no_network).reason, "Signature does not match the enclosed key")
        noncanonical = SIDECAR.replace(b"p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=", b"p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh=")
        self.assertEqual(status(CONTENT, noncanonical, no_network).status, "Invalid")
        self.assertEqual(status(CONTENT, SIDECAR, lambda _: sdpp.Answer((), "secure")).status, "Unable to verify")
        self.assertEqual(status(CONTENT, SIDECAR, lambda _: sdpp.Answer((sdpp.revocation_txt_record(),), "insecure")).status,
                         "Revoked")
        stamped = (P["record"] + "; tst=" + STAMP["token_base64"] + "\n").encode()
        result = status(CONTENT, stamped, tsa_roots="public")
        self.assertEqual((result.status, result.time_evidence.status), ("Verified (DNSSEC)", "untrusted"))
        self.assertEqual(sdpp.verify(CONTENT).records[0].status, "Unsigned")
        self.assertFalse(sdpp.is_verified(sdpp.verify(CONTENT)))
        # A detached record moved into a PDF block does not verify with the pdf binding.
        pdf = next(c for c in EMBEDDED if c["binding"] == "pdf")
        unsigned, signed = base64.b64decode(pdf["unsigned_base64"]), base64.b64decode(pdf["signed_base64"])
        detached = sdpp.sign_detached(unsigned, "example.org", "key1", KEY, time=T)[:-1]
        forged = signed.replace(pdf["record"].encode(), detached)
        self.assertNotEqual(forged, signed)
        self.assertEqual(status(forged, None, no_network).reason, "Signature does not match the enclosed key")
        # A misplaced block is Invalid, not Unsigned.
        html = next(c for c in EMBEDDED if c["binding"] == "html")
        broken = base64.b64decode(html["signed_base64"]) + b"<p>after</p>\n"
        self.assertEqual(status(broken, None, no_network, filename="page.html").status, "Invalid")

    def test_dns_assurance_cases(self):
        other = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32).public_key().public_bytes_raw()
        for case in json.loads((FIX / "sdpp-dns-assurance-cases-00.json").read_bytes())["cases"]:
            with self.subTest(case=case["id"]):
                def resolve(name):
                    if (case.get("resolver_trusted") is False or case.get("transport") == "https-authentication-failed"
                            or case.get("dnssec_status") in ("bogus", "resolver-error")):
                        raise sdpp.DiscoveryError("Simulated discovery failure")
                    txt = {"different": (sdpp.dns_txt_record(other),), "p=": (sdpp.revocation_txt_record(),),
                           "invalid-base64": ("v=SDPP1; k=ed25519; p=!",), "missing": (),
                           "two-sdpp-candidates": SECURE.txt * 2}.get(case.get("key_record"), SECURE.txt)
                    state = case.get("dnssec_status")
                    return sdpp.Answer(txt, state if state in ("secure", "insecure") else "indeterminate")

                def confirm(domain, selector):
                    self.assertIn("https_key", case, "Unexpected publisher contact")
                    if case["https_key"] == "unavailable":
                        raise sdpp.DiscoveryError("Simulated HTTPS failure")
                    return sdpp.public_key(KEY) if case["https_key"] == "match" else other

                content = CONTENT + b"!" if case.get("digest") == "mismatch" else CONTENT
                report = sdpp.verify(content, sidecar=SIDECAR, lookup_txt=resolve, fetch_https_key=confirm)
                self.assertEqual(report.records[0].status, case["expect"].split(";")[0])
                if case.get("digest") == "mismatch":
                    self.assertEqual(report.key_lookups, 0)


class Timestamps(unittest.TestCase):
    def test_published_timestamp_example(self):
        token = base64.b64decode(STAMP["token_base64"])
        signature = base64.b64decode(P["signature_base64"])
        proof = sdpp.verify_timestamp(token, signature, STAMP["tsa_root_pem"])
        self.assertEqual(proof.time, STAMP["trusted_time"])
        self.assertIn("SDPP TEST ONLY", proof.authority)
        with self.assertRaises(sdpp.EvidenceError):
            sdpp.verify_timestamp(token, signature, "public")
        with self.assertRaises(ValueError):
            sdpp.load_tsa_roots(b"")
        stamped = (P["record"] + "; tst=" + STAMP["token_base64"] + "\n").encode()
        report = sdpp.verify(CONTENT, sidecar=stamped, tsa_roots=STAMP["tsa_root_pem"].encode(), lookup_txt=secure)
        evidence = report.records[0].time_evidence
        self.assertEqual((evidence.status, evidence.trusted_time), ("trusted", STAMP["trusted_time"]))
        self.assertEqual(sdpp.parse_record(stamped[:-1]).timestamp_tokens, (STAMP["token_base64"],))

    def test_request_and_attach_for_sidecar_and_embedded(self):
        root, reply = issue_chain()
        png = next(c for c in EMBEDDED if c["binding"] == "png")
        signed_png = base64.b64decode(png["signed_base64"])
        cosigned = sdpp.sign_embedded(signed_png, "example.com", "k2", sdpp.generate_key(), time=T)
        for target in (SIDECAR, signed_png, cosigned):
            with self.subTest(size=len(target)):
                query = sdpp.timestamp_request(target, record="last")
                out = sdpp.timestamp_attach(target, query, reply(query), root, record="last")
                report = sdpp.verify(out if target is not SIDECAR else CONTENT, sidecar=out if target is SIDECAR else None,
                                     tsa_roots=root, lookup_txt=lambda name: (
                                         SECURE if name.endswith("example.org") else sdpp.Answer((), "secure")))
                self.assertEqual(report.records[-1].time_evidence.trusted_time, GEN_TIME)
                if target is not SIDECAR:
                    self.assertEqual(sdpp.strip_embedded(out), base64.b64decode(png["unsigned_base64"]))
        with self.assertRaises(ValueError):
            sdpp.timestamp_request(SIDECAR.replace(b"t=1795284000", b"t=1795284001"))


class Embedded(unittest.TestCase):
    def test_all_embedded_vectors(self):
        self.assertEqual(list(sdpp.SUPPORTED_FORMATS), [c["binding"] for c in EMBEDDED])
        for case in EMBEDDED:
            with self.subTest(binding=case["binding"]):
                unsigned, signed = base64.b64decode(case["unsigned_base64"]), base64.b64decode(case["signed_base64"])
                name = NAMES.get(case["binding"])
                found = sdpp.extract_embedded(signed)
                self.assertEqual((found.format, found.content, found.payload),
                                 (case["binding"], unsigned, (case["record"] + "\n").encode()))
                self.assertEqual(sdpp.detect_format(signed), case["binding"])
                self.assertEqual(sdpp.strip_embedded(signed), unsigned)
                self.assertEqual(sdpp.verify(signed, lookup_txt=secure).records[0].status, "Verified (DNSSEC)")
                self.assertTrue(sdpp.verify_offline(signed)[0].valid)
                self.assertEqual(sdpp.sign_embedded(unsigned, "example.org", "key1", KEY, time=T, filename=name), signed)
                result = sdpp.sign_file(unsigned, "example.org", "key1", KEY, time=T, filename=name)
                self.assertEqual((result.mode, result.format, result.file, result.sidecar),
                                 ("embedded", case["binding"], signed, None))
                flipped = bytearray(signed)
                flipped[FLIP[case["binding"]](unsigned, signed)] ^= 0x01
                status = sdpp.verify(bytes(flipped), lookup_txt=secure).records[0].status
                self.assertEqual(status, "Invalid")

    def test_sign_file_falls_back_and_extract_of_other_files(self):
        self.assertIsNone(sdpp.extract_embedded(b"plain text"))
        self.assertIsNone(sdpp.detect_format(b"plain text", "notes.txt"))
        with self.assertRaises(sdpp.FormatError):
            sdpp.strip_embedded(b"plain text")
        result = sdpp.sign_file(b"plain text", "example.org", "key1", KEY, time=T)
        self.assertEqual((result.mode, result.format, result.file), ("detached", None, b"plain text"))
        self.assertTrue(sdpp.verify_offline(result.file, sidecar=result.sidecar)[0].valid)
        cosigned = sdpp.sign_detached(b"plain text", "example.com", "k2", sdpp.generate_key(), existing_sidecar=result.sidecar,
                                      source="https://example.com/notes.txt")
        lines = sdpp.parse_sidecar(cosigned)
        self.assertEqual(len(lines), 2)
        self.assertEqual(sdpp.parse_record(lines[1]).source, "https://example.com/notes.txt")
        png = base64.b64decode(next(c for c in EMBEDDED if c["binding"] == "png")["unsigned_base64"])
        self.assertEqual(sdpp.sign_file(png, "example.org", "key1", KEY, embed=False, time=T).mode, "detached")

    def test_sign_folder(self):
        png = base64.b64decode(next(c for c in EMBEDDED if c["binding"] == "png")["unsigned_base64"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "sub" / "image.png").write_bytes(png)
            (root / "notes.txt").write_bytes(b"hello")
            (root / ".hidden").write_bytes(b"skip")
            written = sdpp.sign_folder(root, "example.org", "key1", KEY)
            self.assertEqual(sorted(p.name for p in written), ["image.png", "notes.txt.sdpp"])
            self.assertEqual(sdpp.sign_folder(root, "example.org", "key1", KEY), [])
            self.assertTrue(sdpp.is_verified(sdpp.verify((root / "sub" / "image.png").read_bytes(), lookup_txt=secure)))
            self.assertTrue(sdpp.is_verified(sdpp.verify(b"hello", sidecar=(root / "notes.txt.sdpp").read_bytes(),
                                                         lookup_txt=secure)))


class Interop(unittest.TestCase):
    def test_facade_matches_reference_modules(self):
        sidecar = sdpp.sign_detached(b"data", "example.org", "key1", KEY, time=T)
        self.assertEqual(sidecar, core.sign(hashlib.sha256(b"data").digest(), KEY, "example.org", "key1", T))
        report = core.verify(hashlib.sha256(b"data").digest(), sidecar, secure, no_network)
        self.assertEqual(report.records[0].status, "Verified (DNSSEC)")


@unittest.skipUnless(os.environ.get("SDPP_LIVE") == "1", "set SDPP_LIVE=1 to run the live DNS/HTTPS check")
class Live(unittest.TestCase):
    def test_sdpp_net_dispatch(self):
        import httpx
        content = httpx.get("https://sdpp.net/examples/dispatch.txt").content
        sidecar = httpx.get("https://sdpp.net/examples/dispatch.txt.sdpp").content
        report = sdpp.verify(content, sidecar=sidecar)
        self.assertEqual([(r.status, r.domain, r.selector) for r in report.records],
                         [("Verified (DNS + HTTPS)", "sdpp.net", "demo1")])
        self.assertEqual(sdpp.lookup_key("sdpp.net", "demo1").state, "insecure")
        self.assertEqual(len(sdpp.fetch_https_key("sdpp.net", "demo1")), 32)


if __name__ == "__main__":
    unittest.main()
