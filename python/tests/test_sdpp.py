import base64
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dns.edns
import dns.flags
import dns.message
import dns.rrset
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sdpp import cli, core, doh
from wire_fixture import opt_out_packets

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
V = json.loads((FIXTURES / "sdpp-test-vectors-00.json").read_bytes())
P = V["positive"]
CONTENT = bytes.fromhex(P["content_hex"])
DIGEST = hashlib.sha256(CONTENT).digest()
SIDECAR = (P["record"] + "\n").encode()
SECURE = core.Answer((P["dns_txt"],), "secure")
PUBLIC = base64.b64decode(P["public_key_base64"])
OTHER = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32).public_key().public_bytes_raw()


class Conformance(unittest.TestCase):
    def test_exact_signing_and_crypto_vectors(self):
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(P["seed_hex"]))
        self.assertEqual(core.sign(DIGEST, key, "example.org", "key1", 1795284000), SIDECAR)
        for t in V["strict_ed25519_negative_tests"]:
            with self.subTest(case=t["id"]):
                self.assertFalse(core.strict_verify(base64.b64decode(t["public_key_base64"]),
                                                   base64.b64decode(t["signature_base64"]), bytes.fromhex(t["message_hex"])))
        for t in json.loads((FIXTURES / "ed25519-boundaries.json").read_bytes())["tests"]:
            with self.subTest(case=t["name"]):
                self.assertEqual(core.strict_verify(bytes.fromhex(t["key"]), bytes.fromhex(t["sig"]), t["msg"].encode()), t["accept"])

    def test_dns_assurance_cases(self):
        for case in json.loads((FIXTURES / "sdpp-dns-assurance-cases-00.json").read_bytes())["cases"]:
            with self.subTest(case=case["id"]):
                def resolve(name):
                    self.assertEqual(name + ".", P["dns_owner"])
                    if (case.get("resolver_trusted") is False or case.get("transport") == "https-authentication-failed"
                            or case.get("dnssec_status") in ("bogus", "resolver-error")):
                        raise core.DiscoveryError("Simulated discovery failure")
                    txt = {"different": (core.KEY_PREFIX + core.b64(OTHER),), "p=": (core.KEY_PREFIX,), "invalid-base64": (core.KEY_PREFIX + "!",),
                           "missing": (), "two-sdpp-candidates": SECURE.txt * 2}.get(case.get("key_record"), SECURE.txt)
                    state = case.get("dnssec_status")
                    return core.Answer(txt, state if state in ("secure", "insecure") else "indeterminate")
                def confirm(domain, selector):
                    self.assertEqual((domain, selector), ("example.org", "key1"))
                    self.assertIn("https_key", case, "Unexpected publisher contact")
                    if case["https_key"] == "unavailable":
                        raise core.DiscoveryError("Simulated HTTPS failure")
                    return PUBLIC if case["https_key"] == "match" else OTHER
                changed = case.get("digest") == "mismatch"
                report = core.verify(bytes(32) if changed else DIGEST, SIDECAR, resolve, confirm)
                self.assertEqual(report.records[0].status, case["expect"].split(";")[0])
                self.assertEqual(report.key_lookups, 0 if changed else 1)
                self.assertEqual(report.https_lookups, int("https_key" in case))

    def test_framing_records_and_lookup_order(self):
        for data, status in [(None, "Unsigned"), (b"", "Invalid"), (SIDECAR[:-1], "Invalid"),
                             (SIDECAR.replace(b"\n", b"\r\n"), "Invalid"), (SIDECAR * 33, "Invalid"),
                             (b"v=2; other\n", "Unable to verify"), (SIDECAR.replace(b"ed25519-sha256", b"future"), "Invalid"),
                             (SIDECAR.replace(b"example.org", b"xn--a.org"), "Invalid"),
                             (SIDECAR.replace(b"; p=" + P["public_key_base64"].encode(), b""), "Invalid"),
                             (SIDECAR.replace(P["public_key_base64"].encode(), core.b64(OTHER).encode()), "Invalid")]:
            with self.subTest(status=status):
                report = core.verify(DIGEST, data, lambda _: self.fail("Unexpected DNS lookup"),
                                     lambda *_: self.fail("Unexpected HTTPS lookup"))
                self.assertEqual(report.records[0].status, status)
        data = SIDECAR + b"bad\n" + SIDECAR.replace(b"1795284000", b"1795284001") + SIDECAR
        report = core.verify(DIGEST, data, lambda _: SECURE, lambda *_: self.fail("Unexpected HTTPS lookup"))
        self.assertEqual([r.status for r in report.records], ["Verified (DNSSEC)", "Invalid", "Invalid", "Verified (DNSSEC)"])
        self.assertEqual(report.key_lookups, 1)

    def test_version_envelope_and_complete_record_bound(self):
        for case in V["version_envelopes"]:
            with self.subTest(case=case):
                result = core.verify(DIGEST, (case["record"] + "\n").encode(), lambda *_: self.fail(), lambda *_: self.fail())
                self.assertEqual(result.records[0].status, case["expected"])
        prefix = SIDECAR[:-1] + b"; tst="
        longest = prefix + b"!" * (32768 - len(prefix))
        verify = lambda data: core.verify(DIGEST, data, lambda _: SECURE, lambda *_: self.fail())
        self.assertEqual(verify((longest + b"\n") * 32).records[-1].status, "Verified (DNSSEC)")
        self.assertEqual(verify(longest + b"!\n").records[0].status, "Invalid")
        for suffix in (b"; p=other", b"; tst=AA==; b=extra", b"; tst=", b"; tst=has space"):
            self.assertEqual(verify(SIDECAR[:-1] + suffix + b"\n").records[0].status, "Invalid")

    def test_wire_reply_errors_alias_and_chunked_txt(self):
        name = P["dns_owner"]
        query = dns.message.make_query(name, "TXT", id=0, want_dnssec=True)
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AD | dns.flags.RA
        response.answer.extend([dns.rrset.from_text(name, 60, "IN", "CNAME", "alias.example.org."),
                                dns.rrset.from_text("alias.example.org.", 60, "IN", "TXT",
                                                    f'"{P["dns_txt"][:6]}" "{P["dns_txt"][6:]}"')])
        self.assertEqual(doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire())), SECURE)
        wrong = dns.message.make_query("wrong.example.org.", "TXT", id=0)
        with self.assertRaises(core.DiscoveryError):
            doh.read_response(wrong, response.to_wire())
        response.use_edns(options=[dns.edns.EDEOption(dns.edns.EDECode.DNSSEC_BOGUS)])
        with self.assertRaises(core.DiscoveryError):
            doh.read_response(query, response.to_wire())
        response.use_edns(options=[dns.edns.EDEOption(dns.edns.EDECode.STALE_ANSWER)])
        with self.assertRaises(core.DiscoveryError):
            doh.read_response(query, response.to_wire())
        response.use_edns(options=[dns.edns.EDEOption(dns.edns.EDECode.SYNTHESIZED, "Result from negative cache")])
        self.assertEqual(doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire())), SECURE)

    def test_confirmed_unsigned_requires_a_zone_cut_not_merely_clear_ad(self):
        zone = dns.name.from_text("example.org")
        name = dns.name.from_text(P["dns_owner"])
        def resolver(proven, zone_cut=True):
            def query(qname, qtype):
                reply = dns.message.make_response(dns.message.make_query(qname, qtype))
                def rr(owner):
                    return dns.rrset.from_text(owner, 60, "IN", "SOA", "ns.example. hostmaster.example. 1 1 1 1 1")
                if qtype == "SOA" and qname == name:
                    reply.authority.append(rr(zone))
                elif qtype == "DS" and qname == zone:
                    reply.authority.append(rr("org."))
                    if proven: reply.flags |= dns.flags.AD
                elif qtype == "SOA" and qname == zone and zone_cut:
                    reply.answer.append(rr(zone))
                return reply
            return query
        self.assertTrue(doh.unsigned_delegation(name, resolver(True)))
        self.assertFalse(doh.unsigned_delegation(name, resolver(False)))
        self.assertFalse(doh.unsigned_delegation(name, resolver(True, False)))

    def test_opt_out_requires_a_valid_proof_and_authenticated_parent_key(self):
        zone, parent = dns.name.from_text("example.org."), dns.name.from_text("org.")
        for algorithm in (8, 13):
            with self.subTest(algorithm=algorithm):
                denial, keys = opt_out_packets(algorithm)
                self.assertTrue(doh.authenticated_opt_out(denial, zone, parent, keys))
                keys.flags &= ~dns.flags.AD
                self.assertFalse(doh.authenticated_opt_out(denial, zone, parent, keys))
                keys.flags |= dns.flags.AD
                sigset = denial.authority[-1]
                denial.authority[-1] = dns.rrset.from_rdata(sigset.name, 60, sigset[0].replace(signature=b"\0" * len(sigset[0].signature)))
                self.assertFalse(doh.authenticated_opt_out(denial, zone, parent, keys))

    def test_publisher_request_pins_public_address_and_rejects_bad_responses(self):
        address = [(2, 1, 6, "", ("9.9.9.9", 443))]
        for status, media, body, valid in [(200, "text/plain", P["https_body"].encode(), True),
                                          (302, "text/plain", b"", False), (200, "text/html", b"", False),
                                          (200, "text/plain", b"x" * 47, False), (200, "text/plain", b"bad", False)]:
            with self.subTest(status=status, media=media, size=len(body)):
                def serve(request):
                    self.assertEqual(str(request.url), "https://9.9.9.9/.well-known/sdpp/key1.txt")
                    self.assertEqual(request.headers["host"], "example.org")
                    self.assertEqual(request.extensions["sni_hostname"], "example.org")
                    self.assertNotIn("cookie", request.headers)
                    return httpx.Response(status, headers={"Content-Type": media}, stream=httpx.ByteStream(body))
                client = httpx.Client(transport=httpx.MockTransport(serve))
                with patch.object(doh.socket, "getaddrinfo", return_value=address), patch.object(doh.httpx, "Client", return_value=client):
                    if valid: self.assertEqual(doh.publisher_key("example.org", "key1"), PUBLIC)
                    else:
                        with self.assertRaises(core.DiscoveryError): doh.publisher_key("example.org", "key1")
        with patch.object(doh.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaisesRegex(core.DiscoveryError, "not public"): doh.publisher_key("example.org", "key1")

    def test_cli_encrypted_key_sign_and_verify(self):
        def invoke(*args):
            out = io.StringIO()
            with patch("sys.argv", ["sdpp", *map(str, args)]), redirect_stdout(out), redirect_stderr(io.StringIO()):
                return cli.main(), out.getvalue()
        with tempfile.TemporaryDirectory() as work, patch.object(cli, "getpass", return_value="ephemeral-unit-test"):
            key, file = Path(work) / "test.pem", Path(work) / "sample"
            file.write_bytes(CONTENT)
            opts = ["--key", key, "--domain", "unit.example", "--selector", "unit"]
            public_file = Path(work) / "unit.txt"
            status, txt = invoke("keygen", *opts, "--https-out", public_file)
            self.assertEqual(status, 0)
            self.assertIn(b"ENCRYPTED PRIVATE KEY", key.read_bytes())
            self.assertEqual(invoke("keygen", *opts)[0], 2)
            self.assertEqual(invoke("sign", *opts, file, "--source", "https://unit.example/file")[0], 0)
            self.assertEqual(invoke("sign", *opts, file)[0], 2)
            answer = core.Answer((txt.split('"')[1],), "insecure")
            with patch.object(cli, "lookup", return_value=answer) as resolver, patch.object(
                    cli, "publisher_key", return_value=core.key_from_https(public_file.read_bytes())) as publisher:
                status, result = invoke("verify", file)
                self.assertEqual(status, 0)
                self.assertEqual(json.loads(result)["records"][0]["status"], "Verified (DNS + HTTPS)")
                file.write_bytes(CONTENT + b"!")
                self.assertEqual(invoke("verify", file)[0], 1)
                resolver.assert_called_once_with("unit._sdpp.unit.example", "cloudflare")
                publisher.assert_called_once_with("unit.example", "unit")
