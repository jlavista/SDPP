import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from asn1crypto import cms, tsp
from sdpp import cli, core, timestamps
from timestamp_fixture import GEN_TIME, issue_chain

FIX = Path(__file__).resolve().parents[2] / "fixtures"
P = json.loads((FIX / "sdpp-test-vectors-00.json").read_bytes())["positive"]
SAMPLE = json.loads((FIX / "sdpp-timestamp-example-00.json").read_bytes())
SIG = base64.b64decode(P["signature_base64"])


class Timestamps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, reply = issue_chain()
        cls.reply = staticmethod(reply)
        cls.validate = staticmethod(timestamps.validator(timestamps.load_roots(cls.root)))

    def test_published_vector_and_earliest_valid_evidence(self):
        anchor = timestamps.load_roots(SAMPLE["tsa_root_pem"].encode())
        self.assertEqual(hashlib.sha256(SIG).hexdigest(), SAMPLE["signature_imprint_sha256"])
        self.assertEqual(timestamps.validator(anchor)(base64.b64decode(SAMPLE["token_base64"]), SIG)[0], SAMPLE["trusted_time"])
        query = timestamps.request(SIG)
        tokens = [timestamps.response_token(self.reply(query, t, v2), query, SIG) for t, v2 in
                  [(GEN_TIME + 300, True), (GEN_TIME, False)]]
        line = P["record"] + "; tst=!; tst=" + SAMPLE["token_base64"] + "".join("; tst=" + core.b64(t) for t in tokens)
        record = core.parse(line)
        self.assertEqual(record.unsigned, core.parse(P["record"]).unsigned)
        self.assertEqual(core.check_time(record, None).status, "not checked")
        self.assertEqual(core.check_time(core.parse(P["record"]), self.validate).status, "absent")
        for state, txt, expected in [("secure", (P["dns_txt"],), "Verified (DNSSEC)"),
                                     ("secure", (core.KEY_PREFIX,), "Revoked"), ("secure", (), "Unable to verify"),
                                     ("indeterminate", (core.KEY_PREFIX,), "Unable to verify")]:
            with self.subTest(expected=expected):
                result = core.verify(base64.b64decode(P["content_hash_base64"]), (line + "\n").encode(),
                                     lambda _: core.Answer(txt, state), lambda *_: self.fail(), self.validate).records[0]
                self.assertEqual(result.status, expected)
                self.assertEqual((result.time_evidence.tokens, result.time_evidence.trusted_time), (4, GEN_TIME))
        invalid = core.verify(bytes(32), (line + "\n").encode(), lambda *_: self.fail(), lambda *_: self.fail(), lambda *_: self.fail())
        self.assertEqual((invalid.records[0].status, invalid.records[0].time_evidence), ("Invalid", None))

    def test_imprint_cms_signature_ca_eku_and_historical_validity(self):
        query = timestamps.request(SIG)
        token = timestamps.response_token(self.reply(query), query, SIG)
        bad = cms.ContentInfo.load(token)
        signer = bad["content"]["signer_infos"][0]
        signature = signer["signature"].native
        signer["signature"] = bytes([signature[0] ^ 1]) + signature[1:]
        other_root, other_reply = issue_chain(eku_critical=False)
        outside = timestamps.response_token(self.reply(query, 1893456000), query, SIG)
        for validator, raw, selected in [
                (self.validate, token, bytes(64)), (self.validate, bad.dump(), SIG), (self.validate, outside, SIG),
                (self.validate, base64.b64decode(SAMPLE["token_base64"]), SIG), (self.validate, token + b"extra", SIG),
                (timestamps.validator(timestamps.load_roots(other_root)),
                 timestamps.response_token(other_reply(query), query, SIG), SIG)]:
            with self.subTest(token_size=len(raw)):
                with self.assertRaises(core.EvidenceError):
                    validator(raw, selected)
        r = core.parse(P["record"] + "; tst=" + core.b64(bad.dump()))
        self.assertEqual(core.check_time(r, self.validate).status, "untrusted")

    def test_cli_timestamp_exchange_selects_line_matches_nonce_and_preserves_input(self):
        def invoke(*args):
            output = io.StringIO()
            with patch("sys.argv", ["sdpp", *map(str, args)]), redirect_stderr(output), redirect_stdout(output):
                return cli.main(), output.getvalue()
        with tempfile.TemporaryDirectory() as work:
            sidecar, query, response, root, target, file = [Path(work) / n for n in ("in.sdpp", "req", "res", "ca", "out.sdpp", "file")]
            original = ("v=2; independent\n" + P["record"] + "\n").encode()
            sidecar.write_bytes(original)
            root.write_bytes(self.root)
            file.write_bytes(bytes.fromhex(P["content_hex"]))
            request_args = ["timestamp-request", sidecar, "--record", "2", "--out", query]
            attach_args = ["timestamp-attach", sidecar, "--record", "2", "--request", query,
                           "--response", response, "--tsa-ca", root, "--out", target]
            self.assertEqual(invoke(*request_args)[0], 0)
            req = tsp.TimeStampReq.load(query.read_bytes())
            self.assertTrue(req["cert_req"].native)
            self.assertEqual(req["message_imprint"]["hashed_message"].native, hashlib.sha256(SIG).digest())
            response.write_bytes(self.reply(timestamps.request(SIG)))
            self.assertEqual(invoke(*attach_args)[0], 2)
            self.assertFalse(target.exists())
            response.write_bytes(self.reply(query.read_bytes()))
            self.assertEqual(invoke(*attach_args)[0], 0)
            self.assertEqual(invoke(*attach_args)[0], 2)
            self.assertEqual(sidecar.read_bytes(), original)
            self.assertTrue(target.read_bytes().startswith(original[:-1] + b"; tst="))
            with patch.object(cli, "lookup", return_value=core.Answer((P["dns_txt"],), "insecure")), \
                 patch.object(cli, "publisher_key", return_value=base64.b64decode(P["public_key_base64"])):
                code, text = invoke("verify", file, "--sidecar", target, "--tsa-ca", root)
                self.assertEqual(code, 1)  # The independent future-version record is unsupported.
                r = json.loads(text)["records"][1]
                self.assertEqual((r["status"], r["time_evidence"]["trusted_time"]), ("Verified (DNS + HTTPS)", GEN_TIME))
