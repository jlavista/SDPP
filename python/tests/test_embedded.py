import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sdpp import cli, core, embed
import embedded_fixture

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
VECTORS = json.loads((FIXTURES / "sdpp-embedded-vectors-00.json").read_bytes())
P = json.loads((FIXTURES / "sdpp-test-vectors-00.json").read_bytes())["positive"]
SECURE = core.Answer((P["dns_txt"],), "secure")
KEY = embedded_fixture.test_key()
CASES = {c["binding"]: (base64.b64decode(c["unsigned_base64"]), base64.b64decode(c["signed_base64"]))
         for c in VECTORS["cases"]}


def check(data: bytes, resolve=lambda name: SECURE) -> list[str]:
    try:
        found = embed.extract(data)
    except core.FormatError as exc:
        return [f"Invalid: {exc}"]
    if found is None or found.payload is None:
        return ["Unsigned"]
    report = core.verify(hashlib.sha256(found.content).digest(), found.payload, resolve,
                         lambda d, s: b"", None, found.binding)
    return [r.status for r in report.records]


def flip(data: bytes, at: int) -> bytes:
    return data[:at] + bytes([data[at] ^ 0x01]) + data[at + 1:]


class Embedded(unittest.TestCase):
    def test_committed_vectors_are_reproducible(self):
        self.assertEqual(embedded_fixture.build(), VECTORS)

    def test_round_trip_verifies_and_strips_to_the_original(self):
        for binding, (original, signed) in CASES.items():
            with self.subTest(binding=binding):
                found = embed.extract(signed)
                self.assertEqual((found.binding, found.content), (binding, original))
                self.assertEqual(check(signed), ["Verified (DNSSEC)"])
                self.assertEqual(check(original), ["Unsigned"])

    def test_one_changed_content_byte_fails(self):
        offsets = {"png": 40, "jpeg": len(CASES["jpeg"][1]) - 40, "pdf": 200,
                   "mp4": len(CASES["mp4"][0]) - 40, "mp3": 600}
        for binding, (_, signed) in CASES.items():
            with self.subTest(binding=binding):
                (status,) = check(flip(signed, offsets[binding]))
                self.assertTrue(status.startswith("Invalid"), status)

    def test_binding_name_prevents_replay_between_formats(self):
        for binding, (original, signed) in CASES.items():
            with self.subTest(binding=binding):
                found = embed.extract(signed)
                report = core.verify(hashlib.sha256(original).digest(), found.payload, lambda n: SECURE,
                                     lambda d, s: b"", None, "detached")
                self.assertEqual(report.records[0].reason, "Signature does not match the enclosed key")
        # A detached-binding record placed into an embedded block must not verify either.
        png = embed.BINDINGS[0].insert(CASES["png"][0], (P["record"] + "\n").encode())
        self.assertTrue(check(png)[0].startswith("Invalid"))

    def test_duplicate_and_misplaced_blocks_are_rejected(self):
        signed = {b: s for b, (_, s) in CASES.items()}
        payload = {b: embed.extract(s).payload for b, s in signed.items()}
        png_chunks = embed._png_chunks(signed["png"])
        sd = next(c for c in png_chunks if c[0] == embed.PNG_CHUNK)
        idat = next(c for c in png_chunks if c[0] == b"IDAT")
        chunk = signed["png"][sd[1]:sd[2]]
        moved = signed["png"][:sd[1]] + signed["png"][sd[2]:]
        moved = moved[:idat[1]] + chunk + moved[idat[1]:]
        jpeg_segs = embed._jpeg_segments(signed["jpeg"])
        block = next(s for s in jpeg_segs if embed._is_jpeg_block(signed["jpeg"], s))
        jpeg_block = signed["jpeg"][block[1]:block[2]]
        jpeg_moved = signed["jpeg"][:2] + jpeg_block + signed["jpeg"][2:block[1]] + signed["jpeg"][block[2]:]
        mp4_box = signed["mp4"][-(24 + len(payload["mp4"])):]
        ftyp_end = int.from_bytes(signed["mp4"][:4], "big")
        mp3_tags = embed._mp3_tags(signed["mp3"])
        mp3_tag = next(signed["mp3"][s:e] for s, e, p in mp3_tags if p is not None)
        bad = {
            "png duplicate": signed["png"][:sd[1]] + chunk + signed["png"][sd[1]:],
            "png before IDAT": moved,
            "jpeg duplicate": signed["jpeg"][:block[1]] + jpeg_block + signed["jpeg"][block[1]:],
            "jpeg before Exif": jpeg_moved,
            "pdf incremental update": signed["pdf"] + b"1 0 obj\n<< >>\nendobj\nxref\n0 1\n0000000000 65535 f \n"
                                                      b"trailer\n<< /Size 1 >>\nstartxref\n0\n%%EOF\n",
            "pdf framing": signed["pdf"].replace(b"%SDPP v=1", b"%SDPP  v=1"),
            "mp4 duplicate": signed["mp4"] + mp4_box,
            "mp4 not last": signed["mp4"][:ftyp_end] + mp4_box + signed["mp4"][ftyp_end:-len(mp4_box)],
            "mp3 duplicate": mp3_tag + signed["mp3"],
            "mp3 before original tag": mp3_tag + embed.extract(signed["mp3"]).content,
        }
        for name, data in bad.items():
            with self.subTest(case=name):
                (status,) = check(data)
                self.assertTrue(status.startswith("Invalid"), status)

    def test_co_signing_appends_a_record_over_the_same_content(self):
        other = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
        other_txt = core.KEY_PREFIX + core.b64(other.public_key().public_bytes_raw())
        resolve = lambda name: SECURE if name == "key1._sdpp.example.org" else core.Answer((other_txt,), "secure")
        for binding, (original, signed) in CASES.items():
            with self.subTest(binding=binding):
                both = embed.sign_embedded(signed, other, "partner.example", "audit1", 1795284001)
                self.assertEqual(embed.extract(both).content, original)
                self.assertEqual(check(both, resolve), ["Verified (DNSSEC)", "Verified (DNSSEC)"])

    def test_unsupported_inputs_are_refused_for_signing(self):
        pdf = embedded_fixture.sample_pdf()
        for name, data in {
            "text": b"hello",
            "encrypted pdf": pdf.replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R"),
            "signed pdf": pdf.replace(b"/Count 1", b"/Count 1 /ByteRange [0 1 2 3]"),
            "png trailing bytes": CASES["png"][0] + b"x",
            "mp4 size zero": CASES["mp4"][0] + b"\0\0\0\0free",
        }.items():
            with self.subTest(case=name):
                with self.assertRaises(core.FormatError):
                    embed.sign_embedded(data, KEY, "example.org", "key1", 1)

    @unittest.skipUnless(importlib.util.find_spec("pikepdf") and importlib.util.find_spec("reportlab")
                         and importlib.util.find_spec("pypdf"), "PDF corpus needs pikepdf, pypdf and reportlab")
    def test_pdf_profile_against_real_producers(self):
        import warnings
        import pikepdf
        from pypdf import PdfReader
        import pdf_corpus

        def qpdf_problems(data: bytes) -> list[str]:
            with pikepdf.open(io.BytesIO(data), attempt_recovery=False) as pdf:
                return [p.split(": ", 1)[-1] for p in pdf.check_pdf_syntax() + pdf.get_warnings()]
        for name, data, expected in pdf_corpus.corpus():
            with self.subTest(pdf=name):
                if not expected:
                    with self.assertRaises(core.FormatError):
                        embed.sign_embedded(data, KEY, "example.org", "key1", 1)
                    continue
                signed = embed.sign_embedded(data, KEY, "example.org", "key1", 1)
                self.assertEqual(check(signed), ["Verified (DNSSEC)"])
                # Signing adds no qpdf warnings, needs no repair, and pypdf strict mode reads the same pages.
                self.assertEqual(qpdf_problems(signed), qpdf_problems(data))
                with warnings.catch_warnings():
                    warnings.simplefilter("error")
                    self.assertEqual(len(PdfReader(io.BytesIO(signed), strict=True).pages),
                                     len(PdfReader(io.BytesIO(data), strict=True).pages))

    def test_pdf_block_tokens_cannot_form_pdf_syntax(self):
        # Every whitespace-separated token in the block starts with % or contains =, so even a
        # repairing reader scanning for "N G obj", xref, trailer or stream keywords finds none.
        signed = CASES["pdf"][1]
        start = signed.index(embed.PDF_BEGIN)
        end = signed.index(embed.PDF_END) + len(embed.PDF_END)
        for token in signed[start:end].split():
            self.assertTrue(token.startswith(b"%") or b"=" in token, token)

    def test_cli_embed_verify_and_strip(self):
        def invoke(*args):
            out = io.StringIO()
            with patch("sys.argv", ["sdpp", *map(str, args)]), redirect_stdout(out), redirect_stderr(io.StringIO()):
                return cli.main(), out.getvalue()
        pem = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(b"unit-test"))
        with tempfile.TemporaryDirectory() as work, patch.object(cli, "getpass", return_value="unit-test"), \
                patch.object(cli, "lookup", return_value=SECURE):
            key, photo = Path(work) / "k.pem", Path(work) / "photo.png"
            key.write_bytes(pem)
            photo.write_bytes(CASES["png"][0])
            self.assertEqual(invoke("sign", photo, "--embed", "--key", key, "--domain", "example.org",
                                    "--selector", "key1")[0], 0)
            signed = Path(work) / "photo-signed.png"
            status, out = invoke("verify", signed)
            self.assertEqual((status, json.loads(out)["binding"]), (0, "png"))
            self.assertEqual(json.loads(out)["records"][0]["status"], "Verified (DNSSEC)")
            self.assertEqual(invoke("strip", signed, "--out", Path(work) / "orig.png")[0], 0)
            self.assertEqual((Path(work) / "orig.png").read_bytes(), CASES["png"][0])
            self.assertEqual(json.loads(invoke("verify", photo)[1])["records"][0]["status"], "Unsigned")

    def test_cli_reads_passphrase_from_environment_without_prompting(self):
        def invoke(*args):
            with patch("sys.argv", ["sdpp", *map(str, args)]), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main()
        pem = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(b"ci-secret"))
        with tempfile.TemporaryDirectory() as work, patch.object(cli, "getpass", side_effect=AssertionError("prompted")):
            key, doc = Path(work) / "k.pem", Path(work) / "report.txt"
            key.write_bytes(pem)
            doc.write_bytes(b"quarterly report\n")
            opts = ["--key", key, "--domain", "example.org", "--selector", "key1", "--passphrase-env", "SDPP_TEST_PASS"]
            with patch.dict("os.environ", {}, clear=False):
                self.assertEqual(invoke("sign", doc, *opts), 2)  # variable missing
            with patch.dict("os.environ", {"SDPP_TEST_PASS": "ci-secret"}):
                self.assertEqual(invoke("sign", doc, *opts), 0)
            record = core.parse((Path(work) / "report.txt.sdpp").read_text().rstrip("\n"))
            self.assertEqual(record.digest, hashlib.sha256(b"quarterly report\n").digest())

    def test_sign_folder_signs_only_what_needs_it(self):
        other = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "reports").mkdir()
            (root / "reports" / "q4.txt").write_bytes(b"revenue $12.4M\n")
            (root / "photo.png").write_bytes(CASES["png"][0])
            (root / "release.pdf").write_bytes(CASES["pdf"][0])
            (root / "broken.pdf").write_bytes(b"%PDF-1.7\nnot really a pdf\n")
            (root / ".hidden").write_bytes(b"skip me")

            signed = cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True)
            names = sorted(p.relative_to(root).as_posix() for p in signed)
            self.assertEqual(names, ["broken.pdf.sdpp", "photo.png", "release.pdf", "reports/q4.txt.sdpp"])
            self.assertFalse((root / ".hidden.sdpp").exists())
            self.assertEqual(check((root / "photo.png").read_bytes()), ["Verified (DNSSEC)"])
            self.assertEqual(check((root / "release.pdf").read_bytes()), ["Verified (DNSSEC)"])

            # A second run changes nothing; a changed file gets a fresh signature without its stale record.
            self.assertEqual(cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True), [])
            (root / "reports" / "q4.txt").write_bytes(b"revenue $19.4M\n")
            self.assertEqual(cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True), [root / "reports" / "q4.txt.sdpp"])
            lines = core.split_sidecar((root / "reports" / "q4.txt.sdpp").read_bytes())
            self.assertEqual(len(lines), 1)
            self.assertEqual(core.parse(lines[0].decode()).digest, hashlib.sha256(b"revenue $19.4M\n").digest())

            # Another domain co-signs the same folder; the first domain's current records are kept.
            cli.sign_folder(root, other, "partner.example", "audit1", embed_files=True)
            payload = embed.extract((root / "photo.png").read_bytes()).payload
            self.assertEqual(len(core.split_sidecar(payload)), 2)
            self.assertEqual(len(core.split_sidecar((root / "reports" / "q4.txt.sdpp").read_bytes())), 2)

            # Migrating a previously detached-signed file to --embed removes our superseded .sdpp sidecar,
            # while leaving another domain's valid detached sidecar intact.
            detached = root / "migrated.pdf"
            detached.write_bytes(CASES["pdf"][0])
            cli.sign_folder(root, KEY, "example.org", "key1", embed_files=False)
            self.assertTrue((root / "migrated.pdf.sdpp").exists())
            cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True)
            self.assertFalse((root / "migrated.pdf.sdpp").exists())
            self.assertEqual(check(detached.read_bytes()), ["Verified (DNSSEC)"])

            shared = root / "shared.png"
            shared.write_bytes(CASES["png"][0])
            cli.sign_folder(root, other, "partner.example", "audit1", embed_files=False)
            self.assertTrue((root / "shared.png.sdpp").exists())
            with redirect_stderr(io.StringIO()):
                cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True)
            self.assertTrue((root / "shared.png.sdpp").exists())
            self.assertEqual(check(shared.read_bytes()), ["Verified (DNSSEC)"])


if __name__ == "__main__":
    unittest.main()
