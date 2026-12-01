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


def check(data: bytes, resolve=lambda name: SECURE, filename: str | None = None) -> list[str]:
    try:
        found = embed.extract(data, filename=filename)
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
        offsets = {
            "png": 40,
            "jpeg": len(CASES["jpeg"][1]) - 40,
            "webp": 24,
            "gif": 24,
            "pdf": 200,
            "mov": len(CASES["mov"][0]) - 40,
            "mp4": len(CASES["mp4"][0]) - 40,
            "webm": 80,
            "mp3": 600,
            "docx": 100,
            "xlsx": 100,
            "pptx": 100,
            "html": 60,
            "js": 20,
            "css": 15,
            "json": 12,
        }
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
        # Cross-container replay between sibling bindings (MOV<->MP4, DOCX<->XLSX) must fail.
        mov_payload = embed.extract(CASES["mov"][1]).payload
        mp4_with_mov = next(b for b in embed.BINDINGS if b.name == "mp4").insert(CASES["mp4"][0], mov_payload)
        self.assertTrue(check(mp4_with_mov)[0].startswith("Invalid"))
        docx_payload = embed.extract(CASES["docx"][1]).payload
        xlsx_with_docx = next(b for b in embed.BINDINGS if b.name == "xlsx").insert(CASES["xlsx"][0], docx_payload)
        self.assertTrue(check(xlsx_with_docx)[0].startswith("Invalid"))

    def test_duplicate_and_misplaced_blocks_are_rejected(self):
        signed = {b: s for b, (_, s) in CASES.items()}
        orig = {b: u for b, (u, _) in CASES.items()}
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
        webp_chunks = embed._webp_chunks(signed["webp"])
        webp_sd = next(c for c in webp_chunks if c[0] == embed.WEBP_CHUNK)
        webp_raw = signed["webp"][webp_sd[1]:webp_sd[2]]
        webp_dup_size = (int.from_bytes(signed["webp"][4:8], "little") + len(webp_raw)).to_bytes(4, "little")
        webp_dup = b"RIFF" + webp_dup_size + signed["webp"][8:] + webp_raw
        webp_moved = b"RIFF" + signed["webp"][4:12] + webp_raw + signed["webp"][12:webp_sd[1]]
        gif_trailer, gif_blocks = embed._gif_blocks(signed["gif"])
        gif_sd = next(b for b in gif_blocks if b[0] == "sdpp")
        gif_raw = signed["gif"][gif_sd[1]:gif_sd[2]]
        gif_img = next(b for b in gif_blocks if b[0] == "img")
        gif_dup = signed["gif"][:gif_sd[1]] + gif_raw + signed["gif"][gif_sd[1]:]
        gif_moved = signed["gif"][:gif_img[1]] + gif_raw + signed["gif"][gif_img[1]:gif_sd[1]] + signed["gif"][gif_sd[2]:]
        gif_noncanon = orig["gif"][:-1] + b"\x21\xff\x0b" + embed.GIF_APP_ID + bytes([10]) + payload["gif"][:10] + bytes([len(payload["gif"]) - 10]) + payload["gif"][10:] + b"\x00\x3b"
        mov_box = signed["mov"][-(24 + len(payload["mov"])):]
        mov_ftyp_end = int.from_bytes(signed["mov"][:4], "big")
        mp4_box = signed["mp4"][-(24 + len(payload["mp4"])):]
        ftyp_end = int.from_bytes(signed["mp4"][:4], "big")
        webm_void = signed["webm"][len(orig["webm"]):]
        mp3_tags = embed._mp3_tags(signed["mp3"])
        mp3_tag = next(signed["mp3"][s:e] for s, e, p in mp3_tags if p is not None)
        _, docx_eocd, docx_com = embed._ooxml_parse(signed["docx"], "docx")
        docx_dup_com = docx_com + docx_com
        docx_dup = signed["docx"][:docx_eocd + 20] + len(docx_dup_com).to_bytes(2, "little") + docx_dup_com
        docx_trail_com = docx_com + b"extra"
        docx_trail = signed["docx"][:docx_eocd + 20] + len(docx_trail_com).to_bytes(2, "little") + docx_trail_com
        html_block = signed["html"][len(orig["html"]):]
        js_block = signed["js"][len(orig["js"]):]
        css_block = signed["css"][len(orig["css"]):]
        json_rec = payload["json"].decode("ascii").rstrip("\n")
        bad = {
            "png duplicate": signed["png"][:sd[1]] + chunk + signed["png"][sd[1]:],
            "png before IDAT": moved,
            "jpeg duplicate": signed["jpeg"][:block[1]] + jpeg_block + signed["jpeg"][block[1]:],
            "jpeg before Exif": jpeg_moved,
            "webp duplicate": webp_dup,
            "webp before VP8L": webp_moved,
            "gif duplicate": gif_dup,
            "gif before image": gif_moved,
            "gif non-canonical subblocks": gif_noncanon,
            "pdf incremental update": signed["pdf"] + b"1 0 obj\n<< >>\nendobj\nxref\n0 1\n0000000000 65535 f \n"
                                                      b"trailer\n<< /Size 1 >>\nstartxref\n0\n%%EOF\n",
            "pdf framing": signed["pdf"].replace(b"%SDPP v=1", b"%SDPP  v=1"),
            "mov duplicate": signed["mov"] + mov_box,
            "mov not last": signed["mov"][:mov_ftyp_end] + mov_box + signed["mov"][mov_ftyp_end:-len(mov_box)],
            "mp4 duplicate": signed["mp4"] + mp4_box,
            "mp4 not last": signed["mp4"][:ftyp_end] + mp4_box + signed["mp4"][ftyp_end:-len(mp4_box)],
            "webm duplicate": signed["webm"] + webm_void,
            "mp3 duplicate": mp3_tag + signed["mp3"],
            "mp3 before original tag": mp3_tag + embed.extract(signed["mp3"]).content,
            "docx duplicate comment": docx_dup,
            "docx trailing comment": docx_trail,
            "html duplicate": signed["html"] + html_block,
            "html trailing bytes": signed["html"] + b"<!-- extra -->",
            "js duplicate": signed["js"] + js_block,
            "js trailing bytes": signed["js"] + b"console.log(1);\n",
            "js bad line framing": signed["js"].replace(b"//SDPP v=1", b"//SDPP  v=1"),
            "css duplicate": signed["css"] + css_block,
            "css trailing bytes": signed["css"] + b"body{}\n",
            "json duplicate key": signed["json"].replace(b"}]", b"}]").replace(b',"$sdpp":[', b',"$sdpp":["x"],"$sdpp":['),
            "json not last": f'{{"$sdpp":["{json_rec}"],"company":"Acme Corp"}}'.encode(),
            "json empty array": b'{"company":"Acme Corp","$sdpp":[]}',
            "json non-canonical space": signed["json"].replace(b',"$sdpp":[', b', "$sdpp": ['),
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
        import zipfile
        pdf = embedded_fixture.sample_pdf()
        plain_zip_buf = io.BytesIO()
        with zipfile.ZipFile(plain_zip_buf, "w") as zf:
            zf.writestr("hello.txt", b"not ooxml")
        signed_docx_buf = io.BytesIO()
        with zipfile.ZipFile(signed_docx_buf, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/document.xml", b"<w:document/>")
            zf.writestr("_xmlsignatures/sig1.xml", b"<Signature/>")
        ambig_ooxml_buf = io.BytesIO()
        with zipfile.ZipFile(ambig_ooxml_buf, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/document.xml", b"<w:document/>")
            zf.writestr("xl/workbook.xml", b"<workbook/>")
        # Construct an encrypted ZIP flag on a valid DOCX
        enc_docx = bytearray(CASES["docx"][0])
        _, eocd, _ = embed._ooxml_parse(bytes(enc_docx), "docx")
        cd_off = int.from_bytes(enc_docx[eocd + 16:eocd + 20], "little")
        enc_docx[cd_off + 8] |= 0x01
        # Matroska EBML header (DocType "matroska" instead of "webm")
        mkv = CASES["webm"][0].replace(b"\x42\x82\x84webm", b"\x42\x82\x88matroska")
        mkv = mkv[:4] + bytes([mkv[4] + 4]) + mkv[5:]
        cases: list[tuple[str, bytes, str | None]] = [
            ("text", b"hello", "notes.txt"),
            ("encrypted pdf", pdf.replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R"), "a.pdf"),
            ("signed pdf", pdf.replace(b"/Count 1", b"/Count 1 /ByteRange [0 1 2 3]"), "a.pdf"),
            ("png trailing bytes", CASES["png"][0] + b"x", "a.png"),
            ("webp trailing bytes", CASES["webp"][0] + b"x", "a.webp"),
            ("gif trailing bytes", CASES["gif"][0] + b"x", "a.gif"),
            ("mov size zero", CASES["mov"][0] + b"\0\0\0\0free", "a.mov"),
            ("mp4 size zero", CASES["mp4"][0] + b"\0\0\0\0free", "a.mp4"),
            ("mkv doctype", mkv, "a.mkv"),
            ("plain zip", plain_zip_buf.getvalue(), "a.zip"),
            ("ooxml with xmlsignatures", signed_docx_buf.getvalue(), "a.docx"),
            ("ambiguous ooxml", ambig_ooxml_buf.getvalue(), "a.docx"),
            ("encrypted docx", bytes(enc_docx), "a.docx"),
            ("polyglot prefixed docx", b"JUNK" + CASES["docx"][0], "a.docx"),
            ("html fragment", b"<div>hello</div>", "a.html"),
            ("html unclosed comment", b"<!DOCTYPE html><html><!-- open</html>", "a.html"),
            ("html unclosed script", b"<!DOCTYPE html><html><script>alert(1)</html>", "a.html"),
            ("html trailing text", b"<!DOCTYPE html><html></html>extra", "a.html"),
            ("js unclosed block comment", b"const x = 1; /* open", "a.js"),
            ("js unclosed string", b'const x = "open', "a.js"),
            ("js unclosed template", b"const x = `open ${1}", "a.js"),
            ("css unclosed comment", b"body { color: red; } /* open", "a.css"),
            ("css unbalanced brace", b"body { color: red;", "a.css"),
            ("css trailing escape", b"body { color: red; }\\", "a.css"),
            ("json array root", b"[1, 2, 3]\n", "a.json"),
            ("json bom", b"\xef\xbb\xbf{\"a\":1}", "a.json"),
            ("json trailing comma", b'{"a":1,}', "a.json"),
            ("json duplicate key", b'{"a":1,"a":2}', "a.json"),
            ("json comments", b'{"a":1 /* hi */}', "a.json"),
            ("json unpaired surrogate", b'{"a":"\\uD800"}', "a.json"),
        ]
        for name, data, fname in cases:
            with self.subTest(case=name):
                with self.assertRaises(core.FormatError):
                    embed.sign_embedded(data, KEY, "example.org", "key1", 1, filename=fname)

    def test_new_format_variants_and_subtle_cases(self):
        import zipfile
        # 1. Legacy QuickTime MOV without ftyp (wide + moov + mdat)
        mp4 = CASES["mp4"][0]
        legacy_mov = b"\x00\x00\x00\x08wide" + mp4[32:]
        signed_legacy = embed.sign_embedded(legacy_mov, KEY, "example.org", "key1", 1795284000)
        self.assertEqual(embed.extract(signed_legacy).binding, "mov")
        self.assertEqual(embed.extract(signed_legacy).content, legacy_mov)
        self.assertEqual(check(signed_legacy), ["Verified (DNSSEC)"])

        # 2. WebM with unknown-size Segment (live stream / MediaRecorder style)
        # Build EBML header(DocType=webm) + Segment(unknown 0x01FFFFFFFFFFFFFF) + Info(finite Void child)
        ebml_body = b"\x42\x82\x84webm"
        ebml_hdr = b"\x1a\x45\xdf\xa3" + bytes([0x80 | len(ebml_body)]) + ebml_body
        seg_unk = b"\x18\x53\x80\x67\x01\xff\xff\xff\xff\xff\xff\xff\xec\x84test"
        webm_unk = ebml_hdr + seg_unk
        signed_unk = embed.sign_embedded(webm_unk, KEY, "example.org", "key1", 1795284000)
        self.assertEqual(embed.extract(signed_unk).binding, "webm")
        self.assertEqual(embed.extract(signed_unk).content, webm_unk)
        self.assertEqual(check(signed_unk), ["Verified (DNSSEC)"])
        # Placing an SDPP Void *inside* a finite Segment must be rejected
        void_inner = b"\xec" + embed._ebml_encode_size(10) + b"SDPP\x00v=1\n\x00"
        seg_fin = b"\x18\x53\x80\x67" + embed._ebml_encode_size(len(void_inner)) + void_inner
        self.assertTrue(check(ebml_hdr + seg_fin)[0].startswith("Invalid"))

        # 3. OOXML with existing archive comment + ZIP_DEFLATED + bit-3 Data Descriptor
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.comment = b"Existing archive comment"
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/document.xml", b"<w:document>hello world " * 20 + b"</w:document>")
        # Also test writing through a non-seekable stream so Python emits bit-3 Data Descriptors (PK\x07\x08)!
        class NonSeekable(io.RawIOBase):
            def __init__(self): self.chunks = []
            def writable(self): return True
            def seekable(self): return False
            def write(self, b): self.chunks.append(bytes(b)); return len(b)
        ns = NonSeekable()
        with zipfile.ZipFile(ns, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.comment = b"DD comment"
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/document.xml", b"<w:document>streamed</w:document>")
        for label, raw_docx in [("deflated+comment", buf.getvalue()), ("data-descriptor", b"".join(ns.chunks))]:
            with self.subTest(ooxml=label):
                signed_doc = embed.sign_embedded(raw_docx, KEY, "example.org", "key1", 1795284000)
                found = embed.extract(signed_doc)
                self.assertEqual((found.binding, found.content), ("docx", raw_docx))
                self.assertEqual(check(signed_doc), ["Verified (DNSSEC)"])
                with zipfile.ZipFile(io.BytesIO(signed_doc)) as zf:
                    self.assertIsNone(zf.testzip())

        # 4. GIF87a and multi-subblock (>255 byte) payload (via co-signing)
        gif87 = b"GIF87a" + CASES["gif"][0][6:]
        s1 = embed.sign_embedded(gif87, KEY, "example.org", "key1", 1795284000)
        s2 = embed.sign_embedded(s1, KEY, "example.org", "key1", 1795284001)
        self.assertGreater(len(embed.extract(s2).payload), 255)
        self.assertEqual(embed.extract(s2).content, gif87)
        self.assertEqual(check(s2), ["Verified (DNSSEC)", "Verified (DNSSEC)"])

        # 5. JavaScript starting with "ID3" (must NOT be misdetected as MP3) + regex + templates + hashbang
        tricky_js = (
            b"#!/usr/bin/env node\n"
            b'ID3Parser.parse("/* not a comment */");\n'
            b"if (ok) /foo\\/bar/gi.test(`nested ${`/* ${1 / 2} */`}`);\n"
        )
        signed_js = embed.sign_embedded(tricky_js, KEY, "example.org", "key1", 1795284000, filename="app.mjs")
        self.assertEqual(embed.detect(signed_js).name, "js")
        self.assertEqual(embed.extract(signed_js).content, tricky_js)
        self.assertEqual(check(signed_js), ["Verified (DNSSEC)"])

        # 6. HTML with script/style strings containing comment-like sequences and UTF-8 BOM
        tricky_html = (
            b'\xef\xbb\xbf<!doctype HTML><html><head>'
            b'<style>a::after{content:"/*";}</style>'
            b'<script>const x = "<!-- </script";</script>'
            b'</head><body>caf\xc3\xa9</body></html>'
        )
        signed_html = embed.sign_embedded(tricky_html, KEY, "example.org", "key1", 1795284000)
        self.assertEqual(embed.extract(signed_html).content, tricky_html)
        self.assertEqual(check(signed_html), ["Verified (DNSSEC)"])

        # 7. JSON empty object {} and multi-byte UTF-8 pretty-printed object
        for label, raw_json in [
            ("empty", b"{}"),
            ("utf8-pretty", '{\n  "title": "café 🎉",\n  "ok": true\n}\n'.encode("utf-8")),
        ]:
            with self.subTest(json=label):
                signed_j = embed.sign_embedded(raw_json, KEY, "example.org", "key1", 1795284000)
                parsed_obj = json.loads(signed_j.decode("utf-8"))
                self.assertIn("$sdpp", parsed_obj)
                self.assertEqual(embed.extract(signed_j).content, raw_json)
                self.assertEqual(check(signed_j), ["Verified (DNSSEC)"])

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
            key = Path(work) / "k.pem"
            key.write_bytes(pem)
            for binding, fname in [("png", "photo.png"), ("docx", "memo.docx"), ("js", "app.js"), ("json", "data.json")]:
                with self.subTest(binding=binding):
                    src = Path(work) / fname
                    src.write_bytes(CASES[binding][0])
                    self.assertEqual(invoke("sign", src, "--embed", "--key", key, "--domain", "example.org",
                                            "--selector", "key1")[0], 0)
                    signed = src.with_name(f"{src.stem}-signed{src.suffix}")
                    status, out = invoke("verify", signed)
                    self.assertEqual((status, json.loads(out)["binding"]), (0, binding))
                    self.assertEqual(json.loads(out)["records"][0]["status"], "Verified (DNSSEC)")
                    stripped = Path(work) / f"orig-{fname}"
                    self.assertEqual(invoke("strip", signed, "--out", stripped)[0], 0)
                    self.assertEqual(stripped.read_bytes(), CASES[binding][0])
                    self.assertEqual(json.loads(invoke("verify", src)[1])["records"][0]["status"], "Unsigned")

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
            (root / "memo.docx").write_bytes(CASES["docx"][0])
            (root / "page.html").write_bytes(CASES["html"][0])
            (root / "app.js").write_bytes(CASES["js"][0])
            (root / "styles.css").write_bytes(CASES["css"][0])
            (root / "data.json").write_bytes(CASES["json"][0])
            (root / "array.json").write_bytes(b"[1, 2, 3]\n")
            (root / "broken.pdf").write_bytes(b"%PDF-1.7\nnot really a pdf\n")
            (root / ".hidden").write_bytes(b"skip me")

            signed = cli.sign_folder(root, KEY, "example.org", "key1", embed_files=True)
            names = sorted(p.relative_to(root).as_posix() for p in signed)
            self.assertEqual(names, [
                "app.js", "array.json.sdpp", "broken.pdf.sdpp", "data.json",
                "memo.docx", "page.html", "photo.png", "release.pdf",
                "reports/q4.txt.sdpp", "styles.css",
            ])
            self.assertFalse((root / ".hidden.sdpp").exists())
            for emb_name in ("photo.png", "release.pdf", "memo.docx", "page.html", "app.js", "styles.css", "data.json"):
                self.assertEqual(check((root / emb_name).read_bytes()), ["Verified (DNSSEC)"], emb_name)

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
