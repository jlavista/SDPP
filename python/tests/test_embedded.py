"""Embedded bindings (API.md sections 2-4 and the draft's embedding rules) with records signed here by the test key."""

import base64
import hashlib
import importlib.util
import io
import json
import random
import zipfile
import zlib

import pytest

import sdpp
from sdpp import core, embed, pdf as pdf_profile
from support import DOMAIN, FILENAMES, KEY65, KEY87, TIME, flip, no_https, samples, secure, statuses

SAMPLES = samples()
CASES = {binding: (original, sdpp.sign_embedded(original, DOMAIN, "key1", KEY87, time=TIME,
                                                filename=FILENAMES[binding]))
         for binding, original in SAMPLES.items()}
BY_NAME = {b.name: b for b in embed.BINDINGS}


def check(data: bytes, filename: str | None = None) -> list[str]:
    return statuses(data, filename=filename)


def failure(data: bytes) -> tuple[list[str], str]:
    """The statuses and the report's binding, which names the detected format even when its block is malformed."""
    report = sdpp.verify(data, lookup_txt=secure, fetch_https_key=no_https)
    return [r.status for r in report.records], report.binding


def payload_of(signed: bytes) -> bytes:
    return embed.extract(signed).payload


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
@pytest.mark.parametrize("tail", [
    b"<script/>", b"<textarea>", b"<svg><![CDATA[", b"<title>", b"<noscript>",
    b"<script><!-- <script></script>", b'<p "><textarea><p ">', b"<svg><title><textarea>",
])
def test_html_prefix_is_independent_of_final_parser_state(bom, tail):
    original = bom + b"<!doctype html><html><body>Release" + tail + b"</body></html>"
    signed = sdpp.sign_embedded(original, DOMAIN, "key1", KEY87, time=TIME, filename="page.htm")
    prefix = embed.HTML_BEGIN + (b"1:" if bom else b"0:")
    assert signed == prefix + base64.b64encode(payload_of(signed)) + b"-->" + original[len(bom):]
    assert sdpp.strip_embedded(signed) == original
    assert check(signed) == ["Verified (DNSSEC)"]
    assert check(signed.replace(b"Release", b"ReleasE")) == ["Invalid"]
    assert check(signed.replace(b"-->", b"--> ", 1)) == ["Invalid"]
    assert check(signed.replace(b"-->", b"\n-->", 1)) == ["Invalid"]
    assert check(signed.replace(prefix, embed.HTML_BEGIN + (b"0:" if bom else b"1:"), 1)) == ["Invalid"]


def test_html_only_recognizes_the_initial_header():
    original = b"<html><body>Release</body></html>"
    signed = sdpp.sign_embedded(original, DOMAIN, "key1", KEY87, time=TIME)
    trailer = b"\n<!--SDPP-BEGIN\n" + payload_of(signed) + b"SDPP-END-->\n"
    assert embed.extract(original + trailer, "old.html").payload is None
    assert check(signed + trailer) != ["Verified (DNSSEC)"]


@pytest.mark.parametrize("data", ["hello".encode("utf-16"), b"\xff\xf1\x50\x80", b"\xff\xe0", b"\xff\xfb\xfc\x00"])
def test_non_audio_does_not_get_an_mp3_tag(data):
    assert sdpp.detect_format(data, "notes.txt") is None


def test_every_binding_round_trips_and_strips_to_the_original():
    assert sdpp.SUPPORTED_FORMATS == ("png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3", "docx", "xlsx",
                                      "pptx", "html", "js", "css", "json")
    for binding, (original, signed) in CASES.items():
        found = sdpp.extract_embedded(signed)
        assert (found.format, found.content) == (binding, original), binding
        assert sdpp.detect_format(signed) == binding
        assert sdpp.strip_embedded(signed) == original
        assert check(signed) == ["Verified (DNSSEC)"], binding
        assert check(original, FILENAMES[binding]) == ["Unsigned"], binding
        record = sdpp.parse_record(found.payload[:-1])
        assert record.digest == hashlib.sha512(original).digest()
        assert core.check_signature(record, binding) and not core.check_signature(record, "detached")
        with pytest.raises(sdpp.FormatError):
            sdpp.strip_embedded(original, FILENAMES[binding])


def test_one_changed_content_byte_fails():
    offsets = {"png": 40, "jpeg": -40, "webp": 24, "gif": 24, "pdf": 200, "mov": len(SAMPLES["mov"]) - 40,
               "mp4": len(SAMPLES["mp4"]) - 40, "webm": 80, "mp3": -100, "docx": 100, "xlsx": 100, "pptx": 100,
               "html": -40, "js": 20, "css": 15, "json": 12}
    for binding, (_, signed) in CASES.items():
        assert check(flip(signed, offsets[binding] % len(signed))) == ["Invalid"], binding


def test_binding_identifier_prevents_replay_between_formats():
    for binding, (original, signed) in CASES.items():
        result = sdpp.verify(original, sidecar=payload_of(signed), lookup_txt=lambda n: pytest.fail("lookup"))
        assert [(r.status, r.reason) for r in result.records] == [
            ("Invalid", "Signature does not match the enclosed key")], binding
    detached = sdpp.sign_detached(SAMPLES["png"], DOMAIN, "key1", KEY87, time=TIME)
    assert check(BY_NAME["png"].insert(SAMPLES["png"], detached)) == ["Invalid"]
    for target, source in (("mp4", "mov"), ("mov", "mp4"), ("xlsx", "docx"), ("docx", "pptx")):
        replayed = BY_NAME[target].insert(SAMPLES[target], payload_of(CASES[source][1]))
        assert check(replayed) == ["Invalid"], (target, source)


def test_duplicate_and_misplaced_blocks_are_rejected():
    signed = {b: s for b, (_, s) in CASES.items()}
    orig = {b: u for b, (u, _) in CASES.items()}
    payload = {b: payload_of(s) for b, s in signed.items()}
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
    _, gif_blocks = embed._gif_blocks(signed["gif"])
    gif_sd = next(b for b in gif_blocks if b[0] == "sdpp")
    gif_raw = signed["gif"][gif_sd[1]:gif_sd[2]]
    gif_img = next(b for b in gif_blocks if b[0] == "img")
    gif_dup = signed["gif"][:gif_sd[1]] + gif_raw + signed["gif"][gif_sd[1]:]
    gif_moved = (signed["gif"][:gif_img[1]] + gif_raw + signed["gif"][gif_img[1]:gif_sd[1]]
                 + signed["gif"][gif_sd[2]:])
    sub = [payload["gif"][:10]] + [payload["gif"][i:i + 255] for i in range(10, len(payload["gif"]), 255)]
    gif_noncanon = (orig["gif"][:-1] + b"\x21\xff\x0b" + embed.GIF_APP_ID
                    + b"".join(bytes([len(s)]) + s for s in sub) + b"\x00\x3b")
    mov_box = signed["mov"][-(24 + len(payload["mov"])):]
    mov_ftyp_end = int.from_bytes(signed["mov"][:4], "big")
    mp4_box = signed["mp4"][-(24 + len(payload["mp4"])):]
    ftyp_end = int.from_bytes(signed["mp4"][:4], "big")
    webm_void = signed["webm"][len(orig["webm"]):]
    mp3_tag = next(signed["mp3"][s:e] for s, e, p in embed._mp3_tags(signed["mp3"]) if p is not None)
    _, docx_eocd, docx_com = embed._ooxml_parse(signed["docx"], "docx")
    docx_dup_com = docx_com + docx_com
    docx_dup = signed["docx"][:docx_eocd + 20] + len(docx_dup_com).to_bytes(2, "little") + docx_dup_com
    docx_trail_com = docx_com + b"extra"
    docx_trail = signed["docx"][:docx_eocd + 20] + len(docx_trail_com).to_bytes(2, "little") + docx_trail_com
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
        "html duplicate": signed["html"] + signed["html"],
        "html misplaced": b" " + signed["html"],
        "js duplicate": signed["js"] + signed["js"][len(orig["js"]):],
        "js trailing bytes": signed["js"] + b"console.log(1);\n",
        "js bad line framing": signed["js"].replace(b"//SDPP v=1", b"//SDPP  v=1"),
        "css duplicate": signed["css"] + signed["css"][len(orig["css"]):],
        "css trailing bytes": signed["css"] + b"body{}\n",
        "json duplicate key": signed["json"].replace(b',"$sdpp":[', b',"$sdpp":["x"],"$sdpp":['),
        "json not last": f'{{"$sdpp":["{json_rec}"],"company":"Acme Corp"}}'.encode(),
        "json empty array": b'{"company":"Acme Corp","$sdpp":[]}',
        "json non-canonical space": signed["json"].replace(b',"$sdpp":[', b', "$sdpp": ['),
    }
    for name, data in bad.items():
        assert failure(data) == (["Invalid"], name.split()[0]), name


def test_co_signing_appends_a_record_over_the_same_content():
    for binding, (original, signed) in CASES.items():
        both = sdpp.sign_embedded(signed, DOMAIN, "key2", KEY65, time=TIME + 1, filename=FILENAMES[binding])
        found = sdpp.extract_embedded(both)
        assert found.content == original and found.payload.startswith(payload_of(signed))
        report = sdpp.verify(both, lookup_txt=secure)
        assert [(r.status, r.algorithm, r.selector) for r in report.records] == [
            ("Verified (DNSSEC)", "mldsa87", "key1"), ("Verified (DNSSEC)", "mldsa65", "key2")], binding
        assert report.key_lookups == 2


def jpeg_blocks(data: bytes) -> list[tuple[int, int, int]]:
    return [s for s in embed._jpeg_segments(data) if embed._is_jpeg_block(data, s)]


def test_jpeg_payload_spans_adjacent_app15_segments():
    original, signed = CASES["jpeg"]
    for n in range(6):
        signed = sdpp.sign_embedded(signed, DOMAIN, "key1", KEY87, time=TIME + n + 1)
    payload = payload_of(signed)
    assert len(payload) > embed.JPEG_CHUNK
    blocks = jpeg_blocks(signed)
    assert len(blocks) == 2 and blocks[0][2] == blocks[1][1]
    first, second = (signed[start:end] for _, start, end in blocks)
    assert first[:4] == b"\xff\xef\xff\xff" and first[4:11] == b"SDPP\x00\x01\x02"
    assert len(first) == 2 + 65535 and second[4:11] == b"SDPP\x00\x02\x02"
    assert first[11:] + second[11:] == payload
    assert check(signed) == ["Verified (DNSSEC)"] * 7
    assert sdpp.strip_embedded(signed) == original

    (_, a0, a1), (_, b0, b1) = blocks

    def segment(seq, count, chunk):
        return b"\xff\xef" + (2 + 5 + 2 + len(chunk)).to_bytes(2, "big") + b"SDPP\x00" + bytes((seq, count)) + chunk

    chunk1, chunk2 = signed[a0 + 11:a1], signed[b0 + 11:b1]
    head, tail = signed[:a0], signed[b1:]
    bad = {
        "swapped order": head + segment(2, 2, chunk2) + segment(1, 2, chunk1) + tail,
        "repeated sequence": head + segment(1, 2, chunk1) + segment(1, 2, chunk2) + tail,
        "wrong count": head + segment(1, 3, chunk1) + segment(2, 3, chunk2) + tail,
        "short first chunk": head + segment(1, 2, chunk1[:-1]) + segment(2, 2, chunk1[-1:] + chunk2) + tail,
        "not adjacent": head + segment(1, 2, chunk1) + b"\xff\xfe\x00\x04hi" + segment(2, 2, chunk2) + tail,
        "missing second": head + segment(1, 2, chunk1) + tail,
        "empty": head + b"\xff\xef\x00\x07SDPP\x00" + tail,
    }
    for name, data in bad.items():
        assert failure(data) == (["Invalid"], "jpeg"), name


def test_office_comment_limit_and_fallback():
    original, signed = CASES["docx"]
    for n in range(5):
        signed = sdpp.sign_embedded(signed, DOMAIN, "key1", KEY87, time=TIME + n + 1)
    assert check(signed) == ["Verified (DNSSEC)"] * 6
    before = bytes(signed)
    with pytest.raises(sdpp.FormatError, match="65535"):
        sdpp.sign_embedded(signed, DOMAIN, "key1", KEY87, time=TIME)
    assert signed == before
    result = sdpp.sign_file(signed, DOMAIN, "key1", KEY87, time=TIME, filename="memo.docx")
    assert (result.mode, result.format, result.file) == ("detached", None, signed)
    assert statuses(signed, sidecar=result.sidecar) == ["Verified (DNSSEC)"]
    embedded = sdpp.sign_file(original, DOMAIN, "key1", KEY87, time=TIME, filename="memo.docx")
    assert (embedded.mode, embedded.format, embedded.sidecar) == ("embedded", "docx", None)


def test_one_mebibyte_of_sdpp_data_per_file():
    for binding in ("png", "jpeg", "pdf", "json"):
        line = payload_of(CASES[binding][1])[:-1]
        longest = line + b"; tst=" + b"A" * (core.MAX_LINE - len(line) - 6) + b"\n"
        assert len(longest) == core.MAX_LINE + 1
        fits = BY_NAME[binding].insert(SAMPLES[binding], longest * 7)
        assert check(fits) == ["Verified (DNSSEC)"] * 7, binding
        if binding != "jpeg":
            assert check(BY_NAME[binding].insert(SAMPLES[binding], longest * 8)) == ["Invalid"], binding
        with pytest.raises(sdpp.FormatError):
            embed.rewrite(SAMPLES[binding], FILENAMES[binding], embed.extract(SAMPLES[binding]), longest * 8)


def test_jpeg_framing_fits_exactly_sixteen_segments():
    data = SAMPLES["jpeg"]
    limit = core.MAX_SDPP - 16 * 11
    signed = embed._jpeg_insert(data, b"A" * limit)
    assert len(signed) - len(data) == core.MAX_SDPP
    assert embed.extract(signed).content == data
    with pytest.raises(embed.UnsupportedContainer):
        embed._jpeg_insert(data, b"A" * (limit + 1))
    with pytest.raises(embed.UnsupportedContainer):
        embed._jpeg_insert(data, b"A" * (16 * embed.JPEG_CHUNK + 1))


@pytest.mark.parametrize("binding", SAMPLES)
def test_mutated_signed_container_rebuilds_exactly_or_rejects(binding):
    rng = random.Random(binding)
    original, signed = CASES[binding]
    spec = BY_NAME[binding]
    for _ in range(24):
        at = rng.randrange(len(signed))
        for data in (signed[:at], flip(signed, at), signed[:at] + rng.randbytes(3) + signed[at:]):
            try:
                found = embed.extract(data, FILENAMES[binding])
            except sdpp.FormatError:
                continue
            if found is not None and found.payload is not None:
                assert spec.insert(found.content, found.payload) == data
            elif found is not None:
                assert found.content == data


def test_unsupported_inputs_are_refused_for_signing():
    pdf = SAMPLES["pdf"]

    def archive(entries):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in entries:
                zf.writestr(name, data)
        return buf.getvalue()
    enc_docx = bytearray(SAMPLES["docx"])
    _, eocd, _ = embed._ooxml_parse(bytes(enc_docx), "docx")
    cd_off = int.from_bytes(enc_docx[eocd + 16:eocd + 20], "little")
    enc_docx[cd_off + 8] |= 0x01
    mkv = SAMPLES["webm"].replace(b"\x42\x82\x84webm", b"\x42\x82\x88matroska")
    mkv = mkv[:4] + bytes([mkv[4] + 4]) + mkv[5:]
    cases = [
        ("text", b"hello", "notes.txt"),
        ("encrypted pdf", pdf.replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R"), "a.pdf"),
        ("signed pdf", pdf.replace(b"/Count 1", b"/Count 1 /ByteRange [0 1 2 3]"), "a.pdf"),
        ("png trailing bytes", SAMPLES["png"] + b"x", "a.png"),
        ("webp trailing bytes", SAMPLES["webp"] + b"x", "a.webp"),
        ("gif trailing bytes", SAMPLES["gif"] + b"x", "a.gif"),
        ("mov size zero", SAMPLES["mov"] + b"\0\0\0\0free", "a.mov"),
        ("mp4 size zero", SAMPLES["mp4"] + b"\0\0\0\0free", "a.mp4"),
        ("mkv doctype", mkv, "a.mkv"),
        ("plain zip", archive([("hello.txt", b"not ooxml")]), "a.zip"),
        ("ooxml with xmlsignatures", archive([("[Content_Types].xml", b"<Types/>"),
                                              ("word/document.xml", b"<w:document/>"),
                                              ("_xmlsignatures/sig1.xml", b"<Signature/>")]), "a.docx"),
        ("ambiguous ooxml", archive([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w:document/>"),
                                     ("xl/workbook.xml", b"<workbook/>")]), "a.docx"),
        ("encrypted docx", bytes(enc_docx), "a.docx"),
        ("polyglot prefixed docx", b"JUNK" + SAMPLES["docx"], "a.docx"),
        ("html fragment", b"<div>hello</div>", "a.html"),
        ("html non-utf8", b"<html>\xff</html>", "a.html"),
        ("html nul", b"<html>\0</html>", "a.html"),
        ("html repeated BOM", b"\xef\xbb\xbf\xef\xbb\xbf<html></html>", "a.html"),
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
    for name, data, filename in cases:
        with pytest.raises(sdpp.FormatError):
            sdpp.sign_embedded(data, DOMAIN, "key1", KEY87, time=1, filename=filename)
        result = sdpp.sign_file(data, DOMAIN, "key1", KEY87, time=1, filename=filename)
        assert result.mode == "detached" and result.file == data, name


def test_format_variants_and_subtle_cases():
    def sign(data, filename=None, time=TIME):
        return sdpp.sign_embedded(data, DOMAIN, "key1", KEY87, time=time, filename=filename)

    legacy_mov = b"\x00\x00\x00\x08wide" + SAMPLES["mp4"][32:]
    signed = sign(legacy_mov)
    assert (embed.extract(signed).format, embed.extract(signed).content) == ("mov", legacy_mov)
    assert check(signed) == ["Verified (DNSSEC)"]

    ebml_body = b"\x42\x82\x84webm"
    ebml_hdr = b"\x1a\x45\xdf\xa3" + bytes([0x80 | len(ebml_body)]) + ebml_body
    webm_unknown_size = ebml_hdr + b"\x18\x53\x80\x67\x01\xff\xff\xff\xff\xff\xff\xff\xec\x84test"
    signed = sign(webm_unknown_size)
    assert (embed.extract(signed).format, embed.extract(signed).content) == ("webm", webm_unknown_size)
    assert check(signed) == ["Verified (DNSSEC)"]
    void_inner = b"\xec" + embed._ebml_encode_size(10) + b"SDPP\x00v=1\n\x00"
    finite = b"\x18\x53\x80\x67" + embed._ebml_encode_size(len(void_inner)) + void_inner
    assert check(ebml_hdr + finite) == ["Invalid"]

    with zipfile.ZipFile(io.BytesIO(SAMPLES["docx"])) as zf:
        types = zf.read("[Content_Types].xml")
    deflated = io.BytesIO()
    with zipfile.ZipFile(deflated, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.comment = b"Existing archive comment"
        zf.writestr("[Content_Types].xml", types)
        zf.writestr("word/document.xml", b"<w:document>hello world " * 20 + b"</w:document>")

    class NonSeekable(io.RawIOBase):  # makes zipfile write bit-3 data descriptors
        def __init__(self):
            self.chunks = []

        def writable(self):
            return True

        def seekable(self):
            return False

        def write(self, b):
            self.chunks.append(bytes(b))
            return len(b)
    streamed = NonSeekable()
    with zipfile.ZipFile(streamed, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.comment = b"DD comment"
        zf.writestr("[Content_Types].xml", types)
        zf.writestr("word/document.xml", b"<w:document>streamed</w:document>")
    for raw in (deflated.getvalue(), b"".join(streamed.chunks)):
        signed = sign(raw)
        assert (embed.extract(signed).format, embed.extract(signed).content) == ("docx", raw)
        assert check(signed) == ["Verified (DNSSEC)"]
        with zipfile.ZipFile(io.BytesIO(signed)) as zf:
            assert zf.testzip() is None

    gif87 = b"GIF87a" + SAMPLES["gif"][6:]
    signed = sign(sign(gif87), time=TIME + 1)
    assert embed.extract(signed).content == gif87 and check(signed) == ["Verified (DNSSEC)"] * 2

    tricky_js = (b"#!/usr/bin/env node\n"
                 b'ID3Parser.parse("/* not a comment */");\n'
                 b"if (ok) /foo\\/bar/gi.test(`nested ${`/* ${1 / 2} */`}`);\n")
    signed = sign(tricky_js, "app.mjs")
    assert embed.detect(signed).name == "js" and embed.extract(signed).content == tricky_js
    assert check(signed) == ["Verified (DNSSEC)"]

    tricky_html = (b'\xef\xbb\xbf<!doctype HTML><html><head><style>a::after{content:"/*";}</style>'
                   b'<script>const x = "<!-- </script";</script></head><body>caf\xc3\xa9</body></html>')
    signed = sign(tricky_html)
    assert embed.extract(signed).content == tricky_html and check(signed) == ["Verified (DNSSEC)"]

    for raw in (b"{}", '{\n  "title": "café 🎉",\n  "ok": true\n}\n'.encode()):
        signed = sign(raw)
        assert "$sdpp" in json.loads(signed.decode())
        assert embed.extract(signed).content == raw and check(signed) == ["Verified (DNSSEC)"]


@pytest.mark.skipif(not all(importlib.util.find_spec(m) for m in ("pikepdf", "reportlab", "pypdf")),
                    reason="the PDF corpus needs pikepdf, pypdf and reportlab")
def test_pdf_profile_against_real_producers():
    import warnings

    import pikepdf
    from pypdf import PdfReader

    import pdf_corpus

    def qpdf_problems(data: bytes) -> list[str]:
        with pikepdf.open(io.BytesIO(data), attempt_recovery=False) as pdf:
            return [p.split(": ", 1)[-1] for p in pdf.check_pdf_syntax() + pdf.get_warnings()]
    for name, data, expected in pdf_corpus.corpus():
        if not expected:
            with pytest.raises(sdpp.FormatError):
                sdpp.sign_embedded(data, DOMAIN, "key1", KEY87, time=1)
            continue
        signed = sdpp.sign_embedded(data, DOMAIN, "key1", KEY87, time=1)
        assert check(signed) == ["Verified (DNSSEC)"], name
        assert qpdf_problems(signed) == qpdf_problems(data), name
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert (len(PdfReader(io.BytesIO(signed), strict=True).pages)
                    == len(PdfReader(io.BytesIO(data), strict=True).pages)), name


def test_pdf_block_tokens_cannot_form_pdf_syntax():
    signed = CASES["pdf"][1]
    start = signed.index(embed.PDF_BEGIN)
    end = signed.index(embed.PDF_END) + len(embed.PDF_END)
    assert signed[end:].startswith(b"startxref")
    for token in signed[start:end].split():
        assert token.startswith(b"%") or b"=" in token, token


def _build_objstm_pdf(objects: list[tuple[int, bytes]], *, extra_objstm_dict: bytes = b"") -> bytes:
    """Build a minimal PDF 1.5 whose indirect objects live inside a FlateDecode /ObjStm with a /XRef stream."""
    header_parts: list[bytes] = []
    body_parts: list[bytes] = []
    rel = 0
    for obj_num, body in objects:
        header_parts.append(f"{obj_num} {rel} ".encode("ascii"))
        body_parts.append(body + b"\n")
        rel += len(body) + 1
    first_section = b"".join(header_parts)
    decoded_objstm = first_section + b"".join(body_parts)
    compressed_objstm = zlib.compress(decoded_objstm)

    objstm_num = max(num for num, _ in objects) + 1
    xref_num = objstm_num + 1

    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    objstm_off = len(out)
    out += (
        f"{objstm_num} 0 obj\n"
        f"<< /Type /ObjStm /N {len(objects)} /First {len(first_section)} "
        f"/Filter /FlateDecode /Length {len(compressed_objstm)} ".encode("ascii")
        + extra_objstm_dict
        + b">>\nstream\n"
        + compressed_objstm
        + b"\nendstream\nendobj\n"
    )
    xref_off = len(out)

    # /W [1 2 1]: entry type (1 byte), field 2 (2 bytes), field 3 (1 byte).
    by_num = {num: (2, objstm_num, idx) for idx, (num, _) in enumerate(objects)}
    rows = bytearray()
    for n in range(xref_num + 1):
        if n == 0:
            t, f2, f3 = 0, 0, 255
        elif n == objstm_num:
            t, f2, f3 = 1, objstm_off, 0
        elif n == xref_num:
            t, f2, f3 = 1, xref_off, 0
        else:
            t, f2, f3 = by_num[n]
        rows += bytes([t]) + f2.to_bytes(2, "big") + bytes([f3])
    compressed_xref = zlib.compress(bytes(rows))
    out += (
        f"{xref_num} 0 obj\n"
        f"<< /Type /XRef /Size {xref_num + 1} /W [1 2 1] /Root 1 0 R "
        f"/Filter /FlateDecode /Length {len(compressed_xref)} >>\nstream\n".encode("ascii")
        + compressed_xref
        + b"\nendstream\nendobj\n"
        + f"startxref\n{xref_off}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _build_classic_pdf(objects: list[bytes], trailer_dict: bytes) -> bytes:
    """Build a minimal classic-xref PDF 1.4 with exact byte offsets."""
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_off = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode("ascii")
    out += b"trailer\n" + trailer_dict + f"\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii")
    return bytes(out)


def test_pdf_duplicate_keys_and_objstm_inspection():
    def check_pdf(data: bytes) -> None:
        anchor, offset = embed._pdf_anchor(data)
        pdf_profile.check_profile(data, anchor, offset)

    # Regular PDF duplicate dictionary keys (object dict, hex-escaped key, and trailer dict) with valid xref offsets.
    catalog = b"<< /Type /Catalog /Pages 2 0 R >>"
    pages = b"<< /Type /Pages /Count 0 /Kids [] >>"
    valid_classic = _build_classic_pdf([catalog, pages], b"<< /Size 3 /Root 1 0 R >>")
    check_pdf(valid_classic)
    for name, mutated in (
        ("duplicate object key",
         _build_classic_pdf([catalog, b"<< /Type /Pages /Count 0 /Count 0 /Kids [] >>"],
                            b"<< /Size 3 /Root 1 0 R >>")),
        ("hex-escaped duplicate key",
         _build_classic_pdf([catalog, b"<< /Type /Pages /Count 0 /#43ount 0 /Kids [] >>"],
                            b"<< /Size 3 /Root 1 0 R >>")),
        ("duplicate trailer key",
         _build_classic_pdf([catalog, pages], b"<< /Size 3 /Root 1 0 R /Root 1 0 R >>")),
    ):
        with pytest.raises(pdf_profile.ProfileError, match="Duplicate key"):
            check_pdf(mutated)
        with pytest.raises(embed.UnsupportedContainer):
            sdpp.sign_embedded(mutated, DOMAIN, "key1", KEY87, time=TIME)

    # Valid FlateDecode /ObjStm PDF passes the profile and round-trips through embedded signing.
    valid_objects = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        (2, b"<< /Type /Pages /Count 0 /Kids [] >>"),
    ]
    valid_objstm_pdf = _build_objstm_pdf(valid_objects)
    check_pdf(valid_objstm_pdf)
    signed = sdpp.sign_embedded(valid_objstm_pdf, DOMAIN, "key1", KEY87, time=TIME)
    assert check(signed) == ["Verified (DNSSEC)"]
    assert sdpp.strip_embedded(signed) == valid_objstm_pdf

    # Disallowed features and duplicate keys hidden inside compressed /ObjStm streams are rejected.
    hidden_cases = [
        ("hidden /Encrypt", valid_objects + [(3, b"<< /Encrypt 9 0 R >>")], "Encrypted"),
        ("hidden /ByteRange", valid_objects + [(3, b"<< /ByteRange [0 1 2 3] >>")], "signature"),
        ("hidden /Linearized", valid_objects + [(3, b"<< /Linearized 1 >>")], "Linearized"),
        ("hidden /Sig", valid_objects + [(3, b"<< /Type /Sig >>")], "signature"),
        ("hidden /DocTimeStamp", valid_objects + [(3, b"<< /Type /DocTimeStamp >>")], "signature"),
        ("duplicate dict key in /ObjStm", valid_objects + [(3, b"<< /Foo 1 /Foo 2 >>")], "Duplicate key"),
        ("hex-escaped duplicate key in /ObjStm", valid_objects + [(3, b"<< /Foo 1 /#46oo 2 >>")], "Duplicate key"),
    ]
    for name, objs, match in hidden_cases:
        crafted = _build_objstm_pdf(objs)
        assert b"/Encrypt" not in crafted and b"/ByteRange" not in crafted
        with pytest.raises(pdf_profile.ProfileError, match=match):
            check_pdf(crafted)
        with pytest.raises(embed.UnsupportedContainer):
            sdpp.sign_embedded(crafted, DOMAIN, "key1", KEY87, time=TIME)

    # /Extends on /ObjStm is rejected.
    with pytest.raises(pdf_profile.ProfileError, match="Extended object streams"):
        check_pdf(_build_objstm_pdf(valid_objects, extra_objstm_dict=b"/Extends 4 0 R "))


def test_pdf_duplicate_sdpp_block_is_invalid():
    signed = CASES["pdf"][1]
    start = signed.index(embed.PDF_BEGIN)
    end = signed.index(embed.PDF_END) + len(embed.PDF_END)
    block = signed[start:end]
    xref_pos = signed.index(b"\nxref\n")
    for name, dup in (
        ("adjacent duplicate block", signed[:start] + block + signed[start:]),
        ("earlier duplicate block", signed[:xref_pos + 1] + block + signed[xref_pos + 1:]),
    ):
        with pytest.raises(embed.EmbedError):
            embed.extract(dup)
        assert not isinstance(
            pytest.raises(embed.EmbedError, embed.extract, dup).value,
            embed.UnsupportedProfile,
        ), name
        assert failure(dup) == (["Invalid"], "pdf"), name
        with pytest.raises(embed.EmbedError):
            sdpp.sign_embedded(dup, DOMAIN, "key1", KEY87, time=TIME)
