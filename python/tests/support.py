"""Shared test material: fixture access, the test-vector keys, deterministic sample files and a verification helper.

TEST MATERIAL ONLY: the seeds below are the public seeds of fixtures/sdpp-test-vectors-01.json."""

from __future__ import annotations

import io
import json
from pathlib import Path
import zipfile

import sdpp
from sdpp import keys

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
MEDIA = FIXTURES / "embedded"

SEED87 = bytes(range(32))  # vector mldsa87-detached: example.org, selector key1
SEED65 = bytes(range(32, 64))  # vector mldsa65-detached-source: example.org, selector key2
KEY87 = keys.key_from_seed(SEED87, "mldsa87")
KEY65 = keys.key_from_seed(SEED65, "mldsa65")
DOMAIN = "example.org"
TIME = 1795284000
TXT = {
    "key1._sdpp.example.org": sdpp.dns_txt_record(sdpp.public_key(KEY87)),
    "key2._sdpp.example.org": sdpp.dns_txt_record(sdpp.public_key(KEY65)),
}

FILENAMES = {
    "png": "sample.png", "jpeg": "sample.jpg", "webp": "sample.webp", "gif": "sample.gif", "pdf": "sample.pdf",
    "mov": "sample.mov", "mp4": "sample.mp4", "webm": "sample.webm", "mp3": "sample.mp3", "docx": "sample.docx",
    "xlsx": "sample.xlsx", "pptx": "sample.pptx", "html": "sample.html", "js": "sample.js", "css": "sample.css",
    "json": "sample.json",
}
MEDIA_FORMATS = ("png", "jpeg", "webp", "gif", "mov", "mp4", "webm", "mp3")


def pq_fixture(name: str) -> dict:
    """Require current fixtures rather than silently skipping conformance."""
    raw = (FIXTURES / name).read_bytes()
    if b"mldsa87" not in raw:
        raise ValueError(f"{name}: missing ML-DSA fixture data")
    return json.loads(raw)


def secure(name: str) -> sdpp.Answer:
    """A `lookup_txt` hook: the test keys' key records as DNSSEC-secure answers, nothing elsewhere."""
    return sdpp.Answer((TXT[name],) if name in TXT else (), "secure")


def no_https(domain: str, selector: str, ph: str) -> bytes:
    raise AssertionError(f"unexpected HTTPS fetch for {domain}/{selector}/{ph}")


def statuses(data: bytes, filename: str | None = None, sidecar: bytes | None = None, lookup=secure) -> list[str]:
    report = sdpp.verify(data, sidecar=sidecar, filename=filename, lookup_txt=lookup, fetch_https_key=no_https)
    return [r.status for r in report.records]


def flip(data: bytes, at: int) -> bytes:
    return data[:at] + bytes([data[at] ^ 0x01]) + data[at + 1:]


# --- Deterministic sample files (documents are generated, never stored, so no tool can rewrite them) ------------

def sample_pdf() -> bytes:
    """A minimal PDF 1.7 with a classic cross-reference table."""
    content = b"BT /F1 18 Tf 72 720 Td (Acme Corp press release: revenue $12.4M) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    pdf += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    pdf += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(pdf)


def ooxml(entries: list[tuple[str, bytes]], comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, payload in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 21, 18, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            zf.writestr(info, payload)
        zf.comment = comment
    return buf.getvalue()


_TYPES = (b'<?xml version="1.0" encoding="UTF-8"?>'
          b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          b'<Default Extension="xml" ContentType="application/xml"/>%s</Types>')
_RELS = (b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
         b'officeDocument" Target="%s"/></Relationships>')


def sample_docx(comment: bytes = b"") -> bytes:
    return ooxml([
        ("[Content_Types].xml", _TYPES % b'<Override PartName="/word/document.xml" ContentType="application/'
                                         b'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'),
        ("_rels/.rels", _RELS % b"word/document.xml"),
        ("word/document.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         b'<w:body><w:p><w:r><w:t>Acme Corp press release: revenue $12.4M</w:t></w:r></w:p></w:body></w:document>'),
    ], comment)


def sample_xlsx() -> bytes:
    return ooxml([
        ("[Content_Types].xml", _TYPES % (
            b'<Override PartName="/xl/workbook.xml" ContentType="application/'
            b'vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            b'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/'
            b'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')),
        ("_rels/.rels", _RELS % b"xl/workbook.xml"),
        ("xl/workbook.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
         b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
         b'<sheets><sheet name="Revenue" sheetId="1" r:id="rId1"/></sheets></workbook>'),
        ("xl/_rels/workbook.xml.rels",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
         b'worksheet" Target="worksheets/sheet1.xml"/></Relationships>'),
        ("xl/worksheets/sheet1.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
         b'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Revenue</t></is></c><c r="B1"><v>12400000</v></c>'
         b'</row></sheetData></worksheet>'),
    ])


def sample_pptx() -> bytes:
    return ooxml([
        ("[Content_Types].xml", _TYPES % b'<Override PartName="/ppt/presentation.xml" ContentType="application/'
                                         b'vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'),
        ("_rels/.rels", _RELS % b"ppt/presentation.xml"),
        ("ppt/presentation.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>'),
    ])


def samples() -> dict[str, bytes]:
    """One unsigned sample per binding, in SUPPORTED_FORMATS order."""
    media = {binding: (MEDIA / FILENAMES[binding]).read_bytes() for binding in MEDIA_FORMATS}
    generated = {
        "pdf": sample_pdf(),
        "docx": sample_docx(),
        "xlsx": sample_xlsx(),
        "pptx": sample_pptx(),
        "html": (b"<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Acme Press Release"
                 b"</title></head>\n<body><p>Acme Corp press release: revenue $12.4M</p></body>\n</html>\n"),
        "js": b'export const release = { company: "Acme Corp", revenueUsd: 12_400_000 };\n',
        "css": b".release { color: #1b2430; font: 600 1rem/1.5 system-ui, sans-serif; }\n",
        "json": b'{"company":"Acme Corp","revenueUsd":12400000,"currency":"USD"}\n',
    }
    every = {**media, **generated}
    return {name: every[name] for name in sdpp.SUPPORTED_FORMATS}
