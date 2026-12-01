"""Build the embedded-binding test vectors.

The media samples (PNG, JPEG, WebP, GIF, MOV, MP4, WebM and MP3) live in
fixtures/embedded. The PDF, OOXML (DOCX, XLSX, PPTX) and web text (HTML, JS,
CSS, JSON) samples are generated deterministically here, so no document files
sit in a synced folder where document management tools may rewrite them. Run as
a script to rewrite fixtures/sdpp-embedded-vectors-00.json. Ed25519 is
deterministic, so the output is stable and tests compare it with the committed
file.
"""
import base64
import hashlib
import io
import json
from pathlib import Path
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sdpp import embed

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SAMPLES = {
    "png": "sample.png",
    "jpeg": "sample.jpg",
    "webp": "sample.webp",
    "gif": "sample.gif",
    "mov": "sample.mov",
    "mp4": "sample.mp4",
    "webm": "sample.webm",
    "mp3": "sample.mp3",
}
FILENAMES = {
    "png": "sample.png",
    "jpeg": "sample.jpg",
    "webp": "sample.webp",
    "gif": "sample.gif",
    "pdf": "sample.pdf",
    "mov": "sample.mov",
    "mp4": "sample.mp4",
    "webm": "sample.webm",
    "mp3": "sample.mp3",
    "docx": "sample.docx",
    "xlsx": "sample.xlsx",
    "pptx": "sample.pptx",
    "html": "sample.html",
    "js": "sample.js",
    "css": "sample.css",
    "json": "sample.json",
}
DOMAIN, SELECTOR, TIMESTAMP = "example.org", "key1", 1795284000


def sample_pdf() -> bytes:
    """A minimal PDF 1.7 with a classic cross-reference table."""
    content = b"BT /F1 18 Tf 72 720 Td (Acme Corp press release: revenue $12.4M) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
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


def _deterministic_ooxml(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, payload in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 21, 18, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            zf.writestr(info, payload)
    return buf.getvalue()


def sample_docx() -> bytes:
    return _deterministic_ooxml([
        ("[Content_Types].xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         b'<Default Extension="xml" ContentType="application/xml"/>'
         b'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
         b'</Types>'),
        ("_rels/.rels",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
         b'</Relationships>'),
        ("word/document.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         b'<w:body><w:p><w:r><w:t>Acme Corp press release: revenue $12.4M</w:t></w:r></w:p></w:body></w:document>'),
    ])


def sample_xlsx() -> bytes:
    return _deterministic_ooxml([
        ("[Content_Types].xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         b'<Default Extension="xml" ContentType="application/xml"/>'
         b'<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
         b'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
         b'</Types>'),
        ("_rels/.rels",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
         b'</Relationships>'),
        ("xl/workbook.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
         b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
         b'<sheets><sheet name="Revenue" sheetId="1" r:id="rId1"/></sheets></workbook>'),
        ("xl/_rels/workbook.xml.rels",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
         b'</Relationships>'),
        ("xl/worksheets/sheet1.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
         b'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Revenue</t></is></c><c r="B1"><v>12400000</v></c></row></sheetData></worksheet>'),
    ])


def sample_pptx() -> bytes:
    return _deterministic_ooxml([
        ("[Content_Types].xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         b'<Default Extension="xml" ContentType="application/xml"/>'
         b'<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
         b'</Types>'),
        ("_rels/.rels",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
         b'</Relationships>'),
        ("ppt/presentation.xml",
         b'<?xml version="1.0" encoding="UTF-8"?>'
         b'<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>'),
    ])


def sample_html() -> bytes:
    return (
        b"<!DOCTYPE html>\n"
        b'<html lang="en">\n'
        b'<head><meta charset="utf-8"><title>Acme Press Release</title></head>\n'
        b"<body><p>Acme Corp press release: revenue $12.4M</p></body>\n"
        b"</html>\n"
    )


def sample_js() -> bytes:
    return b'export const release = { company: "Acme Corp", revenueUsd: 12_400_000 };\n'


def sample_css() -> bytes:
    return b".release { color: #1b2430; font: 600 1rem/1.5 system-ui, sans-serif; }\n"


def sample_json() -> bytes:
    return b'{"company":"Acme Corp","revenueUsd":12400000,"currency":"USD"}\n'


def samples() -> dict[str, bytes]:
    media = {binding: (FIXTURES / "embedded" / name).read_bytes() for binding, name in SAMPLES.items()}
    return {
        "png": media["png"],
        "jpeg": media["jpeg"],
        "webp": media["webp"],
        "gif": media["gif"],
        "pdf": sample_pdf(),
        "mov": media["mov"],
        "mp4": media["mp4"],
        "webm": media["webm"],
        "mp3": media["mp3"],
        "docx": sample_docx(),
        "xlsx": sample_xlsx(),
        "pptx": sample_pptx(),
        "html": sample_html(),
        "js": sample_js(),
        "css": sample_css(),
        "json": sample_json(),
    }


def test_key() -> Ed25519PrivateKey:
    vectors = json.loads((FIXTURES / "sdpp-test-vectors-00.json").read_text())
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["positive"]["seed_hex"]))


def build() -> dict:
    key = test_key()
    cases = []
    for binding, original in samples().items():
        signed = embed.sign_embedded(original, key, DOMAIN, SELECTOR, TIMESTAMP, filename=FILENAMES[binding])
        found = embed.extract(signed)
        assert found is not None and found.binding == binding and found.content == original and found.payload is not None
        cases.append({
            "binding": binding,
            "content_sha256_base64": base64.b64encode(hashlib.sha256(original).digest()).decode(),
            "record": found.payload.decode("ascii").removesuffix("\n"),
            "unsigned_base64": base64.b64encode(original).decode(),
            "signed_base64": base64.b64encode(signed).decode(),
        })
    return {
        "protocol": "Simple Domain Provenance Protocol (SDPP) v1, experimental embedded bindings",
        "description": ("Test only. Each signed file embeds one record made with the test-vector seed. Removing the "
                        "SDPP block yields the unsigned file byte for byte; records are signed with F set to the "
                        "binding name. The DNS record is the positive test vector's dns_txt."),
        "dns_owner": f"{SELECTOR}._sdpp.{DOMAIN}.",
        "cases": cases,
    }


if __name__ == "__main__":
    (FIXTURES / "sdpp-embedded-vectors-00.json").write_text(json.dumps(build(), indent=2) + "\n", newline="\n")
