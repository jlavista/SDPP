"""PDF corpus from several real producers, for embedded-binding profile tests.

Every file is built in memory or in a temporary directory, never in the
source tree, because document-management tools in synced folders can rewrite
PDFs. Each corpus entry is (name, bytes, expected) where expected is True for
PDFs the strict profile must accept and False for ones it must refuse.
"""
from __future__ import annotations

import io
import os
import tempfile

import embedded_fixture


def _reportlab(pages: int = 2, compress: bool = True) -> bytes:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    out = io.BytesIO()
    c = canvas.Canvas(out, pagesize=letter, pageCompression=1 if compress else 0)
    for n in range(pages):
        c.drawString(72, 720, f"Acme Corp press release, page {n + 1}: revenue $12.4M")
        c.showPage()
    c.save()
    return out.getvalue()


def _qpdf(data: bytes, **save) -> bytes:
    import pikepdf
    with pikepdf.open(io.BytesIO(data)) as pdf:
        out = io.BytesIO()
        pdf.save(out, **save)
        return out.getvalue()


def _pypdf_rewrite(data: bytes) -> bytes:
    from pypdf import PdfReader, PdfWriter
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(data)))
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _pypdf_incremental(data: bytes) -> bytes:
    from pypdf import PdfWriter
    writer = PdfWriter(io.BytesIO(data), incremental=True)
    writer.add_metadata({"/Title": "Acme press release (revised)"})
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _qpdf_encrypted(data: bytes) -> bytes:
    import pikepdf
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "enc.pdf")
        with pikepdf.open(io.BytesIO(data)) as pdf:
            pdf.save(path, encryption=pikepdf.Encryption(owner="o", user="", R=6))
        with open(path, "rb") as stream:
            return stream.read()


def _hidden_object(data: bytes) -> bytes:
    # An unreferenced object inserted between two structures: a repairing reader could find it.
    at = data.index(b"\nxref")
    hidden = b"\n99 0 obj\n<< /Hidden true >>\nendobj"
    offset = int(data[data.rindex(b"startxref") + 10:].split()[0])
    out = data[:at] + hidden + data[at:]
    return out.replace(b"startxref\n%d\n" % offset, b"startxref\n%d\n" % (offset + len(hidden)))


def _overlapping_offset(data: bytes) -> bytes:
    # Point object 5's table entry into the middle of object 4's stream.
    import re
    table = data.index(b"\nxref") + 1
    entries = re.findall(rb"(\d{10}) 00000 n", data[table:])
    inside = int(entries[3]) + 20
    return data.replace(entries[4] + b" 00000 n", b"%010d 00000 n" % inside, 1)


def _leading_ws_xref(data: bytes) -> bytes:
    # Mimics Microsoft Print to PDF, which records each object's xref offset at the
    # newline immediately before "N G obj" rather than on the first digit.
    import re
    table = data.index(b"\nxref") + 1

    def shift(match: re.Match[bytes]) -> bytes:
        off = int(match[1])
        if off > 1 and data[off - 1:off] == b"\n":
            off -= 1
        return b"%010d %s n" % (off, match[2])

    return data[:table] + re.sub(rb"(\d{10}) (\d{5}) n", shift, data[table:])


def corpus() -> list[tuple[str, bytes, bool]]:
    import pikepdf
    base = _reportlab()
    entries = [
        ("handmade classic xref", embedded_fixture.sample_pdf(), True),
        ("leading whitespace at xref offset", _leading_ws_xref(embedded_fixture.sample_pdf()), True),
        ("reportlab", base, True),
        ("reportlab uncompressed", _reportlab(compress=False), True),
        ("pypdf rewrite", _pypdf_rewrite(base), True),
        ("qpdf classic", _qpdf(base, object_stream_mode=pikepdf.ObjectStreamMode.disable), True),
        ("qpdf object + xref streams", _qpdf(base, object_stream_mode=pikepdf.ObjectStreamMode.generate), True),
        ("pypdf incremental update", _pypdf_incremental(base), True),
        ("qpdf linearized", _qpdf(base, linearize=True), False),
        ("qpdf encrypted", _qpdf_encrypted(base), False),
        ("hidden unreferenced object", _hidden_object(embedded_fixture.sample_pdf()), False),
        ("offset into another object", _overlapping_offset(embedded_fixture.sample_pdf()), False),
    ]
    return entries
