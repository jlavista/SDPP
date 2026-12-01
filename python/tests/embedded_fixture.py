"""Build the embedded-binding test vectors.

The PNG, JPEG, MP4 and MP3 samples live in fixtures/embedded. The PDF sample is
generated here, so no PDF file needs to sit in a synced folder where document
management tools may rewrite it. Run as a script to rewrite
fixtures/sdpp-embedded-vectors-00.json. Ed25519 is deterministic, so the output
is stable and tests compare it with the committed file.
"""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sdpp import embed

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SAMPLES = {"png": "sample.png", "jpeg": "sample.jpg", "mp4": "sample.mp4", "mp3": "sample.mp3"}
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


def samples() -> dict[str, bytes]:
    files = {binding: (FIXTURES / "embedded" / name).read_bytes() for binding, name in SAMPLES.items()}
    files["pdf"] = sample_pdf()
    return files


def test_key() -> Ed25519PrivateKey:
    vectors = json.loads((FIXTURES / "sdpp-test-vectors-00.json").read_text())
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["positive"]["seed_hex"]))


def build() -> dict:
    key = test_key()
    cases = []
    for binding, original in samples().items():
        signed = embed.sign_embedded(original, key, DOMAIN, SELECTOR, TIMESTAMP)
        found = embed.extract(signed)
        assert found is not None and found.content == original and found.payload is not None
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
