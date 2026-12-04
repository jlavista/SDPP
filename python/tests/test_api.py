"""The package surface (API.md 0.2.0): exports and version, the signing conveniences, sign_folder and verify options."""

import base64
from pathlib import Path
import re

import pytest

import sdpp
from sdpp import core
from support import DOMAIN, KEY65, KEY87, TIME, no_https, samples, secure
from tsa_helper import issue_chain

PACKAGE = Path(sdpp.__file__).resolve().parent
VERIFIED = "Verified (DNSSEC)"


def test_version_and_exports():
    assert sdpp.__version__ == sdpp.VERSION == "0.2.0"
    # Other libraries' interop tests read this exact line.
    assert '__version__ = "0.2.0"' in (PACKAGE / "__init__.py").read_text().splitlines()
    assert re.search(r'^version = "0\.2\.0"$', (PACKAGE.parent / "pyproject.toml").read_text(), re.M)
    assert [name for name in sdpp.__all__ if not hasattr(sdpp, name)] == []
    assert sdpp.ALGORITHMS == ("mldsa87", "mldsa65") and sdpp.DEFAULT_ALGORITHM == "mldsa87"
    assert sdpp.SUPPORTED_FORMATS == ("png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3", "docx",
                                      "xlsx", "pptx", "html", "js", "css", "json")
    assert list(sdpp.RESOLVERS) == ["cloudflare", "google", "quad9"]
    assert sdpp.DEFAULT_TSA_URLS == ("http://timestamp.digicert.com", "https://timestamp.sectigo.com")
    assert sdpp.STATUSES == ("Verified (DNSSEC)", "Verified (DNS + HTTPS)", "Invalid", "Revoked", "Unable to verify",
                             "Unsigned")
    source = "\n".join(p.read_text(encoding="utf-8") for p in [*PACKAGE.glob("*.py"), PACKAGE.parent / "pyproject.toml"])
    assert not re.search(r"ed25519|nacl", source, re.I)


def test_sign_file_embeds_when_possible_and_otherwise_signs_detached():
    png = samples()["png"]
    result = sdpp.sign_file(png, DOMAIN, "key1", KEY87, time=TIME)
    assert (result.mode, result.format, result.sidecar) == ("embedded", "png", None)
    assert sdpp.strip_embedded(result.file) == png
    for data, options in ((b"plain text\n", {}), (png, {"embed": False}), (b"[1]\n", {"filename": "list.json"})):
        result = sdpp.sign_file(data, DOMAIN, "key1", KEY87, time=TIME, **options)
        assert (result.mode, result.format, result.file) == ("detached", None, data)
        assert sdpp.verify(data, sidecar=result.sidecar, lookup_txt=secure).records[0].status == VERIFIED


def test_co_signing_a_sidecar():
    first = sdpp.sign_detached(b"text", DOMAIN, "key1", KEY87, time=TIME)
    both = sdpp.sign_detached(b"text", DOMAIN, "key2", KEY65, existing_sidecar=first,
                              source="https://example.org/text")
    lines = sdpp.parse_sidecar(both)
    assert both.startswith(first) and len(lines) == 2
    assert sdpp.parse_record(lines[1]).source == "https://example.org/text"
    report = sdpp.verify(b"text", sidecar=both, lookup_txt=secure)
    assert [(r.status, r.algorithm) for r in report.records] == [(VERIFIED, "mldsa87"), (VERIFIED, "mldsa65")]
    padded = first[:-1] + b"; tst=" + b"A" * (core.MAX_LINE - len(first) - 5) + b"\n"
    sdpp.sign_detached(b"text", DOMAIN, "key1", KEY87, existing_sidecar=padded * 7)
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_detached(b"text", DOMAIN, "key1", KEY87, existing_sidecar=padded * 8)
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_detached(b"text", DOMAIN, "key1", KEY87, existing_sidecar=b"not a sidecar")


def test_verify_options():
    sidecar = sdpp.sign_detached(b"text", DOMAIN, "key1", KEY87, time=TIME)
    with pytest.raises(ValueError, match="resolver"):
        sdpp.verify(b"text", sidecar=sidecar, resolver="example", lookup_txt=secure)
    for roots in ([], b"", "not PEM"):
        with pytest.raises(ValueError):
            sdpp.verify(b"text", sidecar=sidecar, tsa_roots=roots, lookup_txt=secure)
    root, _ = issue_chain()
    for roots in (None, "public", root, root.decode(), sdpp.load_tsa_roots(root)):
        result = sdpp.verify(b"text", sidecar=sidecar, tsa_roots=roots, lookup_txt=secure).records[0]
        assert (result.status, result.time_evidence.status) == (VERIFIED, "absent")
    with pytest.raises(ValueError):
        sdpp.load_tsa_roots(b"")
    for resolver in sdpp.RESOLVERS:
        assert sdpp.verify(b"text", sidecar=sidecar, resolver=resolver, lookup_txt=secure).key_lookups == 1


def files_in(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def records(root: Path, name: str) -> list[tuple[str, str]]:
    """(status, selector) of every record of `name`, from its sidecar when it has one."""
    path = root / name
    sidecar = Path(f"{path}.sdpp")
    report = sdpp.verify(path.read_bytes(), filename=path.name, lookup_txt=secure, fetch_https_key=no_https,
                         sidecar=sidecar.read_bytes() if sidecar.exists() else None)
    return [(r.status, r.selector) for r in report.records]


def test_sign_folder(tmp_path):
    sample = samples()
    tree = {
        "reports/q4.txt": b"Q4 revenue: $12.4M\n", "photo.png": sample["png"], "release.pdf": sample["pdf"],
        "memo.docx": sample["docx"], "page.html": sample["html"], "app.js": sample["js"],
        "styles.css": sample["css"], "data.json": sample["json"], "array.json": b"[1, 2, 3]\n",
        "broken.pdf": b"%PDF-1.7\nnot really a pdf\n", ".hidden": b"skip", ".git/config": b"skip",
        "orphan.txt.sdpp": b"not a signature\n",
    }
    for name, data in tree.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    warnings = []

    def sign(selector="key1", key=KEY87, **options):
        written = sdpp.sign_folder(tmp_path, DOMAIN, selector, key, time=TIME, warn=warnings.append, **options)
        return [p.relative_to(tmp_path).as_posix() for p in written]

    signed = ["app.js", "array.json.sdpp", "broken.pdf.sdpp", "data.json", "memo.docx", "page.html", "photo.png",
              "release.pdf", "reports/q4.txt.sdpp", "styles.css"]
    targets = [name.removesuffix(".sdpp") for name in signed]
    assert sign() == signed
    assert len(warnings) == 2
    for warning, name in zip(warnings, ("array.json", "broken.pdf")):
        assert warning.startswith(f"{tmp_path / name}: ") and warning.endswith(f"; signing in {name}.sdpp instead")
    for name in targets:
        assert records(tmp_path, name) == [(VERIFIED, "key1")], name
    for name in (".hidden", ".git/config", "orphan.txt.sdpp"):
        assert (tmp_path / name).read_bytes() == tree[name]
    for name in ("photo.png", "release.pdf", "memo.docx", "page.html"):
        assert sdpp.strip_embedded((tmp_path / name).read_bytes(), name) == tree[name]

    # Nothing to do on a second run (and no repeated warnings); a changed file gets a fresh sidecar.
    warnings.clear()
    before = files_in(tmp_path)
    assert sign() == [] and warnings == [] and files_in(tmp_path) == before
    (tmp_path / "reports/q4.txt").write_bytes(b"Q4 revenue: $12.5M (restated)\n")
    assert sign() == ["reports/q4.txt.sdpp"]
    assert len(sdpp.parse_sidecar((tmp_path / "reports/q4.txt.sdpp").read_bytes())) == 1
    assert records(tmp_path, "reports/q4.txt") == [(VERIFIED, "key1")]

    # A second signer adds its record next to the first: embedded or in the sidecar.
    assert sign("key2", KEY65) == signed
    for name in targets:
        assert records(tmp_path, name) == [(VERIFIED, "key1"), (VERIFIED, "key2")], name

    # embed=False signs in sidecars but skips files that already carry an embedded record from this signer;
    # embedding later moves the signature into the file and removes the sidecar.
    (tmp_path / "late.png").write_bytes(sample["png"])
    assert sign(embed=False) == ["late.png.sdpp"]
    assert sign() == ["late.png"]
    assert not (tmp_path / "late.png.sdpp").exists() and records(tmp_path, "late.png") == [(VERIFIED, "key1")]

    # Embedding would invalidate another signer's sidecar record, so the file is co-signed in the sidecar instead.
    (tmp_path / "shared.png").write_bytes(sample["png"])
    (tmp_path / "shared.png.sdpp").write_bytes(sdpp.sign_detached(sample["png"], DOMAIN, "key2", KEY65, time=TIME))
    warnings.clear()
    assert sign() == ["shared.png.sdpp"]
    assert (tmp_path / "shared.png").read_bytes() == sample["png"]
    assert records(tmp_path, "shared.png") == [(VERIFIED, "key2"), (VERIFIED, "key1")]
    assert len(warnings) == 1 and "other signers" in warnings[0]

    # A stale sidecar is replaced by the embedded signature.
    (tmp_path / "moved.png").write_bytes(sample["png"])
    (tmp_path / "moved.png.sdpp").write_bytes(sdpp.sign_detached(b"old", DOMAIN, "key2", KEY65, time=TIME))
    assert sign() == ["moved.png"] and not (tmp_path / "moved.png.sdpp").exists()

    with pytest.raises(ValueError):
        sdpp.sign_folder(tmp_path / "photo.png", DOMAIN, "key1", KEY87)
    with pytest.raises(sdpp.Unsupported):
        sdpp.sign_folder(tmp_path, DOMAIN, "key1", KEY87, deterministic=True)
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_folder(tmp_path, "Example.org", "key1", KEY87)


# --- The four sign_folder cases every library runs (T1-T4) -------------------------------------------------------

def photo_folder(folder: Path, png: bytes, sidecar: bytes | None = None) -> tuple[Path, Path]:
    photo, sidecar_path = folder / "photo.png", folder / "photo.png.sdpp"
    photo.write_bytes(png)
    if sidecar is not None:
        sidecar_path.write_bytes(sidecar)
    return photo, sidecar_path


def sign_as_key1(folder: Path, warnings: list[str], **options) -> list[Path]:
    return sdpp.sign_folder(folder, DOMAIN, "key1", KEY87, time=TIME, warn=warnings.append, **options)


def test_sign_folder_t1_co_signs_another_signers_sidecar(tmp_path):
    png = samples()["png"]
    theirs = sdpp.sign_detached(png, "other.example", "key2", KEY65, time=TIME)
    photo, sidecar = photo_folder(tmp_path, png, theirs)
    warnings = []
    assert sign_as_key1(tmp_path, warnings) == [sidecar]
    assert photo.read_bytes() == png and len(warnings) == 1
    lines = sdpp.parse_sidecar(sidecar.read_bytes())
    assert len(lines) == 2 and (lines[0] + "\n").encode() == theirs
    assert records(tmp_path, "photo.png") == [("Unable to verify", "key2"), (VERIFIED, "key1")]


def test_sign_folder_t2_second_run_is_idempotent(tmp_path):
    png = samples()["png"]
    photo_folder(tmp_path, png, sdpp.sign_detached(png, "other.example", "key2", KEY65, time=TIME))
    warnings = []
    assert len(sign_as_key1(tmp_path, warnings)) == 1 and len(warnings) == 1
    warnings.clear()
    before = files_in(tmp_path)
    assert sign_as_key1(tmp_path, warnings) == [] and warnings == [] and files_in(tmp_path) == before


def test_sign_folder_t3_embed_false_keeps_our_embedded_record(tmp_path):
    signed = sdpp.sign_embedded(samples()["png"], DOMAIN, "key1", KEY87, time=TIME)
    photo, sidecar = photo_folder(tmp_path, signed)
    warnings = []
    assert sign_as_key1(tmp_path, warnings, embed=False) == [] and warnings == []
    assert photo.read_bytes() == signed and not sidecar.exists()


def test_sign_folder_t4_moves_our_sidecar_record_into_the_file(tmp_path):
    png = samples()["png"]
    photo, sidecar = photo_folder(tmp_path, png, sdpp.sign_detached(png, DOMAIN, "key1", KEY87, time=TIME))
    warnings = []
    assert sign_as_key1(tmp_path, warnings) == [photo] and warnings == []
    assert not sidecar.exists() and sdpp.strip_embedded(photo.read_bytes()) == png
    assert records(tmp_path, "photo.png") == [(VERIFIED, "key1")]


def test_report_binding():
    """`detached` for a sidecar or a file of no supported format, otherwise the detected format, also for an unsigned
    file or a signed one outside the profile (malformed blocks: test_embedded and the embedded vectors)."""
    sample = samples()
    pdf = sdpp.sign_embedded(sample["pdf"], DOMAIN, "key1", KEY87, time=TIME)
    assert pdf.count(b"Acme Corp ") == 1
    cases = [
        (sample["png"], sdpp.sign_detached(sample["png"], DOMAIN, "key1", KEY87, time=TIME), "detached", VERIFIED),
        (b"plain text\n", None, "detached", "Unsigned"),
        (sample["png"], None, "png", "Unsigned"),
        # Signed, then changed to name a /ByteRange (an existing digital signature), which the PDF profile excludes.
        (pdf.replace(b"Acme Corp ", b"/ByteRange"), None, "pdf", "Unable to verify"),
    ]
    for data, sidecar, binding, status in cases:
        report = sdpp.verify(data, sidecar=sidecar, lookup_txt=secure, fetch_https_key=no_https)
        assert (report.binding, [r.status for r in report.records]) == (binding, [status])


def test_records_and_sidecars_are_ascii():
    line = sdpp.sign_detached(b"x", DOMAIN, "key1", KEY87, time=TIME)
    with pytest.raises(sdpp.FormatError):
        sdpp.parse_record(line[:-1] + "\u00e9".encode())
    assert base64.b64decode(sdpp.parse_record(line[:-1]).unsigned.split("; p=")[1].split(";")[0]) == \
        sdpp.public_key(KEY87)
