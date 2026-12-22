"""The package surface (API.md 0.3.0): exports and version, the signing conveniences, sign_folder and verify options."""

import base64
import os
from pathlib import Path
import re
import sys

import pytest

import sdpp
from sdpp import api, core, embed
from support import DOMAIN, KEY65, KEY87, TIME, no_https, samples, secure
from tsa_helper import issue_chain

PACKAGE = Path(sdpp.__file__).resolve().parent
VERIFIED = "Verified (DNSSEC)"


def test_version_and_exports():
    assert sdpp.__version__ == sdpp.VERSION == "0.3.0"
    # Other libraries' interop tests read this exact line.
    assert '__version__ = "0.3.0"' in (PACKAGE / "__init__.py").read_text().splitlines()
    assert re.search(r'^version = "0\.3\.0"$', (PACKAGE.parent / "pyproject.toml").read_text(), re.M)
    assert [name for name in sdpp.__all__ if not hasattr(sdpp, name)] == []
    assert sdpp.ALGORITHMS == ("mldsa87", "mldsa65") and sdpp.DEFAULT_ALGORITHM == "mldsa87"
    assert sdpp.SUPPORTED_FORMATS == ("png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3", "docx",
                                      "xlsx", "pptx", "html", "js", "css", "json")
    assert list(sdpp.RESOLVERS) == ["cloudflare", "google", "quad9", "dnssb"]
    assert sdpp.DEFAULT_TSA_URLS == ("http://timestamp.digicert.com", "https://timestamp.sectigo.com")
    assert sdpp.STATUSES == ("Verified (DNSSEC)", "Verified (DNS + HTTPS)", "Verified (DNS, 3 resolvers)",
                             "Verified (DNS + public record)", "Invalid", "Revoked", "Unable to verify",
                             "Unsigned")
    # SDPP signs only with ML-DSA. Sigsum's logs, witnesses and submitters sign with Ed25519 by its design, so only
    # sigsum.py, which checks their proofs as public-record evidence beside a key history, may name it.
    source = "\n".join(p.read_text(encoding="utf-8") for p in [*PACKAGE.glob("*.py"), PACKAGE.parent / "pyproject.toml"]
                       if p.name != "sigsum.py")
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

    signed = ["app.js.sdpp", "array.json.sdpp", "broken.pdf.sdpp", "data.json.sdpp", "memo.docx", "page.html", "photo.png",
              "release.pdf", "reports/q4.txt.sdpp", "styles.css.sdpp"]
    targets = [name.removesuffix(".sdpp") for name in signed]
    assert sign() == signed
    sidecar = tmp_path / "reports/q4.txt.sdpp"
    assert sidecar.stat().st_mode == (tmp_path / "reports/q4.txt").stat().st_mode
    sidecar.chmod(0o600)
    restricted = sidecar.stat().st_mode
    assert len(warnings) == 1
    assert warnings[0].startswith(f"{tmp_path / 'broken.pdf'}: ") and warnings[0].endswith("; signing in broken.pdf.sdpp instead")
    for name in ("app.js", "data.json", "styles.css"):
        assert (tmp_path / name).read_bytes() == tree[name]
        explicit = sdpp.sign_file(tree[name], DOMAIN, "key1", KEY87, filename=name, embed=True)
        assert sdpp.strip_embedded(explicit.file, name) == tree[name]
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
    assert sidecar.stat().st_mode == restricted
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


@pytest.mark.parametrize("embed", [True, False])
@pytest.mark.parametrize("mixed", [True, False])
@pytest.mark.parametrize("old,new", [(b"v=1;", b"v=2;"), (b"a=mldsa65;", b"a=future;")])
def test_folder_skips_unsupported_records(tmp_path, embed, mixed, old, new):
    png = samples()["png"]
    theirs = sdpp.sign_detached(png, "other.example", "key2", KEY65, time=TIME)
    original = theirs.replace(old, new) + (theirs if mixed else b"")
    photo, sidecar = photo_folder(tmp_path, png, original)
    warnings = []
    assert sign_as_key1(tmp_path, warnings, embed=embed) == []
    assert photo.read_bytes() == png and sidecar.read_bytes() == original
    assert len(warnings) == 1 and "unsupported record" in warnings[0]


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


def test_sign_file_propagates_malformed_embedded_and_format_errors():
    signed_pdf = sdpp.sign_embedded(samples()["pdf"], DOMAIN, "key1", KEY87, time=TIME)
    start = signed_pdf.index(embed.PDF_BEGIN)
    end = signed_pdf.index(embed.PDF_END) + len(embed.PDF_END)
    dup_pdf = signed_pdf[:start] + signed_pdf[start:end] + signed_pdf[start:]

    # Malformed existing embedded blocks must propagate EmbedError instead of silently writing a sidecar.
    with pytest.raises(embed.EmbedError):
        sdpp.sign_file(dup_pdf, DOMAIN, "key1", KEY87, time=TIME, filename="report.pdf")

    signed_html = sdpp.sign_embedded(samples()["html"], DOMAIN, "key1", KEY87, time=TIME, filename="page.html")
    trailing_html = b" " + signed_html
    with pytest.raises(embed.EmbedError):
        sdpp.sign_file(trailing_html, DOMAIN, "key1", KEY87, time=TIME, filename="page.html")

    # Invalid domain or selector must propagate FormatError rather than falling back to detached.
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_file(samples()["png"], "not a domain", "key1", KEY87, time=TIME)
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_file(samples()["png"], DOMAIN, "bad selector!", KEY87, time=TIME)

    # UnsupportedProfile (e.g., signed PDF outside structural profile) still falls back to detached.
    out_of_profile = signed_pdf.replace(b"Acme Corp ", b"/ByteRange")
    fallback = sdpp.sign_file(out_of_profile, DOMAIN, "key1", KEY87, time=TIME, filename="signed.pdf")
    assert (fallback.mode, fallback.format, fallback.file) == ("detached", None, out_of_profile)
    assert fallback.sidecar is not None


def test_sign_folder_skips_links_and_refuses_linked_sidecars(tmp_path, monkeypatch):
    # Reject non-directory path.
    not_a_dir = tmp_path / "single.txt"
    not_a_dir.write_bytes(b"hello\n")
    with pytest.raises(ValueError, match="not a folder"):
        sdpp.sign_folder(not_a_dir, DOMAIN, "key1", KEY87, time=TIME)

    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_bytes(b"do not sign\n")

    root = tmp_path / "site"
    root.mkdir()
    real_file = root / "real.txt"
    real_file.write_bytes(b"real\n")
    fake_link_file = root / "linked.txt"
    fake_link_file.write_bytes(b"linked\n")
    fake_link_dir = root / "linked_dir"
    fake_link_dir.mkdir()
    inside_link_dir = fake_link_dir / "nested.txt"
    inside_link_dir.write_bytes(b"nested\n")

    # On Windows, also exercise a real NTFS directory junction without requiring admin symlink privileges.
    junction = root / "junction_dir"
    has_junction = False
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(junction))
        has_junction = True

    simulated_links = {fake_link_file.resolve(), fake_link_dir.resolve()}
    orig_is_link = api._is_link
    monkeypatch.setattr(api, "_is_link", lambda p: orig_is_link(p) or p.resolve() in simulated_links)

    try:
        written = sdpp.sign_folder(root, DOMAIN, "key1", KEY87, time=TIME)
        assert written == [Path(f"{real_file}.sdpp")]
        assert not Path(f"{fake_link_file}.sdpp").exists()
        assert not Path(f"{inside_link_dir}.sdpp").exists()
        if has_junction:
            assert not Path(f"{secret}.sdpp").exists()
    finally:
        if has_junction and junction.exists():
            os.rmdir(junction)

    # Refuses a symlinked sidecar without reading, writing, or unlinking through it.
    sidecar_target = outside / "target.sdpp"
    sidecar_target.write_bytes(b"preserve me\n")
    victim_dir = tmp_path / "victim"
    victim_dir.mkdir()
    doc = victim_dir / "doc.txt"
    doc.write_bytes(b"doc\n")
    sidecar = victim_dir / "doc.txt.sdpp"
    sidecar.write_bytes(b"placeholder\n")

    monkeypatch.setattr(api, "_is_link", lambda p: orig_is_link(p) or p.resolve() == sidecar.resolve())
    with pytest.raises(ValueError, match="symlink"):
        sdpp.sign_folder(victim_dir, DOMAIN, "key1", KEY87, time=TIME, embed=True)
    assert sidecar.exists() and sidecar.read_bytes() == b"placeholder\n"
    assert sidecar_target.read_bytes() == b"preserve me\n"

    # Also test real OS symlinks when the platform/user permits creating them.
    real_sym_root = tmp_path / "real_sym"
    real_sym_root.mkdir()
    (real_sym_root / "ok.txt").write_bytes(b"ok\n")
    try:
        os.symlink(secret, real_sym_root / "sym.txt")
        os.symlink(outside, real_sym_root / "sym_dir", target_is_directory=True)
    except OSError:
        return
    monkeypatch.setattr(api, "_is_link", orig_is_link)
    written = sdpp.sign_folder(real_sym_root, DOMAIN, "key1", KEY87, time=TIME)
    assert written == [real_sym_root / "ok.txt.sdpp"]
    assert not (real_sym_root / "sym.txt.sdpp").exists()
    assert not (outside / "secret.txt.sdpp").exists()


def test_sign_folder_does_not_skip_forged_or_foreign_same_selector_record(tmp_path):
    # Case 1: Sidecar contains a corrupted signature with matching domain & selector.
    folder1 = tmp_path / "corrupt_sidecar"
    folder1.mkdir()
    doc = folder1 / "doc.txt"
    doc.write_bytes(b"hello\n")
    valid_line = sdpp.sign_detached(b"hello\n", DOMAIN, "key1", KEY87, time=TIME)
    sig_pos = valid_line.index(b"; b=") + 4
    flipped_ch = b"B" if valid_line[sig_pos:sig_pos + 1] == b"A" else b"A"
    corrupt_line = valid_line[:sig_pos] + flipped_ch + valid_line[sig_pos + 1:]
    (folder1 / "doc.txt.sdpp").write_bytes(corrupt_line)

    written = sdpp.sign_folder(folder1, DOMAIN, "key1", KEY87, time=TIME)
    assert written == [folder1 / "doc.txt.sdpp"]
    report = sdpp.verify(doc.read_bytes(), sidecar=(folder1 / "doc.txt.sdpp").read_bytes(),
                         lookup_txt=secure, fetch_https_key=no_https)
    assert [(r.status, r.selector) for r in report.records] == [(VERIFIED, "key1")]

    # Case 2: Sidecar contains a cryptographically valid record signed by a DIFFERENT key claiming our domain/selector.
    folder2 = tmp_path / "foreign_key"
    folder2.mkdir()
    doc2 = folder2 / "doc.txt"
    doc2.write_bytes(b"hello\n")
    attacker_key = sdpp.generate_key("mldsa87")
    forged_line = sdpp.sign_detached(b"hello\n", DOMAIN, "key1", attacker_key, time=TIME)
    (folder2 / "doc.txt.sdpp").write_bytes(forged_line)

    written = sdpp.sign_folder(folder2, DOMAIN, "key1", KEY87, time=TIME)
    assert written == [folder2 / "doc.txt.sdpp"]
    lines = sdpp.parse_sidecar((folder2 / "doc.txt.sdpp").read_bytes())
    assert len(lines) == 2
    assert any(sdpp.parse_record(line).public_key == sdpp.public_key(KEY87) for line in lines)

    # Case 3: Embedded PNG carrying a corrupted record with our domain & selector is re-signed, not skipped.
    folder3 = tmp_path / "corrupt_embedded"
    folder3.mkdir()
    png = samples()["png"]
    bad_png = embed.rewrite(png, "photo.png", embed.extract(png), corrupt_line)
    photo = folder3 / "photo.png"
    photo.write_bytes(bad_png)

    written = sdpp.sign_folder(folder3, DOMAIN, "key1", KEY87, time=TIME, embed=True)
    assert written == [photo]
    report = sdpp.verify(photo.read_bytes(), lookup_txt=secure, fetch_https_key=no_https)
    assert [(r.status, r.selector) for r in report.records] == [(VERIFIED, "key1")]
