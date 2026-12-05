"""The `sdpp` command line (FILES/pq-port/CLI-CONTRACT.md) with the network mocked: TSA requests go to a test
authority through `cli._send`, DNS answers come from the test keys, sleeps are recorded instead of slept."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

import pytest

import sdpp
from sdpp import cli, doh, tsa
from support import DOMAIN, KEY65, KEY87, TIME, TXT, no_https, samples, secure
from tsa_helper import GEN_TIME, LEAF_NOT_AFTER, issue_chain

DIGICERT, SECTIGO = sdpp.DEFAULT_TSA_URLS
PASSPHRASE = "correct horse battery staple"
SIGNER = "Common Name: SDPP TEST ONLY timestamp signer"


@pytest.fixture(scope="module")
def chain():
    return issue_chain()


class Authority:
    """The fake network behind `cli._send`: the test TSA answers every URL except those in `down`."""

    def __init__(self, reply):
        self.reply, self.down, self.urls = reply, set(), []

    def __call__(self, url, request):
        self.urls.append(url)
        if url in self.down:
            raise tsa.TsaError(f"cannot connect to {url}", retry=True, unreachable=True)
        return self.reply(request)


def unexpected(*args, **kwargs):
    raise AssertionError(f"unexpected call {args}")


@dataclass
class Env:
    tmp: Path
    key: Path
    root: Path
    roots: Any
    tsa: Authority
    sleeps: list
    capsys: Any

    def run(self, *args) -> tuple[int, str, str]:
        code = cli.main([str(a) for a in args])
        captured = self.capsys.readouterr()
        return code, captured.out, captured.err

    def file(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def sign(self, path: Path, *options) -> tuple[int, str, str]:
        return self.run("sign", path, "--key", self.key, "--domain", DOMAIN, "--selector", "key1", *options)

    def report(self, path: Path, sidecar: Path | None = None) -> sdpp.Report:
        sidecar = sidecar or Path(f"{path}.sdpp")
        return sdpp.verify(path.read_bytes(), filename=path.name, lookup_txt=secure, fetch_https_key=no_https,
                           sidecar=sidecar.read_bytes() if sidecar.exists() else None, tsa_roots=self.roots)


@pytest.fixture
def env(tmp_path, chain, capsys, monkeypatch):
    root_pem, reply = chain
    root = tmp_path / "tsa-root.pem"
    root.write_bytes(root_pem)
    key = tmp_path / "key1.pem"
    key.write_text(sdpp.export_private_key(KEY87))
    authority, sleeps = Authority(reply), []
    monkeypatch.setattr(cli, "_send", authority)
    monkeypatch.setattr(cli, "_sleep", sleeps.append)
    monkeypatch.setattr(cli, "_now", lambda: TIME)
    monkeypatch.setattr(cli, "_secret", unexpected)
    monkeypatch.setattr(tsa, "post", unexpected)
    monkeypatch.setattr(doh, "lookup", lambda name, resolver="cloudflare": secure(name))
    monkeypatch.setattr(doh, "fetch_https_key", no_https)
    return Env(tmp_path, key, root, root_pem, authority, sleeps, capsys)


def records(sidecar: Path) -> list[sdpp.Record]:
    return [sdpp.parse_record(line) for line in sdpp.parse_sidecar(sidecar.read_bytes())]


# --- help and version -----------------------------------------------------------------------------------------

def test_help_and_version(env):
    code, out, err = env.run()
    assert code == 2 and out == "" and "Usage:" in err
    for args in (["help"], ["--help"], ["-h"]):
        code, out, _ = env.run(*args)
        assert code == 0 and out.startswith("sdpp 0.2.0 - Simple Domain Provenance Protocol")
    for args in (["version"], ["--version"]):
        assert env.run(*args) == (0, "sdpp 0.2.0 (Python)\n", "")
    for command, text in cli.HELP.items():
        assert env.run("help", command) == (0, text + "\n", "")
        assert env.run(command, "--help") == (0, text + "\n", "")
        assert f"\n  {command} " in cli.USAGE, command
    for args in (["help", "nope"], ["nope"]):
        code, _, err = env.run(*args)
        assert code == 2 and "unknown command 'nope'" in err
    code, out, err = env.run("sign", "file.txt")
    assert code == 2 and out == "" and "required" in err and "Usage: sdpp sign FILE" in err


def test_help_lists_every_option():
    for command, (build, _) in cli.COMMANDS.items():
        options = {o for action in build()._actions for o in action.option_strings}
        for option in options:
            assert re.search(rf"{re.escape(option)}\b", cli.HELP[command]), (command, option)
    assert not re.search(r"ed25519|\.seed\b|k=ed", "\n".join(cli.HELP.values()) + cli.USAGE, re.I)


# --- keygen ---------------------------------------------------------------------------------------------------

def test_keygen_writes_an_encrypted_key_and_the_files_to_publish(env, monkeypatch):
    monkeypatch.setenv("SDPP_TEST_PASS", PASSPHRASE)
    out_dir = env.tmp / "keys"
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k9", "--out-dir", out_dir,
                             "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 0 and err == ""
    pem = (out_dir / "k9.pem").read_text()
    assert pem.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    key = sdpp.load_private_key(pem, PASSPHRASE)
    assert sdpp.key_algorithm(key) == "mldsa87"
    line = sdpp.dns_txt_record(sdpp.public_key(key))
    assert (out_dir / "k9.txt").read_bytes() == (line + "\n").encode()
    assert (out_dir / "k9.pub").read_text() == sdpp.public_key_file(sdpp.public_key(key))
    for text in ("ML-DSA-87", "k9._sdpp.example.org", f"Value  {line}\n",
                 "https://example.org/.well-known/sdpp/k9.txt", "https://example.org/.well-known/sdpp/k9.pub"):
        assert text in out

    before = {p.name: p.read_bytes() for p in out_dir.iterdir()}
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k9", "--out-dir", out_dir,
                             "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and "already exists" in err
    assert {p.name: p.read_bytes() for p in out_dir.iterdir()} == before
    (out_dir / "k8.pub").write_text("mine\n")
    code, _, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k8", "--out-dir", out_dir,
                           "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and not (out_dir / "k8.pem").exists() and not (out_dir / "k8.txt").exists()


def test_keygen_prompts_twice_and_plaintext_needs_a_flag(env, monkeypatch):
    answers = iter(["one", "two"])
    monkeypatch.setattr(cli, "_secret", lambda prompt: next(answers))
    code, _, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k7", "--out-dir", env.tmp)
    assert code == 2 and "match" in err and not list(env.tmp.glob("k7.*"))
    answers = iter([PASSPHRASE, PASSPHRASE])
    assert env.run("keygen", "--domain", DOMAIN, "--selector", "k7", "--out-dir", env.tmp)[0] == 0
    assert sdpp.load_private_key((env.tmp / "k7.pem").read_bytes(), PASSPHRASE)

    (env.tmp / "secret").mkdir()
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k6", "--alg", "mldsa65", "--key",
                             env.tmp / "secret" / "k6-private.pem", "--out-dir", env.tmp / "public",
                             "--insecure-plaintext", "--json")
    assert code == 0 and "NOT encrypted" in err
    result = json.loads(out)
    assert list(result) == ["algorithm", "domain", "selector", "dns_name", "dns_txt", "https_url", "https_file",
                            "pub_url", "pub_file", "private_key", "encrypted"]
    key = sdpp.load_private_key(Path(result["private_key"]).read_bytes())
    assert (result["algorithm"], result["encrypted"], sdpp.key_algorithm(key)) == ("mldsa65", False, "mldsa65")
    assert result["dns_txt"] == sdpp.dns_txt_record(key) and result["dns_name"] == "k6._sdpp.example.org"
    assert Path(result["https_file"]) == env.tmp / "public" / "k6.txt"

    for args in (["--insecure-plaintext", "--passphrase-env", "X"], ["--alg", "ed25519"], ["--domain", "Bad..org"]):
        base = ["keygen", "--domain", DOMAIN, "--selector", "k5", "--out-dir", env.tmp]
        code, _, err = env.run(*base, *args)
        assert code == 2 and not list(env.tmp.glob("k5.*")), args


# --- sign -----------------------------------------------------------------------------------------------------

def test_sign_adds_a_timestamp_by_default(env):
    path = env.file("report.txt", b"Q4 revenue: $12.4M\n")
    code, out, err = env.sign(path, "--tsa-ca", env.root)
    sidecar = Path(f"{path}.sdpp")
    assert code == 0 and err == "" and env.tsa.urls == [DIGICERT]
    assert out.splitlines() == [str(sidecar), "  Signature    detached (.sdpp)",
                                "  Algorithm    ML-DSA-87 (post-quantum signature)",
                                '  Signed by    example.org (selector "key1")',
                                f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} ({DIGICERT})"]
    (record,) = records(sidecar)
    assert (record.time, len(record.timestamp_tokens)) == (TIME, 1)
    result = env.report(path).records[0]
    assert result.status == "Verified (DNSSEC)"
    assert (result.time_evidence.status, result.time_evidence.trusted_time) == ("trusted", GEN_TIME)


def test_sign_falls_back_to_sectigo_and_never_fails_for_a_timestamp(env):
    env.tsa.down = {DIGICERT}
    path = env.file("a.txt", b"a\n")
    code, out, _ = env.sign(path, "--tsa-ca", env.root)
    assert code == 0 and env.tsa.urls == [DIGICERT, SECTIGO] and f"({SECTIGO})" in out

    env.tsa.down, env.tsa.urls = {DIGICERT, SECTIGO}, []
    path = env.file("b.txt", b"b\n")
    code, out, err = env.sign(path, "--tsa-ca", env.root, "--json")
    assert code == 0 and env.tsa.urls == [DIGICERT, SECTIGO]
    assert f"{path}.sdpp: no timestamp was added" in err and f"sdpp timestamp {path}.sdpp --in-place" in err
    result = json.loads(out)
    assert list(result) == ["path", "mode", "format", "algorithm", "domain", "selector", "timestamp", "warnings"]
    assert (result["path"], result["mode"], result["timestamp"]) == (f"{path}.sdpp", "detached", None)
    assert len(result["warnings"]) == 1
    assert records(Path(f"{path}.sdpp"))[0].timestamp_tokens == ()

    # A token that does not validate against the roots in use is never attached (here: the built-in public roots).
    env.tsa.down, env.tsa.urls = set(), []
    path = env.file("c.txt", b"c\n")
    code, out, err = env.sign(path)
    assert code == 0 and env.tsa.urls == [DIGICERT, SECTIGO] and "no timestamp was added" in err
    assert "none (see the warning)" in out and records(Path(f"{path}.sdpp"))[0].timestamp_tokens == ()


def test_sign_timestamp_options(env):
    path = env.file("a.txt", b"a\n")
    code, out, err = env.sign(path, "--no-timestamp")
    assert code == 0 and err == "" and env.tsa.urls == [] and "none (--no-timestamp)" in out

    path = env.file("b.txt", b"b\n")
    env.tsa.down = {"https://tsa.example/rfc3161"}
    code, out, err = env.sign(path, "--tsa", "https://tsa.example/rfc3161", "--tsa-ca", env.root)
    assert code == 0 and env.tsa.urls == ["https://tsa.example/rfc3161"] and "no timestamp was added" in err

    for options in (["--tsa", "pq"], ["--tsa", "ftp://tsa.example/"], ["--no-timestamp", "--tsa", DIGICERT],
                    ["--no-timestamp", "--tsa-ca", env.root]):
        target = env.file("c.txt", b"c\n")
        code, out, err = env.sign(target, *options)
        assert code == 2 and out == "" and not Path(f"{target}.sdpp").exists(), options
    assert "only available in the Go" in env.sign(target, "--tsa", "pq")[2]


def test_sign_embeds_on_request_and_co_signs_sidecars(env):
    png = samples()["png"]
    photo = env.file("photo.png", png)
    code, out, _ = env.sign(photo, "--embed", "--tsa-ca", env.root)
    signed = env.tmp / "photo-signed.png"
    assert code == 0 and out.splitlines()[:2] == [str(signed), "  Signature    embedded in the PNG image"]
    assert photo.read_bytes() == png and sdpp.strip_embedded(signed.read_bytes()) == png
    assert env.report(signed).records[0].time_evidence.status == "trusted"
    assert env.sign(photo, "--embed", "--no-timestamp")[0] == 2  # photo-signed.png exists
    code, out, _ = env.sign(photo, "--embed", "--no-timestamp", "--out", env.tmp / "copy.png")
    assert code == 0 and out.startswith(f"{env.tmp / 'copy.png'}\n")

    notes = env.file("notes.txt", b"notes\n")
    code, out, err = env.sign(notes, "--embed", "--no-timestamp")
    assert code == 0 and out.startswith(f"{notes}.sdpp\n") and "cannot carry an embedded signature" in err

    # --embed --out honors --out on detached fallback (for both non-embeddable and out-of-profile formats).
    plain = env.file("plain.txt", b"plain\n")
    custom_out = env.tmp / "custom-sidecar.sdpp"
    code, out, err = env.sign(plain, "--embed", "--out", custom_out, "--no-timestamp")
    assert code == 0 and out.startswith(f"{custom_out}\n")
    assert f"writing {custom_out} instead" in err
    assert custom_out.exists() and not Path(f"{plain}.sdpp").exists()
    assert env.report(plain, custom_out).records[0].status == "Verified (DNSSEC)"
    # Existing --out must be refused even on detached fallback.
    code, _, err = env.sign(plain, "--embed", "--out", custom_out, "--no-timestamp")
    assert code == 2 and "already exists" in err
    # Unsupported-profile PDF also falls back to --out rather than <input>.sdpp.
    bad_pdf = env.file("bad.pdf", samples()["pdf"].replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R"))
    pdf_out = env.tmp / "bad-pdf-sig.sdpp"
    code, out, err = env.sign(bad_pdf, "--embed", "--out", pdf_out, "--no-timestamp")
    assert code == 0 and out.startswith(f"{pdf_out}\n")
    assert pdf_out.exists() and not Path(f"{bad_pdf}.sdpp").exists()
    assert env.report(bad_pdf, pdf_out).records[0].status == "Verified (DNSSEC)"

    key2 = env.tmp / "key2.pem"
    key2.write_text(sdpp.export_private_key(KEY65))
    code, out, _ = env.run("sign", notes, "--key", key2, "--domain", DOMAIN, "--selector", "key2", "--source",
                           "https://example.org/notes.txt", "--tsa-ca", env.root)
    assert code == 0 and "ML-DSA-65 (post-quantum signature)" in out
    first, second = records(Path(f"{notes}.sdpp"))
    assert (first.algorithm, second.algorithm, second.source) == ("mldsa87", "mldsa65", "https://example.org/notes.txt")
    assert (len(first.timestamp_tokens), len(second.timestamp_tokens)) == (0, 1)
    assert [r.status for r in env.report(notes).records] == ["Verified (DNSSEC)"] * 2

    notes.write_bytes(b"notes, edited\n")
    code, _, err = env.sign(notes, "--no-timestamp")
    assert code == 0 and "stale" in err and len(records(Path(f"{notes}.sdpp"))) == 1
    code, _, err = env.sign(notes, "--no-timestamp", "--out", env.tmp / "photo.png")
    assert code == 2 and "already exists" in err


def test_sign_with_an_encrypted_key(env, monkeypatch):
    env.key.write_text(sdpp.export_private_key(KEY87, PASSPHRASE))
    path = env.file("a.txt", b"a\n")
    code, _, err = env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and "SDPP_TEST_PASS" in err and not Path(f"{path}.sdpp").exists()
    monkeypatch.setenv("SDPP_TEST_PASS", "wrong")
    assert env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")[0] == 2
    monkeypatch.setenv("SDPP_TEST_PASS", PASSPHRASE)
    assert env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")[0] == 0
    monkeypatch.setattr(cli, "_secret", lambda prompt: PASSPHRASE)
    assert env.sign(env.file("b.txt", b"b\n"), "--no-timestamp")[0] == 0


# --- sign-folder ----------------------------------------------------------------------------------------------

def test_sign_folder_prints_only_the_written_paths_and_paces_sectigo(env):
    sample = samples()
    folder = env.tmp / "site"
    for name, data in (("a.txt", b"a\n"), ("b.png", sample["png"]), ("docs/c.json", sample["json"])):
        env.file(f"site/{name}", data)
    env.tsa.down = {DIGICERT}
    code, out, err = env.run("sign-folder", folder, "--key", env.key, "--domain", DOMAIN, "--selector", "key1",
                             "--tsa-ca", env.root)
    written = [folder / "a.txt.sdpp", folder / "b.png.sdpp", folder / "docs" / "c.json.sdpp"]
    assert code == 0 and out.splitlines() == [str(p) for p in written]
    assert err.count("Timestamped ") == 3
    # DigiCert is unreachable once and then skipped; Sectigo requests are at least 15 s apart.
    assert env.tsa.urls == [DIGICERT, SECTIGO, SECTIGO, SECTIGO]
    assert len([s for s in env.sleeps if 14 < s <= 15]) == 2
    for path in written:
        assert env.report(Path(str(path).removesuffix(".sdpp"))).records[0].time_evidence.status == "trusted"
    assert env.run("sign-folder", folder, "--key", env.key, "--domain", DOMAIN, "--selector", "key1",
                   "--tsa-ca", env.root) == (0, "", "")

    # --embed signs new files in place and moves this signer's sidecar signatures into supported files; a failed
    # timestamp is only a warning.
    env.file("site/d.html", sample["html"])
    env.tsa.down = {DIGICERT, SECTIGO}
    code, out, err = env.run("sign-folder", folder, "--key", env.key, "--domain", DOMAIN, "--selector", "key1",
                             "--embed", "--json")
    assert code == 0 and err.count("no timestamp was added") == 3
    result = json.loads(out)
    embedded = [folder / "b.png", folder / "d.html", folder / "docs" / "c.json"]
    assert result["files"] == [{"path": str(p), "timestamp": None} for p in embedded]
    assert len(result["warnings"]) == 3
    assert sorted(p.name for p in folder.rglob("*.sdpp")) == ["a.txt.sdpp"]
    for path in embedded:
        assert env.report(path).records[0].status == "Verified (DNSSEC)"

    env.tsa.urls = []
    env.file("site/e.txt", b"e\n")
    code, out, _ = env.run("sign-folder", folder, "--key", env.key, "--domain", DOMAIN, "--selector", "key1",
                           "--no-timestamp")
    assert (code, out, env.tsa.urls) == (0, f"{folder / 'e.txt.sdpp'}\n", [])
    code, _, err = env.run("sign-folder", folder / "a.txt", "--key", env.key, "--domain", DOMAIN, "--selector",
                           "key1")
    assert code == 2 and "not a folder" in err


# --- verify ---------------------------------------------------------------------------------------------------

def test_verify_output_json_and_exit_codes(env):
    path = env.file("report.txt", b"Q4\n")
    env.sign(path, "--tsa-ca", env.root)
    code, out, err = env.run("verify", path, "--tsa-ca", env.root)
    assert code == 0 and err == ""
    assert out.splitlines() == [
        f"{path}: signatures in {path}.sdpp", "",
        "  Result       Verified (DNSSEC)",
        '  Signed by    example.org (selector "key1")',
        "  Algorithm    ML-DSA-87 (post-quantum signature)",
        "  Authorized   DNSSEC-signed key record at key1._sdpp.example.org",
        "  Signed at    2026-11-21 18:00:00 UTC (stated by the signer)",
        f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} (trusted)",
        "  Renew before 2026-12-15 00:00:00 UTC"]
    assert "post-quantum verified" not in out.lower()

    code, out, _ = env.run("verify", path, "--tsa-ca", env.root, "--json")
    result = json.loads(out)
    assert code == 0 and list(result) == ["file", "binding", "records", "key_lookups", "https_lookups", "verified"]
    (record,) = result["records"]
    assert list(record) == ["status", "reason", "domain", "selector", "algorithm", "time", "time_evidence"]
    assert record["time_evidence"] == {
        "status": "trusted", "tokens": 1, "trusted_time": GEN_TIME, "authority": SIGNER, "renewed_time": None,
        "renewed_authority": None, "renew_before": int(LEAF_NOT_AFTER.timestamp()), "warnings": []}
    assert (result["binding"], result["key_lookups"], result["https_lookups"], result["verified"]) == \
        ("detached", 1, 0, True)

    code, out, _ = env.run("verify", path, "--no-tsa")
    assert code == 0 and "  Timestamp    1 token, not checked" in out
    code, out, _ = env.run("verify", path)  # the built-in public roots do not include the test authority
    assert code == 0 and "  Timestamp    1 token, none trusted" in out and "  Warning      Timestamp 1" in out
    code, out, _ = env.run("verify", path, "--no-tsa", "--algorithms", "mldsa65")
    assert code == 1 and "Unable to verify" in out and "policy" in out
    assert env.run("verify", path, "--no-tsa", "--algorithms", "mldsa87,mldsa65")[0] == 0
    for options in (["--algorithms", "ed25519"], ["--algorithms", ","], ["--no-tsa", "--tsa-ca", env.root],
                    ["--resolver", "example"]):
        assert env.run("verify", path, *options)[0] == 2, options

    path.write_bytes(b"Q5\n")
    code, out, _ = env.run("verify", path, "--no-tsa")
    assert code == 1 and "  Result       Invalid" in out and "  Details      Content digest mismatch" in out
    other = env.file("other.txt", b"Q4\n")
    code, out, _ = env.run("verify", other, "--no-tsa", "--json")
    assert code == 1 and json.loads(out)["records"][0]["status"] == "Unsigned"
    code, out, _ = env.run("verify", other, "--no-tsa", "--sidecar", f"{path}.sdpp")
    assert code == 0 and f"signatures in {path}.sdpp" in out


def test_verify_embedded_and_https_confirmed(env, monkeypatch):
    photo = env.file("photo.png", samples()["png"])
    env.sign(photo, "--embed", "--no-timestamp")
    line = TXT["key1._sdpp.example.org"]
    monkeypatch.setattr(doh, "lookup", lambda name, resolver: sdpp.Answer((line,), "insecure"))
    monkeypatch.setattr(doh, "fetch_https_key", lambda domain, selector: (line + "\n").encode())
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png")
    assert code == 0
    assert out.startswith(f"{env.tmp / 'photo-signed.png'}: signature embedded in the PNG image\n")
    assert ("  Authorized   key record at key1._sdpp.example.org (zone not DNSSEC-signed) and the identical line at "
            "https://example.org/.well-known/sdpp/key1.txt") in out
    assert "  Timestamp    none (the signing time is only the signer's claim)" in out
    monkeypatch.setattr(doh, "fetch_https_key", lambda domain, selector: b"")
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png")
    assert code == 1 and "Unable to verify" in out


def test_verify_header_for_unsigned_and_unreadable_files(env):
    sample = samples()
    plain = env.file("plain.png", sample["png"])
    code, out, _ = env.run("verify", plain)
    assert code == 1 and out.splitlines()[:3] == [f"{plain}: no signature found", "", "  Result       Unsigned"]
    code, out, _ = env.run("verify", plain, "--json")
    assert code == 1 and json.loads(out)["binding"] == "png"
    signed = sdpp.sign_embedded(sample["html"], DOMAIN, "key1", KEY87, time=TIME, filename="page.html")
    page = env.file("page.html", signed + b"<!-- edited -->\n")
    code, out, _ = env.run("verify", page)
    assert code == 1 and out.splitlines()[:3] == [
        f"{page}: the signature embedded in the HTML page could not be read", "", "  Result       Invalid"]


# --- inspect / strip ------------------------------------------------------------------------------------------

def test_inspect_and_strip(env):
    png = samples()["png"]
    photo = env.file("photo.png", png)
    env.sign(photo, "--embed", "--tsa-ca", env.root)
    signed = env.tmp / "photo-signed.png"
    code, out, _ = env.run("inspect", signed)
    assert code == 0 and env.tsa.urls == [DIGICERT]
    for text in ("  Format       PNG image (png)", "  Signature    embedded, 1 record", "Record 1",
                 "  Algorithm    ML-DSA-87 (post-quantum signature)", "  Timestamps   1",
                 "  Signature    intact: Signature verifies with the enclosed mldsa87 key"):
        assert text in out
    code, out, _ = env.run("inspect", signed, "--json")
    result = json.loads(out)
    assert (result["format"], result["signature"], result["sidecar"]) == ("png", "embedded", None)
    assert [(r["domain"], r["selector"], r["algorithm"], r["timestamps"], r["valid"]) for r in result["records"]] == \
        [(DOMAIN, "key1", "mldsa87", 1, True)]
    code, out, _ = env.run("inspect", env.file("plain.txt", b"x"))
    assert code == 0 and "  Signature    none found" in out

    original = env.tmp / "original.png"
    assert env.run("strip", signed, "--out", original) == (0, f"{original}\n", "")
    assert original.read_bytes() == png
    code, _, err = env.run("strip", signed, "--out", original)
    assert code == 2 and "already exists" in err
    code, _, err = env.run("strip", photo, "--out", env.tmp / "again.png")
    assert code == 2 and "No embedded SDPP signature" in err and not (env.tmp / "again.png").exists()


# --- timestamps -----------------------------------------------------------------------------------------------

def test_timestamp_adds_and_renews_in_one_step(env):
    path = env.file("a.txt", b"a\n")
    env.sign(path, "--no-timestamp")
    sidecar = Path(f"{path}.sdpp")
    for options in ([], ["--out", env.tmp / "x.sdpp", "--in-place"]):
        code, _, err = env.run("timestamp", sidecar, *options)
        assert code == 2 and "--out FILE or --in-place" in err
    code, _, err = env.run("timestamp", sidecar, "--in-place", "--renew", "--tsa-ca", env.root)
    assert code == 2 and env.tsa.urls == []
    before = sidecar.read_bytes()
    code, out, _ = env.run("timestamp", sidecar, "--in-place", "--tsa-ca", env.root)
    assert code == 0 and out.splitlines() == [
        str(sidecar), f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} ({DIGICERT})",
        "  Renew before 2026-12-15 00:00:00 UTC"]
    assert sidecar.read_bytes() != before and len(records(sidecar)[0].timestamp_tokens) == 1

    renewed = env.tmp / "renewed.sdpp"
    code, out, _ = env.run("timestamp", sidecar, "--out", renewed, "--renew", "--tsa-ca", env.root, "--json")
    result = json.loads(out)
    assert code == 0 and (result["path"], result["record"], result["renew"]) == (str(renewed), "last", True)
    assert result["timestamp"]["url"] == DIGICERT and result["timestamp"]["time"] == GEN_TIME
    evidence = env.report(path, renewed).records[0].time_evidence
    assert (evidence.tokens, evidence.renewed_time) == (2, GEN_TIME)

    env.tsa.down = {DIGICERT, SECTIGO}
    before = sidecar.read_bytes()
    code, _, err = env.run("timestamp", sidecar, "--in-place", "--tsa-ca", env.root)
    assert code == 2 and "no timestamp was added" in err and sidecar.read_bytes() == before
    assert env.run("timestamp", sidecar, "--in-place", "--record", "0")[0] == 2
    assert env.run("timestamp", sidecar, "--in-place", "--tsa", "pq")[0] == 2

    env.tsa.down = set()
    photo = env.file("photo.png", samples()["png"])
    env.sign(photo, "--embed", "--no-timestamp")
    signed = env.tmp / "photo-signed.png"
    assert env.run("timestamp", signed, "--in-place", "--tsa-ca", env.root)[0] == 0
    assert env.report(signed).records[0].time_evidence.status == "trusted"


def test_offline_timestamp_request_and_attach(env, chain):
    _, reply = chain
    path = env.file("a.txt", b"a\n")
    env.sign(path, "--no-timestamp")
    key2 = env.tmp / "key2.pem"
    key2.write_text(sdpp.export_private_key(KEY65))
    env.run("sign", path, "--key", key2, "--domain", DOMAIN, "--selector", "key2", "--no-timestamp")
    sidecar = Path(f"{path}.sdpp")
    before = sidecar.read_bytes()

    request = env.tmp / "two.tsq"
    assert env.run("timestamp-request", sidecar, "--out", request, "--record", "2") == (0, f"{request}\n", "")
    response = env.file("two.tsr", reply(request.read_bytes()))
    out = env.tmp / "stamped.sdpp"
    assert env.run("timestamp-attach", sidecar, "--request", request, "--response", response, "--out", out,
                   "--record", "last", "--tsa-ca", env.root) == (0, f"{out}\n", "")
    assert sidecar.read_bytes() == before
    assert [r.time_evidence.status for r in env.report(path, out).records] == ["absent", "trusted"]

    other = env.tmp / "one.tsq"
    assert env.run("timestamp-request", sidecar, "--out", other)[0] == 0
    for options, message in (([], "nonce"), (["--record", "1"], "nonce")):
        target = env.tmp / "bad.sdpp"
        code, _, err = env.run("timestamp-attach", sidecar, "--request", other, "--response", response, "--out",
                               target, "--tsa-ca", env.root, *options)
        assert code == 2 and message in err.lower() and not target.exists()
    one = env.file("one.tsr", reply(other.read_bytes()))
    code, _, err = env.run("timestamp-attach", sidecar, "--request", other, "--response", one, "--out",
                           env.tmp / "untrusted.sdpp")
    assert code == 2 and not (env.tmp / "untrusted.sdpp").exists()  # the test TSA is not a built-in root

    renewal = env.tmp / "renew.tsq"
    assert env.run("timestamp-request", out, "--out", renewal, "--record", "last", "--renew")[0] == 0
    renewed = env.tmp / "renewed.sdpp"
    assert env.run("timestamp-attach", out, "--request", renewal, "--response",
                   env.file("renew.tsr", reply(renewal.read_bytes())), "--out", renewed, "--record", "2",
                   "--tsa-ca", env.root)[0] == 0
    evidence = env.report(path, renewed).records[1].time_evidence
    assert (evidence.tokens, evidence.renewed_time) == (2, GEN_TIME)
    assert env.run("timestamp-request", sidecar, "--out", env.tmp / "r.tsq", "--renew")[0] == 2
    assert env.run("timestamp-request", sidecar, "--out", request)[0] == 2  # exists
