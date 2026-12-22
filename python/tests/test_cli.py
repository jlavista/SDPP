"""The `sdpp` command line (FILES/pq-port/CLI-CONTRACT.md) with the network mocked: TSA requests go to a test
authority through `cli._send`, DNS answers come from the test keys, sleeps are recorded instead of slept."""

import calendar
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import pytest

import sdpp
from sdpp import cli, core, doh, keyhistory, keys, rdap, sigsum, tsa
from support import DOMAIN, KEY65, KEY87, TIME, TXT, no_https, samples, secure
from tools.sigsum_vectors import POLICIES as SIGSUM_POLICIES, Log, ssh_line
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


def not_found(*args, **kwargs):
    raise sdpp.DiscoveryError("Unexpected response (HTTP 404)")


@dataclass
class Env:
    tmp: Path
    key: Path
    root: Path
    roots: Any
    tsa: Authority
    sleeps: list
    capsys: Any

    @property
    def anchor(self):
        return sdpp.load_tsa_roots(self.roots)[0].sha256.hex()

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
    monkeypatch.setattr(doh, "fetch_history_file", not_found)
    monkeypatch.setattr(doh, "fetch_url", unexpected)
    return Env(tmp_path, key, root, root_pem, authority, sleeps, capsys)


def records(sidecar: Path) -> list[sdpp.Record]:
    return [sdpp.parse_record(line) for line in sdpp.parse_sidecar(sidecar.read_bytes())]


# --- help and version -----------------------------------------------------------------------------------------

def test_help_and_version(env):
    code, out, err = env.run()
    assert code == 2 and out == "" and "Usage:" in err
    for args in (["help"], ["--help"], ["-h"]):
        code, out, _ = env.run(*args)
        assert code == 0 and out.startswith("sdpp 0.3.0 - Simple Domain Provenance Protocol")
    for args in (["version"], ["--version"]):
        assert env.run(*args) == (0, "sdpp 0.3.0 (Python)\n", "")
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
                                f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} ({DIGICERT}); user-supplied, anchor SHA-256 {env.anchor}"]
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
        f"{path}: signatures in {path}.sdpp", "DNSSEC validation: resolver (DoH: cloudflare)", "",
        "  Result       Verified (DNSSEC)",
        '  Signed by    example.org (selector "key1")',
        "  Algorithm    ML-DSA-87 (post-quantum signature)",
        "  Authorized   DNSSEC-signed key record at key1._sdpp.example.org",
        "  Signed at    2026-11-21 18:00:00 UTC (stated by the signer)",
        f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} (trusted)",
        "  Accuracy     unknown",
        f"  Token 1      2026-11-21 18:01:00 UTC by {SIGNER}; user-supplied, anchor SHA-256 {env.anchor}",
        "  Renew before 2026-12-15 00:00:00 UTC"]
    assert "post-quantum verified" not in out.lower()

    code, out, _ = env.run("verify", path, "--tsa-ca", env.root, "--json")
    result = json.loads(out)
    assert code == 0 and list(result) == ["file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified"]
    (record,) = result["records"]
    assert list(record) == ["status", "reason", "domain", "selector", "algorithm", "time", "time_evidence",
                            "path", "resolvers", "witnesses", "first_seen", "on_record_since", "threshold", "min_witnesses", "conflict"]
    assert record["path"] == "dnssec" and record["witnesses"] == []
    assert record["time_evidence"] == {
        "proofs": [{"token": 1, "renewal": False, "time": GEN_TIME, "authority": SIGNER,
                    "anchor_sha256": env.anchor, "trust_source": "user-supplied", "trust_version": None}],
        "status": "trusted", "tokens": 1, "trusted_time": GEN_TIME, "authority": SIGNER, "renewed_time": None,
        "renewed_authority": None, "accuracy_ms": None, "renew_before": int(LEAF_NOT_AFTER.timestamp()), "warnings": []}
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


def test_verify_pins_domain_and_skips_invalid_signal_lookups(env):
    path = env.file("report.txt", b"report")
    env.sign(path, "--no-timestamp")
    assert env.run("verify", path, "--expected-domain", DOMAIN)[0] == 0
    code, out, _ = env.run("verify", path, "--expected-domain", "other.example", "--json")
    assert code == 1 and not json.loads(out)["verified"]
    path.write_bytes(b"edited")
    code, out, _ = env.run("verify", path, "--history", "--registration", "--json")
    doc = json.loads(out)
    assert code == 1 and doc["histories"] == {} and doc["registrations"] == {}
    assert "Claimed domain" in env.run("verify", path)[1]


def test_mixed_script_domain_display(env):
    path = env.file("idn.txt", b"report")
    code, out, err = env.run("sign", path, "--key", env.key, "--domain", "ex\u0430mple.org", "--selector", "key1",
                             "--no-timestamp")
    assert (code, err) == (0, "")
    assert "xn--exmple-4nf.org (\u2068ex\u0430mple.org\u2069) - mixed scripts" in out
    assert "mixed scripts" not in cli._display_domain("xn--e1afmkfd.org")


def test_mixed_results_and_expected_domain_policy(env):
    path = env.file("mixed.txt", b"report")
    env.sign(path, "--no-timestamp")
    sidecar = path.with_name("mixed.txt.sdpp")
    sidecar.write_bytes(b"v=2; a=future\n" + sidecar.read_bytes())
    args = ("verify", path, "--expected-domain", DOMAIN.upper() + ".", "--json")
    assert env.run(*args)[0] == 1
    code, out, _ = env.run(*args, "--any-expected")
    doc = json.loads(out)
    summary = doc["summary"]
    assert code == 0 and doc["verified"] and summary["expected_domain_verified"]
    assert summary["mixed_results"] and not summary["all_records_verified"]
    assert summary["states"] == ["Could not check", "Verified"]
    assert summary["domains"] == [{"domain": DOMAIN, "records": [1]}, {"domain": None, "records": [0]}]
    assert env.run("verify", path, "--any-expected")[0] == 2
    assert env.run("verify", path, "--any-expected", "--expected-domain", "sub." + DOMAIN)[0] == 1


def test_verify_embedded_and_https_confirmed(env, monkeypatch):
    photo = env.file("photo.png", samples()["png"])
    env.sign(photo, "--embed", "--no-timestamp")
    line = TXT["key1._sdpp.example.org"]
    monkeypatch.setattr(doh, "lookup", lambda name, resolver: sdpp.Answer((line,), "insecure"))
    monkeypatch.setattr(cli.witness, "_read", lambda *args: ((), "unavailable"))
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png", "--json")
    assert code == 0 and json.loads(out)["https_lookups"] == 0
    assert json.loads(out)["records"][0]["status"] == "Verified (DNS, 3 resolvers)"
    monkeypatch.setattr(doh, "fetch_https_key", lambda domain, selector: (line + "\n").encode())
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png", "--confirm-publisher")
    assert code == 0
    assert out.startswith(f"{env.tmp / 'photo-signed.png'}: signature embedded in the PNG image\n")
    assert ("  Authorized   key record at key1._sdpp.example.org (zone not DNSSEC-signed) and the identical line at "
            "https://example.org/.well-known/sdpp/key1.txt") in out
    assert "  Timestamp    none (the signing time is only the signer's claim)" in out
    monkeypatch.setattr(doh, "fetch_https_key", lambda domain, selector: b"")
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png", "--confirm-publisher")
    assert code == 1 and "Unable to verify" in out


def test_verify_header_for_unsigned_and_unreadable_files(env):
    sample = samples()
    plain = env.file("plain.png", sample["png"])
    code, out, _ = env.run("verify", plain)
    assert code == 1 and out.splitlines()[:4] == [
        f"{plain}: no signature found", "", "  Summary      No signature", "  Result       Unsigned"]
    code, out, _ = env.run("verify", plain, "--json")
    assert code == 1 and json.loads(out)["binding"] == "png"
    signed = sdpp.sign_embedded(sample["html"], DOMAIN, "key1", KEY87, time=TIME, filename="page.html")
    page = env.file("page.html", b" " + signed)
    code, out, _ = env.run("verify", page)
    assert code == 1 and out.splitlines()[:4] == [
        f"{page}: the signature embedded in the HTML page could not be read", "", "  Summary      Not verified", "  Result       Invalid"]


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
        str(sidecar), f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} ({DIGICERT}); user-supplied, anchor SHA-256 {env.anchor}",
        "  Renew before 2026-12-15 00:00:00 UTC"]
    assert sidecar.read_bytes() != before and len(records(sidecar)[0].timestamp_tokens) == 1

    renewed = env.tmp / "renewed.sdpp"
    code, out, _ = env.run("timestamp", sidecar, "--out", renewed, "--renew", "--tsa-ca", env.root, "--json")
    result = json.loads(out)
    assert code == 0 and (result["path"], result["record"], result["renew"]) == (str(renewed), "last", True)
    assert result["timestamp"]["url"] == DIGICERT and result["timestamp"]["time"] == GEN_TIME
    assert result["timestamp"]["anchor_sha256"] == env.anchor
    assert result["timestamp"]["trust_source"] == "user-supplied" and result["timestamp"]["trust_version"] is None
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


# --- key history ----------------------------------------------------------------------------------------------

ROOT_KEY = keys.key_from_seed(bytes([1]) * 32, "mldsa65")
HISTORY_URL = "https://example.org/.well-known/sdpp/history/entries.txt"


def history_lines() -> list[str]:
    """An offline root key, then key1 (KEY87) and key2 (KEY65), the keys behind `secure`, endorsed by it."""
    lines = [sdpp.history_add([], DOMAIN, "root", ROOT_KEY, time=TIME, root=True)]
    lines.append(sdpp.history_add(lines, DOMAIN, "key1", KEY87, time=TIME, endorser=("root", ROOT_KEY)))
    lines.append(sdpp.history_add(lines, DOMAIN, "key2", KEY65, time=TIME, endorser=("root", ROOT_KEY)))
    return lines


def history_file(env, lines, name="history/entries.txt") -> Path:
    return env.file(name, "".join(f"{line}\n" for line in lines).encode())


def kh(record: sdpp.Record) -> list[str]:
    return [value for name, value in record.evidence if name == "kh"]


def test_keygen_root_writes_only_an_offline_private_key(env):
    out_dir = env.tmp / "keys"
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "root", "--root", "--out-dir", out_dir,
                             "--insecure-plaintext")
    root_pem = out_dir / "root.pem"
    assert code == 0 and [p.name for p in out_dir.iterdir()] == ["root.pem"]
    assert out.startswith("Created an ML-DSA-87 root key (post-quantum signature) for the key history of example.org, "
                          f"selector root:\n  {root_pem}  private key (NOT encrypted): keep it offline")
    assert "has no key record to publish" in out and "TXT" not in out
    assert out.splitlines()[-1] == ("  sdpp history-add --history entries.txt --domain example.org --selector root "
                                    f"--key {cli._shell(root_pem)} --root")
    assert "endorse key changes for example.org" in err
    code, out, _ = env.run("keygen", "--domain", DOMAIN, "--selector", "root2", "--root", "--out-dir", out_dir,
                           "--insecure-plaintext", "--alg", "mldsa65", "--json")
    assert code == 0 and json.loads(out) == {"algorithm": "mldsa65", "domain": DOMAIN, "selector": "root2",
                                             "private_key": str(out_dir / "root2.pem"), "encrypted": False,
                                             "root": True}
    assert sorted(p.name for p in out_dir.iterdir()) == ["root.pem", "root2.pem"]


def test_history_add_retire_and_revoke_write_entries_and_print_the_next_steps(env):
    root_pem = env.file("root.pem", sdpp.export_private_key(ROOT_KEY).encode())
    key2_pem = env.file("key2.pem", sdpp.export_private_key(KEY65).encode())
    history = env.tmp / "site" / "entries.txt"
    common = ("--history", history, "--domain", DOMAIN)
    endorsed = ("--endorser", "root", "--endorser-key", root_pem)

    code, _, err = env.run("history-add", *common, "--selector", "root", "--key", root_pem, "--root", *endorsed)
    assert code == 2 and "the first entry of a key history has no endorser" in err and not history.exists()
    code, out, err = env.run("history-add", *common, "--selector", "root", "--key", root_pem, "--root",
                             "--time", TIME - 3600)
    assert (code, err) == (0, "")
    assert out.splitlines() == [
        str(history),
        "  Entry        #0  2026-11-21 17:00:00 UTC  add root (root key), first key, trusted on first use",
        "  Entries      1",
        "",
        "Next:",
        f"1. Publish entries.txt, unchanged, at {HISTORY_URL}",
        f"2. Log the new entry in the Sigsum transparency log: sdpp history-log {cli._shell(history)} "
        "--out log-messages",
        f"3. Keep {root_pem} offline: a root key has no key record and never signs files"]

    for options, message in (
            ((), "already has entries"),
            (("--endorser", "root"), "--endorser and --endorser-key go together"),
            ((*endorsed, "--unendorsed"), "--unendorsed cannot be combined with --endorser"),
            ((*endorsed, "--time", "soon"), "--time takes a Unix time"),
            ((*endorsed, "--not-after", core.MAX_TIME + 1), "--not-after takes a Unix time")):
        code, _, err = env.run("history-add", *common, "--selector", "key1", "--key", env.key, *options)
        assert code == 2 and message in err, options
    assert len(history.read_text().splitlines()) == 1

    code, out, err = env.run("history-add", *common, "--selector", "key1", "--key", env.key, *endorsed, "--json")
    lines = history.read_text().splitlines()
    assert (code, err, len(lines)) == (0, "", 2)
    assert json.loads(out) == {
        "history": str(history), "domain": DOMAIN, "index": 1, "event": "add", "selector": "key1",
        "algorithm": "mldsa87", "root": False, "time": TIME, "not_after": None, "endorser": "root",
        "unendorsed": False, "entry": lines[1], "entries": 2, "url": HISTORY_URL,
        "key_record": TXT["key1._sdpp.example.org"]}

    code, out, err = env.run("history-add", *common, "--selector", "key2", "--key", key2_pem, "--unendorsed")
    assert code == 0 and err == "warning: entry #2 is an unendorsed change: verifiers and monitors flag it\n"
    assert "  Entry        #2  2026-11-21 18:00:00 UTC  add key2, UNENDORSED\n" in out
    assert out.endswith("3. Then publish the key record of key2 (and its HTTPS copy for witnesses):\n"
                        f"     key2._sdpp.example.org TXT \"{TXT['key2._sdpp.example.org']}\"\n"
                        "4. Once live, run: sdpp witness save --domain example.org --selector key2\n")

    assert env.run("history-retire", *common, "--selector", "key1", *endorsed)[0] == 2  # --not-after is required
    code, out, err = env.run("history-retire", *common, "--selector", "key1", "--not-after", TIME + 86400,
                             *endorsed)
    assert (code, err) == (0, "")
    assert ("  Entry        #3  2026-11-21 18:00:00 UTC  retire key1 from 2026-11-22 18:00:00 UTC, endorsed by "
            "root\n") in out
    assert out.endswith("3. Give the key record the same cutoff (and its HTTPS copy, if served):\n"
                        f"     key1._sdpp.example.org TXT \"{TXT['key1._sdpp.example.org']}; na={TIME + 86400}\"\n"
                        "4. Once live, run: sdpp witness save --domain example.org --selector key1\n")

    code, out, _ = env.run("history-revoke", *common, "--selector", "key2", *endorsed)
    assert code == 0 and "  Entry        #4  2026-11-21 18:00:00 UTC  revoke key2, endorsed by root\n" in out
    assert out.split("Next:\n")[1].startswith(
        "1. If not done yet, revoke the key record now (and its HTTPS copy, if served):\n"
        "     key2._sdpp.example.org TXT \"v=SDPP1; a=mldsa65; ph=\"\n2. Publish entries.txt")
    code, _, err = env.run("history-revoke", *common, "--selector", "key2", *endorsed)
    assert code == 2 and "key2 is not an active key" in err

    report = sdpp.verify_history(history.read_text().splitlines(), DOMAIN)
    assert report.valid and report.codes() == ["genesis", "unendorsed"]
    assert (report.keys["key1"].not_after, report.keys["key2"].revoked) == (TIME + 86400, 4)

    lines = history.read_text().splitlines()
    broken = history_file(env, [lines[0], lines[2]], "broken.txt")
    code, _, err = env.run("history-add", "--history", broken, "--domain", DOMAIN, "--selector", "key9", "--key",
                           env.key, "--unendorsed")
    assert code == 2 and "the key history is invalid at entry #1 (broken-chain)" in err
    assert broken.read_text().splitlines() == [lines[0], lines[2]]


def test_history_verify_checks_the_chain_dns_and_a_pinned_copy(env, monkeypatch):
    lines = history_lines()
    path = history_file(env, lines)
    code, out, err = env.run("history-verify", path, "--domain", DOMAIN)
    assert (code, err) == (0, "")
    assert out.splitlines() == [
        f"{path}: key history of example.org",
        "  Result       Valid: 3 entries",
        "  Entries      #0  2026-11-21 18:00:00 UTC  add root (root key), first key, trusted on first use",
        "               #1  2026-11-21 18:00:00 UTC  add key1, endorsed by root",
        "               #2  2026-11-21 18:00:00 UTC  add key2, endorsed by root",
        "  Keys         root: ML-DSA-65 root key, added #0, first key, active",
        "               key1: ML-DSA-87, added #1, endorsed by root, active",
        "               key2: ML-DSA-65, added #2, endorsed by root, active"]
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--dns")
    assert code == 0 and out.splitlines()[-3:] == [
        f"  DNS          key1: {TXT['key1._sdpp.example.org']}",
        f"               key2: {TXT['key2._sdpp.example.org']}",
        "               root: no key record"]
    assert env.run("history-verify", path, "--domain", DOMAIN, "--selector", "key3")[0] == 2  # needs --dns

    published = {**TXT, "key2._sdpp.example.org": TXT["key1._sdpp.example.org"],
                 "key3._sdpp.example.org": TXT["key2._sdpp.example.org"]}
    monkeypatch.setattr(doh, "lookup", lambda name, resolver: sdpp.Answer(
        (published[name],) if name in published else (), "secure"))
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--dns")
    assert code == 1 and out.splitlines()[-1] == (
        "  Warning      DNS publishes a different key for key2 than the history (dns-key-changed)")
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--dns", "--selector", "key3", "--json")
    result = json.loads(out)
    assert code == 1 and list(result) == ["domain", "source", "valid", "entries", "keys", "findings", "dns", "log"]
    assert (result["source"], result["valid"], result["log"]) == (str(path), True, None)
    assert [(f["code"], f["index"], f["selector"]) for f in result["findings"]] == [
        ("genesis", 0, None), ("dns-key-changed", None, "key2"), ("not-in-history", None, "key3")]
    assert result["dns"] == {"key1": TXT["key1._sdpp.example.org"], "key2": TXT["key1._sdpp.example.org"],
                             "key3": TXT["key2._sdpp.example.org"], "root": None}
    assert result["entries"][1] == {"index": 1, "event": "add", "selector": "key1", "algorithm": "mldsa87",
                                    "time": TIME, "not_after": None, "root": False, "endorser": "root",
                                    "digest": sdpp.history_pointer(lines[:2])}
    assert result["keys"][0] == {"selector": "root", "algorithm": "mldsa65",
                                 "fingerprint": core.b64(core.fingerprint(sdpp.public_key(ROOT_KEY))), "root": True,
                                 "added": 0, "endorsed_by": None, "anchor": 0, "not_after": None, "revoked": None}

    assert env.run("history-verify", path, "--domain", DOMAIN, "--pinned", history_file(env, lines[:2], "a.txt"))[0] == 0
    seen = history_file(env, [*lines[:2], sdpp.history_add(lines[:2], DOMAIN, "key2", KEY65, time=TIME)], "seen.txt")
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--pinned", seen)
    assert code == 1 and out.splitlines()[-1] == (
        f"  Warning      The key history no longer extends the copy in {seen}: entry #2 was rewritten or removed "
        "(rewritten, entry #2)")
    code, out, _ = env.run("history-verify", seen, "--domain", DOMAIN)
    assert code == 1 and "  Result       Valid: 3 entries, 1 unendorsed\n" in out
    assert out.splitlines()[-1] == "  Warning      Unendorsed add of key2: no active key approved it (unendorsed, entry #2)"

    broken = history_file(env, [lines[0], lines[2]], "broken.txt")
    code, out, _ = env.run("history-verify", broken, "--domain", DOMAIN, "--dns")
    assert code == 1 and out.splitlines()[1] == (
        "  Result       INVALID at entry #1 (broken-chain): prev is not the SHA-512 of the previous entry")
    assert "  DNS          not compared: the key history is invalid\n" in out
    code, out, _ = env.run("history-verify", path, "--domain", "example.com")
    assert code == 1 and "INVALID at entry #0 (wrong-domain)" in out

    monkeypatch.setattr(doh, "fetch_history", lambda domain: path.read_bytes())
    code, out, _ = env.run("history-verify", "--domain", DOMAIN)
    assert code == 0 and out.startswith(f"{HISTORY_URL}: key history of example.org\n")

    def unavailable(domain):
        raise sdpp.DiscoveryError("Key history unavailable: HTTP 404")
    monkeypatch.setattr(doh, "fetch_history", unavailable)
    code, out, err = env.run("history-verify", "--domain", DOMAIN)
    assert (code, out) == (2, "") and "HTTP 404" in err


def test_history_log_prepares_sigsum_messages_and_never_submits(env):
    lines = history_lines()
    path = history_file(env, lines)
    folder, messages = path.parent, env.tmp / "messages"
    code, out, err = env.run("history-log", path, "--out", messages)
    assert (code, err) == (0, "")
    assert sorted(p.name for p in messages.iterdir()) == ["0", "1", "2"]
    for i, line in enumerate(lines):
        assert (messages / str(i)).read_bytes() == hashlib.sha256(line.encode()).digest()
    assert out.splitlines()[:4] == [
        f"{path}: 3 entries in the key history of example.org",
        f"  Messages     {messages}: SHA-256 of each entry, 32 octets per file (3 new)",
        "  Proofs       missing for #0, #1, #2", ""]
    submit = (f"sigsum-submit --raw-hash -k SUBMITTER_KEY -P sigsum-generic-2025-1 -O {cli._shell(folder)} "
              + " ".join(cli._shell(messages / str(i)) for i in range(3)))
    assert f"\n  {submit}\n  SUBMITTER_KEY is the Sigsum submitter's private key" in out
    assert (f"\n  sigsum-verify --raw-hash -k {cli._shell(folder / 'submitter.pub')} -P sigsum-generic-2025-1 "
            f"{cli._shell(folder / '0.proof')} < {cli._shell(messages / '0')}\n") in out
    assert out.endswith("https://example.org/.well-known/sdpp/history/submitter.pub. Nothing was sent to a log.\n")

    (folder / "0.proof").write_text("version=2\n")
    code, out, _ = env.run("history-log", path, "--out", messages, "--policy", "sigsum-test-2025-3",
                           "--submitter-key", "submit.key")
    assert code == 0 and "(0 new)" in out and "  Proofs       present for #0, missing for #1, #2\n" in out
    assert (f"\n  sigsum-submit --raw-hash -k submit.key -P sigsum-test-2025-3 -O {cli._shell(folder)} "
            f"{cli._shell(messages / '1')} {cli._shell(messages / '2')}\n  Add -a TOKEN_KEY") in out
    for i in (1, 2):
        (folder / f"{i}.proof").write_text("version=2\n")
    code, out, _ = env.run("history-log", path, "--out", messages, "--json")
    result = json.loads(out)
    assert code == 0 and list(result) == ["history", "domain", "entries", "policy", "messages", "missing_proofs",
                                          "submit", "verify"]
    assert (result["domain"], result["entries"], result["missing_proofs"], result["submit"]) == (DOMAIN, 3, [], None)
    assert result["messages"][2] == {"index": 2, "path": str(messages / "2"),
                                     "sha256": hashlib.sha256(lines[2].encode()).hexdigest(),
                                     "proof": str(folder / "2.proof")}
    assert result["verify"].endswith(f"{cli._shell(folder / '2.proof')} < {cli._shell(messages / '2')}")

    (messages / "1").write_bytes(bytes(32))
    code, _, err = env.run("history-log", path, "--out", messages)
    assert code == 2 and "already exists with other content" in err and (messages / "1").read_bytes() == bytes(32)
    code, _, err = env.run("history-log", env.file("empty.txt", b""), "--out", env.tmp / "none")
    assert code == 2 and "has no entries" in err
    code, _, err = env.run("history-log", history_file(env, [lines[0], lines[2]], "broken.txt"), "--out",
                           env.tmp / "none")
    assert code == 2 and "nothing was prepared" in err and not (env.tmp / "none").exists()
    assert env.tsa.urls == []


def test_sign_and_sign_folder_with_a_key_history_add_the_kh_pointer(env):
    lines = history_lines()
    path = history_file(env, lines)
    pointer = sdpp.history_pointer(lines)
    notes = env.file("notes.txt", b"notes\n")
    code, out, err = env.sign(notes, "--no-timestamp", "--history", path)
    assert (code, err) == (0, "") and f"  Key history  points to entry #2 of {path} (kh)" in out.splitlines()
    (record,) = records(Path(f"{notes}.sdpp"))
    assert kh(record) == [pointer] and env.report(notes).records[0].status == "Verified (DNSSEC)"

    photo = env.file("photo.png", samples()["png"])
    assert env.sign(photo, "--embed", "--no-timestamp", "--history", path)[0] == 0
    signed = env.tmp / "photo-signed.png"
    (line,) = sdpp.parse_sidecar(sdpp.extract_embedded(signed.read_bytes(), signed.name).payload)
    assert kh(sdpp.parse_record(line)) == [pointer] and env.report(signed).records[0].status == "Verified (DNSSEC)"

    root_pem = env.file("root.pem", sdpp.export_private_key(ROOT_KEY).encode())
    code, _, err = env.run("sign", notes, "--key", root_pem, "--domain", DOMAIN, "--selector", "root",
                           "--no-timestamp", "--history", path)
    assert code == 2 and "root is a root key in the key history" in err
    code, _, err = env.sign(notes, "--no-timestamp", "--history", history_file(env, [lines[0], lines[2]], "bad.txt"))
    assert code == 2 and "is invalid at entry #1 (broken-chain)" in err

    revoked = [*lines, sdpp.history_revoke(lines, DOMAIN, "key1", time=TIME, endorser=("root", ROOT_KEY))]
    retired = [*lines, sdpp.history_retire(lines, DOMAIN, "key1", TIME - 1, time=TIME, endorser=("root", ROOT_KEY))]
    for history, selector, warning in (
            (lines[:1], "key1", "key1 is not in the key history"),
            (lines, "key2", "records a different key for key2 than the one signing"),
            (revoked, "key1", "key1 is revoked in the key history"),
            (retired, "key1", "retires key1 from 2026-11-21 17:59:59 UTC")):
        target = history_file(env, history, f"warn-{len(history)}-{selector}.txt")
        code, out, err = env.run("sign", notes, "--key", env.key, "--domain", DOMAIN, "--selector", selector,
                                 "--no-timestamp", "--history", target, "--json")
        assert code == 0 and warning in err and json.loads(out)["warnings"] == [err.removeprefix("warning: ")[:-1]]
        assert kh(records(Path(f"{notes}.sdpp"))[-1]) == [sdpp.history_pointer(history)]

    folder = env.tmp / "site"
    env.file("site/a.txt", b"a\n")
    env.file("site/b.json", samples()["json"])
    code, out, err = env.run("sign-folder", folder, "--key", env.key, "--domain", DOMAIN, "--selector", "key1",
                             "--no-timestamp", "--embed", "--history", path)
    assert (code, err) == (0, "") and out.splitlines() == [str(folder / "a.txt.sdpp"), str(folder / "b.json")]
    assert kh(records(folder / "a.txt.sdpp")[0]) == [pointer]
    embedded = sdpp.extract_embedded((folder / "b.json").read_bytes(), "b.json").payload
    assert [kh(sdpp.parse_record(x)) for x in sdpp.parse_sidecar(embedded)] == [[pointer]]
    code, _, err = env.run("sign-folder", folder, "--key", root_pem, "--domain", DOMAIN, "--selector", "root",
                           "--no-timestamp", "--history", path)
    assert code == 2 and "root keys must not sign content" in err


def test_verify_history_adds_informational_rows_and_never_changes_the_result(env, monkeypatch):
    lines = history_lines()
    revoked = [*lines, sdpp.history_revoke(lines, DOMAIN, "key1", time=TIME, endorser=("root", ROOT_KEY))]
    served = {"history": revoked}
    fetched = []

    def fetch(domain):
        fetched.append(domain)
        return "".join(f"{line}\n" for line in served["history"]).encode()
    monkeypatch.setattr(doh, "fetch_history", fetch)
    notes = env.file("notes.txt", b"notes\n")
    env.sign(notes, "--no-timestamp", "--history", history_file(env, lines))
    code, out, err = env.run("verify", notes, "--history")
    assert (code, err, fetched) == (0, "", [DOMAIN])
    assert out.splitlines()[-5:] == [
        "  Key history  key1 added 2026-11-21, endorsed by root; revoked 2026-11-21; 4 entries",
        "               The record claims to have been signed when the history had 3 entries",
        "  Public log   not checked: submitter.pub is unavailable: Unexpected response (HTTP 404)",
        "",
        "Key history is informational: it never changes the results above."]

    code, out, _ = env.run("verify", notes, "--history", "--json")
    result = json.loads(out)
    assert code == 0 and list(result) == ["file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified",
                                          "histories"]
    assert result["records"][0]["history"] == {
        "summary": "Key history: key1 added 2026-11-21, endorsed by root; revoked 2026-11-21; 4 entries",
        "findings": [{"index": 2, "level": "note", "code": "pointer-found",
                      "text": "The record claims to have been signed when the history had 3 entries",
                      "selector": None}]}
    assert result["histories"] == {DOMAIN: {"url": HISTORY_URL, "status": "valid", "entries": 4, "error": None,
                                            "reason": None, "log": {
                                                "status": "unavailable", "policy": None, "entries": [],
                                                "reason": "Unexpected response (HTTP 404)"}}}

    after = env.file("after.txt", b"after\n")
    env.sign(after, "--no-timestamp", "--history", history_file(env, revoked, "revoked.txt"))
    code, out, _ = env.run("verify", after, "--history")
    assert code == 0 and "  Result       Verified (DNSSEC)\n" in out
    assert "               WARNING: key1 was revoked at or before entry #3\n" in out

    served["history"] = [lines[0], lines[2]]
    code, out, _ = env.run("verify", notes, "--history", "--json")
    result = json.loads(out)
    assert code == 0 and result["records"][0]["history"] == {
        "summary": "Key history: INVALID at entry #1 (broken-chain)", "findings": []}
    assert result["histories"][DOMAIN]["error"] == {
        "index": 1, "code": "broken-chain", "text": "prev is not the SHA-512 of the previous entry"}
    assert result["histories"][DOMAIN]["log"] is None

    def unavailable(domain):
        raise sdpp.DiscoveryError("Key history unavailable: HTTP 404")
    monkeypatch.setattr(doh, "fetch_history", unavailable)
    code, out, _ = env.run("verify", notes, "--history")
    assert code == 0 and "  Key history  unavailable (Key history unavailable: HTTP 404)\n" in out
    code, out, _ = env.run("verify", notes, "--history", "--json")
    result = json.loads(out)
    assert result["records"][0]["history"] is None and result["histories"][DOMAIN] == {
        "url": HISTORY_URL, "status": "unavailable", "entries": None, "error": None,
        "reason": "Key history unavailable: HTTP 404", "log": None}

    monkeypatch.setattr(doh, "fetch_history", unexpected)
    code, out, _ = env.run("verify", notes)
    assert code == 0 and "Key history" not in out
    code, out, _ = env.run("verify", env.file("plain.txt", b"plain\n"), "--history")
    assert code == 1 and "Key history" not in out


# --- the public log of the key history (Sigsum) and the domain's registration (RDAP) -----------------------------

RDAP_URL = "https://rdap.example/domain/example.org"
COSIGNED = ", 2 days ago, cosigned by witness-a, witness-b"


def use_test_policies(monkeypatch):
    """The Sigsum test policies of tools/sigsum_vectors.py, as if built in."""
    policies = {**sigsum.builtin_policies(), **{name: text.encode() for name, text in SIGSUM_POLICIES.items()}}
    monkeypatch.setattr(sigsum, "builtin_policies", lambda: policies)


def logged_history(lines, cosign=None, policy="sdpp-test") -> dict[str, bytes]:
    """submitter.pub, naming `policy`, and the proof of each entry in the test log log-a: entry #i cosigned by
    witness-a at TIME + 60 (i + 1) and witness-b at TIME + 90 (i + 1), or by the (witness, time) of `cosign(i)`."""
    log = Log("log-a")
    for line in lines:
        log.add(keyhistory.history_log_message(line), "submitter")
    cosign = cosign or (lambda i: [("witness-a", TIME + 60 * (i + 1)), ("witness-b", TIME + 90 * (i + 1))])
    files = {"submitter.pub": f"{ssh_line('submitter', 'sdpp test submitter', policy)}\n".encode()}
    files.update({f"{i}.proof": log.proof(i, len(lines), cosign(i)).encode() for i in range(len(lines))})
    return files


def serve_log(monkeypatch, files) -> list[tuple[str, str]]:
    """Serve `files` beside the key history; returns the (domain, name) of each request."""
    fetched = []

    def fetch(domain, name):
        fetched.append((domain, name))
        if name not in files:
            raise sdpp.DiscoveryError("Unexpected response (HTTP 404)")
        return files[name]
    monkeypatch.setattr(doh, "fetch_history_file", fetch)
    return fetched


def rdap_service(monkeypatch, registered) -> list[tuple[str, int, str]]:
    """Serve IANA's RDAP bootstrap registry, naming https://rdap.example/ for .org, and the RDAP domain object of
    example.org registered at `registered` (RFC 3339), or raise `registered`; returns the (url, limit, Accept) of each
    request."""
    calls = []

    def fetch(url, limit, seconds=20, *, accept="application/json"):
        calls.append((url, limit, accept))
        if url == rdap.BOOTSTRAP_URL:
            return json.dumps({"services": [[["com"], ["https://rdap.example.com/"]],
                                            [["org"], ["http://rdap.example/", "https://rdap.example/"]]]}).encode()
        assert url == RDAP_URL
        if isinstance(registered, Exception):
            raise registered
        return json.dumps({"objectClassName": "domain", "ldhName": "EXAMPLE.ORG", "events": [
            {"eventAction": "last changed", "eventDate": "2026-11-20T00:00:00Z"},
            {"eventAction": "registration", "eventDate": registered}]}).encode()
    monkeypatch.setattr(doh, "fetch_url", fetch)
    return calls


def test_verify_history_shows_since_when_the_key_history_is_on_public_record(env, monkeypatch):
    lines = history_lines()
    use_test_policies(monkeypatch)
    monkeypatch.setattr(doh, "fetch_history", lambda domain: "".join(f"{line}\n" for line in lines).encode())
    notes = env.file("notes.txt", b"notes\n")
    env.sign(notes, "--no-timestamp", "--history", history_file(env, lines))
    monkeypatch.setattr(cli, "_now", lambda: TIME + 3 * 86400)
    files = logged_history(lines)
    fetched = serve_log(monkeypatch, files)
    code, out, err = env.run("verify", notes, "--history")
    assert (code, err) == (0, "") and "  Result       Verified (DNSSEC)\n" in out
    assert fetched == [(DOMAIN, "submitter.pub"), (DOMAIN, "0.proof"), (DOMAIN, "1.proof")]
    assert out.splitlines()[-4:] == [
        "  Public log   key history on public record since 2026-11-21 18:01:30 UTC, 2 days ago "
        "(Sigsum policy sdpp-test)",
        "               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)",
        "",
        "Key history is informational: it never changes the results above."]
    code, out, _ = env.run("verify", notes, "--history", "--json")

    def witnesses(i):
        return [{"name": "witness-a", "time": TIME + 60 * (i + 1)}, {"name": "witness-b", "time": TIME + 90 * (i + 1)}]
    assert code == 0 and json.loads(out)["histories"][DOMAIN]["log"] == {
        "status": "checked", "policy": "sdpp-test", "reason": None, "entries": [
            {"index": 0, "selector": "root", "status": "verified", "time": TIME + 90, "witnesses": witnesses(0),
             "reason": None},
            {"index": 1, "selector": "key1", "status": "verified", "time": TIME + 180, "witnesses": witnesses(1),
             "reason": None}]}

    def public_log(served):
        serve_log(monkeypatch, served)
        code, out, _ = env.run("verify", notes, "--history")
        assert code == 0 and "  Result       Verified (DNSSEC)\n" in out
        start = out.index("  Public log")
        return out[start:out.index("\n\n", start)].splitlines()
    assert public_log({"submitter.pub": files["submitter.pub"], "0.proof": files["2.proof"]}) == [
        "  Public log   WARNING: the Sigsum proof for entry #0 does not verify: The leaf signature does not verify "
        "for this entry",
        "               no Sigsum proof for entry #1, which added key1: Unexpected response (HTTP 404)"]
    assert public_log({"submitter.pub": files["submitter.pub"], "1.proof": files["1.proof"]}) == [
        "  Public log   public record unknown: no Sigsum proof for entry #0: Unexpected response (HTTP 404)",
        "               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)"]
    assert public_log({**files, "submitter.pub": f"{ssh_line('submitter', policy='sdpp-test-x')}\n".encode()}) == [
        "  Public log   not checked: unknown Sigsum policy 'sdpp-test-x'"]
    assert public_log({**files, "submitter.pub": b"ssh-rsa AAAA\n"}) == [
        "  Public log   WARNING: submitter.pub is invalid: Line 1 of the submitter key file is not an ssh-ed25519 key"]
    assert public_log(logged_history(lines, lambda i: [], "sdpp-test-none")) == [
        "  Public log   key history logged without a time: the Sigsum policy sdpp-test-none requires no witnesses",
        "               key1 logged without a time: the Sigsum policy sdpp-test-none requires no witnesses (entry #1)"]


def test_verify_history_and_registration_warn_of_a_history_logged_before_the_registration(env, monkeypatch):
    lines = history_lines()
    use_test_policies(monkeypatch)
    monkeypatch.setattr(doh, "fetch_history", lambda domain: "".join(f"{line}\n" for line in lines).encode())
    notes = env.file("notes.txt", b"notes\n")
    env.sign(notes, "--no-timestamp", "--history", history_file(env, lines))
    monkeypatch.setattr(cli, "_now", lambda: TIME + 3 * 86400)
    serve_log(monkeypatch, logged_history(lines))
    rdap_service(monkeypatch, "2026-11-22T00:00:00Z")
    code, out, err = env.run("verify", notes, "--history", "--registration")
    assert (code, err) == (0, "") and "  Result       Verified (DNSSEC)\n" in out
    assert out.splitlines()[-6:] == [
        "               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)",
        "  Domain age   example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)",
        f"               WARNING: {rdap.RECENT_FINDING}",
        f"               WARNING: {rdap.EARLIER_FINDING}",
        "",
        "Key history and domain age are informational: they never change the results above."]
    code, out, _ = env.run("verify", notes, "--history", "--registration", "--json")
    result = json.loads(out)
    assert code == 0 and list(result)[-3:] == ["verified", "histories", "registrations"]
    assert result["registrations"] == {DOMAIN: {
        "domain": DOMAIN, "registrable": DOMAIN, "status": "found",
        "registered": calendar.timegm((2026, 11, 22, 0, 0, 0)), "source": RDAP_URL, "reason": None,
        "findings": [rdap.RECENT_FINDING, rdap.EARLIER_FINDING]}}


def test_verify_registration_shows_when_the_signing_domain_was_registered(env, monkeypatch):
    notes = env.file("notes.txt", b"notes\n")
    env.sign(notes, "--no-timestamp")
    env.sign(notes, "--no-timestamp")
    calls = rdap_service(monkeypatch, "1995-04-30T04:00:00Z")
    code, out, err = env.run("verify", notes, "--registration")
    assert (code, err) == (0, "") and out.count("  Result       Verified (DNSSEC)\n") == 2
    assert out.count("  Domain age   example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)\n") == 2
    assert out.endswith("\n\nDomain age is informational: it never changes the results above.\n")
    assert calls == [(rdap.BOOTSTRAP_URL, rdap.MAX_BOOTSTRAP, "application/json"),
                     (RDAP_URL, rdap.MAX_RESPONSE, "application/rdap+json")]
    code, out, _ = env.run("verify", notes, "--registration", "--json")
    result = json.loads(out)
    assert code == 0 and list(result) == ["file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified",
                                          "registrations"]
    assert result["registrations"] == {DOMAIN: {
        "domain": DOMAIN, "registrable": DOMAIN, "status": "found",
        "registered": calendar.timegm((1995, 4, 30, 4, 0, 0)), "source": RDAP_URL, "reason": None, "findings": []}}

    rdap_service(monkeypatch, "2026-11-16T09:30:00Z")
    code, out, _ = env.run("verify", notes, "--registration")
    assert code == 0 and out.splitlines()[-4:-2] == [
        "  Domain age   example.org registered 2026-11-16, 5 days ago (RDAP: rdap.example)",
        f"               WARNING: {rdap.RECENT_FINDING}"]
    rdap_service(monkeypatch, sdpp.DiscoveryError("Unexpected response (HTTP 503)"))
    code, out, _ = env.run("verify", notes, "--registration")
    assert code == 0 and out.splitlines()[-3] == "  Domain age   unavailable (Unexpected response (HTTP 503))"
    code, out, _ = env.run("verify", notes, "--registration", "--json")
    assert code == 0 and json.loads(out)["registrations"][DOMAIN] == {
        "domain": DOMAIN, "registrable": DOMAIN, "status": "unavailable", "registered": None, "source": RDAP_URL,
        "reason": "Unexpected response (HTTP 503)", "findings": []}

    monkeypatch.setattr(doh, "fetch_url", unexpected)
    code, out, _ = env.run("verify", notes)
    assert code == 0 and "Domain age" not in out
    code, out, _ = env.run("verify", env.file("plain.txt", b"plain\n"), "--registration")
    assert code == 1 and "Domain age" not in out


def test_history_verify_log_checks_the_sigsum_proof_of_every_entry(env, monkeypatch):
    lines = history_lines()
    path = history_file(env, lines)
    use_test_policies(monkeypatch)
    monkeypatch.setattr(cli, "_now", lambda: TIME + 3 * 86400)
    files = logged_history(lines)
    for name, data in files.items():
        env.file(f"history/{name}", data)
    code, out, err = env.run("history-verify", path, "--domain", DOMAIN, "--log")
    assert (code, err) == (0, "")
    assert out.splitlines()[-4:] == [
        "  Public log   Sigsum policy sdpp-test",
        f"               #0  on public record since 2026-11-21 18:01:30 UTC{COSIGNED}",
        f"               #1  on public record since 2026-11-21 18:03:00 UTC{COSIGNED}",
        f"               #2  on public record since 2026-11-21 18:04:30 UTC{COSIGNED}"]
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--log", "--json")
    log = json.loads(out)["log"]
    assert code == 0 and (log["status"], log["policy"], log["reason"]) == ("checked", "sdpp-test", None)
    assert [(e["index"], e["selector"], e["status"], e["time"]) for e in log["entries"]] == [
        (0, "root", "verified", TIME + 90), (1, "key1", "verified", TIME + 180), (2, "key2", "verified", TIME + 270)]

    folder = path.parent
    (folder / "1.proof").unlink()
    (folder / "2.proof").write_bytes(files["0.proof"])
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--log")
    assert code == 1 and out.splitlines()[-6:] == [
        "  Public log   Sigsum policy sdpp-test",
        f"               #0  on public record since 2026-11-21 18:01:30 UTC{COSIGNED}",
        "               #1  no proof",
        "               #2  the proof does not verify",
        f"  Warning      Entry #1 has no Sigsum proof: {folder / '1.proof'} does not exist "
        "(log-missing, entry #1)",
        "  Warning      The Sigsum proof of entry #2 does not verify: The leaf signature does not verify for this entry "
        "(log-invalid, entry #2)"]
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--log", "--json")
    result = json.loads(out)
    assert code == 1 and [(f["code"], f["index"]) for f in result["findings"] if f["level"] == "warning"] == [
        ("log-missing", 1), ("log-invalid", 2)]
    (folder / "submitter.pub").unlink()
    code, out, _ = env.run("history-verify", path, "--domain", DOMAIN, "--log")
    assert code == 1 and out.splitlines()[-2:] == [
        "  Public log   not checked",
        "  Warning      The log submitter key file submitter.pub is unavailable, so no Sigsum proof was checked: "
        f"{folder / 'submitter.pub'} does not exist (log-unavailable)"]

    monkeypatch.setattr(doh, "fetch_history", lambda domain: path.read_bytes())
    fetched = serve_log(monkeypatch, files)
    code, out, _ = env.run("history-verify", "--domain", DOMAIN, "--log")
    assert code == 0 and out.startswith(f"{HISTORY_URL}: key history of example.org\n")
    assert out.splitlines()[-1] == f"               #2  on public record since 2026-11-21 18:04:30 UTC{COSIGNED}"
    assert fetched == [(DOMAIN, "submitter.pub"), (DOMAIN, "0.proof"), (DOMAIN, "1.proof"), (DOMAIN, "2.proof")]

    broken = history_file(env, [lines[0], lines[2]], "broken.txt")
    code, out, _ = env.run("history-verify", broken, "--domain", DOMAIN, "--log")
    assert code == 1 and "  Public log   not checked: the key history is invalid\n" in out
    code, out, _ = env.run("history-verify", broken, "--domain", DOMAIN, "--log", "--json")
    assert code == 1 and json.loads(out)["log"] is None
