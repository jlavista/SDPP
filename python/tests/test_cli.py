"""The `sdpp` command line (FILES/pq-port/CLI-CONTRACT.md) with the network mocked: TSA requests go to a test
authority through `cli._send`, DNS answers come from the test keys, sleeps are recorded instead of slept."""

import calendar
import base64
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

import dns.message
import dns.name
import pytest

import sdpp
from sdpp import cli, core, doh, live_dnssec, rdap, tsa
from support import DOMAIN, FIXTURES, KEY65, KEY87, TIME, TXT, no_https, samples, secure
from tsa_helper import GEN_TIME, LEAF_NOT_AFTER, issue_chain

DIGICERT, SECTIGO = sdpp.DEFAULT_TSA_URLS
PASSPHRASE = "correct horse battery staple"
SIGNER = "Common Name: SDPP TEST ONLY timestamp signer"
SIGNING_AS = "Signing as key1._sdpp.example.org\n"
OFFLINE = "Signing as key1._sdpp.example.org (DNS not checked)\n"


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
        return self.run("sign", path, "--key", self.key, *options)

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
    key.write_text(sdpp.export_private_key(KEY87, DOMAIN, "key1"))
    authority, sleeps = Authority(reply), []
    monkeypatch.setattr(cli, "_send", authority)
    monkeypatch.setattr(cli, "_sleep", sleeps.append)
    monkeypatch.setattr(cli, "_now", lambda: TIME)
    monkeypatch.setattr(cli, "_secret", unexpected)
    monkeypatch.setattr(tsa, "post", unexpected)
    monkeypatch.setattr(doh, "lookup", lambda name, resolver="cloudflare", **kw: secure(name))
    monkeypatch.setattr(doh, "fetch_https_key", no_https)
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
        assert code == 0 and out.startswith("sdpp 0.4.0-preview.9 - Simple Domain Provenance Protocol")
    for args in (["version"], ["--version"]):
        assert env.run(*args) == (0, "sdpp 0.4.0-preview.9 (Python)\n", "")
    for command, text in cli.HELP.items():
        assert env.run("help", command) == (0, text + "\n", "")
        assert env.run(command, "--help") == (0, text + "\n", "")
        assert f"\n  {command} " in cli.USAGE, command
    for args in (["help", "nope"], ["nope"]):
        code, _, err = env.run(*args)
        assert code == 2 and "unknown command 'nope'" in err
    code, out, err = env.run("sign", "file.txt")
    assert code == 2 and out == "" and "required: --key\n" in err and "Usage: sdpp sign FILE" in err
    # The key file names the signer; nothing else can.
    for command, target in (("sign", env.key), ("sign-folder", env.tmp)):
        for option, value in (("--domain", DOMAIN), ("--selector", "key1")):
            code, out, err = env.run(command, target, "--key", env.key, option, value)
            assert code == 2 and out == "" and f"unrecognized arguments: {option}" in err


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
    text = (out_dir / "k9.pem").read_bytes()
    assert text.startswith(b"SDPP-Domain: example.org\nSDPP-Selector: k9\n\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    key = sdpp.load_key_file(text, PASSPHRASE).key
    assert sdpp.key_algorithm(key) == "mldsa87"
    line = sdpp.dns_txt_record(sdpp.public_key(key))
    stem = sdpp.key_file_stem(sdpp.key_fingerprint(key))
    assert (out_dir / f"{stem}.txt").read_bytes() == sdpp.https_key_file(key, DOMAIN, "k9").encode()
    assert (out_dir / f"{stem}.pub").read_bytes() == sdpp.public_key_file(key, DOMAIN, "k9").encode()
    for text in ("ML-DSA-87", "k9._sdpp.example.org", f"Value  {line}\n",
                 "Use DNSSEC", "Never reuse a selector", "confirm a matching replay before signing",
                 "sdpp witness status --domain example.org --selector k9",
                 f"https://example.org/.well-known/sdpp/{stem}.txt", f"https://example.org/.well-known/sdpp/{stem}.pub"):
        assert text in out

    before = {p.name: p.read_bytes() for p in out_dir.iterdir()}
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k9", "--out-dir", out_dir,
                             "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and "already exists" in err
    assert {p.name: p.read_bytes() for p in out_dir.iterdir()} == before
    monkeypatch.setattr(cli.api, "generate_key", lambda alg: key)
    code, _, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k8", "--out-dir", out_dir,
                           "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and "already exists" in err
    assert {p.name: p.read_bytes() for p in out_dir.iterdir()} == before


def test_keygen_prompts_twice_and_plaintext_needs_a_flag(env, monkeypatch):
    answers = iter(["one", "two"])
    monkeypatch.setattr(cli, "_secret", lambda prompt: next(answers))
    code, _, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k7", "--out-dir", env.tmp)
    assert code == 2 and "match" in err and not list(env.tmp.glob("k7.*"))
    answers = iter([PASSPHRASE, PASSPHRASE])
    assert env.run("keygen", "--domain", DOMAIN, "--selector", "k7", "--out-dir", env.tmp)[0] == 0
    assert sdpp.load_key_file((env.tmp / "k7.pem").read_bytes(), PASSPHRASE).selector == "k7"

    (env.tmp / "secret").mkdir()
    code, out, err = env.run("keygen", "--domain", DOMAIN, "--selector", "k6", "--alg", "mldsa65", "--key",
                             env.tmp / "secret" / "k6-private.pem", "--out-dir", env.tmp / "public",
                             "--insecure-plaintext", "--json")
    assert code == 0 and "NOT encrypted" in err
    result = json.loads(out)
    assert list(result) == ["algorithm", "domain", "selector", "dns_name", "dns_txt", "https_url", "https_file",
                            "pub_url", "pub_file", "private_key", "encrypted"]
    key = sdpp.load_key_file(Path(result["private_key"]).read_bytes()).key
    assert (result["algorithm"], result["encrypted"], sdpp.key_algorithm(key)) == ("mldsa65", False, "mldsa65")
    assert result["dns_txt"] == sdpp.dns_txt_record(key) and result["dns_name"] == "k6._sdpp.example.org"
    assert Path(result["https_file"]) == env.tmp / "public" / (sdpp.key_file_stem(sdpp.key_fingerprint(key)) + ".txt")

    for args in (["--insecure-plaintext", "--passphrase-env", "X"], ["--alg", "ed25519"], ["--domain", "Bad..org"]):
        base = ["keygen", "--domain", DOMAIN, "--selector", "k5", "--out-dir", env.tmp]
        code, _, err = env.run(*base, *args)
        assert code == 2 and not list(env.tmp.glob("k5.*")), args


# --- sign -----------------------------------------------------------------------------------------------------

def test_sign_adds_a_timestamp_by_default(env):
    path = env.file("report.txt", b"Q4 revenue: $12.4M\n")
    code, out, err = env.sign(path, "--tsa-ca", env.root)
    sidecar = Path(f"{path}.sdpp")
    assert code == 0 and "No lasting DNSSEC proof" in err and env.tsa.urls == [DIGICERT]
    assert out.splitlines() == [str(sidecar), "  Signature    detached (.sdpp)",
                                "  Algorithm    ML-DSA-87 (post-quantum signature)",
                                '  Signed by    example.org (selector "key1")',
                                f"  Timestamp    2026-11-21 18:01:00 UTC by {SIGNER} ({DIGICERT}); user-supplied, anchor SHA-256 {env.anchor}"]
    (record,) = records(sidecar)
    assert (record.time, len(record.timestamp_tokens)) == (TIME, 1)
    result = env.report(path).records[0]
    assert result.status == "Verified (DNSSEC)"
    assert (result.time_evidence.status, result.time_evidence.trusted_time) == ("trusted", GEN_TIME)


def test_sign_archives_validated_chain_and_never_a_partial_proof(env, chain, monkeypatch):
    f = json.loads((FIXTURES / "sdpp-dnssec-evidence-00.json").read_text())
    monkeypatch.setattr(live_dnssec.time, "time", lambda: f["now"])
    calls, checks = [], []

    def lookup(name, resolver="cloudflare", *, capture=None):
        if capture is None:
            checks.append((name, resolver))
            return secure(name)
        calls.append(name)

        def query(owner, typ):
            return dns.message.from_wire(base64.b64decode(f["replies"][f"{owner} {typ}"]))

        owner = dns.name.from_text(name)
        return live_dnssec.validate_live(owner, query(owner, "TXT"), query, {f["root_digest"]: (0, GEN_TIME+60)},
                                         capture=capture)

    monkeypatch.setattr(doh, "lookup", lookup)
    env.tsa.reply = lambda q: chain[1](q, accuracy={"seconds": 1})
    path = env.file("private.txt", b"not published")
    code, out, err = env.sign(path, "--tsa-ca", env.root, "--json")
    assert code == 0 and err == SIGNING_AS and json.loads(out)["timestamp"]["dns_evidence"]
    assert calls == ["key1._sdpp.example.org"] and env.tsa.urls == [tsa.ARCHIVE_TSA_URL]
    assert checks == [("key1._sdpp.example.org", "cloudflare")]
    (r,) = records(Path(f"{path}.sdpp"))
    assert r.evidence[0] == ("dns", f["dns"]) and len(r.timestamp_tokens) == 1
    assert env.report(path).records[0].time_evidence.trusted_time == GEN_TIME
    for opt in ("--no-timestamp", "--no-dns-evidence"):
        code, _, err = env.sign(env.file(opt + ".txt", b"a"), opt)
        assert code == 0 and err.startswith(OFFLINE)
    assert len(calls) == len(checks) == 1
    copy = env.file("recipient.txt", b"private delivery")
    assert env.sign(copy, "--no-timestamp")[0] == 0
    sidecar = Path(f"{copy}.sdpp")
    original = sidecar.read_bytes()
    assert env.run("preserve", copy)[0] == 2 and len(calls) == 1
    renamed = env.file("signature.txt", original)
    code, _, err = env.run("preserve", renamed, "--confirm", "--tsa-ca", env.root)
    assert code == 2 and "No embedded signature" in err and len(calls) == 1
    copy.write_bytes(b"changed")
    assert env.run("preserve", copy, "--confirm")[0] == 2 and len(calls) == 1
    copy.write_bytes(b"private delivery")
    assert env.run("preserve", copy, "--confirm", "--tsa-ca", env.root)[0] == 0
    saved = sidecar.read_bytes()
    assert saved.startswith(original[:-1] + b"; dns=") and len(calls) == 2
    assert env.run("preserve", copy, "--confirm")[0] == 2 and sidecar.read_bytes() == saved
    assert env.run("renew", sidecar, "--tsa-ca", env.root)[0] == 0
    assert sidecar.read_bytes().startswith(saved[:-1] + b"; tst=")
    assert env.report(copy).records[0].time_evidence.trusted_time == GEN_TIME
    assert len(calls) == 2
    pair = env.file("pair.txt", b"two authorities")
    assert env.sign(pair, "--no-timestamp")[0] == 0
    pair_sidecar = Path(f"{pair}.sdpp")
    before = pair_sidecar.read_bytes()
    second = "https://other.example/tsa"
    args = ["preserve", pair, "--confirm", "--tsa-ca", env.root, "--second-tsa", second, "--json"]
    assert env.run(*args)[0] == 2 and pair_sidecar.read_bytes() == before
    other_root, other_reply = issue_chain(label="Independent TSA")
    env.root.write_bytes(env.roots + other_root)
    with monkeypatch.context() as m:
        m.setattr(cli, "_send", lambda url, q: other_reply(q, GEN_TIME+2, accuracy={"seconds": 1})
                  if url == second else env.tsa(url, q))
        code, out, err = env.run(*args)
        assert code == 0 and not err and json.loads(out)["timestamp"]["second"]["url"] == second
        (record,) = records(pair_sidecar)
        assert len(record.timestamp_tokens) == 2 and [k for k, _ in record.evidence] == ["dns", "tst", "tst"]
    for label, reply, reason in (("missing", chain[1], "omits accuracy"),
                                  ("late", lambda q: chain[1](q, GEN_TIME+60, accuracy={"micros": 1}), "full timestamp")):
        env.tsa.reply = reply
        path = env.file(f"{label}.txt", b"a")
        code, _, err = env.sign(path, "--tsa-ca", env.root)
        assert code == 0 and reason in err and "no lasting DNSSEC proof" in err
        assert not records(Path(f"{path}.sdpp"))[0].evidence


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
    assert list(result) == ["path", "mode", "format", "algorithm", "domain", "selector", "dns_txt", "timestamp", "warnings"]
    assert result["dns_txt"] == TXT["key1._sdpp.example.org"]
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
    assert code == 0 and err == OFFLINE and env.tsa.urls == [] and "none (--no-timestamp)" in out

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
    key2.write_text(sdpp.export_private_key(KEY65, DOMAIN, "key2"))
    code, out, _ = env.run("sign", notes, "--key", key2, "--source", "https://example.org/notes.txt", "--tsa-ca",
                           env.root)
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
    env.key.write_text(sdpp.export_private_key(KEY87, DOMAIN, "key1", PASSPHRASE))
    path = env.file("a.txt", b"a\n")
    code, _, err = env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")
    assert code == 2 and err.startswith(OFFLINE) and "SDPP_TEST_PASS" in err and not Path(f"{path}.sdpp").exists()
    monkeypatch.setenv("SDPP_TEST_PASS", "wrong")
    assert env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")[0] == 2
    monkeypatch.setenv("SDPP_TEST_PASS", PASSPHRASE)
    assert env.sign(path, "--no-timestamp", "--passphrase-env", "SDPP_TEST_PASS")[0] == 0
    monkeypatch.setattr(cli, "_secret", lambda prompt: PASSPHRASE)
    assert env.sign(env.file("b.txt", b"b\n"), "--no-timestamp")[0] == 0


def test_only_the_label_names_the_signer(env, monkeypatch):
    path = env.file("a.txt", b"a\n")
    renamed = env.tmp / "press9 (1).pem"
    renamed.write_bytes(env.key.read_bytes())
    code, out, err = env.run("sign", path, "--key", renamed, "--no-timestamp", "--json")
    assert (code, err) == (0, OFFLINE) and json.loads(out)["selector"] == "key1"
    Path(f"{path}.sdpp").unlink()

    encrypted = sdpp.export_private_key(KEY87, DOMAIN, "key1", PASSPHRASE)
    for text in (env.key.read_text(), encrypted):
        bare = env.tmp / "example.org-key1.pem"
        bare.write_text(text.partition("\n\n")[2])
        for command, target in (("sign", path), ("sign-folder", env.tmp)):
            code, out, err = env.run(command, target, "--key", bare, "--no-timestamp")  # never asks for a passphrase
            assert code == 2 and out == "" and err.startswith(f"sdpp: {bare}: The key file must begin with the lines ")
            assert not Path(f"{path}.sdpp").exists()


KEY_RECORD = TXT["key1._sdpp.example.org"]
UNPUBLISHED = "DNS has no key record at key1._sdpp.example.org yet. Signatures verify only once it is published"


def _unconfirmed(problem: str) -> str:
    return (f"DNS could not confirm the key for key1._sdpp.example.org ({problem}). Nothing was signed. To sign without "
            "checking DNS, add --no-dns-evidence")


@pytest.mark.parametrize(("answer", "warning", "stop"), [
    (sdpp.Answer((KEY_RECORD,), "secure"), None, None),
    (sdpp.Answer(("v=spf1 -all", KEY_RECORD), "insecure"), None, None),
    (doh.NoName("NXDOMAIN"), UNPUBLISHED, None),
    (sdpp.Answer((), "indeterminate"), UNPUBLISHED, None),
    (sdpp.Answer(("v=spf1 -all",), "secure"), UNPUBLISHED, None),
    (doh.Unavailable("timeout"), "DNS could not be reached to check key1._sdpp.example.org (timeout)", None),
    (sdpp.Answer((f"{KEY_RECORD}; na={TIME}",), "secure"),
     "The key at key1._sdpp.example.org retires on 2026-11-21 18:00:00 UTC. Every signature needs a trusted timestamp by "
     "then to verify", None),
    (sdpp.Answer((f"{KEY_RECORD}; na={TIME - 1}",), "secure"), None,
     "The key at key1._sdpp.example.org was retired on 2026-11-21 17:59:59 UTC. Nothing was signed"),
    (sdpp.Answer((TXT["key2._sdpp.example.org"],), "secure"), None,
     "DNS has a different key at key1._sdpp.example.org. Nothing was signed"),
    (sdpp.Answer((KEY_RECORD.replace("mldsa87", "mldsa65"),), "secure"), None,
     "DNS has a different key at key1._sdpp.example.org. Nothing was signed"),
    (sdpp.Answer(("v=SDPP1; a=mldsa87; ph=",), "secure"), None,
     "DNS says the key at key1._sdpp.example.org is revoked. Nothing was signed"),
    (sdpp.Answer(("v=SDPP1; a=mldsa87; ph=",), "indeterminate"), None,
     "DNS says the key at key1._sdpp.example.org is revoked. Nothing was signed"),
    (sdpp.Answer((KEY_RECORD, TXT["key2._sdpp.example.org"]), "secure"), None,
     _unconfirmed("Several SDPP key record candidates")),
    (sdpp.Answer((KEY_RECORD + ";",), "secure"), None, _unconfirmed("Malformed SDPP key record")),
    (sdpp.Answer((KEY_RECORD,), "indeterminate"), None, _unconfirmed("DNSSEC status unknown")),
    (sdpp.DiscoveryError("Unusable DNS response (SERVFAIL)"), None, _unconfirmed("Unusable DNS response (SERVFAIL)")),
], ids=["secure", "insecure", "nxdomain", "nodata", "other-txt", "unreachable", "future-cutoff", "past-cutoff", "other-key",
        "other-algorithm", "revoked", "revoked-unproven", "several", "malformed", "indeterminate", "servfail"])
def test_dns_decides_whether_a_key_may_sign(env, monkeypatch, answer, warning, stop):
    checks = []

    def lookup(name, resolver="cloudflare", *, capture=None):
        if capture is not None:
            raise sdpp.DiscoveryError("no chain")
        checks.append((name, resolver))
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(doh, "lookup", lookup)
    path = env.file("site/a.txt", b"a\n")
    sidecar = Path(f"{path}.sdpp")
    for command, target in (("sign", path), ("sign-folder", path.parent)):
        checks.clear()
        code, out, err = env.run(command, target, "--key", env.key, "--tsa-ca", env.root, "--json")
        expected = SIGNING_AS + (f"warning: {warning}\n" if warning else "")
        if stop:
            assert (code, out, err) == (2, "", f"{expected}sdpp: {stop}\n") and not sidecar.exists()
        else:
            assert code == 0 and err.startswith(expected) and sidecar.exists()
            assert json.loads(out)["warnings"][:-1] == ([warning] if warning else [])
        assert checks == [("key1._sdpp.example.org", "cloudflare")]
        for option in ("--no-dns-evidence", "--no-timestamp"):
            sidecar.unlink(missing_ok=True)
            code, _, err = env.run(command, target, "--key", env.key, option)
            assert code == 0 and err.startswith(OFFLINE) and len(checks) == 1
        sidecar.unlink()


# --- sign-folder ----------------------------------------------------------------------------------------------

def test_sign_folder_prints_only_the_written_paths_and_paces_sectigo(env):
    sample = samples()
    folder = env.tmp / "site"
    for name, data in (("a.txt", b"a\n"), ("b.png", sample["png"]), ("docs/c.json", sample["json"])):
        env.file(f"site/{name}", data)
    env.tsa.down = {DIGICERT}
    code, out, err = env.run("sign-folder", folder, "--key", env.key, "--tsa-ca", env.root)
    written = [folder / "a.txt.sdpp", folder / "b.png.sdpp", folder / "docs" / "c.json.sdpp"]
    assert code == 0 and out.splitlines() == [str(p) for p in written]
    assert err.count("Timestamped ") == 3
    # DigiCert is unreachable once and then skipped; Sectigo requests are at least 15 s apart.
    assert env.tsa.urls == [DIGICERT, SECTIGO, SECTIGO, SECTIGO]
    assert len([s for s in env.sleeps if 14 < s <= 15]) == 2
    for path in written:
        assert env.report(Path(str(path).removesuffix(".sdpp"))).records[0].time_evidence.status == "trusted"
    assert env.run("sign-folder", folder, "--key", env.key, "--tsa-ca", env.root) == (0, "", SIGNING_AS)

    # --embed signs new files in place and moves this signer's sidecar signatures into supported files; a failed
    # timestamp is only a warning.
    env.file("site/d.html", sample["html"])
    env.tsa.down = {DIGICERT, SECTIGO}
    code, out, err = env.run("sign-folder", folder, "--key", env.key, "--embed", "--json")
    assert code == 0 and err.count("no timestamp was added") == 3
    result = json.loads(out)
    assert list(result) == ["folder", "algorithm", "domain", "selector", "dns_txt", "files", "warnings"]
    assert (result["algorithm"], result["domain"], result["selector"], result["dns_txt"]) == \
        ("mldsa87", DOMAIN, "key1", TXT["key1._sdpp.example.org"])
    embedded = [folder / "b.png", folder / "d.html", folder / "docs" / "c.json"]
    assert result["files"] == [{"path": str(p), "timestamp": None} for p in embedded]
    assert len(result["warnings"]) == 3
    assert sorted(p.name for p in folder.rglob("*.sdpp")) == ["a.txt.sdpp"]
    for path in embedded:
        assert env.report(path).records[0].status == "Verified (DNSSEC)"

    env.tsa.urls = []
    env.file("site/e.txt", b"e\n")
    code, out, _ = env.run("sign-folder", folder, "--key", env.key, "--no-timestamp")
    assert (code, out, env.tsa.urls) == (0, f"{folder / 'e.txt.sdpp'}\n", [])
    code, _, err = env.run("sign-folder", folder / "a.txt", "--key", env.key)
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
                            "path", "resolvers", "witnesses", "first_seen", "on_record_since", "recent", "threshold", "min_witnesses",
                            "conflict"]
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
    code, out, _ = env.run("verify", path, "--registration", "--json")
    doc = json.loads(out)
    assert code == 1 and doc["registrations"] == {}
    assert "Claimed domain" in env.run("verify", path)[1]


def test_mixed_script_domain_display(env):
    path = env.file("idn.txt", b"report")
    code, _, err = env.run("keygen", "--domain", "ex\u0430mple.org", "--selector", "k1", "--out-dir", env.tmp,
                           "--insecure-plaintext")
    assert code == 0
    code, out, err = env.run("sign", path, "--key", env.tmp / "k1.pem", "--no-timestamp")
    shown = "xn--exmple-4nf.org (\u2068ex\u0430mple.org\u2069) - mixed scripts; check the ASCII spelling"
    assert (code, err) == (0, f"Signing as k1._sdpp.{shown} (DNS not checked)\n") and shown in out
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
    monkeypatch.setattr(doh, "fetch_https_key", lambda d, s, ph: sdpp.https_key_file(KEY87, d, s).encode())
    code, out, _ = env.run("verify", env.tmp / "photo-signed.png", "--confirm-publisher")
    assert code == 0
    assert out.startswith(f"{env.tmp / 'photo-signed.png'}: signature embedded in the PNG image\n")
    assert ("  Authorized   key record at key1._sdpp.example.org (zone not DNSSEC-signed) and the matching labeled file at "
            "https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt") in out
    assert "  Timestamp    none (the signing time is only the signer's claim)" in out
    monkeypatch.setattr(doh, "fetch_https_key", lambda domain, selector, ph: b"")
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
    key2.write_text(sdpp.export_private_key(KEY65, DOMAIN, "key2"))
    env.run("sign", path, "--key", key2, "--no-timestamp")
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


def test_use_local_receipts_for_all_signing_modes(env, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: env.tmp)
    pointer = "ia:20261121120000"
    cli.witness_publish.remember(DOMAIN, "key1", sdpp.key_fingerprint(KEY87), pointer)
    notes = env.file("notes.txt", b"notes")
    assert env.sign(notes, "--no-timestamp")[0] == 0
    page = env.file("page.html", samples()["html"])
    out = env.tmp / "copy.html"
    assert env.sign(page, "--embed", "--out", out, "--no-timestamp")[0] == 0
    item = env.file("folder/item.txt", b"item")
    assert env.run("sign-folder", item.parent, "--key", env.key, "--no-timestamp")[0] == 0
    for payload in (Path(f"{notes}.sdpp").read_bytes(), sdpp.extract_embedded(out.read_bytes(), out.name).payload,
                    Path(f"{item}.sdpp").read_bytes()):
        assert sdpp.parse_record(payload.rstrip(b"\n")).evidence == (("wit", pointer),)


RDAP_URL = "https://rdap.example/domain/example.org"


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


def test_verify_registration_warning_does_not_affect_verification(env, monkeypatch):
    notes = env.file("notes.txt", b"notes\n")
    env.sign(notes, "--no-timestamp")
    monkeypatch.setattr(cli, "_now", lambda: TIME + 3 * 86400)
    rdap_service(monkeypatch, "2026-11-22T00:00:00Z")
    code, out, err = env.run("verify", notes, "--registration")
    assert (code, err) == (0, "") and "  Result       Verified (DNSSEC)\n" in out
    assert out.splitlines()[-4:] == [
        "  Domain age   example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)",
        f"               WARNING: {rdap.RECENT_FINDING}",
        "",
        "Domain age is informational: it never changes the results above."]
    code, out, _ = env.run("verify", notes, "--registration", "--json")
    result = json.loads(out)
    assert code == 0 and result["verified"]
    assert result["registrations"] == {DOMAIN: {
        "domain": DOMAIN, "registrable": DOMAIN, "status": "found",
        "registered": calendar.timegm((2026, 11, 22, 0, 0, 0)), "source": RDAP_URL, "reason": None,
        "findings": [rdap.RECENT_FINDING]}}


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
