"""Identified public files, offline inspection and optional publisher contact."""

import json
import re

import pytest

import sdpp
from sdpp import cli, core, doh, witness, witness_publish
from support import DOMAIN, KEY65, KEY87, flip, pq_fixture, samples

PH = sdpp.key_fingerprint(KEY87)
STEM = sdpp.key_file_stem(PH)
BODY = sdpp.https_key_file(KEY87, DOMAIN, "key1")
COLLISION = core.b64(flip(core.decode64(PH), 12))


@pytest.mark.parametrize("case", pq_fixture("sdpp-cli-publication-01.json")["inspect"], ids=lambda c: c["id"])
def test_inspect_cli_contract(case, tmp_path, capsys):
    path = tmp_path / "download.txt"
    path.write_bytes(case["body"].encode())
    assert cli.main(["inspect-key", str(path), "--json"]) == case["exit"]
    out, err = capsys.readouterr()
    assert (json.loads(out) if out else None) == case["json"]
    assert bool(err) == (case["exit"] == 2)


def test_digest_encoding_and_offline_reconstruction():
    digest = core.fingerprint(b"abc")
    ph = core.b64(digest)
    assert ph == "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=="
    assert sdpp.key_file_stem(ph) == "3wxt-limt-mf5l-vtcb-one2"
    item = sdpp.inspect_key_file(BODY)
    assert item.selector == "key1" and item.filename == STEM + ".json"
    assert item.public_key == sdpp.public_key(KEY87)
    for value in ("", ph[:-1], ph.replace("+", "-"), ph[:-3] + "x==", core.b64(digest[:-1]), core.b64(digest + b"x")):
        with pytest.raises(sdpp.FormatError):
            sdpp.key_file_stem(value)
    assert sdpp.key_file_stem(COLLISION) == STEM
    changed = bytearray(core.decode64(PH))
    changed[12] ^= 0x10
    assert sdpp.key_file_stem(core.b64(changed)) != STEM
    with pytest.raises(sdpp.FormatError, match="hash mismatch"):
        sdpp.inspect_key_file(BODY.replace(PH, core.b64(changed)))


def test_renamed_file_and_exact_grammar(tmp_path, capsys):
    domain = "sign.xn--bcher-kva.example"
    body = sdpp.https_key_file(KEY87, "Sign.BÜCHER.Example.", "key1").encode()
    path = tmp_path / (STEM + ".json")
    path.write_bytes(body)
    assert body.endswith(b"\n") and b"\r" not in body and body.count(b"\n") == 1
    assert b'"d":"sign.xn--bcher-kva.example","s":"key1",' in body
    path = path.rename(tmp_path / "download.txt")
    assert cli.main(["inspect-key", str(path), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["domain"], doc["selector"], doc["ph"]) == (domain, "key1", PH)
    assert doc["filename"] == STEM + ".json"
    assert doc["url"] == f"https://{domain}/.well-known/sdpp/{STEM}.json"
    assert doc["consistent"] and not doc["verified"]
    fields = body[1:-2].split(b",")
    for index, field in enumerate(fields):
        for bad in (fields[:index] + fields[index + 1:], fields[:index] + [field] + fields[index:],
                    fields[:index] + [field.split(b":")[0] + b':""'] + fields[index + 1:]):
            with pytest.raises(sdpp.FormatError, match="Malformed"):
                sdpp.inspect_key_file(b"{" + b",".join(bad) + b"}\n")
    for bad in (body.replace(b"key1", b"key_1"), body.replace(b"sign.", b"Sign."),
                body.replace(b"sign.", b"sign.."), body[:-2] + b',"$sdpp":[]}\n', body[:-5], body + b"\n",
                body.replace(b"key1", b"key\\u0031"), body.replace(b"/", b"\\/"), body.replace(b":", b": ", 1),
                b"{" + b",".join(fields[::-1]) + b"}\n", b"\xef\xbb\xbf" + body, body[:-2] + b',"x":true}\n'):
        with pytest.raises(sdpp.FormatError, match="Malformed"):
            sdpp.inspect_key_file(bad)


def test_canonical_public_key_and_hash_binding():
    assert re.fullmatch(r"[a-z2-7]{4}(?:-[a-z2-7]{4}){4}", STEM)
    for domain in ("https://example.org", "example.org:443", "*.example.org", "example.org/path"):
        with pytest.raises(sdpp.FormatError):
            sdpp.https_key_file(KEY87, domain, "key1")
    raw = sdpp.https_key_file(KEY65, DOMAIN, "key1")
    for bad in (raw.replace("mldsa65", "mldsa87"), raw[:-2], json.loads(raw)["p"], raw + " " * 4096,
                BODY.replace(PH, PH.rstrip("=")), BODY.replace(PH, PH + "A" * 512), sdpp.dns_txt_record(KEY87)):
        with pytest.raises(sdpp.FormatError):
            sdpp.inspect_key_file(bad)
    for body, filename, reason in [
        (BODY.replace(DOMAIN, "sub.example.org"), STEM + ".json", "domain mismatch"),
        (BODY.replace("key1", "key2"), STEM + ".json", "selector mismatch"),
        (BODY.replace(PH, COLLISION), STEM + ".json", "hash mismatch"),
        (raw, STEM + ".json", "algorithm mismatch"),
        (BODY, STEM + ".txt", "filename mismatch"),
        (sdpp.https_key_file(bytes(2592), DOMAIN, "key1"), STEM + ".json", "hash mismatch"),
    ]:
        with pytest.raises(sdpp.FormatError, match=reason):
            sdpp.validate_key_file(body, DOMAIN, "key1", "mldsa87", PH, filename)


def test_cutoff_and_revocation_have_distinct_grammars():
    marker = sdpp.https_revocation_file(DOMAIN, "key1")
    for cutoff in (0, core.MAX_TIME):
        assert sdpp.inspect_key_file(sdpp.https_key_file(KEY65, DOMAIN, "key1", cutoff)).not_after == cutoff
    for text in ("-1", "00", '"1"', "1e1", "0.0", "null", "true", str(core.MAX_TIME + 1)):
        with pytest.raises(sdpp.FormatError):
            sdpp.inspect_key_file(BODY[:-2] + ',"na":' + text + '}\n')
    for bad in (marker[:-2] + ',"na":0}\n', BODY.replace(PH, ""), marker.replace('"ph":""', f'"ph":"{PH}"')):
        with pytest.raises(sdpp.FormatError):
            sdpp.inspect_key_file(bad)


def test_exact_lf_required_everywhere(monkeypatch):
    dns = sdpp.dns_txt_record(KEY87)
    url = sdpp.https_key_url(DOMAIN, "key1", PH)
    crlf = BODY.rstrip("\n") + "\r\n"
    assert core.confirm_https_key(BODY, DOMAIN, "key1", "mldsa87", PH, dns).url == url
    for bad in (crlf, crlf.encode(), BODY[:-1], crlf + "\r\n", crlf + "\n", BODY + "\r\n", crlf[:-1]):
        with pytest.raises(sdpp.FormatError):
            core.confirm_https_key(bad, DOMAIN, "key1", "mldsa87", PH, dns)
    for file in (BODY, sdpp.https_revocation_file(DOMAIN, "key1")):
        line = file.removesuffix("\n")
        with pytest.raises(sdpp.FormatError):
            sdpp.inspect_key_file(line)
        with pytest.raises(sdpp.FormatError):
            sdpp.inspect_key_file((line + "\r\n").encode())
    assert witness.observation(witness.Target(DOMAIN, "key1", dns, PH), url, 200, 10, crlf.encode(), "", 11) is None
    monkeypatch.setattr(doh, "fetch_https_key", lambda *args, **kwargs: crlf.encode())
    with pytest.raises(sdpp.FormatError):
        witness_publish.save(DOMAIN, "key1", dns, ("ia",))
    with pytest.raises(sdpp.FormatError):
        sdpp.lookup_https_key(DOMAIN, "key1", PH)


def test_rotation_and_explicit_lookup_without_dns(tmp_path, monkeypatch, capsys):
    calls = []

    def fetch(domain, selector, ph, *, exact_url):
        assert exact_url
        calls.append((domain, selector, ph))
        return BODY.encode()

    monkeypatch.setattr(doh, "fetch_https_key", fetch)
    monkeypatch.setattr(doh, "agreement", lambda *_a, **_kw: pytest.fail("no TXT query"))
    signed = sdpp.sign_embedded(samples()["png"], DOMAIN, "key1", KEY87)
    path = tmp_path / "signed.png"
    path.write_bytes(signed)
    old = sdpp.parse_record(sdpp.parse_sidecar(sdpp.extract_embedded(signed).payload)[0])
    rotated = sdpp.dns_txt_record(KEY65)
    for answer in (sdpp.Answer((), "indeterminate"), sdpp.Answer((rotated,), "secure"),
                   sdpp.Answer((sdpp.revocation_txt_record(),), "secure")):
        report = sdpp.verify(signed, lookup_txt=lambda _: answer, fetch_https_key=fetch)
        assert not sdpp.is_verified(report) and not calls
    with pytest.raises(sdpp.FormatError):
        sdpp.lookup_https_key(DOMAIN, "key1", COLLISION, public=KEY87)
    assert not calls
    result = sdpp.lookup_https_key(old.domain, old.selector, public=old.public_key)
    assert result.url != sdpp.https_key_url(DOMAIN, "key1", sdpp.key_fingerprint(KEY65))
    for args in (["--record", str(path)], ["--domain", DOMAIN, "--selector", "key1", "--ph", PH]):
        assert cli.main(["lookup-key", *args, "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["url"] == result.url and not doc["verified"]
    assert calls == [(DOMAIN, "key1", PH)] * 3


def test_record_lookup_checks_one_signature_and_embedded_digest_before_contact(tmp_path, monkeypatch, capsys):
    requests = []
    monkeypatch.setattr(doh, "fetch_https_key", lambda *args, **kwargs: requests.append(args) or BODY.encode())
    sidecar = sdpp.sign_detached(b"news", DOMAIN, "key1", KEY87)
    path = tmp_path / "record.sdpp"
    path.write_bytes(sidecar)
    args = ["lookup-key", "--record", str(path), "--json"]
    for extra in (["--domain", DOMAIN], ["--selector", "key1"], ["--ph", PH]):
        assert cli.main(args + extra) == 2
    for bad in (sidecar * 2, sidecar.replace(b"s=key1;", b"s=key2;")):
        path.write_bytes(bad)
        assert cli.main(args) == 2
    html = sdpp.sign_embedded(samples()["html"], DOMAIN, "key1", KEY87, filename="page.html")
    page = tmp_path / "page.html"
    page.write_bytes(html + b" ")
    assert cli.main(["lookup-key", "--record", str(page)]) == 2
    assert not requests
    capsys.readouterr()
    path.write_bytes(sidecar)
    assert cli.main(args) == 0
    assert requests == [(DOMAIN, "key1", PH)]
    assert not json.loads(capsys.readouterr().out)["verified"]


def test_historical_lookup_reports_marker_only_at_checked_identity(monkeypatch, capsys):
    marker = sdpp.https_revocation_file(DOMAIN, "key1")
    monkeypatch.setattr(doh, "fetch_https_key", lambda *args, **kwargs: marker.encode())
    args = ["lookup-key", "--domain", DOMAIN, "--selector", "key1", "--ph", PH]
    assert cli.main(args + ["--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["revoked"] and not result["verified"] and result["ph"] is None
    assert result["url"] == sdpp.https_key_url(DOMAIN, "key1", PH)
    assert cli.main(args) == 0
    assert "Revocation marker found" in capsys.readouterr().out
    for bad in (marker.replace("key1", "key2"), marker.replace(DOMAIN, "sub.example.org"),
                marker.replace("mldsa87", "mldsa65"), marker.rstrip("\n") + "\r\n"):
        with pytest.raises(sdpp.FormatError):
            sdpp.lookup_https_key(DOMAIN, "key1", public=KEY87, fetch_https_key=lambda *_: bad.encode())


def test_tombstone_never_establishes_an_active_match_or_overwrites_files(tmp_path, monkeypatch):
    tombstone = sdpp.https_revocation_file(DOMAIN, "key1")
    dns = sdpp.revocation_txt_record()
    assert sdpp.inspect_key_file(tombstone).url is None
    with pytest.raises(sdpp.FormatError, match="tombstone"):
        sdpp.validate_key_file(tombstone, DOMAIN, "key1", "mldsa87", PH, STEM + ".json")
    with pytest.raises(sdpp.FormatError, match="original full ph"):
        witness_publish.save(DOMAIN, "key1", dns, ("ia",))
    monkeypatch.setattr(doh, "fetch_https_key", lambda d, s, ph, *, exact_url: tombstone.encode())
    row, = witness_publish.save(DOMAIN, "key1", dns, ("ia",), ph=PH)
    assert row["url"] == sdpp.https_key_url(DOMAIN, "key1", PH)
    path = tmp_path / (STEM + ".json")
    path.write_bytes(tombstone.encode())
    monkeypatch.setattr(cli.api, "generate_key", lambda _: KEY87)
    assert cli.main(["keygen", "--domain", DOMAIN, "--selector", "key1", "--insecure-plaintext",
                     "--out-dir", str(tmp_path)]) == 2
    assert path.read_bytes() == tombstone.encode() and list(tmp_path.iterdir()) == [path]


def test_archive_conflict_and_locator_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(witness_publish.Path, "home", lambda: tmp_path)
    witness_publish.remember(DOMAIN, "key1", PH, "perma:AB12-CD34")
    for domain, selector, ph in [("sub.example.org", "key1", PH), (DOMAIN, "key2", PH),
                                 (DOMAIN, "key1", COLLISION), (DOMAIN, "key1", sdpp.key_fingerprint(KEY65))]:
        assert not witness_publish.stored(domain, selector, ph)
    target = witness.Target(DOMAIN, "key1", sdpp.dns_txt_record(KEY87), PH)
    future = ('{"v":"SDPP1","d":"example.org","s":"key1","a":"future","p":"YWJj","ph":"'
              + core.b64(core.fingerprint(b"abc")) + '"}\n')
    with pytest.raises(sdpp.FormatError, match="Unsupported"):
        sdpp.lookup_https_key(DOMAIN, "key1", PH, fetch_https_key=lambda *_: future.encode())
    for candidate in (BODY.replace(DOMAIN, "sub.example.org"), BODY.replace("key1", "key2"),
                      sdpp.https_key_file(KEY65, DOMAIN, "key1"), sdpp.https_key_file(KEY87, DOMAIN, "key1", 42),
                      sdpp.https_revocation_file(DOMAIN, "key1"), future):
        row = witness.observation(target, target.url, 200, 10, candidate.encode(), "archive", 11)
        assert row is not None and not row.match
    for bad in (sdpp.dns_txt_record(KEY87), BODY.replace(PH, COLLISION), future.replace("YWJj", ""),
                future.replace("YWJj", "YWJk"), BODY.replace("mldsa87", "mldsa65")):
        assert witness.observation(target, target.url, 200, 10, bad.encode(), "", 11) is None


def test_cached_replays_cannot_authorize_a_different_publisher_selector_or_full_hash(monkeypatch):
    calls = []

    def get(identifier, url, limit, deadline, at=None):
        if at is not None:
            return BODY.encode()
        calls.append(url)
        domain = "sub.example.org" if "sub.example.org" in url else DOMAIN
        target = sdpp.https_key_url(domain, "key1", PH)
        return json.dumps([["timestamp", "original", "statuscode", "digest"],
                           ["20261121000000", target, "200", "-"]]).encode()

    monkeypatch.setattr(witness, "_cache", {})
    monkeypatch.setattr(witness, "_get", get)
    dns = sdpp.dns_txt_record(KEY87)
    for _ in range(2):
        assert witness.check(DOMAIN, "key1", dns, ids=("ia",), now=1797897600).on_record_since
    assert len(calls) == 1
    for domain, selector, line in [("sub.example.org", "key1", dns), (DOMAIN, "key2", dns),
                                   (DOMAIN, "key1", dns.replace(PH, COLLISION))]:
        result = witness.check(domain, selector, line, ids=("ia",), now=1797897600)
        assert result.conflict and not result.on_record_since
    assert len(calls) == 4
