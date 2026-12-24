"""Records, signing input, sidecar framing and the verification procedure (draft sections on records and
verification; API.md sections 2-4) beyond what the shared fixtures cover."""

import base64
import hashlib

import pytest

import sdpp
from sdpp import core
from support import DOMAIN, KEY65, KEY87, TIME, TXT, no_https, secure, statuses

CONTENT = b"Hello, SDPP!\n"


def detached(content=CONTENT, key=KEY87, selector="key1", **options) -> bytes:
    return sdpp.sign_detached(content, DOMAIN, selector, key, time=TIME, **options)


def report(sidecar, content=CONTENT, lookup=secure, **options) -> sdpp.Report:
    return sdpp.verify(content, sidecar=sidecar, lookup_txt=lookup, fetch_https_key=no_https, **options)


def test_record_fields_sizes_and_signing_input():
    for key, algorithm, p, b in [(KEY87, "mldsa87", 2592, 4627), (KEY65, "mldsa65", 1952, 3309)]:
        line = detached(key=key, source="https://example.org/files/hello.txt")
        assert line.endswith(b"\n") and line.count(b"\n") == 1
        record = sdpp.parse_record(line[:-1])
        assert (record.algorithm, record.domain, record.selector, record.time) == (algorithm, DOMAIN, "key1", TIME)
        assert len(record.public_key) == p and len(record.signature) == b
        assert record.digest == hashlib.sha512(CONTENT).digest()
        assert record.source == "https://example.org/files/hello.txt"
        assert line.startswith(f"v=1; a={algorithm}; d=example.org; s=key1; p=".encode())
        assert b"; u=aHR0cHM6Ly9leGFtcGxlLm9yZy9maWxlcy9oZWxsby50eHQ; bh=" in line
        assert record.unsigned == line[:line.index(b"; b=") + 4].decode()
        message = b"SDPP1\x00detached\x00" + record.unsigned.encode()
        assert core.signing_input(record.unsigned) == message
        key.public_key().verify(record.signature, message)  # pure ML-DSA, empty context
        assert core.check_signature(record, "detached") and not core.check_signature(record, "png")


def test_signing_validates_inputs():
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_detached(CONTENT, "Example.org", "key1", KEY87, time=TIME)
    with pytest.raises(ValueError):
        sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=core.MAX_TIME + 1)
    for source in ("ftp://example.org/x", "https://user@example.org/x", "https://example.org/" + "x" * 2030,
                   "https://example.org/a b"):
        with pytest.raises(sdpp.FormatError):
            sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=TIME, source=source)
    longest = "https://example.org/" + "x" * (2048 - 20)
    assert sdpp.parse_record(detached(source=longest)[:-1]).source == longest


def test_parse_is_strict():
    line = detached()[:-1].decode()
    record = sdpp.parse_record(line)
    p = base64.b64encode(record.public_key).decode()
    b = base64.b64encode(record.signature).decode()
    other = base64.b64encode(sdpp.public_key(KEY65)).decode()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert b.endswith("==")
    noncanonical = b[:-3] + alphabet[alphabet.index(b[-3]) + 1] + "=="  # same octets, nonzero pad bits
    assert base64.b64decode(noncanonical) == record.signature
    bad = {
        "65 key under a=mldsa87": line.replace(p, other),
        "short signature": line.replace(b, b[:-8]),
        "SHA-256 bh": line.replace(core.b64(record.digest), core.b64(record.digest[:32])),
        "noncanonical Base64": line.replace(b, noncanonical),
        "time out of range": line.replace(f"t={TIME}", "t=253402300800"),
        "leading zero time": line.replace(f"t={TIME}", f"t=0{TIME}"),
        "uppercase domain": line.replace("d=example.org", "d=Example.org"),
        "extra field": line.replace("; bh=", "; x=1; bh="),
        "trailing space": line + " ",
        "five tst": line + "; tst=AA==" * 5,
        "empty tst": line + "; tst=",
        "tst with space": line + "; tst=A A",
        "tst with semicolon": line + "; tst=A;A",
    }
    for name, value in bad.items():
        with pytest.raises(sdpp.FormatError):
            sdpp.parse_record(value)
        assert statuses(CONTENT, sidecar=(value + "\n").encode()) == ["Invalid"], name
    assert len(sdpp.parse_record(line + "; tst=AA==" * 4).timestamp_tokens) == 4
    with pytest.raises(sdpp.FormatError):
        sdpp.parse_record(line.encode() + b"\xff")


def test_unknown_algorithm_is_unsupported_without_lookups():
    line = detached()[:-1].replace(b"a=mldsa87", b"a=slh-dsa-shake-256f")
    with pytest.raises(sdpp.Unsupported) as caught:
        sdpp.parse_record(line)
    assert caught.value.algorithm == "slh-dsa-shake-256f" and caught.value.domain == DOMAIN

    def no_lookup(name):
        raise AssertionError("an unsupported record must not be looked up")
    result = sdpp.verify(CONTENT, sidecar=line + b"\n", lookup_txt=no_lookup, fetch_https_key=no_https)
    assert result.key_lookups == 0
    assert [(r.status, r.algorithm, r.domain) for r in result.records] == [
        ("Unable to verify", "slh-dsa-shake-256f", DOMAIN)]
    # The algorithm-independent limits still apply first: an oversized signed part is Invalid.
    huge = line.replace(b"; b=", b"; b=" + b"A" * core.MAX_SIGNED)
    assert statuses(CONTENT, sidecar=huge + b"\n") == ["Invalid"]


def test_pre_ml_dsa_records_are_rejected():
    def no_lookup(name):
        raise AssertionError("a rejected record must not be looked up")
    p, b = core.b64(bytes(range(32))), core.b64(bytes(64))
    old = f"v=1; a=ed25519-sha256; d={DOMAIN}; s=key1; p={p}; t={TIME}; bh={{}}; b={b}"
    sha256, sha512 = (core.b64(h(CONTENT).digest()) for h in (hashlib.sha256, hashlib.sha512))
    # The old format's SHA-256 `bh` does not match the version 1 grammar: Invalid.
    with pytest.raises(sdpp.FormatError):
        sdpp.parse_record(old.format(sha256))
    result = sdpp.verify(CONTENT, sidecar=(old.format(sha256) + "\n").encode(), lookup_txt=no_lookup,
                         fetch_https_key=no_https)
    assert [r.status for r in result.records] == ["Invalid"] and result.key_lookups == 0
    # With a SHA-512 `bh` the line is grammatical and only names an algorithm this library does not implement.
    with pytest.raises(sdpp.Unsupported):
        sdpp.parse_record(old.format(sha512))
    result = sdpp.verify(CONTENT, sidecar=(old.format(sha512) + "\n").encode(), lookup_txt=no_lookup,
                         fetch_https_key=no_https)
    assert [r.status for r in result.records] == ["Unable to verify"] and result.key_lookups == 0


def test_a_cryptography_build_without_ml_dsa_is_unable_to_verify(monkeypatch):
    # Source builds of cryptography against OpenSSL < 3.5 import the mldsa module but cannot run it.
    from cryptography.hazmat.backends.openssl.backend import backend
    line, key_file = detached(), sdpp.export_private_key(KEY65, DOMAIN, "key2")
    monkeypatch.setattr(backend, "mldsa_supported", lambda: False)
    looked_up = []
    result = sdpp.verify(CONTENT, sidecar=line, lookup_txt=looked_up.append, fetch_https_key=no_https)
    assert [(r.status, r.algorithm, r.domain) for r in result.records] == [("Unable to verify", "mldsa87", DOMAIN)]
    assert "cryptography build cannot use ML-DSA-87" in result.records[0].reason
    assert looked_up == [] and result.key_lookups == 0
    [offline] = sdpp.verify_offline(CONTENT, sidecar=line)
    assert not offline.valid and "cryptography build" in offline.reason
    assert statuses(b"other content", sidecar=line) == ["Invalid"]
    for action in (sdpp.generate_key, lambda: sdpp.load_key_file(key_file)):
        with pytest.raises(sdpp.Unsupported, match="ML-DSA"):
            action()


def test_sidecar_framing():
    one = detached()
    for sidecar in (b"", one[:-1], one.replace(b"\n", b"\r\n"), one + b"\n", b"\n" + one, one * 17,
                    one[:-1] + b"\x7f\n"):
        assert statuses(CONTENT, sidecar=sidecar) == ["Invalid"]
    assert statuses(CONTENT, sidecar=one * 16) == ["Verified (DNSSEC)"] * 16
    assert statuses(CONTENT) == ["Unsigned"]
    with pytest.raises(sdpp.FormatError):
        sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=TIME, existing_sidecar=one * 16)
    assert sdpp.parse_sidecar(one * 2) == [one[:-1].decode()] * 2
    # The per-file limit is 1 MiB of SDPP data: seven maximal lines fit, eight do not.
    padded = one[:-1] + b"; tst=" + b"A" * (core.MAX_LINE - len(one) - 5) + b"\n"
    assert len(padded) == core.MAX_LINE + 1
    assert statuses(CONTENT, sidecar=padded * 7) == ["Verified (DNSSEC)"] * 7
    assert statuses(CONTENT, sidecar=padded * 8) == ["Invalid"]
    assert statuses(CONTENT, sidecar=padded[:-1] + b"A\n") == ["Invalid"]


def test_records_are_checked_independently_and_lookups_are_deduplicated():
    good = detached()
    stale = detached(content=b"other")
    sidecar = good + b"bad\n" + stale + detached(key=KEY65, selector="key2") + good
    result = report(sidecar)
    assert [r.status for r in result.records] == ["Verified (DNSSEC)", "Invalid", "Invalid", "Verified (DNSSEC)",
                                                 "Verified (DNSSEC)"]
    assert result.records[3].algorithm == "mldsa65" and result.records[0].algorithm == "mldsa87"
    assert result.key_lookups == 2 and result.https_lookups == 0
    assert sdpp.is_verified(report(good + good))
    assert not sdpp.is_verified(result)
    assert not sdpp.is_verified(sdpp.Report("detached", [], 0, 0))


def test_lookup_limit_counts_distinct_owner_names():
    sidecar = b"".join(detached(selector=f"s{n}") for n in range(16))
    names = []

    def lookup(name):
        names.append(name)
        return sdpp.Answer((TXT["key1._sdpp.example.org"],), "secure")
    result = report(sidecar, lookup=lookup)
    assert result.key_lookups == 16 == len(set(names))
    assert statuses(CONTENT, sidecar=sidecar, lookup=lookup) == ["Verified (DNSSEC)"] * 16


def test_local_algorithm_policy():
    sidecar = detached() + detached(key=KEY65, selector="key2")
    result = report(sidecar, algorithms=["mldsa87"])
    assert [r.status for r in result.records] == ["Verified (DNSSEC)", "Unable to verify"]
    assert "policy" in result.records[1].reason and result.key_lookups == 1
    assert [r.status for r in report(sidecar, algorithms="mldsa65").records] == ["Unable to verify",
                                                                                 "Verified (DNSSEC)"]
    with pytest.raises(ValueError):
        report(sidecar, algorithms=["ed25519"])


def test_key_record_candidates_and_https_confirmation():
    sidecar = detached()
    line = TXT["key1._sdpp.example.org"]

    def answer(txt, state="insecure"):
        return lambda name: sdpp.Answer(tuple(txt), state)

    def run(txt, body, state="insecure"):
        result = sdpp.verify(CONTENT, sidecar=sidecar, witnesses=(),
                             lookup_provider=lambda name, provider: answer(txt, state)(name),
                             fetch_https_key=lambda d, s: body)
        return result.records[0].status, result.https_lookups

    assert run([line], (line + "\n").encode()) == ("Verified (DNS + HTTPS)", 1)
    assert run([line], (line + "\r\n").encode()) == ("Verified (DNS + HTTPS)", 1)
    assert run([line], line.encode()) == ("Verified (DNS + HTTPS)", 1)
    for body in ((line + "\n\n").encode(), (line + " \n").encode(), b"\xef\xbb\xbf" + line.encode(),
                 (line + "\r").encode(), line.encode().replace(b"SDPP1", b"sdpp1")):
        assert run([line], body) == ("Unable to verify", 1)
    assert run(["v=spf1 -all", "v=SDPP1x", line], None, "secure") == ("Verified (DNSSEC)", 0)
    for txt in ([], [line, line], [line, "v=SDPP1"], ["v=SDPP1"], [line.replace("ph=", "ph= ")],
                [line.replace("a=mldsa87", "a=mldsa65")], [sdpp.dns_txt_record(KEY65)]):
        assert run(txt, None, "secure")[0] == "Unable to verify", txt
    assert run([line], None, "indeterminate") == ("Unable to verify", 0)
    single = sdpp.verify(CONTENT, sidecar=sidecar, lookup_txt=answer([line]), fetch_https_key=lambda d, s: line)
    assert (single.records[0].status, single.https_lookups) == ("Unable to verify", 0)


def test_classified_revocation_never_needs_https():
    sidecar = detached()
    revoke = sdpp.revocation_txt_record()

    def run(state, body):
        result = sdpp.verify(CONTENT, sidecar=sidecar, lookup_txt=lambda n: sdpp.Answer((revoke,), state),
                             fetch_https_key=lambda d, s: body)
        assert not result.https_lookups
        return result.records[0]

    assert run("secure", None).status == "Revoked"
    assert run("insecure", (revoke + "\n").encode()).status == "Revoked"
    for body in (None, (TXT["key1._sdpp.example.org"] + "\n").encode()):
        assert run("insecure", body).status == "Revoked"
    assert run("indeterminate", None).status == "Unable to verify"


def test_verify_offline():
    sidecar = detached() + detached(content=b"other") + detached().replace(b"a=mldsa87", b"a=future")
    results = sdpp.verify_offline(CONTENT, sidecar=sidecar)
    assert [(r.valid, r.algorithm) for r in results] == [(True, "mldsa87"), (False, "mldsa87"), (False, "future")]
    assert "digest" in results[1].reason
    assert sdpp.verify_offline(CONTENT) == []
    with pytest.raises(sdpp.FormatError):
        sdpp.verify_offline(CONTENT, sidecar=b"x")
