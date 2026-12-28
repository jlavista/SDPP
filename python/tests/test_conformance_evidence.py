"""Unsigned evidence framing and retirement cutoffs (API.md, Conformance)."""

import json

import pytest

import sdpp
from support import DOMAIN, FIXTURES, KEY87, TIME, statuses

CONTENT = b"Hello, SDPP!\n"
VECTORS = json.loads((FIXTURES / "sdpp-evidence-vectors-00.json").read_text("utf-8"))


def cases(items: list[dict], name: str = "case"):
    return pytest.mark.parametrize(name, items, ids=[item["id"] for item in items])


def verify_status(line: str, dns: list[dict], content_hex: str, tsa_roots=None) -> sdpp.Result:
    txt = {item["name"]: item["txt"] for item in dns}
    fetched = []

    def lookup(name: str) -> sdpp.Answer:
        return sdpp.Answer((txt[name],) if name in txt else (), "secure")

    def https(domain: str, selector: str, ph: str) -> bytes:
        fetched.append((domain, selector, ph))
        raise sdpp.DiscoveryError("no HTTPS in these vectors")

    report = sdpp.verify(bytes.fromhex(content_hex), sidecar=(line + "\n").encode("ascii"), lookup_txt=lookup,
                         fetch_https_key=https, tsa_roots=tsa_roots)
    assert fetched == [] and len(report.records) == 1
    return report.records[0]


@cases(VECTORS["evidence_tail"]["cases"])
def test_evidence_tail(case):
    section = VECTORS["evidence_tail"]
    line = section["base_record"] + case["tail"]
    if case["expect"] == "parse":
        assert [list(pair) for pair in sdpp.parse_record(line).evidence] == case["evidence"]
    else:
        with pytest.raises(sdpp.FormatError):
            sdpp.parse_record(line)
    assert verify_status(line, section["dns"], section["content_hex"]).status == case["expect_status"]


@cases(VECTORS["key_record_cutoff"]["cases"])
def test_key_record_cutoff(case):
    section = VECTORS["key_record_cutoff"]
    record = section["record_with_tokens"] if case["tokens"] else section["record_without_tokens"]
    dns = [{"name": section["dns_owner"], "txt": case["dns_txt"]}]
    result = verify_status(record, dns, section["content_hex"], section["tsa_root_pem"] if case["tsa_roots"] else None)
    assert result.status == case["expect"]
    if case["expect_reason_contains"]:
        assert case["expect_reason_contains"] in result.reason


def test_record_evidence_tail_is_extensible():
    line = sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=TIME)[:-1].decode()
    record = sdpp.parse_record(line + "; ext=x; future-field=1; tst=AA==")
    assert record.evidence == (("ext", "x"), ("future-field", "1"), ("tst", "AA=="))
    assert record.timestamp_tokens == ("AA==",)
    assert statuses(CONTENT, sidecar=(line + "; future-field=1\n").encode()) == ["Verified (DNSSEC)"]
    assert len(sdpp.parse_record(line + "; x=1" * 8).evidence) == 8
    for bad in ("; x=1" * 9, "; s=key2", "; b=AA==", "; dns=a; dns=b", "; X=1", "; x=", "; abcdefghijklmnopq=1",
                "; 1x=1", ";x=1", "; x=1;", "; x=1 ", "; x=a;b"):
        with pytest.raises(sdpp.FormatError):
            sdpp.parse_record(line + bad)
        assert statuses(CONTENT, sidecar=(line + bad + "\n").encode()) == ["Invalid"], bad
