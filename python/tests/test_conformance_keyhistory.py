"""Conformance (API.md "Conformance", item 6): fixtures/sdpp-keyhistory-vectors-00.json, written by
python/tools/keyhistory_vectors.py. Each section's "sections" entry in the fixture defines what is checked."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

import sdpp
from sdpp import core, keys
from support import FIXTURES

VECTORS = json.loads((FIXTURES / "sdpp-keyhistory-vectors-00.json").read_text("utf-8"))
KEYS = {item["id"]: item for item in VECTORS["keys"]}
PRIVATE = {name: keys.key_from_seed(bytes.fromhex(item["seed_hex"]), item["algorithm"]) for name, item in KEYS.items()}
HISTORIES = {item["id"]: item for item in VECTORS["histories"]}
INVALID = {item["id"]: item for item in VECTORS["invalid"]}


def cases(items: list[dict], name: str = "case"):
    return pytest.mark.parametrize(name, items, ids=[item["id"] for item in items])


def lines_of(name: str | None) -> list[str]:
    if name is None:
        return []
    if name in HISTORIES:
        return HISTORIES[name]["lines"]
    case = INVALID[name]
    return lines_of(case["history"])[:case["count"]] + case["append"]


def domain_of(name: str) -> str:
    return (HISTORIES.get(name) or INVALID[name])["domain"]


def report_of(name: str) -> sdpp.HistoryReport:
    return sdpp.verify_history(lines_of(name), domain_of(name))


def public(name: str) -> bytes:
    return base64.b64decode(KEYS[name]["public_key_base64"])


def finding(f: sdpp.HistoryFinding) -> dict:
    if f.selector is not None:
        return {"selector": f.selector, "level": f.level, "code": f.code}
    return {"index": f.index, "level": f.level, "code": f.code}


def report_json(report: sdpp.HistoryReport) -> dict:
    return {
        "valid": report.valid,
        "entries": [{"event": e.event, "selector": e.selector, "algorithm": e.algorithm, "time": e.time,
                     "not_after": e.not_after, "root": e.root, "endorser": e.endorser,
                     "digest_base64": core.b64(e.digest), "log_message_hex": sdpp.history_log_message(e.line).hex()}
                    for e in report.entries],
        "keys": [{"selector": k.selector, "algorithm": k.algorithm,
                  "key_fingerprint_base64": core.b64(k.key_fingerprint), "root": k.root, "added": k.added,
                  "endorsed_by": k.endorsed_by, "anchor": k.anchor, "not_after": k.not_after, "revoked": k.revoked}
                 for k in report.keys.values()],
        "findings": [finding(f) for f in report.findings],
    }


def frame(lines: list[str]) -> bytes:
    return "".join(line + "\n" for line in lines).encode("ascii")


def verify_status(line: str, dns: list[dict], content_hex: str, tsa_roots=None) -> sdpp.Result:
    txt = {item["name"]: item["txt"] for item in dns}
    fetched = []

    def lookup(name: str) -> sdpp.Answer:
        return sdpp.Answer((txt[name],) if name in txt else (), "secure")

    def https(domain: str, selector: str) -> bytes:
        fetched.append(selector)
        raise sdpp.DiscoveryError("no HTTPS in these vectors")

    report = sdpp.verify(bytes.fromhex(content_hex), sidecar=(line + "\n").encode("ascii"), lookup_txt=lookup,
                         fetch_https_key=https, tsa_roots=tsa_roots)
    assert fetched == [] and len(report.records) == 1
    return report.records[0]


@cases(VECTORS["keys"], "item")
def test_keys(item):
    key = PRIVATE[item["id"]]
    loaded = sdpp.load_private_key(item["private_key_pem"])
    assert sdpp.public_key(key) == sdpp.public_key(loaded) == public(item["id"])
    assert sdpp.key_algorithm(key) == item["algorithm"]
    assert sdpp.export_private_key(key) == item["private_key_pem"]
    assert sdpp.key_fingerprint(public(item["id"])) == item["key_fingerprint_base64"]
    assert sdpp.dns_txt_record(public(item["id"])) == item["dns_txt"]


@cases(VECTORS["histories"])
def test_history(case):
    expect = dict(case["expect"])
    pointer = expect.pop("pointer")
    assert report_json(sdpp.verify_history(case["lines"], case["domain"])) == expect
    assert report_json(sdpp.read_history(frame(case["lines"]), case["domain"])) == expect
    assert sdpp.history_pointer(case["lines"]) == pointer
    assert sdpp.split_history(frame(case["lines"])) == case["lines"]


@cases(VECTORS["invalid"])
def test_invalid_history(case):
    lines = lines_of(case["id"])
    report = sdpp.verify_history(lines, case["domain"])
    expect = case["expect"]
    assert report.valid is False and (report.error.index, report.error.code) == (expect["index"], expect["code"])
    assert len(report.entries) == expect["entries"]
    assert [finding(f) for f in report.findings] == expect["findings"]
    assert sdpp.history_key_summary(report, "key1", public("key1")) == case["expect_summary"]
    if lines:
        assert report_json(sdpp.read_history(frame(lines), case["domain"])) == report_json(report)


@cases(VECTORS["framing"])
def test_framing(case):
    if case["data_base64"] is not None:
        data = base64.b64decode(case["data_base64"])
    elif case["history"] is not None:
        data = frame(lines_of(case["history"]))
    else:
        recipe = case["generate"]
        data = (b"x" * recipe["line_length"] + b"\n") * recipe["lines"]
    if case["expect_lines"] is None:
        with pytest.raises(sdpp.HistoryError):
            sdpp.split_history(data)
    else:
        assert len(sdpp.split_history(data)) == case["expect_lines"]
    report = sdpp.read_history(data, VECTORS["domain"])
    assert [finding(f) for f in report.findings] == case["expect_findings"]
    assert sdpp.history_key_summary(report, "key1", public("key1")) == case["expect_summary"]


@pytest.mark.parametrize("case", VECTORS["summaries"],
                         ids=[f"{c['history']}-{c['selector']}-{c['key']}" for c in VECTORS["summaries"]])
def test_summary(case):
    assert sdpp.history_key_summary(report_of(case["history"]), case["selector"], public(case["key"])) == case["expect"]


@cases(VECTORS["dns"])
def test_dns_comparison(case):
    dns = {item["selector"]: item["txt"] for item in case["dns"]}
    found = sdpp.compare_history_dns(report_of(case["history"]), dns)
    assert [finding(f) for f in found] == case["expect"]


@cases(VECTORS["pointers"]["cases"])
def test_pointer(case):
    section = VECTORS["pointers"]
    record = sdpp.parse_record(case["record"])
    found = sdpp.check_history_pointer(report_of(case["history"]), record)
    assert [finding(f) for f in found] == case["expect"]
    assert record.time == section["record_time"]
    assert record.digest == hashlib.sha512(bytes.fromhex(section["content_hex"])).digest()
    assert verify_status(case["record"], section["dns"], section["content_hex"]).status == case["expect_status"]


def test_signing_with_a_pointer():
    lines = lines_of("rotation")
    line = sdpp.sign_detached(bytes.fromhex(VECTORS["pointers"]["content_hex"]), "example.org", "key3",
                              PRIVATE["key3"], history_pointer=sdpp.history_pointer(lines))
    assert line.endswith(f"; kh={HISTORIES['rotation']['expect']['pointer']}\n".encode("ascii"))
    with pytest.raises(ValueError):
        sdpp.sign_detached(b"x", "example.org", "key3", PRIVATE["key3"], history_pointer="AAAA")


@cases(VECTORS["divergence"])
def test_divergence(case):
    pinned = lines_of(case["pinned"]["history"])[:case["pinned"]["count"]]
    current = lines_of(case["current"]["history"])[:case["current"]["count"]]
    assert sdpp.history_divergence(pinned, current) == case["expect"]


def resolve(ref: str) -> str:
    history, index = ref.split(":")
    return lines_of(history)[int(index)]


@cases(VECTORS["forks"])
def test_forks(case):
    found = sdpp.find_history_forks([resolve(ref) for ref in case["lines"]])
    assert found == [[resolve(ref) for ref in group] for group in case["expect"]]


@cases(VECTORS["builders"])
def test_builder(case):
    lines = lines_of(case["history"])[:case["count"]]
    by = None if case["endorser"] is None else (case["endorser"], PRIVATE[case["endorser"]])
    domain = VECTORS["domain"]

    def run() -> str:
        if case["operation"] == "add":
            return sdpp.history_add(lines, domain, case["selector"], PRIVATE[case["key"]], time=case["time"],
                                    endorser=by, root=case["root"], not_after=case["not_after"])
        if case["operation"] == "retire":
            return sdpp.history_retire(lines, domain, case["selector"], case["not_after"], time=case["time"],
                                       endorser=by)
        return sdpp.history_revoke(lines, domain, case["selector"], time=case["time"], endorser=by)

    if case["expect_error"] is not None:
        with pytest.raises(sdpp.HistoryError) as error:
            run()
        assert error.value.code == case["expect_error"]
        return
    line, u = run(), case["expect_unsigned"]
    if case["operation"] == "add":
        assert line.startswith(u + "; pb=") and ("; ob=" in line) == (by is not None)
    elif by is not None:
        assert line.startswith(u + "; ob=")
    else:
        assert line == u
    assert sdpp.parse_history_entry(line).unsigned == u
    report = sdpp.verify_history([*lines, line], domain)
    assert report.valid and [finding(f) for f in report.findings] == case["expect_findings"]


def test_urls():
    urls = VECTORS["urls"]
    assert sdpp.history_url(urls["domain"]) == urls["history_url"]
    assert sdpp.history_submitter_url(urls["domain"]) == urls["submitter_url"]
    for proof in urls["proofs"]:
        assert sdpp.history_proof_url(urls["domain"], proof["index"]) == proof["url"]
    for index in urls["invalid_proof_indexes"]:
        with pytest.raises(ValueError):
            sdpp.history_proof_url(urls["domain"], index)


def test_signing_inputs():
    section = VECTORS["signing_inputs"]
    line = lines_of(section["history"])[section["index"]]
    entry = sdpp.parse_history_entry(line)
    assert entry.unsigned == section["unsigned"]
    signatures = {"pop": core.decode64(line.split("; pb=")[1].split("; ob=")[0]), "endorse": entry.endorsement}
    signers = {"pop": entry.selector, "endorse": entry.endorser}
    for item in section["inputs"]:
        data = bytes.fromhex(item["hex"])
        assert sdpp.history_signing_input(item["role"], section["unsigned"]) == data
        PRIVATE[signers[item["role"]]].public_key().verify(signatures[item["role"]], data)


def test_log_message_rejects():
    for value in [*VECTORS["log_message_rejects"], "x" * VECTORS["log_message_reject_length"]]:
        with pytest.raises(ValueError):
            sdpp.history_log_message(value)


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
