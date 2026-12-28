"""Generate deterministic evidence framing and retirement vectors from signed public test records."""

import base64
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

import sdpp  # noqa: E402
from sdpp import core  # noqa: E402

OUT = ROOT / "fixtures" / "sdpp-evidence-vectors-00.json"
VECTORS = json.loads((ROOT / "fixtures" / "sdpp-test-vectors-00.json").read_text("utf-8"))
BASE = next(v for v in VECTORS["vectors"] if v["id"] == "mldsa65-detached-source")
CONTENT = bytes.fromhex(BASE["content_hex"])
MAX_TIME = core.MAX_TIME
VERIFIED, INVALID, UNABLE = sdpp.VERIFIED_DNSSEC, sdpp.INVALID, sdpp.UNABLE_TO_VERIFY


def status(line: str, dns: dict[str, str], content: bytes = CONTENT, tsa_roots=None) -> sdpp.Result:
    """Verify one detached record with `dns` as DNSSEC-secure key records; HTTPS is never consulted."""
    fetched = []

    def lookup(name: str) -> sdpp.Answer:
        return sdpp.Answer((dns[name],) if name in dns else (), "secure")

    def https(domain: str, selector: str, ph: str) -> bytes:
        fetched.append((domain, selector, ph))
        raise sdpp.DiscoveryError("no HTTPS in these vectors")

    report = sdpp.verify(content, sidecar=(line + "\n").encode("ascii"), lookup_txt=lookup, fetch_https_key=https,
                         tsa_roots=tsa_roots)
    assert not fetched and len(report.records) == 1
    return report.records[0]


def evidence_tail_section() -> dict:
    base = BASE["record"]
    dns = {BASE["dns_owner"]: BASE["dns_txt"]}
    parse = [
        ("none", "No evidence.", "", []),
        ("wit", "A Perma.cc pointer.", "; wit=perma:AB12-CD34", [("wit", "perma:AB12-CD34")]),
        ("wit-unknown", "A future witness.", "; wit=other:v1_2", [("wit", "other:v1_2")]),
        ("wit-four", "Four witness pointers.", "; wit=ia:20261121120000" * 4, [("wit", "ia:20261121120000")] * 4),
        ("extension", "An unknown extension.", "; ext=abc", [("ext", "abc")]),
        ("extension-then-wit", "An extension before a witness.", "; ext=abc; wit=ia:20261121120000",
         [("ext", "abc"), ("wit", "ia:20261121120000")]),
        ("wit-first", "A witness before an extension.", "; wit=ia:20261121120000; ext=abc",
         [("wit", "ia:20261121120000"), ("ext", "abc")]),
        ("eight-fields", "The maximum of eight fields.", "".join(f"; f{i}={i}" for i in range(1, 9)),
         [(f"f{i}", str(i)) for i in range(1, 9)]),
        ("repeated-extension", "Repeated unknown names.", "; ext=A; ext=B", [("ext", "A"), ("ext", "B")]),
        ("name-16", "A 16-character name.", "; abcdefghijklmnop=1", [("abcdefghijklmnop", "1")]),
        ("name-hyphen-digit", "A name with a hyphen and a digit.", "; k-1=1", [("k-1", "1")]),
        ("value-printable", "A value with punctuation.", "; zz=!~:<", [("zz", "!~:<")]),
    ]
    malformed = [
        ("nine-fields", "Nine fields.", "".join(f"; f{i}={i}" for i in range(1, 10))),
        ("name-17", "A 17-character name.", "; abcdefghijklmnopq=1"),
        ("name-leading-digit", "A name starting with a digit.", "; 1k=1"),
        ("name-uppercase", "An uppercase name.", "; Ext=1"),
        ("signed-name-t", "The signed name t.", "; t=1"),
        ("signed-name-bh", "The signed name bh.", "; bh=1"),
        ("signed-name-b", "The signed name b.", "; b=1"),
        ("empty-value", "An empty value.", "; ext="),
        ("value-semicolon", "A semicolon in a value.", "; zz=a;b"),
        ("value-space", "A space in a value.", "; zz=a b"),
        ("trailing-separator", "A separator after the last field.", "; ext=x; "),
        ("double-space", "Two spaces after the separator.", ";  ext=x"),
        ("five-tst", "Five tst fields.", "; tst=AAAA" * 5),
        ("two-dns", "Two dns fields.", "; dns=AAAA; dns=AAAA"),
        ("wit-five", "Five witness pointers.", "; wit=perma:AB12-CD34" * 5),
        ("wit-bad", "Malformed locator.", "; wit=perma:abc"),
    ]
    cases = []
    for cid, description, tail, evidence in parse:
        record = sdpp.parse_record(base + tail)
        assert list(record.evidence) == evidence, cid
        assert status(base + tail, dns).status == VERIFIED, cid
        cases.append({"id": cid, "description": description, "tail": tail, "expect": "parse",
                      "evidence": [list(pair) for pair in evidence], "expect_status": VERIFIED})
    for cid, description, tail in malformed:
        try:
            sdpp.parse_record(base + tail)
        except sdpp.FormatError:
            pass
        else:
            raise AssertionError(cid)
        assert status(base + tail, dns).status == INVALID, cid
        cases.append({"id": cid, "description": description, "tail": tail, "expect": "malformed", "evidence": None,
                      "expect_status": INVALID})
    return {"base_record": base, "content_hex": CONTENT.hex(),
            "dns": [{"name": name, "txt": value} for name, value in dns.items()], "cases": cases}


def key_record_cutoff_section() -> dict:
    reference = next(v for v in VECTORS["vectors"] if v["id"] == "mldsa87-detached")
    stamp = json.loads((ROOT / "fixtures" / "sdpp-timestamp-example-00.json").read_text("utf-8"))
    assert stamp["vector"] == reference["id"]
    roots, direct = stamp["tsa_root_pem"], stamp["direct_time"]
    signature = sdpp.parse_record(reference["record"]).signature
    token = base64.b64decode(stamp["direct_token_base64"])
    assert sdpp.verify_timestamp(token, signature, roots).time == direct
    content, line = bytes.fromhex(reference["content_hex"]), reference["dns_txt"]
    exceeds, before, malformed = ("trusted timestamp exceeds retirement cutoff",
                                  "trusted RFC 3161 timestamp before cutoff", "Malformed SDPP key record")
    cases = [
        ("no-na", "No cutoff.", line, True, True, VERIFIED, None),
        ("na-at-upper-bound", "na equals the token's upper bound (time + accuracy).", f"{line}; na={direct + 1}", True,
         True, VERIFIED, None),
        ("na-max", "The largest na.", f"{line}; na={MAX_TIME}", True, True, VERIFIED, None),
        ("na-below-upper-bound", "na is one second below the upper bound.", f"{line}; na={direct}", True, True,
         UNABLE, exceeds),
        ("na-zero", "na=0.", f"{line}; na=0", True, True, UNABLE, exceeds),
        ("na-without-roots", "Tokens present but no TSA roots configured.", f"{line}; na={direct + 1}", True, False,
         UNABLE, before),
        ("na-without-tokens", "The record has no timestamp.", f"{line}; na={direct + 1}", False, True, UNABLE, before),
        ("na-leading-zero", "na with a leading zero.", f"{line}; na=0{direct + 1}", True, True, UNABLE, malformed),
        ("na-range", "na after 9999-12-31T23:59:59Z.", f"{line}; na={MAX_TIME + 1}", True, True, UNABLE, malformed),
        ("na-on-revocation", "A revocation (empty ph) cannot carry na.", f"v=SDPP1; a=mldsa87; ph=; na={direct + 1}",
         True, True, UNABLE, malformed),
    ]
    out = []
    for cid, description, dns_txt, tokens, with_roots, expect, reason in cases:
        record = stamp["record_with_tokens"] if tokens else reference["record"]
        result = status(record, {reference["dns_owner"]: dns_txt}, content, roots if with_roots else None)
        assert result.status == expect and (reason is None or reason in result.reason), (cid, result)
        out.append({"id": cid, "description": description, "dns_txt": dns_txt, "tokens": tokens,
                    "tsa_roots": with_roots, "expect": expect, "expect_reason_contains": reason})
    return {"vector": reference["id"], "tsa_root_pem": roots, "content_hex": reference["content_hex"],
            "dns_owner": reference["dns_owner"], "trusted_time": direct, "accuracy_seconds": 1,
            "record_with_tokens": stamp["record_with_tokens"], "record_without_tokens": reference["record"],
            "cases": out}


if __name__ == "__main__":
    data = {
        "protocol": VECTORS["protocol"],
        "caveat": "TEST MATERIAL ONLY. Never publish these keys for a real domain.",
        "description": "Unsigned evidence framing and key record retirement. Generated by python/tools/evidence_vectors.py.",
        "evidence_tail": evidence_tail_section(),
        "key_record_cutoff": key_record_cutoff_section(),
    }
    OUT.write_bytes((json.dumps(data, indent=2) + "\n").encode("ascii"))
