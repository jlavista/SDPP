"""Write fixtures/sdpp-keyhistory-vectors-00.json: conformance vectors for the optional key history
(draft-lavista-sdpp-00, "Optional Key History"; libraries/API.md, "Conformance").

    python python/tools/keyhistory_vectors.py

ML-DSA signing is hedged, so every run writes new signatures (and so new entry digests and pointers); the
expectations never change. Every expectation is written by hand below and asserted against the Python reference
before the file is written. TEST MATERIAL ONLY: every seed and private key in the output is public."""

from __future__ import annotations

import base64
import functools
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

import sdpp  # noqa: E402
from sdpp import core, keyhistory as kh, keys  # noqa: E402

OUT = ROOT / "fixtures" / "sdpp-keyhistory-vectors-00.json"
DOMAIN, OTHER = "example.org", "example.net"
T0, DAY = 1795284000, 86400  # 2026-11-21T18:00:00Z, the signing time of the other fixtures
RECORD_TIME = T0 + 3 * DAY
CONTENT = b"SDPP key history conformance content\n"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
MAX_TIME = core.MAX_TIME
VERIFIED, INVALID, UNABLE = sdpp.VERIFIED_DNSSEC, sdpp.INVALID, sdpp.UNABLE_TO_VERIFY

SEEDS = {
    "root": ("mldsa87", bytes([1]) * 32),
    "key1": ("mldsa87", bytes(range(32))),  # the mldsa87-detached key of sdpp-test-vectors-00.json
    "key2": ("mldsa65", bytes(range(32, 64))),  # the mldsa65-detached-source key of sdpp-test-vectors-00.json
    "key3": ("mldsa65", bytes([3]) * 32),
    "root2": ("mldsa65", bytes([4]) * 32),
    "key4": ("mldsa65", bytes([5]) * 32),
}
KEY = {name: keys.key_from_seed(seed, algorithm) for name, (algorithm, seed) in SEEDS.items()}
LINES: dict[str, list[str]] = {}
DOMAINS: dict[str, str] = {}

SECTIONS = {
    "keys": "Test keys by id; every history uses the key id as the selector unless a case says otherwise, and an "
            "endorser or builder key named by id is that key. Derive each key from seed_hex (the 32-octet FIPS 204 "
            "seed) or load private_key_pem, then check public_key_base64, key_fingerprint_base64 (Base64 SHA-512 "
            "of the public key, the ph value) and dns_txt (its key record without na).",
    "histories": "Valid histories; lines are the entries without LF. verify_history(lines, domain) and "
                 "read_history(the lines each followed by LF, domain) both give expect: valid; every accepted entry "
                 "(digest_base64 is Base64 SHA-512 of the line, the next entry's prev and a record's kh; "
                 "log_message_hex is SHA-256 of the line, what a transparency log records); the keys in order of "
                 "addition (added, revoked and anchor are entry indexes; not_after, revoked and endorsed_by are null "
                 "when absent); and every finding in order (index null when the finding concerns the whole history). "
                 "pointer is history_pointer(lines), the kh value for records signed now.",
    "invalid": "Histories that break a rule: lines are the first count lines of the history (or invalid case) named "
               "by history, none when history is null, followed by append. Checking stops at the first error: "
               "expect gives its index (null for the whole history) and code, the number of entries accepted before "
               "it and every finding. expect_summary is history_key_summary for selector key1 with key1's public "
               "key. Later sections also use these ids as history names.",
    "framing": "entries.txt framing, for read_history(data, domain) and split_history(data). data is data_base64; "
               "otherwise the lines of history, each followed by LF; otherwise generate: lines copies of line_length "
               "'x' characters, each followed by LF. expect_lines is the number of entries split_history returns, "
               "or null when it rejects the data (read_history then reports a single malformed error with index "
               "null). expect_findings are the findings of read_history; expect_summary is history_key_summary for "
               "selector key1 with key1's public key.",
    "summaries": "history_key_summary(verify_history(history), selector, the public key of key) equals expect "
                 "exactly. Dates are UTC, YYYY-MM-DD.",
    "dns": "compare_history_dns(verify_history(history), dns): dns maps each selector to its single key record TXT "
           "string, or null when there is none. expect lists the warnings, sorted by selector; an invalid history "
           "gives none.",
    "pointers": "check_history_pointer(verify_history(history), parse_record(record)) equals expect. Each record is "
                "a detached record over content_hex signed at record_time, followed by unsigned evidence; it also "
                "verifies as expect_status with dns as DNSSEC-secure key records and no timestamps (kh never changes "
                "a verification result).",
    "divergence": "history_divergence(pinned, current), each the first count lines of a history: null when current "
                  "keeps every pinned entry (it may append), otherwise the first index rewritten or removed.",
    "forks": "find_history_forks(lines), lines being the entries named history:index, in order. expect lists the "
             "groups in order of first occurrence, each sorted by entry line in ASCII order, as references.",
    "builders": "history_add (operation add, adding the private key of key under selector), history_retire or "
                "history_revoke on the first count lines of history, at time, with root and not_after, endorsed by "
                "endorser (a key id, used as the endorsing selector) or unendorsed when null. On success the new "
                "line is expect_unsigned exactly when it carries neither pb nor ob (an unendorsed retire or revoke); "
                "otherwise it is expect_unsigned followed by '; pb=' (add) and/or '; ob=' (endorsed) and hedged "
                "signatures, and appending it gives a valid history with expect_findings. On failure the builder "
                "raises an error whose code is expect_error.",
    "urls": "history_url, history_submitter_url and history_proof_url(domain, index) for each proof; "
            "history_proof_url rejects every index in invalid_proof_indexes.",
    "signing_inputs": "KI(role) = 'SDPP1-KH' 0x00 role 0x00 U for the entry history:index, whose U is unsigned: its "
                      "pb verifies over the pop input with the added key, its ob over the endorse input with the "
                      "endorser's key.",
    "log_message_rejects": "history_log_message rejects each string, and a string of log_message_reject_length 'x' "
                           "characters (longer than 131072 octets). Accepted messages are in "
                           "histories[].expect.entries[].log_message_hex.",
    "evidence_tail": "The unsigned evidence fields after b: each record is base_record followed by tail. For expect "
                     "parse, parse_record accepts it and its evidence is the (name, value) pairs in wire order; for "
                     "malformed, parse_record rejects it. Verifying the record over content_hex with dns as "
                     "DNSSEC-secure key records gives expect_status.",
    "key_record_cutoff": "The key record retirement cutoff na. Verify record_with_tokens (tokens true) or "
                         "record_without_tokens over content_hex, with dns_txt as the DNSSEC-secure key record at "
                         "dns_owner and tsa_root_pem as the TSA roots when tsa_roots is true (none otherwise). A key "
                         "record with na verifies only with a trusted RFC 3161 timestamp whose upper bound (time plus "
                         "accuracy) is at most na; the direct token here gives trusted_time with accuracy_seconds. "
                         "The status is expect and the reason contains expect_reason_contains.",
}


# --- Helpers -------------------------------------------------------------------------------------------------------

def public(name: str) -> bytes:
    return sdpp.public_key(KEY[name])


def ph(name: str) -> str:
    return sdpp.key_fingerprint(public(name))


def algorithm(name: str) -> str:
    return SEEDS[name][0]


def txt(name: str, na: int | None = None) -> str:
    return sdpp.dns_txt_record(public(name), na)


def digest(line: str) -> str:
    return core.b64(hashlib.sha512(line.encode("ascii")).digest())


def frame(lines: list[str]) -> bytes:
    return "".join(line + "\n" for line in lines).encode("ascii")


def noncanonical(value: str) -> str:
    """The same 64 octets with a nonzero padding bit: Base64 that does not round-trip."""
    return value[:85] + ALPHABET[ALPHABET.index(value[85]) | 1] + "=="


def add_fields(selector: str, key: str, t: int, domain: str = DOMAIN, prev: str | None = None, es: str | None = None,
               root: bool = False, na: int | None = None) -> list[str]:
    fields = ["v=SDPPKH1", "e=add", f"d={domain}", f"s={selector}", f"a={algorithm(key)}", f"ph={ph(key)}", f"t={t}"]
    fields += [f"na={na}"] if na is not None else []
    fields += ["r=root"] if root else []
    fields += [f"prev={prev}"] if prev is not None else []
    fields += [f"es={es}"] if es is not None else []
    return fields + [f"p={core.b64(public(key))}"]


def change_fields(event: str, selector: str, key: str, t: int, prev: str | None, domain: str = DOMAIN,
                  es: str | None = None, na: int | None = None) -> list[str]:
    fields = ["v=SDPPKH1", f"e={event}", f"d={domain}", f"s={selector}", f"a={algorithm(key)}", f"ph={ph(key)}",
              f"t={t}"]
    fields += [f"na={na}"] if na is not None else []
    fields += [f"prev={prev}"] if prev is not None else []
    return fields + ([f"es={es}"] if es is not None else [])


def tag(field: str) -> str:
    return field.split("=", 1)[0]


def with_field(fields: list[str], name: str, value: object) -> list[str]:
    """The fields with `name` set to `value`, or removed when `value` is None."""
    assert name in [tag(f) for f in fields], name
    return [f if tag(f) != name else f"{name}={value}" for f in fields if tag(f) != name or value is not None]


def insert_after(fields: list[str], name: str, field: str) -> list[str]:
    i = [tag(f) for f in fields].index(name) + 1
    return fields[:i] + [field] + fields[i:]


def swap(fields: list[str], a: str, b: str) -> list[str]:
    tags = [tag(f) for f in fields]
    i, j = tags.index(a), tags.index(b)
    out = list(fields)
    out[i], out[j] = out[j], out[i]
    return out


def unsigned(fields: list[str]) -> str:
    return "; ".join(fields)


def ki(role: str, u: str) -> bytes:
    return kh.history_signing_input(role, u)


def sign_entry(fields: list[str], pop: str | None = None, endorse: str | None = None, *,
               pop_input: bytes | None = None, endorse_input: bytes | None = None) -> str:
    """An entry from raw fields, signed (pb by `pop`, ob by `endorse`) but never checked."""
    u = unsigned(fields)
    line = u
    if pop is not None:
        line += "; pb=" + core.b64(KEY[pop].sign(ki("pop", u) if pop_input is None else pop_input))
    if endorse is not None:
        line += "; ob=" + core.b64(KEY[endorse].sign(ki("endorse", u) if endorse_input is None else endorse_input))
    return line


def endorser(name: str | None):
    return None if name is None else (name, KEY[name])


def build(domain: str, steps: list[tuple], lines: list[str] | None = None) -> list[str]:
    """A history from the reference builders; each entry's U is checked against hand-assembled fields."""
    lines = list(lines or [])
    for event, selector, name, t, *rest in steps:
        opts = rest[0] if rest else {}
        es, root, na = opts.get("es"), opts.get("root", False), opts.get("na")
        prev = digest(lines[-1]) if lines else None
        if event == "add":
            line = sdpp.history_add(lines, domain, selector, KEY[name], time=t, endorser=endorser(es), root=root,
                                    not_after=na)
            fields = add_fields(selector, name, t, domain, prev, es, root, na)
        elif event == "retire":
            line = sdpp.history_retire(lines, domain, selector, na, time=t, endorser=endorser(es))
            fields = change_fields("retire", selector, name, t, prev, domain, es, na)
        else:
            line = sdpp.history_revoke(lines, domain, selector, time=t, endorser=endorser(es))
            fields = change_fields("revoke", selector, name, t, prev, domain, es)
        assert sdpp.parse_history_entry(line).unsigned == unsigned(fields), (domain, event, selector)
        lines.append(line)
    return lines


def finding(f: kh.HistoryFinding) -> dict:
    if f.selector is not None:
        return {"selector": f.selector, "level": f.level, "code": f.code}
    return {"index": f.index, "level": f.level, "code": f.code}


def findings(items: list[tuple]) -> list[dict]:
    """Hand-written findings: (index, level, code)."""
    return [{"index": i, "level": level, "code": code} for i, level, code in items]


def report_json(report: kh.HistoryReport) -> dict:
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


def summary(report: kh.HistoryReport, selector: str = "key1", key: str = "key1") -> str:
    return sdpp.history_key_summary(report, selector, public(key))


def status(line: str, dns: dict[str, str], content: bytes = CONTENT, tsa_roots=None) -> sdpp.Result:
    """Verify one detached record with `dns` as DNSSEC-secure key records; HTTPS is never consulted."""
    fetched = []

    def lookup(name: str) -> sdpp.Answer:
        return sdpp.Answer((dns[name],) if name in dns else (), "secure")

    def https(domain: str, selector: str) -> bytes:
        fetched.append((domain, selector))
        raise sdpp.DiscoveryError("no HTTPS in these vectors")

    report = sdpp.verify(content, sidecar=(line + "\n").encode("ascii"), lookup_txt=lookup, fetch_https_key=https,
                         tsa_roots=tsa_roots)
    assert not fetched and len(report.records) == 1
    return report.records[0]


@functools.cache
def signed_record(domain: str, selector: str) -> str:
    return sdpp.sign_detached(CONTENT, domain, selector, KEY[selector], time=RECORD_TIME).decode("ascii").rstrip("\n")


def resolve(ref: str) -> str:
    history, index = ref.split(":")
    return LINES[history][int(index)]


# --- Sections ------------------------------------------------------------------------------------------------------

def keys_section() -> list[dict]:
    out = []
    for name, (alg, seed) in SEEDS.items():
        pem = sdpp.export_private_key(KEY[name])
        assert sdpp.public_key(sdpp.load_private_key(pem)) == public(name)
        out.append({"id": name, "algorithm": alg, "seed_hex": seed.hex(), "private_key_pem": pem,
                    "public_key_base64": core.b64(public(name)), "key_fingerprint_base64": ph(name),
                    "dns_txt": txt(name)})
    return out


GENESIS = (0, "note", "genesis")
HISTORIES = [
    ("rotation", DOMAIN,
     "A root key endorses key1 and key2; key1 retires itself, then the root revokes it; key2 gets a cutoff; a second "
     "root key is added, revokes the first and endorses key3.",
     [("add", "root", "root", T0, {"root": True}),
      ("add", "key1", "key1", T0 + 60, {"es": "root"}),
      ("add", "key2", "key2", T0 + 120, {"es": "root"}),
      ("retire", "key1", "key1", T0 + 180, {"na": T0 + DAY, "es": "key1"}),
      ("revoke", "key1", "key1", T0 + DAY + 60, {"es": "root"}),
      ("retire", "key2", "key2", T0 + DAY + 120, {"na": T0 + 30 * DAY, "es": "root"}),
      ("add", "root2", "root2", T0 + 2 * DAY, {"root": True, "es": "root"}),
      ("revoke", "root", "root", T0 + 2 * DAY + 60, {"es": "root2"}),
      ("add", "key3", "key3", T0 + 2 * DAY + 120, {"es": "root2"})],
     [("root", 0, None, 0, None, 7, True), ("key1", 1, "root", 0, T0 + DAY, 4, False),
      ("key2", 2, "root", 0, T0 + 30 * DAY, None, False), ("root2", 6, "root", 0, None, None, True),
      ("key3", 8, "root2", 0, None, None, False)],
     [GENESIS]),
    ("no-root", DOMAIN,
     "Without a root key any active key endorses: key1 endorses key2 (added with a cutoff at the same time), key2 "
     "endorses the revocation of key1.",
     [("add", "key1", "key1", T0),
      ("add", "key2", "key2", T0, {"es": "key1", "na": T0 + 365 * DAY}),
      ("revoke", "key1", "key1", T0 + 60, {"es": "key2"})],
     [("key1", 0, None, 0, None, 2, False), ("key2", 1, "key1", 0, T0 + 365 * DAY, None, False)],
     [GENESIS]),
    ("unendorsed", DOMAIN,
     "Valid but with two unendorsed changes: root2 is added without endorsement (key2, which it endorses, traces "
     "back to that entry) and key1 is revoked without endorsement.",
     [("add", "root", "root", T0, {"root": True}),
      ("add", "key1", "key1", T0 + 60, {"es": "root"}),
      ("add", "root2", "root2", T0 + 120, {"root": True}),
      ("add", "key2", "key2", T0 + 180, {"es": "root2"}),
      ("revoke", "key1", "key1", T0 + 240)],
     [("root", 0, None, 0, None, None, True), ("key1", 1, "root", 0, None, 4, False),
      ("root2", 2, None, 2, None, None, True), ("key2", 3, "root2", 2, None, None, False)],
     [GENESIS, (2, "warning", "unendorsed"), (4, "warning", "unendorsed")]),
    ("single", DOMAIN, "One entry: key1, trusted on first use.",
     [("add", "key1", "key1", T0)],
     [("key1", 0, None, 0, None, None, False)],
     [GENESIS]),
    ("rewritten", DOMAIN,
     "The first four entries of rotation, then a different revocation of key1: a rewrite of rotation from entry #4.",
     "rotation:4",
     [("root", 0, None, 0, None, None, True), ("key1", 1, "root", 0, T0 + DAY, 4, False),
      ("key2", 2, "root", 0, None, None, False)],
     [GENESIS]),
    ("other-domain", OTHER, "One entry for example.net: key3.",
     [("add", "key3", "key3", T0)],
     [("key3", 0, None, 0, None, None, False)],
     [GENESIS]),
]


def histories_section() -> list[dict]:
    out = []
    for hid, domain, description, steps, expect_keys, expect_findings in HISTORIES:
        if hid == "rewritten":
            lines = build(domain, [("revoke", "key1", "key1", T0 + DAY + 3600, {"es": "root"})],
                          LINES["rotation"][:4])
        else:
            lines = build(domain, steps)
        LINES[hid], DOMAINS[hid] = lines, domain
        report = sdpp.verify_history(lines, domain)
        expect = report_json(report)
        assert report_json(sdpp.read_history(frame(lines), domain)) == expect, hid
        assert expect["valid"] and expect["findings"] == findings(expect_findings), hid
        got = [(k["selector"], k["added"], k["endorsed_by"], k["anchor"], k["not_after"], k["revoked"], k["root"])
               for k in expect["keys"]]
        assert got == expect_keys, (hid, got)
        for k in expect["keys"]:
            assert (k["algorithm"], k["key_fingerprint_base64"]) == (algorithm(k["selector"]), ph(k["selector"]))
        assert [e["digest_base64"] for e in expect["entries"]] == [digest(line) for line in lines]
        pointer = sdpp.history_pointer(lines)
        assert pointer == digest(lines[-1])
        out.append({"id": hid, "description": description, "domain": domain, "lines": lines,
                    "expect": expect | {"pointer": pointer}})
    return out


def invalid_section() -> list[dict]:
    r, nr, od = LINES["rotation"], LINES["no-root"], LINES["other-domain"]
    key2_add = add_fields("key2", "key2", T0 + 120, prev=digest(r[1]), es="root")
    u2 = unsigned(key2_add)
    revoke1 = change_fields("revoke", "key1", "key1", T0 + 120, digest(r[1]), es="root")
    retire1 = change_fields("retire", "key1", "key1", T0 + 120, digest(r[1]), es="root", na=T0 + DAY)

    def key2(fields: list[str], pop: str | None = "key2", endorse: str | None = "root", **kw) -> str:
        return sign_entry(fields, pop, endorse, **kw)

    cases = [
        ("empty", "No entries at all.", None, 0, [], None, "empty"),
        ("wrong-domain-first", "A history of example.net checked as example.org.", "other-domain", 1, [], 0,
         "wrong-domain"),
        ("wrong-domain-later", "Entry #2 is for example.net.", "rotation", 2,
         [key2(with_field(key2_add, "d", OTHER))], 2, "wrong-domain"),
        ("bad-genesis-prev", "The first entry has prev.", None, 0,
         [sign_entry(add_fields("root", "root", T0, prev=digest(od[0]), root=True), "root")], 0, "bad-genesis"),
        ("bad-genesis-endorsed", "The first entry has an endorsement.", None, 0,
         [sign_entry(add_fields("root", "root", T0, es="key1", root=True), "root", "key1")], 0, "bad-genesis"),
        ("bad-genesis-retire", "The first entry retires a key.", None, 0,
         [unsigned(change_fields("retire", "key1", "key1", T0, None, na=T0 + DAY))], 0, "bad-genesis"),
        ("broken-chain", "prev of entry #2 is the SHA-512 of entry #0.", "rotation", 2,
         [key2(with_field(key2_add, "prev", digest(r[0])))], 2, "broken-chain"),
        ("time-reversal", "t of entry #2 is one second before entry #1.", "rotation", 2,
         [key2(with_field(key2_add, "t", T0 + 59))], 2, "time-reversal"),
        ("bad-endorser-unknown", "Endorsed by key9, which the history never added.", "rotation", 2,
         [key2(with_field(key2_add, "es", "key9"), endorse="key4")], 2, "bad-endorser"),
        ("bad-endorser-revoked", "Endorsed by key1 after its revocation.", "rotation", 5,
         [sign_entry(add_fields("key4", "key4", T0 + DAY + 120, prev=digest(r[4]), es="key1"), "key4", "key1")], 5,
         "bad-endorser"),
        ("needs-root", "key1 endorses an addition while the root key is active.", "rotation", 3,
         [sign_entry(add_fields("key4", "key4", T0 + 180, prev=digest(r[2]), es="key1"), "key4", "key1")], 3,
         "needs-root"),
        ("needs-root-change", "key1 endorses the retirement of key2 while the root key is active.", "rotation", 3,
         [sign_entry(change_fields("retire", "key2", "key2", T0 + 180, digest(r[2]), es="key1", na=T0 + DAY),
                     None, "key1")], 3, "needs-root"),
        ("bad-endorsement", "ob is by key1, not the endorser root.", "rotation", 2,
         [key2(key2_add, endorse="key1")], 2, "bad-endorsement"),
        ("bad-endorsement-role", "ob signs KI(pop) instead of KI(endorse).", "rotation", 2,
         [key2(key2_add, endorse_input=ki("pop", u2))], 2, "bad-endorsement"),
        ("bad-endorsement-document-input", "ob signs the SDPP record signing input over U instead of KI(endorse).",
         "rotation", 2, [key2(key2_add, endorse_input=core.signing_input(u2, "detached"))], 2, "bad-endorsement"),
        ("reused-selector", "Adds key4's key under the selector key1, added before and revoked.", "rotation", 5,
         [sign_entry(add_fields("key1", "key4", T0 + DAY + 120, prev=digest(r[4]), es="root"), "key4", "root")], 5,
         "reused-selector"),
        ("not-active-unknown", "Retires key9, which the history never added.", "rotation", 2,
         [sign_entry(change_fields("retire", "key9", "key4", T0 + 120, digest(r[1]), es="root", na=T0 + DAY),
                     None, "root")], 2, "not-active"),
        ("not-active-revoked", "Revokes key1 a second time.", "rotation", 5,
         [sign_entry(change_fields("revoke", "key1", "key1", T0 + DAY + 120, digest(r[4]), es="root"), None,
                     "root")], 5, "not-active"),
        ("wrong-key", "Revokes key2 with the ph of key3.", "rotation", 3,
         [sign_entry(change_fields("revoke", "key2", "key3", T0 + 180, digest(r[2]), es="root"), None, "root")], 3,
         "wrong-key"),
        ("wrong-key-algorithm", "Revokes key1 (ML-DSA-87) naming a=mldsa65.", "rotation", 3,
         [sign_entry(with_field(change_fields("revoke", "key1", "key1", T0 + 180, digest(r[2]), es="root"), "a",
                                "mldsa65"), None, "root")], 3, "wrong-key"),
        ("already-retired", "Retires key1 a second time.", "rotation", 4,
         [sign_entry(change_fields("retire", "key1", "key1", T0 + 240, digest(r[3]), es="root", na=T0 + 2 * DAY),
                     None, "root")], 4, "already-retired"),
        ("already-retired-at-add", "Retires key2, which was added with na.", "no-root", 2,
         [sign_entry(change_fields("retire", "key2", "key2", T0 + 30, digest(nr[1]), es="key2", na=T0 + DAY),
                     None, "key2")], 2, "already-retired"),
        ("malformed-first-entry", "The first entry adds a key without pb.", None, 0,
         [unsigned(add_fields("root", "root", T0, root=True))], 0, "malformed"),
    ]
    malformed = [
        ("tag-order", "ph and t swapped.", key2(swap(key2_add, "ph", "t"))),
        ("version", "v=SDPPKH2.", key2(with_field(key2_add, "v", "SDPPKH2"))),
        ("event", "e=update.", key2(with_field(key2_add, "e", "update"))),
        ("domain-case", "d=Example.org (domains are lowercase).", key2(with_field(key2_add, "d", "Example.org"))),
        ("selector", "s=-key2 is not an LDH label.", key2(with_field(key2_add, "s", "-key2"))),
        ("time-leading-zero", "t with a leading zero.", key2(with_field(key2_add, "t", f"0{T0 + 120}"))),
        ("time-range", "t after 9999-12-31T23:59:59Z.", key2(with_field(key2_add, "t", MAX_TIME + 1))),
        ("algorithm", "a=mldsa44 is not an SDPP algorithm.", key2(with_field(key2_add, "a", "mldsa44"))),
        ("pb-signer", "pb is by key3, not the added key.", key2(key2_add, pop="key3")),
        ("pb-role", "pb signs KI(endorse) instead of KI(pop).", key2(key2_add, pop_input=ki("endorse", u2))),
        ("ph", "ph is the fingerprint of key3, not of p.", key2(with_field(key2_add, "ph", ph("key3")))),
        ("p-length", "a=mldsa87 with an ML-DSA-65 p.", key2(with_field(key2_add, "a", "mldsa87"))),
        ("self-endorsed", "key2 endorses its own addition.", key2(with_field(key2_add, "es", "key2"),
                                                                    endorse="key2")),
        ("no-pb", "An add without pb.", key2(key2_add, pop=None)),
        ("no-p", "An add without p.", key2(with_field(key2_add, "p", None))),
        ("es-without-ob", "es without ob.", key2(key2_add, endorse=None)),
        ("ob-without-es", "ob without es.", key2(with_field(key2_add, "es", None))),
        ("prev-noncanonical", "prev is noncanonical Base64 (a nonzero padding bit).",
         key2(with_field(key2_add, "prev", noncanonical(digest(r[1]))))),
        ("trailing-space", "A space after the last field.", key2(key2_add) + " "),
        ("unknown-tag", "An unknown field x=1 after t.", key2(insert_after(key2_add, "t", "x=1"))),
        ("duplicate-tag", "t appears twice.", key2(insert_after(key2_add, "t", f"t={T0 + 120}"))),
        ("empty-ph", "A revocation with an empty ph.", sign_entry(with_field(revoke1, "ph", ""), None, "root")),
        ("retire-without-na", "A retire entry without na.", sign_entry(with_field(retire1, "na", None), None,
                                                                         "root")),
        ("revoke-with-na", "A revoke entry with na.", sign_entry(insert_after(revoke1, "t", f"na={T0 + DAY}"), None,
                                                                   "root")),
        ("revoke-root", "A revoke entry with r=root.", sign_entry(insert_after(revoke1, "t", "r=root"), None,
                                                                    "root")),
        ("revoke-p", "A revoke entry with p.", sign_entry(revoke1 + [f"p={core.b64(public('key1'))}"], None, "root")),
        ("na-range", "na after 9999-12-31T23:59:59Z.", sign_entry(with_field(retire1, "na", MAX_TIME + 1), None,
                                                                    "root")),
    ]
    assert len(malformed) == 27
    cases += [(f"malformed-{mid}", description, "rotation", 2, [line], 2, "malformed")
              for mid, description, line in malformed]
    out = []
    for cid, description, base, count, append, index, code in cases:
        lines = (LINES[base][:count] if base else []) + append
        assert base is None or len(LINES[base]) >= count
        LINES[cid], DOMAINS[cid] = lines, DOMAIN
        report = sdpp.verify_history(lines, DOMAIN)
        error = report.error
        assert error is not None and (error.index, error.code) == (index, code), (cid, error)
        assert len(report.entries) == (index or 0) and report.findings[-1] is error, cid
        assert sdpp.compare_history_dns(report, {"key1": txt("key1")}) == []
        assert report_json(sdpp.read_history(frame(lines), DOMAIN)) == report_json(report) if lines else True
        expect_summary = f"Key history: INVALID{'' if index is None else f' at entry #{index}'} ({code})"
        assert summary(report) == expect_summary, cid
        out.append({"id": cid, "description": description, "domain": DOMAIN, "history": base, "count": count,
                    "append": append,
                    "expect": {"valid": False, "index": index, "code": code, "entries": len(report.entries),
                               "findings": [finding(f) for f in report.findings]},
                    "expect_summary": expect_summary})
    return out


def framing_section() -> list[dict]:
    rotation_key1 = ("Key history: key1 added 2026-11-21, endorsed by root; retired from 2026-11-22; revoked "
                     "2026-11-22; 9 entries")
    rejected = ([(None, "error", "malformed")], "Key history: INVALID (malformed)")
    first = ([(0, "error", "malformed")], "Key history: INVALID at entry #0 (malformed)")
    cases = [
        ("valid", "The rotation history.", {"history": "rotation"}, 9, ([GENESIS], rotation_key1)),
        ("empty", "An empty file has no entries.", {"data": b""}, 0,
         ([(None, "error", "empty")], "Key history: INVALID (empty)")),
        ("no-final-lf", "The last line lacks LF.", {"data": b"v=SDPPKH1"}, None, rejected),
        ("crlf", "CRLF line ending.", {"data": b"v=SDPPKH1\r\n"}, None, rejected),
        ("blank-line", "An empty line at the end.", {"data": b"v=SDPPKH1\n\n"}, None, rejected),
        ("leading-blank-line", "An empty first line.", {"data": b"\nv=SDPPKH1\n"}, None, rejected),
        ("only-lf", "A single LF.", {"data": b"\n"}, None, rejected),
        ("non-ascii", "A UTF-8 character.", {"data": "v=SDPPKH1 \u00e9\n".encode("utf-8")}, None, rejected),
        ("tab", "A tab.", {"data": b"v=SDPPKH1\t\n"}, None, rejected),
        ("nul", "A NUL octet.", {"data": b"v=SDPPKH1\x00\n"}, None, rejected),
        ("line-too-long", "A line of 131073 octets.", {"generate": (131073, 1)}, None, rejected),
        ("too-many-entries", "2049 lines.", {"generate": (1, 2049)}, None, rejected),
        ("too-large", "More than 16777216 octets.", {"generate": (131072, 129)}, None, rejected),
        ("not-an-entry", "Well framed, but the line is not an entry.", {"data": b"v=SDPPKH1\n"}, 1, first),
        ("line-at-limit", "One line of exactly 131072 octets: framed, not an entry.", {"generate": (131072, 1)}, 1,
         first),
        ("entries-at-limit", "Exactly 2048 lines: framed, not entries.", {"generate": (1, 2048)}, 2048, first),
    ]
    out = []
    for cid, description, source, expect_lines, (expect_findings, expect_summary) in cases:
        item: dict = {"id": cid, "description": description, "data_base64": None, "history": None, "generate": None}
        if "history" in source:
            item["history"], data = source["history"], frame(LINES[source["history"]])
        elif "data" in source:
            data = source["data"]
            item["data_base64"] = base64.b64encode(data).decode("ascii")
        else:
            length, count = source["generate"]
            item["generate"] = {"line_length": length, "lines": count}
            data = (b"x" * length + b"\n") * count
        try:
            lines = sdpp.split_history(data)
        except sdpp.HistoryError as exc:
            assert exc.code == "malformed"
            lines = None
        assert (None if lines is None else len(lines)) == expect_lines, cid
        report = sdpp.read_history(data, DOMAIN)
        assert [finding(f) for f in report.findings] == findings(expect_findings), cid
        assert summary(report) == expect_summary, cid
        out.append(item | {"expect_lines": expect_lines, "expect_findings": findings(expect_findings),
                           "expect_summary": expect_summary})
    return out


def summaries_section() -> list[dict]:
    root_warning = "WARNING: this is a root key, which must not sign content"
    cases = [
        ("rotation", "key1", "key1",
         "Key history: key1 added 2026-11-21, endorsed by root; retired from 2026-11-22; revoked 2026-11-22; 9 entries"),
        ("rotation", "key2", "key2", "Key history: key2 added 2026-11-21, endorsed by root; retired from 2026-12-21; "
                                     "9 entries"),
        ("rotation", "key3", "key3", "Key history: key3 added 2026-11-23, endorsed by root2; 9 entries"),
        ("rotation", "root", "root", f"Key history: root added 2026-11-21, first key, trusted on first use; "
                                     f"{root_warning}; revoked 2026-11-23; 9 entries"),
        ("rotation", "root2", "root2", f"Key history: root2 added 2026-11-23, endorsed by root; {root_warning}; "
                                       "9 entries"),
        ("rotation", "key4", "key4", "Key history: WARNING, key4 is not in the key history of example.org"),
        ("rotation", "key2", "key3", "Key history: WARNING, this is not the key the history records for key2"),
        ("no-root", "key1", "key1", "Key history: key1 added 2026-11-21, first key, trusted on first use; revoked "
                                    "2026-11-21; 3 entries"),
        ("no-root", "key2", "key2", "Key history: key2 added 2026-11-21, endorsed by key1; retired from 2027-11-21; "
                                    "3 entries"),
        ("unendorsed", "key1", "key1", "Key history: key1 added 2026-11-21, endorsed by root; revoked 2026-11-21 "
                                       "(WARNING: unendorsed); 5 entries, 2 unendorsed"),
        ("unendorsed", "root2", "root2", f"Key history: root2 added 2026-11-21, WARNING: unendorsed change; "
                                         f"{root_warning}; 5 entries, 2 unendorsed"),
        ("unendorsed", "key2", "key2", "Key history: key2 added 2026-11-21, endorsed by root2, but WARNING: that "
                                       "traces back to the unendorsed entry #2; 5 entries, 2 unendorsed"),
        ("single", "key1", "key1", "Key history: key1 added 2026-11-21, first key, trusted on first use; 1 entry"),
        ("other-domain", "key3", "key3", "Key history: key3 added 2026-11-21, first key, trusted on first use; "
                                         "1 entry"),
        ("broken-chain", "key1", "key1", "Key history: INVALID at entry #2 (broken-chain)"),
        ("empty", "key1", "key1", "Key history: INVALID (empty)"),
    ]
    out = []
    for history, selector, key, expect in cases:
        report = sdpp.verify_history(LINES[history], DOMAINS[history])
        assert summary(report, selector, key) == expect, (history, selector, key)
        out.append({"history": history, "selector": selector, "key": key, "expect": expect})
    return out


def dns_section() -> list[dict]:
    na2 = T0 + 30 * DAY
    ok = [("key2", txt("key2", na2)), ("key3", txt("key3"))]
    cases = [
        ("consistent", "Every active key published, key1 revoked in DNS.", "rotation",
         [("key1", sdpp.revocation_txt_record("mldsa87")), *ok], []),
        ("consistent-minimal", "Only the active non-root keys published.", "rotation", ok, []),
        ("missing-from-dns", "key3 absent from the map.", "rotation", ok[:1], [("key3", "missing-from-dns")]),
        ("missing-from-dns-null", "key3 has no key record.", "rotation", [ok[0], ("key3", None)],
         [("key3", "missing-from-dns")]),
        ("malformed-dns", "key3's record has a short ph.", "rotation", [ok[0], ("key3", "v=SDPP1; a=mldsa65; ph=AAAA")],
         [("key3", "malformed-dns")]),
        ("malformed-dns-text", "key3's record is not a key record.", "rotation", [ok[0], ("key3", "hello")],
         [("key3", "malformed-dns")]),
        ("malformed-dns-na", "key2's na has a leading zero.", "rotation", [("key2", f"{txt('key2')}; na=0{na2}"), ok[1]],
         [("key2", "malformed-dns")]),
        ("malformed-dns-na-range", "key2's na is after 9999.", "rotation",
         [("key2", f"{txt('key2')}; na={MAX_TIME + 1}"), ok[1]], [("key2", "malformed-dns")]),
        ("not-in-history", "DNS publishes key4, which the history lacks.", "rotation", [*ok, ("key4", txt("key4"))],
         [("key4", "not-in-history")]),
        ("revoked-unknown-selector", "Revoking an unknown selector in DNS is harmless.", "rotation",
         [*ok, ("key9", sdpp.revocation_txt_record("mldsa65"))], []),
        ("revocation-not-logged", "DNS revokes key3; the history does not.", "rotation",
         [ok[0], ("key3", sdpp.revocation_txt_record("mldsa65"))], [("key3", "revocation-not-logged")]),
        ("revoked-key-in-dns", "DNS still publishes the revoked key1.", "rotation", [("key1", txt("key1")), *ok],
         [("key1", "revoked-key-in-dns")]),
        ("revoked-root-in-dns", "DNS publishes the revoked root key.", "rotation", [("root", txt("root")), *ok],
         [("root", "revoked-key-in-dns")]),
        ("dns-key-changed", "DNS publishes key4's key as key3.", "rotation", [ok[0], ("key3", txt("key4"))],
         [("key3", "dns-key-changed")]),
        ("dns-algorithm-changed", "DNS names a=mldsa87 for key3.", "rotation",
         [ok[0], ("key3", txt("key3").replace("a=mldsa65", "a=mldsa87"))], [("key3", "dns-key-changed")]),
        ("root-key-in-dns", "DNS publishes the active root key root2.", "rotation", [*ok, ("root2", txt("root2"))],
         [("root2", "root-key-in-dns")]),
        ("na-missing", "key2's record lacks its cutoff.", "rotation", [("key2", txt("key2")), ok[1]],
         [("key2", "na-mismatch")]),
        ("na-extra", "key3's record has a cutoff the history lacks.", "rotation",
         [ok[0], ("key3", txt("key3", T0 + 60 * DAY))], [("key3", "na-mismatch")]),
        ("sorted", "Several warnings, sorted by selector.", "rotation",
         [("root2", txt("root2")), ("key4", txt("key4")), ("key2", txt("key2"))],
         [("key2", "na-mismatch"), ("key3", "missing-from-dns"), ("key4", "not-in-history"),
          ("root2", "root-key-in-dns")]),
        ("no-root-consistent", "The no-root history and its one active key.", "no-root",
         [("key2", txt("key2", T0 + 365 * DAY))], []),
        ("invalid-history", "An invalid history gives no warnings.", "broken-chain", [("key4", txt("key4"))], []),
    ]
    out = []
    for cid, description, history, dns, expect in cases:
        report = sdpp.verify_history(LINES[history], DOMAINS[history])
        got = [finding(f) for f in sdpp.compare_history_dns(report, dict(dns))]
        expected = [{"selector": s, "level": "warning", "code": code} for s, code in expect]
        assert got == expected, (cid, got)
        out.append({"id": cid, "description": description, "history": history,
                    "dns": [{"selector": s, "txt": value} for s, value in dns], "expect": expected})
    return out


def pointers_section() -> dict:
    r, rw = LINES["rotation"], LINES["rewritten"]
    dns = {sdpp.dns_name(DOMAIN, s): txt(s) for s in ("key1", "key2", "key3", "key4")}
    dns[sdpp.dns_name(OTHER, "key3")] = txt("key3")
    line = sdpp.sign_detached(CONTENT, DOMAIN, "key3", KEY["key3"], time=RECORD_TIME,
                              history_pointer=sdpp.history_pointer(r)).decode("ascii")
    assert line.endswith(f"; kh={digest(r[8])}\n")

    def found(j: int, *warnings: str) -> list[tuple]:
        return [(j, "note", "pointer-found"), *((j, "warning", w) for w in warnings)]

    cases = [
        ("newest", "kh is the newest entry.", "rotation", DOMAIN, "key3", f"; kh={digest(r[8])}", found(8)),
        ("before-added", "kh is entry #5; key3 was added at #8.", "rotation", DOMAIN, "key3", f"; kh={digest(r[5])}",
         found(5, "pointer-before-added")),
        ("at-added", "kh is the entry that added key2.", "rotation", DOMAIN, "key2", f"; kh={digest(r[2])}",
         found(2)),
        ("before-revoked", "kh is entry #3; key1 was revoked at #4.", "rotation", DOMAIN, "key1",
         f"; kh={digest(r[3])}", found(3)),
        ("at-revoked", "kh is the entry that revoked key1.", "rotation", DOMAIN, "key1", f"; kh={digest(r[4])}",
         found(4, "pointer-after-revoked")),
        ("after-revoked", "kh is entry #6, after key1's revocation.", "rotation", DOMAIN, "key1",
         f"; kh={digest(r[6])}", found(6, "pointer-after-revoked")),
        ("unknown-selector", "Signed by key4, which the history lacks.", "rotation", DOMAIN, "key4",
         f"; kh={digest(r[8])}", found(8)),
        ("not-found", "kh is an entry of a rewritten history.", "rotation", DOMAIN, "key3", f"; kh={digest(rw[4])}",
         [(None, "warning", "pointer-not-found")]),
        ("malformed-short", "kh is not 64 octets.", "rotation", DOMAIN, "key3", "; kh=AAAA",
         [(None, "warning", "pointer-malformed")]),
        ("malformed-noncanonical", "kh is noncanonical Base64.", "rotation", DOMAIN, "key3",
         f"; kh={noncanonical(digest(r[8]))}", [(None, "warning", "pointer-malformed")]),
        ("ambiguous", "Two kh fields.", "rotation", DOMAIN, "key3", f"; kh={digest(r[8])}; kh={digest(r[7])}",
         [(None, "warning", "pointer-ambiguous")]),
        ("after-other-evidence", "kh after an unknown evidence field.", "rotation", DOMAIN, "key3",
         f"; zz=1; kh={digest(r[8])}", found(8)),
        ("no-pointer", "No kh.", "rotation", DOMAIN, "key3", "", []),
        ("other-domain", "A record of example.net checked against example.org's history.", "rotation", OTHER, "key3",
         f"; kh={digest(r[8])}", []),
        ("invalid-history", "An invalid history gives no findings.", "broken-chain", DOMAIN, "key1",
         f"; kh={digest(r[1])}", []),
    ]
    out = []
    for cid, description, history, domain, selector, tail, expect in cases:
        record = signed_record(domain, selector) + tail
        report = sdpp.verify_history(LINES[history], DOMAINS[history])
        got = [finding(f) for f in sdpp.check_history_pointer(report, sdpp.parse_record(record))]
        assert got == findings(expect), (cid, got)
        assert status(record, dns).status == VERIFIED, cid
        out.append({"id": cid, "description": description, "history": history, "record": record,
                    "expect": findings(expect), "expect_status": VERIFIED})
    return {"content_hex": CONTENT.hex(), "record_time": RECORD_TIME,
            "dns": [{"name": name, "txt": value} for name, value in dns.items()], "cases": out}


def divergence_section() -> list[dict]:
    cases = [
        ("extends", "The current copy appends entries.", ("rotation", 5), ("rotation", 9), None),
        ("identical", "Nothing changed.", ("rotation", 9), ("rotation", 9), None),
        ("nothing-pinned", "Nothing seen before.", ("rotation", 0), ("rotation", 9), None),
        ("truncated", "Entries were removed.", ("rotation", 9), ("rotation", 5), 5),
        ("rewritten", "Entry #4 was rewritten.", ("rotation", 5), ("rewritten", 5), 4),
        ("rewrite-after-pin", "The rewrite starts after the pinned copy ends.", ("rotation", 4), ("rewritten", 5),
         None),
        ("replaced", "A different history.", ("rotation", 2), ("no-root", 3), 0),
    ]
    out = []
    for cid, description, (ph_, pc), (ch, cc), expect in cases:
        assert sdpp.history_divergence(LINES[ph_][:pc], LINES[ch][:cc]) == expect, cid
        out.append({"id": cid, "description": description, "pinned": {"history": ph_, "count": pc},
                    "current": {"history": ch, "count": cc}, "expect": expect})
    return out


def forks_section() -> list[dict]:
    rotation = [f"rotation:{i}" for i in range(9)]
    cases = [
        ("none", "One history.", rotation, []),
        ("rewrite", "rotation and its rewrite share entries #0-#3 and fork at #4.",
         rotation + [f"rewritten:{i}" for i in range(5)], [["rotation:4", "rewritten:4"]]),
        ("rival-first-entries", "Two first entries for one domain.", ["rotation:0", "no-root:0"],
         [["no-root:0", "rotation:0"]]),
        ("other-domain", "First entries of different domains.", ["rotation:0", "other-domain:0"], []),
        ("duplicates", "Repeated identical entries are no fork.", ["rotation:0", "rotation:0", "rotation:1",
                                                                   "rewritten:1"], []),
        ("any-order", "Entries in any order.", ["rewritten:4", "rotation:8", "rotation:4", "rotation:0"],
         [["rotation:4", "rewritten:4"]]),
    ]
    out = []
    for cid, description, refs, expect in cases:
        got = sdpp.find_history_forks([resolve(ref) for ref in refs])
        assert got == [[resolve(ref) for ref in group] for group in expect], cid
        out.append({"id": cid, "description": description, "lines": refs, "expect": expect})
    return out


def builders_section() -> list[dict]:
    t = T0 + 3 * DAY
    r8 = digest(LINES["rotation"][8])
    genesis = [GENESIS]
    unendorsed = [GENESIS, (9, "warning", "unendorsed")]
    # id, description, history, count, operation, selector, key, time, root, not_after, endorser, error, U, findings
    cases = [
        ("add-endorsed", "Add key4, endorsed by the active root key root2.", "rotation", 9, "add", "key4", "key4", t,
         False, None, "root2", None, add_fields("key4", "key4", t, prev=r8, es="root2"), genesis),
        ("add-unendorsed", "Add key4 without endorsement.", "rotation", 9, "add", "key4", "key4", t, False, None,
         None, None, add_fields("key4", "key4", t, prev=r8), unendorsed),
        ("add-with-na", "Add key4 with a retirement cutoff.", "rotation", 9, "add", "key4", "key4", t, False,
         T0 + 400 * DAY, "root2", None, add_fields("key4", "key4", t, prev=r8, es="root2", na=T0 + 400 * DAY),
         genesis),
        ("add-root", "Add key4's key as the root key root3.", "rotation", 9, "add", "root3", "key4", t, True, None,
         "root2", None, add_fields("root3", "key4", t, prev=r8, es="root2", root=True), genesis),
        ("start", "Start a history with a root key.", "rotation", 0, "add", "root", "root", T0, True, None, None,
         None, add_fields("root", "root", T0, root=True), genesis),
        ("retire-self", "key3 sets its own cutoff.", "rotation", 9, "retire", "key3", None, t, False, T0 + 60 * DAY,
         "key3", None, change_fields("retire", "key3", "key3", t, r8, es="key3", na=T0 + 60 * DAY), genesis),
        ("revoke-by-root", "root2 revokes key2.", "rotation", 9, "revoke", "key2", None, t, False, None, "root2",
         None, change_fields("revoke", "key2", "key2", t, r8, es="root2"), genesis),
        ("revoke-unendorsed", "key2 revoked without endorsement: the entry has no signature.", "rotation", 9,
         "revoke", "key2", None, t, False, None, None, None, change_fields("revoke", "key2", "key2", t, r8),
         unendorsed),
        ("error-reused-selector", "key3 was added before.", "rotation", 9, "add", "key3", "key4", t, False, None,
         "root2", "reused-selector", None, None),
        ("error-not-active", "key1 is revoked.", "rotation", 9, "retire", "key1", None, t, False, T0 + 60 * DAY,
         "root2", "not-active", None, None),
        ("error-not-active-unknown", "key9 was never added.", "rotation", 9, "revoke", "key9", None, t, False, None,
         "root2", "not-active", None, None),
        ("error-needs-root", "key3 endorses while root2 is active.", "rotation", 9, "add", "key4", "key4", t, False,
         None, "key3", "needs-root", None, None),
        ("error-bad-endorser", "The endorser root is revoked.", "rotation", 9, "add", "key4", "key4", t, False, None,
         "root", "bad-endorser", None, None),
        ("error-time-reversal", "t is before the newest entry.", "rotation", 9, "add", "key4", "key4", T0, False,
         None, "root2", "time-reversal", None, None),
        ("error-already-retired", "key2 already has a cutoff.", "rotation", 9, "retire", "key2", None, t, False,
         T0 + 60 * DAY, "root2", "already-retired", None, None),
        ("error-invalid-history", "The existing history is invalid.", "broken-chain", 3, "add", "key4", "key4", t,
         False, None, None, "broken-chain", None, None),
    ]
    out = []
    for (cid, description, history, count, operation, selector, key, when, root, not_after, by, error, fields,
         expect_findings) in cases:
        lines = LINES[history][:count]
        assert len(lines) == count
        try:
            if operation == "add":
                line = sdpp.history_add(lines, DOMAIN, selector, KEY[key], time=when, endorser=endorser(by), root=root,
                                        not_after=not_after)
            elif operation == "retire":
                line = sdpp.history_retire(lines, DOMAIN, selector, not_after, time=when, endorser=endorser(by))
            else:
                line = sdpp.history_revoke(lines, DOMAIN, selector, time=when, endorser=endorser(by))
        except sdpp.HistoryError as exc:
            assert exc.code == error, (cid, exc.code)
            line = None
        else:
            assert error is None, cid
        u = None if fields is None else unsigned(fields)
        if line is not None:
            if operation == "add":
                assert line.startswith(u + "; pb=") and ("; ob=" in line) == (by is not None), cid
            elif by is not None:
                assert line.startswith(u + "; ob="), cid
            else:
                assert line == u, cid
            report = sdpp.verify_history([*lines, line], DOMAIN)
            assert report.valid and [finding(f) for f in report.findings] == findings(expect_findings), cid
        out.append({"id": cid, "description": description, "history": history, "count": count,
                    "operation": operation, "selector": selector, "key": key, "time": when, "root": root,
                    "not_after": not_after, "endorser": by, "expect_error": error, "expect_unsigned": u,
                    "expect_findings": None if expect_findings is None else findings(expect_findings)})
    return out


def urls_section() -> dict:
    base = "https://example.org/.well-known/sdpp/history/"
    assert sdpp.history_url(DOMAIN) == base + "entries.txt"
    assert sdpp.history_submitter_url(DOMAIN) == base + "submitter.pub"
    proofs = [{"index": i, "url": sdpp.history_proof_url(DOMAIN, i)} for i in (0, 7, 2047)]
    assert [p["url"] for p in proofs] == [base + "0.proof", base + "7.proof", base + "2047.proof"]
    for index in (-1, 2048):
        try:
            sdpp.history_proof_url(DOMAIN, index)
        except ValueError:
            continue
        raise AssertionError(index)
    return {"domain": DOMAIN, "history_url": base + "entries.txt", "submitter_url": base + "submitter.pub",
            "proofs": proofs, "invalid_proof_indexes": [-1, 2048]}


def signing_inputs_section() -> dict:
    entry = sdpp.parse_history_entry(LINES["rotation"][2])
    pop, endorse = ki("pop", entry.unsigned), ki("endorse", entry.unsigned)
    assert pop == b"SDPP1-KH\0pop\0" + entry.unsigned.encode("ascii")
    assert endorse == b"SDPP1-KH\0endorse\0" + entry.unsigned.encode("ascii")
    pb = core.decode64(LINES["rotation"][2].split("; pb=")[1].split("; ob=")[0])
    KEY["key2"].public_key().verify(pb, pop)
    KEY["root"].public_key().verify(entry.endorsement, endorse)
    return {"history": "rotation", "index": 2, "unsigned": entry.unsigned,
            "inputs": [{"role": "pop", "hex": pop.hex()}, {"role": "endorse", "hex": endorse.hex()}]}


LOG_REJECTS = ["", "a\nb", "tab\there", "caf\u00e9"]
LOG_REJECT_LENGTH = core.MAX_LINE + 1


def check_log_rejects() -> None:
    for value in [*LOG_REJECTS, "x" * LOG_REJECT_LENGTH]:
        try:
            sdpp.history_log_message(value)
        except ValueError:
            continue
        raise AssertionError(value[:20])
    assert sdpp.history_log_message("x" * core.MAX_LINE) == hashlib.sha256(b"x" * core.MAX_LINE).digest()


def evidence_tail_section() -> dict:
    base = signed_record(DOMAIN, "key2")
    dns = {sdpp.dns_name(DOMAIN, "key2"): txt("key2")}
    k8 = digest(LINES["rotation"][8])
    parse = [
        ("none", "No evidence.", "", []),
        ("wit", "A Perma.cc pointer.", "; wit=perma:AB12-CD34", [("wit", "perma:AB12-CD34")]),
        ("wit-unknown", "A future witness.", "; wit=other:v1_2", [("wit", "other:v1_2")]),
        ("wit-four", "Four witness pointers.", "; wit=ia:20261121120000" * 4, [("wit", "ia:20261121120000")] * 4),
        ("kh", "A kh pointer.", f"; kh={k8}", [("kh", k8)]),
        ("kh-and-unknown", "kh, then an unknown field.", f"; kh={k8}; zz=1", [("kh", k8), ("zz", "1")]),
        ("unknown-first", "An unknown field, then kh.", f"; zz=1; kh={k8}", [("zz", "1"), ("kh", k8)]),
        ("eight-fields", "The maximum of eight fields.", "".join(f"; f{i}={i}" for i in range(1, 9)),
         [(f"f{i}", str(i)) for i in range(1, 9)]),
        ("two-kh", "Two kh fields parse (check_history_pointer ignores both).", "; kh=A; kh=B",
         [("kh", "A"), ("kh", "B")]),
        ("name-16", "A 16-character name.", "; abcdefghijklmnop=1", [("abcdefghijklmnop", "1")]),
        ("name-hyphen-digit", "A name with a hyphen and a digit.", "; k-1=1", [("k-1", "1")]),
        ("value-printable", "A value with punctuation.", "; zz=!~:<", [("zz", "!~:<")]),
    ]
    malformed = [
        ("nine-fields", "Nine fields.", "".join(f"; f{i}={i}" for i in range(1, 10))),
        ("name-17", "A 17-character name.", "; abcdefghijklmnopq=1"),
        ("name-leading-digit", "A name starting with a digit.", "; 1k=1"),
        ("name-uppercase", "An uppercase name.", "; Kh=1"),
        ("signed-name-t", "The signed name t.", "; t=1"),
        ("signed-name-bh", "The signed name bh.", "; bh=1"),
        ("signed-name-b", "The signed name b.", "; b=1"),
        ("empty-value", "An empty value.", "; kh="),
        ("value-semicolon", "A semicolon in a value.", "; zz=a;b"),
        ("value-space", "A space in a value.", "; zz=a b"),
        ("trailing-separator", "A separator after the last field.", "; kh=x; "),
        ("double-space", "Two spaces after the separator.", ";  kh=x"),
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
    vectors = json.loads((ROOT / "fixtures" / "sdpp-test-vectors-00.json").read_text("utf-8"))
    reference = next(v for v in vectors["vectors"] if v["id"] == "mldsa87-detached")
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


def main() -> None:
    data = {
        "protocol": "draft-lavista-sdpp-00",
        "description": "Conformance vectors for the optional key history (entries.txt, the chain rules, the verifier "
                       "summary, the DNS comparison, the kh pointer, forks, divergence and the builders) and for the "
                       "unsigned evidence tail and the key record retirement cutoff na. Generated by "
                       "python/tools/keyhistory_vectors.py. ML-DSA signing is hedged: regenerating changes every "
                       "signature, entry digest and pointer but no expectation, so compare built entries up to the "
                       "first '; pb=' or '; ob='.",
        "caveat": "TEST MATERIAL ONLY. The seeds and private keys in this file are public. Never publish these keys "
                  "or these histories for a real domain.",
        "domain": DOMAIN,
        "sections": SECTIONS,
        "keys": keys_section(),
        "histories": histories_section(),
    }
    data["invalid"] = invalid_section()
    data["framing"] = framing_section()
    data["summaries"] = summaries_section()
    data["dns"] = dns_section()
    data["pointers"] = pointers_section()
    data["divergence"] = divergence_section()
    data["forks"] = forks_section()
    data["builders"] = builders_section()
    data["urls"] = urls_section()
    data["signing_inputs"] = signing_inputs_section()
    check_log_rejects()
    data["log_message_rejects"] = LOG_REJECTS
    data["log_message_reject_length"] = LOG_REJECT_LENGTH
    data["evidence_tail"] = evidence_tail_section()
    data["key_record_cutoff"] = key_record_cutoff_section()
    assert list(SECTIONS) == [name for name in data if name in SECTIONS]
    text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    OUT.write_bytes(text.encode("ascii"))
    counts = {name: len(value["cases"] if isinstance(value, dict) and "cases" in value else value)
              for name, value in data.items() if name in SECTIONS and isinstance(value, (list, dict))}
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(text)} octets): {counts}")


if __name__ == "__main__":
    main()
