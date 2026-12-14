"""The optional key history (draft section "Optional Key History"; API.md section 6): entries, chain rules, the
verifier summary, monitoring helpers, the `kh` pointer and the builders. Signatures are hedged, so histories are built
fresh; fixtures/sdpp-keyhistory-vectors-00.json pins fixed bytes."""

import hashlib

import pytest

import sdpp
from sdpp import core, keyhistory as kh
from sdpp.keys import key_from_seed
from support import DOMAIN, KEY65, KEY87, TIME, samples, statuses

T, DAY = 1767225600, 86400  # 2026-01-01T00:00:00Z
ROOT, KEY1, KEY2, KEY9 = (key_from_seed(bytes([n]) * 32, "mldsa65") for n in (1, 2, 3, 9))
CONTENT = b"Hello, SDPP!\n"


def pub(key):
    return sdpp.public_key(key)


def fp(key):
    return core.b64(core.fingerprint(pub(key)))


def build(domain=DOMAIN):
    """root (r=root); key1 and key2 endorsed by root; key1 retiring itself; root revoking key1."""
    lines = []
    lines.append(sdpp.history_add(lines, domain, "root", ROOT, time=T, root=True))
    lines.append(sdpp.history_add(lines, domain, "key1", KEY1, time=T, endorser=("root", ROOT)))
    lines.append(sdpp.history_add(lines, domain, "key2", KEY2, time=T + 90 * DAY, endorser=("root", ROOT)))
    lines.append(sdpp.history_retire(lines, domain, "key1", T + 120 * DAY, time=T + 90 * DAY,
                                     endorser=("key1", KEY1)))
    lines.append(sdpp.history_revoke(lines, domain, "key1", time=T + 200 * DAY, endorser=("root", ROOT)))
    return lines


@pytest.fixture(scope="module")
def history():
    return tuple(build())


def forge(*fields, pop=None, endorse=None):
    """An entry from raw fields, signed but unchecked: for the rules the builders refuse to break."""
    unsigned = "; ".join(fields)
    line = unsigned
    if pop is not None:
        line += "; pb=" + core.b64(pop.sign(kh.history_signing_input("pop", unsigned)))
    if endorse is not None:
        line += "; ob=" + core.b64(endorse.sign(kh.history_signing_input("endorse", unsigned)))
    return line


def failure(lines, domain=DOMAIN):
    error = sdpp.verify_history(list(lines), domain).error
    return None if error is None else (error.index, error.code)


def summary(report, selector, key):
    return sdpp.history_key_summary(report, selector, pub(key))


def test_entries_are_canonical_and_signed_with_separated_inputs(history):
    assert history[0].startswith(f"v=SDPPKH1; e=add; d=example.org; s=root; a=mldsa65; ph={fp(ROOT)}; t={T}; r=root; "
                                 f"p={core.b64(pub(ROOT))}; pb=")
    assert "; ob=" not in history[0] and "; prev=" not in history[0]
    assert history[3].startswith(f"v=SDPPKH1; e=retire; d=example.org; s=key1; a=mldsa65; ph={fp(KEY1)}; "
                                 f"t={T + 90 * DAY}; na={T + 120 * DAY}; prev={sdpp.history_pointer(history[:3])}; "
                                 "es=key1; ob=")
    entry = sdpp.parse_history_entry(history[2])
    assert (entry.event, entry.selector, entry.endorser, entry.root, entry.public_key, entry.time) == (
        "add", "key2", "root", False, pub(KEY2), T + 90 * DAY)
    assert entry.unsigned == history[2][:history[2].index("; pb=")]
    assert entry.prev == hashlib.sha512(history[1].encode()).digest() == sdpp.parse_history_entry(history[1]).digest
    pb = core.decode64(history[2].split("; pb=")[1].split("; ob=")[0])
    KEY2.public_key().verify(pb, b"SDPP1-KH\0pop\0" + entry.unsigned.encode())
    ROOT.public_key().verify(entry.endorsement, b"SDPP1-KH\0endorse\0" + entry.unsigned.encode())
    assert sdpp.history_log_message(history[2]) == hashlib.sha256(history[2].encode()).digest()
    for bad in ("", "a\nb", "caf\u00e9"):
        with pytest.raises(ValueError):
            sdpp.history_log_message(bad)


def test_valid_history_keys_and_summaries(history):
    report = sdpp.verify_history(history, DOMAIN)
    assert report.valid and report.codes() == ["genesis"] and report.findings[0].index == 0
    assert list(report.keys) == ["root", "key1", "key2"]
    key1 = report.keys["key1"]
    assert (key1.added, key1.endorsed_by, key1.anchor, key1.not_after, key1.revoked) == (1, "root", 0, T + 120 * DAY, 4)
    assert summary(report, "key2", KEY2) == "Key history: key2 added 2026-04-01, endorsed by root; 5 entries"
    assert summary(report, "key1", KEY1) == ("Key history: key1 added 2026-01-01, endorsed by root; retired from "
                                             "2026-05-01; revoked 2026-07-20; 5 entries")
    assert summary(report, "root", ROOT) == ("Key history: root added 2026-01-01, first key, trusted on first use; "
                                             "WARNING: this is a root key, which must not sign content; 5 entries")
    assert summary(report, "key2", KEY9) == "Key history: WARNING, this is not the key the history records for key2"
    assert summary(report, "key9", KEY9) == "Key history: WARNING, key9 is not in the key history of example.org"
    far = [sdpp.history_add([], DOMAIN, "key9", KEY9, time=core.MAX_TIME, not_after=core.MAX_TIME)]
    assert summary(sdpp.verify_history(far, DOMAIN), "key9", KEY9) == (
        "Key history: key9 added 9999-12-31, first key, trusted on first use; retired from 9999-12-31; 1 entry")


def test_unendorsed_changes_are_warnings_not_errors(history):
    lines = list(history)
    lines.append(sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=T + 300 * DAY))
    report = sdpp.verify_history(lines, DOMAIN)
    assert report.valid and [(f.index, f.level, f.code) for f in report.findings] == [
        (0, "note", "genesis"), (5, "warning", "unendorsed")]
    assert summary(report, "key9", KEY9) == ("Key history: key9 added 2026-10-28, WARNING: unendorsed change; "
                                             "6 entries, 1 unendorsed")
    lines.append(sdpp.history_revoke(lines, DOMAIN, "key2", time=T + 301 * DAY))  # e.g. by the web server alone
    assert summary(sdpp.verify_history(lines, DOMAIN), "key2", KEY2) == (
        "Key history: key2 added 2026-04-01, endorsed by root; revoked 2026-10-29 (WARNING: unendorsed); "
        "7 entries, 2 unendorsed")


def test_endorsement_cannot_hide_an_earlier_unendorsed_key():
    lines = []
    for selector, key, n, endorser in (("key1", KEY1, 0, None), ("key9", KEY9, 1, None),
                                       ("key2", KEY2, 2, ("key9", KEY9))):
        lines.append(sdpp.history_add(lines, "example.net", selector, key, time=T + n * DAY, endorser=endorser))
    report = sdpp.verify_history(lines, "example.net")
    assert summary(report, "key2", KEY2) == (
        "Key history: key2 added 2026-01-03, endorsed by key9, but WARNING: that traces back to the unendorsed "
        "entry #1; 3 entries, 1 unendorsed")
    lines.append(sdpp.history_add(lines, "example.net", "key3", KEY87, time=T + 3 * DAY,
                                  endorser=("key1", KEY1)))  # without a root key any active key endorses
    assert sdpp.verify_history(lines, "example.net").keys["key3"].anchor == 0


def test_chain_rules_report_the_first_error_and_its_entry(history):
    lines = list(history)
    head = sdpp.history_pointer(lines)
    revoke = ("v=SDPPKH1", "e=revoke", "d=example.org")
    tampered = lines[2].replace(f"t={T + 90 * DAY}", f"t={T + 80 * DAY}")
    cases = {
        (2, "malformed"): lines[:2] + [tampered] + lines[3:],
        (0, "wrong-domain"): (lines, "example.net"),
        (0, "bad-genesis"): [forge(*revoke, "s=key1", "a=mldsa65", f"ph={fp(KEY1)}", f"t={T}")],
        (2, "broken-chain"): lines[:2] + lines[3:],
        (5, "not-active"): lines + [forge(*revoke, "s=key1", "a=mldsa65", f"ph={fp(KEY1)}", f"t={T + 300 * DAY}",
                                          f"prev={head}", "es=root", endorse=ROOT)],
        (5, "wrong-key"): lines + [forge(*revoke, "s=key2", "a=mldsa65", f"ph={fp(KEY9)}", f"t={T + 300 * DAY}",
                                         f"prev={head}", "es=root", endorse=ROOT)],
        (None, "empty"): [],
    }
    for expected, value in cases.items():
        lines_, domain = value if isinstance(value, tuple) else (value, DOMAIN)
        assert failure(lines_, domain) == expected, expected
    report = sdpp.verify_history(lines[:2] + lines[3:], DOMAIN)
    assert len(report.entries) == 2 and list(report.keys) == ["root", "key1"]  # nothing after the error is trusted
    assert summary(report, "key1", KEY1) == "Key history: INVALID at entry #2 (broken-chain)"
    assert summary(sdpp.verify_history([], DOMAIN), "key1", KEY1) == "Key history: INVALID (empty)"


def test_builders_refuse_to_break_the_history(history):
    lines = list(history)
    later = T + 300 * DAY
    cases = {
        (5, "time-reversal"): lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=T + 100 * DAY,
                                                       endorser=("root", ROOT)),
        (5, "bad-endorser"): lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=later,
                                                      endorser=("key1", KEY1)),  # revoked
        (5, "needs-root"): lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=later,
                                                    endorser=("key2", KEY2)),  # a signing key, while root is active
        (5, "bad-endorsement"): lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=later,
                                                         endorser=("root", KEY9)),  # claims root, signed by key9
        (5, "reused-selector"): lambda: sdpp.history_add(lines, DOMAIN, "key1", KEY9, time=later,
                                                         endorser=("root", ROOT)),
        (5, "not-active"): lambda: sdpp.history_revoke(lines, DOMAIN, "key1", time=later, endorser=("root", ROOT)),
        (0, "bad-genesis"): lambda: sdpp.history_add([], DOMAIN, "key1", KEY1, time=T, endorser=("root", ROOT)),
        (2, "broken-chain"): lambda: sdpp.history_add(lines[:2] + lines[3:], DOMAIN, "key9", KEY9, time=later),
    }
    for expected, call in cases.items():
        with pytest.raises(sdpp.HistoryError) as caught:
            call()
        assert (caught.value.index, caught.value.code) == expected
    retired = lines + [sdpp.history_retire(lines, DOMAIN, "key2", later + DAY, time=later, endorser=("key2", KEY2))]
    with pytest.raises(sdpp.HistoryError) as caught:
        sdpp.history_retire(retired, DOMAIN, "key2", later + 2 * DAY, time=later, endorser=("root", ROOT))
    assert (caught.value.index, caught.value.code) == (6, "already-retired")
    assert sdpp.history_revoke(retired, DOMAIN, "key2", time=later, endorser=("key2", KEY2))  # its own revocation
    for call in (lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=core.MAX_TIME + 1),
                 lambda: sdpp.history_add(lines, DOMAIN, "key9", KEY9, time=later, not_after=-1),
                 lambda: sdpp.history_retire(lines, DOMAIN, "key2", None)):
        with pytest.raises(ValueError):
            call()
    with pytest.raises(TypeError):
        sdpp.history_add(lines, DOMAIN, "key9", b"not a key", time=later)


def test_entry_rules_are_malformed():
    p, ph = core.b64(pub(KEY1)), fp(KEY1)
    head = ("v=SDPPKH1", "e=add", "d=example.org", "s=key1", "a=mldsa65", f"ph={ph}", f"t={T}")
    assert sdpp.parse_history_entry(forge(*head, f"p={p}", pop=KEY1)).public_key == pub(KEY1)
    bad = {
        "version": forge("v=SDPPKH2", *head[1:], f"p={p}", pop=KEY1),
        "unimplemented algorithm": forge(*head[:4], "a=mldsa44", *head[5:], f"p={p}", pop=KEY1),
        "add without p": forge(*head, pop=KEY1),
        "add without pb": forge(*head, f"p={p}"),
        "p does not match ph": forge(*head[:5], f"ph={fp(KEY2)}", head[6], f"p={p}", pop=KEY1),
        "p too short for a": forge(*head[:4], "a=mldsa87", *head[5:], f"p={p}", pop=KEY1),
        "pb by another key": forge(*head, f"p={p}", pop=KEY2),
        "self endorsement": forge(*head, "es=key1", f"p={p}", pop=KEY1, endorse=KEY1),
        "es without ob": forge(*head, "es=root", f"p={p}", pop=KEY1),
        "time out of range": forge(*head[:6], "t=253402300800", f"p={p}", pop=KEY1),
        "revoke with na": forge("v=SDPPKH1", "e=revoke", *head[2:], f"na={T}"),
        "retire without na": forge("v=SDPPKH1", "e=retire", *head[2:]),
        "revoke with p": forge("v=SDPPKH1", "e=revoke", *head[2:], f"p={p}"),
        "revoke with r": forge("v=SDPPKH1", "e=revoke", *head[2:], "r=root"),
        "uppercase domain": forge(*head[:2], "d=Example.org", *head[3:], f"p={p}", pop=KEY1),
        "field order": forge(*head[:6], f"p={p}", head[6], pop=KEY1),
        "noncanonical ob": forge(*head, "es=root", f"p={p}", pop=KEY1) + "; ob=AB==",
        "trailing space": forge(*head, f"p={p}", pop=KEY1) + " ",
    }
    for name, line in bad.items():
        with pytest.raises(sdpp.HistoryError) as caught:
            sdpp.parse_history_entry(line)
        assert (caught.value.code, caught.value.index) == ("malformed", None), name
        assert failure([line]) == (0, "malformed"), name
    wrong_length_ob = forge(*head, "es=root", f"p={p}", pop=KEY1) + "; ob=AAAA"
    assert sdpp.parse_history_entry(wrong_length_ob).endorsement == b"\0\0\0"  # length is checked when verifying


def test_proof_of_possession_and_domain_separation(history):
    claimed = history[0].replace(core.b64(pub(ROOT)), core.b64(pub(KEY9))).replace(fp(ROOT), fp(KEY9))
    with pytest.raises(sdpp.HistoryError, match="possession"):
        sdpp.parse_history_entry(claimed)
    entry = sdpp.parse_history_entry(history[1])
    document_signature = ROOT.sign(b"SDPP1\0detached\0" + entry.unsigned.encode())
    replayed = history[1][:history[1].index("; ob=")] + "; ob=" + core.b64(document_signature)
    assert failure([history[0], replayed]) == (1, "bad-endorsement")
    short = history[1][:history[1].index("; ob=")] + "; ob=AAAA"
    assert failure([history[0], short]) == (1, "bad-endorsement")


def test_compare_dns(history):
    report = sdpp.verify_history(history, DOMAIN)
    revoked = sdpp.revocation_txt_record("mldsa65")

    def compare(dns, report=report):
        found = sdpp.compare_history_dns(report, dns)
        assert all(f.level == "warning" and f.index is None for f in found)
        return [(f.selector, f.code) for f in found]
    assert compare({"key1": revoked, "key2": sdpp.dns_txt_record(pub(KEY2)), "root": None}) == []
    changed = {"root": sdpp.dns_txt_record(pub(ROOT)), "key9": sdpp.dns_txt_record(pub(KEY9)),
               "key2": sdpp.dns_txt_record(pub(KEY9)), "key1": sdpp.dns_txt_record(pub(KEY1)) + f"; na={T}"}
    assert compare(changed) == [("key1", "revoked-key-in-dns"), ("key2", "dns-key-changed"),
                                ("key9", "not-in-history"), ("root", "root-key-in-dns")]
    for bad in ("v=SDPP1; a=mldsa65; ph=" + "A" * 85 + "B==", sdpp.dns_txt_record(pub(KEY2)) + "; na=253402300800",
                "v=SDPP1; a=mldsa65; ph=; na=1", "v=SDPP1; a=mldsa65", "v=SDPP1;  a=mldsa65; ph="):
        assert compare({"key1": revoked, "key2": bad}) == [("key2", "malformed-dns")], bad
    assert compare({"key1": revoked}) == [("key2", "missing-from-dns")]
    assert compare({"key9": revoked}) == [("key2", "missing-from-dns")]  # unknown and revoked: nothing to say
    lines = list(history)
    lines.append(sdpp.history_retire(lines, DOMAIN, "key2", T + 400 * DAY, time=T + 300 * DAY,
                                     endorser=("root", ROOT)))
    retired = sdpp.verify_history(lines, DOMAIN)
    assert compare({"key2": sdpp.dns_txt_record(pub(KEY2))}, retired) == [("key2", "na-mismatch")]
    assert compare({"key2": sdpp.dns_txt_record(pub(KEY2)) + f"; na={T + 400 * DAY}"}, retired) == []
    assert compare({"key2": revoked}, retired) == [("key2", "revocation-not-logged")]
    assert compare(changed, sdpp.verify_history(lines[:2] + lines[3:], DOMAIN)) == []  # invalid: no comparison


def test_forks_and_rewrites(history):
    owner = list(history)
    thief = owner[:3]
    thief.append(sdpp.history_add(thief, DOMAIN, "key9", KEY9, time=T + 95 * DAY,
                                  endorser=("root", ROOT)))  # with a stolen root key
    forks = sdpp.find_history_forks(owner + thief + owner)
    assert forks == [sorted([owner[3], thief[3]])]
    assert sorted(sdpp.parse_history_entry(line).selector for line in forks[0]) == ["key1", "key9"]
    assert sdpp.history_divergence(owner, thief) == 3
    assert sdpp.history_divergence(owner, owner[:4]) == 4  # truncation hides the revocation
    assert sdpp.history_divergence(owner[:3], owner) is None
    rival = [sdpp.history_add([], DOMAIN, "key9", KEY9, time=T)]
    assert sdpp.find_history_forks(owner + rival) == [sorted([owner[0], rival[0]])]
    assert sdpp.find_history_forks(owner + build("example.net")) == []
    with pytest.raises(sdpp.HistoryError):
        sdpp.find_history_forks(owner + ["v=SDPPKH1"])


def test_history_pointer_is_unsigned_evidence(history, tmp_path):
    report = sdpp.verify_history(history, DOMAIN)
    pointer = sdpp.history_pointer(history[:3])
    assert pointer == core.b64(hashlib.sha512(history[2].encode()).digest())
    with pytest.raises(ValueError):
        sdpp.history_pointer([])

    def signed(selector="key2", key=KEY65, at=3):
        return sdpp.sign_detached(CONTENT, DOMAIN, selector, key, time=TIME,
                                  history_pointer=sdpp.history_pointer(history[:at]))

    def check(line):
        record = sdpp.parse_record(line.rstrip(b"\n") if isinstance(line, bytes) else line)
        return [(f.index, f.level, f.code) for f in sdpp.check_history_pointer(report, record)]
    sidecar = signed()
    assert sidecar.endswith(f"; kh={pointer}\n".encode())
    assert sdpp.parse_record(sidecar[:-1]).evidence == (("kh", pointer),)
    assert statuses(CONTENT, sidecar=sidecar) == ["Verified (DNSSEC)"]  # informational only
    assert check(sidecar) == [(2, "note", "pointer-found")]
    assert check(signed(at=2)) == [(1, "note", "pointer-found"), (1, "warning", "pointer-before-added")]
    assert check(signed("key1", KEY87, 5)) == [(4, "note", "pointer-found"), (4, "warning", "pointer-after-revoked")]
    plain = sdpp.sign_detached(CONTENT, DOMAIN, "key2", KEY65, time=TIME)[:-1].decode()
    assert check(plain) == []
    assert check(plain + "; kh=" + core.b64(hashlib.sha512(b"rewritten").digest())) == [
        (None, "warning", "pointer-not-found")]
    assert check(plain + "; kh=not-base64") == [(None, "warning", "pointer-malformed")]
    assert check(plain + f"; kh={pointer}; kh={pointer}") == [(None, "warning", "pointer-ambiguous")]
    record = sdpp.parse_record(sidecar[:-1])
    assert sdpp.check_history_pointer(sdpp.verify_history(history[:2] + history[3:], DOMAIN), record) == []
    assert sdpp.check_history_pointer(sdpp.verify_history(build("example.net"), "example.net"), record) == []
    with pytest.raises(ValueError):
        sdpp.sign_detached(CONTENT, DOMAIN, "key2", KEY65, time=TIME, history_pointer="not-base64")
    html = sdpp.sign_file(samples()["html"], DOMAIN, "key2", KEY65, time=TIME, filename="a.html",
                          history_pointer=pointer)
    assert html.mode == "embedded"
    embedded = sdpp.extract_embedded(html.file, "a.html").payload
    assert sdpp.parse_record(embedded[:-1]).evidence == (("kh", pointer),)
    (tmp_path / "a.txt").write_bytes(CONTENT)
    assert sdpp.sign_folder(tmp_path, DOMAIN, "key2", KEY65, time=TIME, history_pointer=pointer) == [
        tmp_path / "a.txt.sdpp"]
    assert (tmp_path / "a.txt.sdpp").read_bytes().endswith(f"; kh={pointer}\n".encode())
    with pytest.raises(ValueError):
        sdpp.sign_folder(tmp_path, DOMAIN, "key2", KEY65, history_pointer="x")


def test_record_evidence_tail_is_extensible():
    line = sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=TIME)[:-1].decode()
    record = sdpp.parse_record(line + "; kh=x; future-field=1; tst=AA==")
    assert record.evidence == (("kh", "x"), ("future-field", "1"), ("tst", "AA=="))
    assert record.timestamp_tokens == ("AA==",)
    assert statuses(CONTENT, sidecar=(line + "; future-field=1\n").encode()) == ["Verified (DNSSEC)"]
    assert len(sdpp.parse_record(line + "; x=1" * 8).evidence) == 8
    for bad in ("; x=1" * 9, "; s=key2", "; b=AA==", "; dns=a; dns=b", "; X=1", "; x=", "; abcdefghijklmnopq=1",
                "; 1x=1", ";x=1", "; x=1;", "; x=1 ", "; x=a;b"):
        with pytest.raises(sdpp.FormatError):
            sdpp.parse_record(line + bad)
        assert statuses(CONTENT, sidecar=(line + bad + "\n").encode()) == ["Invalid"], bad


def test_framing_limits_and_locations(history):
    lines = list(history)
    data = "".join(line + "\n" for line in lines).encode()
    assert sdpp.split_history(b"") == [] and sdpp.split_history(data) == lines
    assert sdpp.read_history(data, DOMAIN).valid
    for bad in (data[:-1], data.replace(b"\n", b"\r\n"), data + b"\n", b"\n" + data, b"x\n" * 2049,
                data.replace(b"e=add", b"e=\xe4dd", 1)):
        with pytest.raises(sdpp.HistoryError) as caught:
            sdpp.split_history(bad)
        assert (caught.value.code, caught.value.index) == ("malformed", None)
        report = sdpp.read_history(bad, DOMAIN)
        assert [(f.index, f.level, f.code) for f in report.findings] == [(None, "error", "malformed")]
        assert summary(report, "key2", KEY2) == "Key history: INVALID (malformed)"
    assert [(f.index, f.code) for f in sdpp.verify_history(["x"] * 2049, DOMAIN).findings] == [(2048, "malformed")]
    assert sdpp.read_history(b"", DOMAIN).codes() == ["empty"]
    with pytest.raises(sdpp.FormatError):
        sdpp.verify_history(lines, "Example.org")
    with pytest.raises(sdpp.FormatError):
        sdpp.read_history(b"x", "localhost")
    base = "https://example.org/.well-known/sdpp/history/"
    assert sdpp.history_url(DOMAIN) == base + "entries.txt"
    assert sdpp.history_proof_url(DOMAIN, 0) == base + "0.proof"
    assert sdpp.history_proof_url(DOMAIN, 2047) == base + "2047.proof"
    assert sdpp.history_submitter_url(DOMAIN) == base + "submitter.pub"
    for index in (-1, 2048, True, "1"):
        with pytest.raises(ValueError):
            sdpp.history_proof_url(DOMAIN, index)
