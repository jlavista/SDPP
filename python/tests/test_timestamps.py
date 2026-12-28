"""RFC 3161 timestamps (API.md section 5, draft "Timestamps"): requests, attachment, direct and renewal evidence."""

from calendar import timegm
from datetime import datetime, timedelta, timezone
import hashlib

from asn1crypto import cms, core as asn1_core, tsp
import pytest

import sdpp
from sdpp import core, timestamps
from support import DOMAIN, KEY65, KEY87, TIME, flip, no_https, samples, secure
import tsa_helper

ROOT, REPLY = tsa_helper.issue_chain()
OTHER_ROOT, OTHER_REPLY = tsa_helper.issue_chain(label="SDPP TEST TWO")
GEN = tsa_helper.GEN_TIME
LEAF_END = timegm(tsa_helper.LEAF_NOT_AFTER.utctimetuple())
SIGNER = "Common Name: SDPP TEST ONLY timestamp signer"
OTHER_SIGNER = "Common Name: SDPP TEST TWO timestamp signer"
CONTENT = b"Quarterly results: revenue $12.4M\n"
SIDECAR = sdpp.sign_detached(CONTENT, DOMAIN, "key1", KEY87, time=TIME)
SIGNATURE = sdpp.parse_record(SIDECAR[:-1]).signature
ANCHOR = sdpp.load_tsa_roots(ROOT)[0].sha256.hex()
DIRECT = sdpp.TimestampEvidence(1, False, GEN, SIGNER, ANCHOR, "user-supplied", None)


def stamp(target, *, reply=REPLY, epoch=GEN, roots=ROOT, **options):
    request = sdpp.timestamp_request(target, **options)
    options.pop("renew", None)
    return sdpp.timestamp_attach(target, request, reply(request, epoch), roots, **options)


def results(sidecar, roots=ROOT, content=CONTENT, filename=None):
    if filename is not None:
        return sdpp.verify(sidecar, filename=filename, tsa_roots=roots, lookup_txt=secure,
                           fetch_https_key=no_https).records
    return sdpp.verify(content, sidecar=sidecar, tsa_roots=roots, lookup_txt=secure, fetch_https_key=no_https).records


def evidence(sidecar, roots=ROOT):
    (result,) = results(sidecar, roots)
    assert result.status == "Verified (DNSSEC)"
    return result.time_evidence


def token(target=SIGNATURE, reply=REPLY, epoch=GEN) -> bytes:
    query = timestamps.request(target)
    return timestamps.response_token(reply(query, epoch), query, target)


def with_tokens(*raw: bytes) -> bytes:
    return SIDECAR[:-1] + b"".join(b"; tst=" + core.b64(t).encode() for t in raw) + b"\n"


def test_direct_token_request_attach_and_evidence():
    request = sdpp.timestamp_request(SIDECAR)
    req = tsp.TimeStampReq.load(request)
    assert (req["version"].native, req["cert_req"].native) == ("v1", True)
    assert req["message_imprint"]["hash_algorithm"]["algorithm"].native == "sha512"
    assert req["message_imprint"]["hashed_message"].native == hashlib.sha512(SIGNATURE).digest()
    assert 0 < req["nonce"].native < 2 ** 128 and request != sdpp.timestamp_request(SIDECAR)

    source = bytearray(SIDECAR)
    stamped = sdpp.timestamp_attach(source, request, REPLY(request), ROOT)
    assert source == SIDECAR
    assert stamped.startswith(SIDECAR[:-1] + b"; tst=") and stamped.count(b"\n") == 1
    raw = core.decode64(sdpp.parse_record(stamped[:-1]).timestamp_tokens[0])
    assert sdpp.verify_timestamp(raw, SIGNATURE, ROOT) == sdpp.TimestampProof(GEN, SIGNER, LEAF_END, anchor_sha256=ANCHOR)
    assert evidence(stamped) == sdpp.TimeEvidence("trusted", 1, GEN, SIGNER, None, None, LEAF_END, (), proofs=(DIRECT,))
    assert evidence(stamped, roots=None) == sdpp.TimeEvidence("not checked", 1)
    assert evidence(SIDECAR) == sdpp.TimeEvidence("absent", 0)
    assert evidence(stamped, roots=sdpp.load_tsa_roots(ROOT)).status == "trusted"
    assert evidence(stamped, roots="public").status == "untrusted"


def test_renewal_chain_and_renew_before():
    direct = stamp(SIDECAR)
    both = ROOT + OTHER_ROOT
    renewed = stamp(direct, reply=OTHER_REPLY, epoch=GEN + 86400, roots=both, renew=True)
    first, second = sdpp.parse_record(renewed[:-1]).timestamp_tokens
    assert hashlib.sha512(core.decode64(first)).digest() == timestamps.token_imprint(core.decode64(second))
    renewal = sdpp.TimestampEvidence(2, True, GEN + 86400, OTHER_SIGNER, sdpp.load_tsa_roots(OTHER_ROOT)[0].sha256.hex(),
                                     "user-supplied", None)
    assert evidence(renewed, both) == sdpp.TimeEvidence("trusted", 2, GEN, SIGNER, GEN + 86400, OTHER_SIGNER,
                                                        LEAF_END, (), proofs=(DIRECT, renewal))
    independent = evidence(with_tokens(core.decode64(first), core.decode64(second), token()), both)
    assert independent.warnings == ("Independent timestamp chains (token numbers): 1 -> 2; 3",)
    only_direct = evidence(renewed, ROOT)
    assert only_direct.proofs == (DIRECT,)
    assert (only_direct.trusted_time, only_direct.renewed_time, len(only_direct.warnings)) == (GEN, None, 1)
    no_direct = evidence(renewed, OTHER_ROOT)
    assert not no_direct.proofs
    assert (no_direct.status, no_direct.trusted_time, len(no_direct.warnings)) == ("untrusted", None, 2)
    assert "renews a token that did not pass" in no_direct.warnings[1]

    request = sdpp.timestamp_request(direct, renew=True)
    response = OTHER_REPLY(request, GEN + 60)
    assert sdpp.timestamp_attach(direct, request, response, both, renew=True).startswith(direct[:-1] + b"; tst=")
    with pytest.raises(sdpp.EvidenceError):
        sdpp.timestamp_attach(direct, request, response, both, renew=False)
    with pytest.raises(ValueError, match="no timestamp to renew"):
        sdpp.timestamp_request(SIDECAR, renew=True)


def test_backdated_renewal_is_ignored_with_a_warning():
    direct = stamp(SIDECAR)
    backdated = stamp(direct, epoch=GEN - 3600, renew=True)
    found = evidence(backdated)
    assert (found.status, found.tokens, found.trusted_time, found.renewed_time) == ("trusted", 2, GEN, None)
    assert found.warnings == ("Timestamp 2 renews timestamp 1 but has an earlier time; ignored",)


def test_at_most_four_tokens():
    sidecar = stamp(SIDECAR)
    for hours in (1, 2, 3):
        sidecar = stamp(sidecar, epoch=GEN + 3600 * hours, renew=True)
    found = evidence(sidecar)
    assert (found.tokens, found.trusted_time, found.renewed_time, found.warnings) == (4, GEN, GEN + 3 * 3600, ())
    for renew in (False, True):
        with pytest.raises(ValueError, match="already has 4"):
            sdpp.timestamp_request(sidecar, renew=renew)


def test_failed_tokens_give_no_trusted_time_and_never_invalidate():
    good = token()
    tampered = cms.ContentInfo.load(good)
    signer = tampered["content"]["signer_infos"][0]
    signature = signer["signature"].native
    signer["signature"] = bytes([signature[0] ^ 1]) + signature[1:]
    pq = cms.ContentInfo.load(good)
    pq["content"]["signer_infos"][0]["signature_algorithm"] = {"algorithm": "2.16.840.1.101.3.4.3.19"}
    pq_raw = pq.dump(force=True)
    assert (cms.ContentInfo.load(pq_raw)["content"]["signer_infos"][0]["signature_algorithm"]["algorithm"].dotted
            == "2.16.840.1.101.3.4.3.19")
    loose_root, loose_reply = tsa_helper.issue_chain(eku_critical=False, label="SDPP TEST LOOSE")
    cases = {
        "tampered signature": (tampered.dump(force=True), ROOT, "did not validate"),
        "after the certificates expired": (token(epoch=1893456000), ROOT, "did not validate"),
        "non-critical EKU": (token(reply=loose_reply), loose_root, "EKU"),
        "untrusted root": (token(reply=OTHER_REPLY), ROOT, "did not validate"),
        "other imprint": (token(target=bytes(64)), ROOT, "imprint"),
        "trailing bytes": (good + b"extra", ROOT, "Undecodable"),
        "ML-DSA signer": (pq_raw, ROOT, "unsupported token algorithm"),
    }
    for name, (raw, roots, message) in cases.items():
        with pytest.raises(sdpp.EvidenceError):
            sdpp.verify_timestamp(raw, SIGNATURE, roots)
        found = evidence(with_tokens(raw), roots)
        assert (found.status, found.tokens, found.trusted_time) == ("untrusted", 1, None), name
        assert len(found.warnings) == 1 and message in found.warnings[0], (name, found.warnings)
    found = evidence(SIDECAR[:-1] + b"; tst=AA=\n")
    assert found.status == "untrusted" and "not canonical Base64" in found.warnings[0]
    mixed = evidence(with_tokens(pq_raw, good))
    assert (mixed.status, mixed.trusted_time, len(mixed.warnings)) == ("trusted", GEN, 1)
    assert timestamps.UNSUPPORTED_TOKEN_ALGORITHM in mixed.warnings[0]


def test_attach_checks_the_exchange_and_never_modifies_the_input():
    request = sdpp.timestamp_request(SIDECAR)
    other = sdpp.timestamp_request(SIDECAR)
    rejected = bytes.fromhex("30053003020102")  # TimeStampResp { status rejection }, no token
    for response, roots in ((REPLY(other), ROOT), (rejected, ROOT), (REPLY(request), OTHER_ROOT),
                            (b"not DER", ROOT)):
        source = bytearray(SIDECAR)
        with pytest.raises(sdpp.EvidenceError):
            sdpp.timestamp_attach(source, request, response, roots)
        assert source == SIDECAR
    with pytest.raises(ValueError, match="No TSA trust anchor|PEM"):
        sdpp.timestamp_attach(SIDECAR, request, REPLY(request), b"")

    two = SIDECAR + sdpp.sign_detached(CONTENT, DOMAIN, "key2", KEY65, time=TIME)
    for spec in (0, 3, "first", True):
        with pytest.raises(ValueError):
            sdpp.timestamp_request(two, record=spec)
    second = stamp(two, record="last")
    assert second.startswith(SIDECAR) and second[len(SIDECAR):].startswith(two[len(SIDECAR):-1] + b"; tst=")
    assert stamp(two, record=2).startswith(SIDECAR)
    assert [r.time_evidence.status for r in results(second)] == ["absent", "trusted"]
    with pytest.raises(ValueError, match="invalid signature"):
        sdpp.timestamp_request(SIDECAR.replace(b"; t=1795284000", b"; t=1795284001"))

    padded = SIDECAR[:-1] + b"; tst=" + b"A" * (core.MAX_LINE - len(SIDECAR) - 2000) + b"\n"
    request = sdpp.timestamp_request(padded)
    with pytest.raises(sdpp.FormatError, match="131072"):
        sdpp.timestamp_attach(padded, request, REPLY(request), ROOT)


def test_embedded_files_select_the_last_record():
    media = samples()
    for binding, filename in (("jpeg", "photo.jpg"), ("pdf", "report.pdf"), ("json", "data.json")):
        original = media[binding]
        signed = sdpp.sign_embedded(original, DOMAIN, "key1", KEY87, time=TIME, filename=filename)
        co_signed = sdpp.sign_embedded(signed, DOMAIN, "key2", KEY65, time=TIME + 1, filename=filename)
        stamped = stamp(co_signed, record="last", filename=filename)
        assert sdpp.strip_embedded(stamped, filename) == original
        found = results(stamped, filename=filename)
        assert [(r.status, r.time_evidence.status) for r in found] == [
            ("Verified (DNSSEC)", "absent"), ("Verified (DNSSEC)", "trusted")], binding
        assert found[1].time_evidence.trusted_time == GEN
        at = len(signed) - 40 if binding == "jpeg" else signed.index(b"Acme")
        with pytest.raises(ValueError, match="digest does not match"):
            sdpp.timestamp_request(flip(signed, at), filename=filename)
        with pytest.raises(sdpp.FormatError, match="No embedded"):
            sdpp.timestamp_request(original, filename=filename)


def test_public_roots_include_the_default_authorities():
    subjects = [c.subject.human_friendly for c in sdpp.load_tsa_roots(sdpp.PUBLIC_TSA_ROOTS_PEM)]
    assert any("DigiCert Trusted Root G4" in s for s in subjects)
    assert any("USERTrust RSA Certification Authority" in s for s in subjects)
    with pytest.raises(ValueError):
        sdpp.load_tsa_roots(b"")


# --- key record na retirement cutoff ------------------------------------------------------------------------------

def accurate(**accuracy):
    return lambda request, epoch: REPLY(request, epoch, accuracy=accuracy)


def cutoff_result(sidecar, txt, roots=ROOT, https=None):
    def lookup(name, provider):
        return sdpp.Answer((txt,) if name == "key1._sdpp.example.org" else (), "insecure" if https else "secure")
    (result,) = sdpp.verify(CONTENT, sidecar=sidecar, tsa_roots=roots, lookup_provider=lookup, witnesses=(),
                            fetch_https_key=(lambda d, s, ph: https) if https else no_https).records
    return result.status, result.reason


def test_joint_timestamp_binds_the_signing_input_and_dns_at_retirement():
    record = sdpp.parse_record(SIDECAR[:-1])
    digest = lambda data: hashlib.sha512(data).digest()
    dns = b"test archive"
    target = (b"SDPP-DNSSEC1\0" + digest(core.signing_input(record.unsigned))
              + digest(SIGNATURE) + digest(dns))
    proof = token(target, reply=accurate(seconds=1))
    line = SIDECAR[:-1] + f"; dns={core.b64(dns)}; tst={core.b64(proof)}\n".encode()
    txt = sdpp.dns_txt_record(sdpp.public_key(KEY87), GEN + 1)
    assert evidence(line).trusted_time == GEN
    assert evidence(line).accuracy_ms == 1000
    assert cutoff_result(line, txt)[0] == "Verified (DNSSEC)"
    changed = line.replace(core.b64(dns).encode(), core.b64(b"different").encode())
    assert cutoff_result(changed, txt)[0] == "Unable to verify"
    assert cutoff_result(line.replace(core.b64(proof).encode(), core.b64(flip(proof, -1)).encode()), txt)[0] == "Unable to verify"


def test_key_record_na_requires_a_trusted_timestamp_by_the_cutoff():
    public = sdpp.public_key(KEY87)
    line = sdpp.dns_txt_record(public)
    assert sdpp.dns_txt_record(public, GEN + 1) == f"{line}; na={GEN + 1}"
    for value in (-1, core.MAX_TIME + 1, True, "1"):
        with pytest.raises(ValueError):
            sdpp.dns_txt_record(public, value)
    with pytest.raises(ValueError):
        core.key_record_line("mldsa87", None, 1)

    retired = f"Key record retired at 2026-11-21T18:01:01Z (na={GEN + 1}); "
    txt = sdpp.dns_txt_record(public, GEN + 1)
    timed = stamp(SIDECAR, reply=accurate(seconds=1))  # T_high = GEN + 1
    assert cutoff_result(timed, txt)[0] == "Verified (DNSSEC)"
    body = sdpp.https_key_file(public, DOMAIN, "key1", GEN + 1).encode()
    assert cutoff_result(timed, txt, https=body)[0] == "Verified (DNS + HTTPS)"
    assert cutoff_result(timed, txt, https=sdpp.https_key_file(public, DOMAIN, "key1").encode()) == (
        "Unable to verify", "Publisher HTTPS retirement cutoff differs from DNS")
    assert cutoff_result(timed, sdpp.dns_txt_record(public, GEN)) == (
        "Unable to verify", f"Key record retired at 2026-11-21T18:01:00Z (na={GEN}); trusted timestamp exceeds "
        "retirement cutoff")
    for sidecar, roots in ((SIDECAR, ROOT), (timed, None), (timed, OTHER_ROOT)):
        assert cutoff_result(sidecar, txt, roots) == (
            "Unable to verify", retired + "verification requires a trusted RFC 3161 timestamp before cutoff")
    assert cutoff_result(stamp(SIDECAR), txt) == (
        "Unable to verify", retired + "the RFC 3161 timestamp omits accuracy (unknown uncertainty)")
    # Full precision: genTime GEN + 0.5 s plus 500 ms reaches the cutoff exactly; one more microsecond exceeds it.
    assert cutoff_result(stamp(SIDECAR, reply=accurate(millis=500), epoch=GEN + 0.5), txt)[0] == "Verified (DNSSEC)"
    assert cutoff_result(stamp(SIDECAR, reply=accurate(millis=500, micros=1), epoch=GEN + 0.5), txt)[1] == \
        retired + "trusted timestamp exceeds retirement cutoff"
    # A renewal token never satisfies the cutoff, and one qualifying direct token is enough.
    renewed = stamp(stamp(SIDECAR), reply=accurate(seconds=0), renew=True)
    assert cutoff_result(renewed, txt)[1].endswith("omits accuracy (unknown uncertainty)")
    assert cutoff_result(stamp(stamp(SIDECAR), reply=accurate(seconds=0)), txt)[0] == "Verified (DNSSEC)"
    # A revocation, even one with na, still revokes; malformed na values are malformed key records.
    assert cutoff_result(timed, sdpp.revocation_txt_record())[0] == "Revoked"
    for bad in (f"{sdpp.revocation_txt_record()}; na=5", f"{line}; na={core.MAX_TIME + 1}", f"{line}; na=01",
                f"{line}; na=", f"{line}; na=5; x=1"):
        assert cutoff_result(timed, bad) == ("Unable to verify", "Malformed SDPP key record"), bad


def test_cutoff_upper_bound_rounds_finer_fractions_up():
    def info(gen_time: bytes, **accuracy):
        tst = tsp.TSTInfo.load(timestamps._parse(token(reply=accurate(**accuracy) if accuracy else REPLY))[1].dump())
        tst["gen_time"] = asn1_core.GeneralizedTime.load(bytes([0x18, len(gen_time)]) + gen_time)
        return tst
    base = datetime(2026, 11, 21, 18, 1, tzinfo=timezone.utc)
    assert timestamps._upper_bound(info(b"20261121180100Z")) is None
    assert timestamps._upper_bound(info(b"20261121180100.9999991Z", seconds=0)) == base + timedelta(seconds=1)
    assert timestamps._upper_bound(info(b"20261121180100.25Z", seconds=2, millis=1)) == \
        base + timedelta(seconds=2, milliseconds=251)
    for gen_time, accuracy in ((b"20261121180100.50Z", {"seconds": 0}), (b"202611211801Z", {"seconds": 0}),
                               (b"20261121180100Z", {"millis": 1000}), (b"20261121180100Z", {"seconds": -1})):
        with pytest.raises(sdpp.EvidenceError):
            timestamps._upper_bound(info(gen_time, **accuracy))
