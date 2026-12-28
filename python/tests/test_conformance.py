"""Conformance (API.md "Conformance", items 1-5): the shared fixtures written by libraries/go/cmd/sdpp-vectors.

A fixture that still holds pre-ML-DSA material gives empty parameter sets (reported as skipped)."""

from __future__ import annotations

import base64
from dataclasses import asdict
import hashlib

from cryptography.hazmat.primitives.asymmetric import mldsa
import pytest

import sdpp
from sdpp import core, doh, embed, keys
from support import KEY87, flip, no_https, pq_fixture

VECTORS = pq_fixture("sdpp-test-vectors-00.json") or {}
KEY_FILES = pq_fixture("sdpp-keyfile-vectors-00.json")
NEGATIVE = pq_fixture("sdpp-negative-vectors-00.json") or {}
ASSURANCE = pq_fixture("sdpp-dns-assurance-cases-00.json") or {}
TIMESTAMP = pq_fixture("sdpp-timestamp-example-00.json") or {}
EMBEDDED = pq_fixture("sdpp-embedded-vectors-00.json") or {}
REFERENCE = next((v for v in VECTORS.get("vectors", []) if v["id"] == "mldsa87-detached"), None)
PUBLIC_KEY_CLASSES = {"mldsa65": mldsa.MLDSA65PublicKey, "mldsa87": mldsa.MLDSA87PublicKey}


def cases(items: list[dict], name: str = "case"):
    return pytest.mark.parametrize(name, items, ids=[item["id"] for item in items])


def decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class Hooks:
    """`lookup_txt` and `fetch_https_key` answering from a fixture, counting calls."""

    def __init__(self, dns: dict[str, dict], https: dict[str, str | None]):
        self.dns, self.https, self.names, self.fetches = dns, https, [], []

    def lookup_txt(self, name: str) -> sdpp.Answer:
        assert not name.endswith(".")
        self.names.append(name)
        entry = self.dns.get(name, {"state": "secure", "txt": []})
        if entry["state"] == "error":
            raise sdpp.DiscoveryError("test resolver failure")
        return sdpp.Answer(tuple(entry["txt"]), entry["state"])

    def fetch_https_key(self, domain: str, selector: str, ph: str) -> bytes:
        self.fetches.append((domain, selector, ph))
        body = self.https.get(f"{domain}/{selector}")
        if body is None:
            raise sdpp.DiscoveryError("test publisher unavailable")
        return body.encode("utf-8")

    def verify(self, data: bytes, **options) -> sdpp.Report:
        report = sdpp.verify(data, lookup_txt=self.lookup_txt, fetch_https_key=self.fetch_https_key, **options)
        assert (report.key_lookups, report.https_lookups) == (len(self.names), len(self.fetches))
        assert len(set(self.names)) == len(self.names)
        return report


def reference_hooks(https: dict[str, str | None] | None = None) -> Hooks:
    return Hooks({REFERENCE["dns_owner"]: {"state": "secure", "txt": [REFERENCE["dns_txt"]]}}, https or {})


def statuses(report: sdpp.Report) -> list[str]:
    return [r.status for r in report.records]


# --- 1. sdpp-test-vectors-00.json -----------------------------------------------------------------------------

@cases(VECTORS.get("vectors", []), "vector")
def test_reference_vector(vector):
    algorithm, domain, selector = vector["algorithm"], vector["domain"], vector["selector"]
    public = decode(vector["public_key_base64"])
    from_seed = keys.key_from_seed(bytes.fromhex(vector["seed_hex"]), algorithm)
    from_pem = sdpp.load_private_key(vector["private_key_pem"])
    for key in (from_seed, from_pem):
        assert sdpp.key_algorithm(key) == algorithm and sdpp.public_key(key) == public
    label = f"SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n"
    assert sdpp.export_private_key(from_seed, domain, selector) == label + vector["private_key_pem"]
    assert sdpp.key_fingerprint(public) == vector["key_fingerprint_base64"]
    assert sdpp.dns_name(domain, selector) == vector["dns_owner"]
    assert sdpp.dns_txt_record(public) == vector["dns_txt"]
    ph = vector["key_fingerprint_base64"]
    assert sdpp.https_key_url(domain, selector, ph) == vector["https_url"]
    assert sdpp.https_key_file(public, domain, selector) == vector["https_body"]
    assert sdpp.public_key_url(domain, selector, ph) == vector["pub_url"]
    assert sdpp.public_key_file(public, domain, selector) == vector["pub_body"]
    for kind in ("https", "pub"):
        filename = vector[kind + "_url"].rsplit("/", 1)[1]
        item = sdpp.validate_key_file(vector[kind + "_body"], domain, selector, algorithm, ph, filename)
        assert item.url == vector[kind + "_url"]

    content = bytes.fromhex(vector["content_hex"])
    assert b64(hashlib.sha512(content).digest()) == vector["content_hash_base64"]
    record = sdpp.parse_record(vector["record"])
    assert (record.algorithm, record.domain, record.selector, record.public_key, record.time, record.source) == (
        algorithm, domain, selector, public, vector["time"], vector["source"])
    assert record.digest == hashlib.sha512(content).digest()
    assert record.signature == decode(vector["signature_base64"])
    signing_input = bytes.fromhex(vector["signing_input_hex"])
    assert core.signing_input(record.unsigned, vector["binding"]) == signing_input
    PUBLIC_KEY_CLASSES[algorithm].from_public_bytes(public).verify(record.signature, signing_input)

    # Signing is hedged: the new record matches up to "b=" and verifies; deterministic signing is unsupported.
    line = sdpp.sign_detached(content, domain, selector, from_pem, source=vector["source"], time=vector["time"])
    assert line.decode("ascii").startswith(record.unsigned) and len(line) == len(vector["record"]) + 1
    for sidecar in (line, vector["record"].encode("ascii") + b"\n"):
        hooks = Hooks({vector["dns_owner"]: {"state": "secure", "txt": [vector["dns_txt"]]}}, {})
        report = hooks.verify(content, sidecar=sidecar)
        assert statuses(report) == [sdpp.VERIFIED_DNSSEC] and report.records[0].algorithm == algorithm
        assert sdpp.is_verified(report)
    with pytest.raises(sdpp.Unsupported):
        sdpp.sign_detached(content, domain, selector, from_pem, time=vector["time"], deterministic=True)


@cases(VECTORS.get("key_files", []))
def test_key_file(case):
    if case["expect"] == "load":
        key = sdpp.load_private_key(case["pem"], case["passphrase"])
        assert sdpp.key_algorithm(key) == case["algorithm"]
        assert key.private_bytes_raw().hex() == case["seed_hex"]
    else:
        assert case["expect"] == "reject"
        with pytest.raises(ValueError):
            sdpp.load_private_key(case["pem"], case["passphrase"])


@cases(KEY_FILES["cases"])
def test_labeled_key_file(case):
    data = case["file"].encode("utf-8")
    if case["expect"] == "load":
        label, loaded = sdpp.key_file_label(data), sdpp.load_key_file(data, case["passphrase"])
        assert label == sdpp.KeyLabel(case["domain"], case["selector"], case["encrypted"])
        assert (loaded.domain, loaded.selector) == (case["domain"], case["selector"])
        assert sdpp.key_algorithm(loaded.key) == case["algorithm"]
        assert loaded.key.private_bytes_raw().hex() == case["seed_hex"]
    else:
        assert case["expect"] == "reject"
        for read in (sdpp.key_file_label, sdpp.load_key_file):
            with pytest.raises(sdpp.FormatError) as caught:
                read(data)
            assert case["error_contains"] in str(caught.value)


@pytest.mark.parametrize("case", VECTORS.get("version_envelopes", []), ids=lambda case: case["record"])
def test_version_envelope(case):
    hooks = reference_hooks()
    report = hooks.verify(bytes.fromhex(REFERENCE["content_hex"]), sidecar=case["record"].encode("ascii") + b"\n")
    assert statuses(report) == [case["expect"]] and report.key_lookups == 0


# --- 2. sdpp-negative-vectors-00.json -------------------------------------------------------------------------

def negative_sidecar(case: dict) -> bytes | None:
    recipe = case.get("generate")
    if recipe is None:
        return None if case["sidecar_base64"] is None else decode(case["sidecar_base64"])
    fill = "; tst=" + "A" * recipe["tst_fill"] if recipe["tst_fill"] else ""
    return ((recipe["base_record"] + fill + "\n") * recipe["lines"]).encode("ascii")


@cases(NEGATIVE.get("cases", []))
def test_negative_vector(case):
    hooks = Hooks(case.get("dns") or {}, case.get("https") or {})
    report = hooks.verify(decode(case["content_base64"]), sidecar=negative_sidecar(case), filename=case["filename"],
                          algorithms=case.get("algorithms"), tsa_roots=None)
    assert statuses(report) == case["expect"]
    if case.get("expect_key_lookups") is not None:
        assert report.key_lookups == case["expect_key_lookups"]
    if case.get("expect_reason_contains"):
        assert case["expect_reason_contains"] in report.records[0].reason


# --- 3. sdpp-dns-assurance-cases-00.json ----------------------------------------------------------------------

@cases(ASSURANCE["wire_cases"])
def test_dns_wire(case):
    import dns.message

    q = dns.message.make_query(ASSURANCE["dns_owner"], "TXT", id=0, want_dnssec=True)
    wire = base64.b64decode(case["wire_base64"], validate=True)
    if case["expect"] == "error":
        with pytest.raises(sdpp.DiscoveryError):
            doh.read_response(q, wire)
    else:
        answer = doh.read_txt(q.question[0].name, doh.read_response(q, wire))
        assert answer == sdpp.Answer((REFERENCE["dns_txt"],), case["expect"])


@cases(ASSURANCE.get("cases", []))
def test_dns_assurance(case):
    assert ASSURANCE["vector"] == REFERENCE["id"] and ASSURANCE["dns_owner"] == REFERENCE["dns_owner"]
    key = f"{REFERENCE['domain']}/{REFERENCE['selector']}"
    hooks = Hooks({ASSURANCE["dns_owner"]: {"state": case["dns_state"], "txt": case["dns_txt"]}},
                  {key: case["https_body"]})
    content = bytes.fromhex(case.get("content_hex") or REFERENCE["content_hex"])
    report = sdpp.verify(content, sidecar=REFERENCE["record"].encode("ascii") + b"\n", witnesses=(),
                         lookup_provider=lambda name, provider: hooks.lookup_txt(name),
                         fetch_https_key=hooks.fetch_https_key)
    assert (len(set(hooks.names)), len(hooks.fetches)) == (report.key_lookups, report.https_lookups)
    if hooks.fetches:
        assert hooks.fetches == [(REFERENCE["domain"], REFERENCE["selector"], REFERENCE["key_fingerprint_base64"])]
    assert statuses(report) == [case["expect"]]
    assert (report.key_lookups, report.https_lookups) == (case["expect_key_lookups"], case["expect_https_lookups"])
    if case.get("expect_reason_contains"):
        assert case["expect_reason_contains"] in report.records[0].reason


@pytest.mark.parametrize("case", ASSURANCE.get("redirect_cases", []),
                         ids=lambda case: f"{case['domain']}-{case['status']}-{case['location']}")
def test_redirect(case):
    allowed = sdpp.redirect_allowed(case["domain"], case["selector"], case["ph"], case["status"], case["location"])
    assert allowed is (case["expect"] == "follow")


# --- 4. sdpp-timestamp-example-00.json ------------------------------------------------------------------------

def time_evidence(line: str, roots: str) -> sdpp.TimeEvidence:
    report = reference_hooks().verify(bytes.fromhex(REFERENCE["content_hex"]), sidecar=line.encode("ascii") + b"\n",
                                      tsa_roots=roots)
    assert statuses(report) == [sdpp.VERIFIED_DNSSEC]
    return report.records[0].time_evidence


def evidence_fields(evidence: sdpp.TimeEvidence) -> dict:
    return {**asdict(evidence), "warnings": list(evidence.warnings), "proofs": [asdict(p) for p in evidence.proofs]}


def test_timestamp_trust_source():
    f = pq_fixture("sdpp-timestamp-trust-00.json")
    record = sdpp.parse_record(f["record"])
    data, sidecar = bytes.fromhex(f["content_hex"]), (f["record"] + "\n").encode()
    assert sdpp.verify_offline(data, sidecar=sidecar)[0].valid
    for roots, expected in (("public", "expected_public"), (sdpp.PUBLIC_TSA_ROOTS_PEM, "expected_custom"),
                            (None, "expected_without_anchors")):
        report = sdpp.verify(data, sidecar=sidecar, tsa_roots=roots, lookup_txt=lambda _: sdpp.Answer(
            (sdpp.dns_txt_record(record.public_key),), "secure"), fetch_https_key=no_https)
        result = report.records[0]
        assert result.status == sdpp.VERIFIED_DNSSEC
        assert [asdict(p) for p in result.time_evidence.proofs] == ([f[expected]] if roots else f[expected]["proofs"])
        if roots is None:
            assert result.time_evidence.trusted_time is None
    with pytest.raises(ValueError):
        sdpp.verify_timestamp(decode(record.timestamp_tokens[0]), record.signature, [])


@pytest.mark.skipif(not TIMESTAMP, reason="the timestamp fixture has not been regenerated for ML-DSA")
def test_timestamp_tokens():
    assert TIMESTAMP["vector"] == REFERENCE["id"]
    roots = TIMESTAMP["tsa_root_pem"]
    signature = sdpp.parse_record(REFERENCE["record"]).signature
    direct = decode(TIMESTAMP["direct_token_base64"])
    authority = TIMESTAMP["expected_time_evidence"]["authority"]
    checks = [(direct, signature, TIMESTAMP["direct_time"]),
              (decode(TIMESTAMP["renewal_token_base64"]), direct, TIMESTAMP["renewal_time"]),
              (decode(TIMESTAMP["backdated_renewal_token_base64"]), direct, TIMESTAMP["backdated_renewal_time"])]
    for token, target, time in checks:
        proof = sdpp.verify_timestamp(token, target, roots)
        assert (proof.time, proof.authority) == (time, authority)
        assert proof.not_after == TIMESTAMP["expected_time_evidence"]["renew_before"]
        with pytest.raises(sdpp.EvidenceError):
            sdpp.verify_timestamp(token, target, "public")
        with pytest.raises(sdpp.EvidenceError):
            sdpp.verify_timestamp(token, target + b"\x00", roots)


@pytest.mark.skipif(not TIMESTAMP, reason="the timestamp fixture has not been regenerated for ML-DSA")
def test_timestamp_time_evidence():
    roots = TIMESTAMP["tsa_root_pem"]
    evidence = time_evidence(TIMESTAMP["record_with_tokens"], roots)
    assert time_evidence(TIMESTAMP["record_with_joint_token"], roots).trusted_time == TIMESTAMP["direct_time"]
    assert time_evidence(TIMESTAMP["record_with_tampered_token"], roots).status == "untrusted"
    assert evidence_fields(evidence) == TIMESTAMP["expected_time_evidence"]
    backdated = evidence_fields(time_evidence(TIMESTAMP["record_with_backdated_renewal"], roots))
    assert backdated == TIMESTAMP["expected_backdated_time_evidence"]
    # Without roots the tokens are not checked; with other roots they establish no trusted time.
    assert time_evidence(TIMESTAMP["record_with_tokens"], None).status == "not checked"
    assert time_evidence(TIMESTAMP["record_with_tokens"], "public").status == "untrusted"


@pytest.mark.skipif(not TIMESTAMP, reason="the timestamp fixture has not been regenerated for ML-DSA")
def test_ml_dsa_signed_token_establishes_no_trusted_time():
    pq = TIMESTAMP["pq"]
    evidence = time_evidence(pq["record_with_token"], pq["tsa_root_pem"])
    assert (evidence.status, evidence.tokens, evidence.trusted_time, evidence.authority) == ("untrusted", 1, None, None)
    assert any("unsupported token algorithm" in warning for warning in evidence.warnings)
    signature = sdpp.parse_record(REFERENCE["record"]).signature
    with pytest.raises(sdpp.EvidenceError, match="unsupported token algorithm"):
        sdpp.verify_timestamp(decode(pq["token_base64"]), signature, pq["tsa_root_pem"])


# --- 5. sdpp-embedded-vectors-00.json -------------------------------------------------------------------------

def embedded_hooks() -> Hooks:
    return Hooks({EMBEDDED["dns_owner"]: {"state": "secure", "txt": [EMBEDDED["dns_txt"]]}}, {})


def content_byte(signed: bytes, unsigned: bytes) -> int:
    """The offset in `signed` of a byte of C (`unsigned`): the middle of the longest run of equal octets with the two
    files aligned at the start or at the end (so not a length field or the block), moved to the next ASCII letter in
    the run when there is one (keeps text formats parseable)."""
    length, start = 0, 0
    for shift in (0, len(signed) - len(unsigned)):
        run = 0
        for i, octet in enumerate(unsigned):
            run = run + 1 if signed[i + shift] == octet else 0
            if run > length:
                length, start = run, i + shift - run + 1
    middle = start + length // 2
    return next((i for i in range(middle, start + length) if chr(signed[i]).isascii() and chr(signed[i]).isalpha()),
                middle)


POSITIVE = [case for case in EMBEDDED.get("cases", []) if "expect" not in case]
BROKEN = [case for case in EMBEDDED.get("cases", []) if "expect" in case]


@cases(EMBEDDED["profiles"] if EMBEDDED else [])
def test_embedded_profile(case):
    data, name = decode(case["input_base64"]), case["filename"]
    assert (sdpp.detect_format(data, name) or "") == case["detect"]
    result = sdpp.sign_file(data, "example.org", "key1", KEY87, filename=name)
    assert result.mode == case["mode"]
    assert (sdpp.strip_embedded(result.file, name) if result.sidecar is None else result.file) == data
    assert sdpp.verify_offline(result.file, filename=name, sidecar=result.sidecar)[0].valid


@cases(POSITIVE)
def test_embedded_vector(case):
    binding, filename = case["binding"], case["filename"]
    unsigned, signed = decode(case["unsigned_base64"]), decode(case["signed_base64"])
    payload = "".join(record + "\n" for record in case["records"]).encode("ascii")
    assert b64(hashlib.sha512(unsigned).digest()) == case["content_sha512_base64"]
    assert sdpp.detect_format(signed, filename) == sdpp.detect_format(unsigned, filename) == binding
    found = sdpp.extract_embedded(signed, filename)
    assert (found.format, found.content, found.payload) == (binding, unsigned, payload)
    assert sdpp.strip_embedded(signed, filename) == unsigned
    offline = sdpp.verify_offline(signed, filename=filename)
    assert len(offline) == len(case["records"]) and all(r.valid for r in offline)
    report = embedded_hooks().verify(signed, filename=filename)
    assert report.binding == binding and statuses(report) == [sdpp.VERIFIED_DNSSEC] * len(case["records"])

    # The container encoding is shared: embedding the same records reproduces the file byte for byte.
    assert embed.rewrite(unsigned, filename, embed.extract(unsigned, filename), payload) == signed
    # Hedged re-signing gives the same length and the same text up to each "b=".
    resigned = unsigned
    for line in case["records"]:
        record = sdpp.parse_record(line)
        assert record.public_key == sdpp.public_key(KEY87)
        resigned = sdpp.sign_embedded(resigned, record.domain, record.selector, KEY87, source=record.source,
                                      time=record.time, filename=filename)
    assert len(resigned) == len(signed)
    lines = sdpp.extract_embedded(resigned, filename).payload.decode("ascii").splitlines()
    assert [line[:line.index("; b=")] for line in lines] == [r[:r.index("; b=")] for r in case["records"]]
    assert statuses(embedded_hooks().verify(resigned, filename=filename)) == statuses(report)

    changed = flip(signed, content_byte(signed, unsigned))
    try:
        damaged = sdpp.extract_embedded(changed, filename)
    except sdpp.FormatError:  # the container's own integrity check (a PNG chunk CRC) caught the change
        pass
    else:
        assert damaged.payload == payload and sum(a != b for a, b in zip(damaged.content, unsigned)) == 1
    assert set(statuses(embedded_hooks().verify(changed, filename=filename))) == {sdpp.INVALID}


@cases(BROKEN)
def test_embedded_negative_vector(case):
    signed = decode(case["signed_base64"])
    hooks = embedded_hooks()
    report = hooks.verify(signed, filename=case["filename"])
    assert statuses(report) == [case["expect"]] and report.binding == case["binding"]
    assert hooks.names == []
    with pytest.raises(sdpp.FormatError):
        sdpp.extract_embedded(signed, case["filename"])
