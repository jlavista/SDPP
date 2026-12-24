"""Offline RFC 3161 operations with SHA-512 imprints (draft-lavista-sdpp-evidence-03, "Timestamps"). Only caller-supplied TSA
roots confer trust. Tokens signed with ML-DSA or SLH-DSA are not supported here and establish no trusted time."""

from __future__ import annotations

import asyncio
from calendar import timegm
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import re
import secrets

from asn1crypto import cms, tsp, x509
from cryptography import x509 as crypto_x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding
from pyhanko.sign.general import check_ess_certid
from pyhanko.sign.validation.generic_cms import validate_tst_signed_data
from pyhanko.sign.validation.status import TimestampSignatureStatus
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.errors import PathError, ValidationError

from .core import (MAX_LINE, NO_TIMESTAMP_BEFORE_CUTOFF, EvidenceError, FormatError, Record, TimeEvidence,
                   TimestampEvidence, decode64, signing_input)
from .public_tsa_roots import PUBLIC_TSA_ROOTS_VERSION
from .live_dnssec import Capture

# id-ml-dsa-44/65/87, id-slh-dsa-*, id-hash-ml-dsa-* and id-hash-slh-dsa-* (NIST CSOR sigAlgs arc .17-.46).
PQ_SIGNATURE_OIDS = frozenset(f"2.16.840.1.101.3.4.3.{n}" for n in range(17, 47))
UNSUPPORTED_TOKEN_ALGORITHM = "unsupported token algorithm"

# pyHanko logs expected validation failures (with tracebacks) at WARNING; without this handler Python's last-resort
# handler would print them to stderr. Applications that configure logging still receive them.
for _logger in ("pyhanko", "pyhanko_certvalidator"):
    logging.getLogger(_logger).addHandler(logging.NullHandler())


@dataclass(frozen=True)
class TimestampProof:
    """A token that passed: `time` (genTime, Unix seconds), `authority` (the TSA subject) and `not_after` (the earliest
    certificate notAfter in the validated path, Unix seconds)."""
    time: int
    authority: str
    not_after: int
    accuracy_ms: float | None = None
    anchor_sha256: str = ""
    trust_source: str = "user-supplied"
    trust_version: str | None = None


class _PublicRoots(list[x509.Certificate]):
    """Only the explicit public selector uses this type, never an uploaded copy of the PEM."""


def load_roots(pem: bytes | str) -> list[x509.Certificate]:
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    try:
        roots = [x509.Certificate.load(c.public_bytes(Encoding.DER))
                 for c in crypto_x509.load_pem_x509_certificates(pem)]
    except ValueError as exc:
        raise ValueError(f"Invalid TSA root PEM bundle: {exc}") from exc
    if not roots:
        raise ValueError("Supply at least one independently trusted TSA CA certificate in PEM format")
    return roots


def request(target: bytes) -> bytes:
    """DER TimeStampReq v1: SHA-512 imprint of `target`, a 128-bit random nonce, certReq TRUE."""
    if not target:
        raise ValueError("Nothing to timestamp")
    return tsp.TimeStampReq({
        "version": "v1", "cert_req": True, "nonce": secrets.randbits(128),
        "message_imprint": {"hash_algorithm": {"algorithm": "sha512"},
                            "hashed_message": hashlib.sha512(target).digest()},
    }).dump()


def request_imprint(query: bytes) -> bytes:
    """The SHA-512 imprint of a TimeStampReq built by `request`."""
    try:
        req = tsp.TimeStampReq.load(query, strict=True)
        if (req["version"].native != "v1" or req["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha512"
                or not req["cert_req"].native or req["nonce"].native is None):
            raise EvidenceError("Expected a version 1 TimeStampReq with a SHA-512 imprint, a nonce and certReq")
        imprint = req["message_imprint"]["hashed_message"].native
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError) as exc:
        raise EvidenceError(f"Invalid timestamp request: {exc}") from exc
    if len(imprint) != 64:
        raise EvidenceError("Invalid timestamp request imprint")
    return imprint


def _info(token: cms.ContentInfo) -> tuple[cms.SignedData, tsp.TSTInfo]:
    if token["content_type"].native != "signed_data":
        raise EvidenceError("Expected a CMS SignedData timestamp token")
    sd = token["content"]
    enc = sd["encap_content_info"]
    if enc["content_type"].native != "tst_info" or not enc["content"]:
        raise EvidenceError("Token does not contain TSTInfo")
    info = tsp.TSTInfo.load(bytes(enc["content"]), strict=True)
    if info["version"].native != "v1" or info["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha512":
        raise EvidenceError("Expected version 1 TSTInfo with a SHA-512 imprint")
    if any(ext["critical"].native for ext in info["extensions"]):
        raise EvidenceError("Unsupported critical TSTInfo extension")
    return sd, info


def _parse(raw: bytes) -> tuple[cms.SignedData, tsp.TSTInfo]:
    if not 0 < len(raw) <= MAX_LINE:
        raise EvidenceError("Unexpected token size")
    try:
        return _info(cms.ContentInfo.load(raw, strict=True))
    except EvidenceError:
        raise
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError) as exc:
        raise EvidenceError(f"Undecodable RFC 3161 token: {exc}") from exc


def token_imprint(raw: bytes) -> bytes:
    """The SHA-512 `hashedMessage` of a token (used to classify direct and renewal tokens)."""
    _, info = _parse(raw)
    return info["message_imprint"]["hashed_message"].native


def _unix(moment: datetime) -> int:
    return timegm(moment.utctimetuple())


def _run(coroutine):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)
    with ThreadPoolExecutor(1) as pool:
        return pool.submit(asyncio.run, coroutine).result()


def _validate(raw: bytes, target: bytes, roots: Sequence[x509.Certificate]) -> tuple[TimestampProof, datetime]:
    if not roots:
        raise EvidenceError("No TSA trust anchor supplied")
    if not target:
        raise EvidenceError("Unexpected timestamp target")
    sd, info = _parse(raw)
    try:
        imprint = hashlib.sha512(target).digest()
        if info["message_imprint"]["hashed_message"].native != imprint:
            raise EvidenceError("Timestamp imprint does not match its target")
        signers = list(sd["signer_infos"])
        if len(signers) != 1:
            raise EvidenceError("Expected exactly one token signer")
        if signers[0]["signature_algorithm"]["algorithm"].dotted in PQ_SIGNATURE_OIDS:
            raise EvidenceError(UNSUPPORTED_TOKEN_ALGORITHM)
        attrs = signers[0]["signed_attrs"]
        ess = [attr for attr in attrs if attr["type"].native in ("signing_certificate", "signing_certificate_v2")]
        if not ess or len({attr["type"].native for attr in ess}) != len(ess):
            raise EvidenceError("Missing or repeated signing-certificate attribute")
        moment = info["gen_time"].native
        context = ValidationContext(trust_roots=list(roots), moment=moment, allow_fetching=False,
                                    time_tolerance=timedelta(0), revocation_mode="soft-fail")
        status = TimestampSignatureStatus(**_run(validate_tst_signed_data(sd, context, lambda _: imprint)))
        if not (status.intact and status.valid and status.trusted):
            raise EvidenceError("TSA signature or certification path did not validate")
        leaf = status.signing_cert
        if ("extended_key_usage" not in leaf.critical_extensions or
                leaf.extended_key_usage_value.native != ["time_stamping"]):
            raise EvidenceError("TSA signer must have critical, exclusive timestamp-signing EKU")
        if leaf.key_usage_value is not None and not (
                leaf.key_usage_value.native & {"digital_signature", "non_repudiation"}):
            raise EvidenceError("TSA key usage does not permit signing")
        name = info["tsa"]
        if name.native is not None and not (
                (name.name == "directory_name" and name.chosen == leaf.subject) or
                any(name.untag().dump() == san.dump() for san in (leaf.subject_alt_name_value or []))):
            raise EvidenceError("TSA name does not identify signer")
        path = list(status.validation_path.iter_certs(include_root=True))
        anchor = path[0]
        if not any(c.dump() == anchor.dump() for c in roots):
            raise EvidenceError("TSA did not chain to a configured root")
        if any(not c.not_valid_before <= moment <= c.not_valid_after for c in path):
            raise EvidenceError("TSA certificate path not valid at genTime")
        for attr in ess:
            if len(attr["values"]) != 1:
                raise EvidenceError("Invalid signing-certificate attribute")
            ids = attr["values"][0]["certs"]
            if (not ids or not check_ess_certid(leaf, ids[0]) or
                    any(not any(check_ess_certid(c, ref) for c in path) for ref in list(ids)[1:])):
                raise EvidenceError("Signing-certificate identifier does not match TSA path")
        not_after = min(_unix(c.not_valid_after) for c in path)
        public = isinstance(roots, _PublicRoots)
        return TimestampProof(_unix(moment), leaf.subject.human_friendly, not_after, _accuracy_ms(info),
                              anchor.sha256.hex(), "built-in" if public else "user-supplied",
                              PUBLIC_TSA_ROOTS_VERSION if public else None), moment
    except EvidenceError:
        raise
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError, NotImplementedError,
            UnsupportedAlgorithm, PathError, ValidationError) as exc:
        raise EvidenceError(f"Unusable RFC 3161 evidence: {exc}") from exc


def verify_token(raw: bytes, target: bytes, roots: Sequence[x509.Certificate]) -> TimestampProof:
    """Validate one DER token whose imprint must be SHA-512(`target`)."""
    return _validate(raw, target, roots)[0]


def joint_target(record: Record, binding: str, wire: bytes) -> bytes:
    return (b"SDPP-DNSSEC1\0" + hashlib.sha512(signing_input(record.unsigned, binding)).digest()
            + hashlib.sha512(record.signature).digest() + hashlib.sha512(wire).digest())


def _direct_targets(record: Record, binding: str) -> dict[bytes, bytes]:
    signature_hash = hashlib.sha512(record.signature).digest()
    targets = {signature_hash: record.signature}
    for name, value in record.evidence:
        if name != "dns":
            continue
        try:
            dns = decode64(value)
        except FormatError:
            continue
        if len(dns) <= 16_384:
            joint = joint_target(record, binding, dns)
            targets[hashlib.sha512(joint).digest()] = joint
    return targets


def evaluate(record: Record, roots: Sequence[x509.Certificate] | None, binding: str = "detached") -> TimeEvidence:
    """The time evidence of a record whose digest and signature already verified (draft "Verification of
    timestamps"). `roots` None means timestamps are not checked."""
    tokens = record.timestamp_tokens
    if not tokens:
        return TimeEvidence("absent", 0)
    if roots is None:
        return TimeEvidence("not checked", len(tokens))
    targets = _direct_targets(record, binding)
    decoded: list[bytes | None] = []
    passed: list[tuple[TimestampProof, datetime] | None] = []
    proofs: list[TimestampEvidence] = []
    direct: list[tuple[TimestampProof, datetime]] = []
    renewals: list[tuple[TimestampProof, datetime]] = []
    chains: list[str] = []
    warnings: list[str] = []
    for index, token in enumerate(tokens, 1):
        result = None
        try:
            raw = decode64(token)
        except FormatError:
            raw = None
            warnings.append(f"Timestamp {index}: not canonical Base64; ignored")
        decoded.append(raw)
        if raw is not None:
            previous = decoded[index - 2] if index > 1 else None
            try:
                imprint = token_imprint(raw)
                if imprint in targets:
                    result = _validate(raw, targets[imprint], roots)
                    direct.append(result)
                    chains.append(str(index))
                elif previous is not None and imprint == hashlib.sha512(previous).digest():
                    covered = passed[index - 2]
                    if covered is None:
                        raise EvidenceError("it renews a token that did not pass")
                    result = _validate(raw, previous, roots)
                    if result[1] < covered[1]:
                        warnings.append(f"Timestamp {index} renews timestamp {index - 1} but has an earlier time; "
                                        "ignored")
                        result = None
                    else:
                        renewals.append(result)
                        chains[-1] += f" -> {index}"
                else:
                    raise EvidenceError("its imprint covers neither the signature nor the preceding token")
            except EvidenceError as exc:
                result = None
                warnings.append(f"Timestamp {index}: {exc}; no trusted time")
        passed.append(result)
        if result is not None:
            proof = result[0]
            proofs.append(TimestampEvidence(index, imprint not in targets, proof.time, proof.authority,
                                            proof.anchor_sha256, proof.trust_source, proof.trust_version))
    if not direct:
        return TimeEvidence("untrusted", len(tokens), warnings=tuple(warnings))
    if len(chains) > 1:
        warnings.append("Independent timestamp chains (token numbers): " + "; ".join(chains))
    original = min(direct, key=lambda r: r[1])[0]
    renewed = max(renewals, key=lambda r: r[1])[0] if renewals else None
    latest = max((r for r in passed if r is not None), key=lambda r: r[1])[0]
    return TimeEvidence("trusted", len(tokens), original.time, original.authority,
                        renewed.time if renewed else None, renewed.authority if renewed else None,
                        latest.not_after, tuple(warnings), original.accuracy_ms, tuple(proofs))


GEN_TIME_FORM = re.compile(rb"([0-9]{14})(?:\.([0-9]*[1-9]))?Z")


def _accuracy_ms(info: tsp.TSTInfo) -> float | None:
    bounds = _time_bounds(info)
    return None if bounds is None else bounds[1]


def _upper_bound(info: tsp.TSTInfo) -> datetime | None:
    bounds = _time_bounds(info)
    return None if bounds is None else bounds[0]


def _time_bounds(info: tsp.TSTInfo) -> tuple[datetime, float, datetime] | None:
    """T_high = genTime + accuracy at full precision (fractions finer than a microsecond round up), or None when the
    token omits accuracy."""
    try:
        accuracy = info["accuracy"].native
        if accuracy is None:
            return None
        seconds, millis, micros = (accuracy[name] for name in ("seconds", "millis", "micros"))
        if ((seconds is not None and seconds < 0) or (millis is not None and not 1 <= millis <= 999)
                or (micros is not None and not 1 <= micros <= 999)):
            raise EvidenceError("Invalid TSTInfo accuracy")
        m = GEN_TIME_FORM.fullmatch(info["gen_time"].contents)
        if not m:
            raise EvidenceError("genTime is not in the RFC 3161 form YYYYMMDDhhmmss[.f]Z")
        fraction = (m[2] or b"").decode()
        floor = (datetime.strptime(m[1].decode(), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
                 + timedelta(microseconds=int(fraction[:6].ljust(6, "0"))))
        ceil = floor + timedelta(microseconds=1 if fraction[6:].strip("0") else 0)
        delta = timedelta(seconds=seconds or 0, milliseconds=millis or 0, microseconds=micros or 0)
        return ceil + delta, (seconds or 0) * 1000 + (millis or 0) + (micros or 0) / 1000, floor - delta
    except EvidenceError:
        raise
    except (ValueError, TypeError, LookupError, OverflowError) as exc:
        raise EvidenceError(f"Unusable genTime or accuracy: {exc}") from exc


def check_archive_interval(token: bytes, capture: Capture) -> None:
    bounds = _time_bounds(_parse(token)[1])
    if bounds is None:
        raise EvidenceError("Timestamp omits accuracy; cannot establish the DNSSEC validity window")
    upper, _, lower = bounds
    end = timegm(upper.utctimetuple()) + int(bool(upper.microsecond))
    if timegm(lower.utctimetuple()) < capture.start or end > capture.end:
        raise EvidenceError("DNSSEC chain does not cover the full timestamp interval")
    if capture.cutoff is not None and end > capture.cutoff:
        raise EvidenceError("Timestamp exceeds the key retirement cutoff")


def cutoff_problem(record: Record, roots: Sequence[x509.Certificate], not_after: int, binding: str = "detached") -> str | None:
    """None when a token over the signature passes and establishes T_high <= `not_after`, a key record's `na`
    retirement cutoff (draft "Key records"); otherwise why not. Renewal tokens, and tokens that omit accuracy, never
    qualify."""
    cutoff = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=not_after)
    targets = _direct_targets(record, binding)
    passed = exceeded = False
    for token in record.timestamp_tokens:
        try:
            raw = decode64(token)
            imprint = token_imprint(raw)
            if imprint not in targets:
                continue
            _validate(raw, targets[imprint], roots)
            upper = _upper_bound(_parse(raw)[1])
        except (FormatError, EvidenceError):
            continue
        passed = True
        if upper is not None and upper <= cutoff:
            return None
        exceeded = exceeded or upper is not None
    if not passed:
        return NO_TIMESTAMP_BEFORE_CUTOFF
    if exceeded:
        return "trusted timestamp exceeds retirement cutoff"
    return "the RFC 3161 timestamp omits accuracy (unknown uncertainty)"


def response_token(response: bytes, query: bytes, target: bytes) -> bytes:
    """The DER TimeStampToken of a granted response that answers `query` for `target`."""
    try:
        req = tsp.TimeStampReq.load(query, strict=True)
        reply = tsp.TimeStampResp.load(response, strict=True)
        if reply["status"]["status"].native not in ("granted", "granted_with_mods"):
            raise EvidenceError("The authority did not grant the timestamp request")
        token = reply["time_stamp_token"]
        if token.native is None:
            raise EvidenceError("The response carries no timestamp token")
        _, info = _info(token)
        if (req["version"].native != "v1" or not req["cert_req"].native or req["nonce"].native is None
                or req["nonce"].native != info["nonce"].native
                or req["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha512"
                or req["message_imprint"]["hashed_message"].native != hashlib.sha512(target).digest()
                or info["message_imprint"]["hashed_message"].native != hashlib.sha512(target).digest()
                or (req["req_policy"].native is not None and req["req_policy"].native != info["policy"].native)):
            raise EvidenceError("Timestamp request, response nonce, imprint or policy does not match")
        raw = token.dump()
    except EvidenceError:
        raise
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError) as exc:
        raise EvidenceError(f"Invalid timestamp exchange: {exc}") from exc
    if len(raw) > MAX_LINE:
        raise EvidenceError("Timestamp token is too large")
    return raw
