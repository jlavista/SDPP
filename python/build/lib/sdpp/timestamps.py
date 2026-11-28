"""Offline RFC 3161 operations. Only caller-supplied TSA roots confer trust."""

import asyncio
from calendar import timegm
from collections.abc import Sequence
from datetime import timedelta
import hashlib
import secrets

from asn1crypto import cms, tsp, x509
from cryptography import x509 as crypto_x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding
from pyhanko.sign.general import check_ess_certid
from pyhanko.sign.validation.generic_cms import extract_signer_info, validate_tst_signed_data
from pyhanko.sign.validation.status import TimestampSignatureStatus
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.errors import PathError, ValidationError

from .core import EvidenceError, MAX_RECORD, TimestampValidator


def load_roots(pem: bytes) -> list[x509.Certificate]:
    roots = [x509.Certificate.load(c.public_bytes(Encoding.DER))
             for c in crypto_x509.load_pem_x509_certificates(pem)]
    if not roots:
        raise ValueError("Supply at least one independently trusted TSA CA certificate in PEM format")
    return roots


def request(signature: bytes) -> bytes:
    if len(signature) != 64:
        raise ValueError("Expected a decoded Ed25519 signature")
    return tsp.TimeStampReq({
        "version": "v1", "cert_req": True, "nonce": secrets.randbits(128),
        "message_imprint": {"hash_algorithm": {"algorithm": "sha256"},
                            "hashed_message": hashlib.sha256(signature).digest()},
    }).dump()


def _info(token: cms.ContentInfo) -> tuple[cms.SignedData, tsp.TSTInfo]:
    if token["content_type"].native != "signed_data":
        raise EvidenceError("Expected a CMS SignedData timestamp token")
    sd = token["content"]
    enc = sd["encap_content_info"]
    if enc["content_type"].native != "tst_info" or not enc["content"]:
        raise EvidenceError("Token does not contain TSTInfo")
    info = tsp.TSTInfo.load(bytes(enc["content"]), strict=True)
    if info["version"].native != "v1" or info["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha256":
        raise EvidenceError("Expected version 1 TSTInfo with a SHA-256 imprint")
    if any(ext["critical"].native for ext in info["extensions"]):
        raise EvidenceError("Unsupported critical TSTInfo extension")
    return sd, info


def validator(roots: Sequence[x509.Certificate]) -> TimestampValidator:
    if not roots:
        raise ValueError("No TSA trust anchor supplied")

    def validate(raw: bytes, signature: bytes) -> tuple[int, str]:
        try:
            if not 0 < len(raw) <= MAX_RECORD or len(signature) != 64:
                raise EvidenceError("Unexpected token or signature size")
            sd, info = _info(cms.ContentInfo.load(raw, strict=True))
            imprint = hashlib.sha256(signature).digest()
            if info["message_imprint"]["hashed_message"].native != imprint:
                raise EvidenceError("Timestamp imprint does not match the SDPP signature")
            attrs = extract_signer_info(sd)["signed_attrs"]
            ess = [attr for attr in attrs if attr["type"].native in ("signing_certificate", "signing_certificate_v2")]
            if not ess or len({attr["type"].native for attr in ess}) != len(ess):
                raise EvidenceError("Missing or repeated signing-certificate attribute")
            moment = info["gen_time"].native
            context = ValidationContext(trust_roots=roots, moment=moment, allow_fetching=False,
                                        time_tolerance=timedelta(0), revocation_mode="soft-fail")
            status = TimestampSignatureStatus(**asyncio.run(validate_tst_signed_data(sd, context, lambda _: imprint)))
            if not status.trusted:
                raise EvidenceError("TSA signature or certification path did not validate")
            leaf = status.signing_cert
            if ("extended_key_usage" not in leaf.critical_extensions or
                    leaf.extended_key_usage_value.native != ["time_stamping"]):
                raise EvidenceError("TSA signer must have critical, exclusive timestamp-signing EKU")
            if leaf.key_usage_value is not None and not (leaf.key_usage_value.native & {"digital_signature", "non_repudiation"}):
                raise EvidenceError("TSA key usage does not permit signing")
            name = info["tsa"]
            if name.native is not None and not (
                    (name.name == "directory_name" and name.chosen == leaf.subject) or
                    any(name.untag().dump() == san.dump() for san in (leaf.subject_alt_name_value or []))):
                raise EvidenceError("TSA name does not identify signer")
            path = list(status.validation_path.iter_certs(include_root=True))
            if any(not c.not_valid_before <= moment <= c.not_valid_after for c in path):
                raise EvidenceError("TSA certificate path not valid at genTime")
            for attr in ess:
                if len(attr["values"]) != 1:
                    raise EvidenceError("Invalid signing-certificate attribute")
                ids = attr["values"][0]["certs"]
                if (not ids or not check_ess_certid(leaf, ids[0]) or
                        any(not any(check_ess_certid(c, ref) for c in path) for ref in list(ids)[1:])):
                    raise EvidenceError("Signing-certificate identifier does not match TSA path")
            return timegm(moment.utctimetuple()), leaf.subject.human_friendly
        except EvidenceError:
            raise
        except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError, NotImplementedError,
                UnsupportedAlgorithm, PathError, ValidationError) as exc:
            raise EvidenceError(f"Unusable RFC 3161 evidence: {exc}") from exc

    return validate


def response_token(response: bytes, query: bytes, signature: bytes) -> bytes:
    try:
        req = tsp.TimeStampReq.load(query, strict=True)
        reply = tsp.TimeStampResp.load(response, strict=True)
        if reply["status"]["status"].native not in ("granted", "granted_with_mods"):
            raise EvidenceError("The authority did not grant the timestamp request")
        token = reply["time_stamp_token"]
        _, info = _info(token)
        if (req["version"].native != "v1" or not req["cert_req"].native or req["nonce"].native is None
                or req["nonce"].native != info["nonce"].native
                or req["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha256"
                or req["message_imprint"]["hashed_message"].native != hashlib.sha256(signature).digest()
                or (req["req_policy"].native is not None and req["req_policy"].native != info["policy"].native)):
            raise EvidenceError("Timestamp request, response nonce, policy or selected signature does not match")
        return token.dump()
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError, RecursionError) as exc:
        raise EvidenceError(f"Invalid timestamp exchange: {exc}") from exc
