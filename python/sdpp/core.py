import base64
import binascii
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from typing import Literal

import idna
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from nacl.bindings import crypto_core_ed25519_add
from nacl.exceptions import RuntimeError as SodiumError
from rfc3986_validator import validate_rfc3986

MAX_RECORD = 32768
MAX_SIDECAR = 32 * (MAX_RECORD + 1)
MAX_LOOKUPS = 8
L = 2**252 + 27742317777372353535851937790883648493
IDENTITY = b"\x01" + bytes(31)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RECORD = re.compile(
    r"v=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); "
    r"p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)"
)
KEY_PREFIX = "v=SDPP1; k=ed25519; p="


class FormatError(ValueError):
    pass


class Unsupported(ValueError):
    pass


class DiscoveryError(Exception):
    pass


class Revoked(DiscoveryError):
    pass


class EvidenceError(ValueError):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode64(value: str, size: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise FormatError("Invalid Base64") from exc
    if (size is not None and len(raw) != size) or b64(raw) != value:
        raise FormatError("Wrong length or noncanonical Base64")
    return raw


def owner(domain: str, selector: str) -> str:
    labels = domain.split(".")
    name = f"{selector}._sdpp.{domain}"
    if (len(labels) < 2 or not all(LABEL.fullmatch(s) for s in [selector, *labels])
            or len(name) > 253):
        raise FormatError("Invalid domain or selector")
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):
        raise FormatError("Signing domain cannot be a numeric host")
    if any(s.startswith("xn--") for s in labels):
        try:
            if idna.encode(idna.decode(domain)).decode("ascii") != domain:
                raise FormatError("Noncanonical IDNA domain")
        except idna.IDNAError as exc:
            raise FormatError("Invalid IDNA domain") from exc
    return name


def check_source(uri: str) -> None:
    try:
        parsed = urlsplit(uri)
        valid = (all("!" <= c <= "~" for c in uri) and validate_rfc3986(uri, rule="URI")
                 and parsed.scheme in ("http", "https") and parsed.hostname
                 and "@" not in parsed.netloc)
    except ValueError as exc:
        raise FormatError("Invalid source URI") from exc
    if not valid:
        raise FormatError("Expected an absolute HTTP(S) source URI without userinfo")


@dataclass(frozen=True)
class Record:
    domain: str
    selector: str
    public_key: bytes
    timestamp: int
    digest: bytes
    signature: bytes
    unsigned: str
    tokens: tuple[str, ...]


def parse(line: str) -> Record:
    if len(line) > MAX_RECORD:
        raise FormatError("Record exceeds 32768 octets")
    version = re.fullmatch(r"v=([1-9][0-9]{0,3})(?:; [ -~]+)?", line)
    if not version:
        raise FormatError("Malformed version envelope")
    if version[1] != "1":
        raise Unsupported("Unsupported SDPP version")
    signed, *tokens = line.split("; tst=")
    match = RECORD.fullmatch(signed)
    if not match or any(not re.fullmatch(r"[!-:<-~]+", value) for value in tokens):
        raise FormatError("Malformed SDPP record")
    domain, selector, p, timestamp, url, bh, sig = match.groups()
    owner(domain, selector)
    if int(timestamp) > 253402300799:
        raise FormatError("Timestamp out of range")
    if url is not None:
        try:
            raw = base64.urlsafe_b64decode(url + "=" * (-len(url) % 4))
            if base64.urlsafe_b64encode(raw).decode().rstrip("=") != url:
                raise FormatError("Noncanonical source URI encoding")
            check_source(raw.decode("ascii"))
        except (binascii.Error, UnicodeError) as exc:
            raise FormatError("Invalid source URI encoding") from exc
    public_key, digest, signature = decode64(p, 32), decode64(bh, 32), decode64(sig, 64)
    return Record(domain, selector, public_key, int(timestamp), digest, signature, signed[:-len(sig)], tuple(tokens))


BINDING = re.compile(r"[a-z][a-z0-9-]{0,31}")


def message(unsigned: str, binding: str = "detached") -> bytes:
    if not BINDING.fullmatch(binding):
        raise ValueError("Invalid binding identifier")
    return hashlib.sha256(b"SDPP1\0" + binding.encode("ascii") + b"\0" + unsigned.encode("ascii")).digest()


def sign_line(digest: bytes, key: Ed25519PrivateKey, domain: str, selector: str,
              timestamp: int, source: str | None = None, binding: str = "detached") -> bytes:
    """Return one canonical record line (without LF) for content digest `digest`."""
    owner(domain, selector)
    url = ""
    if source is not None:
        check_source(source)
        url = "; u=" + base64.urlsafe_b64encode(source.encode("ascii")).decode().rstrip("=")
    p = b64(key.public_key().public_bytes_raw())
    unsigned = f"v=1; a=ed25519-sha256; d={domain}; s={selector}; p={p}; t={timestamp}{url}; bh={b64(digest)}; b="
    line = unsigned + b64(key.sign(message(unsigned, binding)))
    parse(line)
    return line.encode("ascii")


def sign(digest: bytes, key: Ed25519PrivateKey, domain: str, selector: str,
         timestamp: int, source: str | None = None) -> bytes:
    return sign_line(digest, key, domain, selector, timestamp, source) + b"\n"


def canonical_point(point: bytes) -> bool:
    if len(point) != 32:
        return False
    try:
        return crypto_core_ed25519_add(point, IDENTITY) == point
    except SodiumError:
        return False


def valid_key(key: bytes) -> bool:
    if not canonical_point(key):
        return False
    # Test [8]P, not prime-subgroup membership, for both A and R.
    point = key
    for _ in range(3):
        point = crypto_core_ed25519_add(point, point)
    return point != IDENTITY


def strict_verify(key: bytes, signature: bytes, msg: bytes) -> bool:
    if (not valid_key(key) or len(signature) != 64 or not valid_key(signature[:32])
            or int.from_bytes(signature[32:], "little") >= L):
        return False
    try:
        # OpenSSL's Ed25519 verification checks the unmultiplied equation.
        Ed25519PublicKey.from_public_bytes(key).verify(signature, msg)
    except InvalidSignature:
        return False
    return True


def key_from_txt(records: tuple[str, ...]) -> bytes:
    candidates = [s for s in records if re.match(r"^v=SDPP1(?:;|$)", s)]
    if len(candidates) != 1:
        raise DiscoveryError("Expected exactly one SDPP key record")
    text = candidates[0]
    if not text.startswith(KEY_PREFIX):
        raise DiscoveryError("Malformed DNS key record")
    if text == KEY_PREFIX:
        raise Revoked("DNS explicitly revokes this selector (empty p=)")
    try:
        key = decode64(text[len(KEY_PREFIX):], 32)
    except FormatError as exc:
        raise DiscoveryError("Malformed DNS public key") from exc
    if not valid_key(key):
        raise DiscoveryError("Invalid DNS public key")
    return key


def key_from_https(body: bytes) -> bytes:
    text = body.removesuffix(b"\r\n") if body.endswith(b"\r\n") else body.removesuffix(b"\n")
    try:
        return decode64(text.decode("ascii"), 32)
    except (UnicodeError, FormatError) as exc:
        raise DiscoveryError("Invalid publisher HTTPS public key") from exc


@dataclass(frozen=True)
class Answer:
    txt: tuple[str, ...]
    state: Literal["secure", "insecure", "indeterminate"]


TimestampValidator = Callable[[bytes, bytes], tuple[int, str]]


@dataclass(frozen=True)
class TimeEvidence:
    status: Literal["absent", "not checked", "untrusted", "trusted"]
    tokens: int
    trusted_time: int | None = None
    authority: str | None = None


def check_time(record: Record, validate: TimestampValidator | None) -> TimeEvidence:
    if not record.tokens:
        return TimeEvidence("absent", 0)
    if validate is None:
        return TimeEvidence("not checked", len(record.tokens))
    best = None
    for token in dict.fromkeys(record.tokens):
        try:
            proof = validate(decode64(token), record.signature)
        except (FormatError, EvidenceError):
            continue
        if best is None or proof[0] < best[0]:
            best = proof
    return (TimeEvidence("trusted", len(record.tokens), *best) if best is not None
            else TimeEvidence("untrusted", len(record.tokens)))


@dataclass
class Result:
    status: str
    reason: str
    domain: str | None = None
    selector: str | None = None
    timestamp: int | None = None
    time_evidence: TimeEvidence | None = None


@dataclass
class Report:
    records: list[Result] = field(default_factory=list)
    key_lookups: int = 0
    https_lookups: int = 0


def split_sidecar(sidecar: bytes) -> list[bytes]:
    if not 0 < len(sidecar) <= MAX_SIDECAR or not sidecar.endswith(b"\n"):
        raise FormatError("Invalid detached framing")
    lines = sidecar[:-1].split(b"\n")
    if len(lines) > 32 or not all(len(line) <= MAX_RECORD and re.fullmatch(rb"[ -~]+", line) for line in lines):
        raise FormatError("Invalid detached framing")
    return lines


def verify(digest: bytes, sidecar: bytes | None, resolve: Callable[[str], Answer],
           confirm: Callable[[str, str], bytes], validate_timestamp: TimestampValidator | None = None,
           binding: str = "detached") -> Report:
    if sidecar is None:
        return Report([Result("Unsigned", "No detached signature supplied" if binding == "detached"
                              else "No embedded signature found")])
    try:
        lines = split_sidecar(sidecar)
    except FormatError as exc:
        return Report([Result("Invalid", str(exc))])
    report = Report()
    answers: dict[str, Answer | DiscoveryError] = {}
    confirmations: dict[str, bytes | DiscoveryError] = {}
    for line in lines:
        try:
            record = parse(line.decode("ascii"))
        except (FormatError, Unsupported) as exc:
            report.records.append(Result("Unable to verify" if isinstance(exc, Unsupported) else "Invalid", str(exc)))
            continue
        meta = (record.domain, record.selector, record.timestamp)
        if digest != record.digest:
            report.records.append(Result("Invalid", "Content digest mismatch", *meta))
            continue
        if not strict_verify(record.public_key, record.signature, message(record.unsigned, binding)):
            report.records.append(Result("Invalid", "Signature does not match the enclosed key", *meta))
            continue
        evidence = check_time(record, validate_timestamp)
        name = owner(record.domain, record.selector)
        try:
            if name not in answers:
                if report.key_lookups >= MAX_LOOKUPS:
                    raise DiscoveryError("Lookup limit reached")
                report.key_lookups += 1
                try:
                    answers[name] = resolve(name)
                except DiscoveryError as exc:
                    answers[name] = exc
            answer = answers[name]
            if isinstance(answer, DiscoveryError):
                raise answer
            if answer.state not in ("secure", "insecure"):
                raise DiscoveryError("DNSSEC state is indeterminate; no publisher lookup")
            key = key_from_txt(answer.txt)
            if key != record.public_key:
                raise DiscoveryError("DNS key disagrees with the enclosed key")
            if answer.state == "secure":
                report.records.append(Result("Verified (DNSSEC)", "Enclosed key matches DNSSEC-authenticated TXT", *meta, evidence))
            else:
                if name not in confirmations:
                    report.https_lookups += 1
                    try:
                        confirmations[name] = confirm(record.domain, record.selector)
                    except DiscoveryError as exc:
                        confirmations[name] = exc
                public = confirmations[name]
                if isinstance(public, DiscoveryError):
                    raise public
                if public != key:
                    raise DiscoveryError("Publisher HTTPS key disagrees with DNS and the enclosed key")
                report.records.append(Result("Verified (DNS + HTTPS)", "Enclosed key matches DNS TXT and publisher HTTPS", *meta, evidence))
        except DiscoveryError as exc:
            report.records.append(Result("Revoked" if isinstance(exc, Revoked) else "Unable to verify", str(exc), *meta, evidence))
    return report
