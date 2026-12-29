"""SDPP version 1 core (draft-lavista-sdpp-05): record grammar and limits, signing input, key records and the
verification procedure. Signatures are pure ML-DSA (FIPS 204, empty context); every hash is SHA-512."""

from __future__ import annotations

import base64
import binascii
from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any, Literal, TYPE_CHECKING
import unicodedata
from urllib.parse import urlsplit

import idna
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from rfc3986_validator import validate_rfc3986

from ._idna_data import BOUNDARIES

if TYPE_CHECKING:
    from .witness import Assessment, Witness

MAX_SIGNED = 65536
MAX_LINE = 131072
MAX_TOKENS = 4
MAX_EVIDENCE = 8
MAX_DNS_EVIDENCE = 1
MAX_RECORDS = 16
MAX_SDPP = 1048576
MAX_SOURCE = 2048
MAX_LOOKUPS = 16
MAX_HTTPS_KEY = 4096
MAX_TIME = 253402300799

VERIFIED_DNSSEC = "Verified (DNSSEC)"
VERIFIED_DNS_HTTPS = "Verified (DNS + HTTPS)"
VERIFIED_DNS = "Verified (DNS, 3 resolvers)"
VERIFIED_PUBLIC_RECORD = "Verified (DNS + public record)"
INVALID = "Invalid"
REVOKED = "Revoked"
UNABLE_TO_VERIFY = "Unable to verify"
UNSIGNED = "Unsigned"
VERIFIED_STATUSES = (VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, VERIFIED_DNS, VERIFIED_PUBLIC_RECORD)
STATUSES = (*VERIFIED_STATUSES, INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED)


@dataclass(frozen=True)
class AlgorithmInfo:
    name: str
    display: str
    oid: str
    public_size: int
    signature_size: int
    expanded_size: int
    k: int
    l: int  # noqa: E741 (FIPS 204 name)
    private_class: type
    public_class: type


ALGORITHM_INFO: dict[str, AlgorithmInfo] = {
    "mldsa87": AlgorithmInfo("mldsa87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592, 4627, 4896, 8, 7,
                             mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    "mldsa65": AlgorithmInfo("mldsa65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952, 3309, 4032, 6, 5,
                             mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
}
ALGORITHMS: tuple[str, ...] = tuple(ALGORITHM_INFO)
DEFAULT_ALGORITHM = "mldsa87"

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BINDING = re.compile(r"[a-z][a-z0-9-]{0,31}")
ALG_NAME = r"[a-z][a-z0-9-]{0,31}"
VERSIONED = re.compile(r"v=([1-9][0-9]{0,3})(?:; [ -~]+)?")
RECORD = re.compile(
    rf"v=1; a=({ALG_NAME}); d=([a-z0-9.-]+); s=([a-z0-9-]+); p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{{0,11}})"
    r"(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)")
EVIDENCE = re.compile(r"[!-:<-~]+")
EVIDENCE_FIELD = re.compile(r"([a-z][a-z0-9-]{0,15})=([!-:<-~]+)")
SIGNED_NAMES = frozenset({"v", "a", "d", "s", "p", "t", "u", "bh", "b"})
KEY_RECORD = re.compile(rf"v=SDPP1; a=({ALG_NAME}); ph=(?:([A-Za-z0-9+/]{{86}}==)(?:; na=(0|[1-9][0-9]{{0,11}}))?)?")
KEY_FILE = re.compile(
    r'\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)",'
    rf'"a":"({ALG_NAME})",'
    r'(?:"p":"([A-Za-z0-9+/=]+)","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?|"ph":"")\}\n')
CANDIDATE = re.compile(r"v=SDPP1(?:;|\Z)")
PRINTABLE_LINE = re.compile(rb"[ -~]+")


class FormatError(ValueError):
    """Malformed record, sidecar or binding framing (`Invalid`)."""


class Unsupported(ValueError):
    """A well-framed future version, an unimplemented algorithm or an unavailable operation."""

    def __init__(self, message: str, *, algorithm: str | None = None, domain: str | None = None,
                 selector: str | None = None, time: int | None = None):
        super().__init__(message)
        self.algorithm, self.domain, self.selector, self.time = algorithm, domain, selector, time


class DiscoveryError(Exception):
    """Key discovery failed (`Unable to verify`)."""


class Revoked(DiscoveryError):
    """The selector is revoked."""


class EvidenceError(ValueError):
    """Unusable RFC 3161 timestamp evidence."""


def algorithm_info(algorithm: str) -> AlgorithmInfo:
    try:
        return ALGORITHM_INFO[algorithm]
    except (KeyError, TypeError):
        raise ValueError(f"Unknown algorithm {algorithm!r}; expected one of {', '.join(ALGORITHMS)}") from None


def private_info(key: Any) -> AlgorithmInfo:
    for info in ALGORITHM_INFO.values():
        if isinstance(key, info.private_class):
            return info
    raise TypeError("Expected an ML-DSA-65 or ML-DSA-87 private key")


def display_algorithm(algorithm: str | None) -> str:
    """`ML-DSA-87 (post-quantum)` for a known algorithm name; the name itself otherwise."""
    info = ALGORITHM_INFO.get(algorithm or "")
    return f"{info.display} (post-quantum)" if info else (algorithm or "unknown")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode64(value: str, size: int | None = None) -> bytes:
    """Strict canonical padded Base64 (round-trips exactly), optionally of an exact decoded size."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise FormatError("Invalid Base64") from exc
    if not raw or (size is not None and len(raw) != size) or b64(raw) != value:
        raise FormatError("Wrong length or noncanonical Base64")
    return raw


def fingerprint(public: bytes) -> bytes:
    """SHA-512 of the raw FIPS 204 public key (1952 octets for ML-DSA-65, 2592 for ML-DSA-87)."""
    return hashlib.sha512(public).digest()


def key_file_stem(ph: str) -> str:
    """The first 100 bits of the canonical, full Base64 SHA-512 digest, in groups of four Base32 symbols."""
    if not isinstance(ph, str) or len(ph) != 88:
        raise FormatError("Expected a full Base64 key fingerprint (ph)")
    prefix = base64.b32encode(decode64(ph, 64))[:20].decode("ascii").lower()
    return "-".join(prefix[i:i + 4] for i in range(0, 20, 4))


def input_domain(value: str) -> str:
    """Map user input once. Never apply this transformation to a received record."""
    if not isinstance(value, str):
        raise FormatError("Invalid domain name")
    try:
        domain = idna.encode(value.strip(), uts46=True, transitional=False, std3_rules=True).decode("ascii")
    except idna.IDNAError as exc:
        raise FormatError("Invalid domain name") from exc
    domain = domain.removesuffix(".")
    owner(domain, "a")
    return domain


def owner(domain: str, selector: str) -> str:
    """The DNS owner name `<selector>._sdpp.<domain>`, validating both."""
    if not isinstance(domain, str) or not isinstance(selector, str):
        raise FormatError("Invalid domain or selector")
    labels = domain.split(".")
    name = f"{selector}._sdpp.{domain}"
    if (len(labels) < 2 or not all(LABEL.fullmatch(s) for s in [selector, *labels])
            or len(name) > 253):
        raise FormatError("Invalid domain or selector")
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):
        raise FormatError("Signing domain cannot be a numeric host")
    if any(s[2:4] == "--" and not s.startswith("xn--") for s in labels):
        raise FormatError("Reserved domain label")
    if any(s.startswith("xn--") for s in labels):
        try:
            decoded = [s[4:].encode("ascii").decode("punycode") if s.startswith("xn--") else s for s in labels]
            if any(bisect_right(BOUNDARIES, ord(c)) % 2 == 0 for s in decoded for c in s):
                raise FormatError("Invalid IDNA domain")
            directions = {unicodedata.bidirectional(c) for s in decoded for c in s}
            if "" in directions:
                raise Unsupported("Unicode 15.0 tables required for this domain")
            if directions & {"R", "AL", "AN"}:
                for s in decoded:
                    idna.check_bidi(s, check_ltr=True)
            if idna.encode(idna.decode(domain)).decode("ascii") != domain:
                raise FormatError("Noncanonical IDNA domain")
        except (idna.IDNAError, UnicodeError) as exc:
            raise FormatError("Invalid IDNA domain") from exc
    return name


def check_source(uri: str) -> None:
    """An absolute ASCII HTTP(S) URI of at most 2048 octets with a host and no userinfo."""
    try:
        parsed = urlsplit(uri)
        valid = (isinstance(uri, str) and 0 < len(uri) <= MAX_SOURCE and all("!" <= c <= "~" for c in uri)
                 and validate_rfc3986(uri, rule="URI") and parsed.scheme in ("http", "https") and parsed.hostname
                 and "@" not in parsed.netloc)
    except (ValueError, TypeError) as exc:
        raise FormatError("Invalid source URI") from exc
    if not valid:
        raise FormatError("Expected an absolute HTTP(S) source URI of at most 2048 octets without userinfo")


def encode_source(uri: str) -> str:
    check_source(uri)
    return base64.urlsafe_b64encode(uri.encode("ascii")).decode("ascii").rstrip("=")


def decode_source(value: str) -> str:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise FormatError("Invalid source URI encoding") from exc
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise FormatError("Noncanonical source URI encoding")
    if len(raw) > MAX_SOURCE:
        raise FormatError("Source URI exceeds 2048 octets")
    try:
        uri = raw.decode("ascii")
    except UnicodeError as exc:
        raise FormatError("Invalid source URI encoding") from exc
    check_source(uri)
    return uri


@dataclass(frozen=True)
class Record:
    """One parsed version 1 record."""
    algorithm: str
    domain: str
    selector: str
    public_key: bytes
    time: int
    digest: bytes
    signature: bytes
    source: str | None
    timestamp_tokens: tuple[str, ...]
    unsigned: str
    evidence: tuple[tuple[str, str], ...] = ()
    """Every unsigned evidence field after `b`, as (name, value) in wire order, including `tst`, `dns`, `wit` and
    unknown names."""


def check_witness_pointer(value: str) -> str:
    match = re.fullmatch(r"([a-z0-9-]{1,16}):([A-Za-z0-9._-]{1,128})", value)
    if not match:
        raise FormatError("Malformed witness pointer")
    identifier, locator = match.groups()
    if identifier == "perma" and not re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", locator):
        raise FormatError("Malformed Perma.cc identifier")
    if identifier in ("ia", "arquivo"):
        if not re.fullmatch(r"[0-9]{14}", locator):
            raise FormatError("Expected a 14-digit UTC witness timestamp")
        try:
            datetime.strptime(locator, "%Y%m%d%H%M%S")
        except ValueError as exc:
            raise FormatError("Invalid UTC witness timestamp") from exc
    return value


def _evidence_tail(line: str) -> tuple[re.Match[str], list[tuple[str, str]]]:
    """(match of the signed part through the `b` value, evidence fields): the tail after `b` is up to eight
    `; name=value` fields, at most four `tst`, four `wit` and one `dns`; other names are kept but not
    interpreted here."""
    marker = line.find("; b=")
    tail = -1 if marker < 0 else line.find("; ", marker + 4)
    signed = line if tail < 0 else line[:tail]
    fields = [] if tail < 0 else line[tail + 2:].split("; ")
    match = RECORD.fullmatch(signed)
    if not match:
        raise FormatError("Malformed SDPP record")
    if len(signed) > MAX_SIGNED:
        raise FormatError(f"Signed part exceeds {MAX_SIGNED} octets")
    if len(fields) > MAX_EVIDENCE:
        raise FormatError(f"More than {MAX_EVIDENCE} evidence fields")
    evidence = []
    for field in fields:
        found = EVIDENCE_FIELD.fullmatch(field)
        if not found or found[1] in SIGNED_NAMES:
            raise FormatError("Malformed evidence field")
        if found[1] == "wit":
            check_witness_pointer(found[2])
        evidence.append((found[1], found[2]))
    names = [name for name, _ in evidence]
    if names.count("tst") > MAX_TOKENS:
        raise FormatError(f"More than {MAX_TOKENS} tst fields")
    if names.count("dns") > MAX_DNS_EVIDENCE:
        raise FormatError("More than one dns field")
    if names.count("wit") > 4:
        raise FormatError("More than four wit fields")
    return match, evidence


def parse(line: str) -> Record:
    """Strict version 1 grammar and limits. `Unsupported` for a future version or an unimplemented algorithm."""
    if not isinstance(line, str):
        raise FormatError("Expected a record line")
    if len(line) > MAX_LINE:
        raise FormatError(f"Record line exceeds {MAX_LINE} octets")
    version = VERSIONED.fullmatch(line)
    if not version:
        raise FormatError("Malformed version envelope")
    if version[1] != "1":
        raise Unsupported(f"Unsupported SDPP version {version[1]}")
    match, evidence = _evidence_tail(line)
    signed = match[0]
    tokens = [value for name, value in evidence if name == "tst"]
    algorithm, domain, selector, p, timestamp, url, bh, sig = match.groups()
    owner(domain, selector)
    when = int(timestamp)
    if when > MAX_TIME:
        raise FormatError("Timestamp out of range")
    source = decode_source(url) if url is not None else None
    public_key, digest, signature = decode64(p), decode64(bh, 64), decode64(sig)
    info = ALGORITHM_INFO.get(algorithm)
    if info is None:
        raise Unsupported(f"Unsupported signature algorithm {algorithm}", algorithm=algorithm, domain=domain,
                          selector=selector, time=when)
    if len(public_key) != info.public_size:
        raise FormatError(f"p is not a {info.display} public key ({info.public_size} octets)")
    if len(signature) != info.signature_size:
        raise FormatError(f"b is not a {info.display} signature ({info.signature_size} octets)")
    return Record(algorithm, domain, selector, public_key, when, digest, signature, source, tuple(tokens),
                  signed[:-len(sig)], tuple(evidence))


def signing_input(unsigned: str, binding: str = "detached") -> bytes:
    """I = "SDPP1" || 0x00 || binding || 0x00 || R."""
    if not isinstance(binding, str) or not BINDING.fullmatch(binding):
        raise ValueError("Invalid binding identifier")
    return b"SDPP1\0" + binding.encode("ascii") + b"\0" + unsigned.encode("ascii")


def unavailable(info: AlgorithmInfo) -> str:
    """Why an implemented algorithm cannot run: the installed `cryptography` has no ML-DSA backend."""
    return (f"The installed cryptography build cannot use {info.display}; use its wheels (48 or later) or a build "
            "against OpenSSL 3.5 or later, AWS-LC or BoringSSL")


def check_signature(record: Record, binding: str = "detached") -> bool:
    """ML-DSA.Verify(p, I, b, ctx = "") for the record's algorithm. Raises `Unsupported` when the installed
    `cryptography` build has no ML-DSA."""
    info = ALGORITHM_INFO[record.algorithm]
    try:
        public = info.public_class.from_public_bytes(record.public_key)
    except UnsupportedAlgorithm as exc:
        raise Unsupported(unavailable(info), algorithm=record.algorithm, domain=record.domain,
                          selector=record.selector, time=record.time) from exc
    except ValueError:
        return False
    try:
        public.verify(record.signature, signing_input(record.unsigned, binding))
    except (InvalidSignature, ValueError):
        return False
    return True


def sign_line(digest: bytes, key: Any, domain: str, selector: str, timestamp: int, source: str | None = None,
              binding: str = "detached", deterministic: bool = False,
              witness_pointers: tuple[str, ...] = ()) -> bytes:
    """One canonical record line (without LF) with optional witness locators."""
    if deterministic:
        raise Unsupported("Deterministic ML-DSA signing is not available with the Python cryptography backend; "
                          "signatures are hedged")
    info = private_info(key)
    owner(domain, selector)
    if len(digest) != 64:
        raise ValueError("Expected a SHA-512 content digest")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or not 0 <= timestamp <= MAX_TIME:
        raise ValueError("Signing time must be an integer from 0 to 253402300799")
    url = "" if source is None else "; u=" + encode_source(source)
    public = key.public_key().public_bytes_raw()
    unsigned = (f"v=1; a={info.name}; d={domain}; s={selector}; p={b64(public)}; t={timestamp}{url}; "
                f"bh={b64(digest)}; b=")
    signature = key.sign(signing_input(unsigned, binding))
    line = unsigned + b64(signature)
    line += "".join(f"; wit={check_witness_pointer(value)}" for value in witness_pointers)
    record = parse(line)
    if not check_signature(record, binding):
        raise ValueError("The new signature does not verify")
    return line.encode("ascii")


def split_sidecar(sidecar: bytes) -> list[bytes]:
    """Strict detached framing: 1-16 printable ASCII lines of at most 131072 octets, each ending in LF, at most
    1048576 octets in total."""
    if not 0 < len(sidecar) <= MAX_SDPP or not sidecar.endswith(b"\n"):
        raise FormatError("Invalid detached framing")
    lines = sidecar[:-1].split(b"\n")
    if len(lines) > MAX_RECORDS:
        raise FormatError(f"Invalid detached framing: more than {MAX_RECORDS} records")
    if not all(len(line) <= MAX_LINE and PRINTABLE_LINE.fullmatch(line) for line in lines):
        raise FormatError("Invalid detached framing")
    return lines


def _publication_digest(algorithm: str, public: bytes | None, not_after: int | None) -> str:
    info = algorithm_info(algorithm)
    if public is None:
        if not_after is not None:
            raise ValueError("A revocation (empty ph=) has no na retirement cutoff")
        return ""
    if len(public) != info.public_size:
        raise FormatError("Wrong public key length")
    if not_after is not None and (type(not_after) is not int or not 0 <= not_after <= MAX_TIME):
        raise ValueError(f"na is a Unix time from 0 to {MAX_TIME}")
    return b64(fingerprint(public))


def key_record_line(algorithm: str, public: bytes | None, not_after: int | None = None) -> str:
    """`v=SDPP1; a=<algorithm>; ph=<Base64 SHA-512(public)>[; na=<not_after>]`, or the revocation line when `public`
    is None (a revocation has no `na`)."""
    line = f"v=SDPP1; a={algorithm}; ph={_publication_digest(algorithm, public, not_after)}"
    return line if not_after is None else f"{line}; na={not_after}"


def key_record(txt: Iterable[str]) -> tuple[str, bytes | None, str, int | None]:
    """(algorithm, decoded ph or None when revoked, line, na retirement cutoff or None) of the single candidate key
    record."""
    candidates = [value for value in txt if CANDIDATE.match(value)]
    if len(candidates) != 1:
        raise DiscoveryError("No SDPP key record" if not candidates else "Several SDPP key record candidates")
    line = candidates[0]
    match = KEY_RECORD.fullmatch(line)
    if not match or (match[3] is not None and int(match[3]) > MAX_TIME):
        raise DiscoveryError("Malformed SDPP key record")
    if not match[2]:
        return match[1], None, line, None
    try:
        return match[1], decode64(match[2], 64), line, None if match[3] is None else int(match[3])
    except FormatError as exc:
        raise DiscoveryError("Malformed SDPP key record fingerprint") from exc


def key_json(domain: str, selector: str, algorithm: str, public: bytes | None, not_after: int | None = None) -> str:
    """Serialize only validated ASCII fields; neither escaping nor whitespace is permitted."""
    domain = input_domain(domain)
    owner(domain, selector)
    ph = _publication_digest(algorithm, public, not_after)
    prefix = f'{{"v":"SDPP1","d":"{domain}","s":"{selector}","a":"{algorithm}",'
    if public is None:
        return prefix + '"ph":""}\n'
    cutoff = "" if not_after is None else f',"na":{not_after}'
    return prefix + f'"p":"{b64(public)}","ph":"{ph}"{cutoff}}}\n'


def publication_ph(line: str, ph: str | None = None) -> str:
    """Resolve an active DNS record's digest, or require the caller's original digest for a tombstone."""
    _, digest, _, _ = key_record((line,))
    if ph is None:
        if digest is None:
            raise FormatError("A revoked selector requires the original full ph to locate the tombstone")
        return b64(digest)
    key_file_stem(ph)
    if digest is not None and b64(digest) != ph:
        raise FormatError("Key hash mismatch with DNS")
    return ph


@dataclass(frozen=True)
class PublishedKey:
    """A structurally consistent public file. Neither key ownership nor domain authorization is verified."""
    domain: str
    selector: str
    algorithm: str
    ph: str | None
    not_after: int | None = None
    public_key: bytes | None = None
    original_ph: str | None = None  # Caller-supplied location of a historical revocation, not an active key.

    @property
    def extension(self) -> str:
        return ".json"

    @property
    def filename(self) -> str | None:
        digest = self.ph or self.original_ph
        return None if digest is None else key_file_stem(digest) + self.extension

    @property
    def url(self) -> str | None:
        filename = self.filename
        return None if filename is None else f"https://{self.domain}/.well-known/sdpp/{filename}"

    def check_identity(self, domain: str, selector: str, algorithm: str | None) -> None:
        domain = input_domain(domain)
        owner(domain, selector)
        if self.algorithm not in ALGORITHM_INFO:
            raise FormatError("Unsupported public key algorithm")
        if self.domain != domain:
            raise FormatError("Public key file domain mismatch")
        if self.selector != selector:
            raise FormatError("Public key file selector mismatch")
        if algorithm is not None and self.algorithm != algorithm:
            raise FormatError("Public key file algorithm mismatch")

    def check(self, domain: str, selector: str, ph: str, *, filename: str,
              algorithm: str | None = None, dns_txt: str | None = None) -> None:
        """Bind to the original request, including all 512 bits rather than just the requested stem."""
        self.check_identity(domain, selector, algorithm)
        stem = key_file_stem(ph)
        if self.ph is None and dns_txt is None:
            raise FormatError("Public key file is a revocation tombstone")
        if self.ph != ph and self.ph is not None:
            raise FormatError("Public key hash mismatch")
        if filename != stem + self.extension:
            raise FormatError("Public key filename mismatch")
        if dns_txt is not None:
            alg, digest, _, cutoff = key_record((dns_txt,))
            if self.algorithm != alg:
                raise FormatError("Public key file algorithm mismatch with DNS")
            if self.ph != (None if digest is None else b64(digest)):
                raise FormatError("Public key hash mismatch with DNS")
            if self.not_after != cutoff:
                raise FormatError("Publisher HTTPS retirement cutoff differs from DNS")


def inspect_key_file(body: bytes | str) -> PublishedKey:
    """Parse one exact JSON record, including LF. Unknown algorithms can only establish a conflict."""
    if not isinstance(body, (str, bytes)) or len(body) > MAX_HTTPS_KEY:
        raise FormatError("Malformed or oversized SDPP public key file")
    try:
        text = body.decode("ascii") if isinstance(body, bytes) else body
        match = KEY_FILE.fullmatch(text)
        if match is None:
            raise FormatError("Expected canonical SDPP1 JSON with exactly one final LF")
        domain, selector, algorithm, raw, ph, cutoff = match.groups()
        owner(domain, selector)
        if raw is None:
            return PublishedKey(domain, selector, algorithm, None)
        info = ALGORITHM_INFO.get(algorithm)
        public = decode64(raw, info.public_size if info else None)
        if ph != b64(fingerprint(public)):
            raise FormatError("Public key hash mismatch")
        if cutoff is not None and int(cutoff) > MAX_TIME:
            raise FormatError("Invalid retirement cutoff")
        return PublishedKey(domain, selector, algorithm, ph, None if cutoff is None else int(cutoff), public)
    except ValueError as exc:
        raise FormatError(f"Malformed SDPP public key file: {exc}") from exc


def validate_key_file(body: bytes | str, domain: str, selector: str, algorithm: str | None, ph: str,
                      filename: str, *, dns_txt: str | None = None) -> PublishedKey:
    """Check a published file against caller-supplied identity, algorithm, full digest and requested filename."""
    item = inspect_key_file(body)
    item.check(domain, selector, ph, algorithm=algorithm, filename=filename, dns_txt=dns_txt)
    return item


def confirm_https_key(body: bytes | str, domain: str, selector: str, algorithm: str, ph: str,
                      dns_txt: str) -> PublishedKey:
    """Confirm the exact JSON against the full original fingerprint and DNS."""
    return validate_key_file(body, domain, selector, algorithm, ph, key_file_stem(ph) + ".json", dns_txt=dns_txt)


@dataclass(frozen=True)
class Answer:
    """A TXT RRset (each value the concatenation of one record's strings) with its DNSSEC state."""
    txt: tuple[str, ...]
    state: Literal["secure", "insecure", "indeterminate"]
    resolvers: tuple[str, ...] = ()
    problem: str | None = None


def to_answer(value: Any) -> Answer:
    if isinstance(value, Answer):
        return value
    elif isinstance(value, dict):
        txt, state = value["txt"], value["state"]
    else:
        txt, state = value
    values = tuple(v if isinstance(v, str) else bytes(v).decode("latin-1") for v in txt)
    return Answer(values, state)


@dataclass(frozen=True)
class TimestampEvidence:
    """An accepted timestamp in wire order, with its one-based token number."""
    token: int
    renewal: bool
    time: int
    authority: str
    anchor_sha256: str
    trust_source: str
    trust_version: str | None


@dataclass(frozen=True)
class TimeEvidence:
    status: Literal["absent", "not checked", "untrusted", "trusted"]
    tokens: int
    trusted_time: int | None = None
    authority: str | None = None
    renewed_time: int | None = None
    renewed_authority: str | None = None
    renew_before: int | None = None
    warnings: tuple[str, ...] = ()
    accuracy_ms: float | None = None
    proofs: tuple[TimestampEvidence, ...] = ()


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    domain: str | None = None
    selector: str | None = None
    algorithm: str | None = None
    time: int | None = None
    time_evidence: TimeEvidence | None = None
    path: str | None = None
    resolvers: tuple[str, ...] = ()
    witnesses: tuple[Witness, ...] = ()
    first_seen: int | None = None
    on_record_since: int | None = None
    recent: bool | None = None
    threshold: int | None = None
    min_witnesses: int | None = None
    conflict: int | None = None


@dataclass(frozen=True)
class Report:
    binding: str
    records: list[Result]
    key_lookups: int
    https_lookups: int
    dnssec_validation: str | None = None
    resolver: str | None = None

    def summary(self, expected_domain: str | None = None) -> dict:
        """Group by exact claimed name without suppressing or reordering any result."""
        expected = input_domain(expected_domain) if expected_domain is not None else None
        labels = {**dict.fromkeys(VERIFIED_STATUSES, "Verified"), INVALID: "Not verified",
                  REVOKED: "Not verified", UNABLE_TO_VERIFY: "Could not check", UNSIGNED: "No signature"}
        groups: dict[str | None, list[int]] = {}
        states = []
        for i, row in enumerate(self.records):
            states.append(labels[row.status])
            groups.setdefault(row.domain, []).append(i)
        priority = {**dict.fromkeys(VERIFIED_STATUSES, 0), REVOKED: 1, INVALID: 2}
        ordered = sorted(groups, key=lambda d: min(priority.get(self.records[i].status, 3) for i in groups[d]))
        return {"states": states, "domains": [{"domain": d, "records": groups[d]} for d in ordered],
                "mixed_results": len({row.status for row in self.records}) > 1,
                "expected_domain_present": None if expected is None else expected in groups,
                "dnssec_validation": self.dnssec_validation, "resolver": self.resolver,
                "all_records_verified": bool(states) and all(state == "Verified" for state in states),
                "expected_domain_verified": None if expected is None else
                any(states[i] == "Verified" for i in groups.get(expected, []))}


def policy(algorithms: Iterable[str] | None) -> frozenset[str]:
    if algorithms is None:
        return frozenset(ALGORITHMS)
    if isinstance(algorithms, str):
        algorithms = [a for a in algorithms.split(",") if a]
    accepted = frozenset(algorithms)
    for name in accepted:
        algorithm_info(name)
    return accepted


def unchecked_time(record: Record) -> TimeEvidence:
    return TimeEvidence("not checked" if record.timestamp_tokens else "absent", len(record.timestamp_tokens))


NO_TIMESTAMP_BEFORE_CUTOFF = "verification requires a trusted RFC 3161 timestamp before cutoff"


def _iso(seconds: int) -> str:
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify(content: bytes, payload: bytes | None, binding: str, resolve: Callable[[str], Any],
           confirm: Callable[[str, str, str], bytes | None] | None, check_time: Callable[[Record], TimeEvidence] | None = None,
           algorithms: Iterable[str] | None = None,
           check_cutoff: Callable[[Record, int], str | None] | None = None,
           public_record: Callable[[Record, str], Assessment] | None = None) -> Report:
    """The draft's verification procedure for the records in `payload` over protected bytes `content`.
    `check_cutoff(record, na)` returns None when a trusted timestamp establishes T_high <= na for a key record's `na`
    retirement cutoff, otherwise why not; without it, every key record with `na` fails closed."""
    accepted = policy(algorithms)
    if payload is None:
        reason = "No detached signature supplied" if binding == "detached" else "No embedded signature found"
        return Report(binding, [Result(UNSIGNED, reason)], 0, 0)
    try:
        lines = split_sidecar(payload)
    except FormatError as exc:
        return Report(binding, [Result(INVALID, str(exc))], 0, 0)
    digest = hashlib.sha512(content).digest()
    results: list[Result] = []
    answers: dict[str, Answer | DiscoveryError] = {}
    confirmations: dict[tuple[str, str, str], str | None] = {}
    key_lookups = https_lookups = 0

    def retired(record: Record, not_after: int | None) -> None:
        if not_after is None:
            return
        problem = NO_TIMESTAMP_BEFORE_CUTOFF if check_cutoff is None else check_cutoff(record, not_after)
        if problem is not None:
            raise DiscoveryError(f"Key record retired at {_iso(not_after)} (na={not_after}); {problem}")

    def https(record: Record, ph: str, key_line: str) -> None:
        nonlocal https_lookups
        if confirm is None:
            raise DiscoveryError("Publisher HTTPS is off.")
        identity = record.domain, record.selector, ph
        if identity not in confirmations:
            https_lookups += 1
            try:
                body = confirm(*identity)
            except Exception:  # noqa: BLE001 - any hook or network failure is a failed confirmation
                body = None
            if body is None:
                confirmations[identity] = "Publisher HTTPS key line unavailable"
            else:
                try:
                    confirm_https_key(body, record.domain, record.selector, record.algorithm, ph, key_line)
                    confirmations[identity] = None
                except FormatError as exc:
                    confirmations[identity] = str(exc)
        if confirmations[identity]:
            raise DiscoveryError(confirmations[identity])

    for line in lines:
        try:
            record = parse(line.decode("ascii"))
        except Unsupported as exc:
            results.append(Result(UNABLE_TO_VERIFY, str(exc), exc.domain, exc.selector, exc.algorithm, exc.time))
            continue
        except FormatError as exc:
            results.append(Result(INVALID, str(exc)))
            continue
        meta = (record.domain, record.selector, record.algorithm, record.time)
        if record.algorithm not in accepted:
            results.append(Result(UNABLE_TO_VERIFY, f"Algorithm {record.algorithm} is refused by local policy", *meta))
            continue
        if record.digest != digest:
            results.append(Result(INVALID, "Content digest mismatch", *meta))
            continue
        try:
            valid = check_signature(record, binding)
        except Unsupported as exc:
            results.append(Result(UNABLE_TO_VERIFY, str(exc), *meta))
            continue
        if not valid:
            results.append(Result(INVALID, "Signature does not match the enclosed key", *meta))
            continue
        evidence = check_time(record) if check_time is not None else unchecked_time(record)
        name = owner(record.domain, record.selector)
        if name not in answers:
            if len(answers) >= MAX_LOOKUPS:
                results.append(Result(UNABLE_TO_VERIFY, f"Lookup limit reached ({MAX_LOOKUPS} owner names per file)",
                                      *meta, evidence))
                continue
            key_lookups += 1
            try:
                answers[name] = to_answer(resolve(name))
            except Exception as exc:  # noqa: BLE001 - any hook or network failure is a failed lookup
                answers[name] = exc if isinstance(exc, DiscoveryError) else DiscoveryError(f"DNS lookup failed: {exc}")
        answer = answers[name]
        details = {}
        try:
            if isinstance(answer, DiscoveryError):
                raise answer
            details["resolvers"] = answer.resolvers
            if answer.problem:
                raise DiscoveryError(answer.problem)
            if answer.state not in ("secure", "insecure"):
                raise DiscoveryError("DNSSEC status not established; the publisher was not contacted")
            algorithm, ph, key_line, not_after = key_record(answer.txt)
            if ph is None:
                if answer.state == "secure":
                    raise Revoked("The DNSSEC-authenticated key record revokes this selector (empty ph=)")
                raise Revoked("A resolver reports a revoked selector (empty ph=)")
            if algorithm != record.algorithm:
                raise DiscoveryError(f"The key record names {algorithm}, not the record's {record.algorithm}")
            if ph != fingerprint(record.public_key):
                raise DiscoveryError("The key record fingerprint (ph) does not match the enclosed key")
            if answer.state == "secure":
                retired(record, not_after)
                results.append(Result(VERIFIED_DNSSEC, "Enclosed key matches the DNSSEC-authenticated key record",
                                      *meta, evidence, path="dnssec", **details))
                continue
            if len(set(answer.resolvers)) < 3:
                raise DiscoveryError("Fewer than three independent DNS answers; no publisher lookup")
            retired(record, not_after)
            if public_record is not None:
                assessment = public_record(record, key_line)
                details.update(witnesses=assessment.witnesses, first_seen=assessment.first_seen,
                               on_record_since=assessment.on_record_since, recent=assessment.recent,
                               threshold=assessment.threshold, min_witnesses=assessment.min_witnesses, conflict=assessment.conflict)
                if assessment.conflict is not None:
                    raise DiscoveryError(f"Newest public key record differs from DNS at {_iso(assessment.conflict)}")
                if assessment.on_record_since is not None:
                    results.append(Result(VERIFIED_PUBLIC_RECORD,
                                          "Three resolvers agree, but the captures that corroborate the key are recent"
                                          if assessment.recent else
                                          "Three resolvers agree; dated captures corroborate the key",
                                          *meta, evidence, path="dns+public-record", **details))
                    continue
            if confirm is None:
                results.append(Result(VERIFIED_DNS, "Three independent resolvers agree on the key record",
                                      *meta, evidence, path="dns", **details))
                continue
            https(record, b64(ph), key_line)
            results.append(Result(VERIFIED_DNS_HTTPS,
                                  "Enclosed key matches DNS and the labeled publisher HTTPS record",
                                  *meta, evidence, path="dns+https", **details))
        except Revoked as exc:
            results.append(Result(REVOKED, str(exc), *meta, evidence, **details))
        except DiscoveryError as exc:
            results.append(Result(UNABLE_TO_VERIFY, str(exc), *meta, evidence, **details))
    return Report(binding, results, key_lookups, https_lookups)
