"""Public SDPP library API (libraries/API.md, version 0.1.0).

A thin facade over core, embed, doh, timestamps and cli: the same functions with the same behavior as the
Node.js, Go, Rust, C# and Java libraries, named in snake_case.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import time as _time
from typing import Any, Literal

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import cli, core, doh, embed
from .core import Answer, DiscoveryError, EvidenceError, FormatError, Revoked, TimeEvidence, Unsupported
from .embed import EmbedError, UnsupportedContainer, UnsupportedProfile
from .public_tsa_roots import PUBLIC_TSA_ROOTS_PEM

__all__ = [
    "VERSION", "SUPPORTED_FORMATS", "RESOLVERS", "PUBLIC_TSA_ROOTS_PEM",
    "VERIFIED_DNSSEC", "VERIFIED_DNS_HTTPS", "INVALID", "REVOKED", "UNABLE_TO_VERIFY", "UNSIGNED", "STATUSES",
    "FormatError", "Unsupported", "DiscoveryError", "Revoked", "EvidenceError",
    "EmbedError", "UnsupportedContainer", "UnsupportedProfile",
    "Answer", "TimeEvidence", "SignResult", "Extracted", "Record", "OfflineResult", "Result", "Report", "TimestampProof",
    "generate_key", "load_private_key", "export_private_key", "public_key", "dns_name", "dns_txt_record",
    "revocation_txt_record", "https_key_url", "https_key_file",
    "sign_detached", "sign_embedded", "sign_file", "sign_folder",
    "detect_format", "extract_embedded", "strip_embedded", "parse_record", "parse_sidecar",
    "verify_offline", "verify", "lookup_key", "fetch_https_key", "is_verified", "strict_verify",
    "timestamp_request", "fetch_timestamp", "timestamp_attach", "verify_timestamp", "load_tsa_roots",
]

VERSION = "0.1.0"
SUPPORTED_FORMATS: tuple[str, ...] = tuple(b.name for b in embed.BINDINGS)
RESOLVERS: dict[str, str] = dict(doh.RESOLVERS)

VERIFIED_DNSSEC = "Verified (DNSSEC)"
VERIFIED_DNS_HTTPS = "Verified (DNS + HTTPS)"
INVALID = "Invalid"
REVOKED = "Revoked"
UNABLE_TO_VERIFY = "Unable to verify"
UNSIGNED = "Unsigned"
STATUSES = (VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED)

PBKDF2_ITERATIONS = 600_000


@dataclass(frozen=True)
class SignResult:
    mode: Literal["embedded", "detached"]
    format: str | None
    file: bytes
    sidecar: bytes | None


@dataclass(frozen=True)
class Extracted:
    format: str
    content: bytes
    payload: bytes | None


@dataclass(frozen=True)
class Record:
    domain: str
    selector: str
    public_key: bytes
    time: int
    digest: bytes
    signature: bytes
    source: str | None
    timestamp_tokens: tuple[str, ...]
    unsigned: str


@dataclass(frozen=True)
class OfflineResult:
    domain: str | None
    selector: str | None
    time: int | None
    valid: bool
    reason: str


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    domain: str | None = None
    selector: str | None = None
    time: int | None = None
    time_evidence: TimeEvidence | None = None


@dataclass(frozen=True)
class Report:
    binding: str
    records: list[Result]
    key_lookups: int
    https_lookups: int


@dataclass(frozen=True)
class TimestampProof:
    time: int
    authority: str


# --- 1. Keys -------------------------------------------------------------------------------------------------

def _secret(passphrase: str | bytes) -> bytes:
    secret = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    if not secret:
        raise ValueError("Passphrase must be nonempty")
    return secret


def generate_key() -> Ed25519PrivateKey:
    """A new random Ed25519 private key."""
    return Ed25519PrivateKey.generate()


def load_private_key(data: bytes | str, passphrase: str | bytes | None = None) -> Ed25519PrivateKey:
    """Load a raw 32-byte seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM."""
    raw = data.encode("ascii") if isinstance(data, str) else bytes(data)
    if len(raw) == 32 and not raw.startswith(b"-----"):
        return Ed25519PrivateKey.from_private_bytes(raw)
    encrypted = b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in raw
    if encrypted and passphrase is None:
        raise ValueError("This private key is encrypted; a passphrase is required")
    try:
        key = serialization.load_pem_private_key(raw, _secret(passphrase) if encrypted else None)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Cannot load private key (wrong passphrase or unsupported key file): {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def export_private_key(key: Ed25519PrivateKey, passphrase: str | bytes | None = None) -> str:
    """PKCS#8 PEM; encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC if a passphrase is given."""
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    if passphrase is None:
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode("ascii")
    from asn1crypto import algos as asn1_algos, keys as asn1_keys

    salt, iv = os.urandom(16), os.urandom(16)
    secret = PBKDF2HMAC(hashes.SHA256(), 32, salt, PBKDF2_ITERATIONS).derive(_secret(passphrase))
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(secret), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()
    info = asn1_keys.EncryptedPrivateKeyInfo({
        "encryption_algorithm": {
            "algorithm": "pbes2",
            "parameters": {
                "key_derivation_func": {
                    "algorithm": "pbkdf2",
                    "parameters": {"salt": asn1_algos.Pbkdf2Salt(name="specified", value=salt),
                                   "iteration_count": PBKDF2_ITERATIONS, "prf": {"algorithm": "sha256"}},
                },
                "encryption_scheme": {"algorithm": "aes256_cbc", "parameters": iv},
            },
        },
        "encrypted_data": ciphertext,
    }).dump()
    body = base64.b64encode(info).decode("ascii")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{lines}\n-----END ENCRYPTED PRIVATE KEY-----\n"


def public_key(key: Ed25519PrivateKey) -> bytes:
    """The raw 32-byte Ed25519 public key."""
    return key.public_key().public_bytes_raw()


def dns_name(domain: str, selector: str) -> str:
    """`<selector>._sdpp.<domain>`, validated like core.owner."""
    return core.owner(domain, selector)


def _key_bytes(public: bytes) -> bytes:
    if len(public) != 32:
        raise ValueError("Expected a 32-byte Ed25519 public key")
    return bytes(public)


def dns_txt_record(public: bytes) -> str:
    """`v=SDPP1; k=ed25519; p=<Base64>`."""
    return core.KEY_PREFIX + core.b64(_key_bytes(public))


def revocation_txt_record() -> str:
    """`v=SDPP1; k=ed25519; p=` (full revocation of a selector)."""
    return core.KEY_PREFIX


def https_key_url(domain: str, selector: str) -> str:
    """`https://<domain>/.well-known/sdpp/<selector>.txt`."""
    core.owner(domain, selector)
    return f"https://{domain}/.well-known/sdpp/{selector}.txt"


def https_key_file(public: bytes) -> str:
    """The body to serve at https_key_url: Base64 key + LF."""
    return core.b64(_key_bytes(public)) + "\n"


# --- 2. Signing ----------------------------------------------------------------------------------------------

def _when(time: int | None) -> int:
    return int(_time.time()) if time is None else int(time)


def sign_detached(content: bytes, domain: str, selector: str, key: Ed25519PrivateKey, *, source: str | None = None,
                  time: int | None = None, existing_sidecar: bytes | None = None) -> bytes:
    """A detached sidecar (record + LF); `existing_sidecar` lines are kept and the new record appended."""
    lines = core.split_sidecar(existing_sidecar) if existing_sidecar is not None else []
    record = core.sign(hashlib.sha256(content).digest(), key, domain, selector, _when(time), source)
    sidecar = b"".join(line + b"\n" for line in lines) + record
    core.split_sidecar(sidecar)
    return sidecar


def sign_embedded(data: bytes, domain: str, selector: str, key: Ed25519PrivateKey, *, source: str | None = None,
                  time: int | None = None, filename: str | None = None) -> bytes:
    """The file with the record embedded (appended to any existing embedded payload)."""
    return embed.sign_embedded(data, key, domain, selector, _when(time), source, filename)


def sign_file(data: bytes, domain: str, selector: str, key: Ed25519PrivateKey, *, embed: bool = True,
              source: str | None = None, time: int | None = None, filename: str | None = None) -> SignResult:
    """Embed when possible (default), otherwise produce a detached sidecar."""
    when = _when(time)
    if embed:
        try:
            signed = sign_embedded(data, domain, selector, key, source=source, time=when, filename=filename)
        except core.FormatError:
            pass
        else:
            return SignResult("embedded", detect_format(data, filename), signed, None)
    sidecar = sign_detached(data, domain, selector, key, source=source, time=when)
    return SignResult("detached", None, bytes(data), sidecar)


def sign_folder(folder: str | os.PathLike[str], domain: str, selector: str, key: Ed25519PrivateKey, *,
                embed: bool = True) -> list[Path]:
    """Sign every file in a folder that lacks a current signature (same as `sdpp sign-folder`)."""
    return cli.sign_folder(Path(folder), key, domain, selector, embed)


# --- 3. Inspecting -------------------------------------------------------------------------------------------

def detect_format(data: bytes, filename: str | None = None) -> str | None:
    """The embedded binding identifier for a file, or None."""
    binding = embed.detect(data, filename)
    return binding.name if binding is not None else None


def extract_embedded(data: bytes, filename: str | None = None) -> Extracted | None:
    """C and the embedded payload, or None if the file is not a supported container."""
    found = embed.extract(data, filename)
    return None if found is None else Extracted(found.binding, found.content, found.payload)


def strip_embedded(data: bytes, filename: str | None = None) -> bytes:
    """The exact signed bytes C (the file without its SDPP block)."""
    found = embed.extract(data, filename)
    if found is None or found.payload is None:
        raise FormatError("No embedded SDPP signature found")
    return found.content


def parse_record(line: str | bytes) -> Record:
    """Parse one record line with the strict SDPP grammar."""
    text = line.decode("ascii") if isinstance(line, bytes) else line
    record = core.parse(text)
    match = re.search(r"; u=([A-Za-z0-9_-]+); bh=", record.unsigned)
    source = None
    if match:
        value = match[1]
        source = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("ascii")
    return Record(record.domain, record.selector, record.public_key, record.timestamp, record.digest,
                  record.signature, source, record.tokens, record.unsigned)


def parse_sidecar(data: bytes) -> list[str]:
    """The record lines of a detached sidecar (strict framing)."""
    return [line.decode("ascii") for line in core.split_sidecar(data)]


# --- 4. Verifying --------------------------------------------------------------------------------------------

def _signed_target(data: bytes, sidecar: bytes | None, filename: str | None) -> tuple[str, bytes, bytes | None]:
    """(binding, C, payload) as `sdpp verify` selects them; payload None means unsigned."""
    if sidecar is not None:
        return "detached", data, sidecar
    found = embed.extract(data, filename)
    if found is not None and found.payload is not None:
        return found.binding, found.content, found.payload
    return "detached", data, None


def verify_offline(data: bytes, *, sidecar: bytes | None = None, filename: str | None = None) -> list[OfflineResult]:
    """Check digests and strict Ed25519 signatures without any network access (no domain authorization)."""
    binding, content, payload = _signed_target(data, sidecar, filename)
    if payload is None:
        return []
    digest = hashlib.sha256(content).digest()
    results = []
    for line in core.split_sidecar(payload):
        try:
            record = core.parse(line.decode("ascii"))
        except (FormatError, Unsupported) as exc:
            results.append(OfflineResult(None, None, None, False, str(exc)))
            continue
        meta = (record.domain, record.selector, record.timestamp)
        if record.digest != digest:
            results.append(OfflineResult(*meta, False, "Content digest mismatch"))
        elif not core.strict_verify(record.public_key, record.signature, core.message(record.unsigned, binding)):
            results.append(OfflineResult(*meta, False, "Signature does not match the enclosed key"))
        else:
            results.append(OfflineResult(*meta, True, "Signature verifies with the enclosed key"))
    return results


def _roots(tsa_roots: Any) -> list:
    if isinstance(tsa_roots, str) and tsa_roots == "public":
        return load_tsa_roots(PUBLIC_TSA_ROOTS_PEM)
    if isinstance(tsa_roots, (bytes, bytearray, str)):
        return load_tsa_roots(tsa_roots)
    roots = list(tsa_roots)
    if not roots:
        raise ValueError("No TSA trust anchor supplied")
    return roots


def _resolver(name: str) -> str:
    if name not in RESOLVERS:
        raise ValueError(f"Unknown resolver {name!r}; expected one of {', '.join(RESOLVERS)}")
    return name


def verify(data: bytes, *, sidecar: bytes | None = None, filename: str | None = None, resolver: str = "cloudflare",
           tsa_roots: Any = None, lookup_txt: Callable[[str], Answer] | None = None,
           fetch_https_key: Callable[[str, str], bytes] | None = None) -> Report:
    """The full SDPP verification procedure, like `sdpp verify`."""
    resolver = _resolver(resolver)
    validate = None
    if tsa_roots is not None:
        from . import timestamps
        validate = timestamps.validator(_roots(tsa_roots))
    resolve = lookup_txt or (lambda name: doh.lookup(name, resolver))
    confirm = fetch_https_key or doh.publisher_key
    binding = "detached"
    try:
        binding, content, payload = _signed_target(data, sidecar, filename)
    except FormatError as exc:
        status = UNABLE_TO_VERIFY if isinstance(exc, UnsupportedProfile) else INVALID
        report = core.Report([core.Result(status, str(exc))])
    else:
        report = core.verify(hashlib.sha256(content).digest(), payload, resolve, confirm, validate, binding)
    records = [Result(r.status, r.reason, r.domain, r.selector, r.timestamp, r.time_evidence) for r in report.records]
    return Report(binding, records, report.key_lookups, report.https_lookups)


def lookup_key(domain: str, selector: str, *, resolver: str = "cloudflare") -> Answer:
    """DNS-over-HTTPS TXT lookup at dns_name(domain, selector) with DNSSEC state."""
    return doh.lookup(core.owner(domain, selector), _resolver(resolver))


def fetch_https_key(domain: str, selector: str) -> bytes:
    """The 32-byte key served at https_key_url (no redirects, size-bounded)."""
    return doh.publisher_key(domain, selector)


def is_verified(report: Report) -> bool:
    """True when every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS)."""
    return bool(report.records) and all(r.status in (VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS) for r in report.records)


def strict_verify(public: bytes, signature: bytes, message: bytes) -> bool:
    """SDPP's strict Ed25519 check (canonical, non-small-order A and R; S < L) of a raw message (extension)."""
    return core.strict_verify(bytes(public), bytes(signature), bytes(message))


# --- 5. RFC 3161 timestamps ----------------------------------------------------------------------------------

def _timestamp_target(target: bytes, record: int | str, filename: str | None):
    """Lines, selected index and parsed record of a sidecar or embedded-signature file, checking its signature."""
    embedded = None
    binding_name = "detached"
    if not (filename or "").lower().endswith(".sdpp") and embed.detect(target, filename) is not None:
        found = embed.extract(target, filename)
        if found is None or found.payload is None:
            raise ValueError("No embedded SDPP signature found")
        lines, binding_name, embedded = core.split_sidecar(found.payload), found.binding, found
    else:
        lines = core.split_sidecar(target)
    i = cli._select_record(str(record), len(lines))
    parsed = core.parse(lines[i].decode("ascii"))
    if embedded is not None and parsed.digest != hashlib.sha256(embedded.content).digest():
        raise ValueError("Selected record digest does not match embedded file content")
    if not core.strict_verify(parsed.public_key, parsed.signature, core.message(parsed.unsigned, binding_name)):
        raise ValueError("Selected record has an invalid signature")
    return lines, i, parsed, embedded


def timestamp_request(target: bytes, *, record: int | str = 1, filename: str | None = None) -> bytes:
    """A DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes."""
    from . import timestamps
    _, _, parsed, _ = _timestamp_target(target, record, filename)
    return timestamps.request(parsed.signature)


def fetch_timestamp(url: str, request: bytes, *, timeout: float = 30.0) -> bytes:
    """POST a TimeStampReq to a TSA and return its TimeStampResp bytes."""
    import httpx
    if not url.startswith(("https://", "http://")):
        raise ValueError("Expected an HTTP(S) TSA URL")
    with httpx.Client(follow_redirects=False, timeout=timeout) as client:
        res = client.post(url, content=request, headers={"Content-Type": "application/timestamp-query",
                                                         "Accept": "application/timestamp-reply"})
    if res.status_code != 200:
        raise EvidenceError(f"TSA returned HTTP {res.status_code}")
    if len(res.content) > core.MAX_RECORD:
        raise EvidenceError("TSA response exceeds 32768 bytes")
    return res.content


def timestamp_attach(target: bytes, request: bytes, response: bytes, tsa_roots: Any, *, record: int | str = 1,
                     filename: str | None = None) -> bytes:
    """Validate a TSA response and append `; tst=<token>` to the selected record (sidecar or embedded file)."""
    from . import timestamps
    lines, i, parsed, embedded = _timestamp_target(target, record, filename)
    token = timestamps.response_token(response, request, parsed.signature)
    timestamps.validator(_roots(tsa_roots))(token, parsed.signature)
    lines = list(lines)
    lines[i] += b"; tst=" + core.b64(token).encode("ascii")
    if len(lines[i]) > core.MAX_RECORD:
        raise ValueError("Timestamp would exceed the 32768-byte record limit")
    core.parse(lines[i].decode("ascii"))
    payload = b"\n".join(lines) + b"\n"
    if embedded is None:
        return payload
    binding = embed.detect(target, filename)
    assert binding is not None
    data = binding.insert(embedded.content, payload)
    check = embed.extract(data, filename)
    if check is None or check.content != embedded.content or check.payload != payload:
        raise ValueError("Timestamped embedded signature did not round-trip")
    return data


def verify_timestamp(token: bytes, signature: bytes, tsa_roots: Any) -> TimestampProof:
    """Validate one RFC 3161 token for one 64-byte SDPP signature against TSA roots."""
    from . import timestamps
    when, authority = timestamps.validator(_roots(tsa_roots))(token, signature)
    return TimestampProof(when, authority)


def load_tsa_roots(pem: bytes | str) -> list:
    """Parse a PEM bundle of TSA root certificates (error if empty)."""
    from . import timestamps
    return timestamps.load_roots(pem.encode("ascii") if isinstance(pem, str) else bytes(pem))
