"""SDPP library API 0.4.0-preview.9 (`libraries/API.md`): the same functions as the Go, Node.js, Rust, C# and Java libraries,
in Python naming. Signatures are pure ML-DSA (FIPS 204) and every hash is SHA-512."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path
import secrets
import sys
import time as _clock
from typing import Any, Literal

from asn1crypto import x509 as _asn1_x509
from cryptography import x509 as _crypto_x509
from cryptography.hazmat.primitives.serialization import Encoding as _Encoding

from . import core, doh, embed as embedding, keys, timestamps, tsa, witness
from .core import (
    input_domain,
    inspect_key_file,
    key_file_stem,
    validate_key_file,
    ALGORITHMS,
    DEFAULT_ALGORITHM,
    INVALID,
    REVOKED,
    STATUSES,
    UNABLE_TO_VERIFY,
    UNSIGNED,
    VERIFIED_DNS_HTTPS,
    VERIFIED_DNS,
    VERIFIED_PUBLIC_RECORD,
    VERIFIED_DNSSEC,
    Answer,
    DiscoveryError,
    EvidenceError,
    FormatError,
    PublishedKey,
    Record,
    Report,
    Result,
    Revoked,
    TimeEvidence,
    TimestampEvidence,
    Unsupported,
)
from .doh import RESOLVERS, https_key_url, redirect_allowed
from .embed import EmbedError, Extracted, UnsupportedContainer, UnsupportedProfile
from .keys import (KeyFile, KeyLabel, export_private_key, generate_key, key_algorithm, key_file_label, load_key_file,
                   load_private_key)
from .live_dnssec import Capture
from .public_tsa_roots import PUBLIC_TSA_ROOTS_PEM, PUBLIC_TSA_ROOTS_VERSION
from .timestamps import TimestampProof
from .tsa import DEFAULT_TSA_URLS

__all__ = [
    "VERSION", "ALGORITHMS", "DEFAULT_ALGORITHM", "SUPPORTED_FORMATS", "RESOLVERS", "DEFAULT_TSA_URLS",
    "PUBLIC_TSA_ROOTS_PEM", "PUBLIC_TSA_ROOTS_VERSION",
    "VERIFIED_DNSSEC", "VERIFIED_DNS_HTTPS", "VERIFIED_DNS", "VERIFIED_PUBLIC_RECORD",
    "INVALID", "REVOKED", "UNABLE_TO_VERIFY", "UNSIGNED", "STATUSES",
    "FormatError", "Unsupported", "DiscoveryError", "Revoked", "EvidenceError",
    "EmbedError", "UnsupportedContainer", "UnsupportedProfile",
    "Answer", "TimeEvidence", "Result", "Report", "Record", "Extracted", "SignResult", "OfflineResult",
    "TimestampProof", "TimestampEvidence", "KeyLabel", "KeyFile",
    "generate_key", "key_file_label", "load_key_file", "export_private_key", "load_private_key",
    "key_algorithm", "public_key", "key_fingerprint",
    "input_domain", "dns_name", "dns_txt_record", "revocation_txt_record", "https_key_url", "https_key_file", "public_key_url",
    "public_key_file", "key_file_stem", "PublishedKey", "inspect_key_file", "validate_key_file",
    "lookup_https_key", "https_revocation_file",
    "sign_detached", "sign_embedded", "sign_file", "sign_folder",
    "detect_format", "extract_embedded", "strip_embedded", "parse_record", "parse_sidecar",
    "verify_offline", "verify", "lookup_key", "fetch_https_key", "redirect_allowed", "is_verified",
    "timestamp_request", "fetch_timestamp", "timestamp_attach", "verify_timestamp", "load_tsa_roots",
]

VERSION = "0.4.0-preview.9"
SUPPORTED_FORMATS: tuple[str, ...] = tuple(b.name for b in embedding.BINDINGS)
DETACHED = "detached"
PUBLIC_ROOTS = "public"
LAST_RECORD = "last"


@dataclass(frozen=True)
class SignResult:
    """`mode` (`embedded` or `detached`), `format` (the binding, or None when detached), `file` (the signed copy, or
    the unchanged original) and `sidecar` (the detached sidecar, or None when embedded)."""
    mode: Literal["embedded", "detached"]
    format: str | None
    file: bytes
    sidecar: bytes | None


@dataclass(frozen=True)
class OfflineResult:
    """One record checked without network access: `valid` means the SHA-512 digest matches and the ML-DSA signature
    verifies with the enclosed key. It says nothing about domain authorization."""
    domain: str | None
    selector: str | None
    time: int | None
    algorithm: str | None
    valid: bool
    reason: str


# --- 1. Keys --------------------------------------------------------------------------------------------------

def public_key(key: Any) -> bytes:
    """The raw ML-DSA public key (1952 or 2592 octets) of a private key."""
    return keys.raw_public_key(key)


def key_fingerprint(public: Any) -> str:
    """`Base64(SHA-512(public key))`, the `ph` value (88 characters)."""
    return core.b64(core.fingerprint(keys.raw_public_key(public)))


def dns_name(domain: str, selector: str) -> str:
    """`<selector>._sdpp.<domain>`, validating both."""
    return core.owner(domain, selector)


def dns_txt_record(public: Any, not_after: int | None = None) -> str:
    """`v=SDPP1; a=<algorithm>; ph=<key_fingerprint>`, with `; na=<not_after>` when given: a retirement cutoff (every
    signature by the key then verifies only with a trusted timestamp showing it existed by `not_after`)."""
    raw = keys.raw_public_key(public)
    return core.key_record_line(key_algorithm(raw), raw, not_after)


def revocation_txt_record(algorithm: str = DEFAULT_ALGORITHM) -> str:
    """`v=SDPP1; a=<algorithm>; ph=` (an empty `ph` revokes the selector)."""
    return core.key_record_line(algorithm, None)


def https_key_file(public: Any, domain: str, selector: str, not_after: int | None = None) -> str:
    """The identified .txt file for the key, including any DNS retirement cutoff, plus LF."""
    return core.identified_line(domain, selector, dns_txt_record(public, not_after)) + "\n"


def https_revocation_file(domain: str, selector: str, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """The identified tombstone. Only the original nonempty ph can locate its publication URL."""
    return core.identified_line(domain, selector, revocation_txt_record(algorithm)) + "\n"


def public_key_url(domain: str, selector: str, ph: str) -> str:
    """The optional .pub discovery file uses the same stem as the .txt record."""
    return https_key_url(domain, selector, ph).removesuffix(".txt") + ".pub"


def public_key_file(public: Any, domain: str, selector: str) -> str:
    """The labeled .pub discovery file. This is not a source of trust for verifiers."""
    raw = keys.raw_public_key(public)
    return core.identified_line(domain, selector, f"v=SDPP1; a={key_algorithm(raw)}; p={core.b64(raw)}") + "\n"


# --- 2. Signing -----------------------------------------------------------------------------------------------

def _when(time: int | None) -> int:
    return int(_clock.time()) if time is None else time


def _lines(lines: Iterable[bytes]) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def sign_detached(content: bytes, domain: str, selector: str, key: Any, *, source: str | None = None,
                  time: int | None = None, deterministic: bool = False,
                  existing_sidecar: bytes | None = None,
                  witness_pointers: tuple[str, ...] = ()) -> bytes:
    """One record line + LF over SHA-512 of `content` (binding `detached`). `existing_sidecar` keeps its lines and
    appends the new record; an error if the result would exceed 16 records or 1048576 octets."""
    lines = core.split_sidecar(bytes(existing_sidecar)) if existing_sidecar is not None else []
    line = core.sign_line(hashlib.sha512(content).digest(), key, domain, selector, _when(time), source, DETACHED,
                          deterministic, witness_pointers)
    out = _lines([*lines, line])
    core.split_sidecar(out)
    return out


def sign_embedded(data: bytes, domain: str, selector: str, key: Any, *, source: str | None = None,
                  time: int | None = None, deterministic: bool = False, filename: str | None = None,
                  witness_pointers: tuple[str, ...] = ()) -> bytes:
    """A copy of `data` with a new record embedded (appended to any existing embedded payload). The input is never
    modified."""
    return embedding.sign_embedded(bytes(data), key, domain, selector, _when(time), source, filename, deterministic,
                                   witness_pointers)


def sign_file(data: bytes, domain: str, selector: str, key: Any, *, embed: bool | None = None, source: str | None = None,
              time: int | None = None, deterministic: bool = False, filename: str | None = None,
              witness_pointers: tuple[str, ...] = ()) -> SignResult:
    """Embed when possible, except JS/CSS/JSON which require explicit `embed=True`. Fall back to a sidecar
    for unsupported formats, content outside a profile or payloads that do not fit."""
    data = bytes(data)
    when = _when(time)
    binding = detect_format(data, filename) if embed is not False else None
    if binding and (embed or binding not in ("js", "css", "json")):
        try:
            signed = sign_embedded(data, domain, selector, key, source=source, time=when,
                                   deterministic=deterministic, filename=filename,
                                   witness_pointers=witness_pointers)
            return SignResult("embedded", binding, signed, None)
        except (embedding.UnsupportedContainer, embedding.UnsupportedProfile):
            pass
    sidecar = sign_detached(data, domain, selector, key, source=source, time=when, deterministic=deterministic,
                            witness_pointers=witness_pointers)
    return SignResult("detached", None, data, sidecar)


def _current_parsed(payload: bytes | None, digest: bytes, binding: str = DETACHED) -> list[tuple[bytes, Record]]:
    """An unsupported record must prevent a destructive rewrite of the set."""
    if payload is None:
        return []
    try:
        lines = core.split_sidecar(payload)
    except FormatError:
        return []
    parsed: list[tuple[bytes, Record]] = []
    for line in lines:
        try:
            record = core.parse(line.decode("ascii"))
        except (FormatError, UnicodeError):
            continue
        if record.digest == digest and core.check_signature(record, binding):
            parsed.append((line, record))
    return parsed


def _current_records(payload: bytes | None, digest: bytes, binding: str = DETACHED) -> list[bytes]:
    """Independently verified lines in their original order."""
    return [line for line, _ in _current_parsed(payload, digest, binding)]


def _replace(path: Path, data: bytes) -> None:
    try:
        mode = path.stat().st_mode & 0o777
    except FileNotFoundError:
        mode = None
    tmp = path.with_name(".sdpp-" + secrets.token_hex(16))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if mode is None else 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        if mode is not None:
            tmp.chmod(mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read_optional(path: Path) -> bytes | None:
    try:
        with path.open("rb") as stream:
            return stream.read(core.MAX_SDPP + 1)
    except FileNotFoundError:
        return None


def _is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    return bool(is_junction and is_junction(path))


def _folder_files(folder: Path) -> list[Path]:
    found = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".") and not _is_link(Path(root, d))]
        for name in files:
            path = Path(root, name)
            if name.startswith(".") or path.suffix == ".sdpp" or _is_link(path) or not path.is_file():
                continue
            found.append(path)

    def order(path: Path) -> tuple[str, ...]:
        parts = path.relative_to(folder).parts
        return tuple(p.lower() for p in parts) if os.name == "nt" else parts
    return sorted(found, key=order)


def sign_folder(folder: str | os.PathLike[str], domain: str, selector: str, key: Any, *, embed: bool | None = None,
                time: int | None = None, deterministic: bool = False,
                warn: Callable[[str], None] | None = None,
                witness_pointers: tuple[str, ...] = ()) -> list[Path]:
    """Sign every file in `folder` (recursively) that lacks a current record from `domain`/`selector`, and return the
    written paths (the signed file when embedded in place, otherwise its `.sdpp` sidecar).

    Dot-paths, `.sdpp` files, and symlinks (files and directories) are skipped, and so is a file whose embedded
    signature already holds a current cryptographically verified record from this signer and key. Symlinked sidecars
    are refused. Stale and invalid records are omitted individually; files with unsupported records are skipped with a warning. Supported formats are
    embedded in place (unless `embed` is false; JS/CSS/JSON require explicit `embed=True`) with a sidecar fallback, and a now-redundant sidecar (only this
    signer's or stale records) is removed. A file whose sidecar holds other signers' current records is co-signed in
    the sidecar instead: embedding would change the file and invalidate them."""
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError(f"{folder} is not a folder")
    core.owner(domain, selector)
    if deterministic:
        core.sign_line(bytes(64), key, domain, selector, 0, deterministic=True)
    my_pub = public_key(key)

    def _is_mine(record: Record) -> bool:
        return record.domain == domain and record.selector == selector and record.public_key == my_pub

    if warn is None:
        def warn(message: str) -> None:
            print(f"warning: {message}", file=sys.stderr)
    files = _folder_files(folder)
    for path in files:
        sidecar = Path(f"{path}.sdpp")
        if _is_link(sidecar):
            raise ValueError(f"Refusing to follow symlinked sidecar {sidecar}")
    now = _when(time)
    written: list[Path] = []
    for path in files:
        data = path.read_bytes()
        sidecar = Path(f"{path}.sdpp")
        if _is_link(sidecar):
            raise ValueError(f"Refusing to follow symlinked sidecar {sidecar}")
        existing = _read_optional(sidecar)
        whole = hashlib.sha512(data).digest()
        fallback = None  # why a file that could carry an embedded signature gets a sidecar instead
        try:
            found = embedding.extract(data, path.name)
        except FormatError as exc:
            found, fallback = None, str(exc)
        digest = None if found is None else hashlib.sha512(found.content).digest()
        try:
            detached = _current_parsed(existing, whole, DETACHED)
            embedded = [] if found is None else _current_parsed(found.payload, digest, found.format)
        except Unsupported as exc:
            warn(f"{path}: unsupported record; leaving file and sidecar unchanged: {exc}")
            continue
        if any(_is_mine(rec) for _, rec in embedded):
            continue
        want_embed = embed if embed is not None else found is None or found.format not in ("js", "css", "json")
        if want_embed and found is not None and any(not _is_mine(rec) for _, rec in detached):
            found = None
            fallback = (f"{sidecar.name} holds other signers' signatures, which embedding would invalidate by "
                        f"changing the file")
        if want_embed and found is not None:
            line = core.sign_line(digest, key, domain, selector, now, None, found.format, deterministic,
                                  witness_pointers)
            try:
                signed = embedding.rewrite(data, path.name, found, _lines([*(ln for ln, _ in embedded), line]))
            except FormatError as exc:
                fallback = str(exc)
            else:
                _replace(path, signed)
                if existing is not None:
                    sidecar.unlink()
                written.append(path)
                continue
        if any(_is_mine(rec) for _, rec in detached):
            continue
        if want_embed and fallback is not None:
            warn(f"{path}: {fallback}; signing in {sidecar.name} instead")
        out = _lines([*(ln for ln, _ in detached), core.sign_line(whole, key, domain, selector, now, None, DETACHED,
                                                                   deterministic, witness_pointers)])
        try:
            core.split_sidecar(out)
        except FormatError as exc:
            raise FormatError(f"{sidecar}: {exc}") from exc
        _replace(sidecar, out)
        written.append(sidecar)
    return written

# --- 3. Inspecting --------------------------------------------------------------------------------------------

def detect_format(data: bytes, filename: str | None = None) -> str | None:
    """The embedded binding identifier for a file, or None."""
    binding = embedding.detect(bytes(data), filename)
    return None if binding is None else binding.name


def extract_embedded(data: bytes, filename: str | None = None) -> Extracted | None:
    """`C` and the embedded payload, or None when the file is not a supported container."""
    return embedding.extract(bytes(data), filename)


def strip_embedded(data: bytes, filename: str | None = None) -> bytes:
    """`C`, the exact signed bytes; an error if no embedded signature is present."""
    found = embedding.extract(bytes(data), filename)
    if found is None or found.payload is None:
        raise FormatError("No embedded SDPP signature found")
    return found.content


def parse_record(line: str | bytes) -> Record:
    """Strict version 1 grammar and limits; `Unsupported` for a future version or an unimplemented algorithm."""
    if isinstance(line, (bytes, bytearray, memoryview)):
        try:
            line = bytes(line).decode("ascii")
        except UnicodeError as exc:
            raise FormatError("Expected an ASCII record line") from exc
    return core.parse(line)


def parse_sidecar(data: bytes) -> list[str]:
    """The record lines of a detached sidecar (strict framing)."""
    return [line.decode("ascii") for line in core.split_sidecar(bytes(data))]


# --- 4. Verifying ---------------------------------------------------------------------------------------------

def _signed_target(data: bytes, sidecar: bytes | None, filename: str | None) -> tuple[str, bytes, bytes | None]:
    if sidecar is not None:
        return DETACHED, data, bytes(sidecar)
    found = embedding.extract(data, filename)
    if found is not None:
        return found.format, found.content, found.payload
    return DETACHED, data, None


def verify_offline(data: bytes, *, sidecar: bytes | None = None, filename: str | None = None) -> list[OfflineResult]:
    """Check digests and ML-DSA signatures with the enclosed keys, without network access. An unsigned file gives an
    empty list; malformed framing raises `FormatError`."""
    binding, content, payload = _signed_target(bytes(data), sidecar, filename)
    if payload is None:
        return []
    digest = hashlib.sha512(content).digest()
    results = []
    for line in core.split_sidecar(payload):
        try:
            record = core.parse(line.decode("ascii"))
        except Unsupported as exc:
            results.append(OfflineResult(exc.domain, exc.selector, exc.time, exc.algorithm, False, str(exc)))
            continue
        except FormatError as exc:
            results.append(OfflineResult(None, None, None, None, False, str(exc)))
            continue
        if record.digest != digest:
            valid, reason = False, "Content digest mismatch"
        else:
            try:
                valid = core.check_signature(record, binding)
            except Unsupported as exc:
                valid, reason = False, str(exc)
            else:
                reason = (f"Signature verifies with the enclosed {record.algorithm} key" if valid
                          else "Signature does not match the enclosed key")
        results.append(OfflineResult(record.domain, record.selector, record.time, record.algorithm, valid, reason))
    return results


def _certificate(value: Any) -> _asn1_x509.Certificate:
    if isinstance(value, _asn1_x509.Certificate):
        return value
    if isinstance(value, _crypto_x509.Certificate):
        return _asn1_x509.Certificate.load(value.public_bytes(_Encoding.DER))
    if isinstance(value, (bytes, bytearray)):
        return _asn1_x509.Certificate.load(bytes(value))
    raise TypeError("Expected TSA root certificates")


def _roots(tsa_roots: Any) -> list[_asn1_x509.Certificate]:
    """`public`, a PEM bundle (text or bytes), or a list of certificates."""
    if isinstance(tsa_roots, (str, bytes, bytearray)):
        if tsa_roots in (PUBLIC_ROOTS, PUBLIC_ROOTS.encode("ascii")):
            return timestamps._PublicRoots(timestamps.load_roots(PUBLIC_TSA_ROOTS_PEM))
        return timestamps.load_roots(bytes(tsa_roots) if not isinstance(tsa_roots, str) else tsa_roots)
    if tsa_roots is None:
        raise ValueError("No TSA trust anchor supplied")
    roots = [_certificate(c) for c in tsa_roots]
    if not roots:
        raise ValueError("No TSA trust anchor supplied")
    return roots


def _resolver(name: str | None) -> str:
    name = name or "cloudflare"
    if name not in RESOLVERS:
        raise ValueError(f"Unknown resolver {name!r}; expected one of {', '.join(RESOLVERS)}")
    return name


def verify(data: bytes, *, sidecar: bytes | None = None, filename: str | None = None, resolver: str = "cloudflare",
           tsa_roots: Any = None, algorithms: Iterable[str] | None = None,
           lookup_txt: Callable[[str], Any] | None = None,
           lookup_provider: Callable[[str, str], Any] | None = None,
           witnesses: Iterable[str] | None = None, min_witnesses: int = 1, threshold: int = witness.THRESHOLD,
           witness_get: Callable[..., bytes] | None = None,
           fetch_https_key: Callable[[str, str, str], bytes] | None = None, local_dnssec: bool = False) -> Report:
    """The draft's full verification procedure: `sidecar` if given, otherwise the embedded signature, otherwise
    `Unsigned`. `tsa_roots`: `public`, PEM, certificates, or None to skip timestamps. `algorithms`: the accepted
    algorithm names (default both). `lookup_txt(name)` replaces DNS. Publisher contact is off unless the caller passes
    `fetch_https_key=sdpp.fetch_https_key` or another explicit confirmation callback `(domain, selector, ph)`.
    Raises only for invalid options; verification failures are statuses. The report's `binding` is `detached` for a
    sidecar or a file of no supported format, otherwise the detected format, also when the file is unsigned or its
    block is malformed or outside the profile."""
    resolver = _resolver(resolver)
    accepted = core.policy(algorithms or None)
    roots = None if tsa_roots is None else _roots(tsa_roots)
    selected = witness.policy(witnesses, min_witnesses, threshold)
    if lookup_provider and (lookup_txt or local_dnssec):
        raise ValueError("lookup_provider cannot be combined with lookup_txt or local_dnssec")
    if local_dnssec and lookup_txt is not None:
        raise ValueError("local_dnssec cannot use a preclassified lookup_txt callback")
    def resolve(name):
        if lookup_txt is not None:
            answer = core.to_answer(lookup_txt(name))
            return Answer(answer.txt, answer.state)
        return doh.agreement(name, resolver, local_dnssec=local_dnssec, query=lookup_provider)

    def public_record(record, line):
        pointers = tuple(v for k, v in record.evidence if k == "wit")
        return witness.check(record.domain, record.selector, line, pointers, ids=selected,
                             minimum=min_witnesses, threshold=threshold, get=witness_get)
    confirm = fetch_https_key
    check_time = None if roots is None else (lambda record: timestamps.evaluate(record, roots, binding))
    check_cutoff = None if roots is None else (lambda record, na: timestamps.cutoff_problem(record, roots, na, binding))
    try:
        binding, content, payload = _signed_target(bytes(data), sidecar, filename)
    except FormatError as exc:
        status = UNABLE_TO_VERIFY if isinstance(exc, UnsupportedProfile) else INVALID
        return Report(detect_format(data, filename) or DETACHED, [Result(status, str(exc))], 0, 0)
    report = core.verify(content, payload, binding, resolve, confirm, check_time, accepted, check_cutoff,
                         public_record if selected else None)
    if not report.key_lookups:
        return report
    mode = "caller" if lookup_txt or lookup_provider else "local" if local_dnssec else "resolver"
    return Report(report.binding, report.records, report.key_lookups, report.https_lookups,
                  mode, resolver if mode != "caller" else None)


def lookup_key(domain: str, selector: str, *, resolver: str = "cloudflare") -> Answer:
    """DNS-over-HTTPS TXT lookup at `dns_name(domain, selector)` with its DNSSEC state."""
    return doh.lookup_key(domain, selector, resolver=_resolver(resolver))


def fetch_https_key(domain: str, selector: str, ph: str) -> bytes:
    """GET raw bytes at `https_key_url` (512 octets, HTTP 200, `text/plain`, at most one allowed redirect)."""
    return doh.fetch_https_key(domain, selector, ph)


def lookup_https_key(domain: str, selector: str, ph: str | None = None, *, public: Any = None,
                     algorithm: str | None = None,
                     fetch_https_key: Callable[[str, str, str], bytes] | None = None) -> PublishedKey:
    """Explicit, unverified publisher lookup without a DNS TXT query. Supply the original public key or full ph."""
    domain = input_domain(domain)
    dns_name(domain, selector)
    if public is not None:
        raw = public_key(public)
        digest = key_fingerprint(raw)
        if ph is not None and ph != digest:
            raise FormatError("Public key hash mismatch")
        if algorithm is not None and algorithm != key_algorithm(raw):
            raise FormatError("Public key algorithm mismatch")
        ph, algorithm = digest, key_algorithm(raw)
    if ph is None:
        raise FormatError("Expected the original public key or full ph")
    filename = key_file_stem(ph) + ".txt"
    body = (fetch_https_key or doh.fetch_https_key)(domain, selector, ph)
    item = inspect_key_file(body)
    if item.ph is None:
        item.check_identity(domain, selector, algorithm)
        return replace(item, original_ph=ph)
    item.check(domain, selector, ph, algorithm=algorithm, filename=filename)
    return item


def is_verified(report: Report) -> bool:
    """True for a nonempty report with every record verified."""
    return bool(report.records) and all(r.status in core.VERIFIED_STATUSES for r in report.records)


# --- 5. RFC 3161 timestamps -----------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Target:
    lines: list[bytes]
    index: int
    record: Record
    embedded: Extracted | None


def _select_record(spec: int | str | None, count: int) -> int:
    if spec is None:
        spec = 1
    if spec == LAST_RECORD:
        return count - 1
    if isinstance(spec, bool):
        raise ValueError("record must be a positive integer or 'last'")
    try:
        number = int(spec.strip()) if isinstance(spec, str) else int(spec)
    except (TypeError, ValueError) as exc:
        raise ValueError("record must be a positive integer or 'last'") from exc
    if not 1 <= number <= count:
        raise ValueError("record must identify a line in the supplied signature (starting at 1)")
    return number - 1


def _timestamp_target(target: bytes, record: int | str | None, filename: str | None) -> _Target:
    """The lines, selected index and parsed record of a sidecar or embedded-signature file, after checking that
    record's digest (embedded) and signature."""
    target = bytes(target)
    embedded = None
    binding = DETACHED
    if not (filename or "").lower().endswith(".sdpp") and embedding.detect(target, filename) is not None:
        found = embedding.extract(target, filename)
        if found is None or found.payload is None:
            raise FormatError("No embedded SDPP signature found")
        lines, binding, embedded = core.split_sidecar(found.payload), found.format, found
    else:
        lines = core.split_sidecar(target)
    index = _select_record(record, len(lines))
    parsed = core.parse(lines[index].decode("ascii"))
    if embedded is not None and parsed.digest != hashlib.sha512(embedded.content).digest():
        raise ValueError("Selected record digest does not match embedded file content")
    if not core.check_signature(parsed, binding):
        raise ValueError("Selected record has an invalid signature")
    if len(parsed.timestamp_tokens) >= core.MAX_TOKENS:
        raise ValueError(f"Selected record already has {core.MAX_TOKENS} timestamps")
    return _Target(lines, index, parsed, embedded)


def _covered(record: Record, renew: bool) -> bytes:
    """The bytes a new token covers: the decoded signature, or for a renewal the record's last decoded `tst`."""
    if not renew:
        return record.signature
    if not record.timestamp_tokens:
        raise ValueError("Selected record has no timestamp to renew")
    try:
        return core.decode64(record.timestamp_tokens[-1])
    except FormatError as exc:
        raise ValueError("Selected record's last timestamp is not canonical Base64") from exc


def _collect_dns(r: Record) -> Capture:
    if any(name == "dns" for name, _ in r.evidence):
        raise DiscoveryError("Record already carries DNS evidence; it will not be replaced")
    if len(r.evidence) + 2 > core.MAX_EVIDENCE:
        raise DiscoveryError("Not enough evidence fields for dns and tst")
    capture = Capture()
    answer = doh.lookup(dns_name(r.domain, r.selector), capture=capture)
    if answer.state != "secure" or not capture.count:
        raise DiscoveryError("No DNSSEC-authenticated key record")
    algorithm, ph, _, capture.cutoff = core.key_record(answer.txt)
    if ph is None:
        raise Revoked("DNSSEC key record revokes this selector")
    if algorithm != r.algorithm or ph != core.fingerprint(r.public_key):
        raise DiscoveryError("DNSSEC key record does not match the signing key")
    return capture


def _stamp_target(t: _Target, renew: bool, capture: Capture | None) -> bytes:
    if capture is None:
        return _covered(t.record, renew)
    if renew:
        raise EvidenceError("Cannot add DNSSEC evidence during renewal")
    return timestamps.joint_target(t.record, t.embedded.format if t.embedded else DETACHED, capture.wire.getvalue())


def timestamp_request(target: bytes, *, record: int | str = 1, filename: str | None = None,
                      renew: bool = False) -> bytes:
    """A DER TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce, certReq) over the selected record's decoded
    signature, or with `renew` over its last decoded `tst`. `record` is 1-based or `last`."""
    t = _timestamp_target(target, record, filename)
    return timestamps.request(_covered(t.record, renew))


def fetch_timestamp(url: str, request: bytes, *, timeout: float = 30.0) -> bytes:
    """POST a TimeStampReq to an HTTP(S) TSA (no redirects) and return the TimeStampResp (at most 131072 octets)."""
    return tsa.post(url, bytes(request), connect_timeout=timeout, timeout=timeout)


def timestamp_attach(target: bytes, request: bytes, response: bytes, tsa_roots: Any, *, record: int | str = 1,
                     filename: str | None = None, renew: bool | None = None) -> bytes:
    """Check a TSA response against its request (status, nonce, imprint, policy), validate the token against
    `tsa_roots`, append `; tst=<Base64 token>` to the selected record and return the new sidecar or file. `renew`
    None detects a renewal request from its imprint. The input is never modified; any broken limit is an error."""
    return _attach(target, request, response, tsa_roots, record=record, filename=filename, renew=renew)[0]


def _attach(target: bytes, request: bytes, response: bytes, tsa_roots: Any, *, record: int | str | None,
            filename: str | None, renew: bool | None, capture: Capture | None = None) -> tuple[bytes, TimestampProof]:
    """`timestamp_attach` plus the attached token's proof."""
    t = _timestamp_target(target, record, filename)
    roots = _roots(tsa_roots)
    if renew is None:
        imprint = timestamps.request_imprint(bytes(request))
        renew = (imprint != hashlib.sha512(t.record.signature).digest() and bool(t.record.timestamp_tokens)
                 and imprint == hashlib.sha512(_covered(t.record, True)).digest())
    covered = _stamp_target(t, renew, capture)
    token, proof = _validated_token(request, response, covered, roots, capture)
    return _append_tokens(t, target, filename, capture, [token]), proof


def _validated_token(request: bytes, response: bytes, covered: bytes, roots: list,
                     capture: Capture | None) -> tuple[bytes, TimestampProof]:
    token = timestamps.response_token(bytes(response), bytes(request), covered)
    proof = timestamps.verify_token(token, covered, roots)
    if capture is not None:
        timestamps.check_archive_interval(token, capture)
    return token, proof


def _append_tokens(t: _Target, target: bytes, filename: str | None, capture: Capture | None,
                   tokens: list[bytes]) -> bytes:
    lines = list(t.lines)
    if capture is not None:
        lines[t.index] += b"; dns=" + core.b64(capture.wire.getvalue()).encode("ascii")
    for token in tokens:
        lines[t.index] += b"; tst=" + core.b64(token).encode("ascii")
    if len(lines[t.index]) > core.MAX_LINE:
        raise FormatError(f"Timestamp would exceed the {core.MAX_LINE}-octet record line limit")
    core.parse(lines[t.index].decode("ascii"))
    payload = _lines(lines)
    core.split_sidecar(payload)
    if t.embedded is None:
        return payload
    return embedding.rewrite(bytes(target), filename, t.embedded, payload)


def verify_timestamp(token: bytes, target: bytes, tsa_roots: Any) -> TimestampProof:
    """Validate one token whose imprint must be SHA-512(`target`) (the decoded signature for a direct token, the
    decoded preceding token for a renewal) against TSA roots."""
    return timestamps.verify_token(bytes(token), bytes(target), _roots(tsa_roots))


def load_tsa_roots(pem: bytes | str) -> list[_asn1_x509.Certificate]:
    """Parse a PEM bundle of TSA root certificates (error if empty)."""
    return timestamps.load_roots(pem)
