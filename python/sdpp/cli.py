"""`sdpp`, the SDPP command-line tool (Python). It follows the command-line contract shared with the Go `sdpp`, so one
reference page documents both: keygen, sign, sign-folder, verify, inspect, strip, timestamp, timestamp-request,
timestamp-attach, preserve, renew, witness and evidence."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any
import unicodedata
from urllib.parse import urlsplit

import idna

from . import api, core, doh, embed as embedding, keys, rdap, timestamps, tsa, witness, witness_publish
from .core import ALGORITHM_INFO, DiscoveryError, FormatError
from .timestamps import TimestampProof

MAX_ROOTS_FILE = 4 * 1024 * 1024
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
LABEL = "  {:<12} {}"

FORMAT_LABELS = {
    "png": "PNG image", "jpeg": "JPEG image", "webp": "WebP image", "gif": "GIF image", "pdf": "PDF document",
    "mov": "QuickTime video", "mp4": "MP4 video", "webm": "WebM video", "mp3": "MP3 audio",
    "docx": "Word document", "xlsx": "Excel workbook", "pptx": "PowerPoint presentation", "html": "HTML page",
    "js": "JavaScript file", "css": "CSS stylesheet", "json": "JSON file",
}

USAGE = """\
sdpp {version} - Simple Domain Provenance Protocol (https://sdpp.net)

Usage:
  sdpp <command> [options]

Commands:
  keygen             Create an ML-DSA signing key and the records to publish for it
  inspect-key        Inspect a saved public key file offline, regardless of its local name
  lookup-key         Request an unverified HTTPS record without a DNS TXT lookup
  sign               Sign one file (a .sdpp file, or inside the file with --embed) and timestamp it
  sign-folder        Sign every file in a folder that lacks a current signature
  verify             Verify a file's signatures (DNS, key record witnesses, timestamps)
  witness            Save or inspect public key records (save, status)
  evidence           Add stored or supplied witness pointers (add-witness)
  inspect            Show a file's format and signature records without network access
  strip              Write the exact signed original without its embedded signature
  timestamp          Add a trusted RFC 3161 timestamp to a signature (request, fetch, validate, attach)
  preserve           Save current DNSSEC authorization with a joint timestamp (requires consent)
  renew              Renew the last timestamp in place, keeping the original evidence
  timestamp-request  Write an offline RFC 3161 request for a signature
  timestamp-attach   Validate a TSA response and attach its token
  version            Print the version
  help               Show help for a command: sdpp help <command>

Exit codes: 0 success; 1 when verify finds a signature that is not verified; 2 for usage errors and failures.
"""

HELP = {
    "keygen": """\
Usage: sdpp keygen --domain DOMAIN --selector NAME [--alg mldsa87|mldsa65] [--out-dir DIR] [--key FILE]
                   [--passphrase-env NAME] [--insecure-plaintext] [--json]

Creates a new ML-DSA signing key for DOMAIN and writes three new files (it never overwrites one):
  NAME.pem  the private key (PKCS#8, encrypted with a passphrase that is asked for twice). Its first
            lines name DOMAIN and NAME, so signing never asks for them
  STEM.txt  the identified key record including DOMAIN and NAME
  STEM.pub  the labeled Base64 public key (optional discovery)
Publish only the printed DNS value at NAME._sdpp.DOMAIN. DNSSEC is recommended and needs no website files.
For unsigned DNS, serve STEM.txt at https://DOMAIN/.well-known/sdpp/STEM.txt and confirm a matching witness
capture before signing. STEM comes from the first 100 bits of the key digest. Keep the .pem file private.

Options:
  --domain DOMAIN         signing domain, e.g. example.org
  --selector NAME         key name (a DNS label), e.g. key1
  --alg ALG               mldsa87 (ML-DSA-87, default) or mldsa65 (ML-DSA-65, smaller signatures)
  --out-dir DIR           folder for the files (default: the current folder; created if missing)
  --key FILE              private key path (default: DIR/NAME.pem)
  --passphrase-env NAME   read the passphrase from environment variable NAME instead of asking
  --insecure-plaintext    write the private key unencrypted, without a passphrase (not recommended)
  --json                  print the result as JSON""",
    "inspect-key": """\
Usage: sdpp inspect-key FILE [--json]

Read a labeled .txt or .pub file without using its name or contacting any service.
The declared domain, selector and internally consistent key information do not prove authorization.""",
    "lookup-key": """\
Usage: sdpp lookup-key --domain DOMAIN --selector NAME --ph BASE64 [--json]
       sdpp lookup-key --record FILE [--json]

Explicitly contact the publisher over HTTPS using the full original digest or one signed record
(detached .sdpp or embedded). No DNS TXT or witness queries. This discloses your IP and lookup time.
A match is unverified: it cannot establish current or historical authorization.""",
    "sign": """\
Usage: sdpp sign FILE --key KEY [--embed] [--out FILE] [--source URL]
                 [--passphrase-env NAME] [--no-timestamp] [--no-dns-evidence] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Signs FILE locally with the key file KEY, which also says which domain and selector it signs for. By default
the signature goes into FILE.sdpp; when FILE.sdpp exists the new record is appended and its current records are kept (a file
with stale or unreadable records is replaced). With --embed the signature goes inside PNG, JPEG, WebP, GIF,
PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON files and the signed copy is
written to NAME-signed.EXT; other files, and signatures that do not fit (an Office ZIP comment holds at most
65,535 bytes), fall back to FILE.sdpp with a note saying why.

By default, first asks Cloudflare DNS for the published key and signs nothing if it is a different or revoked
one. Then validates the DNSSEC chain locally and asks Certum for one RFC 3161 timestamp binding the signature
and chain. Without a usable chain, requests signature time only (DigiCert, then Sectigo). The authority sees
your IP, a SHA-512 imprint and nonce, not the file.
Failure leaves the file signed with a warning. Retry with sdpp timestamp FILE --in-place.

Options:
  --key KEY               private key file from sdpp keygen; the passphrase is asked for when it is encrypted
  --embed                 put the signature inside the file when its format allows
  --out FILE              write the signed copy or the signature file here instead (must not exist)
  --source URL            record the file's canonical http(s) URL in the signature (u=)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-dns-evidence       skip every DNS check and request a signature-only timestamp
  --second-tsa URL        require two independent joint timestamps; no signature-only fallback
  --no-timestamp          sign fully offline; implies --no-dns-evidence
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate the timestamp against the CA certificates in this PEM file instead
  --json                  print the result as JSON""",
    "sign-folder": """\
Usage: sdpp sign-folder FOLDER --key KEY [--embed]
                        [--passphrase-env NAME] [--no-timestamp] [--no-dns-evidence] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Signs every file in FOLDER (recursively) that lacks a current signature from the domain and selector named in
the key file KEY, skipping names that start with a dot and .sdpp files. Stale signatures are dropped; other domains' current signatures are kept.
Signatures go into FILE.sdpp files; with --embed, supported formats are signed in place (a now-redundant
.sdpp file is removed) and other files get a .sdpp file. DNS is checked first and each newly signed file is
timestamped, as by "sdpp sign", one request at a time (retries with backoff, HTTP 429 and Retry-After honored, at least 15 s
between two Sectigo requests); a failed timestamp is only a warning.

Prints each written path on its own line on stdout and nothing else; progress and warnings go to stderr.

Options:
  --key KEY               private key file from sdpp keygen
  --embed                 sign supported formats in place instead of writing .sdpp files
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-dns-evidence       skip every DNS check and request signature-only timestamps
  --second-tsa URL        require two independent joint timestamps; no signature-only fallback
  --no-timestamp          sign fully offline; implies --no-dns-evidence
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate timestamps against the CA certificates in this PEM file instead
  --json                  print the key, each written file and its timestamp, and the warnings as JSON""",
    "witness": """\
Usage: sdpp witness save|status --domain DOMAIN --selector NAME [--witness ia,arquivo,perma]
                   [--ph BASE64] [--min-witnesses 1|2] [--pointer perma:AB12-CD34] [--confirm] [--json]

Save checks the published .txt against DNS. Use --confirm to submit to configured accounts.
If DNS is revoked, provide the original full digest with --ph to locate the tombstone.
Use --pointer to store a manually checked Perma.cc link on this device.
Set IA_ACCESS_KEY and IA_SECRET_KEY for Wayback, PERMA_API_KEY for Perma.cc. Without
credentials, use the manual links. Arquivo.pt requires ArchivePageNow. Submitted is not
confirmed. Status reads the indexes, never the publisher. Perma.cc is link only.""",
    "evidence": """\
Usage: sdpp evidence add-witness FILE [--pointer perma:AB12-CD34] [--out PATH]

Append unsigned pointers to a sidecar or embedded records without re-signing.
By default use saved pointers for each record and update the signature file atomically.""",
    "verify": """\
Usage: sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9|dnssb] [--tsa-ca PATH] [--no-tsa]
                   [--algorithms mldsa87,mldsa65] [--expected-domain DOMAIN] [--any-expected]
                   [--no-witness | --witness ia,arquivo,perma] [--min-witnesses 1|2]
                   [--local-dnssec] [--confirm-publisher] [--registration] [--json]

Verifies FILE's signatures: those in --sidecar, else in FILE.sdpp when it exists, else the one embedded in
FILE. Each signing key must match the domain's DNS TXT record at NAME._sdpp.DOMAIN (DNS-over-HTTPS with
DNSSEC); proven unsigned delegations require three agreeing resolvers. By default independent
archives see the key URL and your IP address, not your file. --no-witness disables these lookups.
--confirm-publisher permits a direct request only when public corroboration is absent.
Timestamps are checked against the built-in public TSA roots.

Shows, per signature: the result, the signing domain and key, the algorithm, how the key was authorized, the
signer's claimed time and the timestamp evidence. Exit code 0 when every signature is Verified and matches
the expected domain if supplied, 1 otherwise (including Unsigned). --any-expected relaxes this policy.

Options:
  --sidecar FILE.sdpp     detached signature file to check
  --resolver NAME         first DNS-over-HTTPS resolver: cloudflare (default), google, quad9 or dnssb
  --tsa-ca PATH           trust the TSA CA certificates in this PEM file instead of the built-in roots
  --no-tsa                do not check timestamps (time evidence "not checked")
  --algorithms LIST       accepted algorithms (default mldsa87,mldsa65); others are "Unable to verify"
  --expected-domain DOMAIN  require every signature to verify for this exact domain
  --any-expected          accept at least one verified record for --expected-domain; still show all records
  --local-dnssec          verify live DNSSEC proofs locally instead of trusting the resolver
  --no-witness            disable key record witness lookups and links
  --witness LIST          select ia,arquivo,perma (Perma.cc is link only)
  --min-witnesses N       require matching copies from 1 (default) or 2 witnesses for the public-record label;
                          a warning is shown while the oldest one is less than 30 days old
  --confirm-publisher     try publisher HTTPS only if uncorroborated (reveals your IP and time)
  --registration          also show when each signing domain was registered, as its registry reports over RDAP
                          (this contacts data.iana.org and the registry); a domain registered less than 30 days
                          ago gets a warning, as lookalike domains are usually new. Informational: it never
                          changes a result or the exit code
  --json                  print the report as JSON""",
    "inspect": """\
Usage: sdpp inspect FILE [--sidecar FILE.sdpp] [--json]

Shows FILE's format and each signature record (algorithm, domain, key name, claimed time, source, number of
timestamps) with an offline check of each signature against its enclosed key. Makes no network requests, so
it does not show whether the domain authorized the key: "sdpp verify" does.""",
    "strip": """\
Usage: sdpp strip FILE --out FILE

Writes the exact signed original of FILE, without its embedded SDPP signature, to --out (never overwrites).""",
    "preserve": """\
Usage: sdpp preserve FILE [--sidecar FILE.sdpp] [--out FILE] [--record N|last] [--confirm] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Use the content file. Checks its signature and current DNSSEC authorization; no private key needed.
Updates FILE.sdpp or the selected sidecar in place, or creates FILE-preserved.ext for an embedded
signature. --out writes a new copy instead. Default record: last. Evidence dates preservation, not signing.
--confirm consents to sending the selector name to Cloudflare and a hash and nonce to the selected
timestamp authorities. Each sees your IP address. --second-tsa requires both joint timestamps.
Without consent or a valid joint proof, nothing is written.""",
    "renew": """\
Usage: sdpp renew FILE [--record N|last] [--tsa URL] [--tsa-ca PATH] [--json]

Short for sdpp timestamp FILE --in-place --renew. Supply the .sdpp sidecar or the embedded file.
Renew before certificate expiry. The authority sees a hash of the last token, a nonce and your IP.""",
    "timestamp": """\
Usage: sdpp timestamp FILE (--out FILE | --in-place) [--renew] [--no-dns-evidence] [--record N|last] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH]
                      [--json]

Adds a trusted RFC 3161 timestamp to a signature in one step: request, fetch, validate, attach. FILE is a
.sdpp file or a file with an embedded signature. Authorities, fallback and validation are as for
"sdpp sign". A direct request tries to add DNSSEC evidence using the current DNS record; this proves
existence by the timestamp, not the signing date. Existing evidence is never replaced.

Options:
  --out FILE              write the timestamped copy here (must not exist)
  --in-place              replace FILE
  --renew                 add a renewal over the record's last timestamp (before its certificates expire)
  --no-dns-evidence       skip DNS and request a signature-only timestamp
  --second-tsa URL        require two independent joint timestamps (not for --renew)
  --record N|last         which signature record to timestamp (default: last)
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate against the CA certificates in this PEM file instead
  --json                  print the result as JSON""",
    "timestamp-request": """\
Usage: sdpp timestamp-request FILE --out REQUEST.tsq [--record N|last] [--renew]

Writes an RFC 3161 request (SHA-512 imprint, random nonce) for a signature record of FILE (a .sdpp file or a
file with an embedded signature) to send to any timestamp authority. Default record: 1. --renew requests a
renewal over the record's last timestamp.""",
    "timestamp-attach": """\
Usage: sdpp timestamp-attach FILE --request REQUEST.tsq --response RESPONSE.tsr --out FILE [--record N|last]
                             [--tsa-ca PATH]

Checks the authority's response against the request (status, nonce, imprint), validates the token against
the built-in public TSA roots (or the CA certificates in --tsa-ca PATH), appends it to the record (default
record: 1; a renewal request is recognized) and writes the result to --out (never overwrites).""",
    "version": """\
Usage: sdpp version

Prints the version.""",
    "help": """\
Usage: sdpp help [COMMAND]

Shows the list of commands, or the help for COMMAND.""",
}


class UsageError(Exception):
    """A command-line usage problem: exit code 2 and the command's help."""


class CliError(Exception):
    """A failure reported as `sdpp: <message>` with exit code 2."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # noqa: D401 - argparse hook
        raise UsageError(message)


def _parser(name: str) -> _Parser:
    return _Parser(prog=f"sdpp {name}", add_help=False, allow_abbrev=False)


# --- input and output helpers ---------------------------------------------------------------------------------

def _warn(message: str) -> None:
    print(f"warning: {message}", file=sys.stderr)


def _note(message: str) -> None:
    print(message, file=sys.stderr)


def _when(seconds: int | None) -> str:
    if seconds is None:
        return "unknown"
    try:
        return (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except OverflowError:
        return str(seconds)


def _algorithm(name: str | None) -> str:
    info = ALGORITHM_INFO.get(name or "")
    if info is None:
        return f"{name} (not supported)" if name else "unknown"
    return f"{info.display} (post-quantum signature)"


def _format(name: str | None) -> str:
    return FORMAT_LABELS.get(name or "", name or "unknown")


def _read_limited(path: str | os.PathLike[str], limit: int) -> bytes:
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise CliError(f"{path} exceeds {limit} bytes")
    return data


def _read_head(path: str | os.PathLike[str], limit: int) -> bytes:
    """At most `limit` bytes (an oversized signature file then fails the framing checks instead of filling memory)."""
    with open(path, "rb") as stream:
        return stream.read(limit)


def _read_target(path: Path) -> bytes:
    if path.name.lower().endswith(".sdpp"):
        return _read_head(path, core.MAX_SDPP + 1)
    return path.read_bytes()


def _refuse_existing(path: str | os.PathLike[str]) -> None:
    if os.path.lexists(path):
        raise CliError(f"{path} already exists; refusing to overwrite it")


def _write_new(path: str | os.PathLike[str], data: bytes, mode: int = 0o666) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    except FileExistsError:
        raise CliError(f"{path} already exists; refusing to overwrite it") from None
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise


def _json(document: Any) -> None:
    print(json.dumps(document, indent=2))


def _secret(prompt: str) -> str:
    """A passphrase from the terminal (not echoed), or one line of standard input when it is not a terminal."""
    stdin = sys.stdin
    if stdin is not None and stdin.isatty():
        return getpass.getpass(prompt)
    line = stdin.readline() if stdin is not None else ""
    if not line:
        raise CliError("no passphrase given (use --passphrase-env NAME when not running in a terminal)")
    return line.rstrip("\r\n")


def _env_passphrase(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise CliError(f"Environment variable {name} is not set or empty")
    return value


def _signing_key(args: argparse.Namespace, warn: Callable[[str], None]) -> api.KeyFile:
    """Open the key file for signing: say which name it signs for, ask for the passphrase of an encrypted key and,
    unless DNS is off, compare the key with the published one."""
    data = _read_limited(args.key, keys.MAX_KEY_FILE)
    try:
        label = api.key_file_label(data)
    except FormatError as exc:
        raise CliError(f"{args.key}: {exc}") from exc
    check_dns = not (args.no_timestamp or args.no_dns_evidence)
    _note(f"Signing as {label.selector}._sdpp.{_display_domain(label.domain)}{'' if check_dns else ' (DNS not checked)'}")
    passphrase = None
    if label.encrypted:
        passphrase = _env_passphrase(args.passphrase_env) if args.passphrase_env else _secret("Key passphrase: ")
    key = api.load_key_file(data, passphrase)
    warning = _check_signing_key(key) if check_dns else None
    if warning:
        warn(warning)
    return key


def _check_signing_key(k: api.KeyFile) -> str | None:
    """Compare a key with the key record published for its domain and selector, before anything is signed or written.
    It asks one resolver: this protects the signer from the wrong key, and authorizes nothing for readers. Returns the
    warning for a key that can sign but does not verify yet."""
    name = api.dns_name(k.domain, k.selector)
    unpublished = f"DNS has no key record at {name} yet. Signatures verify only once it is published"

    def unconfirmed(problem: object) -> CliError:
        return CliError(f"DNS could not confirm the key for {name} ({problem}). Nothing was signed. To sign without "
                        "checking DNS, add --no-dns-evidence")

    try:
        answer = api.lookup_key(k.domain, k.selector)
        if not any(core.CANDIDATE.match(value) for value in answer.txt):
            return unpublished
        algorithm, ph, _, cutoff = core.key_record(answer.txt)
    except doh.NoName:
        return unpublished
    except doh.Unavailable as exc:
        return f"DNS could not be reached to check {name} ({exc})"
    except DiscoveryError as exc:
        raise unconfirmed(exc) from exc
    if ph is None:
        raise CliError(f"DNS says the key at {name} is revoked. Nothing was signed")
    if algorithm != api.key_algorithm(k.key) or ph != core.fingerprint(api.public_key(k.key)):
        raise CliError(f"DNS has a different key at {name}. Nothing was signed")
    if answer.state not in ("secure", "insecure"):
        raise unconfirmed("DNSSEC status unknown")
    if cutoff is None:
        return None
    if cutoff < _now():
        raise CliError(f"The key at {name} was retired on {_when(cutoff)}. Nothing was signed")
    return (f"The key at {name} retires on {_when(cutoff)}. Every signature needs a trusted timestamp by then to "
            "verify")


def _signed_name(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    return f"{stem}-signed.{ext}" if dot and stem else f"{name}-signed"


def _sidecar_for(path: Path) -> Path | None:
    candidate = Path(f"{path}.sdpp")
    return candidate if candidate.is_file() else None


def _record_option(value: str) -> int | str:
    value = value.strip()
    if value == api.LAST_RECORD:
        return value
    if value.isdigit() and int(value) >= 1:
        return int(value)
    raise UsageError("--record must be a positive integer or 'last'")


# --- timestamps -----------------------------------------------------------------------------------------------

def _send(url: str, request: bytes) -> bytes:
    return tsa.post(url, request)


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _now() -> int:
    return int(time.time())


def _tsa_url(args: argparse.Namespace) -> str | None:
    if args.second_tsa is not None:
        if args.no_dns_evidence or getattr(args, "no_timestamp", False) or getattr(args, "renew", False):
            raise UsageError("--second-tsa requires a new joint DNSSEC timestamp")
        try:
            tsa.check_url(args.second_tsa)
        except ValueError:
            raise UsageError("--second-tsa must name an HTTP(S) timestamp authority") from None
        if args.second_tsa == (args.tsa or tsa.ARCHIVE_TSA_URL):
            raise UsageError("--second-tsa must name a different timestamp authority")
    if getattr(args, "no_timestamp", False) and (args.tsa or args.tsa_ca):
        raise UsageError("--no-timestamp cannot be combined with --tsa or --tsa-ca")
    if args.tsa is None:
        return None
    if args.tsa == "pq":
        raise UsageError("--tsa pq (the experimental post-quantum timestamp authority) is only available in the Go "
                         "sdpp: this tool cannot validate ML-DSA-signed timestamp tokens")
    try:
        return tsa.check_url(args.tsa)
    except ValueError:
        raise UsageError("--tsa must be an http:// or https:// URL") from None


def _tsa_roots(path: str | None) -> list | str:
    if path is None:
        return api.PUBLIC_ROOTS
    try:
        return api.load_tsa_roots(_read_limited(path, MAX_ROOTS_FILE))
    except ValueError as exc:
        raise CliError(f"{path}: {exc}") from None


def _tsa_client(url: str | None) -> tsa.Client:
    return tsa.Client([url] if url else api.DEFAULT_TSA_URLS, send=_send, sleep=_sleep, log=_note)


_Stamp = tuple[str, TimestampProof, bool, tuple[str, TimestampProof] | None]


def _stamp(data: bytes, filename: str, client: tsa.Client, roots: list | str, *, no_dns: bool, warn: Callable[[str], None],
           second_url: str | None, record: int | str = api.LAST_RECORD, renew: bool = False,
           preserve: bool = False) -> tuple[bytes, _Stamp]:
    t = api._timestamp_target(data, record, filename)
    capture = None
    warning = ""
    if not renew and not no_dns:
        try:
            capture = api._collect_dns(t.record)
        except DiscoveryError as exc:
            if second_url:
                raise tsa.TsaError(f"no lasting DNSSEC proof added: two joint timestamps require a validated chain: {exc}") from exc
            if preserve:
                raise CliError(f"cannot preserve: {exc}") from exc
            warning = (f"No lasting DNSSEC proof added: {exc}. A signature timestamp alone cannot prove domain "
                       "authorization.")
        if preserve and capture is not None and capture.cutoff is not None:
            problem = timestamps.cutoff_problem(t.record, api._roots(roots), capture.cutoff,
                                                t.embedded.format if t.embedded else api.DETACHED)
            if problem:
                raise CliError(f"Key is retired: {problem}")
    covered = api._stamp_target(t, renew, capture)
    trusted = api._roots(roots)

    def fetch(only: str | None = None) -> tuple[str, tuple[bytes, TimestampProof]]:
        request = timestamps.request(covered)

        def accept(response: bytes) -> tuple[bytes, TimestampProof]:
            return api._validated_token(request, response, covered, trusted, capture)

        return client.fetch(request, accept, joint=capture is not None, only=only)

    try:
        url, (token, proof) = fetch()
        tokens, second = [token], None
        if second_url:
            _, (token2, proof2) = fetch(second_url)
            if proof.authority == proof2.authority:
                raise tsa.TsaError("Two distinct timestamp authorities are required")
            tokens.append(token2)
            second = (second_url, proof2)
        out = api._append_tokens(t, data, filename, capture, tokens)
    except tsa.TsaError as exc:
        if not renew and not no_dns:
            raise tsa.TsaError(f"{exc}; no lasting DNSSEC proof added") from exc
        raise
    if warning:
        warn(warning)
    return out, (url, proof, capture is not None, second)


def _stamp_json(url: str, proof: TimestampProof, joint: bool = False, second: tuple[str, TimestampProof] | None = None) -> dict:
    return {"time": proof.time, "authority": proof.authority, "not_after": proof.not_after, "url": url,
            **({"dns_evidence": True} if joint else {}),
            **({"second": _stamp_json(*second, joint=True)} if second else {}),
            "anchor_sha256": proof.anchor_sha256, "trust_source": proof.trust_source, "trust_version": proof.trust_version}


def _trust_text(proof: TimestampProof | core.TimestampEvidence) -> str:
    source = f"{proof.trust_source} {proof.trust_version}" if proof.trust_version else proof.trust_source
    return f"{source}, anchor SHA-256 {proof.anchor_sha256}"


def _stamp_text(url: str, proof: TimestampProof, joint: bool = False, second: tuple[str, TimestampProof] | None = None) -> str:
    suffix = "; includes jointly timestamped DNSSEC evidence" if joint else ""
    if second:
        suffix += "; second authority: " + _stamp_text(*second, joint=True)
    return f"{_when(proof.time)} by {proof.authority} ({url}); {_trust_text(proof)}{suffix}"


def _stamp_failed(path: str | os.PathLike[str], error: Exception) -> str:
    return (f"{path}: no timestamp was added ({error}). The signature is valid without one; add a trusted time "
            f"later with: sdpp timestamp {path} --in-place")


# --- keygen ---------------------------------------------------------------------------------------------------

def _keygen_parser() -> _Parser:
    p = _parser("keygen")
    p.add_argument("--domain", required=True)
    p.add_argument("--selector", required=True)
    p.add_argument("--alg", choices=api.ALGORITHMS, default=api.DEFAULT_ALGORITHM)
    p.add_argument("--out-dir")
    p.add_argument("--key")
    p.add_argument("--passphrase-env")
    p.add_argument("--insecure-plaintext", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def _keygen(args: argparse.Namespace) -> int:
    args.domain = api.input_domain(args.domain)
    owner = api.dns_name(args.domain, args.selector)
    if args.insecure_plaintext and args.passphrase_env:
        raise UsageError("--insecure-plaintext cannot be combined with --passphrase-env")
    out_dir = Path(args.out_dir) if args.out_dir else Path(".")
    key_path = Path(args.key) if args.key else out_dir / f"{args.selector}.pem"
    _refuse_existing(key_path)
    key = api.generate_key(args.alg)
    public = api.public_key(key)
    line = api.dns_txt_record(public)
    ph = core.publication_ph(line)
    stem = api.key_file_stem(ph)
    txt_path = out_dir / f"{stem}.txt"
    pub_path = out_dir / f"{stem}.pub"
    paths = (key_path, txt_path, pub_path)
    if len({os.path.normcase(os.path.abspath(p)) for p in paths}) != len(paths):
        raise UsageError(f"--key must not be {txt_path} or {pub_path}")
    for path in paths:
        _refuse_existing(path)
    passphrase = None
    if args.passphrase_env:
        passphrase = _env_passphrase(args.passphrase_env)
    elif not args.insecure_plaintext:
        passphrase = _secret("New key passphrase: ")
        if not passphrase or passphrase != _secret("Confirm key passphrase: "):
            raise CliError("Passphrases must be nonempty and match")
    files = [(key_path, api.export_private_key(key, args.domain, args.selector, passphrase), 0o600)]
    files += [(txt_path, core.identified_line(args.domain, args.selector, line) + "\n", 0o666),
              (pub_path, api.public_key_file(public, args.domain, args.selector), 0o666)]
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    try:
        for path, text, mode in files:
            _write_new(path, text.encode("ascii"), mode)
            written.append(path)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    if passphrase is None:
        _warn(f"the private key {key_path} is NOT encrypted (--insecure-plaintext): anyone who can read it can "
              f"sign as {args.domain}")
    https_url = api.https_key_url(args.domain, args.selector, ph)
    pub_url = api.public_key_url(args.domain, args.selector, ph)
    if args.json:
        _json({"algorithm": args.alg, "domain": args.domain, "selector": args.selector, "dns_name": owner,
               "dns_txt": line, "https_url": https_url, "https_file": str(txt_path), "pub_url": pub_url,
               "pub_file": str(pub_path), "private_key": str(key_path), "encrypted": passphrase is not None})
        return 0
    state = "encrypted" if passphrase is not None else "NOT encrypted"
    print(f"Created an {ALGORITHM_INFO[args.alg].display} key (post-quantum signature) for {args.domain}, "
          f"selector {args.selector}:")
    print(f"  {key_path}  private key ({state}): keep it private and backed up, never publish it")
    print(f"  {txt_path}  key record")
    print(f"  {pub_path}  public key")
    print()
    print("Use DNSSEC if possible. Never reuse a selector, even after revocation or deletion.")
    print("1. Publish this DNS TXT record:")
    print(f"     Name   {owner}")
    print(f"     Value  {line}")
    print(f"2. For unsigned DNS, serve {txt_path.name}, unchanged and without redirects, at")
    print(f"     {https_url}")
    print(f"3. Recommended: serve {pub_path.name} at")
    print(f"     {pub_url}")
    print("4. For unsigned DNS, request a capture and confirm a matching replay before signing:")
    print(f"     sdpp witness save --domain {args.domain} --selector {args.selector}")
    print(f"     sdpp witness status --domain {args.domain} --selector {args.selector}")
    return 0


def _inspect_key_parser():
    p = _parser("inspect-key")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    return p


def _lookup_key_parser():
    p = _parser("lookup-key")
    p.add_argument("--domain")
    p.add_argument("--selector")
    p.add_argument("--ph")
    p.add_argument("--record")
    p.add_argument("--json", action="store_true")
    return p


def _show_key(item: core.PublishedKey, as_json: bool) -> int:
    if as_json:
        _json({"domain": item.domain, "selector": item.selector, "algorithm": item.algorithm, "ph": item.ph,
               "not_after": item.not_after, "filename": item.filename, "url": item.url,
               "revoked": item.ph is None, "consistent": True, "verified": False})
    else:
        print(f"Declared domain: {item.domain}\nSelector: {item.selector}\nAlgorithm: {item.algorithm}")
        if item.ph is None:
            print("Revocation marker found; not proof of authorization or live DNS revocation.")
            print(f"Original URL: {item.url}" if item.url else "Original ph needed for the publication URL")
        else:
            print(f"ph: {item.ph}\nFilename: {item.filename}\nURL: {item.url}")
        if item.not_after is not None:
            print(f"Retirement cutoff: {item.not_after}")
        print("Internally consistent. Domain authorization and key ownership are unverified.")
    return 0


def _inspect_key(args):
    return _show_key(api.inspect_key_file(_read_limited(args.file, core.MAX_PUBLIC_KEY)), args.json)


def _lookup_key(args):
    if args.record is not None:
        if any(v is not None for v in (args.domain, args.selector, args.ph)):
            raise UsageError("Use --record alone or supply --domain, --selector and --ph")
        path = Path(args.record)
        data = _read_target(path)
        if data.startswith(b"v="):
            binding, content, payload = api.DETACHED, None, data
        else:
            binding, content, payload = api._signed_target(data, None, path.name)
        lines = api.parse_sidecar(payload) if payload is not None else []
        if len(lines) != 1:
            raise CliError("Expected exactly one signed record")
        record = api.parse_record(lines[0])
        if (not core.check_signature(record, binding)
                or (content is not None and record.digest != hashlib.sha512(content).digest())):
            raise CliError("Invalid signature or content; publisher not contacted")
        item = api.lookup_https_key(record.domain, record.selector, public=record.public_key)
    else:
        if not all((args.domain, args.selector, args.ph)):
            raise UsageError("Supply --domain, --selector and --ph or use --record")
        item = api.lookup_https_key(args.domain, args.selector, args.ph)
    return _show_key(item, args.json)


# --- sign / sign-folder ---------------------------------------------------------------------------------------

def _sign_parser(name: str) -> _Parser:
    p = _parser(name)
    p.add_argument("folder" if name == "sign-folder" else "file", metavar="FOLDER" if name == "sign-folder" else "FILE")
    p.add_argument("--key", required=True)
    p.add_argument("--embed", action="store_true")
    if name == "sign":
        p.add_argument("--out")
        p.add_argument("--source")
    p.add_argument("--passphrase-env")
    p.add_argument("--no-timestamp", action="store_true")
    p.add_argument("--no-dns-evidence", action="store_true")
    p.add_argument("--tsa")
    p.add_argument("--second-tsa")
    p.add_argument("--tsa-ca")
    p.add_argument("--json", action="store_true")
    return p


def _current_lines(payload: bytes | None, content: bytes, where: str, binding: str = api.DETACHED) -> list[bytes]:
    """Keep independently verified records in their original order."""
    if payload is None:
        return []
    try:
        lines = api._current_records(payload, hashlib.sha512(content).digest(), binding)
    except core.Unsupported as exc:
        raise FormatError(f"{where}: refusing to replace unsupported record: {exc}") from exc
    if not lines:
        _warn(f"{where} holds stale or unreadable signatures; replacing them")
    return lines


def _embed(data: bytes, filename: str, k: api.KeyFile, args: argparse.Namespace) -> tuple[bytes, str]:
    """The signed copy and its format; UnsupportedContainer/UnsupportedProfile says why the file cannot carry it."""
    found = embedding.extract(data, filename)
    if found is None:
        raise embedding.UnsupportedContainer("not a format that can carry an embedded signature")
    lines = _current_lines(found.payload, found.content, f"{filename}'s embedded signature", found.format)
    line = core.sign_line(hashlib.sha512(found.content).digest(), k.key, k.domain, k.selector, _now(),
                          args.source, found.format, witness_pointers=args.witness_pointers)
    payload = b"".join(x + b"\n" for x in [*lines, line])
    if len(lines) >= core.MAX_RECORDS:
        raise embedding.UnsupportedContainer(f"embedded SDPP block already holds {core.MAX_RECORDS} records")
    if len(payload) > core.MAX_SDPP:
        raise embedding.UnsupportedContainer(f"the SDPP data would exceed {core.MAX_SDPP} octets")
    return embedding.rewrite(data, filename, found, payload), found.format


def _sign(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    if args.source is not None:
        core.encode_source(args.source)
    path = Path(args.file)
    data = path.read_bytes()
    roots = None if args.no_timestamp else _tsa_roots(args.tsa_ca)
    sidecar_path = Path(f"{path}.sdpp")
    embedded_path = Path(args.out) if args.out else path.with_name(_signed_name(path.name))
    if args.out:
        _refuse_existing(args.out)
    elif args.embed and api.detect_format(data, path.name) is not None:
        _refuse_existing(embedded_path)
    warnings: list[str] = []

    def warn(message: str) -> None:
        _warn(message)
        warnings.append(message)

    k = _signing_key(args, warn)
    args.witness_pointers = witness_publish.stored(k.domain, k.selector, api.key_fingerprint(k.key))
    mode, binding, output = "detached", None, b""
    target = Path(args.out) if args.out else sidecar_path
    if args.embed:
        try:
            output, binding = _embed(data, path.name, k, args)
            mode, target = "embedded", embedded_path
        except (embedding.UnsupportedContainer, embedding.UnsupportedProfile) as exc:
            message = f"{path.name} cannot carry an embedded signature ({exc}); writing {target} instead"
            _note(f"note: {message}")
            warnings.append(message)
    if mode == "detached":
        existing = _read_head(sidecar_path, core.MAX_SDPP + 1) if sidecar_path.is_file() else None
        lines = _current_lines(existing, data, str(sidecar_path), api.DETACHED)
        line = core.sign_line(hashlib.sha512(data).digest(), k.key, k.domain, k.selector, _now(),
                              args.source, witness_pointers=args.witness_pointers)
        output = b"".join(x + b"\n" for x in [*lines, line])
        core.split_sidecar(output)
        stamp_name = target.name if target.name.lower().endswith(".sdpp") else f"{target.name}.sdpp"
    else:
        stamp_name = path.name
    stamp = None
    if roots is not None:
        try:
            output, stamp = _stamp(output, stamp_name, _tsa_client(tsa_url), roots, second_url=args.second_tsa,
                                   no_dns=args.no_dns_evidence, warn=warn)
        except (tsa.TsaError, ValueError) as exc:
            message = _stamp_failed(target, exc)
            _warn(message)
            warnings.append(message)
    if target == sidecar_path and sidecar_path.exists():
        api._replace(target, output)
    else:
        _write_new(target, output)
    algorithm = api.key_algorithm(k.key)
    if args.json:
        _json({"path": str(target), "mode": mode, "format": binding, "algorithm": algorithm, "domain": k.domain,
               "selector": k.selector, "dns_txt": api.dns_txt_record(api.public_key(k.key)),
               "timestamp": _stamp_json(*stamp) if stamp else None, "warnings": warnings})
        return 0
    print(target)
    where = f"embedded in the {_format(binding)}" if mode == "embedded" else "detached (.sdpp)"
    print(LABEL.format("Signature", where))
    print(LABEL.format("Algorithm", _algorithm(algorithm)))
    print(LABEL.format("Signed by", f'{_display_domain(k.domain)} (selector "{k.selector}")'))
    if stamp:
        print(LABEL.format("Timestamp", _stamp_text(*stamp)))
    else:
        print(LABEL.format("Timestamp", "none (--no-timestamp)" if args.no_timestamp else "none (see the warning)"))
    return 0


def _sign_folder(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    folder = Path(args.folder)
    if not folder.is_dir():
        raise CliError(f"{folder} is not a folder")
    roots = None if args.no_timestamp else _tsa_roots(args.tsa_ca)
    warnings: list[str] = []

    def warn(message: str) -> None:
        _warn(message)
        warnings.append(message)

    k = _signing_key(args, warn)
    written = api.sign_folder(folder, k.domain, k.selector, k.key, embed=args.embed, time=_now(), warn=warn,
                              witness_pointers=witness_publish.stored(k.domain, k.selector, api.key_fingerprint(k.key)))
    stamps: dict[Path, _Stamp] = {}
    if roots is not None and written:
        client = _tsa_client(tsa_url)
        for path in written:
            try:
                out, stamp = _stamp(path.read_bytes(), path.name, client, roots, second_url=args.second_tsa,
                                    no_dns=args.no_dns_evidence, warn=lambda msg: warn(f"{path}: {msg}"))
                api._replace(path, out)
            except (tsa.TsaError, ValueError, OSError) as exc:
                warn(_stamp_failed(path, exc))
                continue
            stamps[path] = stamp
            _note(f"Timestamped {path}: {_stamp_text(*stamps[path])}")
    if args.json:
        _json({"folder": str(folder), "algorithm": api.key_algorithm(k.key), "domain": k.domain, "selector": k.selector,
               "dns_txt": api.dns_txt_record(api.public_key(k.key)),
               "files": [{"path": str(p), "timestamp": _stamp_json(*stamps[p]) if p in stamps else None}
                         for p in written],
               "warnings": warnings})
        return 0
    for path in written:
        print(path)
    return 0


# --- verify / inspect -----------------------------------------------------------------------------------------

def _verify_parser() -> _Parser:
    p = _parser("verify")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--sidecar")
    p.add_argument("--resolver", choices=tuple(api.RESOLVERS), default="cloudflare")
    p.add_argument("--tsa-ca")
    p.add_argument("--no-tsa", action="store_true")
    p.add_argument("--algorithms")
    p.add_argument("--expected-domain")
    p.add_argument("--any-expected", action="store_true")
    p.add_argument("--confirm-publisher", action="store_true")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--no-witness", action="store_true")
    group.add_argument("--witness")
    p.add_argument("--min-witnesses", type=int, choices=(1, 2), default=1)
    p.add_argument("--local-dnssec", action="store_true")
    p.add_argument("--registration", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def _algorithms_option(value: str | None) -> list[str] | None:
    if value is None:
        return None
    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names or any(name not in api.ALGORITHMS for name in names):
        raise UsageError(f"--algorithms takes a comma-separated list of {', '.join(api.ALGORITHMS)}")
    return names


def _signature_source(path: Path, option: str | None) -> tuple[Path | None, bytes | None]:
    sidecar_path = Path(option) if option else _sidecar_for(path)
    if sidecar_path is None:
        return None, None
    return sidecar_path, _read_head(sidecar_path, core.MAX_SDPP + 1)


def _display_domain(domain: str) -> str:
    if not any(part.startswith("xn--") for part in domain.split(".")):
        return domain
    decoded = idna.decode(domain)
    display = f"{domain} (\u2068{decoded}\u2069)"
    # Advisory only: flag common script mixtures within a label, not across labels.
    scripts = {"LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW"}
    for label in decoded.split("."):
        names = {unicodedata.name(c, "").partition(" ")[0] for c in label}
        if len(names & scripts) > 1:
            return display + " - mixed scripts; check the ASCII spelling"
    return display


def _authorization(result: core.Result, publisher_urls: dict[str, str]) -> str | None:
    if result.domain is None or result.selector is None:
        return None
    owner = api.dns_name(result.domain, result.selector)
    if result.status == api.VERIFIED_DNSSEC:
        return f"DNSSEC-signed key record at {owner}"
    if result.status in (api.VERIFIED_DNS, api.VERIFIED_PUBLIC_RECORD):
        return f"key record at {owner} ({', '.join(result.resolvers)})"
    if result.status == api.VERIFIED_DNS_HTTPS:
        return f"key record at {owner} (zone not DNSSEC-signed) and the matching labeled file at {publisher_urls[owner]}"
    return None


def _time_lines(evidence: core.TimeEvidence | None) -> list[tuple[str, str]]:
    if evidence is None:
        return []
    count = f"{evidence.tokens} token{'s' if evidence.tokens != 1 else ''}"
    if evidence.status == "absent":
        lines = [("Timestamp", "none (the signing time is only the signer's claim)")]
    elif evidence.status == "not checked":
        lines = [("Timestamp", f"{count}, not checked")]
    elif evidence.status == "untrusted":
        lines = [("Timestamp", f"{count}, none trusted")]
    else:
        lines = [("Timestamp", f"{_when(evidence.trusted_time)} by {evidence.authority} (trusted)")]
        lines.append(("Accuracy", "unknown" if evidence.accuracy_ms is None else f"{evidence.accuracy_ms} ms"))
    if evidence.renewed_time is not None:
        lines.append(("Renewed", f"{_when(evidence.renewed_time)} by {evidence.renewed_authority}"))
    for proof in evidence.proofs:
        label = "Renewal" if proof.renewal else "Token"
        lines.append((f"{label} {proof.token}", f"{_when(proof.time)} by {proof.authority}; {_trust_text(proof)}"))
    if evidence.renew_before is not None:
        lines.append(("Renew before", _when(evidence.renew_before)))
    lines.extend(("Warning", warning) for warning in evidence.warnings)
    return lines


def _verify(args: argparse.Namespace) -> int:
    if args.no_tsa and args.tsa_ca:
        raise UsageError("--no-tsa cannot be combined with --tsa-ca")
    if args.any_expected and args.expected_domain is None:
        raise UsageError("--any-expected requires --expected-domain")
    if args.expected_domain is not None:
        try:
            args.expected_domain = core.input_domain(args.expected_domain)
        except FormatError as exc:
            raise UsageError("invalid --expected-domain") from exc
    algorithms = _algorithms_option(args.algorithms)
    path = Path(args.file)
    data = path.read_bytes()
    sidecar_path, sidecar = _signature_source(path, args.sidecar)
    roots = None if args.no_tsa else _tsa_roots(args.tsa_ca)
    publisher_urls = {}

    def confirm(domain, selector, ph):
        publisher_urls[api.dns_name(domain, selector)] = api.https_key_url(domain, selector, ph)
        return api.fetch_https_key(domain, selector, ph)

    report = api.verify(data, sidecar=sidecar, filename=path.name, resolver=args.resolver, tsa_roots=roots,
                        algorithms=algorithms, local_dnssec=args.local_dnssec,
                        witnesses=() if args.no_witness else _witness_ids(args.witness), min_witnesses=args.min_witnesses,
                        fetch_https_key=confirm if args.confirm_publisher else None)
    summary = report.summary(args.expected_domain)
    matches = args.expected_domain is None or all(r.domain == args.expected_domain for r in report.records)
    verified = summary["expected_domain_verified"] if args.any_expected else summary["all_records_verified"] and matches
    records: list[core.Record | None] = [None] * len(report.records)
    registrations: dict[str, rdap.Registration] = {}
    now = _now()
    if args.registration:
        records = _signed_records(data, sidecar, path.name, len(report.records))
        for index, row in enumerate(report.records):
            if row.status not in (*core.VERIFIED_STATUSES, api.REVOKED):
                records[index] = None
        registrations = _fetch_registrations(records, now)
    if args.json:
        results = [asdict(r) for r in report.records]
        document = {"file": args.file, "binding": report.binding, "records": results,
                    "key_lookups": report.key_lookups, "https_lookups": report.https_lookups, "summary": summary,
                    "verified": verified}
        if args.expected_domain is not None:
            document["expected_domain"] = args.expected_domain
        if args.registration:
            document["registrations"] = _registrations_json(registrations, now)
        _json(document)
        return 0 if verified else 1
    results = report.records
    if sidecar_path is not None:
        where = f"signatures in {sidecar_path}"
    elif not results or results[0].status == api.UNSIGNED:
        where = "no signature found"
    elif len(results) == 1 and results[0].domain is None:
        where = f"the signature embedded in the {_format(report.binding)} could not be read"
    else:
        where = f"signature embedded in the {_format(report.binding)}"
    print(f"{args.file}: {where}")
    if summary["mixed_results"]:
        print("Mixed results: check each signature below.")
    if summary["expected_domain_present"] is False:
        print(f"No record from the expected domain: {args.expected_domain}")
    if report.resolver:
        print(f"DNSSEC validation: {report.dnssec_validation} (DoH: {report.resolver})")
    if args.any_expected:
        print(f"At least one verified signature for {args.expected_domain}: {verified}")
    elif not matches:
        print(f"Domain mismatch: expected {args.expected_domain}")
    total = len(report.records)
    for i, result in enumerate(report.records, 1):
        print()
        if total > 1:
            print(f"Signature {i} of {total}")
        rows = [("Result", result.status)]
        if summary["states"][i - 1] != "Verified":
            rows.insert(0, ("Summary", summary["states"][i - 1]))
        if result.domain is not None:
            label = "Signed by" if result.status in core.VERIFIED_STATUSES else "Claimed domain"
            rows.append((label, f'{_display_domain(result.domain)} (selector "{result.selector}")'))
        if result.algorithm is not None:
            rows.append(("Algorithm", _algorithm(result.algorithm)))
        authorization = _authorization(result, publisher_urls)
        if authorization:
            rows.append(("Authorized", authorization))
        if result.witnesses:
            rows.extend(_witness_rows(result))
        if result.time is not None:
            rows.append(("Signed at", f"{_when(result.time)} (stated by the signer)"))
        rows.extend(_time_lines(result.time_evidence))
        if not authorization and result.reason:
            rows.append(("Details", result.reason))
        rows.extend(_registration_rows(records[i - 1], registrations, now))
        for label, value in rows:
            print(LABEL.format(label, value))
    if registrations:
        print()
        print("Domain age is informational: it never changes the results above.")
    return 0 if verified else 1


def _inspect_parser() -> _Parser:
    p = _parser("inspect")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--sidecar")
    p.add_argument("--json", action="store_true")
    return p


def _inspect(args: argparse.Namespace) -> int:
    path = Path(args.file)
    data = path.read_bytes()
    sidecar_path, sidecar = _signature_source(path, args.sidecar)
    binding = api.detect_format(data, path.name)
    payload, location = None, "none"
    if sidecar is not None:
        payload, location = sidecar, "detached"
    elif binding is not None:
        found = api.extract_embedded(data, path.name)
        if found is not None and found.payload is not None:
            payload, location = found.payload, "embedded"
    records = []
    if payload is not None:
        lines = api.parse_sidecar(payload)
        offline = api.verify_offline(data, sidecar=sidecar, filename=path.name)
        for line, check in zip(lines, offline):
            entry = {"algorithm": check.algorithm, "domain": check.domain, "selector": check.selector,
                     "time": check.time, "source": None, "timestamps": None, "valid": check.valid,
                     "reason": check.reason, "record": line}
            try:
                record = api.parse_record(line)
            except (FormatError, core.Unsupported):
                pass
            else:
                entry.update(source=record.source, timestamps=len(record.timestamp_tokens))
            records.append(entry)
    if args.json:
        _json({"file": args.file, "format": binding, "signature": location,
               "sidecar": str(sidecar_path) if sidecar_path else None, "records": records})
        return 0
    print(args.file)
    print(LABEL.format("Format", f"{_format(binding)} ({binding})" if binding
                       else "not an embeddable format (.sdpp signatures only)"))
    count = f"{len(records)} record{'s' if len(records) != 1 else ''}"
    print(LABEL.format("Signature", {"none": "none found", "embedded": f"embedded, {count}",
                                     "detached": f"{sidecar_path}, {count}"}[location]))
    for i, entry in enumerate(records, 1):
        print()
        print(f"Record {i}")
        if entry["algorithm"] is not None:
            print(LABEL.format("Algorithm", _algorithm(entry["algorithm"])))
        if entry["domain"] is not None:
            print(LABEL.format("Domain", entry["domain"]))
            print(LABEL.format("Selector", entry["selector"]))
        if entry["time"] is not None:
            print(LABEL.format("Signed at", f"{_when(entry['time'])} (stated by the signer)"))
        if entry["source"]:
            print(LABEL.format("Source", entry["source"]))
        if entry["timestamps"] is not None:
            print(LABEL.format("Timestamps", entry["timestamps"]))
        state = "intact" if entry["valid"] else "NOT VALID"
        print(LABEL.format("Signature", f"{state}: {entry['reason']} (offline check; \"sdpp verify\" checks the "
                                        "domain)"))
    return 0


# --- strip / timestamps ---------------------------------------------------------------------------------------

def _strip_parser() -> _Parser:
    p = _parser("strip")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--out", required=True)
    return p


def _strip(args: argparse.Namespace) -> int:
    path = Path(args.file)
    _refuse_existing(args.out)
    content = api.strip_embedded(path.read_bytes(), path.name)
    _write_new(args.out, content)
    print(args.out)
    return 0


def _timestamp_parser(command: str = "timestamp") -> _Parser:
    p = _parser(command)
    p.set_defaults(renew=command == "renew", in_place=command == "renew", preserve=command == "preserve",
                   no_dns_evidence=False, out=None)
    p.add_argument("file", metavar="FILE")
    if command != "renew":
        p.add_argument("--out")
    if command == "preserve":
        p.add_argument("--sidecar")
        p.add_argument("--confirm", action="store_true")
    elif command == "timestamp":
        p.add_argument("--in-place", action="store_true")
        p.add_argument("--renew", action="store_true")
        p.add_argument("--no-dns-evidence", action="store_true")
    p.add_argument("--record", default=api.LAST_RECORD)
    p.add_argument("--tsa")
    if command != "renew":
        p.add_argument("--second-tsa")
    else:
        p.set_defaults(second_tsa=None)
    p.add_argument("--tsa-ca")
    p.add_argument("--json", action="store_true")
    return p


def _timestamp(args: argparse.Namespace) -> int:
    if not args.preserve and bool(args.out) == args.in_place:
        raise UsageError("give exactly one of --out FILE or --in-place")
    tsa_url = _tsa_url(args)
    record = _record_option(args.record)
    path = Path(args.file)
    filename = path.name
    if args.preserve:
        if not args.confirm and sys.stdin and sys.stdin.isatty():
            print("Send the selector to Cloudflare and a hash and nonce to the selected timestamp services? Each sees your IP. [y/N] ",
                  end="", file=sys.stderr, flush=True)
            args.confirm = sys.stdin.readline().strip().lower() == "y"
        if not args.confirm:
            raise CliError("Preservation requires consent (--confirm); no requests made")
        side_path, sidecar = _signature_source(path, args.sidecar)
        data = path.read_bytes()
        if sidecar is not None and side_path is not None:
            checks = api.verify_offline(data, sidecar=sidecar, filename=filename)
            if not checks or not checks[api._select_record(record, len(checks))].valid:
                raise CliError("Selected signature does not match the file")
            data, path, filename = sidecar, side_path, filename + ".sdpp"
        elif filename.lower().endswith(".sdpp"):
            raise CliError("Choose the content file, not its .sdpp sidecar")
        elif api.detect_format(data, filename) is None:
            raise CliError("No embedded signature found; supply the content file and its .sdpp sidecar")
        elif not args.out:
            args.out = path.with_name(f"{path.stem}-preserved{path.suffix}")
    else:
        data = _read_target(path)
    if args.out:
        _refuse_existing(args.out)
    roots = _tsa_roots(args.tsa_ca)
    try:
        out, stamp = _stamp(data, filename, _tsa_client(tsa_url), roots, record=record, renew=args.renew,
                            no_dns=args.no_dns_evidence, warn=_warn, preserve=args.preserve, second_url=args.second_tsa)
    except tsa.TsaError as exc:
        raise CliError(f"no timestamp was added; {path} is unchanged: {exc}") from None
    target = Path(args.out) if args.out else path
    if args.out:
        _write_new(target, out, 0o600 if args.preserve else 0o666)
    else:
        api._replace(target, out)
    if args.json:
        _json({"path": str(target), "record": record, "renew": args.renew, "timestamp": _stamp_json(*stamp)})
        return 0
    print(target)
    print(LABEL.format("Renewal" if args.renew else "Timestamp", _stamp_text(*stamp)))
    _, proof, _, second = stamp
    print(LABEL.format("Renew before", _when(min(proof.not_after, second[1].not_after) if second else proof.not_after)))
    return 0


def _timestamp_request_parser() -> _Parser:
    p = _parser("timestamp-request")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--out", required=True)
    p.add_argument("--record", default="1")
    p.add_argument("--renew", action="store_true")
    return p


def _timestamp_request(args: argparse.Namespace) -> int:
    record = _record_option(args.record)
    path = Path(args.file)
    _refuse_existing(args.out)
    request = api.timestamp_request(_read_target(path), record=record, filename=path.name, renew=args.renew)
    _write_new(args.out, request)
    print(args.out)
    return 0


def _timestamp_attach_parser() -> _Parser:
    p = _parser("timestamp-attach")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--request", required=True)
    p.add_argument("--response", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--record", default="1")
    p.add_argument("--tsa-ca")
    return p


def _timestamp_attach(args: argparse.Namespace) -> int:
    record = _record_option(args.record)
    path = Path(args.file)
    _refuse_existing(args.out)
    request = _read_limited(args.request, core.MAX_LINE)
    response = _read_limited(args.response, core.MAX_LINE)
    out = api.timestamp_attach(_read_target(path), request, response, _tsa_roots(args.tsa_ca), record=record,
                               filename=path.name)
    _write_new(args.out, out)
    print(args.out)
    return 0


# --- domain registration (RDAP) -------------------------------------------------------------------------------

def _signed_records(data: bytes, sidecar: bytes | None, filename: str, count: int) -> list[core.Record | None]:
    """The record behind each verification result, or None where it cannot be read."""
    try:
        _, _, payload = api._signed_target(data, sidecar, filename)
        lines = [] if payload is None else core.split_sidecar(payload)
    except ValueError:
        return [None] * count
    if len(lines) != count:
        return [None] * count
    records: list[core.Record | None] = []
    for line in lines:
        try:
            records.append(core.parse(line.decode("ascii")))
        except ValueError:
            records.append(None)
    return records


def _ago(now: int, when: int) -> str:
    age = rdap.age_text(now - when)
    return "" if age is None else f", {age}"


def _day(seconds: int) -> str:
    return (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%d")


def _fetch_registrations(records: list[core.Record | None], now: int) -> dict[str, rdap.Registration]:
    """When each signing domain's registrable domain was registered. The bootstrap registry is fetched once."""
    fetched: dict[str, bytes | DiscoveryError] = {}

    def fetch(url: str, limit: int) -> bytes:
        if url not in fetched:
            accept = "application/json" if url == rdap.BOOTSTRAP_URL else "application/rdap+json"
            try:
                fetched[url] = doh.fetch_url(url, limit, accept=accept)
            except DiscoveryError as exc:
                fetched[url] = exc
        body = fetched[url]
        if isinstance(body, DiscoveryError):
            raise body
        return body

    found: dict[str, rdap.Registration] = {}
    for record in records:
        if record is not None and record.domain not in found:
            found[record.domain] = rdap.check_registration(record.domain, fetch, now)
    return found


def _registration_rows(record: core.Record | None, registrations: dict[str, rdap.Registration],
                       now: int) -> list[tuple[str, str]]:
    registration = None if record is None else registrations.get(record.domain)
    if registration is None:
        return []
    if registration.status == "not-applicable":
        return [("Domain age", f"not applicable: {registration.reason}")]
    if registration.status == "unavailable" or registration.registered is None:
        return [("Domain age", f"unavailable ({registration.reason})")]
    rows = [("Domain age", f"{registration.registrable} registered {_day(registration.registered)}"
                           f"{_ago(now, registration.registered)} (RDAP: {urlsplit(registration.source).hostname})")]
    rows += [("", f"WARNING: {finding}")
             for finding in rdap.findings(registration, now)]
    return rows


def _registrations_json(registrations: dict[str, rdap.Registration], now: int) -> dict:
    return {domain: {"domain": r.domain, "registrable": r.registrable, "status": r.status, "registered": r.registered,
                     "source": r.source, "reason": r.reason,
                     "findings": rdap.findings(r, now)}
            for domain, r in registrations.items()}


def _witness_ids(option):
    return witness.policy(None if option is None else [i.strip() for i in option.split(",")])


def _witness_rows(result):
    since = result.on_record_since
    summary = f"on record since {_when(since)}" if since is not None else (
        f"key first seen {_when(result.first_seen)}; {result.min_witnesses} witnesses required"
        if result.first_seen is not None else "not corroborated")
    if result.conflict is not None:
        summary = f"newest capture differs from DNS at {_when(result.conflict)}"
    yield "Public record", f"{summary} (minimum {result.min_witnesses})"
    if result.recent:
        yield "", (f"WARNING: the oldest matching copy is less than {result.threshold // 86400} days old; "
                   "make sure you expect a new key")
    for w in result.witnesses:
        if w.note:
            yield w.id, w.note
        for link in w.links:
            yield w.id, link
        for o in w.observations:
            yield w.id, f"{_when(o.at)}: {'matches' if o.match else 'differs'} {o.url}"


def _witness_parser():
    p = _parser("witness")
    p.add_argument("action", choices=("save", "status"))
    p.add_argument("--ph")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--pointer")
    p.add_argument("--domain", required=True)
    p.add_argument("--selector", required=True)
    p.add_argument("--witness")
    p.add_argument("--min-witnesses", type=int, choices=(1, 2), default=1)
    p.add_argument("--json", action="store_true")
    return p


def _witness(args):
    if args.action != "save" and (args.confirm or args.pointer is not None):
        raise CliError("--confirm and --pointer are only for witness save")
    domain, selector = core.input_domain(args.domain), args.selector
    ids = _witness_ids(args.witness)
    answer = doh.agreement(core.owner(domain, selector))
    if answer.problem or answer.state == "indeterminate":
        raise CliError(answer.problem or "DNSSEC status indeterminate")
    _, ph, line, _ = core.key_record(answer.txt)
    original = core.publication_ph(line, args.ph)
    if args.action == "save":
        rows = witness_publish.save(domain, selector, line, ids, ph=original, confirm=args.confirm, pointer=args.pointer)
        if args.json:
            fields = ("id", "status", "link", "pointer", "job", "error")
            _json({"url": doh.https_key_url(domain, selector, original), "dns": line,
                   "resolvers": answer.resolvers, "revoked": ph is None,
                   "saves": [{field: row.get(field) for field in fields} for row in rows]})
        else:
            for row in rows:
                print(row["id"], row["status"], row.get("error") or row.get("link"), row.get("job", ""), row["url"])
        return int(any(r.get("error") or r["status"] not in ("provided", "submitted", "archived") for r in rows))
    result = witness.check(domain, selector, line, witness_publish.stored(domain, selector, original), ph=original, ids=ids,
                           minimum=args.min_witnesses)
    if args.json:
        _json({"url": doh.https_key_url(domain, selector, original), "dns": line, "revoked": ph is None,
               "resolvers": answer.resolvers, **asdict(result)})
    else:
        print("DNS:", line, "(Revoked)" if ph is None else "")
        if ph is None:
            print("Archive status is for the revocation marker only. It cannot restore authorization.")
        for label, value in _witness_rows(result):
            print(LABEL.format(label, value))
    return int(result.conflict is not None)


def _evidence_parser():
    p = _parser("evidence")
    p.add_argument("action", choices=("add-witness",))
    p.add_argument("file")
    p.add_argument("--pointer", action="append")
    p.add_argument("--out")
    return p


def _evidence(args):
    path = Path(args.file)
    if path.suffix.lower() != ".sdpp":
        path = _sidecar_for(path) or path
    data = path.read_bytes()
    if path.suffix.lower() == ".sdpp":
        updated = witness_publish.add(data, args.pointer)
    else:
        found = embedding.extract(data, path.name)
        if not found or not found.payload:
            raise CliError("No signature found")
        updated = embedding.rewrite(data, path.name, found, witness_publish.add(found.payload, args.pointer))
    if args.out:
        _write_new(args.out, updated)
    else:
        api._replace(path, updated)
    print(args.out or path)
    return 0


# --- dispatch -------------------------------------------------------------------------------------------------

COMMANDS = {
    "witness": (_witness_parser, _witness),
    "evidence": (_evidence_parser, _evidence),
    "keygen": (_keygen_parser, _keygen),
    "inspect-key": (_inspect_key_parser, _inspect_key),
    "lookup-key": (_lookup_key_parser, _lookup_key),
    "sign": (lambda: _sign_parser("sign"), _sign),
    "sign-folder": (lambda: _sign_parser("sign-folder"), _sign_folder),
    "verify": (_verify_parser, _verify),
    "inspect": (_inspect_parser, _inspect),
    "strip": (_strip_parser, _strip),
    "timestamp": (_timestamp_parser, _timestamp),
    "preserve": (lambda: _timestamp_parser("preserve"), _timestamp),
    "renew": (lambda: _timestamp_parser("renew"), _timestamp),
    "timestamp-request": (_timestamp_request_parser, _timestamp_request),
    "timestamp-attach": (_timestamp_attach_parser, _timestamp_attach),
}


def _usage() -> str:
    return USAGE.format(version=api.VERSION)


def _message(exc: BaseException) -> str:
    if isinstance(exc, OSError) and exc.filename is not None and exc.strerror:
        return f"{exc.filename}: {exc.strerror}"
    return str(exc) or type(exc).__name__


def _safe_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    """Run one `sdpp` command; returns the exit code (0 success, 1 not verified, 2 usage error or failure)."""
    _safe_streams()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(_usage(), end="", file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    if command in ("help", "-h", "--help"):
        if command == "help" and rest:
            topic = "help" if rest[0] in ("-h", "--help") else rest[0]
            if topic not in HELP:
                print(f"sdpp: unknown command {topic!r}\n\n{_usage()}", end="", file=sys.stderr)
                return 2
            print(HELP[topic])
            return 0
        print(_usage(), end="")
        return 0
    if command in ("version", "--version"):
        if any(arg in ("-h", "--help") for arg in rest):
            print(HELP["version"])
            return 0
        print(f"sdpp {api.VERSION} (Python)")
        return 0
    if command not in COMMANDS:
        print(f"sdpp: unknown command {command!r}\n\n{_usage()}", end="", file=sys.stderr)
        return 2
    options = rest[:rest.index("--")] if "--" in rest else rest
    if any(arg in ("-h", "--help") for arg in options):
        print(HELP[command])
        return 0
    build, run = COMMANDS[command]
    try:
        return run(build().parse_args(rest))
    except UsageError as exc:
        synopsis = HELP[command].split("\n\n", 1)[0]
        print(f"sdpp: {exc}\n{synopsis}\nRun \"sdpp help {command}\" for details.", file=sys.stderr)
        return 2
    except (CliError, ValueError, OSError, DiscoveryError) as exc:
        print(f"sdpp: {_message(exc)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("sdpp: interrupted", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
