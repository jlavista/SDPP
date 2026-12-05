"""`sdpp`, the SDPP command-line tool (Python). It follows the command-line contract shared with the Go `sdpp`, so one
reference page documents both: keygen, sign, sign-folder, verify, inspect, strip, timestamp, timestamp-request and
timestamp-attach."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any

from . import api, core, embed as embedding, tsa
from .core import ALGORITHM_INFO, DiscoveryError, FormatError
from .timestamps import TimestampProof

MAX_KEY_FILE = 16 * 1024
MAX_ROOTS_FILE = 4 * 1024 * 1024
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
LABEL = "  {:<13}{}"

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
  sign               Sign one file (a .sdpp file, or inside the file with --embed) and timestamp it
  sign-folder        Sign every file in a folder that lacks a current signature
  verify             Verify a file's signatures (DNS-over-HTTPS, DNSSEC, HTTPS key line, timestamps)
  inspect            Show a file's format and signature records without network access
  strip              Write the exact signed original without its embedded signature
  timestamp          Add a trusted RFC 3161 timestamp to a signature (request, fetch, validate, attach)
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
  NAME.pem  the private key (PKCS#8, encrypted with a passphrase that is asked for twice)
  NAME.txt  the key record line: v=SDPP1; a=ALG; ph=<Base64 SHA-512 of the public key>
  NAME.pub  the public key in Base64 (an optional discovery file)
Then prints what to publish: the DNS TXT record at NAME._sdpp.DOMAIN (the NAME.txt line), and the URLs for
NAME.txt (https://DOMAIN/.well-known/sdpp/NAME.txt, needed when the zone is not DNSSEC-signed) and NAME.pub
(https://DOMAIN/.well-known/sdpp/NAME.pub, recommended). Keep the .pem file private.

Options:
  --domain DOMAIN         signing domain, e.g. example.org
  --selector NAME         key name (a DNS label), e.g. key1
  --alg ALG               mldsa87 (ML-DSA-87, default) or mldsa65 (ML-DSA-65, smaller signatures)
  --out-dir DIR           folder for the files (default: the current folder; created if missing)
  --key FILE              private key path (default: DIR/NAME.pem)
  --passphrase-env NAME   read the passphrase from environment variable NAME instead of asking
  --insecure-plaintext    write the private key unencrypted, without a passphrase (not recommended)
  --json                  print the result as JSON""",
    "sign": """\
Usage: sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE] [--source URL]
                 [--passphrase-env NAME] [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]

Signs FILE offline with the ML-DSA key KEY (the algorithm comes from the key). By default the signature goes
into FILE.sdpp; when FILE.sdpp exists the new record is appended and its current records are kept (a file
with stale or unreadable records is replaced). With --embed the signature goes inside PNG, JPEG, WebP, GIF,
PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON files and the signed copy is
written to NAME-signed.EXT; other files, and signatures that do not fit (an Office ZIP comment holds at most
65,535 bytes), fall back to FILE.sdpp with a note saying why.

Then adds an RFC 3161 timestamp to the new signature (only its hash is sent): http://timestamp.digicert.com,
falling back to https://timestamp.sectigo.com, validated against the built-in public TSA roots. If no
authority answers, the file is still signed and a warning says how to add the timestamp later
(sdpp timestamp FILE --in-place).

Options:
  --key KEY               private key file (PEM); the passphrase is asked for when it is encrypted
  --domain DOMAIN         signing domain
  --selector NAME         key name, published at NAME._sdpp.DOMAIN
  --embed                 put the signature inside the file when its format allows
  --out FILE              write the signed copy or the signature file here instead (must not exist)
  --source URL            record the file's canonical http(s) URL in the signature (u=)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-timestamp          sign fully offline, without contacting a timestamp authority
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate the timestamp against the CA certificates in this PEM file instead
  --json                  print the result as JSON""",
    "sign-folder": """\
Usage: sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--passphrase-env NAME]
                        [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]

Signs every file in FOLDER (recursively) that lacks a current signature from DOMAIN/NAME, skipping names that
start with a dot and .sdpp files. Stale signatures are dropped; other domains' current signatures are kept.
Signatures go into FILE.sdpp files; with --embed, supported formats are signed in place (a now-redundant
.sdpp file is removed) and other files get a .sdpp file. Each newly signed file is then timestamped as by
"sdpp sign", one request at a time (retries with backoff, HTTP 429 and Retry-After honored, at least 15 s
between two Sectigo requests); a failed timestamp is only a warning.

Prints each written path on its own line on stdout and nothing else; progress and warnings go to stderr.

Options:
  --key KEY               private key file (PEM)
  --domain DOMAIN         signing domain
  --selector NAME         key name
  --embed                 sign supported formats in place instead of writing .sdpp files
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-timestamp          sign fully offline, without contacting a timestamp authority
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate timestamps against the CA certificates in this PEM file instead
  --json                  print {"folder", "files": [{"path", "timestamp"}], "warnings"} instead""",
    "verify": """\
Usage: sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9] [--tsa-ca PATH] [--no-tsa]
                   [--algorithms mldsa87,mldsa65] [--json]

Verifies FILE's signatures: those in --sidecar, else in FILE.sdpp when it exists, else the one embedded in
FILE. Each signing key must match the domain's DNS TXT record at NAME._sdpp.DOMAIN (DNS-over-HTTPS with
DNSSEC); when the zone is not DNSSEC-signed, the identical line must also be served at
https://DOMAIN/.well-known/sdpp/NAME.txt. Timestamps are checked against the built-in public TSA roots.

Shows, per signature: the result, the signing domain and key, the algorithm, how the key was authorized, the
signer's claimed time and the timestamp evidence. Exit code 0 when every signature is Verified, 1 otherwise
(including Unsigned).

Options:
  --sidecar FILE.sdpp     detached signature file to check
  --resolver NAME         DNS-over-HTTPS resolver: cloudflare (default), google or quad9
  --tsa-ca PATH           trust the TSA CA certificates in this PEM file instead of the built-in roots
  --no-tsa                do not check timestamps (time evidence "not checked")
  --algorithms LIST       accepted algorithms (default mldsa87,mldsa65); others are "Unable to verify"
  --json                  print the report as JSON""",
    "inspect": """\
Usage: sdpp inspect FILE [--sidecar FILE.sdpp] [--json]

Shows FILE's format and each signature record (algorithm, domain, key name, claimed time, source, number of
timestamps) with an offline check of each signature against its enclosed key. Makes no network requests, so
it does not show whether the domain authorized the key: "sdpp verify" does.""",
    "strip": """\
Usage: sdpp strip FILE --out FILE

Writes the exact signed original of FILE, without its embedded SDPP signature, to --out (never overwrites).""",
    "timestamp": """\
Usage: sdpp timestamp FILE (--out FILE | --in-place) [--renew] [--record N|last] [--tsa URL] [--tsa-ca PATH]
                      [--json]

Adds a trusted RFC 3161 timestamp to a signature in one step: request, fetch, validate, attach. FILE is a
.sdpp file or a file with an embedded signature. Authorities, fallback and validation are as for
"sdpp sign"; on any error FILE is left unchanged.

Options:
  --out FILE              write the timestamped copy here (must not exist)
  --in-place              replace FILE
  --renew                 add a renewal over the record's last timestamp (before its certificates expire)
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


def _replace(path: Path, data: bytes) -> None:
    """Atomically replace `path` (a dot-named temporary file in the same folder, then a rename)."""
    tmp = path.with_name(f".{path.name}.sdpp-tmp")
    tmp.unlink(missing_ok=True)
    _write_new(tmp, data)
    try:
        try:
            shutil.copymode(path, tmp)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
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


def _load_key(path: str, passphrase_env: str | None) -> Any:
    data = _read_limited(path, MAX_KEY_FILE)
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in data:
        return api.load_private_key(data)
    passphrase = _env_passphrase(passphrase_env) if passphrase_env else _secret("Key passphrase: ")
    return api.load_private_key(data, passphrase)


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


def _tsa_roots(path: str | None) -> list:
    if path is None:
        return api.load_tsa_roots(api.PUBLIC_TSA_ROOTS_PEM)
    try:
        return api.load_tsa_roots(_read_limited(path, MAX_ROOTS_FILE))
    except ValueError as exc:
        raise CliError(f"{path}: {exc}") from None


def _tsa_client(url: str | None) -> tsa.Client:
    return tsa.Client([url] if url else api.DEFAULT_TSA_URLS, send=_send, sleep=_sleep, log=_note)


def _stamp(data: bytes, filename: str, client: tsa.Client, roots: list, *, record: int | str = api.LAST_RECORD,
           renew: bool = False) -> tuple[bytes, str, TimestampProof]:
    """Request, fetch (with fallback), validate and attach one token: (new bytes, TSA URL, proof)."""
    request = api.timestamp_request(data, record=record, filename=filename, renew=renew)

    def accept(response: bytes) -> tuple[bytes, TimestampProof]:
        return api._attach(data, request, response, roots, record=record, filename=filename, renew=renew)

    url, (out, proof) = client.fetch(request, accept)
    return out, url, proof


def _stamp_json(url: str, proof: TimestampProof) -> dict:
    return {"time": proof.time, "authority": proof.authority, "not_after": proof.not_after, "url": url}


def _stamp_text(url: str, proof: TimestampProof) -> str:
    return f"{_when(proof.time)} by {proof.authority} ({url})"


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
    owner = api.dns_name(args.domain, args.selector)
    if args.insecure_plaintext and args.passphrase_env:
        raise UsageError("--insecure-plaintext cannot be combined with --passphrase-env")
    out_dir = Path(args.out_dir) if args.out_dir else Path(".")
    key_path = Path(args.key) if args.key else out_dir / f"{args.selector}.pem"
    txt_path = out_dir / f"{args.selector}.txt"
    pub_path = out_dir / f"{args.selector}.pub"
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
    key = api.generate_key(args.alg)
    public = api.public_key(key)
    files = ((key_path, api.export_private_key(key, passphrase), 0o600),
             (txt_path, api.https_key_file(public), 0o666),
             (pub_path, api.public_key_file(public), 0o666))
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
    line = api.dns_txt_record(public)
    https_url = api.https_key_url(args.domain, args.selector)
    pub_url = api.public_key_url(args.domain, args.selector)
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
    print("1. Publish this DNS TXT record:")
    print(f"     Name   {owner}")
    print(f"     Value  {line}")
    print(f"2. If the zone is not DNSSEC-signed, also serve {txt_path.name}, unchanged, at")
    print(f"     {https_url}")
    print(f"3. Recommended: serve {pub_path.name} at")
    print(f"     {pub_url}")
    return 0


# --- sign / sign-folder ---------------------------------------------------------------------------------------

def _sign_parser(name: str) -> _Parser:
    p = _parser(name)
    p.add_argument("folder" if name == "sign-folder" else "file", metavar="FOLDER" if name == "sign-folder" else "FILE")
    p.add_argument("--key", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--selector", required=True)
    p.add_argument("--embed", action="store_true")
    if name == "sign":
        p.add_argument("--out")
        p.add_argument("--source")
    p.add_argument("--passphrase-env")
    p.add_argument("--no-timestamp", action="store_true")
    p.add_argument("--tsa")
    p.add_argument("--tsa-ca")
    p.add_argument("--json", action="store_true")
    return p


def _current_lines(payload: bytes | None, content: bytes, where: str, binding: str = api.DETACHED) -> list[bytes]:
    """The existing records to keep: all of them when each one is current, otherwise none (with a warning)."""
    if payload is None:
        return []
    lines = api._current_records(payload, hashlib.sha512(content).digest(), binding)
    if not lines:
        _warn(f"{where} holds stale or unreadable signatures; replacing them")
    return lines


def _embed(data: bytes, filename: str, key: Any, args: argparse.Namespace) -> tuple[bytes, str]:
    """The signed copy and its format; UnsupportedContainer/UnsupportedProfile says why the file cannot carry it."""
    found = embedding.extract(data, filename)
    if found is None:
        raise embedding.UnsupportedContainer("not a format that can carry an embedded signature")
    lines = _current_lines(found.payload, found.content, f"{filename}'s embedded signature", found.format)
    line = core.sign_line(hashlib.sha512(found.content).digest(), key, args.domain, args.selector, _now(),
                          args.source, found.format)
    payload = b"".join(x + b"\n" for x in [*lines, line])
    if len(lines) >= core.MAX_RECORDS:
        raise embedding.UnsupportedContainer(f"embedded SDPP block already holds {core.MAX_RECORDS} records")
    if len(payload) > core.MAX_SDPP:
        raise embedding.UnsupportedContainer(f"the SDPP data would exceed {core.MAX_SDPP} octets")
    return embedding.rewrite(data, filename, found, payload), found.format


def _sign(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    api.dns_name(args.domain, args.selector)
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
    key = _load_key(args.key, args.passphrase_env)
    warnings: list[str] = []
    mode, binding, output = "detached", None, b""
    target = Path(args.out) if args.out else sidecar_path
    if args.embed:
        try:
            output, binding = _embed(data, path.name, key, args)
            mode, target = "embedded", embedded_path
        except (embedding.UnsupportedContainer, embedding.UnsupportedProfile) as exc:
            message = f"{path.name} cannot carry an embedded signature ({exc}); writing {target} instead"
            _note(f"note: {message}")
            warnings.append(message)
    if mode == "detached":
        existing = _read_head(sidecar_path, core.MAX_SDPP + 1) if sidecar_path.is_file() else None
        lines = _current_lines(existing, data, str(sidecar_path), api.DETACHED)
        line = core.sign_line(hashlib.sha512(data).digest(), key, args.domain, args.selector, _now(),
                              args.source)
        output = b"".join(x + b"\n" for x in [*lines, line])
        core.split_sidecar(output)
        stamp_name = target.name if target.name.lower().endswith(".sdpp") else f"{target.name}.sdpp"
    else:
        stamp_name = path.name
    stamp = None
    if roots is not None:
        try:
            output, url, proof = _stamp(output, stamp_name, _tsa_client(tsa_url), roots)
            stamp = (url, proof)
        except (tsa.TsaError, ValueError) as exc:
            message = _stamp_failed(target, exc)
            _warn(message)
            warnings.append(message)
    if target == sidecar_path and sidecar_path.exists():
        _replace(target, output)
    else:
        _write_new(target, output)
    algorithm = api.key_algorithm(key)
    if args.json:
        _json({"path": str(target), "mode": mode, "format": binding, "algorithm": algorithm, "domain": args.domain,
               "selector": args.selector, "timestamp": _stamp_json(*stamp) if stamp else None,
               "warnings": warnings})
        return 0
    print(target)
    where = f"embedded in the {_format(binding)}" if mode == "embedded" else "detached (.sdpp)"
    print(LABEL.format("Signature", where))
    print(LABEL.format("Algorithm", _algorithm(algorithm)))
    print(LABEL.format("Signed by", f'{args.domain} (selector "{args.selector}")'))
    if stamp:
        print(LABEL.format("Timestamp", _stamp_text(*stamp)))
    else:
        print(LABEL.format("Timestamp", "none (--no-timestamp)" if args.no_timestamp else "none (see the warning)"))
    return 0


def _sign_folder(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    api.dns_name(args.domain, args.selector)
    folder = Path(args.folder)
    if not folder.is_dir():
        raise CliError(f"{folder} is not a folder")
    roots = None if args.no_timestamp else _tsa_roots(args.tsa_ca)
    key = _load_key(args.key, args.passphrase_env)
    warnings: list[str] = []

    def warn(message: str) -> None:
        _warn(message)
        warnings.append(message)

    written = api.sign_folder(folder, args.domain, args.selector, key, embed=args.embed, time=_now(), warn=warn)
    stamps: dict[Path, tuple[str, TimestampProof]] = {}
    if roots is not None and written:
        client = _tsa_client(tsa_url)
        for path in written:
            try:
                out, url, proof = _stamp(path.read_bytes(), path.name, client, roots)
                _replace(path, out)
            except (tsa.TsaError, ValueError, OSError) as exc:
                warn(_stamp_failed(path, exc))
                continue
            stamps[path] = (url, proof)
            _note(f"Timestamped {path}: {_stamp_text(url, proof)}")
    if args.json:
        _json({"folder": str(folder),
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


def _authorization(result: core.Result) -> str | None:
    if result.domain is None or result.selector is None:
        return None
    owner = api.dns_name(result.domain, result.selector)
    if result.status == api.VERIFIED_DNSSEC:
        return f"DNSSEC-signed key record at {owner}"
    if result.status == api.VERIFIED_DNS_HTTPS:
        return (f"key record at {owner} (zone not DNSSEC-signed) and the identical line at "
                f"{api.https_key_url(result.domain, result.selector)}")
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
    if evidence.renewed_time is not None:
        lines.append(("Renewed", f"{_when(evidence.renewed_time)} by {evidence.renewed_authority}"))
    if evidence.renew_before is not None:
        lines.append(("Renew before", _when(evidence.renew_before)))
    lines.extend(("Warning", warning) for warning in evidence.warnings)
    return lines


def _verify(args: argparse.Namespace) -> int:
    if args.no_tsa and args.tsa_ca:
        raise UsageError("--no-tsa cannot be combined with --tsa-ca")
    algorithms = _algorithms_option(args.algorithms)
    path = Path(args.file)
    data = path.read_bytes()
    sidecar_path, sidecar = _signature_source(path, args.sidecar)
    roots = None if args.no_tsa else _tsa_roots(args.tsa_ca)
    report = api.verify(data, sidecar=sidecar, filename=path.name, resolver=args.resolver, tsa_roots=roots,
                        algorithms=algorithms)
    verified = api.is_verified(report)
    if args.json:
        _json({"file": args.file, "binding": report.binding, "records": [asdict(r) for r in report.records],
               "key_lookups": report.key_lookups, "https_lookups": report.https_lookups, "verified": verified})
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
    total = len(report.records)
    for i, result in enumerate(report.records, 1):
        print()
        if total > 1:
            print(f"Signature {i} of {total}")
        rows = [("Result", result.status)]
        if result.domain is not None:
            rows.append(("Signed by", f'{result.domain} (selector "{result.selector}")'))
        if result.algorithm is not None:
            rows.append(("Algorithm", _algorithm(result.algorithm)))
        authorization = _authorization(result)
        if authorization:
            rows.append(("Authorized", authorization))
        if result.time is not None:
            rows.append(("Signed at", f"{_when(result.time)} (stated by the signer)"))
        rows.extend(_time_lines(result.time_evidence))
        if not authorization and result.reason:
            rows.append(("Details", result.reason))
        for label, value in rows:
            print(LABEL.format(label, value))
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


def _timestamp_parser() -> _Parser:
    p = _parser("timestamp")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--out")
    p.add_argument("--in-place", action="store_true")
    p.add_argument("--renew", action="store_true")
    p.add_argument("--record", default=api.LAST_RECORD)
    p.add_argument("--tsa")
    p.add_argument("--tsa-ca")
    p.add_argument("--json", action="store_true")
    return p


def _timestamp(args: argparse.Namespace) -> int:
    if bool(args.out) == args.in_place:
        raise UsageError("give exactly one of --out FILE or --in-place")
    tsa_url = _tsa_url(args)
    record = _record_option(args.record)
    path = Path(args.file)
    if args.out:
        _refuse_existing(args.out)
    data = _read_target(path)
    roots = _tsa_roots(args.tsa_ca)
    try:
        out, url, proof = _stamp(data, path.name, _tsa_client(tsa_url), roots, record=record, renew=args.renew)
    except tsa.TsaError as exc:
        raise CliError(f"no timestamp was added; {path} is unchanged: {exc}") from None
    target = Path(args.out) if args.out else path
    if args.out:
        _write_new(target, out)
    else:
        _replace(target, out)
    if args.json:
        _json({"path": str(target), "record": record, "renew": args.renew, "timestamp": _stamp_json(url, proof)})
        return 0
    print(target)
    print(LABEL.format("Renewal" if args.renew else "Timestamp", _stamp_text(url, proof)))
    print(LABEL.format("Renew before", _when(proof.not_after)))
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


# --- dispatch -------------------------------------------------------------------------------------------------

COMMANDS = {
    "keygen": (_keygen_parser, _keygen),
    "sign": (lambda: _sign_parser("sign"), _sign),
    "sign-folder": (lambda: _sign_parser("sign-folder"), _sign_folder),
    "verify": (_verify_parser, _verify),
    "inspect": (_inspect_parser, _inspect),
    "strip": (_strip_parser, _strip),
    "timestamp": (_timestamp_parser, _timestamp),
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
