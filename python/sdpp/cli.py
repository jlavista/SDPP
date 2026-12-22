"""`sdpp`, the SDPP command-line tool (Python). It follows the command-line contract shared with the Go `sdpp`, so one
reference page documents both: keygen, sign, sign-folder, verify, inspect, strip, timestamp, timestamp-request,
timestamp-attach, and the key history commands history-add, history-retire, history-revoke, history-verify and
history-log."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from functools import partial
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

from . import api, core, doh, embed as embedding, keyhistory, rdap, sigsum, tsa, witness, witness_publish
from .core import ALGORITHM_INFO, DiscoveryError, FormatError
from .keyhistory import HistoryError, HistoryFinding, HistoryReport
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
  verify             Verify a file's signatures (DNS, key record witnesses, timestamps)
  witness            Save or inspect public key records (save, status)
  evidence           Add stored or supplied witness pointers (add-witness)
  inspect            Show a file's format and signature records without network access
  strip              Write the exact signed original without its embedded signature
  timestamp          Add a trusted RFC 3161 timestamp to a signature (request, fetch, validate, attach)
  timestamp-request  Write an offline RFC 3161 request for a signature
  timestamp-attach   Validate a TSA response and attach its token
  history-add        Add a key to the domain's key history (an append-only record of key changes)
  history-retire     Record a key's retirement cutoff in the key history
  history-revoke     Record a key's revocation in the key history
  history-verify     Check a key history and, with --dns, compare it with the live key records
  history-log        Prepare key history entries for the Sigsum transparency log (never submits)
  version            Print the version
  help               Show help for a command: sdpp help <command>

Exit codes: 0 success; 1 when verify finds a signature that is not verified, or history-verify finds an
invalid history or a warning; 2 for usage errors and failures.
"""

HELP = {
    "keygen": """\
Usage: sdpp keygen --domain DOMAIN --selector NAME [--alg mldsa87|mldsa65] [--out-dir DIR] [--key FILE]
                   [--passphrase-env NAME] [--insecure-plaintext] [--root] [--json]

Creates a new ML-DSA signing key for DOMAIN and writes three new files (it never overwrites one):
  NAME.pem  the private key (PKCS#8, encrypted with a passphrase that is asked for twice)
  NAME.txt  the key record line: v=SDPP1; a=ALG; ph=<Base64 SHA-512 of the public key>
  NAME.pub  the public key in Base64 (an optional discovery file)
Then prints what to publish: the DNS TXT record at NAME._sdpp.DOMAIN (the NAME.txt line), and the URLs for
NAME.txt (https://DOMAIN/.well-known/sdpp/NAME.txt, for key record witnesses and optional HTTPS) and NAME.pub
(https://DOMAIN/.well-known/sdpp/NAME.pub, recommended). Keep the .pem file private.

With --root it creates a root key for the domain's key history instead (see "sdpp help history-add"): it writes
only NAME.pem and there is nothing to publish. Keep a root key offline; it endorses key changes and never signs
files.

Options:
  --domain DOMAIN         signing domain, e.g. example.org
  --selector NAME         key name (a DNS label), e.g. key1
  --alg ALG               mldsa87 (ML-DSA-87, default) or mldsa65 (ML-DSA-65, smaller signatures)
  --out-dir DIR           folder for the files (default: the current folder; created if missing)
  --key FILE              private key path (default: DIR/NAME.pem)
  --passphrase-env NAME   read the passphrase from environment variable NAME instead of asking
  --insecure-plaintext    write the private key unencrypted, without a passphrase (not recommended)
  --root                  create an offline root key for the key history (writes only NAME.pem)
  --json                  print the result as JSON""",
    "sign": """\
Usage: sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE] [--source URL]
                 [--history FILE] [--passphrase-env NAME] [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]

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
  --history FILE          the domain's key history (entries.txt): check that NAME is a current key in it and add
                          a pointer to its newest entry (kh=, unsigned evidence)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-timestamp          sign fully offline, without contacting a timestamp authority
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate the timestamp against the CA certificates in this PEM file instead
  --json                  print the result as JSON""",
    "sign-folder": """\
Usage: sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--history FILE]
                        [--passphrase-env NAME] [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]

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
  --history FILE          the domain's key history (entries.txt): check that NAME is a current key in it and add
                          a pointer to its newest entry to every signature (kh=, unsigned evidence)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-timestamp          sign fully offline, without contacting a timestamp authority
  --tsa URL               use only this RFC 3161 authority (no fallback)
  --tsa-ca PATH           validate timestamps against the CA certificates in this PEM file instead
  --json                  print {"folder", "files": [{"path", "timestamp"}], "warnings"} instead""",
    "witness": """\
Usage: sdpp witness save|status --domain DOMAIN --selector NAME [--witness ia,arquivo,perma]
                   [--min-witnesses 1|2] [--pointer perma:AB12-CD34] [--confirm] [--json]

Save checks the published .txt against DNS. Use --confirm to submit to configured accounts.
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
                   [--local-dnssec] [--confirm-publisher] [--history] [--registration] [--json]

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
  --resolver NAME         DNS-over-HTTPS resolver: cloudflare (default), google or quad9
  --tsa-ca PATH           trust the TSA CA certificates in this PEM file instead of the built-in roots
  --no-tsa                do not check timestamps (time evidence "not checked")
  --algorithms LIST       accepted algorithms (default mldsa87,mldsa65); others are "Unable to verify"
  --expected-domain DOMAIN  require every signature to verify for this exact domain
  --any-expected          accept at least one verified record for --expected-domain; still show all records
  --local-dnssec          verify live DNSSEC proofs locally instead of trusting the resolver
  --no-witness            disable key record witness lookups and links
  --witness LIST          select ia,arquivo,perma (Perma.cc is link only)
  --min-witnesses N       require 1 (default) or 2 witnesses at least 30 days ago for the stronger label
  --confirm-publisher     try publisher HTTPS only if uncorroborated (reveals your IP and time)
  --history               also fetch each signing domain's key history (https://DOMAIN/.well-known/sdpp/history/
                          entries.txt; this contacts the publisher), show when the key was added and which key
                          endorsed it, and check the Sigsum proofs served beside it (submitter.pub, N.proof) to
                          show since when the history and the key have been on public record. Informational: it
                          never changes a result or the exit code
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
    "history-add": """\
Usage: sdpp history-add --history FILE --domain DOMAIN --selector NAME --key KEY [--root] [--not-after UNIX]
                        [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                        [--passphrase-env NAME] [--endorser-passphrase-env NAME] [--json]

Appends an "add" entry for the key in KEY, under selector NAME, to the key history FILE (created when missing).
A key history is an optional, append-only record of a domain's key changes, served at
https://DOMAIN/.well-known/sdpp/history/entries.txt. Each entry is signed with ML-DSA by the added key, endorsed
by a current key of the domain (normally the offline root key) and linked to the previous entry by SHA-512; a
hash of each entry goes to a public transparency log. Monitors can then detect unexpected key changes, and
verifiers can show when a key was added and which key endorsed it. It never changes a verification result:
DNS stays authoritative.

Start with a root key (sdpp keygen --root), then add each signing key endorsed by it:
  sdpp history-add --history entries.txt --domain example.org --selector root --key root.pem --root
  sdpp history-add --history entries.txt --domain example.org --selector key1 --key key1.pem
                   --endorser root --endorser-key root.pem
Then publish entries.txt, log the entry (sdpp history-log), and only then publish the new key record. Entries
are never changed or removed: a mistake is corrected by a later entry.

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the added key (a selector is never reused)
  --key KEY                       private key file (PEM) of the added key; it signs a proof of possession
  --root                          the added key is a root key: kept offline, never published, never signs files
  --not-after UNIX                the key's retirement cutoff, equal to the na= value of its key record
  --endorser NAME                 selector of the endorsing key (a root key while one is active)
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    add without endorsement: only when every key able to endorse is lost, or the
                                  domain changed hands (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --passphrase-env NAME           read the passphrase of --key from environment variable NAME
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON""",
    "history-retire": """\
Usage: sdpp history-retire --history FILE --domain DOMAIN --selector NAME --not-after UNIX
                           [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                           [--endorser-passphrase-env NAME] [--json]

Appends a "retire" entry to the key history FILE that sets the retirement cutoff of the key NAME. UNIX must
equal the na= value published in the key's record. A retired key can still endorse changes until it is revoked,
and a key may endorse its own retirement (--endorser NAME with its own key file).

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the retired key
  --not-after UNIX                the retirement cutoff in Unix seconds, as in the key record's na=
  --endorser NAME                 selector of the endorsing key
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    record it without endorsement (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON""",
    "history-revoke": """\
Usage: sdpp history-revoke --history FILE --domain DOMAIN --selector NAME
                           [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                           [--endorser-passphrase-env NAME] [--json]

Appends a "revoke" entry for the key NAME to the key history FILE. Revoke its key record first (the TXT record
at NAME._sdpp.DOMAIN becomes v=SDPP1; a=ALG; ph=): revocation is urgent and only DNS makes it effective. The
entry records it. A key may endorse its own revocation.

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the revoked key
  --endorser NAME                 selector of the endorsing key
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    record it without endorsement (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON""",
    "history-verify": """\
Usage: sdpp history-verify [FILE] --domain DOMAIN [--dns] [--selector NAME]... [--resolver cloudflare|google|quad9]
                           [--pinned FILE] [--log] [--json]

Checks a key history: FILE, or else the one served at https://DOMAIN/.well-known/sdpp/history/entries.txt.
Applies every chain rule (format, proofs of possession, SHA-512 links, times, endorsements), lists the entries
and keys, and reports unendorsed changes. With --dns it also compares the history with the live key records of
each selector in it and of each --selector, as a monitor does. With --pinned it warns when the history no
longer extends a copy seen before (a rewrite). With --log it checks the Sigsum proof of every entry as
sigsum-verify does (submitter.pub and N.proof next to FILE, or else served beside entries.txt; the trust policy
named in submitter.pub, by default sigsum-generic-2025-1) and shows since when each entry has been on public
record.

Exit code 0 when the history is valid and nothing needs attention; 1 when it is invalid or has warnings (with
--log, also an entry whose proof is missing or does not verify).

Options:
  --domain DOMAIN         the domain whose key history it is
  --dns                   compare the history with the live key records (DNS-over-HTTPS)
  --selector NAME         with --dns, also compare this selector, e.g. one seen in signed files (repeatable)
  --resolver NAME         DNS-over-HTTPS resolver: cloudflare (default), google or quad9
  --pinned FILE           a copy of the history seen before; warn unless the history extends it
  --log                   check the Sigsum proof of every entry and show since when it has been on public record
  --json                  print the report as JSON""",
    "history-log": """\
Usage: sdpp history-log FILE --out DIR [--policy NAME] [--submitter-key KEY] [--json]

Prepares the entries of the key history FILE for the Sigsum transparency log; it never contacts a log itself.
Writes DIR/N for each entry N: the 32-octet SHA-256 of the entry line, which is all that a log receives. Then
prints the sigsum-submit command that logs the entries without a proof (N.proof next to FILE) and writes their
proofs next to FILE, and the sigsum-verify command that checks a proof. Publish the proofs with entries.txt,
and the submitter's public key as submitter.pub; "sdpp history-verify FILE --domain DOMAIN --log" checks them.

Options:
  --out DIR               folder for the log messages (created if missing; existing files must match)
  --policy NAME           Sigsum trust policy for the printed commands (default: sigsum-generic-2025-1;
                          sigsum-test-2025-3 is the test log)
  --submitter-key KEY     the Sigsum submitter's private key file for the printed command (created with
                          sigsum-key; never an SDPP key)
  --json                  print the result as JSON""",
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


def _shell(value: str | os.PathLike[str]) -> str:
    """A path or value for a printed command line, in double quotes unless it is plain."""
    text = str(value)
    if text and all(c.isalnum() or c in "-_./\\:=@+," for c in text):
        return text
    return '"' + text.replace('"', '\\"') + '"'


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


def _load_key(path: str, passphrase_env: str | None, prompt: str = "Key passphrase: ") -> Any:
    data = _read_limited(path, MAX_KEY_FILE)
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in data:
        return api.load_private_key(data)
    passphrase = _env_passphrase(passphrase_env) if passphrase_env else _secret(prompt)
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


def _tsa_roots(path: str | None) -> list | str:
    if path is None:
        return api.PUBLIC_ROOTS
    try:
        return api.load_tsa_roots(_read_limited(path, MAX_ROOTS_FILE))
    except ValueError as exc:
        raise CliError(f"{path}: {exc}") from None


def _tsa_client(url: str | None) -> tsa.Client:
    return tsa.Client([url] if url else api.DEFAULT_TSA_URLS, send=_send, sleep=_sleep, log=_note)


def _stamp(data: bytes, filename: str, client: tsa.Client, roots: list | str, *, record: int | str = api.LAST_RECORD,
           renew: bool = False) -> tuple[bytes, str, TimestampProof]:
    """Request, fetch (with fallback), validate and attach one token: (new bytes, TSA URL, proof)."""
    request = api.timestamp_request(data, record=record, filename=filename, renew=renew)

    def accept(response: bytes) -> tuple[bytes, TimestampProof]:
        return api._attach(data, request, response, roots, record=record, filename=filename, renew=renew)

    url, (out, proof) = client.fetch(request, accept)
    return out, url, proof


def _stamp_json(url: str, proof: TimestampProof) -> dict:
    return {"time": proof.time, "authority": proof.authority, "not_after": proof.not_after, "url": url,
            "anchor_sha256": proof.anchor_sha256, "trust_source": proof.trust_source, "trust_version": proof.trust_version}


def _trust_text(proof: TimestampProof | core.TimestampEvidence) -> str:
    source = f"{proof.trust_source} {proof.trust_version}" if proof.trust_version else proof.trust_source
    return f"{source}, anchor SHA-256 {proof.anchor_sha256}"


def _stamp_text(url: str, proof: TimestampProof) -> str:
    return f"{_when(proof.time)} by {proof.authority} ({url}); {_trust_text(proof)}"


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
    p.add_argument("--root", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def _keygen(args: argparse.Namespace) -> int:
    args.domain = api.input_domain(args.domain)
    owner = api.dns_name(args.domain, args.selector)
    if args.insecure_plaintext and args.passphrase_env:
        raise UsageError("--insecure-plaintext cannot be combined with --passphrase-env")
    out_dir = Path(args.out_dir) if args.out_dir else Path(".")
    key_path = Path(args.key) if args.key else out_dir / f"{args.selector}.pem"
    txt_path = out_dir / f"{args.selector}.txt"
    pub_path = out_dir / f"{args.selector}.pub"
    paths = (key_path,) if args.root else (key_path, txt_path, pub_path)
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
    files = [(key_path, api.export_private_key(key, passphrase), 0o600)]
    if not args.root:
        files += [(txt_path, api.https_key_file(public), 0o666), (pub_path, api.public_key_file(public), 0o666)]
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
        power = f"endorse key changes for {args.domain}" if args.root else f"sign as {args.domain}"
        _warn(f"the private key {key_path} is NOT encrypted (--insecure-plaintext): anyone who can read it can "
              f"{power}")
    if args.root:
        return _keygen_root(args, key_path, passphrase is not None)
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
    print(f"2. For key record witnesses, serve {txt_path.name}, unchanged and without redirects, at")
    print(f"     {https_url}")
    print(f"3. Recommended: serve {pub_path.name} at")
    print(f"     {pub_url}")
    print(f"4. Optional: once the files are live, run sdpp witness save --domain {args.domain} --selector {args.selector}")
    return 0


def _keygen_root(args: argparse.Namespace, key_path: Path, encrypted: bool) -> int:
    if args.json:
        _json({"algorithm": args.alg, "domain": args.domain, "selector": args.selector, "private_key": str(key_path),
               "encrypted": encrypted, "root": True})
        return 0
    state = "encrypted" if encrypted else "NOT encrypted"
    print(f"Created an {ALGORITHM_INFO[args.alg].display} root key (post-quantum signature) for the key history of "
          f"{args.domain}, selector {args.selector}:")
    print(f"  {key_path}  private key ({state}): keep it offline and backed up, never publish it")
    print()
    print("A root key endorses the domain's key changes. It never signs files and has no key record to publish.")
    print("Start the key history with it:")
    print(f"  sdpp history-add --history entries.txt --domain {args.domain} --selector {args.selector} "
          f"--key {_shell(key_path)} --root")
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
    p.add_argument("--history")
    p.add_argument("--passphrase-env")
    p.add_argument("--no-timestamp", action="store_true")
    p.add_argument("--tsa")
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


def _embed(data: bytes, filename: str, key: Any, args: argparse.Namespace,
           pointer: str | None = None) -> tuple[bytes, str]:
    """The signed copy and its format; UnsupportedContainer/UnsupportedProfile says why the file cannot carry it."""
    found = embedding.extract(data, filename)
    if found is None:
        raise embedding.UnsupportedContainer("not a format that can carry an embedded signature")
    lines = _current_lines(found.payload, found.content, f"{filename}'s embedded signature", found.format)
    line = core.sign_line(hashlib.sha512(found.content).digest(), key, args.domain, args.selector, _now(),
                          args.source, found.format, history_pointer=pointer, witness_pointers=args.witness_pointers)
    payload = b"".join(x + b"\n" for x in [*lines, line])
    if len(lines) >= core.MAX_RECORDS:
        raise embedding.UnsupportedContainer(f"embedded SDPP block already holds {core.MAX_RECORDS} records")
    if len(payload) > core.MAX_SDPP:
        raise embedding.UnsupportedContainer(f"the SDPP data would exceed {core.MAX_SDPP} octets")
    return embedding.rewrite(data, filename, found, payload), found.format


def _sign(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    args.domain = api.input_domain(args.domain)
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
    history = _signing_history(args.history, args.domain, args.selector)
    key = _load_key(args.key, args.passphrase_env)
    warnings: list[str] = []

    def warn(message: str) -> None:
        _warn(message)
        warnings.append(message)

    pointer = _history_pointer(history, args.history, args.selector, key, warn)
    args.witness_pointers = witness_publish.stored(args.domain, args.selector)
    mode, binding, output = "detached", None, b""
    target = Path(args.out) if args.out else sidecar_path
    if args.embed:
        try:
            output, binding = _embed(data, path.name, key, args, pointer)
            mode, target = "embedded", embedded_path
        except (embedding.UnsupportedContainer, embedding.UnsupportedProfile) as exc:
            message = f"{path.name} cannot carry an embedded signature ({exc}); writing {target} instead"
            _note(f"note: {message}")
            warnings.append(message)
    if mode == "detached":
        existing = _read_head(sidecar_path, core.MAX_SDPP + 1) if sidecar_path.is_file() else None
        lines = _current_lines(existing, data, str(sidecar_path), api.DETACHED)
        line = core.sign_line(hashlib.sha512(data).digest(), key, args.domain, args.selector, _now(),
                              args.source, history_pointer=pointer, witness_pointers=args.witness_pointers)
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
        api._replace(target, output)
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
    print(LABEL.format("Signed by", f'{_display_domain(args.domain)} (selector "{args.selector}")'))
    if pointer is not None:
        print(LABEL.format("Key history", f"points to entry #{len(history[0]) - 1} of {args.history} (kh)"))
    if stamp:
        print(LABEL.format("Timestamp", _stamp_text(*stamp)))
    else:
        print(LABEL.format("Timestamp", "none (--no-timestamp)" if args.no_timestamp else "none (see the warning)"))
    return 0


def _sign_folder(args: argparse.Namespace) -> int:
    tsa_url = _tsa_url(args)
    args.domain = api.input_domain(args.domain)
    api.dns_name(args.domain, args.selector)
    folder = Path(args.folder)
    if not folder.is_dir():
        raise CliError(f"{folder} is not a folder")
    roots = None if args.no_timestamp else _tsa_roots(args.tsa_ca)
    history = _signing_history(args.history, args.domain, args.selector)
    key = _load_key(args.key, args.passphrase_env)
    warnings: list[str] = []

    def warn(message: str) -> None:
        _warn(message)
        warnings.append(message)

    pointer = _history_pointer(history, args.history, args.selector, key, warn)
    written = api.sign_folder(folder, args.domain, args.selector, key, embed=args.embed, time=_now(), warn=warn,
                              history_pointer=pointer, witness_pointers=witness_publish.stored(args.domain, args.selector))
    stamps: dict[Path, tuple[str, TimestampProof]] = {}
    if roots is not None and written:
        client = _tsa_client(tsa_url)
        for path in written:
            try:
                out, url, proof = _stamp(path.read_bytes(), path.name, client, roots)
                api._replace(path, out)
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
    p.add_argument("--history", action="store_true")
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


def _authorization(result: core.Result) -> str | None:
    if result.domain is None or result.selector is None:
        return None
    owner = api.dns_name(result.domain, result.selector)
    if result.status == api.VERIFIED_DNSSEC:
        return f"DNSSEC-signed key record at {owner}"
    if result.status in (api.VERIFIED_DNS, api.VERIFIED_PUBLIC_RECORD):
        return f"key record at {owner} ({', '.join(result.resolvers)})"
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
    report = api.verify(data, sidecar=sidecar, filename=path.name, resolver=args.resolver, tsa_roots=roots,
                        algorithms=algorithms, local_dnssec=args.local_dnssec,
                        witnesses=() if args.no_witness else _witness_ids(args.witness), min_witnesses=args.min_witnesses,
                        fetch_https_key=api.fetch_https_key if args.confirm_publisher else None)
    summary = report.summary(args.expected_domain)
    matches = args.expected_domain is None or all(r.domain == args.expected_domain for r in report.records)
    verified = summary["expected_domain_verified"] if args.any_expected else summary["all_records_verified"] and matches
    records: list[core.Record | None] = [None] * len(report.records)
    histories: dict[str, HistoryReport | str] = {}
    logs: dict[str, sigsum.LogCheck] = {}
    registrations: dict[str, rdap.Registration] = {}
    now = _now()
    if args.history or args.registration:
        records = _signed_records(data, sidecar, path.name, len(report.records))
        for index, row in enumerate(report.records):
            if row.status not in (*core.VERIFIED_STATUSES, api.REVOKED):
                records[index] = None
    if args.history:
        histories = _fetch_histories(records)
        logs = _check_logs(records, histories)
    if args.registration:
        registrations = _fetch_registrations(records, now)
    if args.json:
        results = [asdict(r) for r in report.records]
        if args.history:
            for result, record in zip(results, records):
                result["history"] = _history_json(record, histories)
        document = {"file": args.file, "binding": report.binding, "records": results,
                    "key_lookups": report.key_lookups, "https_lookups": report.https_lookups, "summary": summary,
                    "verified": verified}
        if args.expected_domain is not None:
            document["expected_domain"] = args.expected_domain
        if args.history:
            document["histories"] = _histories_json(histories, logs)
        if args.registration:
            document["registrations"] = _registrations_json(registrations, logs, now)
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
        authorization = _authorization(result)
        if authorization:
            rows.append(("Authorized", authorization))
        if result.witnesses:
            rows.extend(_witness_rows(result))
        if result.time is not None:
            rows.append(("Signed at", f"{_when(result.time)} (stated by the signer)"))
        rows.extend(_time_lines(result.time_evidence))
        if not authorization and result.reason:
            rows.append(("Details", result.reason))
        rows.extend(_history_rows(records[i - 1], histories))
        rows.extend(_log_rows(records[i - 1], histories, logs, now))
        rows.extend(_registration_rows(records[i - 1], registrations, logs, now))
        for label, value in rows:
            print(LABEL.format(label, value))
    if histories or registrations:
        print()
        if not registrations:
            print("Key history is informational: it never changes the results above.")
        elif not histories:
            print("Domain age is informational: it never changes the results above.")
        else:
            print("Key history and domain age are informational: they never change the results above.")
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
        api._replace(target, out)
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


# --- key history ----------------------------------------------------------------------------------------------

SIGSUM_POLICY = "sigsum-generic-2025-1"


def _at(index: int | None) -> str:
    return "" if index is None else f" at entry #{index}"


def _entries(n: int) -> str:
    return "1 entry" if n == 1 else f"{n} entries"


def _unix(value: str | None, option: str) -> int | None:
    if value is None:
        return None
    if not (value.isascii() and value.isdigit()) or int(value) > core.MAX_TIME:
        raise UsageError(f"{option} takes a Unix time in seconds, from 0 to {core.MAX_TIME}")
    return int(value)


def _read_history_file(path: str | os.PathLike[str]) -> list[str]:
    data = _read_limited(path, keyhistory.MAX_HISTORY)
    try:
        return keyhistory.split_history(data)
    except HistoryError as exc:
        raise CliError(f"{path}: {exc}") from None


def _check_valid(path: str | os.PathLike[str], report: HistoryReport, suffix: str = "") -> None:
    error = report.error
    if error is not None:
        raise CliError(f"{path}: the key history is invalid{_at(error.index)} ({error.code}): {error.text}{suffix}")


def _signing_history(path: str | None, domain: str, selector: str) -> tuple[list[str], HistoryReport] | None:
    """The key history given to sign or sign-folder: it must be valid and must not make `selector` a root key."""
    if path is None:
        return None
    lines = _read_history_file(path)
    report = keyhistory.verify_history(lines, domain)
    _check_valid(path, report)
    key = report.keys.get(selector)
    if key is not None and key.root:
        raise CliError(f"{selector} is a root key in the key history {path}: root keys must not sign content")
    return lines, report


def _history_pointer(history: tuple[list[str], HistoryReport] | None, path: str | None, selector: str, key: Any,
                     warn: Any) -> str | None:
    """The kh pointer for signatures by `key` as `selector`, warning where the history disagrees."""
    if history is None:
        return None
    lines, report = history
    entry = report.keys.get(selector)
    if entry is None:
        warn(f"{selector} is not in the key history {path}; add it (sdpp history-add) before publishing its key "
             "record")
    elif (entry.algorithm, entry.key_fingerprint) != (api.key_algorithm(key),
                                                      core.fingerprint(api.public_key(key))):
        warn(f"the key history {path} records a different key for {selector} than the one signing")
    elif entry.revoked is not None:
        warn(f"{selector} is revoked in the key history {path} (entry #{entry.revoked}); a revoked key must not "
             "sign")
    elif entry.not_after is not None and _now() > entry.not_after:
        warn(f"the key history {path} retires {selector} from {_when(entry.not_after)}; signatures made after "
             "that do not verify")
    return keyhistory.history_pointer(lines)


def _entry_text(index: int, entry: keyhistory.HistoryEntry) -> str:
    what = f"{entry.event} {entry.selector}"
    if entry.event == "add":
        what += " (root key)" if entry.root else ""
        what += "" if entry.not_after is None else f", retired from {_when(entry.not_after)}"
    elif entry.event == "retire":
        what += f" from {_when(entry.not_after)}"
    if entry.endorser is not None:
        how = f"endorsed by {entry.endorser}"
    else:
        how = "first key, trusted on first use" if index == 0 else "UNENDORSED"
    return f"#{index}  {_when(entry.time)}  {what}, {how}"


def _key_text(key: keyhistory.HistoryKey) -> str:
    parts = [f"{key.selector}: {ALGORITHM_INFO[key.algorithm].display}{' root key' if key.root else ''}, "
             f"added #{key.added}"]
    if key.endorsed_by is not None:
        parts.append(f"endorsed by {key.endorsed_by}")
    else:
        parts.append("first key" if key.added == 0 else "UNENDORSED")
    if key.anchor and key.anchor != key.added:
        parts.append(f"endorsements trace back to the unendorsed entry #{key.anchor}")
    if key.not_after is not None:
        parts.append(f"retired from {_when(key.not_after)}")
    parts.append("active" if key.revoked is None else f"revoked #{key.revoked}")
    return ", ".join(parts)


def _finding_text(finding: HistoryFinding) -> str:
    where = "" if finding.index is None else f", entry #{finding.index}"
    return f"{finding.text} ({finding.code}{where})"


def _expected_record(entry: keyhistory.HistoryEntry, root: bool) -> str | None:
    """The key record that the change calls for, or None for a root key (which has none)."""
    if root:
        return None
    if entry.event == "revoke":
        return core.key_record_line(entry.algorithm, None)
    line = f"v=SDPP1; a={entry.algorithm}; ph={core.b64(entry.key_fingerprint)}"
    return line if entry.not_after is None else f"{line}; na={entry.not_after}"


# verify --history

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


def _fetch_histories(records: list[core.Record | None]) -> dict[str, HistoryReport | str]:
    """Each signing domain's key history, or why it is unavailable."""
    found: dict[str, HistoryReport | str] = {}
    for record in records:
        if record is None or record.domain in found:
            continue
        try:
            found[record.domain] = keyhistory.read_history(api.fetch_history(record.domain), record.domain)
        except (DiscoveryError, ValueError) as exc:
            found[record.domain] = str(exc) or type(exc).__name__
    return found


def _history_rows(record: core.Record | None, histories: dict[str, HistoryReport | str]) -> list[tuple[str, str]]:
    report = None if record is None else histories.get(record.domain)
    if report is None:
        return []
    if isinstance(report, str):
        return [("Key history", f"unavailable ({report})")]
    summary = keyhistory.history_key_summary(report, record.selector, record.public_key)
    rows = [("Key history", summary.removeprefix("Key history: "))]
    for finding in keyhistory.check_history_pointer(report, record):
        rows.append(("", ("WARNING: " if finding.level == "warning" else "") + finding.text))
    return rows


def _history_json(record: core.Record | None, histories: dict[str, HistoryReport | str]) -> dict | None:
    report = None if record is None else histories[record.domain]
    if report is None or isinstance(report, str):
        return None
    return {"summary": keyhistory.history_key_summary(report, record.selector, record.public_key),
            "findings": [asdict(f) for f in keyhistory.check_history_pointer(report, record)]}


def _histories_json(histories: dict[str, HistoryReport | str], logs: dict[str, sigsum.LogCheck]) -> dict:
    document = {}
    for domain, report in histories.items():
        if isinstance(report, str):
            status, entries, error, reason = "unavailable", None, None, report
        else:
            status = "valid" if report.valid else "invalid"
            entries, reason = len(report.entries), None
            error = None if report.error is None else {k: v for k, v in asdict(report.error).items()
                                                       if k in ("index", "code", "text")}
        log = logs.get(domain)
        document[domain] = {"url": keyhistory.history_url(domain), "status": status, "entries": entries,
                            "error": error, "reason": reason,
                            "log": None if log is None or isinstance(report, str) else _log_json(log, report)}
    return document


# The public log (Sigsum proofs of history entries) and the domain's registration (RDAP): informational

def _ago(now: int, when: int) -> str:
    age = rdap.age_text(now - when)
    return "" if age is None else f", {age}"


def _day(seconds: int) -> str:
    return (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%d")


def _signing_key(report: HistoryReport, record: core.Record) -> keyhistory.HistoryKey | None:
    """The history's key for the record's selector, when it is the key that signed the record."""
    key = report.keys.get(record.selector)
    return key if key is not None and key.key_fingerprint == core.fingerprint(record.public_key) else None


def _check_log(report: HistoryReport, indexes: Iterable[int], fetch: Callable[[str], bytes]) -> sigsum.LogCheck:
    messages = {i: keyhistory.history_log_message(report.entries[i].line) for i in sorted(set(indexes))}
    return sigsum.check_log(messages, fetch)


def _check_logs(records: list[core.Record | None],
                histories: dict[str, HistoryReport | str]) -> dict[str, sigsum.LogCheck]:
    """For each signing domain with a valid key history, the Sigsum proofs of its first entry and of the entries
    that added the keys that signed."""
    wanted: dict[str, set[int]] = {}
    for record in records:
        report = None if record is None else histories[record.domain]
        if report is None or isinstance(report, str) or not report.valid:
            continue
        indexes = wanted.setdefault(record.domain, {0})
        key = _signing_key(report, record)
        if key is not None:
            indexes.add(key.added)
    return {domain: _check_log(histories[domain], indexes, partial(doh.fetch_history_file, domain))
            for domain, indexes in wanted.items()}


def _logged(entry: sigsum.LogEntry, policy: str | None, now: int) -> str:
    """How a verified entry is on public record."""
    if entry.time is None:
        return f"logged without a time: the Sigsum policy {policy} requires no witnesses"
    return f"on public record since {_when(entry.time)}{_ago(now, entry.time)}"


def _log_rows(record: core.Record | None, histories: dict[str, HistoryReport | str],
              logs: dict[str, sigsum.LogCheck], now: int) -> list[tuple[str, str]]:
    check = None if record is None else logs.get(record.domain)
    if check is None:
        return []
    if check.status == "unavailable":
        return [("Public log", f"not checked: submitter.pub is unavailable: {check.reason}")]
    if check.status == "invalid":
        return [("Public log", f"WARNING: submitter.pub is invalid: {check.reason}")]
    if check.status == "unknown-policy":
        return [("Public log", f"not checked: {check.reason}")]
    report = histories[record.domain]
    key = _signing_key(report, record)
    texts = []
    for entry in [check.entries[0]] + ([check.entries[key.added]] if key is not None and key.added else []):
        i = entry.index
        if entry.status == "missing":
            texts.append(f"public record unknown: no Sigsum proof for entry #0: {entry.reason}" if i == 0 else
                         f"no Sigsum proof for entry #{i}, which added {record.selector}: {entry.reason}")
        elif entry.status == "invalid":
            texts.append(f"WARNING: the Sigsum proof for entry #{i} does not verify: {entry.reason}")
        elif i == 0:
            texts.append(f"key history {_logged(entry, check.policy, now)}"
                         + ("" if entry.time is None else f" (Sigsum policy {check.policy})"))
        else:
            texts.append(f"{record.selector} {_logged(entry, check.policy, now)} (entry #{i})")
    return [("Public log" if n == 0 else "", text) for n, text in enumerate(texts)]


def _log_json(check: sigsum.LogCheck, report: HistoryReport) -> dict:
    return {"status": check.status, "policy": check.policy,
            "entries": [{"index": e.index, "selector": report.entries[e.index].selector, "status": e.status,
                         "time": e.time, "witnesses": [{"name": name, "time": t} for name, t in e.witnesses],
                         "reason": e.reason} for e in check.entries.values()],
            "reason": check.reason}


def _log_findings(check: sigsum.LogCheck) -> list[HistoryFinding]:
    """history-verify --log: what needs attention, as warnings."""
    if check.status == "unavailable":
        return [HistoryFinding(None, "warning", "log-unavailable", "The log submitter key file submitter.pub is "
                               f"unavailable, so no Sigsum proof was checked: {check.reason}")]
    if check.status == "invalid":
        return [HistoryFinding(None, "warning", "log-submitter-invalid",
                               f"The log submitter key file submitter.pub is invalid: {check.reason}")]
    if check.status == "unknown-policy":
        return [HistoryFinding(None, "warning", "log-unknown-policy", f"No Sigsum proof was checked: {check.reason}")]
    findings = []
    for e in check.entries.values():
        if e.status == "missing":
            findings.append(HistoryFinding(e.index, "warning", "log-missing",
                                           f"Entry #{e.index} has no Sigsum proof: {e.reason}"))
        elif e.status == "invalid":
            findings.append(HistoryFinding(e.index, "warning", "log-invalid",
                                           f"The Sigsum proof of entry #{e.index} does not verify: {e.reason}"))
    return findings


def _log_status_rows(check: sigsum.LogCheck, now: int) -> list[tuple[str, str]]:
    """history-verify --log: the policy and each entry's status (the warnings give the reasons)."""
    if check.status != "checked":
        return [("Public log", "not checked")]
    rows = [("Public log", f"Sigsum policy {check.policy}")]
    for e in check.entries.values():
        if e.status == "verified":
            text = _logged(e, check.policy, now)
            if e.witnesses:
                text += ", cosigned by " + ", ".join(name for name, _ in e.witnesses)
        else:
            text = "no proof" if e.status == "missing" else "the proof does not verify"
        rows.append(("", f"#{e.index}  {text}"))
    return rows


def _local_log_file(folder: Path, name: str) -> bytes:
    path = folder / name
    if not path.is_file():
        raise CliError(f"{path} does not exist")
    return _read_limited(path, sigsum.MAX_PROOF)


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


def _first_logged(logs: dict[str, sigsum.LogCheck], domain: str) -> int | None:
    """Since when the domain's key history has been on public record, if its first entry's proof verified."""
    check = logs.get(domain)
    entry = None if check is None else check.entries.get(0)
    return entry.time if entry is not None and entry.status == "verified" else None


def _registration_rows(record: core.Record | None, registrations: dict[str, rdap.Registration],
                       logs: dict[str, sigsum.LogCheck], now: int) -> list[tuple[str, str]]:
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
             for finding in rdap.findings(registration, now, _first_logged(logs, record.domain))]
    return rows


def _registrations_json(registrations: dict[str, rdap.Registration], logs: dict[str, sigsum.LogCheck],
                        now: int) -> dict:
    return {domain: {"domain": r.domain, "registrable": r.registrable, "status": r.status, "registered": r.registered,
                     "source": r.source, "reason": r.reason,
                     "findings": rdap.findings(r, now, _first_logged(logs, domain))}
            for domain, r in registrations.items()}


# history-add / history-retire / history-revoke

def _history_change_parser(name: str) -> _Parser:
    p = _parser(name)
    p.add_argument("--history", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--selector", required=True)
    if name == "history-add":
        p.add_argument("--key", required=True)
        p.add_argument("--root", action="store_true")
        p.add_argument("--not-after")
        p.add_argument("--passphrase-env")
    elif name == "history-retire":
        p.add_argument("--not-after", required=True)
    p.add_argument("--endorser")
    p.add_argument("--endorser-key")
    p.add_argument("--unendorsed", action="store_true")
    p.add_argument("--time")
    p.add_argument("--endorser-passphrase-env")
    p.add_argument("--json", action="store_true")
    return p


def _history_change(event: str, args: argparse.Namespace) -> int:
    args.domain = api.input_domain(args.domain)
    owner = api.dns_name(args.domain, args.selector)
    if (args.endorser is None) != (args.endorser_key is None):
        raise UsageError("--endorser and --endorser-key go together")
    if args.unendorsed and args.endorser is not None:
        raise UsageError("--unendorsed cannot be combined with --endorser")
    if args.endorser is not None:
        api.dns_name(args.domain, args.endorser)
    when = _unix(args.time, "--time")
    not_after = _unix(getattr(args, "not_after", None), "--not-after")
    path = Path(args.history)
    exists = os.path.lexists(path)
    data = _read_limited(path, keyhistory.MAX_HISTORY) if exists else b""
    try:
        lines = keyhistory.split_history(data)
    except HistoryError as exc:
        raise CliError(f"{path}: {exc}") from None
    report = None
    if lines:
        report = keyhistory.verify_history(lines, args.domain)
        _check_valid(path, report)
        if args.endorser is None and not args.unendorsed:
            raise UsageError("the key history already has entries: give --endorser NAME --endorser-key KEY (normally "
                             "the root key), or --unendorsed when no key able to endorse is left")
    elif args.endorser is not None:
        raise UsageError("the first entry of a key history has no endorser")
    key = _load_key(args.key, args.passphrase_env) if event == "add" else None
    endorser = None
    if args.endorser is not None:
        endorser = (args.endorser, _load_key(args.endorser_key, args.endorser_passphrase_env,
                                             "Endorser key passphrase: "))
    when = _now() if when is None else when
    if event == "add":
        line = keyhistory.history_add(lines, args.domain, args.selector, key, time=when, endorser=endorser,
                                      root=args.root, not_after=not_after)
    elif event == "retire":
        line = keyhistory.history_retire(lines, args.domain, args.selector, not_after, time=when, endorser=endorser)
    else:
        line = keyhistory.history_revoke(lines, args.domain, args.selector, time=when, endorser=endorser)
    output = data + line.encode("ascii") + b"\n"
    if exists:
        api._replace(path, output)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_new(path, output)
    entry = keyhistory.parse_history_entry(line)
    index = len(lines)
    root = args.root if event == "add" else report.keys[args.selector].root
    record = _expected_record(entry, root)
    url = keyhistory.history_url(args.domain)
    unendorsed = index > 0 and endorser is None
    if unendorsed:
        _warn(f"entry #{index} is an unendorsed change: verifiers and monitors flag it")
    if args.json:
        _json({"history": str(path), "domain": args.domain, "index": index, "event": event,
               "selector": args.selector, "algorithm": entry.algorithm, "root": root, "time": entry.time,
               "not_after": entry.not_after, "endorser": entry.endorser, "unendorsed": unendorsed, "entry": line,
               "entries": index + 1, "url": url, "key_record": record})
        return 0
    print(path)
    print(LABEL.format("Entry", _entry_text(index, entry)))
    print(LABEL.format("Entries", index + 1))
    print()
    steps = []
    if event == "revoke" and record is not None:
        steps.append(f"If not done yet, revoke the key record now (and its HTTPS copy, if served):\n"
                     f"     {owner} TXT \"{record}\"")
    steps.append(f"Publish {path.name}, unchanged, at {url}")
    steps.append(f"Log the new entry in the Sigsum transparency log: sdpp history-log {_shell(path)} "
                 "--out log-messages")
    if event == "add" and root:
        steps.append(f"Keep {args.key} offline: a root key has no key record and never signs files")
    elif event == "add":
        steps.append(f"Then publish the key record of {args.selector} (and its HTTPS copy for witnesses):\n"
                     f"     {owner} TXT \"{record}\"")
    elif event == "retire" and record is not None:
        steps.append(f"Give the key record the same cutoff (and its HTTPS copy, if served):\n"
                     f"     {owner} TXT \"{record}\"")
    if record is not None:
        steps.append(f"Once live, run: sdpp witness save --domain {args.domain} --selector {args.selector}")
    print("Next:")
    for i, step in enumerate(steps, 1):
        print(f"{i}. {step}")
    return 0


def _history_add(args: argparse.Namespace) -> int:
    return _history_change("add", args)


def _history_retire(args: argparse.Namespace) -> int:
    return _history_change("retire", args)


def _history_revoke(args: argparse.Namespace) -> int:
    return _history_change("revoke", args)


# history-verify

def _history_verify_parser() -> _Parser:
    p = _parser("history-verify")
    p.add_argument("file", metavar="FILE", nargs="?")
    p.add_argument("--domain", required=True)
    p.add_argument("--dns", action="store_true")
    p.add_argument("--selector", action="append", default=[])
    p.add_argument("--resolver", choices=tuple(api.RESOLVERS), default="cloudflare")
    p.add_argument("--pinned")
    p.add_argument("--log", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def _dns_value(answer: core.Answer) -> str | None:
    candidates = [value for value in answer.txt if core.CANDIDATE.match(value)]
    if not candidates:
        return None
    return candidates[0] if len(candidates) == 1 else " | ".join(candidates)


def _history_verify(args: argparse.Namespace) -> int:
    url = keyhistory.history_url(args.domain)
    if args.selector and not args.dns:
        raise UsageError("--selector is used with --dns")
    for selector in args.selector:
        api.dns_name(args.domain, selector)
    pinned = _read_history_file(args.pinned) if args.pinned else None
    if args.file:
        data, source = _read_limited(args.file, keyhistory.MAX_HISTORY), args.file
    else:
        data, source = api.fetch_history(args.domain), url
    report = keyhistory.read_history(data, args.domain)
    findings = list(report.findings)
    if pinned is not None:
        try:
            current = keyhistory.split_history(data)
        except HistoryError:
            current = None
        index = None if current is None else keyhistory.history_divergence(pinned, current)
        if index is not None:
            findings.append(HistoryFinding(index, "warning", "rewritten",
                                           f"The key history no longer extends the copy in {args.pinned}: entry "
                                           f"#{index} was rewritten or removed"))
    dns = None
    if args.dns and report.valid:
        dns = {selector: _dns_value(api.lookup_key(args.domain, selector, resolver=args.resolver))
               for selector in sorted(set(report.keys) | set(args.selector))}
        findings.extend(keyhistory.compare_history_dns(report, dns))
    log = None
    if args.log and report.valid:
        fetch = (partial(_local_log_file, Path(args.file).parent) if args.file
                 else partial(doh.fetch_history_file, args.domain))
        log = _check_log(report, range(len(report.entries)), fetch)
        findings.extend(_log_findings(log))
    warnings = [f for f in findings if f.level == "warning"]
    code = 0 if report.valid and not warnings else 1
    if args.json:
        _json({"domain": args.domain, "source": source, "valid": report.valid,
               "entries": [{"index": i, "event": e.event, "selector": e.selector, "algorithm": e.algorithm,
                            "time": e.time, "not_after": e.not_after, "root": e.root, "endorser": e.endorser,
                            "digest": core.b64(e.digest)} for i, e in enumerate(report.entries)],
               "keys": [{"selector": k.selector, "algorithm": k.algorithm, "fingerprint": core.b64(k.key_fingerprint),
                         "root": k.root, "added": k.added, "endorsed_by": k.endorsed_by, "anchor": k.anchor,
                         "not_after": k.not_after, "revoked": k.revoked} for k in report.keys.values()],
               "findings": [asdict(f) for f in findings], "dns": dns,
               "log": None if log is None else _log_json(log, report)})
        return code
    error = report.error
    if error is not None:
        result = f"INVALID{_at(error.index)} ({error.code}): {error.text}"
    else:
        unendorsed = sum(1 for f in findings if f.code == "unendorsed")
        result = f"Valid: {_entries(len(report.entries))}" + (f", {unendorsed} unendorsed" if unendorsed else "")
    rows = [("Result", result)]
    rows += [("Entries" if i == 0 else "", _entry_text(i, e)) for i, e in enumerate(report.entries)]
    rows += [("Keys" if i == 0 else "", _key_text(k)) for i, k in enumerate(report.keys.values())]
    if dns is not None:
        rows += [("DNS" if i == 0 else "", f"{selector}: {'no key record' if txt is None else txt}")
                 for i, (selector, txt) in enumerate(dns.items())]
    elif args.dns:
        rows.append(("DNS", "not compared: the key history is invalid"))
    if log is not None:
        rows += _log_status_rows(log, _now())
    elif args.log:
        rows.append(("Public log", "not checked: the key history is invalid"))
    rows += [("Warning", _finding_text(f)) for f in warnings]
    print(f"{source}: key history of {args.domain}")
    for label, value in rows:
        print(LABEL.format(label, value))
    return code


# history-log

def _history_log_parser() -> _Parser:
    p = _parser("history-log")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--out", required=True)
    p.add_argument("--policy", default=SIGSUM_POLICY)
    p.add_argument("--submitter-key")
    p.add_argument("--json", action="store_true")
    return p


def _history_log(args: argparse.Namespace) -> int:
    if not args.policy:
        raise UsageError("--policy needs a Sigsum policy name")
    path = Path(args.file)
    lines = _read_history_file(path)
    if not lines:
        raise CliError(f"{path}: the key history has no entries")
    try:
        domain = keyhistory.parse_history_entry(lines[0]).domain
    except HistoryError as exc:
        raise CliError(f"{path}: the key history is invalid at entry #0 ({exc.code}): {exc}; nothing was "
                       "prepared") from None
    _check_valid(path, keyhistory.verify_history(lines, domain), "; nothing was prepared")
    out, folder = Path(args.out), path.parent
    out.mkdir(parents=True, exist_ok=True)
    messages, new = [], 0
    for i, line in enumerate(lines):
        message = keyhistory.history_log_message(line)
        target = out / str(i)
        if os.path.lexists(target):
            if not target.is_file() or _read_head(target, len(message) + 1) != message:
                raise CliError(f"{target} already exists with other content; refusing to overwrite it")
        else:
            _write_new(target, message)
            new += 1
        proof = folder / f"{i}.proof"
        messages.append((i, target, message, proof if proof.is_file() else None))
    missing = [i for i, _, _, proof in messages if proof is None]
    policy = _shell(args.policy)
    submit = None
    if missing:
        submit = " ".join(["sigsum-submit --raw-hash -k", _shell(args.submitter_key or "SUBMITTER_KEY"), "-P", policy,
                           "-O", _shell(folder), *(_shell(out / str(i)) for i in missing)])
    first = missing[0] if missing else len(lines) - 1
    check = (f"sigsum-verify --raw-hash -k {_shell(folder / 'submitter.pub')} -P {policy} "
             f"{_shell(folder / f'{first}.proof')} < {_shell(out / str(first))}")
    if args.json:
        _json({"history": str(path), "domain": domain, "entries": len(lines), "policy": args.policy,
               "messages": [{"index": i, "path": str(target), "sha256": message.hex(),
                             "proof": None if proof is None else str(proof)} for i, target, message, proof in messages],
               "missing_proofs": missing, "submit": submit, "verify": check})
        return 0
    have = [i for i, _, _, proof in messages if proof is not None]
    print(f"{path}: {_entries(len(lines))} in the key history of {domain}")
    print(LABEL.format("Messages", f"{out}: SHA-256 of each entry, 32 octets per file ({new} new)"))
    print(LABEL.format("Proofs", ", ".join(
        part for part in (f"present for #{', #'.join(map(str, have))}" if have else "",
                          f"missing for #{', #'.join(map(str, missing))}" if missing else "") if part)))
    print()
    if submit:
        print(f"Log the entries without a proof with Sigsum's tool, which writes N.proof next to {path.name}:")
        print(f"  {submit}")
        if not args.submitter_key:
            print("  SUBMITTER_KEY is the Sigsum submitter's private key (made with sigsum-key), never an SDPP key.")
        print("  Add -a TOKEN_KEY -d DOMAIN if the log asks for rate-limit tokens.")
        print()
    print("Check a proof:")
    print(f"  {check}")
    print()
    print(f"Publish each N.proof next to {path.name}, at {keyhistory.history_proof_url(domain, first)} and so on, and "
          f"the submitter's public key at {keyhistory.history_submitter_url(domain)}. Nothing was sent to a log.")
    return 0


def _witness_ids(option):
    return witness.policy(None if option is None else [i.strip() for i in option.split(",")])


def _witness_rows(result):
    since = result.on_record_since
    summary = f"on record since {_when(since)}" if since is not None else (
        f"key first seen {_when(result.first_seen)}" if result.first_seen is not None else "not corroborated")
    if result.conflict is not None:
        summary = f"newest capture differs from DNS at {_when(result.conflict)}"
    yield "Public record", f"{summary} (minimum {result.min_witnesses}, {result.threshold} seconds)"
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
    if args.action == "save":
        rows = witness_publish.save(domain, selector, line, ids, confirm=args.confirm, pointer=args.pointer)
        if args.json:
            _json(rows)
        else:
            for row in rows:
                print(row["id"], row["status"], row.get("error") or row.get("link"), row.get("job", ""), row["url"])
        return int(any(r["status"] in ("manual", "error", "unconfirmed") for r in rows))
    result = witness.check(domain, selector, line, witness_publish.stored(domain, selector), ids=ids,
                           minimum=args.min_witnesses)
    if args.json:
        _json({"dns": line, "revoked": ph is None, "resolvers": answer.resolvers, **asdict(result)})
    else:
        print("DNS:", line, "(revoked)" if ph is None else "")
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
    "sign": (lambda: _sign_parser("sign"), _sign),
    "sign-folder": (lambda: _sign_parser("sign-folder"), _sign_folder),
    "verify": (_verify_parser, _verify),
    "inspect": (_inspect_parser, _inspect),
    "strip": (_strip_parser, _strip),
    "timestamp": (_timestamp_parser, _timestamp),
    "timestamp-request": (_timestamp_request_parser, _timestamp_request),
    "timestamp-attach": (_timestamp_attach_parser, _timestamp_attach),
    "history-add": (lambda: _history_change_parser("history-add"), _history_add),
    "history-retire": (lambda: _history_change_parser("history-retire"), _history_retire),
    "history-revoke": (lambda: _history_change_parser("history-revoke"), _history_revoke),
    "history-verify": (_history_verify_parser, _history_verify),
    "history-log": (_history_log_parser, _history_log),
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
