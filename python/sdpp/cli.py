import argparse
from dataclasses import asdict
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import core, embed
from .doh import RESOLVERS, lookup, publisher_key


def digest(path: Path) -> bytes:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def bounded_read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds {limit} bytes")
    return data


def _current_records(payload: bytes | None, content_digest: bytes) -> list[bytes] | None:
    """Records whose digest still matches the content; None if the payload is missing or any record is stale."""
    if payload is None:
        return None
    try:
        lines = core.split_sidecar(payload)
        records = [core.parse(line.decode("ascii")) for line in lines]
    except (core.FormatError, core.Unsupported, UnicodeError):
        return None
    return lines if all(r.digest == content_digest for r in records) else None


def sign_folder(folder: Path, key: Ed25519PrivateKey, domain: str, selector: str, embed_files: bool) -> list[Path]:
    """Sign every file in folder (recursively) that lacks a current signature from domain/selector.

    Detached mode writes <file>.sdpp. Embed mode signs PNG, JPEG, PDF, MP4 and MP3 files in place and
    falls back to a sidecar for other types. Unchanged files that are already signed are left alone;
    a file whose bytes changed since signing gets a fresh signature, dropping the stale records.
    Other domains' current records are kept, so several signers can share a folder.
    """
    if not folder.is_dir():
        raise ValueError(f"{folder} is not a folder")
    mine = f"; d={domain}; s={selector}; ".encode("ascii")
    now = int(time.time())
    written = []
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        if path.suffix == ".sdpp" or any(part.startswith(".") for part in path.relative_to(folder).parts):
            continue
        data = path.read_bytes()
        found = None
        if embed_files:
            try:
                found = embed.extract(data)
            except core.FormatError as exc:
                print(f"warning: {path}: {exc}; using a .sdpp sidecar instead", file=sys.stderr)
        if found is not None:
            content_digest = hashlib.sha256(found.content).digest()
            lines = _current_records(found.payload, content_digest) or []
            if any(mine in line for line in lines):
                continue
            payload = b"".join(line + b"\n" for line in lines)
            line = core.sign_line(content_digest, key, domain, selector, now, None, found.binding)
            try:
                signed = embed.detect(data).insert(found.content, payload + line + b"\n")
                check = embed.extract(signed)
            except core.FormatError as exc:
                print(f"warning: {path}: {exc}; using a .sdpp sidecar instead", file=sys.stderr)
            else:
                if check is None or check.content != found.content:
                    raise ValueError(f"{path}: embedded signature did not round-trip")
                path.write_bytes(signed)
                written.append(path)
                continue
        sidecar = Path(str(path) + ".sdpp")
        content_digest = hashlib.sha256(data).digest()
        existing = sidecar.read_bytes() if sidecar.exists() else None
        lines = _current_records(existing, content_digest) or []
        if any(mine in line for line in lines):
            continue
        record = core.sign(content_digest, key, domain, selector, now)
        sidecar.write_bytes(b"".join(line + b"\n" for line in lines) + record)
        written.append(sidecar)
    return written


def run(args: argparse.Namespace) -> int:
    if args.command == "keygen":
        name = core.owner(args.domain, args.selector)
        if args.https_out and (args.https_out.exists() or args.https_out.resolve() == args.key.resolve()):
            raise ValueError("--https-out must be a new file distinct from the private key")
        password = getpass("New key passphrase: ")
        if not password or password != getpass("Confirm key passphrase: "):
            raise ValueError("Passphrases must be nonempty and match")
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(password.encode()))
        with os.fdopen(os.open(args.key, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "wb") as stream:
            stream.write(pem)
        public = core.b64(key.public_key().public_bytes_raw())
        print(f'{name}. IN TXT "{core.KEY_PREFIX}{public}"')
        if args.https_out:
            with args.https_out.open("xb") as stream:
                stream.write((public + "\n").encode("ascii"))
        return 0
    if args.command in ("sign", "sign-folder"):
        if args.passphrase_env:
            secret = os.environ.get(args.passphrase_env)
            if not secret:
                raise ValueError(f"Environment variable {args.passphrase_env} is not set or empty")
        else:
            secret = getpass("Key passphrase: ")
        key = serialization.load_pem_private_key(args.key.read_bytes(), secret.encode())
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Expected an Ed25519 private key")
        if args.command == "sign-folder":
            for path in sign_folder(args.folder, key, args.domain, args.selector, args.embed):
                print(path)
            return 0
        if args.embed:
            data = embed.sign_embedded(args.file.read_bytes(), key, args.domain, args.selector, int(time.time()), args.source)
            target = args.out or args.file.with_name(f"{args.file.stem}-signed{args.file.suffix}")
        else:
            data = core.sign(digest(args.file), key, args.domain, args.selector, int(time.time()), args.source)
            target = args.out or Path(str(args.file) + ".sdpp")
        with target.open("xb") as stream:
            stream.write(data)
        print(target)
        return 0
    if args.command == "strip":
        found = embed.extract(args.file.read_bytes())
        if found is None or found.payload is None:
            raise ValueError("No embedded SDPP signature found")
        with args.out.open("xb") as stream:
            stream.write(found.content)
        print(args.out)
        return 0
    if args.command in ("timestamp-request", "timestamp-attach"):
        from . import timestamps
        lines = core.split_sidecar(bounded_read(args.sidecar, core.MAX_SIDECAR))
        if not 1 <= args.record <= len(lines):
            raise ValueError("--record must identify a line in the supplied sidecar (starting at 1)")
        i = args.record - 1
        record = core.parse(lines[i].decode("ascii"))
        if not core.strict_verify(record.public_key, record.signature, core.message(record.unsigned)):
            raise ValueError("Selected record has an invalid signature")
        if args.command == "timestamp-request":
            data = timestamps.request(record.signature)
        else:
            token = timestamps.response_token(bounded_read(args.response, core.MAX_RECORD),
                                              bounded_read(args.request, core.MAX_RECORD), record.signature)
            check = timestamps.validator(timestamps.load_roots(args.tsa_ca.read_bytes()))
            check(token, record.signature)
            lines[i] += b"; tst=" + core.b64(token).encode("ascii")
            if len(lines[i]) > core.MAX_RECORD:
                raise ValueError("Timestamp would exceed the 32768-byte record limit")
            data = b"\n".join(lines) + b"\n"
        with args.out.open("xb") as stream:
            stream.write(data)
        print(args.out)
        return 0
    path = args.sidecar or Path(str(args.file) + ".sdpp")
    try:
        with path.open("rb") as stream:
            sidecar = stream.read(core.MAX_SIDECAR + 1)
    except FileNotFoundError:
        if args.sidecar is not None:
            raise
        sidecar = None
    validate_timestamp = None
    if args.tsa_ca:
        from . import timestamps
        validate_timestamp = timestamps.validator(timestamps.load_roots(args.tsa_ca.read_bytes()))
    resolve = lambda name: lookup(name, args.resolver)
    binding = "detached"
    if sidecar is not None:
        report = core.verify(digest(args.file), sidecar, resolve, publisher_key, validate_timestamp)
    else:
        try:
            found = embed.extract(args.file.read_bytes())
        except core.FormatError as exc:
            status = "Unable to verify" if isinstance(exc, embed.UnsupportedProfile) else "Invalid"
            found, report = None, core.Report([core.Result(status, str(exc))])
        else:
            report = None
        if found is not None and found.payload is not None:
            binding = found.binding
            report = core.verify(hashlib.sha256(found.content).digest(), found.payload, resolve,
                                 publisher_key, validate_timestamp, binding)
        elif report is None:
            report = core.verify(digest(args.file), None, resolve, publisher_key, validate_timestamp)
    print(json.dumps({"resolver": args.resolver, "binding": binding, **asdict(report)}, indent=2))
    return 0 if all(r.status in ("Verified (DNS + HTTPS)", "Verified (DNSSEC)") for r in report.records) else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="sdpp", description="SDPP detached-file publisher and verifier")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="Create an encrypted private key and print its DNS TXT record")
    gen.add_argument("--https-out", type=Path, help="Also write the public Base64 key file for an unsigned delegation")
    sign = commands.add_parser("sign", help="Sign one reviewed file without network access")
    for cmd in (gen, sign):
        cmd.add_argument("--key", type=Path, required=True)
        cmd.add_argument("--domain", required=True)
        cmd.add_argument("--selector", required=True)
    sign.add_argument("file", type=Path)
    sign.add_argument("--source", help="Optional publisher-declared HTTP(S) URI")
    sign.add_argument("--out", type=Path)
    sign.add_argument("--passphrase-env", metavar="NAME",
                      help="Read the key passphrase from this environment variable instead of prompting (for CI)")
    folder = commands.add_parser("sign-folder", help="Sign every file in a folder that lacks a current signature (for CI)")
    folder.add_argument("folder", type=Path)
    folder.add_argument("--key", type=Path, required=True)
    folder.add_argument("--domain", required=True)
    folder.add_argument("--selector", required=True)
    folder.add_argument("--passphrase-env", metavar="NAME",
                        help="Read the key passphrase from this environment variable instead of prompting")
    folder.add_argument("--embed", action="store_true",
                        help="Sign PNG, JPEG, PDF, MP4 and MP3 files in place; other files get a .sdpp sidecar")
    sign.add_argument("--embed", action="store_true",
                      help="Embed the signature inside a PNG, JPEG, PDF, MP4 or MP3 file instead of writing a .sdpp sidecar")
    strip = commands.add_parser("strip", help="Write the exact signed original (the file without its embedded SDPP block)")
    strip.add_argument("file", type=Path)
    strip.add_argument("--out", type=Path, required=True, help="A new file; never overwrites")
    request = commands.add_parser("timestamp-request", help="Write an offline RFC 3161 request over the signature")
    attach = commands.add_parser("timestamp-attach", help="Validate a TSA response and append its token inside the selected record")
    for cmd in (request, attach):
        cmd.add_argument("sidecar", type=Path)
        cmd.add_argument("--record", type=int, default=1, help="Record number, starting at 1 (default: 1)")
        cmd.add_argument("--out", type=Path, required=True, help="A new file; never overwrites the original")
    attach.add_argument("--request", type=Path, required=True, help="Original binary timestamp request")
    attach.add_argument("--response", type=Path, required=True, help="Binary RFC 3161 TimeStampResp")
    verify = commands.add_parser("verify", help="Verify locally, discovering keys through a validating resolver")
    verify.add_argument("file", type=Path)
    verify.add_argument("--sidecar", type=Path, help="Defaults to <file>.sdpp if it exists")
    verify.add_argument("--resolver", choices=RESOLVERS, default="cloudflare")
    for cmd in (verify, attach):
        cmd.add_argument("--tsa-ca", type=Path, required=cmd is attach, help="PEM bundle of independently trusted TSA roots")
    try:
        return run(parser.parse_args())
    except (OSError, ValueError, TypeError, EOFError) as exc:
        print(f"sdpp: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
