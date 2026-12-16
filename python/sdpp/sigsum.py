"""Sigsum proofs for the key history (draft-lavista-sdpp-00, "Transparency logging").

A domain that logs its key history publishes, next to entries.txt, the submitter's public key (`submitter.pub`) and
one proof per entry (`<n>.proof`), as sigsum-submit writes them. This module checks those proofs as sigsum-verify
from sigsum-go v1.0.0 does: the leaf is signed by a key in submitter.pub over the entry's 32-octet log message, the
tree head is signed by a log in the trust policy and cosigned by the policy's quorum of witnesses, and the leaf is
included in that tree. It adds what a verifier shows: since when the entry has been on public record, the earliest
time at which the cosignatures that verified meet the quorum.

Witness cosignatures carry each witness's own clock, so the time is evidence, not proof. Logs and witnesses use
Ed25519, which is not post-quantum: a log proof is public-record evidence, never a substitute for the ML-DSA
signatures of the entries. Nothing here changes an SDPP verification result.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import cache
import base64
import hashlib
from importlib import resources
import re
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_POLICY = "sigsum-generic-2025-1"
MAX_PROOF = 65536
MAX_SUBMITTER = 65536
MAX_POLICY = 65536
MAX_TIME = 253402300799  # 9999-12-31T23:59:59Z: later cosignature times are malformed (sigsum-go accepts them)
MAX_NODE_HASHES = 63
POLICY_NAME = re.compile(r"[a-z0-9][a-z0-9-]+")
LEAF_NAMESPACE = b"sigsum.org/v1/tree-leaf\0"
CHECKPOINT_PREFIX = "sigsum.org/v1/tree/"
SSH_ED25519_PREFIX = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"

Code = Literal["malformed", "unknown-submitter", "leaf-signature", "unknown-log", "log-signature", "quorum",
               "inclusion"]

_DECIMAL = re.compile(r"[0-9]+")
_ATOI = re.compile(r"[+-]?[0-9]+")
_BLOB = re.compile(r"[A-Za-z0-9+/]{68}")
_FIELDS = re.compile(r"[ \t]+")


class SigsumError(ValueError):
    """A proof, submitter.pub or policy that does not parse, or a proof that does not verify. `code` is the first
    check that failed, in sigsum-verify's order: malformed, unknown-submitter, leaf-signature, unknown-log,
    log-signature, quorum, inclusion."""

    def __init__(self, message: str, code: Code = "malformed"):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SubmitterKeys:
    """A parsed submitter.pub: Ed25519 public keys by key hash (SHA-256 of the key), in file order, and the
    sigsum-policy name given with the keys, or None."""
    keys: dict[bytes, bytes]
    policy: str | None


@dataclass(frozen=True)
class Policy:
    """A Sigsum trust policy: log keys by key hash, witnesses by key hash as (name, key), and the quorum: ("witness",
    key hash) or ("group", k, members) for k of the members ("none" is ("group", 0, ()))."""
    logs: dict[bytes, bytes]
    witnesses: dict[bytes, tuple[str, bytes]]
    quorum: tuple


@dataclass(frozen=True)
class Proof:
    """A parsed proof. Version 1 proofs also carried two octets of the leaf checksum, which are not kept.
    `cosignatures` maps each witness key hash to (time, signature), in file order."""
    version: int
    log_key_hash: bytes
    submitter_key_hash: bytes
    leaf_signature: bytes
    size: int
    root_hash: bytes
    signature: bytes
    cosignatures: dict[bytes, tuple[int, bytes]]
    leaf_index: int
    path: tuple[bytes, ...]


@dataclass(frozen=True)
class ProofResult:
    """A proof that verifies. `time` is the earliest cosignature time at which the verified cosignatures meet the
    quorum (None when the quorum needs no witness), and `witnesses` lists each policy witness whose cosignature
    verified as (name, time), by time and then name."""
    time: int | None
    witnesses: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class LogEntry:
    """The log check of one key history entry: `verified` (with the proof's time and witnesses), `missing` (no proof
    could be fetched) or `invalid` (the proof does not verify); `reason` says why for the last two."""
    index: int
    status: Literal["verified", "missing", "invalid"]
    time: int | None = None
    witnesses: tuple[tuple[str, int], ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class LogCheck:
    """The log check of a key history: `checked` with an entry per requested index, or `unavailable` (no
    submitter.pub), `invalid` (submitter.pub does not parse) or `unknown-policy` (its sigsum-policy is not a
    known policy), with the reason."""
    status: Literal["checked", "unavailable", "invalid", "unknown-policy"]
    policy: str | None
    entries: dict[int, LogEntry] = field(default_factory=dict)
    reason: str | None = None


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _text(data: bytes | str, limit: int, what: str) -> str:
    """The input as one character per octet (latin-1), which keeps sigsum-go's byte-level rules exact."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) > limit:
        raise SigsumError(f"The {what} exceeds {limit} octets")
    return raw.decode("latin-1")


def _display(name: str) -> str:
    return name.encode("latin-1").decode("utf-8", "replace")


def _hex(value: str, size: int, what: str) -> bytes:
    if not re.fullmatch(f"[0-9A-Fa-f]{{{2 * size}}}", value):
        raise SigsumError(f"Invalid {what}: expected {2 * size} hex digits")
    return bytes.fromhex(value)


def _decimal(value: str, what: str) -> int:
    """sigsum-go's IntFromDecimal: digits only, no leading zero, at most 2^63 - 1."""
    if not _DECIMAL.fullmatch(value) or (len(value) > 1 and value[0] == "0") or int(value) >= 1 << 63:
        raise SigsumError(f"Invalid {what}: expected a decimal number without leading zeros")
    return int(value)


def _verifies(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except Exception:
        return False


def _scan_lines(text: str) -> list[str]:
    """bufio.ScanLines: lines split at LF, one trailing CR dropped, and a last line without LF kept."""
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def _fields(line: str) -> list[str]:
    return [f for f in _FIELDS.split(line) if f]


# --- submitter.pub ------------------------------------------------------------------------------------------------

def _policy_option(field_: str) -> str | None:
    if not field_.startswith("sigsum-policy="):
        return None
    quoted = field_[len("sigsum-policy="):]
    if len(quoted) < 3 or not quoted.startswith('"') or not quoted[1:].endswith('"'):
        raise SigsumError(f"Invalid sigsum-policy option {_display(field_)!r}: expected a quoted name")
    name = quoted[1:-1]
    if any(c in name for c in "\"'\\ \n"):
        raise SigsumError(f"Invalid sigsum-policy option {_display(field_)!r}: forbidden character in the name")
    return name


def parse_submitter_keys(data: bytes | str) -> SubmitterKeys:
    """Parse submitter.pub as sigsum-go does: OpenSSH public key lines (ssh-ed25519 only), each optionally preceded
    by sigsum-policy="NAME"; lines that start with # and empty lines are skipped. Duplicate keys, no key, or keys
    that disagree on the policy name are errors."""
    keys: dict[bytes, bytes] = {}
    names: list[str | None] = []
    for n, line in enumerate(_scan_lines(_text(data, MAX_SUBMITTER, "submitter key file")), 1):
        if line.startswith("#") or line == "":
            continue
        fields = _fields(line)
        if len(fields) < 2:
            raise SigsumError(f"Line {n} of the submitter key file is not a public key line")
        name = _policy_option(fields[0])
        if name is not None:
            fields = fields[1:]
            if len(fields) < 2:
                raise SigsumError(f"Line {n} of the submitter key file has no key after its sigsum-policy option")
        if fields[0] != "ssh-ed25519":
            raise SigsumError(f"Line {n} of the submitter key file is not an ssh-ed25519 key")
        blob_text = fields[1].replace("\r", "")
        blob = base64.b64decode(blob_text) if _BLOB.fullmatch(blob_text) else b""
        if len(blob) != 51 or not blob.startswith(SSH_ED25519_PREFIX):
            raise SigsumError(f"Line {n} of the submitter key file does not hold an Ed25519 public key")
        key = blob[len(SSH_ED25519_PREFIX):]
        key_hash = _sha256(key)
        if key_hash in keys:
            raise SigsumError(f"Line {n} of the submitter key file repeats a key")
        keys[key_hash] = key
        names.append(name)
    if not keys:
        raise SigsumError("The submitter key file has no public key")
    if any(name != names[0] for name in names):
        raise SigsumError("The keys of the submitter key file give different sigsum-policy names")
    return SubmitterKeys(keys, None if names[0] is None else _display(names[0]))


# --- Trust policies -----------------------------------------------------------------------------------------------

NONE: tuple = ("group", 0, ())


def parse_policy(data: bytes | str) -> Policy:
    """Parse a Sigsum trust policy file as sigsum-go does: `log KEY [URL]`, `witness NAME KEY [URL]`,
    `group NAME any|all|K MEMBER...` and `quorum NAME` lines, fields separated by spaces or tabs, and lines whose first
    field starts with # are comments. `none` is a predefined empty group."""
    names: dict[str, tuple] = {"none": NONE}
    used = {"none": ""}
    logs: dict[bytes, bytes] = {}
    witnesses: dict[bytes, tuple[str, bytes]] = {}
    quorum = None
    for n, line in enumerate(_scan_lines(_text(data, MAX_POLICY, "policy")), 1):
        bad = next((c for c in line if not (c >= "\x80" or c == "\t" or " " <= c < "\x7f")), None)
        if bad is not None:
            raise SigsumError(f"Policy line {n}: invalid control character 0x{ord(bad):02x}")
        fields = _fields(line)
        if not fields or fields[0].startswith("#"):
            continue
        keyword, args = fields[0], fields[1:]
        where = f"Policy line {n}"
        if keyword == "log":
            if not 1 <= len(args) <= 2:
                raise SigsumError(f"{where}: a log line has a key and an optional URL")
            key = _hex(args[0], 32, f"log key on policy line {n}")
            if _sha256(key) in logs:
                raise SigsumError(f"{where}: duplicate log")
            logs[_sha256(key)] = key
        elif keyword == "witness":
            if not 2 <= len(args) <= 3:
                raise SigsumError(f"{where}: a witness line has a name, a key and an optional URL")
            name, key = args[0], _hex(args[1], 32, f"witness key on policy line {n}")
            if name in names:
                raise SigsumError(f"{where}: duplicate name {_display(name)!r}")
            if _sha256(key) in witnesses:
                raise SigsumError(f"{where}: duplicate witness")
            witnesses[_sha256(key)] = (_display(name), key)
            names[name] = ("witness", _sha256(key))
        elif keyword == "group":
            if len(args) < 3:
                raise SigsumError(f"{where}: a group line has a name, a threshold and at least one member")
            name, threshold, members = args[0], args[1], args[2:]
            if threshold == "any":
                k = 1
            elif threshold == "all":
                k = len(members)
            elif _ATOI.fullmatch(threshold):
                k = int(threshold)
            else:
                raise SigsumError(f"{where}: invalid threshold {_display(threshold)!r}")
            if not 1 <= k <= len(members):
                raise SigsumError(f"{where}: threshold out of range")
            if name in names:
                raise SigsumError(f"{where}: duplicate name {_display(name)!r}")
            tree = []
            for member in members:
                if member in used:
                    raise SigsumError(f"{where}: {_display(member)!r} cannot be a member here")
                if member not in names:
                    raise SigsumError(f"{where}: undefined name {_display(member)!r}")
                used[member] = name
                tree.append(names[member])
            names[name] = ("group", k, tuple(tree))
        elif keyword == "quorum":
            if len(args) != 1:
                raise SigsumError(f"{where}: a quorum line names one group or witness")
            if quorum is not None:
                raise SigsumError(f"{where}: the quorum can only be set once")
            if args[0] not in names:
                raise SigsumError(f"{where}: undefined name {_display(args[0])!r}")
            quorum = names[args[0]]
        else:
            raise SigsumError(f"{where}: unknown keyword {_display(keyword)!r}")
    if quorum is None:
        raise SigsumError("The policy defines no quorum")
    return Policy(logs, witnesses, quorum)


@cache
def builtin_policies() -> dict[str, bytes]:
    """The named policies built into sigsum-go v1.0.0, by name: sigsum-generic-2025-1 (the production logs and
    witnesses), sigsum-test-2025-3, sigsum-test1-2025 and sigsum-test2-2025."""
    folder = resources.files(__package__).joinpath("sigsum_policies")
    return {item.name.removesuffix(".builtin-policy"): item.read_bytes()
            for item in sorted(folder.iterdir(), key=lambda item: item.name)
            if item.name.endswith(".builtin-policy")}


def named_policy(name: str, policies: Mapping[str, bytes | str] | None = None) -> Policy | None:
    """The policy called `name` (lowercase letters, digits and hyphens) among `policies` or, by default, the built-in
    policies; None when there is none."""
    text = (builtin_policies() if policies is None else policies).get(name) if POLICY_NAME.fullmatch(name) else None
    return None if text is None else parse_policy(text)


def _satisfied(quorum: tuple, verified: Iterable[bytes]) -> bool:
    if quorum[0] == "witness":
        return quorum[1] in verified
    return sum(1 for member in quorum[2] if _satisfied(member, verified)) >= quorum[1]


def _quorum_time(quorum: tuple, verified: Mapping[bytes, int]) -> int | None:
    if _satisfied(quorum, ()):
        return None
    for when in sorted(set(verified.values())):
        if _satisfied(quorum, {key_hash for key_hash, t in verified.items() if t <= when}):
            return when
    raise SigsumError("Not enough cosignatures", "quorum")


# --- Proofs -------------------------------------------------------------------------------------------------------

class _Lines:
    """sigsum-go's line reader: LF-terminated lines, CR kept; an unterminated last line is an error."""

    def __init__(self, text: str):
        if text and not text.endswith("\n"):
            raise SigsumError("The proof does not end with a line feed")
        self.lines = text.split("\n")[:-1] if text else []
        self.pos = 0

    def line(self) -> str | None:
        if self.pos == len(self.lines):
            return None
        self.pos += 1
        return self.lines[self.pos - 1]

    def value(self, name: str) -> str:
        return _value(name, self.line())

    def empty(self, what: str) -> None:
        if self.line() != "":
            raise SigsumError(f"Expected an empty line {what} in the proof")


def _value(name: str, line: str | None) -> str:
    if line is None:
        raise SigsumError(f"The proof ends where {name}= was expected")
    key, sep, value = line.partition("=")
    if not sep or key != name:
        raise SigsumError(f"Expected {name}= in the proof")
    return value


def _values(name: str, count: int, line: str | None) -> list[str]:
    values = _value(name, line).split(" ")
    if len(values) != count:
        raise SigsumError(f"Expected {count} values for {name}= in the proof")
    return values


def parse_proof(data: bytes | str) -> Proof:
    """Parse a proof as sigsum-go v1.0.0 does (version 2, or version 1 with its short checksum)."""
    lines = _Lines(_text(data, MAX_PROOF, "proof"))
    version = _decimal(lines.value("version"), "version")
    if version not in (1, 2):
        raise SigsumError(f"Unknown proof version {version}")
    log_key_hash = _hex(lines.value("log"), 32, "log key hash")
    leaf = _values("leaf", 3 if version == 1 else 2, lines.line())
    if version == 1:
        _hex(leaf.pop(0), 2, "version 1 short checksum")
    submitter_key_hash = _hex(leaf[0], 32, "submitter key hash")
    leaf_signature = _hex(leaf[1], 64, "leaf signature")
    lines.empty("after the leaf")
    size = _decimal(lines.value("size"), "tree size")
    root_hash = _hex(lines.value("root_hash"), 32, "root hash")
    signature = _hex(lines.value("signature"), 64, "tree head signature")
    cosignatures: dict[bytes, tuple[int, bytes]] = {}
    while True:
        line = lines.line()
        if line is None or line == "":
            break
        witness, when, cosignature = _values("cosignature", 3, line)
        key_hash = _hex(witness, 32, "witness key hash")
        when_ = _decimal(when, "cosignature time")
        if when_ > MAX_TIME:
            raise SigsumError("Cosignature time after the year 9999")
        if key_hash in cosignatures:
            raise SigsumError("Duplicate cosignature key hash")
        cosignatures[key_hash] = (when_, _hex(cosignature, 64, "cosignature"))
    if size == 0:
        raise SigsumError("Invalid tree: empty")
    if size == 1:
        if line is not None:
            raise SigsumError("A proof in a tree of one leaf ends after the cosignatures")
        return Proof(version, log_key_hash, submitter_key_hash, leaf_signature, size, root_hash, signature,
                     cosignatures, 0, ())
    if line is None:
        raise SigsumError("Missing inclusion proof")
    leaf_index = _decimal(lines.value("leaf_index"), "leaf index")
    path: list[bytes] = []
    while (line := lines.line()) is not None:
        if line == "":
            raise SigsumError("Unexpected empty line in the inclusion path")
        node_hash = _hex(_value("node_hash", line), 32, "node hash")
        if len(path) >= MAX_NODE_HASHES:
            raise SigsumError("Too many node hashes")
        path.append(node_hash)
    if not path:
        raise SigsumError("Invalid path, empty")
    return Proof(version, log_key_hash, submitter_key_hash, leaf_signature, size, root_hash, signature,
                 cosignatures, leaf_index, tuple(path))


def _node(left: bytes, right: bytes) -> bytes:
    return _sha256(b"\1" + left + right)


def _verify_inclusion(leaf: bytes, index: int, size: int, root: bytes, path: tuple[bytes, ...]) -> None:
    """RFC 9162, section 2.1.3.2, as sigsum-go's merkle.VerifyInclusion."""
    if index >= size:
        raise SigsumError("The leaf index is outside the tree", "inclusion")
    k = (index ^ (size - 1)).bit_length()
    if len(path) != k + (index >> k).bit_count():
        raise SigsumError("The inclusion path has the wrong length", "inclusion")
    hashes = iter(path)
    fn, sn = index, size - 1
    while sn > 0:
        if fn & 1:
            leaf = _node(next(hashes), leaf)
        elif fn < sn:
            leaf = _node(leaf, next(hashes))
        fn, sn = fn >> 1, sn >> 1
    if leaf != root:
        raise SigsumError("The inclusion proof does not lead to the root hash", "inclusion")


def checkpoint(log_key_hash: bytes, size: int, root_hash: bytes) -> bytes:
    """The signed checkpoint body of a tree head: origin, size and Base64 root hash, each on its own line."""
    return (f"{CHECKPOINT_PREFIX}{log_key_hash.hex()}\n{size}\n{base64.b64encode(root_hash).decode()}\n"
            .encode("ascii"))


def verify_proof(proof: bytes | str | Proof, message: bytes, keys: Mapping[bytes, bytes],
                 policy: Policy) -> ProofResult:
    """Verify `proof` for the 32-octet log `message` (for an entry, `keyhistory.history_log_message`), as
    sigsum-verify --raw-hash does with the submitter `keys` (`SubmitterKeys.keys`) and `policy`. Raises
    `SigsumError` with the first check that fails."""
    if not isinstance(proof, Proof):
        proof = parse_proof(proof)
    if len(message) != 32:
        raise ValueError("A Sigsum log message is 32 octets")
    checksum = _sha256(bytes(message))
    key = keys.get(proof.submitter_key_hash)
    if key is None:
        raise SigsumError("The leaf was signed by a key that is not in submitter.pub", "unknown-submitter")
    if not _verifies(key, LEAF_NAMESPACE + checksum, proof.leaf_signature):
        raise SigsumError("The leaf signature does not verify for this entry", "leaf-signature")
    log = policy.logs.get(proof.log_key_hash)
    if log is None:
        raise SigsumError("The proof is from a log that the policy does not trust", "unknown-log")
    body = checkpoint(proof.log_key_hash, proof.size, proof.root_hash)
    if not _verifies(log, body, proof.signature):
        raise SigsumError("The log's tree head signature does not verify", "log-signature")
    verified: dict[bytes, int] = {}
    for key_hash, (when, cosignature) in proof.cosignatures.items():
        witness = policy.witnesses.get(key_hash)
        if witness is not None and _verifies(witness[1], f"cosignature/v1\ntime {when}\n".encode() + body,
                                             cosignature):
            verified[key_hash] = when
    if not _satisfied(policy.quorum, verified):
        raise SigsumError("Not enough witness cosignatures for the policy's quorum", "quorum")
    leaf = _sha256(b"\0" + checksum + proof.leaf_signature + proof.submitter_key_hash)
    _verify_inclusion(leaf, proof.leaf_index, proof.size, proof.root_hash, proof.path)
    witnesses = sorted(((policy.witnesses[key_hash][0], when) for key_hash, when in verified.items()),
                       key=lambda witness: (witness[1], witness[0]))
    return ProofResult(_quorum_time(policy.quorum, verified), tuple(witnesses))


# --- Checking a key history ---------------------------------------------------------------------------------------

def _reason(exc: Exception) -> str:
    return str(exc) or type(exc).__name__


def check_log(messages: Mapping[int, bytes], fetch: Callable[[str], bytes], *,
              policies: Mapping[str, bytes | str] | None = None) -> LogCheck:
    """Check the proofs of the entries in `messages` (entry index -> log message). `fetch(name)` returns the file
    `name` from the history folder ("submitter.pub", "<n>.proof") or raises. The policy is the sigsum-policy of
    submitter.pub, else sigsum-generic-2025-1, from `policies` or the built-in policies."""
    try:
        submitter = parse_submitter_keys(fetch("submitter.pub"))
    except SigsumError as exc:
        return LogCheck("invalid", None, reason=_reason(exc))
    except Exception as exc:
        return LogCheck("unavailable", None, reason=_reason(exc))
    name = submitter.policy or DEFAULT_POLICY
    try:
        policy = named_policy(name, policies)
    except SigsumError as exc:
        return LogCheck("unknown-policy", name, reason=f"the Sigsum policy {name} is invalid: {exc}")
    if policy is None:
        return LogCheck("unknown-policy", name, reason=f"unknown Sigsum policy {name!r}")
    entries = {}
    for index in sorted(messages):
        try:
            data = fetch(f"{index}.proof")
        except Exception as exc:
            entries[index] = LogEntry(index, "missing", reason=_reason(exc))
            continue
        try:
            result = verify_proof(data, messages[index], submitter.keys, policy)
        except SigsumError as exc:
            entries[index] = LogEntry(index, "invalid", reason=_reason(exc))
        else:
            entries[index] = LogEntry(index, "verified", result.time, result.witnesses)
    return LogCheck("checked", name, entries)
