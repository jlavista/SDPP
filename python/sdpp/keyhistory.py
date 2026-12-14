"""SDPP key history (draft-lavista-sdpp-00, "Optional Key History"): an append-only record of a domain's key changes.

Each entry adds, retires or revokes one selector's key. It is signed with ML-DSA (the added key proves possession,
`pb`; an active key of the domain endorses the change, `ob`) and linked to the previous entry by SHA-512. Domains
serve the entries at `https://<d>/.well-known/sdpp/history/entries.txt` and record SHA-256 of each entry in a public
transparency log, so monitors can detect unexpected key changes and verifiers can show when a key was added and
which key endorsed it. The history is informational: nothing here changes an SDPP verification result.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import re
import time as _clock
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from .core import (
    ALG_NAME,
    ALGORITHM_INFO,
    MAX_LINE,
    MAX_TIME,
    PRINTABLE_LINE,
    FormatError,
    Record,
    Unsupported,
    b64,
    decode64,
    fingerprint,
    owner,
    private_info,
    unavailable,
)

ENTRY_VERSION = "SDPPKH1"
MAX_ENTRIES = 2048
MAX_HISTORY = 16777216
HISTORY_DIRECTORY = "/.well-known/sdpp/history/"
KI_PREFIX = b"SDPP1-KH\0"
POP, ENDORSE = "pop", "endorse"

_HASH = r"[A-Za-z0-9+/]{86}=="
_B64 = r"[A-Za-z0-9+/]+={0,2}"
_TIME = r"0|[1-9][0-9]{0,11}"
_LDH = r"[a-z0-9-]+"
ENTRY = re.compile(
    rf"v=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=({_LDH}); a=({ALG_NAME}); ph=({_HASH}); t=({_TIME})"
    rf"(?:; na=({_TIME}))?(?:; r=(root))?(?:; prev=({_HASH}))?(?:; es=({_LDH}))?(?:; p=({_B64}))?"
    rf"(?:; pb=({_B64}))?(?:; ob=({_B64}))?")
DNS_KEY_RECORD = re.compile(rf"v=SDPP1; a=({ALG_NAME}); ph=(?:({_HASH})(?:; na=({_TIME}))?)?")

Level = Literal["error", "warning", "note"]


class HistoryError(FormatError):
    """A malformed entry or history, or a broken chain rule: `code` names the rule (`malformed`, `broken-chain`, ...)
    and `index` is the 0-based entry index, or None."""

    def __init__(self, message: str, code: str = "malformed", index: int | None = None):
        super().__init__(message)
        self.code, self.index = code, index


@dataclass(frozen=True)
class HistoryEntry:
    """One parsed entry. `key_fingerprint` is the decoded `ph`; `public_key` (`p`) is present on `add` only."""
    line: str
    unsigned: str
    event: Literal["add", "retire", "revoke"]
    domain: str
    selector: str
    algorithm: str
    key_fingerprint: bytes
    time: int
    not_after: int | None
    root: bool
    prev: bytes | None
    endorser: str | None
    public_key: bytes | None
    endorsement: bytes | None

    @property
    def digest(self) -> bytes:
        """SHA-512 of the exact line: what the next entry's `prev` and a record's `kh` commit to."""
        return hashlib.sha512(self.line.encode("ascii")).digest()


@dataclass
class HistoryKey:
    """A selector's key as the history records it. `added` and `revoked` are entry indexes; `anchor` is the index of
    the unendorsed entry its endorsements trace back to (0 unless continuity broke)."""
    selector: str
    algorithm: str
    key_fingerprint: bytes
    public_key: bytes
    root: bool
    added: int
    endorsed_by: str | None
    anchor: int
    not_after: int | None = None
    revoked: int | None = None


@dataclass(frozen=True)
class HistoryFinding:
    """A chain error, warning or note (`index` is the entry, or None), or a DNS comparison warning (`selector`)."""
    index: int | None
    level: Level
    code: str
    text: str
    selector: str | None = None


@dataclass
class HistoryReport:
    """The result of `verify_history`: the entries accepted before any error, the keys they define (in order of
    addition), and the findings. `valid` is false when any finding is an error."""
    domain: str
    entries: list[HistoryEntry] = field(default_factory=list)
    keys: dict[str, HistoryKey] = field(default_factory=dict)
    findings: list[HistoryFinding] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(f.level == "error" for f in self.findings)

    @property
    def error(self) -> HistoryFinding | None:
        return next((f for f in self.findings if f.level == "error"), None)

    def codes(self) -> list[str]:
        return [f.code for f in self.findings]


# --- Locations ---------------------------------------------------------------------------------------------------

def _check_domain(domain: str) -> None:
    owner(domain, "a")


def history_url(domain: str) -> str:
    """`https://<domain>/.well-known/sdpp/history/entries.txt`."""
    _check_domain(domain)
    return f"https://{domain}{HISTORY_DIRECTORY}entries.txt"


def history_proof_url(domain: str, index: int) -> str:
    """`https://<domain>/.well-known/sdpp/history/<index>.proof`: the transparency-log proof of entry `index`."""
    _check_domain(domain)
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < MAX_ENTRIES:
        raise ValueError(f"Entry index must be an integer from 0 to {MAX_ENTRIES - 1}")
    return f"https://{domain}{HISTORY_DIRECTORY}{index}.proof"


def history_submitter_url(domain: str) -> str:
    """`https://<domain>/.well-known/sdpp/history/submitter.pub`: the log submitter's public key."""
    _check_domain(domain)
    return f"https://{domain}{HISTORY_DIRECTORY}submitter.pub"


# --- Entries -------------------------------------------------------------------------------------------------------

def history_signing_input(role: str, unsigned: str) -> bytes:
    """KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U, for role `pop` (`pb`) or `endorse` (`ob`)."""
    if role not in (POP, ENDORSE):
        raise ValueError("The role is pop or endorse")
    return KI_PREFIX + role.encode("ascii") + b"\0" + unsigned.encode("ascii")


def _verifies(algorithm: str, public: bytes, signature: bytes, message: bytes) -> bool:
    info = ALGORITHM_INFO[algorithm]
    if len(public) != info.public_size or len(signature) != info.signature_size:
        return False
    try:
        key = info.public_class.from_public_bytes(public)
    except UnsupportedAlgorithm as exc:
        raise Unsupported(unavailable(info), algorithm=algorithm) from exc
    except ValueError:
        return False
    try:
        key.verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def parse_history_entry(line: str) -> HistoryEntry:
    """One entry, checked on its own (format, presence rules and the proof of possession `pb`). Raises
    `HistoryError` with code `malformed`."""
    try:
        return _parse_entry(line)
    except HistoryError:
        raise
    except FormatError as exc:
        raise HistoryError(str(exc)) from exc


def _parse_entry(line: str) -> HistoryEntry:
    if not isinstance(line, str) or len(line) > MAX_LINE:
        raise HistoryError("Entry missing or longer than 131072 octets")
    m = ENTRY.fullmatch(line)
    if not m:
        raise HistoryError("Malformed key history entry")
    event, domain, selector, algorithm, ph, t, na, root, prev, es, p, pb, ob = m.groups()
    for name in (selector, es):
        if name is not None:
            owner(domain, name)
    info = ALGORITHM_INFO.get(algorithm)
    if info is None:
        raise HistoryError(f"Unsupported algorithm {algorithm}")
    when, cutoff = int(t), None if na is None else int(na)
    if when > MAX_TIME or (cutoff is not None and cutoff > MAX_TIME):
        raise HistoryError("Time out of range")
    if (es is None) != (ob is None):
        raise HistoryError("es and ob must appear together")
    unsigned = line[:m.start(12) - 5] if pb is not None else line[:m.start(13) - 5] if ob is not None else line
    key_fingerprint = decode64(ph, 64)
    public = None
    if event == "add":
        if p is None or pb is None:
            raise HistoryError("An add entry needs p and pb")
        if es == selector:
            raise HistoryError("A key cannot endorse its own addition")
        public = decode64(p, info.public_size)
        if fingerprint(public) != key_fingerprint:
            raise HistoryError("ph is not the SHA-512 of p")
        if not _verifies(algorithm, public, decode64(pb, info.signature_size), history_signing_input(POP, unsigned)):
            raise HistoryError("The proof of possession (pb) does not verify")
    elif root is not None or p is not None or pb is not None:
        raise HistoryError(f"A {event} entry has no r, p or pb")
    elif (event == "retire") != (cutoff is not None):
        raise HistoryError("A retire entry needs na, and a revoke entry has none")
    return HistoryEntry(line, unsigned, event, domain, selector, algorithm, key_fingerprint, when, cutoff,
                        root is not None, None if prev is None else decode64(prev, 64), es, public,
                        None if ob is None else decode64(ob))


def split_history(data: bytes | str) -> list[str]:
    """The entries of `entries.txt`: printable ASCII lines of at most 131072 octets, each ending in LF, no empty lines,
    at most 2048 entries and 16777216 octets. Empty input has no entries. Raises `HistoryError` (`malformed`)."""
    if isinstance(data, str):
        try:
            data = data.encode("ascii")
        except UnicodeError:
            raise HistoryError("A key history is printable ASCII") from None
    data = bytes(data)
    if not data:
        return []
    if len(data) > MAX_HISTORY:
        raise HistoryError(f"The key history exceeds {MAX_HISTORY} octets")
    if not data.endswith(b"\n"):
        raise HistoryError("Every key history entry must end in LF")
    lines = data[:-1].split(b"\n")
    if len(lines) > MAX_ENTRIES:
        raise HistoryError(f"The key history has more than {MAX_ENTRIES} entries")
    if not all(len(line) <= MAX_LINE and PRINTABLE_LINE.fullmatch(line) for line in lines):
        raise HistoryError("Empty line, line over 131072 octets, or octet outside printable ASCII")
    return [line.decode("ascii") for line in lines]


# --- Verification --------------------------------------------------------------------------------------------------

def verify_history(lines: Iterable[str], domain: str) -> HistoryReport:
    """Check a domain's whole history in order. Checking stops at the first error, whose index and code are reported
    and after which nothing is trusted. Unendorsed changes after the first entry are `unendorsed` warnings."""
    _check_domain(domain)
    lines = list(lines)
    report = HistoryReport(domain)
    if len(lines) > MAX_ENTRIES:
        report.findings.append(HistoryFinding(MAX_ENTRIES, "error", "malformed",
                                              f"The key history has more than {MAX_ENTRIES} entries"))
        return report
    if not lines:
        report.findings.append(HistoryFinding(None, "error", "empty", "The key history has no entries"))
        return report
    previous = None
    for i, line in enumerate(lines):
        try:
            entry = parse_history_entry(line)
            _apply(report, i, entry, previous)
        except HistoryError as exc:
            report.findings.append(HistoryFinding(i, "error", exc.code, str(exc)))
            return report
        report.entries.append(entry)
        previous = entry
    return report


def read_history(data: bytes | str, domain: str) -> HistoryReport:
    """`split_history` and `verify_history` together; a framing error becomes a `malformed` error without index."""
    try:
        lines = split_history(data)
    except HistoryError as exc:
        _check_domain(domain)
        return HistoryReport(domain, findings=[HistoryFinding(None, "error", "malformed", str(exc))])
    return verify_history(lines, domain)


def _apply(report: HistoryReport, i: int, entry: HistoryEntry, previous: HistoryEntry | None) -> None:
    if entry.domain != report.domain:
        raise HistoryError(f"The entry is for {entry.domain}, not {report.domain}", "wrong-domain")
    if previous is None:
        if entry.event != "add" or entry.prev is not None or entry.endorser is not None:
            raise HistoryError("The first entry must add a key, without prev or an endorsement", "bad-genesis")
        report.findings.append(HistoryFinding(i, "note", "genesis",
                                              f"{entry.selector} is the first key, trusted on first use"))
    elif entry.prev != previous.digest:
        raise HistoryError("prev is not the SHA-512 of the previous entry", "broken-chain")
    elif entry.time < previous.time:
        raise HistoryError("t is earlier than the previous entry's t", "time-reversal")
    active = {selector: key for selector, key in report.keys.items() if key.revoked is None}
    if entry.endorser is not None:
        endorser = active.get(entry.endorser)
        if endorser is None:
            raise HistoryError(f"The endorser {entry.endorser} is not an active key", "bad-endorser")
        roots = [selector for selector, key in active.items() if key.root]
        own_change = entry.event != "add" and entry.endorser == entry.selector
        if roots and not endorser.root and not own_change:
            raise HistoryError(f"While a root key is active, only a root key ({', '.join(roots)}) endorses",
                               "needs-root")
        if not _verifies(endorser.algorithm, endorser.public_key, entry.endorsement,
                         history_signing_input(ENDORSE, entry.unsigned)):
            raise HistoryError(f"The endorsement by {entry.endorser} does not verify", "bad-endorsement")
    elif previous is not None:
        report.findings.append(HistoryFinding(i, "warning", "unendorsed",
                                              f"Unendorsed {entry.event} of {entry.selector}: no active key "
                                              "approved it"))
    key = report.keys.get(entry.selector)
    if entry.event == "add":
        if key is not None:
            raise HistoryError(f"The selector {entry.selector} was already added; selectors are never reused",
                               "reused-selector")
        anchor = i if entry.endorser is None else active[entry.endorser].anchor
        report.keys[entry.selector] = HistoryKey(entry.selector, entry.algorithm, entry.key_fingerprint,
                                                 entry.public_key, entry.root, i, entry.endorser, anchor,
                                                 entry.not_after)
        return
    if key is None or key.revoked is not None:
        raise HistoryError(f"{entry.selector} is not an active key", "not-active")
    if (key.algorithm, key.key_fingerprint) != (entry.algorithm, entry.key_fingerprint):
        raise HistoryError(f"a or ph differs from the key added for {entry.selector}", "wrong-key")
    if entry.event == "retire":
        if key.not_after is not None:
            raise HistoryError(f"{entry.selector} already has a retirement cutoff", "already-retired")
        key.not_after = entry.not_after
    else:
        key.revoked = i


def _date(when: int) -> str:
    # Epoch arithmetic: datetime.fromtimestamp fails after the year 3000 on Windows.
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=when)).strftime("%Y-%m-%d")


def _count(n: int) -> str:
    return "1 entry" if n == 1 else f"{n} entries"


def history_key_summary(report: HistoryReport, selector: str, public_key: bytes) -> str:
    """The one-line summary a verifier shows beside, never instead of, the SDPP result for a record signed by
    `selector` with `public_key`."""
    error = report.error
    if error is not None:
        where = "" if error.index is None else f" at entry #{error.index}"
        return f"Key history: INVALID{where} ({error.code})"
    key = report.keys.get(selector)
    if key is None:
        return f"Key history: WARNING, {selector} is not in the key history of {report.domain}"
    if key.key_fingerprint != fingerprint(bytes(public_key)):
        return f"Key history: WARNING, this is not the key the history records for {selector}"
    if key.added == 0:
        how = "first key, trusted on first use"
    elif key.anchor == key.added:
        how = "WARNING: unendorsed change"
    elif key.anchor:
        how = f"endorsed by {key.endorsed_by}, but WARNING: that traces back to the unendorsed entry #{key.anchor}"
    else:
        how = f"endorsed by {key.endorsed_by}"
    parts = [f"Key history: {selector} added {_date(report.entries[key.added].time)}, {how}"]
    if key.root:
        parts.append("WARNING: this is a root key, which must not sign content")
    if key.not_after is not None:
        parts.append(f"retired from {_date(key.not_after)}")
    if key.revoked is not None:
        revoke = report.entries[key.revoked]
        parts.append(f"revoked {_date(revoke.time)}" + (" (WARNING: unendorsed)" if revoke.endorser is None else ""))
    unendorsed = sum(1 for f in report.findings if f.code == "unendorsed")
    parts.append(_count(len(report.entries)) + (f", {unendorsed} unendorsed" if unendorsed else ""))
    return "; ".join(parts)


# --- Monitoring ----------------------------------------------------------------------------------------------------

def compare_history_dns(report: HistoryReport, dns: Mapping[str, str | None]) -> list[HistoryFinding]:
    """Warnings from comparing a valid history with live key records: `dns` maps each selector to its single SDPP key
    record TXT string, or None when there is none. Pass every selector in the history and any seen in signed content;
    active non-root history keys missing from `dns` count as absent. Sorted by selector; empty for an invalid
    history."""
    if not report.valid:
        return []
    found: list[HistoryFinding] = []

    def warn(selector: str, code: str, text: str) -> None:
        found.append(HistoryFinding(None, "warning", code, text, selector))

    implied = {s for s, key in report.keys.items() if key.revoked is None and not key.root}
    for selector in sorted(set(dns) | implied):
        txt, key = dns.get(selector), report.keys.get(selector)
        if txt is None:
            if key is not None and key.revoked is None and not key.root:
                warn(selector, "missing-from-dns", f"{selector} is active in the history but has no key record")
            continue
        m = DNS_KEY_RECORD.fullmatch(txt) if isinstance(txt, str) else None
        ph = cutoff = None
        try:
            if m and m[2]:
                ph = decode64(m[2], 64)
            if m and m[3] is not None:
                cutoff = int(m[3])
                if cutoff > MAX_TIME:
                    m = None
        except FormatError:
            m = None
        if not m:
            warn(selector, "malformed-dns", f"The key record of {selector} is malformed")
            continue
        if key is None:
            if ph is not None:
                warn(selector, "not-in-history", f"DNS publishes a key for {selector}, which the history lacks")
        elif ph is None:
            if key.revoked is None:
                warn(selector, "revocation-not-logged", f"{selector} is revoked in DNS but not in the history")
        elif key.revoked is not None:
            warn(selector, "revoked-key-in-dns", f"{selector} is revoked in the history but still published")
        elif (m[1], ph) != (key.algorithm, key.key_fingerprint):
            warn(selector, "dns-key-changed", f"DNS publishes a different key for {selector} than the history")
        elif key.root:
            warn(selector, "root-key-in-dns", f"The root key {selector} is published in DNS; keep it offline")
        elif cutoff != key.not_after:
            warn(selector, "na-mismatch", f"DNS and the history disagree on the retirement cutoff of {selector}")
    return found


def find_history_forks(lines: Iterable[str]) -> list[list[str]]:
    """Groups of different entries, gathered from anywhere, for the same domain with the same `prev` (or rival first
    entries). An honest publisher never produces one. Groups appear in order of first occurrence, each sorted."""
    groups: dict[tuple[str, bytes | None], set[str]] = {}
    for line in lines:
        entry = parse_history_entry(line)
        groups.setdefault((entry.domain, entry.prev), set()).add(line)
    return [sorted(group) for group in groups.values() if len(group) > 1]


def history_divergence(pinned: Sequence[str], current: Sequence[str]) -> int | None:
    """None when `current` keeps every entry of a previously seen copy `pinned` (it may append); otherwise the first
    index that was rewritten or removed."""
    for i, line in enumerate(pinned):
        if i >= len(current) or current[i] != line:
            return i
    return None


def history_log_message(line: str) -> bytes:
    """The 32 octets recorded in a transparency log for an entry: SHA-256 of the line without its LF."""
    try:
        raw = line.encode("ascii")
    except (AttributeError, UnicodeError):
        raw = b""
    if len(raw) > MAX_LINE or not PRINTABLE_LINE.fullmatch(raw):
        raise ValueError("Expected a key history entry line")
    return hashlib.sha256(raw).digest()


# --- The kh evidence field -----------------------------------------------------------------------------------------

def history_pointer(lines: Sequence[str]) -> str:
    """The `kh` value for records signed now: canonical Base64 SHA-512 of the newest entry."""
    if not lines:
        raise ValueError("An empty key history has no newest entry")
    return b64(hashlib.sha512(lines[-1].encode("ascii")).digest())


def check_history_pointer(report: HistoryReport, record: Record) -> list[HistoryFinding]:
    """Where a record's `kh` pointer places its signing in a valid history of its domain: a `pointer-found` note at
    entry j, with `pointer-before-added` or `pointer-after-revoked` warnings when the signing selector was added
    after j or revoked at or before j; otherwise one `pointer-ambiguous`, `pointer-malformed` or `pointer-not-found`
    warning. Empty when the record has no `kh`, the history is invalid, or the domains differ."""
    values = [value for name, value in record.evidence if name == "kh"]
    if not values or not report.valid or record.domain != report.domain:
        return []
    if len(values) > 1:
        return [HistoryFinding(None, "warning", "pointer-ambiguous",
                               "The record has more than one kh pointer; all are ignored")]
    try:
        digest = decode64(values[0], 64)
    except FormatError:
        return [HistoryFinding(None, "warning", "pointer-malformed", "The kh pointer is not a SHA-512 entry hash")]
    j = next((i for i, entry in enumerate(report.entries) if entry.digest == digest), None)
    if j is None:
        return [HistoryFinding(None, "warning", "pointer-not-found",
                               "The kh pointer matches no entry: the history was rewritten or the pointer altered")]
    found = [HistoryFinding(j, "note", "pointer-found",
                            f"The record claims to have been signed when the history had {_count(j + 1)}")]
    key = report.keys.get(record.selector)
    if key is not None and key.added > j:
        found.append(HistoryFinding(j, "warning", "pointer-before-added",
                                    f"{record.selector} was added after entry #{j}"))
    if key is not None and key.revoked is not None and key.revoked <= j:
        found.append(HistoryFinding(j, "warning", "pointer-after-revoked",
                                    f"{record.selector} was revoked at or before entry #{j}"))
    return found


# --- Publishing ----------------------------------------------------------------------------------------------------

def _time(value: int | None) -> int:
    when = int(_clock.time()) if value is None else value
    if isinstance(when, bool) or not isinstance(when, int) or not 0 <= when <= MAX_TIME:
        raise ValueError("Times are integers from 0 to 253402300799")
    return when


def _existing(lines: Sequence[str], domain: str) -> HistoryReport | None:
    if not lines:
        _check_domain(domain)
        return None
    report = verify_history(lines, domain)
    error = report.error
    if error is not None:
        raise HistoryError(f"The existing key history is invalid at entry #{error.index} ({error.code}): "
                           f"{error.text}", error.code, error.index)
    return report


def _finish(lines: Sequence[str], domain: str, unsigned: str, *, key: Any = None,
            endorser: tuple[str, Any] | None = None) -> str:
    line = unsigned
    if key is not None:
        line += "; pb=" + b64(key.sign(history_signing_input(POP, unsigned)))
    if endorser is not None:
        line += "; ob=" + b64(endorser[1].sign(history_signing_input(ENDORSE, unsigned)))
    report = verify_history([*lines, line], domain)
    error = report.error
    if error is not None:
        raise HistoryError(f"The new entry would break the key history ({error.code}): {error.text}", error.code,
                           error.index)
    return line


def _fields(event: str, domain: str, selector: str, algorithm: str, key_fingerprint: bytes, when: int,
            not_after: int | None, root: bool, lines: Sequence[str], endorser: tuple[str, Any] | None) -> list[str]:
    fields = [f"v={ENTRY_VERSION}", f"e={event}", f"d={domain}", f"s={selector}", f"a={algorithm}",
              f"ph={b64(key_fingerprint)}", f"t={when}"]
    if not_after is not None:
        fields.append(f"na={_time(not_after)}")
    if root:
        fields.append("r=root")
    if lines:
        fields.append(f"prev={history_pointer(lines)}")
    if endorser is not None:
        private_info(endorser[1])
        owner(domain, endorser[0])
        fields.append(f"es={endorser[0]}")
    return fields


def history_add(lines: Sequence[str], domain: str, selector: str, key: Any, *, time: int | None = None,
                endorser: tuple[str, Any] | None = None, root: bool = False, not_after: int | None = None) -> str:
    """The `add` entry (without LF) that appends `key` under `selector` to the valid history `lines` (empty to start
    one). `endorser` is (selector, private key) of an active key; without it, any entry after the first is an
    unendorsed change, which verifiers and monitors flag. Raises `HistoryError` rather than break a chain rule."""
    lines = list(lines)
    _existing(lines, domain)
    owner(domain, selector)
    info = private_info(key)
    public = key.public_key().public_bytes_raw()
    fields = _fields("add", domain, selector, info.name, fingerprint(public), _time(time), not_after, root, lines,
                     endorser)
    fields.append(f"p={b64(public)}")
    return _finish(lines, domain, "; ".join(fields), key=key, endorser=endorser)


def _change(event: str, lines: Sequence[str], domain: str, selector: str, not_after: int | None, time: int | None,
            endorser: tuple[str, Any] | None) -> str:
    lines = list(lines)
    report = _existing(lines, domain)
    key = None if report is None else report.keys.get(selector)
    if key is None or key.revoked is not None:
        raise HistoryError(f"{selector} is not an active key in the history", "not-active", len(lines))
    fields = _fields(event, domain, selector, key.algorithm, key.key_fingerprint, _time(time), not_after, False,
                     lines, endorser)
    return _finish(lines, domain, "; ".join(fields), endorser=endorser)


def history_retire(lines: Sequence[str], domain: str, selector: str, not_after: int, *, time: int | None = None,
                   endorser: tuple[str, Any] | None = None) -> str:
    """The `retire` entry setting the retirement cutoff `not_after` (the key record's `na`) of an active key. The key
    may endorse its own retirement."""
    if not_after is None:
        raise ValueError("A retirement needs the cutoff not_after")
    return _change("retire", lines, domain, selector, not_after, time, endorser)


def history_revoke(lines: Sequence[str], domain: str, selector: str, *, time: int | None = None,
                   endorser: tuple[str, Any] | None = None) -> str:
    """The `revoke` entry for an active key. The key may endorse its own revocation; revoke the DNS key record
    first."""
    return _change("revoke", lines, domain, selector, None, time, endorser)
