"""When the signing domain was registered, from RDAP (draft-lavista-sdpp-00, "Lookalike domains").

A lookalike of a well-known domain is usually registered shortly before it is used. A verifier can show when the
registrable domain of the signer (its public suffix in the ICANN section of the Public Suffix List, plus one label)
was registered, as the domain's registry reports it over RDAP (RFC 9083), found through IANA's RDAP bootstrap
registry (RFC 9224). Under a shared suffix such as github.io the registration belongs to the suffix's operator and
says nothing about the signer, so none is shown. Like the key history, the date is informational: it never changes
a verification result.

public_suffix_list.dat is a copy of https://publicsuffix.org/list/public_suffix_list.dat (MPL-2.0, see its header).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from importlib import resources
import json
import re
from typing import Literal

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
MAX_BOOTSTRAP = 1 << 20
MAX_RESPONSE = 1 << 20
EARLIEST = 473385600  # 1985-01-01T00:00:00Z; the first .com names were registered in March 1985
FUTURE_SLACK = 86400
RECENT_DAYS = 30

RECENT_FINDING = f"registered less than {RECENT_DAYS} days ago; make sure this is the domain you expect"
EARLIER_FINDING = ("the key history was on public record before this registration; it may belong to an earlier "
                   "holder of the domain or have been prepared in advance")

_RFC3339 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?"
                      r"(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))")
_MARKER = re.compile(r"// ===(BEGIN|END) (ICANN|PRIVATE) DOMAINS===")
_UPPER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

Rules = tuple[frozenset[str], frozenset[str], frozenset[str]]


class RdapError(ValueError):
    """An RDAP bootstrap registry or response that cannot be used."""


@dataclass(frozen=True)
class SuffixList:
    """The Public Suffix List with A-label rules, as (normal, wildcard, exception) sets for the ICANN section and
    for both sections: a wildcard rule `*.x` is kept as x and an exception rule `!x` as x."""
    icann: Rules
    all: Rules
    version: str | None


@dataclass(frozen=True)
class Registration:
    """The registration of `domain`'s registrable domain: `found` (registered at `registered`, from the RDAP URL
    `source`), `not-applicable` (the domain is a public suffix or under a shared one) or `unavailable`, with the
    reason for the last two."""
    domain: str
    status: Literal["found", "not-applicable", "unavailable"]
    registrable: str | None = None
    registered: int | None = None
    source: str | None = None
    reason: str | None = None


def _a_label(label: str) -> str:
    return label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")


def _labels(domain: str) -> list[str]:
    return [_a_label(label) for label in domain.translate(_UPPER).removesuffix(".").split(".")]


def parse_suffix_list(data: bytes | str) -> SuffixList:
    """Parse the Public Suffix List: each line is read up to its first whitespace, lines starting with // are
    comments, and the ===BEGIN/END ICANN|PRIVATE DOMAINS=== comments delimit the two sections."""
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    sections: dict[str, tuple[set[str], set[str], set[str]]] = {"ICANN": (set(), set(), set()),
                                                                 "PRIVATE": (set(), set(), set())}
    section, version = None, None
    for line in text.splitlines():
        if line.startswith("//"):
            if marker := _MARKER.fullmatch(line.rstrip()):
                section = marker[2] if marker[1] == "BEGIN" else None
            elif line.startswith("// VERSION: ") and version is None:
                version = line.removeprefix("// VERSION: ").strip()
            continue
        rule = re.match(r"\S*", line)[0]  # type: ignore[index]
        if not rule or section is None:
            continue
        normal, wildcard, exception = sections[section]
        if rule.startswith("!"):
            target, rule = exception, rule[1:]
        elif rule.startswith("*."):
            target, rule = wildcard, rule[2:]
        else:
            target = normal
        target.add(".".join(_labels(rule)))
    icann = tuple(frozenset(rules) for rules in sections["ICANN"])
    both = tuple(frozenset(a | b) for a, b in zip(sections["ICANN"], sections["PRIVATE"]))
    return SuffixList(icann, both, version)  # type: ignore[arg-type]


@cache
def public_suffix_list() -> SuffixList:
    """The bundled copy of the Public Suffix List."""
    return parse_suffix_list(resources.files(__package__).joinpath("public_suffix_list.dat").read_bytes())


def _suffix(labels: list[str], rules: Rules) -> tuple[int, bool]:
    """The number of labels of the public suffix under `rules`, and whether a wildcard rule gave it."""
    normal, wildcard, exception = rules
    n = len(labels)
    for i in range(n):
        if ".".join(labels[i:]) in exception:
            return n - i - 1, False
    for i in range(n):
        if ".".join(labels[i:]) in normal:
            return n - i, False
        if i + 1 < n and ".".join(labels[i + 1:]) in wildcard:
            return n - i, True
    return 1, False


def registrable_domain(domain: str, suffixes: SuffixList | None = None) -> tuple[str | None, str | None]:
    """The registrable domain of `domain` (its ICANN public suffix plus one label) and None, or None and the reason
    there is none: the domain is itself a public suffix, or it is under a shared suffix of the list's private section
    (where the suffix's own name, such as github.io, still has the registration of its ICANN registrable domain)."""
    suffixes = suffixes or public_suffix_list()
    labels = _labels(domain)
    n = len(labels)
    icann, _ = _suffix(labels, suffixes.icann)
    if icann >= n:
        return None, f"{domain} is a public suffix"
    shared, wildcard = _suffix(labels, suffixes.all)
    if shared > icann and (n > shared or wildcard):
        suffix = labels[-shared:] if n > shared else labels[1:]
        return None, f"{domain} is under the shared suffix {'.'.join(suffix)}"
    return ".".join(labels[-icann - 1:]), None


def _json(data: bytes, what: str) -> object:
    def constant(name: str) -> object:
        raise ValueError(f"{name} is not JSON")
    try:
        return json.loads(bytes(data).decode("utf-8"), parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise RdapError(f"The {what} is not JSON") from exc


def rdap_base(bootstrap: bytes, domain: str) -> str:
    """The RDAP base URL for `domain` in IANA's DNS bootstrap registry (RFC 9224): the first HTTPS URL of the service
    with the longest entry that `domain` ends with, with a trailing slash."""
    data = _json(bootstrap, "RDAP bootstrap registry")
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, list):
        raise RdapError("The RDAP bootstrap registry has no services")
    labels = _labels(domain)
    best, base = 0, None
    for service in services:
        if not (isinstance(service, list) and len(service) >= 2 and isinstance(service[0], list)
                and isinstance(service[1], list)):
            continue
        urls = [url for url in service[1] if isinstance(url, str) and url[:8].lower() == "https://"]
        for entry in service[0] if urls else ():
            entry_labels = _labels(entry) if isinstance(entry, str) and entry else []
            if best < len(entry_labels) <= len(labels) and labels[-len(entry_labels):] == entry_labels:
                best, base = len(entry_labels), urls[0]
    if base is None:
        raise RdapError(f"No RDAP service for .{labels[-1]}")
    return base if base.endswith("/") else base + "/"


def _days_from_civil(year: int, month: int, day: int) -> int:
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def parse_rfc3339(value: object) -> int | None:
    """An RFC 3339 date-time as seconds since 1970 (fractions truncated, a leap second counted as :59), or None."""
    match = _RFC3339.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[i]) for i in range(1, 7))
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    if not 1 <= month <= 12 or not 1 <= day <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[
            month - 1] or hour > 23 or minute > 59 or second > 60:
        return None
    offset = 0
    if match[7]:
        offset_hour, offset_minute = int(match[8]), int(match[9])
        if offset_hour > 23 or offset_minute > 59:
            return None
        offset = (offset_hour * 3600 + offset_minute * 60) * (1 if match[7] == "+" else -1)
    return _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + min(second, 59) - offset


def registration_time(response: bytes, domain: str, now: int) -> int:
    """The registration time of `domain` in an RDAP domain object (RFC 9083): its first event with eventAction
    "registration". The object must be for `domain` and the date between 1985 and a day from `now`."""
    data = _json(response, "RDAP response")
    if not isinstance(data, dict) or data.get("objectClassName") != "domain":
        raise RdapError("The RDAP response is not a domain object")
    name = data.get("ldhName")
    if not isinstance(name, str) or name.translate(_UPPER).removesuffix(".") != domain:
        raise RdapError("The RDAP response is for another domain")
    events = data.get("events")
    event = next((e for e in events if isinstance(e, dict) and e.get("eventAction") == "registration"),
                 None) if isinstance(events, list) else None
    if event is None:
        raise RdapError("The RDAP response has no registration date")
    when = parse_rfc3339(event.get("eventDate"))
    if when is None:
        raise RdapError("The RDAP registration date is not an RFC 3339 date-time")
    if not EARLIEST <= when <= now + FUTURE_SLACK:
        raise RdapError("The RDAP registration date is implausible")
    return when


def check_registration(domain: str, fetch: Callable[[str, int], bytes], now: int, *,
                       suffixes: SuffixList | None = None) -> Registration:
    """Look up when `domain`'s registrable domain was registered. `fetch(url, limit)` returns the body of an HTTPS
    GET of at most `limit` octets, or raises; it is called for BOOTSTRAP_URL and then for the RDAP domain URL."""
    registrable, reason = registrable_domain(domain, suffixes)
    if registrable is None:
        return Registration(domain, "not-applicable", reason=reason)
    url = None
    try:
        url = rdap_base(fetch(BOOTSTRAP_URL, MAX_BOOTSTRAP), registrable) + "domain/" + registrable
        when = registration_time(fetch(url, MAX_RESPONSE), registrable, now)
    except Exception as exc:
        return Registration(domain, "unavailable", registrable, source=url, reason=str(exc) or type(exc).__name__)
    return Registration(domain, "found", registrable, when, url)


def age_text(seconds: int) -> str | None:
    """How long ago, in words, for an age in seconds: days up to two years, then whole years; None if negative."""
    if seconds < 0:
        return None
    days = seconds // 86400
    if days == 0:
        return "less than a day ago"
    if days == 1:
        return "1 day ago"
    if days <= 730:
        return f"{days} days ago"
    return f"{days * 4 // 1461} years ago"


def findings(registration: Registration, now: int, logged: int | None = None) -> list[str]:
    """Warnings about a found registration: it is recent, or the key history's first entry was on public record
    (at `logged`) before it."""
    if registration.status != "found" or registration.registered is None:
        return []
    out = []
    if now - registration.registered < RECENT_DAYS * 86400:
        out.append(RECENT_FINDING)
    if logged is not None and logged < registration.registered:
        out.append(EARLIER_FINDING)
    return out
