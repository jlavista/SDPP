"""Dated key record observations. No document-provided destinations or publisher requests."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
from threading import Lock
import time
from urllib.parse import urlencode

import httpx

from . import core, doh

VERSION = "2026-12-25"
THRESHOLD = 30 * 86400  # a younger oldest match is `recent`: a warning, never another status
IDS = ("ia", "arquivo", "perma")
MAX_CAPTURES = 8
MAX_INDEX_BYTES = 65536
MAX_GZIP_BYTES = 8192
INDEX = {"ia": "https://web.archive.org/cdx/search/cdx", "arquivo": "https://arquivo.pt/wayback/cdx"}
REPLAY = {"ia": "https://web.archive.org/web/", "arquivo": "https://arquivo.pt/noFrame/replay/"}


@dataclass(frozen=True)
class Target:
    domain: str
    selector: str
    dns: str
    ph: str

    @property
    def url(self):
        return doh.https_key_url(self.domain, self.selector, self.ph)


@dataclass(frozen=True)
class Observation:
    at: int
    match: bool
    url: str


@dataclass(frozen=True)
class Witness:
    id: str
    observations: tuple[Observation, ...] = ()
    links: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class Assessment:
    witnesses: tuple[Witness, ...]
    threshold: int
    min_witnesses: int
    first_seen: int | None = None
    on_record_since: int | None = None
    recent: bool = False
    conflict: int | None = None


def policy(ids, minimum=1, threshold=THRESHOLD):
    if (isinstance(minimum, bool) or not isinstance(minimum, int) or minimum not in (1, 2)
            or isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 0):
        raise ValueError("Expected a minimum of 1 or 2 witnesses and a non-negative age in seconds")
    selected = IDS if ids is None else tuple(ids)
    if any(i not in IDS for i in selected) or len(set(selected)) != len(selected):
        raise ValueError("Invalid or duplicate witness; expected ia, arquivo or perma")
    return selected


def assess(witnesses: tuple[Witness, ...], now: int, minimum=1, threshold=THRESHOLD) -> Assessment:
    rows = [(w.id, o) for w in witnesses if w.id in INDEX for o in w.observations if 0 <= o.at <= now]
    boundary = max((o.at for _, o in rows if not o.match), default=-1)
    run = [(i, o.at) for i, o in rows if o.at > boundary]
    first = min((at for _, at in run), default=None)
    since = first if len({i for i, _ in run}) >= minimum else None
    return Assessment(witnesses, threshold, minimum, first, since, since is not None and since > now - threshold,
                      boundary if boundary >= 0 and not run else None)


def observation(target: Target, original: str, status: int, at: int, body: bytes, replay: str, now: int):
    if original != target.url or status != 200 or at < 0 or at > now:
        return None
    try:
        item = core.inspect_key_file(body)
    except core.FormatError:
        return None
    # At the exact URL a well-formed mismatch is a conflict, not a new lookup target.
    try:
        item.check(target.domain, target.selector, target.ph, filename=core.key_file_stem(target.ph) + ".json",
                   dns_txt=target.dns)
    except core.FormatError:
        return Observation(at, False, replay)
    return Observation(at, True, replay)


def _index(identifier: str, url: str, data: bytes, now: int):
    if identifier == "ia":
        rows = json.loads(data)
        if not isinstance(rows, list) or (rows and rows[0] != ["timestamp", "original", "statuscode", "digest"]):
            raise ValueError("Unexpected CDX header")
        truncated = len(rows) > MAX_CAPTURES + 1  # Header plus one extra result detects a partial history.
        entries = ((r[0], r[1], r[2]) for r in rows[1:] if isinstance(r, list) and len(r) == 4)
    else:
        rows = [json.loads(line) for line in data.splitlines() if line.strip()]
        truncated = len(rows) > MAX_CAPTURES
        entries = ((r.get("timestamp"), r.get("url"), r.get("status")) for r in rows if isinstance(r, dict))
    dates = {}
    for stamp, original, status in entries:
        if original != url or status not in ("200", 200) or not isinstance(stamp, str):
            continue
        try:
            core.check_witness_pointer(f"{identifier}:{stamp}")
        except core.FormatError:
            continue
        at = int(datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp())
        if 0 <= at <= now:
            dates[at] = stamp
    return sorted(dates.items(), reverse=True)[:MAX_CAPTURES], truncated


_lock = Lock()
_cache: dict[tuple[str, Target], tuple[float, tuple, str]] = {}
_backoff: dict[str, float] = {}


def _get(identifier, url, limit, deadline, at=None):
    with _lock:
        if _backoff.get(identifier, 0) > time.monotonic():
            raise core.DiscoveryError("Witness is rate limited")
    left = deadline - time.monotonic()
    if left <= 0:
        raise core.DiscoveryError("Witness lookup timed out")
    with httpx.stream("GET", url, headers={"Accept-Encoding": "identity"}, timeout=min(4, left),
                      follow_redirects=False, trust_env=True) as response:
        if response.status_code == 429:
            delay = response.headers.get("retry-after", "")
            try:
                seconds = int(delay) if delay.isdecimal() and len(delay) <= 9 else parsedate_to_datetime(delay).timestamp() - time.time()
            except (ValueError, TypeError, OverflowError, OSError):
                seconds = 300
            with _lock:
                _backoff[identifier] = time.monotonic() + max(60, seconds)
        date = response.headers.get("memento-datetime")
        if date and at is not None:
            parsed = parsedate_to_datetime(date)
            if parsed.tzinfo is None or parsed.timestamp() != at:
                raise core.DiscoveryError("Replay date differs from the index")
        if at is None:
            return doh.response_bytes(response, None, limit, deadline)
        return doh.response_bytes(response, "application/json", min(limit, core.MAX_HTTPS_KEY), deadline,
                                  gzip_limit=MAX_GZIP_BYTES)


def _read(identifier, target, now, get):
    url = target.url
    cache_key = (identifier, target)
    if get is _get:
        with _lock:
            hit = _cache.get(cache_key)
            if hit and hit[0] > time.monotonic():
                return hit[1], (hit[2] + " (cached)").strip()
    params = ({"fl": "timestamp,original,statuscode,digest", "filter": "statuscode:200", "limit": -(MAX_CAPTURES + 1)}
              if identifier == "ia" else {"fields": "timestamp,url,status,digest", "filter": "=status:200",
                                           "sort": "reverse", "limit": MAX_CAPTURES + 1})
    index = INDEX[identifier] + "?" + urlencode({"url": url, "output": "json", **params})
    deadline = time.monotonic() + 8
    captures = []
    note = ""
    try:
        data = get(identifier, index, MAX_INDEX_BYTES, deadline)
        if len(data) > MAX_INDEX_BYTES:
            raise core.DiscoveryError("Oversized witness index")
        dates, truncated = _index(identifier, url, data, now)
        if truncated:
            note = "History truncated."
        for at, stamp in dates:
            replay = f"{REPLAY[identifier]}{stamp}id_/{url}"
            body = get(identifier, replay, core.MAX_HTTPS_KEY, deadline, at)
            row = observation(target, url, 200, at, body, replay, now)
            if row is not None:
                captures.append(row)
    except (httpx.HTTPError, OSError, core.DiscoveryError, ValueError, OverflowError, RecursionError) as exc:
        note = f"{note} Capture unavailable: {exc if isinstance(exc, core.DiscoveryError) else type(exc).__name__}".strip()
    result = tuple(captures)
    if get is _get:
        with _lock:
            if len(_cache) >= 256:
                _cache.pop(next(iter(_cache)))
            _cache[cache_key] = (time.monotonic() + (300 if note else 86400), result, note)
    return result, note


def check(domain, selector, key, pointers=(), *, ph=None, ids=None, minimum=1, threshold=THRESHOLD, now=None, get=None):
    domain = core.input_domain(domain)
    core.owner(domain, selector)
    target = Target(domain, selector, key, core.publication_ph(key, ph))
    selected = policy(ids, minimum, threshold)
    now = int(time.time()) if now is None else now

    def consult(identifier):
        if identifier == "perma":
            links = tuple("https://perma.cc/" + core.check_witness_pointer(p)[6:]
                          for p in pointers if p.startswith("perma:"))
            return Witness(identifier, links=links, note="Link only; no anonymous raw replay")
        rows, note = _read(identifier, target, now, get or _get)
        return Witness(identifier, rows, note=note or ("" if rows else "No usable capture"))

    with ThreadPoolExecutor(max_workers=2) as workers:
        return assess(tuple(workers.map(consult, selected)), now, minimum, threshold)
