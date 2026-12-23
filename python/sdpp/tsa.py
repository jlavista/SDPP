"""RFC 3161 transport: one TimeStampReq POST (`post`) and the tool client (`Client`) with the default authorities,
fallback, retries, HTTP 429 / `Retry-After` and pacing of decision D3. Only the request is sent."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from email.utils import parsedate_to_datetime
import time
from typing import TypeVar
from urllib.parse import urlsplit

import httpx

from .core import MAX_LINE, EvidenceError

DEFAULT_TSA_URLS: tuple[str, ...] = ("http://timestamp.digicert.com", "https://timestamp.sectigo.com")
ARCHIVE_TSA_URL = "http://time.certum.pl"  # Includes signed RFC 3161 accuracy.
CONNECT_TIMEOUT = 5.0
TIMEOUT = 30.0
ATTEMPTS = 3
BACKOFF = 2.0
MAX_WAIT = 120.0
# Minimum seconds between two requests to the same host (Sectigo asks scripts to wait at least 15 s).
PACING = {"timestamp.sectigo.com": 15.0}

T = TypeVar("T")


class TsaError(EvidenceError):
    """A failed exchange with a time-stamping authority. `retry`: trying the same authority again may help;
    `retry_after`: the seconds it asked to wait (HTTP 429/503); `unreachable`: no connection could be made."""

    def __init__(self, message: str, *, retry: bool = False, retry_after: float | None = None,
                 unreachable: bool = False):
        super().__init__(message)
        self.retry, self.retry_after, self.unreachable = retry, retry_after, unreachable


def retry_after(value: str | None) -> float | None:
    """Seconds from a `Retry-After` header (delta-seconds or HTTP-date), or None."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if moment is None or moment.tzinfo is None:
        return None
    return max(0.0, moment.timestamp() - time.time())


def check_url(url: str) -> str:
    if not isinstance(url, str) or not url.startswith(("https://", "http://")) or not urlsplit(url).hostname:
        raise ValueError("Expected an HTTP(S) TSA URL")
    return url


def post(url: str, request: bytes, *, connect_timeout: float = CONNECT_TIMEOUT, timeout: float = TIMEOUT) -> bytes:
    """POST one DER TimeStampReq (`application/timestamp-query`, no redirects) and return the TimeStampResp bytes
    (HTTP 200, at most 131072 octets)."""
    check_url(url)
    try:
        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(timeout, connect=connect_timeout)) as client:
            with client.stream("POST", url, content=bytes(request),
                               headers={"Content-Type": "application/timestamp-query",
                                        "Accept": "application/timestamp-reply"}) as res:
                if res.status_code != 200:
                    transient = res.status_code == 429 or res.status_code >= 500
                    raise TsaError(f"TSA returned HTTP {res.status_code}", retry=transient,
                                   retry_after=retry_after(res.headers.get("retry-after")) if transient else None)
                body = bytearray()
                for chunk in res.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_LINE:
                        raise TsaError(f"TSA response exceeds {MAX_LINE} octets")
                return bytes(body)
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise TsaError(f"cannot connect: {exc or type(exc).__name__}", retry=True, unreachable=True) from exc
    except httpx.HTTPError as exc:
        raise TsaError(f"request failed: {exc or type(exc).__name__}", retry=True) from exc


class Client:
    """Sends a request to each authority in order until one response is accepted: one request at a time, up to
    `attempts` tries per authority with exponential backoff, HTTP 429 / `Retry-After` honored, at least 15 s between
    two Sectigo requests. An authority that cannot be reached at all (DNS or connection failure, about 5 s connect
    timeout) is not retried: the next one is tried at once, and it is skipped for the rest of the run."""

    def __init__(self, urls: Sequence[str] = DEFAULT_TSA_URLS, *, attempts: int = ATTEMPTS,
                 send: Callable[[str, bytes], bytes] = post, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, log: Callable[[str], None] | None = None):
        if not urls:
            raise ValueError("No TSA URL")
        self.urls = tuple(check_url(u) for u in urls)
        self.attempts = attempts
        self.send, self.sleep, self.clock, self.log = send, sleep, clock, log
        self.last: dict[str, float] = {}
        self.unreachable: set[str] = set()

    def _pace(self, host: str) -> None:
        interval = PACING.get(host)
        if interval is None:
            return
        last = self.last.get(host)
        if last is not None:
            wait = last + interval - self.clock()
            if wait > 0:
                if self.log:
                    self.log(f"waiting {wait:.0f} s before the next request to {host}")
                self.sleep(wait)
        self.last[host] = self.clock()

    def _exchange(self, url: str, request: bytes) -> bytes:
        host = urlsplit(url).hostname or ""
        for attempt in range(1, self.attempts + 1):
            self._pace(host)
            try:
                return self.send(url, request)
            except TsaError as exc:
                if exc.unreachable:
                    self.unreachable.add(url)
                    raise
                if not exc.retry or attempt == self.attempts:
                    raise
                wait = exc.retry_after if exc.retry_after is not None else BACKOFF * 2 ** (attempt - 1)
                if wait > MAX_WAIT:
                    raise TsaError(f"{exc}; asked to wait {wait:.0f} s") from exc
                if self.log:
                    self.log(f"{url}: {exc}; retrying in {wait:.0f} s")
                self.sleep(wait)
        raise TsaError("no attempt made")  # pragma: no cover - attempts >= 1

    def fetch(self, request: bytes, accept: Callable[[bytes], T], *, joint: bool = False,
              only: str | None = None) -> tuple[str, T]:
        """(url, accept(response)) for the first authority whose response `accept` takes. `accept` validates the
        response (and raises `EvidenceError` or `ValueError` to reject it). Raises `TsaError` listing every failure."""
        failures = []
        urls = (ARCHIVE_TSA_URL,) if joint and self.urls == DEFAULT_TSA_URLS else self.urls
        for url in ((only,) if only is not None else urls):
            if url in self.unreachable:
                failures.append(f"{url}: unreachable earlier in this run")
                continue
            try:
                response = self._exchange(url, request)
                return url, accept(response)
            except (EvidenceError, ValueError) as exc:
                failures.append(f"{url}: {exc}")
        raise TsaError("no timestamp authority answered (" + "; ".join(failures) + ")")
