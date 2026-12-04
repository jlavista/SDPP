"""The TSA client of the command-line tool (decision D3): fallback, retries, HTTP 429 / Retry-After, Sectigo pacing."""

from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest

from sdpp import tsa

CLIENT = httpx.Client  # the real class: the tests patch httpx.Client
DIGICERT, SECTIGO = tsa.DEFAULT_TSA_URLS


class Network:
    """A fake `send` with a fake monotonic clock that `sleep` advances; `plan[url]` lists outcomes in order."""

    def __init__(self, plan):
        self.plan = {url: list(outcomes) for url, outcomes in plan.items()}
        self.now = 1000.0
        self.calls: list[tuple[float, str]] = []
        self.sleeps: list[float] = []

    def send(self, url, request):
        self.calls.append((self.now, url))
        outcome = self.plan[url].pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 3))
        self.now += seconds

    def clock(self):
        return self.now

    def client(self, urls=tsa.DEFAULT_TSA_URLS, **options):
        return tsa.Client(urls, send=self.send, sleep=self.sleep, clock=self.clock, **options)


def accept(response):
    if response == b"bad":
        raise tsa.EvidenceError("token did not validate")
    return response.decode()


def test_first_authority_answers():
    net = Network({DIGICERT: [b"ok"]})
    assert net.client().fetch(b"req", accept) == (DIGICERT, "ok")
    assert net.sleeps == []


def test_unreachable_authority_is_skipped_at_once_and_for_the_rest_of_the_run():
    net = Network({DIGICERT: [tsa.TsaError("cannot connect", retry=True, unreachable=True)],
                   SECTIGO: [b"one", b"two"]})
    client = net.client()
    assert client.fetch(b"req", accept) == (SECTIGO, "one")
    assert net.sleeps == []
    net.now += 3
    assert client.fetch(b"req", accept) == (SECTIGO, "two")
    assert [url for _, url in net.calls] == [DIGICERT, SECTIGO, SECTIGO]
    assert net.sleeps == [12.0] and net.calls[2][0] - net.calls[1][0] == 15.0


def test_transient_failures_are_retried_with_backoff_then_the_next_authority():
    busy = tsa.TsaError("TSA returned HTTP 503", retry=True)
    net = Network({DIGICERT: [busy, busy, b"ok"]})
    assert net.client().fetch(b"req", accept) == (DIGICERT, "ok")
    assert net.sleeps == [2.0, 4.0]

    net = Network({DIGICERT: [busy, busy, busy], SECTIGO: [b"ok"]})
    assert net.client().fetch(b"req", accept) == (SECTIGO, "ok")
    assert net.sleeps == [2.0, 4.0]


def test_retry_after_is_honored_and_long_waits_give_up():
    net = Network({DIGICERT: [tsa.TsaError("TSA returned HTTP 429", retry=True, retry_after=7.0), b"ok"]})
    assert net.client().fetch(b"req", accept) == (DIGICERT, "ok")
    assert net.sleeps == [7.0]

    net = Network({DIGICERT: [tsa.TsaError("TSA returned HTTP 429", retry=True, retry_after=600.0)],
                   SECTIGO: [b"ok"]})
    assert net.client().fetch(b"req", accept) == (SECTIGO, "ok")
    assert net.sleeps == []


def test_sectigo_requests_are_at_least_fifteen_seconds_apart_even_when_retrying():
    net = Network({SECTIGO: [tsa.TsaError("TSA returned HTTP 500", retry=True), b"ok"]})
    assert net.client([SECTIGO]).fetch(b"req", accept) == (SECTIGO, "ok")
    assert net.sleeps == [2.0, 13.0]
    assert net.calls[1][0] - net.calls[0][0] == 15.0


def test_permanent_failures_and_rejected_responses_move_on_and_are_all_reported():
    net = Network({DIGICERT: [tsa.TsaError("TSA returned HTTP 400")], SECTIGO: [b"bad"]})
    with pytest.raises(tsa.TsaError) as failure:
        net.client().fetch(b"req", accept)
    message = str(failure.value)
    assert "no timestamp authority answered" in message and "HTTP 400" in message and "did not validate" in message
    assert net.sleeps == [] and len(net.calls) == 2
    with pytest.raises(ValueError):
        tsa.Client([])
    with pytest.raises(ValueError):
        tsa.Client(["ftp://timestamp.example"])


def test_retry_after_header_values():
    assert tsa.retry_after("120") == 120.0
    soon = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=90), usegmt=True)
    assert 80 <= tsa.retry_after(soon) <= 90
    assert tsa.retry_after(format_datetime(datetime(2000, 1, 1, tzinfo=timezone.utc), usegmt=True)) == 0.0
    for value in (None, "", "soon", "-5"):
        assert tsa.retry_after(value) is None


def post(handler, **options):
    seen = []

    def handle(request):
        seen.append(request)
        return handler(request)
    with patch.object(tsa.httpx, "Client", side_effect=lambda **kw: CLIENT(transport=httpx.MockTransport(handle),
                                                                             **kw)):
        return tsa.post("https://tsa.example/tsr", b"query", **options), seen


def test_post_sends_one_query_and_classifies_failures():
    body, seen = post(lambda r: httpx.Response(200, content=b"reply"))
    assert body == b"reply" and len(seen) == 1
    assert (seen[0].method, seen[0].content) == ("POST", b"query")
    assert seen[0].headers["content-type"] == "application/timestamp-query"
    assert seen[0].headers["accept"] == "application/timestamp-reply"

    def failure(handler):
        with pytest.raises(tsa.TsaError) as caught:
            post(handler)
        return caught.value
    limited = failure(lambda r: httpx.Response(429, headers={"Retry-After": "5"}))
    assert (limited.retry, limited.retry_after, limited.unreachable) == (True, 5.0, False)
    assert failure(lambda r: httpx.Response(503)).retry
    assert not failure(lambda r: httpx.Response(400)).retry
    moved = failure(lambda r: httpx.Response(302, headers={"Location": "https://elsewhere.example/"}))
    assert "302" in str(moved) and not moved.retry
    assert "exceeds" in str(failure(lambda r: httpx.Response(200, content=b"x" * (tsa.MAX_LINE + 1))))

    def refuse(request):
        raise httpx.ConnectError("refused", request=request)

    def stall(request):
        raise httpx.ReadTimeout("slow", request=request)
    assert failure(refuse).unreachable
    slow = failure(stall)
    assert slow.retry and not slow.unreachable
