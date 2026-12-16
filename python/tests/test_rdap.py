"""When the signing domain was registered (sdpp/rdap.py): the Public Suffix List, IANA's RDAP bootstrap registry
(RFC 9224), RDAP domain objects (RFC 9083) and the warnings a verifier shows."""

import calendar
import json

import pytest

from sdpp import rdap
from support import TIME

DAY = 86400
SUFFIXES = rdap.parse_suffix_list("""\
// VERSION: 2026-01-01_00-00-00_UTC
// ===BEGIN ICANN DOMAINS===
com
io
uk
co.uk  this rule ends at the first whitespace
*.ck
!www.ck
рф
// ===END ICANN DOMAINS===
example.org
// ===BEGIN PRIVATE DOMAINS===
github.io
*.cloud.example.com
// ===END PRIVATE DOMAINS===
""")


def utc(*fields: int) -> int:
    return calendar.timegm((*fields, 0, 0, 0)[:6])


@pytest.mark.parametrize("domain, expected", [
    ("example.com", ("example.com", None)),
    ("WWW.Example.COM.", ("example.com", None)),
    ("a.b.example.co.uk", ("example.co.uk", None)),
    ("co.uk", (None, "co.uk is a public suffix")),
    ("x.ck", (None, "x.ck is a public suffix")),
    ("a.x.ck", ("a.x.ck", None)),
    ("www.ck", ("www.ck", None)),
    ("user.github.io", (None, "user.github.io is under the shared suffix github.io")),
    ("github.io", ("github.io", None)),
    ("a.cloud.example.com", (None, "a.cloud.example.com is under the shared suffix cloud.example.com")),
    ("b.a.cloud.example.com", (None, "b.a.cloud.example.com is under the shared suffix a.cloud.example.com")),
    ("cloud.example.com", ("example.com", None)),
    ("пример.рф", ("xn--e1afmkfd.xn--p1ai", None)),
    ("example.org", ("example.org", None)),  # the rule example.org is outside both sections, so it is no rule
    ("localhost", (None, "localhost is a public suffix")),
])
def test_registrable_domain_is_the_icann_suffix_plus_one_label(domain, expected):
    assert rdap.registrable_domain(domain, SUFFIXES) == expected


def test_the_bundled_public_suffix_list():
    suffixes = rdap.public_suffix_list()
    assert suffixes.version and rdap.parse_suffix_list("").version is None
    assert rdap.registrable_domain("verysimpleprovenance.org") == ("verysimpleprovenance.org", None)
    assert rdap.registrable_domain("a.b.example.co.uk") == ("example.co.uk", None)
    assert rdap.registrable_domain("bücher.de") == ("xn--bcher-kva.de", None)
    assert rdap.registrable_domain("jlavista.github.io") == (None, "jlavista.github.io is under the shared suffix "
                                                                  "github.io")
    assert rdap.registrable_domain("city.kawasaki.jp") == ("city.kawasaki.jp", None)
    assert rdap.registrable_domain("org")[0] is None


BOOTSTRAP = json.dumps({"version": "1.0", "services": [
    [["org", "net"], ["https://rdap.example.org/rdap/"]],
    [["uk"], ["http://insecure.example/", "https://rdap.example.uk/uk"]],
    [["co.uk"], ["https://rdap.example.co.uk/"]],
    [["com"], ["http://insecure.example/"]],
    "not a service", [["xn--p1ai"]],
]}).encode()


def test_rdap_base_is_the_https_url_of_the_longest_matching_entry():
    assert rdap.rdap_base(BOOTSTRAP, "example.org") == "https://rdap.example.org/rdap/"
    assert rdap.rdap_base(BOOTSTRAP, "example.uk") == "https://rdap.example.uk/uk/"
    assert rdap.rdap_base(BOOTSTRAP, "example.co.uk") == "https://rdap.example.co.uk/"
    for data, domain, message in [(BOOTSTRAP, "example.com", "No RDAP service for .com"),
                                  (BOOTSTRAP, "xn--e1afmkfd.xn--p1ai", "No RDAP service for .xn--p1ai"),
                                  (b"{\"services\": NaN}", "example.org", "not JSON"),
                                  (b"\xff", "example.org", "not JSON"), (b"[]", "example.org", "has no services")]:
        with pytest.raises(rdap.RdapError, match=message):
            rdap.rdap_base(data, domain)


@pytest.mark.parametrize("value, expected", [
    ("1995-08-14T04:00:00Z", utc(1995, 8, 14, 4)),
    ("1995-08-14t04:00:00.999z", utc(1995, 8, 14, 4)),
    ("1995-08-14T06:30:00+02:30", utc(1995, 8, 14, 4)),
    ("1995-08-13T23:00:00-05:00", utc(1995, 8, 14, 4)),
    ("2016-12-31T23:59:60Z", utc(2016, 12, 31, 23, 59, 59)),
    ("2024-02-29T00:00:00Z", utc(2024, 2, 29)),
    ("2023-02-29T00:00:00Z", None), ("2100-02-29T00:00:00Z", None), ("1995-13-01T00:00:00Z", None),
    ("1995-08-14T24:00:00Z", None), ("1995-08-14T04:00:00+24:00", None), ("1995-08-14T04:00:00", None),
    ("1995-08-14", None), (" 1995-08-14T04:00:00Z", None), (809409600, None), (None, None),
])
def test_rfc3339_dates(value, expected):
    assert rdap.parse_rfc3339(value) == expected


def domain_object(**fields) -> bytes:
    data = {"objectClassName": "domain", "ldhName": "EXAMPLE.org", "events": [
        {"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}]}
    return json.dumps({**data, **fields}).encode()


def test_registration_time_is_the_first_registration_event_of_the_domain():
    assert rdap.registration_time(domain_object(), "example.org", TIME) == utc(1995, 8, 14, 4)
    soon = {"eventAction": "registration", "eventDate": "2026-11-22T17:00:00Z"}  # within a day of TIME
    assert rdap.registration_time(domain_object(events=[soon]), "example.org", TIME) == TIME + 23 * 3600
    for response, message in [
            (domain_object(objectClassName="entity"), "not a domain object"), (b"[]", "not a domain object"),
            (domain_object(ldhName="example.net"), "for another domain"),
            (domain_object(events=[{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}]),
             "no registration date"),
            (domain_object(events={}), "no registration date"),
            (domain_object(events=[{"eventAction": "registration", "eventDate": "14 Aug 1995"}]), "not an RFC 3339"),
            (domain_object(events=[{"eventAction": "registration", "eventDate": "1984-12-31T23:59:59Z"}]),
             "implausible"),
            (domain_object(events=[{"eventAction": "registration", "eventDate": "2026-11-22T18:00:01Z"}]),
             "implausible")]:
        with pytest.raises(rdap.RdapError, match=message):
            rdap.registration_time(response, "example.org", TIME)


def fake(responses: dict):
    calls = []

    def fetch(url: str, limit: int) -> bytes:
        calls.append((url, limit))
        response = responses[url]
        if isinstance(response, Exception):
            raise response
        return response
    return fetch, calls


def test_check_registration_asks_the_registry_through_the_bootstrap_registry():
    url = "https://rdap.example.org/rdap/domain/example.org"
    fetch, calls = fake({rdap.BOOTSTRAP_URL: BOOTSTRAP, url: domain_object()})
    assert rdap.check_registration("www.Example.org", fetch, TIME) == rdap.Registration(
        "www.Example.org", "found", "example.org", utc(1995, 8, 14, 4), url)
    assert calls == [(rdap.BOOTSTRAP_URL, rdap.MAX_BOOTSTRAP), (url, rdap.MAX_RESPONSE)]

    fetch, calls = fake({})
    assert rdap.check_registration("user.github.io", fetch, TIME) == rdap.Registration(
        "user.github.io", "not-applicable", reason="user.github.io is under the shared suffix github.io")
    assert calls == []
    fetch, _ = fake({rdap.BOOTSTRAP_URL: OSError("timed out")})
    assert rdap.check_registration("example.org", fetch, TIME) == rdap.Registration(
        "example.org", "unavailable", "example.org", reason="timed out")
    fetch, _ = fake({rdap.BOOTSTRAP_URL: BOOTSTRAP, url: domain_object(ldhName="example.net")})
    assert rdap.check_registration("example.org", fetch, TIME) == rdap.Registration(
        "example.org", "unavailable", "example.org", source=url, reason="The RDAP response is for another domain")
    fetch, _ = fake({rdap.BOOTSTRAP_URL: BOOTSTRAP})
    assert rdap.check_registration("example.com", fetch, TIME).reason == "No RDAP service for .com"


@pytest.mark.parametrize("seconds, text", [
    (-1, None), (0, "less than a day ago"), (DAY - 1, "less than a day ago"), (DAY, "1 day ago"),
    (2 * DAY, "2 days ago"), (730 * DAY, "730 days ago"), (731 * DAY, "2 years ago"), (3653 * DAY, "10 years ago"),
])
def test_age_text(seconds, text):
    assert rdap.age_text(seconds) == text


def test_findings_warn_of_a_recent_registration_and_of_a_history_logged_before_it():
    def found(registered: int) -> rdap.Registration:
        return rdap.Registration("example.org", "found", "example.org", registered, "https://rdap.example/")
    assert rdap.findings(found(TIME - 30 * DAY), TIME) == []
    assert rdap.findings(found(TIME - 30 * DAY + 1), TIME) == [rdap.RECENT_FINDING]
    assert rdap.findings(found(TIME - 400 * DAY), TIME, logged=TIME - 400 * DAY) == []
    assert rdap.findings(found(TIME - 400 * DAY), TIME, logged=TIME - 401 * DAY) == [rdap.EARLIER_FINDING]
    assert rdap.findings(found(TIME - DAY), TIME, logged=TIME - 2 * DAY) == [rdap.RECENT_FINDING,
                                                                           rdap.EARLIER_FINDING]
    assert rdap.findings(rdap.Registration("example.org", "unavailable", reason="timed out"), TIME) == []
