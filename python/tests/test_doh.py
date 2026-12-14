"""DNS-over-HTTPS answers and the publisher HTTPS channel, with packets and HTTP responses built in memory."""

from unittest.mock import patch

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rrset
import httpx
import pytest

import sdpp
from sdpp import doh
from support import TXT
from wire_fixture import opt_out_packets

OWNER = "key1._sdpp.example.org."
LINE = TXT["key1._sdpp.example.org"]
BODY = (LINE + "\n").encode()
CLIENT = httpx.Client  # the real class: the tests patch httpx.Client


def test_wire_reply_errors_alias_and_chunked_txt():
    query = dns.message.make_query(OWNER, "TXT", id=0, want_dnssec=True)
    response = dns.message.make_response(query)
    response.flags |= dns.flags.AD | dns.flags.RA
    response.answer.extend([
        dns.rrset.from_text(OWNER, 60, "IN", "CNAME", "alias.example.org."),
        dns.rrset.from_text("alias.example.org.", 60, "IN", "TXT", f'"{LINE[:6]}" "{LINE[6:100]}" "{LINE[100:]}"'),
    ])
    expected = sdpp.Answer((LINE,), "secure")
    assert doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire())) == expected
    with pytest.raises(sdpp.DiscoveryError):
        doh.read_response(dns.message.make_query("wrong.example.org.", "TXT", id=0), response.to_wire())
    for code in (dns.edns.EDECode.DNSSEC_BOGUS, dns.edns.EDECode.STALE_ANSWER):
        response.use_edns(options=[dns.edns.EDEOption(code)])
        with pytest.raises(sdpp.DiscoveryError):
            doh.read_response(query, response.to_wire())
    response.use_edns(options=[dns.edns.EDEOption(29, "Result from negative cache")])
    assert doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire())) == expected
    response.flags &= ~dns.flags.AD
    with pytest.raises(sdpp.DiscoveryError, match="alias chain"):
        doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire()))
    response.answer[:] = [dns.rrset.from_text(OWNER, 60, "IN", "TXT", f'"{LINE}"')]
    assert doh.read_txt(query.question[0].name, doh.read_response(query, response.to_wire())) == sdpp.Answer(
        (LINE,), "indeterminate")


def test_confirmed_unsigned_requires_a_zone_cut_not_merely_clear_ad():
    zone = dns.name.from_text("example.org")
    name = dns.name.from_text(OWNER)

    def resolver(proven, zone_cut=True):
        def query(qname, qtype):
            reply = dns.message.make_response(dns.message.make_query(qname, qtype))

            def soa(owner):
                return dns.rrset.from_text(owner, 60, "IN", "SOA", "ns.example. hostmaster.example. 1 1 1 1 1")
            if qtype == "SOA" and qname == name:
                reply.authority.append(soa(zone))
            elif qtype == "DS" and qname == zone:
                reply.authority.append(soa("org."))
                if proven:
                    reply.flags |= dns.flags.AD
            elif qtype == "SOA" and qname == zone and zone_cut:
                reply.answer.append(soa(zone))
            return reply
        return query

    assert doh.unsigned_delegation(name, resolver(True))
    assert not doh.unsigned_delegation(name, resolver(False))
    assert not doh.unsigned_delegation(name, resolver(True, False))


@pytest.mark.parametrize("algorithm", [8, 13])
def test_opt_out_requires_a_valid_proof_and_authenticated_parent_key(algorithm):
    zone, parent = dns.name.from_text("example.org."), dns.name.from_text("org.")
    denial, keys = opt_out_packets(algorithm)
    assert doh.authenticated_opt_out(denial, zone, parent, keys)
    keys.flags &= ~dns.flags.AD
    assert not doh.authenticated_opt_out(denial, zone, parent, keys)
    keys.flags |= dns.flags.AD
    sigset = denial.authority[-1]
    denial.authority[-1] = dns.rrset.from_rdata(sigset.name, 60,
                                                sigset[0].replace(signature=b"\0" * len(sigset[0].signature)))
    assert not doh.authenticated_opt_out(denial, zone, parent, keys)


def serve(routes, seen, path="/.well-known/sdpp/key1.txt"):
    """A MockTransport client: `routes[host]` is (status, headers, body); requests go to pinned addresses."""
    hosts = {"9.9.9.9": "example.org", "9.9.9.10": "www.example.org"}

    def handle(request):
        host = request.headers["host"]
        assert hosts[request.url.host] == host == request.extensions["sni_hostname"]
        assert request.url.path == path and not request.url.query
        assert "cookie" not in request.headers and "authorization" not in request.headers
        seen.append(host)
        status, headers, body = routes[host]
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))
    return CLIENT(transport=httpx.MockTransport(handle))


def fetch(routes, domain="example.org", addresses=None, history=False):
    def resolve(host, *args, **kwargs):
        ip = (addresses or {}).get(host) or {"example.org.": "9.9.9.9", "www.example.org.": "9.9.9.10"}[host]
        return [(2, 1, 6, "", (ip, 443))]
    seen = []
    path = doh.HISTORY_PATH if history else "/.well-known/sdpp/key1.txt"
    with patch.object(doh.socket, "getaddrinfo", side_effect=resolve), \
            patch.object(doh.httpx, "Client", side_effect=lambda **_: serve(routes, seen, path)):
        return (doh.fetch_history(domain) if history else doh.fetch_https_key(domain, "key1")), seen


def test_publisher_line_is_fetched_from_a_pinned_public_address():
    text = {"Content-Type": "text/plain; charset=utf-8"}
    assert fetch({"example.org": (200, text, BODY)}) == (BODY, ["example.org"])
    body = b"x" * 256
    assert fetch({"example.org": (200, text, body)})[0] == body
    for status, headers, body in [(200, {"Content-Type": "text/html"}, BODY), (200, text, b"x" * 257),
                                  (404, text, BODY), (200, {**text, "Content-Encoding": "gzip"}, BODY),
                                  (303, {"Location": "https://www.example.org/.well-known/sdpp/key1.txt"}, b"")]:
        with pytest.raises(sdpp.DiscoveryError):
            fetch({"example.org": (status, headers, body)})
    with pytest.raises(sdpp.DiscoveryError, match="not a public address"):
        fetch({}, addresses={"example.org.": "127.0.0.1"})
    with pytest.raises(sdpp.DiscoveryError, match="not a public address"):
        fetch({}, addresses={"example.org.": "10.1.2.3"})


def test_publisher_follows_at_most_one_allowed_redirect():
    moved = (301, {"Location": "https://www.example.org/.well-known/sdpp/key1.txt"}, b"")
    text = (200, {"Content-Type": "text/plain"}, BODY)
    assert fetch({"example.org": moved, "www.example.org": text}) == (BODY, ["example.org", "www.example.org"])
    back = (302, {"Location": "https://example.org/.well-known/sdpp/key1.txt"}, b"")
    with pytest.raises(sdpp.DiscoveryError, match="more than once"):
        fetch({"example.org": moved, "www.example.org": back})
    elsewhere = (301, {"Location": "https://example.net/.well-known/sdpp/key1.txt"}, b"")
    with pytest.raises(sdpp.DiscoveryError, match="not allowed"):
        fetch({"example.org": elsewhere})
    with pytest.raises(sdpp.DiscoveryError, match="not a public address"):
        fetch({"example.org": moved}, addresses={"www.example.org.": "192.168.1.1"})


def test_key_history_is_fetched_under_the_same_rules():
    text = {"Content-Type": "text/plain"}
    body = b"v=SDPPKH1\n" * 1000
    assert fetch({"example.org": (200, text, body)}, history=True) == (body, ["example.org"])
    moved = (308, {"Location": "https://www.example.org" + doh.HISTORY_PATH}, b"")
    assert fetch({"example.org": moved, "www.example.org": (200, text, body)}, history=True)[0] == body
    for location in ("https://www.example.org/.well-known/sdpp/key1.txt", "https://example.net" + doh.HISTORY_PATH,
                     "https://www.example.org" + doh.HISTORY_PATH + "?x"):
        with pytest.raises(sdpp.DiscoveryError, match="not allowed"):
            fetch({"example.org": (301, {"Location": location}, b"")}, history=True)
    with patch.object(doh, "MAX_HISTORY", 9999):
        with pytest.raises(sdpp.DiscoveryError, match="size or time"):
            fetch({"example.org": (200, text, body)}, history=True)


def test_local_names_and_bad_resolvers_are_refused():
    with pytest.raises(sdpp.DiscoveryError, match="public DNS hostname"):
        doh.fetch_https_key("printer.local", "key1")
    with pytest.raises(ValueError):
        sdpp.lookup_key("example.org", "key1", resolver="nowhere")
    assert set(sdpp.RESOLVERS) >= {"cloudflare", "google"}


def test_alternate_host_rejects_two_label_www_domain():
    assert doh.alternate_host("www.com") is None
    assert doh.alternate_host("www.org") is None
    assert doh.alternate_host("www.example.org") == "example.org"
    assert doh.alternate_host("example.org") == "www.example.org"
    assert not doh.redirect_allowed("www.com", "key1", 301, "https://www.www.com/.well-known/sdpp/key1.txt")
    assert not doh.redirect_allowed("www.com", "key1", 301, "https://com/.well-known/sdpp/key1.txt")

    def resolve(host, *args, **kwargs):
        ip = {"www.com.": "9.9.9.9", "www.www.com.": "9.9.9.10"}[host]
        return [(2, 1, 6, "", (ip, 443))]

    def handle(request):
        if request.headers["host"] == "www.com":
            return httpx.Response(301, headers={"Location": "https://www.www.com/.well-known/sdpp/key1.txt"})
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, stream=httpx.ByteStream(BODY))

    with (patch.object(doh.socket, "getaddrinfo", side_effect=resolve),
          patch.object(doh.httpx, "Client", side_effect=lambda **_: CLIENT(transport=httpx.MockTransport(handle)))):
        with pytest.raises(sdpp.DiscoveryError, match="not allowed"):
            doh.fetch_https_key("www.com", "key1")

    # HTTPS key-file ABNF allows [ [ CR ] LF ], so bare CR without LF must be rejected.
    assert sdpp.core.https_line_matches(LINE.encode("ascii"), LINE)
    assert sdpp.core.https_line_matches(LINE.encode("ascii") + b"\n", LINE)
    assert sdpp.core.https_line_matches(LINE.encode("ascii") + b"\r\n", LINE)
    assert not sdpp.core.https_line_matches(LINE.encode("ascii") + b"\r", LINE)
