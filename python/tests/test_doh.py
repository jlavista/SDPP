"""DNS-over-HTTPS answers and the publisher HTTPS channel, with packets and HTTP responses built in memory."""

import base64
import json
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
from support import FIXTURES, TXT
from wire_fixture import opt_out_packets

OWNER = "key1._sdpp.example.org."
LINE = TXT["key1._sdpp.example.org"]
BODY = (LINE + "\n").encode()
CLIENT = httpx.Client  # the real class: the tests patch httpx.Client


def test_local_dnssec_chain_and_denials(monkeypatch):
    f = json.loads((FIXTURES / "sdpp-live-dnssec-00.json").read_text())
    now = f["now"]
    replies = f["replies"]

    def handle(request):
        encoded = request.url.params["dns"]
        wire = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        assert wire.endswith(bytes.fromhex("0008 0004 0001 00 00"))
        question = dns.message.from_wire(wire).question[0]
        data = replies[f"{question.name} {dns.rdatatype.to_text(question.rdtype)}"]
        return httpx.Response(200, headers={"Content-Type": "application/dns-message"},
                              stream=httpx.ByteStream(base64.b64decode(data)))

    monkeypatch.setattr(doh.httpx, "Client", lambda **kw: CLIENT(transport=httpx.MockTransport(handle)))
    monkeypatch.setattr("sdpp.live_dnssec.ROOT_DS", {f["root_digest"]})

    def check(offset=0):
        with patch("sdpp.live_dnssec.time.time", return_value=now + offset):
            return doh.lookup(OWNER, local_dnssec=True)

    assert check() == sdpp.Answer(("verified locally",), "secure")
    for offset in (-61, 61):
        with pytest.raises(sdpp.DiscoveryError):
            check(offset)
    replies[f"{OWNER} TXT"] = f["unsigned_txt"]
    for proof in f["denials"].values():
        replies["example.org. DS"] = proof
        assert check() == sdpp.Answer(("verified locally",), "insecure")
    for proof in f["invalid_denials"].values():
        replies["example.org. DS"] = proof
        with pytest.raises(sdpp.DiscoveryError):
            check()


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


def get(routes, call, addresses=None):
    """Run `call()` with `routes[(host, path and query)]` = (status, headers, body) served at pinned public addresses
    (or those in `addresses`); returns its result and the (host, path and query, Accept) of each request."""
    ips = {host: f"9.9.8.{n}" for n, host in enumerate(sorted({host for host, _ in routes}), start=1)}
    ips.update(addresses or {})
    hosts = {ip: host for host, ip in ips.items()}
    seen = []

    def resolve(host, *args, **kwargs):
        return [(2, 1, 6, "", (ips[host.removesuffix(".")], 443))]

    def handle(request):
        host = request.headers["host"]
        assert hosts[request.url.host] == host == request.extensions["sni_hostname"]
        assert "cookie" not in request.headers and "authorization" not in request.headers
        target = request.url.raw_path.decode("ascii")
        seen.append((host, target, request.headers["accept"]))
        status, headers, body = routes[(host, target)]
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    with (patch.object(doh.socket, "getaddrinfo", side_effect=resolve),
          patch.object(doh.httpx, "Client", side_effect=lambda **_: CLIENT(transport=httpx.MockTransport(handle)))):
        return call(), seen


def test_key_history_log_files_are_fetched_beside_entries_txt_in_any_media_type():
    folder = doh.HISTORY_PATH.removesuffix("entries.txt")
    proof = b"version=2\n" * 6553 + b"proof\n"
    assert len(proof) == doh.MAX_HISTORY_FILE
    routes = {("example.org", folder + "12.proof"): (200, {"Content-Type": "application/octet-stream"}, proof)}
    assert get(routes, lambda: doh.fetch_history_file("example.org", "12.proof")) == (
        proof, [("example.org", folder + "12.proof", "*/*")])
    routes = {("example.org", folder + "submitter.pub"): (301, {"Location": "https://www.example.org" + folder
                                                                            + "submitter.pub"}, b""),
              ("www.example.org", folder + "submitter.pub"): (200, {}, b"keys\n")}
    assert get(routes, lambda: doh.fetch_history_file("example.org", "submitter.pub"))[0] == b"keys\n"
    for status, body, message in [(200, proof + b"x", "size or time"),
                                  (404, b"", r"^Unexpected response \(HTTP 404\)$")]:
        with pytest.raises(sdpp.DiscoveryError, match=message):
            get({("example.org", folder + "0.proof"): (status, {}, body)},
                lambda: doh.fetch_history_file("example.org", "0.proof"))
    for name in ("entries.txt", "01.proof", "2048.proof", "-1.proof", "../key1.txt", "0.PROOF", "submitter.pub.txt"):
        with pytest.raises(ValueError, match="Not a key history log file"):
            doh.fetch_history_file("example.org", name)


def test_urls_are_fetched_over_https_from_public_addresses_with_at_most_three_redirects():
    rdap_json = {"Content-Type": "application/rdap+json"}
    body = b'{"objectClassName": "domain"}'
    url = "https://rdap.example.net/domain/example.org"
    routes = {("rdap.example.net", "/domain/example.org"): (200, rdap_json, body)}
    assert get(routes, lambda: doh.fetch_url(url, len(body), accept="application/rdap+json")) == (
        body, [("rdap.example.net", "/domain/example.org", "application/rdap+json")])
    assert get(routes, lambda: doh.fetch_url("https://RDAP.example.net:443/domain/example.org", 99))[1] == [
        ("rdap.example.net", "/domain/example.org", "application/json")]
    with pytest.raises(sdpp.DiscoveryError, match="size or time"):
        get(routes, lambda: doh.fetch_url(url, len(body) - 1))

    hops = {("a.example.net", "/x"): (302, {"Location": "https://b.example.net/y?q=1"}, b""),
            ("b.example.net", "/y?q=1"): (303, {"Location": "/z"}, b""),
            ("b.example.net", "/z"): (307, {"Location": url}, b""), **routes}
    result, seen = get(hops, lambda: doh.fetch_url("https://a.example.net/x", 99))
    assert result == body and [request[:2] for request in seen] == [
        ("a.example.net", "/x"), ("b.example.net", "/y?q=1"), ("b.example.net", "/z"),
        ("rdap.example.net", "/domain/example.org")]
    hops[("rdap.example.net", "/domain/example.org")] = (308, {"Location": "https://a.example.net/x"}, b"")
    with pytest.raises(sdpp.DiscoveryError, match="more than three"):
        get(hops, lambda: doh.fetch_url("https://a.example.net/x", 99))

    for status, headers, message in [(301, {}, "HTTP 301 without a Location"),
                                     (302, {"Location": "http://rdap.example.net/"}, "Not an HTTPS URL"),
                                     (404, rdap_json, r"\(HTTP 404\)"),
                                     (200, {**rdap_json, "Content-Encoding": "gzip"}, r"\(HTTP 200\)")]:
        with pytest.raises(sdpp.DiscoveryError, match=message):
            get({("rdap.example.net", "/domain/example.org"): (status, headers, body)}, lambda: doh.fetch_url(url, 99))
    for bad in ("http://rdap.example.net/", "ftp://rdap.example.net/", "https://user@rdap.example.net/",
                "https://rdap.example.net:8443/", "https://192.0.2.1/", "https://[2001:db8::1]/", "https://localhost/",
                "https://rdap.example.net/#top", "https://rdap.example.net/a b", "/domain/example.org"):
        with pytest.raises(sdpp.DiscoveryError, match="Not an HTTPS URL"):
            doh.fetch_url(bad, 99)
    with pytest.raises(sdpp.DiscoveryError, match="not a public address"):
        get(routes, lambda: doh.fetch_url(url, 99), addresses={"rdap.example.net": "10.0.0.1"})
    with pytest.raises(sdpp.DiscoveryError, match="public DNS hostname"):
        doh.fetch_url("https://printer.local/x", 99)
