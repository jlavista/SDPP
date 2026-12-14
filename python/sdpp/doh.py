"""Network discovery: DNS-over-HTTPS TXT lookups with DNSSEC state (RFC 8484) and the publisher's HTTPS key line."""

from __future__ import annotations

import base64
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import httpx

from .core import CANDIDATE, MAX_HTTPS_KEY, Answer, DiscoveryError, FormatError, owner

RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
}
# Extended DNS Error code 29 (Synthesized, in the RFC 8914 registry) only reports that a validated answer came from the
# resolver's cache. Every other extended DNS error, such as stale, forged, filtered or bogus data, still fails closed.
# The number, not dns.edns.EDECode.SYNTHESIZED, which dnspython 2.7 does not define.
INFORMATIONAL_EDE = frozenset({29})
REDIRECT_STATUSES = frozenset({301, 302, 307, 308})
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
HISTORY_PATH = "/.well-known/sdpp/history/entries.txt"
MAX_HISTORY = 16777216


def read_response(query: dns.message.Message, wire: bytes) -> dns.message.Message:
    response = dns.message.from_wire(wire)
    if (not query.is_response(response) or response.question != query.question
            or not response.flags & dns.flags.RA or response.flags & (dns.flags.TC | dns.flags.CD)
            or response.rcode() != dns.rcode.NOERROR):
        raise DiscoveryError(f"Unusable DNS response ({dns.rcode.to_text(response.rcode())})")
    if any(opt.otype == dns.edns.OptionType.EDE and opt.code not in INFORMATIONAL_EDE for opt in response.options):
        raise DiscoveryError("Resolver reported an extended DNS error")
    return response


def read_txt(name: dns.name.Name, response: dns.message.Message) -> Answer:
    seen = set()
    for _ in range(9):
        if name in seen:
            raise DiscoveryError("DNS alias loop")
        seen.add(name)
        items = [rr for rr in response.answer if rr.name == name and rr.rdclass == dns.rdataclass.IN]
        aliases = [item.target for rr in items if rr.rdtype == dns.rdatatype.CNAME for item in rr]
        txt = tuple(b"".join(item.strings).decode("latin-1") for rr in items
                    if rr.rdtype == dns.rdatatype.TXT for item in rr)
        if not aliases:
            return Answer(txt, "secure" if response.flags & dns.flags.AD else "indeterminate")
        if not response.flags & dns.flags.AD:
            raise DiscoveryError("Cannot establish DNSSEC status of the alias chain")
        if len(aliases) != 1 or txt:
            raise DiscoveryError("Ambiguous DNS alias")
        name = aliases[0]
    raise DiscoveryError("DNS alias limit reached")


def soa(section):
    rows = [rr.name for rr in section if rr.rdtype == dns.rdatatype.SOA and rr.rdclass == dns.rdataclass.IN]
    return rows[0] if len(rows) == 1 else None


def authenticated_opt_out(response, zone, parent, key_response):
    if not key_response.flags & dns.flags.AD or zone.parent() != parent:
        return False
    keys = [rr for rr in key_response.answer if rr.name == parent and rr.rdclass == dns.rdataclass.IN
            and rr.rdtype == dns.rdatatype.DNSKEY]
    if len(keys) != 1:
        return False
    for rr in response.authority:
        if (rr.rdtype != dns.rdatatype.NSEC3 or rr.rdclass != dns.rdataclass.IN
                or rr.name.parent() != parent or len(rr) != 1):
            continue
        start = rr.name.labels[0].upper()
        if len(start) != 32 or not all(c in b"0123456789ABCDEFGHIJKLMNOPQRSTUV" for c in start):
            continue
        r = rr[0]
        if r.flags != 1 or r.algorithm != 1 or r.iterations > 50 or len(r.next) != 20:
            continue
        target = dns.dnssec.nsec3_hash(zone, r.salt, r.iterations, r.algorithm).encode()
        end = base64.b32hexencode(r.next)
        covered = start < target < end if start < end else target > start or target < end
        if not covered:
            continue
        for sigset in response.authority:
            if sigset.name != rr.name or sigset.rdclass != rr.rdclass or sigset.covers != rr.rdtype:
                continue
            for sig in sigset:
                if sig.signer != parent or sig.labels != len(rr.name.labels) - 1:
                    continue
                try:
                    dns.dnssec.validate_rrsig(rr, sig, {parent: keys[0]})
                    return True
                except (dns.dnssec.ValidationFailure, dns.exception.UnsupportedAlgorithm):
                    continue
    return False


def unsigned_delegation(name, query):
    enclosing = query(name, "SOA")
    if enclosing.flags & dns.flags.AD or any(rr.rdtype not in (dns.rdatatype.SOA, dns.rdatatype.RRSIG)
                                             for rr in enclosing.answer):
        return False
    zone = soa(enclosing.answer) or soa(enclosing.authority)
    if not zone or not name.is_subdomain(zone):
        return False
    for _ in range(8):
        if zone == dns.name.root:
            break
        denial = query(zone, "DS")
        parent = soa(denial.authority)
        if denial.answer or not parent or parent == zone or not zone.is_subdomain(parent):
            break
        if denial.flags & dns.flags.AD or any(rr.rdtype == dns.rdatatype.NSEC3 for rr in denial.authority):
            cut = query(zone, "SOA")
            if cut.flags & dns.flags.AD or soa(cut.answer) != zone:
                return False
            return bool(denial.flags & dns.flags.AD) or authenticated_opt_out(denial, zone, parent,
                                                                              query(parent, "DNSKEY"))
        zone = parent
    return False


def response_bytes(response, media_type, limit, deadline):
    if (response.status_code != 200
            or response.headers.get("content-type", "").split(";")[0].strip().lower() != media_type
            or response.headers.get("content-encoding", "identity") != "identity"):
        raise DiscoveryError(f"Unexpected response (HTTP {response.status_code}; expected {media_type})")
    body = bytearray()
    for chunk in response.iter_raw():
        if len(body) + len(chunk) > limit or time.monotonic() > deadline:
            raise DiscoveryError("Response exceeds size or time limit")
        body.extend(chunk)
    return bytes(body)


def lookup(name: str, resolver: str = "cloudflare") -> Answer:
    """TXT RRset at `name` from a validating DoH resolver: `secure` (AD set), `insecure` (only for a proven unsigned
    delegation, including authenticated NSEC3 opt-out) or `indeterminate`."""
    if resolver not in RESOLVERS:
        raise ValueError(f"Unknown resolver {resolver!r}; expected one of {', '.join(RESOLVERS)}")
    deadline = time.monotonic() + 10
    try:
        with httpx.Client(http2=True, timeout=5, follow_redirects=False, trust_env=False) as client:
            def query(qname, qtype):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise DiscoveryError("DNS lookup deadline exceeded")
                q = dns.message.make_query(qname, qtype, id=0, want_dnssec=True)
                q.flags |= dns.flags.AD
                encoded = base64.urlsafe_b64encode(q.to_wire()).rstrip(b"=").decode()
                with client.stream("GET", RESOLVERS[resolver], params={"dns": encoded}, timeout=min(remaining, 5),
                                   headers={"Accept": "application/dns-message", "Accept-Encoding": "identity"}) as res:
                    return read_response(q, response_bytes(res, "application/dns-message", 65535, deadline))
            qname = dns.name.from_text(name)
            answer = read_txt(qname, query(qname, "TXT"))
            if (answer.state != "secure" and any(CANDIDATE.match(v) for v in answer.txt)
                    and unsigned_delegation(qname, query)):
                return Answer(answer.txt, "insecure")
            return answer
    except (httpx.HTTPError, dns.exception.DNSException) as exc:
        raise DiscoveryError(f"DoH lookup failed: {exc}") from exc


def lookup_key(domain: str, selector: str, *, resolver: str = "cloudflare") -> Answer:
    """The TXT answer at `<selector>._sdpp.<domain>` with its DNSSEC state."""
    return lookup(owner(domain, selector), resolver)


def https_key_url(domain: str, selector: str) -> str:
    owner(domain, selector)
    return f"https://{domain}/.well-known/sdpp/{selector}.txt"


def alternate_host(domain: str) -> str | None:
    """`<domain>` without its leading `www.` label when at least two labels remain, `None` when `www.` cannot be
    removed or added within DNS limits, otherwise `www.<domain>`."""
    if domain.startswith("www."):
        rest = domain[4:]
        return rest if "." in rest else None
    alt = "www." + domain
    return alt if len(alt) <= 253 else None


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    output: list[str] = []
    while path:
        if path.startswith("../"):
            path = path[3:]
        elif path.startswith("./"):
            path = path[2:]
        elif path.startswith("/./"):
            path = path[2:]
        elif path == "/.":
            path = "/"
        elif path.startswith("/../"):
            path = path[3:]
            if output:
                output.pop()
        elif path == "/..":
            path = "/"
            if output:
                output.pop()
        elif path in (".", ".."):
            path = ""
        else:
            start = 1 if path.startswith("/") else 0
            end = path.find("/", start)
            end = len(path) if end < 0 else end
            output.append(path[:end])
            path = path[end:]
    return "".join(output)


def redirect_allowed(domain: str, selector: str, status: int, location: str | None) -> bool:
    """True only for HTTP 301, 302, 307 or 308 to `https://<alternate>/.well-known/sdpp/<selector>.txt` on the
    default port, without userinfo, query or fragment. A relative `Location` is resolved against the request URL."""
    try:
        owner(domain, selector)
    except FormatError:
        return False
    return _redirect_ok(domain, f"/.well-known/sdpp/{selector}.txt", status, location)


def _redirect_ok(domain: str, path: str, status: int, location: str | None) -> bool:
    """`redirect_allowed` for any absolute `path` on the validated `domain`: the same path on the alternate host."""
    if status not in REDIRECT_STATUSES or not isinstance(location, str) or not location:
        return False
    base = f"https://{domain}{path}"
    alternate = alternate_host(domain)
    if alternate is None:
        return False
    if "?" in location or "#" in location or "\\" in location:
        return False
    if any(not "!" <= c <= "~" for c in location):
        return False
    try:
        target = urlsplit(urljoin(base, location))
        netloc = target.netloc
        port = target.port
    except ValueError:
        return False
    if target.scheme != "https" or "@" in netloc or target.query or target.fragment:
        return False
    host, colon, port_text = netloc.rpartition(":") if ":" in netloc else (netloc, "", "")
    if colon and (port_text != "443" or port != 443):
        return False
    if host.lower() != alternate:
        return False
    return _remove_dot_segments(target.path) == path


def _public_addresses(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host.endswith(LOCAL_SUFFIXES) or host == "home.arpa":
        raise DiscoveryError("The publisher HTTPS line requires a public DNS hostname")
    addresses = [ipaddress.ip_address(a[4][0].split("%")[0])
                 for a in socket.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM)]
    if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in addresses):
        raise DiscoveryError("The publisher HTTPS destination is not a public address")
    return list(dict.fromkeys(addresses))


def _get(client: httpx.Client, host: str, path: str, limit: int,
         deadline: float) -> tuple[int, str | None, bytes | None]:
    """GET `path` from `host`, pinning TCP to its checked public addresses while TLS and Host use `host`."""
    addresses = _public_addresses(host)
    for ip in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DiscoveryError("Publisher HTTPS deadline exceeded")
        literal = f"[{ip}]" if ip.version == 6 else str(ip)
        try:
            with client.stream("GET", f"https://{literal}{path}",
                               extensions={"sni_hostname": host}, timeout=min(remaining, 3),
                               headers={"Host": host, "Accept": "text/plain", "Accept-Encoding": "identity"}) as res:
                if res.status_code in REDIRECT_STATUSES:
                    return res.status_code, res.headers.get("location"), None
                return res.status_code, None, response_bytes(res, "text/plain", limit, deadline)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if ip == addresses[-1]:
                raise
    raise DiscoveryError("Publisher HTTPS could not connect")


def _fetch(domain: str, path: str, limit: int, seconds: float, what: str) -> bytes:
    """GET `https://<domain><path>` under the publisher HTTPS rules, following at most one allowed redirect."""
    deadline = time.monotonic() + seconds
    try:
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            status, location, body = _get(client, domain, path, limit, deadline)
            if body is None:
                alternate = alternate_host(domain)
                if alternate is None or not _redirect_ok(domain, path, status, location):
                    raise DiscoveryError(f"Publisher HTTPS redirect is not allowed (HTTP {status})")
                status, location, body = _get(client, alternate, path, limit, deadline)
                if body is None:
                    raise DiscoveryError("Publisher HTTPS redirected more than once")
            return body
    except (httpx.HTTPError, OSError, UnicodeError) as exc:
        raise DiscoveryError(f"{what} unavailable: {exc}") from exc


def fetch_https_key(domain: str, selector: str) -> bytes:
    """GET `https://<domain>/.well-known/sdpp/<selector>.txt`: HTTPS only, no credentials, query or referrer, at most
    256 octets, HTTP 200 and `text/plain`, at most one redirect allowed by `redirect_allowed`. Returns the body."""
    owner(domain, selector)
    return _fetch(domain, f"/.well-known/sdpp/{selector}.txt", MAX_HTTPS_KEY, 8, "Publisher HTTPS key line")


def fetch_history(domain: str) -> bytes:
    """GET the key history `https://<domain>/.well-known/sdpp/history/entries.txt` under the same rules as
    `fetch_https_key`, with at most 16777216 octets. Returns the body; `DiscoveryError` means unavailable."""
    owner(domain, "a")
    return _fetch(domain, HISTORY_PATH, MAX_HISTORY, 60, "Key history")
