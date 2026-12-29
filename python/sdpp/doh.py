"""Network discovery: DNS-over-HTTPS TXT lookups with DNSSEC state (RFC 8484) and the publisher's HTTPS key line."""

from __future__ import annotations

import base64
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit
import zlib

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
from concurrent.futures import ThreadPoolExecutor

from .core import (CANDIDATE, MAX_HTTPS_KEY, Answer, DiscoveryError, FormatError, input_domain, key_file_stem,
                   key_record, owner, to_answer)
from .live_dnssec import Capture, validate_live

RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
    "dnssb": "https://doh.dns.sb/dns-query",
}
# Extended DNS Error code 29 (Synthesized, in the RFC 8914 registry) only reports that a validated answer came from the
# resolver's cache. Every other extended DNS error, such as stale, forged, filtered or bogus data, still fails closed.
# The number, not dns.edns.EDECode.SYNTHESIZED, which dnspython 2.7 does not define.
INFORMATIONAL_EDE = frozenset({29})
REDIRECT_STATUSES = frozenset({301, 302, 307, 308})
URL_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
PUBLIC_HOST = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])")


class NoName(DiscoveryError):
    """DNS answered that the name does not exist (NXDOMAIN)."""


def read_response(query: dns.message.Message, wire: bytes) -> dns.message.Message:
    response = dns.message.from_wire(wire)
    usable = (query.is_response(response) and response.question == query.question
              and response.flags & dns.flags.RA and not response.flags & (dns.flags.TC | dns.flags.CD))
    if not usable or response.rcode() != dns.rcode.NOERROR:
        kind = NoName if usable and response.rcode() == dns.rcode.NXDOMAIN else DiscoveryError
        raise kind(f"Unusable DNS response ({dns.rcode.to_text(response.rcode())})")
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


def response_bytes(response, media_type, limit, deadline, *, gzip_limit=None):
    """Bound an HTTP 200 body before `deadline`. Only archive replay opts in to a separate gzip wire limit."""
    encoding = response.headers.get("content-encoding", "identity")
    compressed = gzip_limit is not None and encoding.lower() == "gzip"
    if (response.status_code != 200
            or (media_type is not None
                and response.headers.get("content-type", "").split(";")[0].strip().lower() != media_type)
            or (encoding != "identity" and not compressed)):
        expected = f"; expected {media_type}" if media_type else ""
        raise DiscoveryError(f"Unexpected response (HTTP {response.status_code}{expected})")
    body = bytearray()
    wire_limit = gzip_limit if compressed else limit
    for chunk in response.iter_raw():
        if len(body) + len(chunk) > wire_limit or time.monotonic() > deadline:
            raise DiscoveryError("Response exceeds size or time limit")
        body.extend(chunk)
    if not compressed:
        return bytes(body)
    # Bound inflation itself. Require one complete gzip member, including its checksum and trailer.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        decoded = decoder.decompress(body, limit + 1)
    except zlib.error as exc:
        raise DiscoveryError("Invalid gzip replay") from exc
    if len(decoded) > limit or time.monotonic() > deadline:
        raise DiscoveryError("Replay exceeds decoded size or time limit")
    if not decoder.eof or decoder.unconsumed_tail or decoder.unused_data:
        raise DiscoveryError("Incomplete gzip replay or trailing data")
    return decoded


class Unavailable(DiscoveryError):
    """A resolver transport failure, not a negative answer or validation failure."""


def lookup(name: str, resolver: str = "cloudflare", *, local_dnssec: bool = False, capture: Capture | None = None) -> Answer:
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
                    raise Unavailable("DNS lookup deadline exceeded")
                q = dns.message.make_query(qname, qtype, id=0, want_dnssec=True,
                                           options=[dns.edns.ECSOption("0.0.0.0", 0, 0)])
                q.flags |= dns.flags.AD
                encoded = base64.urlsafe_b64encode(q.to_wire()).rstrip(b"=").decode()
                with client.stream("GET", RESOLVERS[resolver], params={"dns": encoded}, timeout=min(remaining, 5),
                                   headers={"Accept": "application/dns-message", "Accept-Encoding": "identity"}) as res:
                    if res.status_code != 200:
                        raise Unavailable(f"DoH HTTP {res.status_code}")
                    return read_response(q, response_bytes(res, "application/dns-message", 65535, deadline))
            qname = dns.name.from_text(name)
            response = query(qname, "TXT")
            if local_dnssec or capture is not None:
                return validate_live(qname, response, query, capture=capture)
            answer = read_txt(qname, response)
            if (answer.state != "secure" and any(CANDIDATE.match(v) for v in answer.txt)
                    and unsigned_delegation(qname, query)):
                return Answer(answer.txt, "insecure")
            return answer
    except httpx.TransportError as exc:
        raise Unavailable(f"DoH transport failed: {exc}") from exc
    except (httpx.HTTPError, dns.exception.DNSException) as exc:
        raise DiscoveryError(f"DoH lookup failed: {exc}") from exc


def agreement(name: str, resolver: str = "cloudflare", *, local_dnssec=False, query=None,
              unanimous_revocation=False) -> Answer:
    """Classify once before disclosing an unsigned owner to additional independent operators.

    A verifier must stop on any revocation. A witness attesting to a tombstone needs all three answers.
    """
    pool = list(dict.fromkeys((resolver, "google", "cloudflare", "quad9", "dnssb")))

    def ask(provider):
        try:
            if query is not None:
                return to_answer(query(name, provider))
            return lookup(name, provider, local_dnssec=True) if local_dnssec else lookup(name, provider)
        except (Unavailable, TimeoutError):
            return None
        except DiscoveryError as exc:
            return Answer((), "indeterminate", problem=str(exc))

    first = ask(pool[0])
    if first is not None and first.state != "insecure":
        return Answer(first.txt, first.state, (pool[0],), first.problem)
    with ThreadPoolExecutor(max_workers=2) as workers:
        answers = [first, *workers.map(ask, pool[1:3])]
    if answers.count(None) == 1:
        answers.append(ask(pool[3]))
    providers = tuple(p for p, a in zip(pool, answers) if a is not None)
    lines = []
    states = set()
    problem = None
    for answer in answers:
        if answer is None:
            continue
        if answer.state not in ("secure", "insecure"):
            problem = answer.problem or "DNSSEC status indeterminate"
            continue
        try:
            _, ph, line, _ = key_record(answer.txt)
        except DiscoveryError as exc:
            problem = str(exc)
            continue
        if ph is None and not unanimous_revocation:
            return Answer((line,), answer.state, providers)
        states.add(answer.state)
        lines.append(line)
    if not problem:
        if len(states) > 1:
            problem = "Resolvers disagree about DNSSEC status"
        elif len(set(lines)) > 1:
            problem = "Resolvers disagree on the key record"
        elif first is None and states == {"secure"}:
            problem = f"Selected DNSSEC resolver {resolver} is unavailable; retry or explicitly select another resolver"
        elif len(lines) < 3:
            problem = "Fewer than three resolver answers"
    if problem:
        return Answer((), "indeterminate", providers, problem)
    return Answer((lines[0],), "insecure", providers)


def lookup_key(domain: str, selector: str, *, resolver: str = "cloudflare") -> Answer:
    """The TXT answer at `<selector>._sdpp.<domain>` with its DNSSEC state."""
    return lookup(owner(domain, selector), resolver)


def https_key_url(domain: str, selector: str, ph: str) -> str:
    domain = input_domain(domain)
    owner(domain, selector)
    return f"https://{domain}/.well-known/sdpp/{key_file_stem(ph)}.json"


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


def redirect_allowed(domain: str, selector: str, ph: str, status: int, location: str | None) -> bool:
    """True only for HTTP 301, 302, 307 or 308 to `https://<alternate>/.well-known/sdpp/<stem>.json` on the
    default port, without userinfo, query or fragment. A relative `Location` is resolved against the request URL."""
    try:
        url = urlsplit(https_key_url(domain, selector, ph))
    except FormatError:
        return False
    return _redirect_ok(url.hostname, url.path, status, location)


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


def _public_addresses(host: str, what: str | None = None) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host.endswith(LOCAL_SUFFIXES) or host == "home.arpa":
        raise DiscoveryError(f"{what} requires a public DNS hostname" if what
                             else "The publisher HTTPS line requires a public DNS hostname")
    addresses = [ipaddress.ip_address(a[4][0].split("%")[0])
                 for a in socket.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM)]
    if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in addresses):
        raise DiscoveryError(f"The {what} destination {host} is not a public address" if what
                             else "The publisher HTTPS destination is not a public address")
    return list(dict.fromkeys(addresses))


def _get(client: httpx.Client, host: str, path: str, limit: int, deadline: float,
         media_type: str | None = "application/json", *, accept: str | None = None, what: str | None = None,
         redirects: frozenset[int] = REDIRECT_STATUSES, attempt: float = 3) -> tuple[int, str | None, bytes | None]:
    """GET `path` from `host`, pinning TCP to its checked public addresses while TLS and Host use `host`."""
    addresses = _public_addresses(host, what)
    for ip in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DiscoveryError(f"{what or 'Publisher HTTPS'} deadline exceeded")
        literal = f"[{ip}]" if ip.version == 6 else str(ip)
        try:
            with client.stream("GET", f"https://{literal}{path}",
                               extensions={"sni_hostname": host}, timeout=min(remaining, attempt),
                               headers={"Host": host, "Accept": accept or media_type or "*/*",
                                        "Accept-Encoding": "identity"}) as res:
                if res.status_code in redirects:
                    return res.status_code, res.headers.get("location"), None
                return res.status_code, None, response_bytes(res, media_type, limit, deadline)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if ip == addresses[-1]:
                raise
    raise DiscoveryError(f"{what or 'Publisher HTTPS'} could not connect")


def _fetch(domain: str, path: str, limit: int, seconds: float, what: str,
           media_type: str | None = "application/json", *, exact_url: bool = False) -> bytes:
    """GET `https://<domain><path>` under the publisher HTTPS rules, following at most one allowed redirect."""
    deadline = time.monotonic() + seconds
    try:
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            status, location, body = _get(client, domain, path, limit, deadline, media_type)
            if body is None:
                alternate = alternate_host(domain)
                if exact_url or alternate is None or not _redirect_ok(domain, path, status, location):
                    raise DiscoveryError(f"Publisher HTTPS redirect is not allowed (HTTP {status})")
                status, location, body = _get(client, alternate, path, limit, deadline, media_type)
                if body is None:
                    raise DiscoveryError("Publisher HTTPS redirected more than once")
            return body
    except (httpx.HTTPError, OSError, UnicodeError) as exc:
        raise DiscoveryError(f"{what} unavailable: {exc}") from exc


def fetch_https_key(domain: str, selector: str, ph: str, *, exact_url: bool = False) -> bytes:
    """Fetch at most 4096 octets from the hash URL; transport only, no record validation."""
    url = urlsplit(https_key_url(domain, selector, ph))
    return _fetch(url.hostname, url.path, MAX_HTTPS_KEY, 8, "Publisher HTTPS key JSON", exact_url=exact_url)


def _https_target(url: str) -> tuple[str, str]:
    """The host and the path with any query of an absolute `https:` URL to a DNS name on the default port, without
    userinfo or fragment."""
    parts = None
    if isinstance(url, str) and len(url) <= 2048 and all("!" <= c <= "~" for c in url):
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            parts = None
    host = (parts.hostname or "").removesuffix(".") if parts else ""
    if (parts is None or parts.scheme.lower() != "https" or "@" in parts.netloc or parts.fragment
            or port not in (None, 443) or not PUBLIC_HOST.fullmatch(host)):
        raise DiscoveryError("Not an HTTPS URL to a DNS name on the default port")
    return host, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def fetch_url(url: str, limit: int, seconds: float = 20, *, accept: str = "application/json") -> bytes:
    """GET a public HTTPS `url`, such as an RDAP service or IANA's RDAP bootstrap registry: a DNS name on the
    default port, connected only at its public addresses, without credentials, cookies or proxies, following at most
    three redirects to such URLs. Returns the HTTP 200 body of at most `limit` octets; `DiscoveryError` means
    unavailable."""
    deadline = time.monotonic() + seconds
    try:
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            for _ in range(4):
                host, path = _https_target(url)
                status, location, body = _get(client, host, path, limit, deadline, None, accept=accept, what="HTTPS",
                                              redirects=URL_REDIRECT_STATUSES, attempt=10)
                if body is not None:
                    return body
                if not location:
                    raise DiscoveryError(f"HTTP {status} without a Location")
                url = urljoin(url, location)
            raise DiscoveryError("Redirected more than three times")
    except (httpx.HTTPError, OSError, UnicodeError) as exc:
        raise DiscoveryError(f"HTTPS request failed: {exc}") from exc
