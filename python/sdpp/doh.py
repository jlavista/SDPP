import base64
import ipaddress
import socket
import time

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

from .core import Answer, DiscoveryError, key_from_https, owner

RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
}
# RFC 8914 code 29 (Synthesized) only reports that a validated answer came from the resolver's cache.
# Every other extended DNS error, such as stale, forged, filtered or bogus data, still fails closed.
INFORMATIONAL_EDE = frozenset({dns.edns.EDECode.SYNTHESIZED})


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
    if enclosing.flags & dns.flags.AD or any(rr.rdtype not in (dns.rdatatype.SOA, dns.rdatatype.RRSIG) for rr in enclosing.answer):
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
            return bool(denial.flags & dns.flags.AD) or authenticated_opt_out(denial, zone, parent, query(parent, "DNSKEY"))
        zone = parent
    return False


def response_bytes(response, media_type, limit, deadline):
    if (response.status_code != 200 or response.headers.get("content-type", "").split(";")[0].strip().lower() != media_type
            or response.headers.get("content-encoding", "identity") != "identity"):
        raise DiscoveryError(f"Unexpected response (HTTP {response.status_code}; expected {media_type})")
    body = bytearray()
    for chunk in response.iter_raw():
        if len(body) + len(chunk) > limit or time.monotonic() > deadline:
            raise DiscoveryError("Response exceeds size or time limit")
        body.extend(chunk)
    return bytes(body)


def lookup(name: str, resolver: str) -> Answer:
    deadline = time.monotonic() + 10
    try:
        with httpx.Client(http2=True, timeout=5, follow_redirects=False) as client:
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
            if (answer.state != "secure" and any(v.startswith("v=SDPP1;") for v in answer.txt)
                    and unsigned_delegation(qname, query)):
                return Answer(answer.txt, "insecure")
            return answer
    except (httpx.HTTPError, dns.exception.DNSException) as exc:
        raise DiscoveryError(f"DoH lookup failed: {exc}") from exc


def publisher_key(domain: str, selector: str) -> bytes:
    owner(domain, selector)
    if domain.endswith((".localhost", ".local", ".internal", ".home.arpa")) or domain == "home.arpa":
        raise DiscoveryError("Publisher key requires a public DNS hostname")
    deadline = time.monotonic() + 6
    try:
        addresses = [ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(domain + ".", 443, type=socket.SOCK_STREAM)]
        if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in addresses):
            raise DiscoveryError("Publisher HTTPS destination is not public")
        # Pin the TCP address to the checked resolution, but authenticate TLS
        # and send the HTTP Host header for the original signing domain.
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            for ip in dict.fromkeys(addresses):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise DiscoveryError("Publisher HTTPS deadline exceeded")
                host = f"[{ip}]" if ip.version == 6 else str(ip)
                try:
                    with client.stream("GET", f"https://{host}/.well-known/sdpp/{selector}.txt",
                                       extensions={"sni_hostname": domain}, timeout=min(remaining, 3),
                                       headers={"Host": domain, "Accept": "text/plain", "Accept-Encoding": "identity"}) as res:
                        body = response_bytes(res, "text/plain", 46, deadline)
                    return key_from_https(body)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    if ip == addresses[-1]:
                        raise
        raise DiscoveryError("Publisher HTTPS could not connect")
    except (httpx.HTTPError, OSError) as exc:
        raise DiscoveryError(f"Publisher HTTPS key unavailable or invalid: {exc}") from exc
