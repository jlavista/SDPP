"""Bounded local DNSSEC validation. The DoH server transports records, not the trust decision."""

from __future__ import annotations

import base64
from calendar import timegm
import io
import time

import dns.dnssec
import dns.exception
import dns.name
import dns.rrset
from dns.rdatatype import CNAME, DNSKEY, DS, NSEC, NSEC3, NS, SOA, TXT

from .core import Answer, DiscoveryError, MAX_TIME

# IANA root-anchors.xml (RFC 9718), including validity intervals.
ROOT_DS = {
    "49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5":
        (timegm((2010, 7, 15, 0, 0, 0)), timegm((2019, 1, 11, 0, 0, 0))),
    "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D":
        (timegm((2017, 2, 2, 0, 0, 0)), MAX_TIME),
    "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16":
        (timegm((2024, 7, 18, 0, 0, 0)), MAX_TIME),
}


class Capture:
    """The exact RRsets and signatures used by a successful local validation."""

    def __init__(self):
        self.wire = io.BytesIO()
        self.count = 0
        self.start, self.end = 0, MAX_TIME
        self.cutoff: int | None = None

    def add(self, rr, sig):
        self.count += len(rr) + 1
        if self.count > 64 or (sig.expiration - sig.inception) % 2**32 >= 2**31:
            raise DiscoveryError("Invalid DNSSEC signature window or more than 64 records")
        self.start = max(self.start, sig.inception)
        self.end = min(self.end, sig.expiration)
        rr.to_wire(self.wire, want_shuffle=False)
        dns.rrset.from_rdata(rr.name, rr.ttl, sig).to_wire(self.wire)
        if self.wire.tell() > 16_384:
            raise DiscoveryError("DNSSEC chain exceeds 16384 octets")


def _strong_key(key):
    if key.algorithm not in (8, 10):
        return True
    data = key.key
    if len(data) < 3:
        return False
    offset = 1 + data[0] if data[0] else 3 + int.from_bytes(data[1:3], "big")
    return int.from_bytes(data[offset:], "big").bit_length() >= 1024


def _set(rows, owner, kind):
    sets = [rr for rr in rows if rr.rdclass == 1 and rr.name == owner and rr.rdtype == kind]
    if len(sets) != 1 or not 1 <= len(sets[0]) <= 64:
        raise DiscoveryError(f"Missing or ambiguous {kind} at {owner}")
    return sets[0]


def _signatures(rows, rr):
    sigs = [sig for group in rows if group.name == rr.name and group.rdclass == 1 and group.covers == rr.rdtype
            for sig in group if sig.labels == len(rr.name.labels) - 1 and sig.algorithm in (8, 10, 13, 14, 15)]
    if not 1 <= len(sigs) <= 8 or len({sig.signer for sig in sigs}) != 1 or not rr.name.is_subdomain(sigs[0].signer):
        raise DiscoveryError(f"Missing or ambiguous DNSSEC signer at {rr.name}")
    return sigs


def _zone(packet):
    zones = [rr.name for rr in packet.answer + packet.authority if rr.rdtype == SOA and rr.rdclass == 1]
    if len(zones) != 1:
        raise DiscoveryError("Missing or ambiguous SOA")
    return zones[0]


def _denies_ds(rr, zone, parent):
    if len(rr) != 1:
        return False
    data = rr[0]
    if rr.rdtype == NSEC:
        if rr.name != zone:
            return False
    elif rr.rdtype == NSEC3 and rr.name.parent() == parent:
        if data.algorithm != 1 or data.iterations > 50 or data.flags > 1 or len(data.next) != 20:
            return False
        start = rr.name.labels[0].upper()
        if len(start) != 32 or not all(c in b"0123456789ABCDEFGHIJKLMNOPQRSTUV" for c in start):
            return False
        target = dns.dnssec.nsec3_hash(zone, data.salt, data.iterations, 1).encode()
        if target != start:
            end = base64.b32hexencode(data.next)
            covers = start < target < end if start < end else target > start or target < end
            return covers and data.flags == 1 and zone.parent() == parent
    else:
        return False
    # All three RR types in RFC 6840 section 4.4 are in bitmap window zero.
    window = dict(data.windows).get(0, b"")

    def present(kind):
        return kind // 8 < len(window) and window[kind // 8] & (128 >> (kind % 8))

    return bool(present(NS) and not present(SOA) and not present(DS))


def validate_live(name, response, query, roots=None, *, capture: Capture | None = None):
    roots = ROOT_DS if roots is None else roots
    cache = {}
    budget = 32
    now = time.time()

    def check(rows, rr, zone, keys):
        nonlocal budget
        for sig in _signatures(rows, rr):
            if sig.signer != zone:
                continue
            for key in keys:
                if key.algorithm != sig.algorithm or dns.dnssec.key_id(key) != sig.key_tag:
                    continue
                if capture is not None and not _strong_key(key):
                    continue
                budget -= 1
                if budget < 0:
                    raise DiscoveryError("DNSSEC validation budget exceeded")
                try:
                    dns.dnssec.validate_rrsig(rr, sig, {zone: dns.rrset.from_rdata(zone, 0, key)}, now=now)
                    if capture is not None:
                        if rr.rdtype == DNSKEY and zone == dns.name.root:
                            capture.start, capture.end = roots[dns.dnssec.make_ds(zone, key, 2).digest.hex().upper()]
                        capture.add(rr, sig)
                    return
                except (dns.dnssec.ValidationFailure, dns.exception.UnsupportedAlgorithm):
                    continue
        raise DiscoveryError(f"DNSSEC validation failed at {rr.name}")

    def keys_for(zone, depth=0):
        if zone in cache:
            return cache[zone]
        if depth > 8 or len(cache) + depth > 8:
            raise DiscoveryError("DNSSEC delegation limit exceeded")
        rows = query(zone, "DNSKEY").answer
        rr = _set(rows, zone, DNSKEY)
        keys = [k for k in rr if k.protocol == 3 and k.flags & 0x180 == 0x100 and k.algorithm in (8, 10, 13, 14, 15)]
        if zone == dns.name.root:
            matched = []
            for key in keys:
                digest = dns.dnssec.make_ds(zone, key, 2).digest.hex().upper()
                if digest in roots and roots[digest][0] <= now <= roots[digest][1]:
                    matched.append(key)
        else:
            delegation = query(zone, "DS").answer
            ds = _set(delegation, zone, DS)
            parent = _signatures(delegation, ds)[0].signer
            if zone == parent:
                raise DiscoveryError("Self-signed delegation")
            check(delegation, ds, parent, keys_for(parent, depth + 1))
            matched = [k for k in keys if any(d.digest_type in (2, 4) and
                       d == dns.dnssec.make_ds(zone, k, d.digest_type) for d in ds)]
        check(rows, rr, zone, matched)
        cache[zone] = keys
        return keys

    def prove_unsigned():
        zone = _zone(query(name, "SOA"))
        if not name.is_subdomain(zone):
            raise DiscoveryError("Unrelated SOA")
        for _ in range(8):
            if zone == dns.name.root:
                break
            packet = query(zone, "DS")
            parent = _zone(packet)
            if packet.answer or parent == zone or not zone.is_subdomain(parent):
                break
            if any(rr.rdtype == dns.rdatatype.RRSIG for rr in packet.authority):
                for rr in packet.authority:
                    if rr.rdclass == 1 and _denies_ds(rr, zone, parent):
                        check(packet.authority, rr, parent, keys_for(parent))
                        _set(query(zone, "SOA").answer, zone, SOA)
                        return
                break
            zone = parent
        raise DiscoveryError("No authenticated unsigned delegation")

    rows = response.answer
    signed = any(rr.rdtype in (CNAME, dns.rdatatype.RRSIG) for rr in rows)
    owner = name
    seen = set()
    for _ in range(9):
        if owner in seen:
            raise DiscoveryError("DNS alias loop")
        seen.add(owner)
        alias = any(rr.rdtype == CNAME and rr.name == owner for rr in rows)
        rr = _set(rows, owner, CNAME if alias else TXT)
        if signed:
            zone = _signatures(rows, rr)[0].signer
            check(rows, rr, zone, keys_for(zone))
        elif capture is not None:
            raise DiscoveryError("No DNSSEC signature on the key record")
        else:
            prove_unsigned()
        if not alias:
            txt = tuple(b"".join(item.strings).decode("latin-1") for item in rr)
            return Answer(txt, "secure" if signed else "insecure")
        if len(rr) != 1 or any(r.rdtype == TXT and r.name == owner for r in rows):
            raise DiscoveryError("Ambiguous DNS alias")
        owner = rr[0].target
    raise DiscoveryError("DNS alias limit exceeded")
