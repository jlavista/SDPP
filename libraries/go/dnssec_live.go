package sdpp

import (
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type rootAnchor struct {
	digest      string
	from, until time.Time
}

// IANA root-anchors.xml (RFC 9718). Zero until means no published end date.
var rootDS = []rootAnchor{
	{"49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5", time.Date(2010, 7, 15, 0, 0, 0, 0, time.UTC), time.Date(2019, 1, 11, 0, 0, 0, 0, time.UTC)},
	{"E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D", time.Date(2017, 2, 2, 0, 0, 0, 0, time.UTC), time.Time{}},
	{"683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16", time.Date(2024, 7, 18, 0, 0, 0, 0, time.UTC), time.Time{}},
}

type liveChain struct {
	query   dnsQuery
	roots   []rootAnchor
	keys    map[string][]*dns.DNSKEY
	budget  int
	now     time.Time
	capture *DNSSECEvidence
}

func (v *liveChain) anchor(key *dns.DNSKEY) *rootAnchor {
	ds := key.ToDS(dns.SHA256)
	if ds != nil {
		for i := range v.roots {
			a := &v.roots[i]
			if strings.EqualFold(a.digest, ds.Digest) && !v.now.Before(a.from) && (a.until.IsZero() || !v.now.After(a.until)) {
				return a
			}
		}
	}
	return nil
}

func rrset(rows []dns.RR, owner string, kind uint16) []dns.RR {
	var set []dns.RR
	for _, r := range rows {
		h := r.Header()
		if canon(h.Name) == owner && h.Class == dns.ClassINET && h.Rrtype == kind {
			set = append(set, r)
		}
	}
	return set
}

func (v *liveChain) check(rows, set []dns.RR, zone string, keys []*dns.DNSKEY) error {
	if len(set) == 0 || len(set) > 64 {
		return discoveryErr("Missing or oversized DNSSEC RRset")
	}
	h := set[0].Header()
	owner := canon(h.Name)
	for _, row := range rrset(rows, owner, dns.TypeRRSIG) {
		sig := row.(*dns.RRSIG)
		if sig.TypeCovered != h.Rrtype || int(sig.Labels) != dns.CountLabel(owner) || !sig.ValidityPeriod(v.now) {
			continue
		}
		signer := canon(sig.SignerName)
		if !isSubdomain(owner, signer) || (h.Rrtype == dns.TypeDS && signer == owner) {
			continue
		}
		if zone == "" {
			var err error
			keys, err = v.keysFor(signer)
			if err != nil {
				return err
			}
		} else if signer != zone {
			continue
		}
		for _, k := range keys {
			if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag || (v.capture != nil && !strongDNSKey(k)) {
				continue
			}
			v.budget--
			if v.budget < 0 {
				return discoveryErr("DNSSEC validation budget exceeded")
			}
			if sig.Verify(k, set) == nil {
				if v.capture != nil {
					if owner == "." && h.Rrtype == dns.TypeDNSKEY {
						a := v.anchor(k)
						v.capture.from, v.capture.until = a.from, a.until
					}
					return v.capture.add(set, sig, v.now)
				}
				return nil
			}
		}
	}
	return discoveryErr("DNSSEC validation failed at " + owner)
}

func (v *liveChain) keysFor(zone string) ([]*dns.DNSKEY, error) {
	if keys, ok := v.keys[zone]; ok {
		return keys, nil
	}
	if len(v.keys) >= 9 {
		return nil, discoveryErr("DNSSEC delegation limit exceeded")
	}
	v.keys[zone] = nil
	var ds []dns.RR
	if zone != "." {
		d, err := v.query(zone, dns.TypeDS)
		if err != nil {
			return nil, err
		}
		ds = rrset(d.Answer, zone, dns.TypeDS)
		if err := v.check(d.Answer, ds, "", nil); err != nil {
			return nil, err
		}
	}
	packet, err := v.query(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	set := rrset(packet.Answer, zone, dns.TypeDNSKEY)
	var keys, matched []*dns.DNSKEY
	for _, row := range set {
		key := row.(*dns.DNSKEY)
		if key.Flags&0x180 != 0x100 || key.Protocol != 3 || !slices.Contains([]uint8{8, 10, 13, 14, 15}, key.Algorithm) {
			continue
		}
		keys = append(keys, key)
		if zone == "." {
			if v.anchor(key) != nil {
				matched = append(matched, key)
			}
			continue
		}
		for _, r := range ds {
			d := r.(*dns.DS)
			if (d.DigestType == dns.SHA256 || d.DigestType == dns.SHA384) && d.Algorithm == key.Algorithm && d.KeyTag == key.KeyTag() {
				if computed := key.ToDS(d.DigestType); computed != nil && strings.EqualFold(computed.Digest, d.Digest) {
					matched = append(matched, key)
					break
				}
			}
		}
	}
	if err := v.check(packet.Answer, set, zone, matched); err != nil {
		return nil, err
	}
	v.keys[zone] = keys
	return keys, nil
}

func deniesDS(r dns.RR, zone, parent string) bool {
	if r.Header().Class != dns.ClassINET {
		return false
	}
	var types []uint16
	switch n := r.(type) {
	case *dns.NSEC:
		if canon(n.Hdr.Name) != zone {
			return false
		}
		types = n.TypeBitMap
	case *dns.NSEC3:
		labels := dns.SplitDomainName(n.Hdr.Name)
		if n.Hash != 1 || n.Iterations > 50 || n.Flags > 1 || nameParent(n.Hdr.Name) != parent ||
			len(labels) == 0 || len(labels[0]) != 32 || len(n.NextDomain) != 32 {
			return false
		}
		if !n.Match(zone) {
			return n.Flags == 1 && nameParent(zone) == parent && n.Cover(zone)
		}
		types = n.TypeBitMap
	default:
		return false
	}
	return slices.Contains(types, dns.TypeNS) && !slices.Contains(types, dns.TypeSOA) && !slices.Contains(types, dns.TypeDS)
}

func (v *liveChain) proveUnsigned(owner string) error {
	packet, err := v.query(owner, dns.TypeSOA)
	if err != nil {
		return err
	}
	zone := soaName(packet.Answer)
	if zone == "" {
		zone = soaName(packet.Ns)
	}
	for depth := 0; depth < 8 && zone != "" && zone != "." && isSubdomain(owner, zone); depth++ {
		denial, err := v.query(zone, dns.TypeDS)
		if err != nil {
			return err
		}
		parent := soaName(denial.Ns)
		if len(denial.Answer) > 0 || parent == "" || zone == parent || !isSubdomain(zone, parent) {
			break
		}
		signed := false
		for _, rr := range denial.Ns {
			signed = signed || rr.Header().Rrtype == dns.TypeRRSIG
			if !deniesDS(rr, zone, parent) {
				continue
			}
			keys, err := v.keysFor(parent)
			if err != nil {
				return err
			}
			set := rrset(denial.Ns, canon(rr.Header().Name), rr.Header().Rrtype)
			if len(set) != 1 {
				return discoveryErr("Ambiguous denial proof")
			}
			if err := v.check(denial.Ns, set, parent, keys); err != nil {
				return err
			}
			cut, err := v.query(zone, dns.TypeSOA)
			if err != nil {
				return err
			}
			if soaName(cut.Answer) != zone {
				return discoveryErr("Missing zone cut")
			}
			return nil
		}
		if signed {
			break
		}
		zone = parent
	}
	return discoveryErr("No authenticated unsigned delegation")
}

func validateLive(name string, response *dns.Msg, query dnsQuery, roots []rootAnchor, now time.Time, capture *DNSSECEvidence) (Answer, error) {
	v := liveChain{query: query, roots: roots, keys: make(map[string][]*dns.DNSKEY), budget: 32, now: now, capture: capture}
	owner := canon(name)
	rows := response.Answer
	for hop := 0; hop <= 8; hop++ {
		aliases := rrset(rows, owner, dns.TypeCNAME)
		txt := rrset(rows, owner, dns.TypeTXT)
		if len(aliases) == 0 {
			if len(txt) == 0 {
				return Answer{}, discoveryErr("Missing TXT answer")
			}
			state := answerSecure
			if hop == 0 && len(rrset(rows, owner, dns.TypeRRSIG)) == 0 {
				if capture != nil {
					return Answer{}, discoveryErr("No DNSSEC signature on the key record")
				}
				if err := v.proveUnsigned(owner); err != nil {
					return Answer{}, err
				}
				state = answerInsecure
			} else if err := v.check(rows, txt, "", nil); err != nil {
				return Answer{}, err
			}
			a, err := readTXT(owner, response)
			a.State = state
			return a, err
		}
		if len(aliases) != 1 || len(txt) != 0 {
			return Answer{}, discoveryErr("Ambiguous DNS alias")
		}
		if err := v.check(rows, aliases, "", nil); err != nil {
			return Answer{}, err
		}
		owner = canon(aliases[0].(*dns.CNAME).Target)
	}
	return Answer{}, discoveryErr("DNS alias limit exceeded")
}
