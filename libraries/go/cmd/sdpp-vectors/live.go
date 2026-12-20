package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strings"

	"github.com/miekg/dns"
)

// Fixed test clock and public, deterministic example keys. No live zone is queried.
func liveProofs() any {
	const now = 1800000000
	const owner = "key1._sdpp.example.org."
	const child = "example.org."
	const parent = "org."
	header := func(name string, kind uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: kind, Class: dns.ClassINET, Ttl: 300}
	}
	keys := map[string]*dns.DNSKEY{}
	private := map[string]ed25519.PrivateKey{}
	for _, name := range []string{".", parent, child} {
		seed := sha256.Sum256([]byte("SDPP DNSSEC TEST ONLY " + name))
		private[name] = ed25519.NewKeyFromSeed(seed[:])
		keys[name] = &dns.DNSKEY{Hdr: header(name, dns.TypeDNSKEY), Flags: 257, Protocol: 3,
			Algorithm: dns.ED25519, PublicKey: b64(private[name].Public().(ed25519.PublicKey))}
	}
	signed := func(zone string, rr dns.RR) []dns.RR {
		sig := &dns.RRSIG{Hdr: header(rr.Header().Name, dns.TypeRRSIG), Algorithm: dns.ED25519,
			KeyTag: keys[zone].KeyTag(), SignerName: zone, Inception: now - 60, Expiration: now + 60}
		must(sig.Sign(private[zone], []dns.RR{rr}))
		return []dns.RR{rr, sig}
	}
	packet := func(name string, kind uint16, answers, authority []dns.RR) string {
		q := new(dns.Msg).SetQuestion(name, kind)
		q.Id = 0
		m := new(dns.Msg).SetReply(q)
		m.RecursionAvailable, m.Answer, m.Ns = true, answers, authority
		wire, err := m.Pack()
		must(err)
		return b64(wire)
	}
	soa := func(zone string) dns.RR {
		return &dns.SOA{Hdr: header(zone, dns.TypeSOA), Ns: "ns.example.", Mbox: "hostmaster.example."}
	}
	txt := &dns.TXT{Hdr: header(owner, dns.TypeTXT), Txt: []string{"verified ", "locally"}}
	replies := map[string]string{
		owner + " TXT": packet(owner, dns.TypeTXT, signed(child, txt), nil),
		owner + " SOA": packet(owner, dns.TypeSOA, nil, []dns.RR{soa(child)}),
		child + " SOA": packet(child, dns.TypeSOA, []dns.RR{soa(child)}, nil),
		parent + " DS": packet(parent, dns.TypeDS, signed(".", keys[parent].ToDS(dns.SHA256)), nil),
		child + " DS":  packet(child, dns.TypeDS, signed(parent, keys[child].ToDS(dns.SHA256)), nil),
	}
	for zone, key := range keys {
		replies[zone+" DNSKEY"] = packet(zone, dns.TypeDNSKEY, signed(zone, key), nil)
	}
	denial := func(rr dns.RR) string {
		return packet(child, dns.TypeDS, nil, append([]dns.RR{soa(parent)}, signed(parent, rr)...))
	}
	exact := &dns.NSEC{Hdr: header(child, dns.TypeNSEC), NextDomain: "next.org.", TypeBitMap: []uint16{dns.TypeNS}}
	hash := dns.HashName(child, dns.SHA1, 0, "")
	n3 := &dns.NSEC3{Hdr: header(strings.ToLower(hash)+".org.", dns.TypeNSEC3), Hash: dns.SHA1, HashLength: 20,
		NextDomain: strings.Repeat("V", 32), TypeBitMap: []uint16{dns.TypeNS}}
	denials := map[string]string{"nsec": denial(exact), "nsec3": denial(n3)}
	n3.Hdr.Name = strings.Repeat("0", 32) + ".org."
	n3.Flags = 1
	denials["opt-out"] = denial(n3)
	n3.Flags = 0
	exact.TypeBitMap = []uint16{dns.TypeNS, dns.TypeDS}
	invalid := map[string]string{
		"no-opt-out": denial(n3), "ds-present": denial(exact),
		"missing-proof": packet(child, dns.TypeDS, nil, []dns.RR{soa(parent)}),
	}
	return struct {
		Protocol    string            `json:"protocol"`
		Description string            `json:"description"`
		Caveat      string            `json:"caveat"`
		Now         int64             `json:"now"`
		RootDigest  string            `json:"root_digest"`
		RootTag     uint16            `json:"root_tag"`
		Replies     map[string]string `json:"replies"`
		UnsignedTXT string            `json:"unsigned_txt"`
		Denials     map[string]string `json:"denials"`
		Invalid     map[string]string `json:"invalid_denials"`
	}{"draft-lavista-sdpp-00", "Offline DoH packets, Base64 wire form. Test-only Ed25519 root, no AD. Replace TXT and child DS for unsigned cases.",
		"TEST KEYS ONLY. Never install this root.", now, strings.ToUpper(keys["."].ToDS(dns.SHA256).Digest), keys["."].KeyTag(), replies,
		packet(owner, dns.TypeTXT, []dns.RR{txt}, nil), denials, invalid}
}
