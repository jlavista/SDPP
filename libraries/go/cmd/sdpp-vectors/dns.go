package main

import (
	"encoding/hex"
	"strings"

	"github.com/miekg/dns"
)

const (
	stateSecure        = "secure"
	stateInsecure      = "insecure"
	stateIndeterminate = "indeterminate"
	stateError         = "error"
)

type dnsFile struct {
	Protocol      string         `json:"protocol"`
	Description   string         `json:"description"`
	Caveat        string         `json:"caveat"`
	Vector        string         `json:"vector"`
	DNSOwner      string         `json:"dns_owner"`
	Cases         []dnsCase      `json:"cases"`
	WireCases     []wireCase     `json:"wire_cases"`
	RedirectCases []redirectCase `json:"redirect_cases"`
}

type dnsCase struct {
	ID                   string   `json:"id"`
	Description          string   `json:"description"`
	DNSState             string   `json:"dns_state"`
	DNSTXT               []string `json:"dns_txt"`
	HTTPSBody            *string  `json:"https_body"`
	ContentHex           string   `json:"content_hex,omitempty"`
	Expect               string   `json:"expect"`
	ExpectReasonContains string   `json:"expect_reason_contains,omitempty"`
	ExpectKeyLookups     int      `json:"expect_key_lookups"`
	ExpectHTTPSLookups   int      `json:"expect_https_lookups"`
}

type redirectCase struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
	PH       string `json:"ph"`
	Status   int    `json:"status"`
	Location string `json:"location"`
	Expect   string `json:"expect"`
}

func buildDNSCases() *dnsFile {
	k87 := key87()
	line := k87.dnsLine()
	fp := k87.fingerprint()
	revoked87 := "v=SDPP1; a=mldsa87; ph="
	revoked65 := "v=SDPP1; a=mldsa65; ph="
	other := newMLKey("mldsa87", seedFrom(0x40))
	otherKey := other.dnsLine()
	otherAlg := "v=SDPP1; a=mldsa65; ph=" + fp
	none := []string{}
	var cases []dnsCase
	add := func(id, description, state string, txt []string, https *string, expect string, keyLookups, httpsLookups int) *dnsCase {
		cases = append(cases, dnsCase{ID: id, Description: description, DNSState: state, DNSTXT: txt, HTTPSBody: https,
			Expect: expect, ExpectKeyLookups: keyLookups, ExpectHTTPSLookups: httpsLookups})
		return &cases[len(cases)-1]
	}
	jsonLine := publisherLine(exampleDomain, "key1", k87)
	active := strPtr(jsonLine + "\n")
	otherBody := strPtr(publisherLine(exampleDomain, "key1", other) + "\n")
	tombstone := strPtr(`{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}` + "\n")
	tombstone65 := strPtr(strings.Replace(*tombstone, "mldsa87", "mldsa65", 1))

	// Matching key record.
	add("secure-match", "DNSSEC-secure matching key record: Verified (DNSSEC); HTTPS is not contacted.",
		stateSecure, []string{line}, nil, statusDNSSEC, 1, 0)
	add("secure-match-https-differs", "DNSSEC-secure matching key record; the HTTPS body (never fetched) is a "+
		"revoked line.",
		stateSecure, []string{line}, tombstone, statusDNSSEC, 1, 0)
	add("insecure-https-lf", "Proven-insecure matching key record and the canonical HTTPS JSON with LF.",
		stateInsecure, []string{line}, active, statusHTTPS, 1, 1)
	reject := func(id, description, body string) {
		add("insecure-https-"+id, description, stateInsecure, []string{line}, strPtr(body), statusUnable, 1, 1)
	}
	replace := func(old, next string) string { return strings.Replace(*active, old, next, 1) }
	reject("crlf", "CRLF instead of LF.", jsonLine+"\r\n")
	reject("no-line-end", "Missing terminal LF.", jsonLine)
	reject("different-line", "HTTPS serves another key.", *otherBody)
	reject("wrong-domain", "A parent domain cannot use a subdomain's file.", replace("example.org", "sub.example.org"))
	reject("wrong-selector", "Same key, different selector.", replace("key1", "key2"))
	changed := sha512Of(k87.pk)
	changed[12] ^= 1
	reject("same-prefix", "Same 100-bit filename prefix but a different full ph.", replace(fp, b64(changed)))
	reject("two-lf", "Two terminal LFs.", *active+"\n")
	reject("cr-only", "Lone CR.", jsonLine+"\r")
	reject("trailing-space", "Trailing space.", jsonLine+" \n")
	reject("bom", "UTF-8 BOM.", "\ufeff"+*active)
	reject("duplicate", "Duplicate selector member.", replace(`"s":`, `"s":"key1","s":`))
	reject("unknown", "Unknown member.", replace(`}`, `,"x":1}`))
	reject("embedded", "Embedded signature member.", replace(`}`, `,"$sdpp":[]}`))
	reject("order", "Reordered members.", replace(`"d":"example.org","s":"key1"`, `"s":"key1","d":"example.org"`))
	reject("escape", "Escaped slash in Base64.", replace(`/`, `\/`))
	reject("space", "Insignificant JSON whitespace is not canonical.", replace(`,`, `, `))
	reject("wrong-key", "Different public key with the DNS fingerprint.", replace(b64(k87.pk), b64(other.pk)))
	reject("missing-key", "No public key.", replace(`"p":"`+b64(k87.pk)+`",`, ``))
	reject("noncanonical-ph", "Nonzero unused bits of ph.", replace(fp, setPadBit(fp, len(fp)-3, b64Std)))
	reject("cutoff", "Cutoff differs from DNS.", replace(`}`, `,"na":1800000000}`))
	reject("tombstone", "A tombstone cannot confirm an active key.", *tombstone)
	reject("oversized", "Record longer than 4096 bytes.", replace(`}`, `,"x":"`+strings.Repeat("a", 4096)+`"}`))
	add("insecure-https-unavailable", "Proven-insecure matching key record; the HTTPS fetch fails.",
		stateInsecure, []string{line}, nil, statusUnable, 1, 1)

	// Key record that does not match.
	add("secure-ph-mismatch", "DNSSEC-secure key record with the fingerprint of another key.",
		stateSecure, []string{otherKey}, nil, statusUnable, 1, 0)
	add("secure-a-mismatch", "DNSSEC-secure key record with the right fingerprint but a=mldsa65.",
		stateSecure, []string{otherAlg}, nil, statusUnable, 1, 0)
	add("insecure-ph-mismatch", "Proven-insecure key record with another key's fingerprint, also served "+
		"over HTTPS: HTTPS is not contacted.",
		stateInsecure, []string{otherKey}, otherBody, statusUnable, 1, 0)
	add("insecure-a-mismatch", "Proven-insecure key record with a=mldsa65: HTTPS "+
		"is not contacted.",
		stateInsecure, []string{otherAlg}, strPtr(publisherLine(exampleDomain, "key1", key65())+"\n"), statusUnable, 1, 0)

	// DNS failures.
	add("indeterminate", "The DNSSEC state is not established: no HTTPS fallback.",
		stateIndeterminate, []string{line}, active, statusUnable, 1, 0)
	add("resolver-error", "The lookup fails: no HTTPS fallback.",
		stateError, none, active, statusUnable, 1, 0)

	// Revocation.
	add("secure-revoked", "DNSSEC-secure revoked key record (empty ph=).",
		stateSecure, []string{revoked87}, nil, statusRevoked, 1, 0)
	add("secure-revoked-other-algorithm", "DNSSEC-secure revoked key record naming mldsa65: the a value of a "+
		"revoked record is not compared.",
		stateSecure, []string{revoked65}, nil, statusRevoked, 1, 0)
	add("insecure-revoked", "Classified unsigned revocation: no publisher confirmation.",
		stateInsecure, []string{revoked87}, tombstone, statusRevoked, 1, 0)
	add("insecure-revoked-other-algorithm", "An empty ph= revokes the selector regardless of algorithm.",
		stateInsecure, []string{revoked65}, tombstone65, statusRevoked, 1, 0)
	add("insecure-revoked-https-valid", "An old website copy cannot revive a revoked key.",
		stateInsecure, []string{revoked87}, active, statusRevoked, 1, 0)
	add("insecure-revoked-https-unavailable", "A missing website copy cannot prevent revocation.",
		stateInsecure, []string{revoked87}, nil, statusRevoked, 1, 0)
	add("insecure-revoked-https-other-algorithm", "Different publisher copy: do not contact the publisher.",
		stateInsecure, []string{revoked87}, tombstone65, statusRevoked, 1, 0)
	add("indeterminate-revoked", "A revoked key record with an indeterminate DNSSEC state does not establish "+
		"revocation.",
		stateIndeterminate, []string{revoked87}, tombstone, statusUnable, 1, 0)

	// Missing, malformed and ambiguous key records.
	add("secure-no-txt", "No TXT record at the owner name.", stateSecure, none, nil, statusUnable, 1, 0)
	add("insecure-no-txt", "No TXT record on a proven-insecure delegation: an HTTPS line alone does not "+
		"authorize a key.",
		stateInsecure, none, active, statusUnable, 1, 0)
	add("malformed-ph-truncated", "A key record whose ph is truncated to 84 characters.",
		stateSecure, []string{line[:len(line)-4]}, nil, statusUnable, 1, 0)
	add("malformed-ph-nonzero-pad-bits", "A key record whose ph has a nonzero unused bit (noncanonical Base64).",
		stateSecure, []string{"v=SDPP1; a=mldsa87; ph=" + setPadBit(fp, len(fp)-3, b64Std)}, nil, statusUnable, 1, 0)
	add("malformed-trailing-space", "The key record followed by a space.",
		stateSecure, []string{line + " "}, nil, statusUnable, 1, 0)
	add("malformed-extra-tag", "The key record followed by an extra tag.",
		stateSecure, []string{line + "; x=1"}, nil, statusUnable, 1, 0)
	add("malformed-bare-version", "The only candidate is v=SDPP1 alone.",
		stateSecure, []string{"v=SDPP1"}, nil, statusUnable, 1, 0)
	add("two-identical-candidates", "Two TXT records with the same key record line are ambiguous.",
		stateSecure, []string{line, line}, nil, statusUnable, 1, 0)
	add("two-candidates-one-malformed", "The key record and a malformed candidate v=SDPP1;junk are ambiguous.",
		stateSecure, []string{line, "v=SDPP1;junk"}, nil, statusUnable, 1, 0)
	add("uppercase-tag-not-candidate", "A V=SDPP1 record is not a candidate, so no key record exists.",
		stateSecure, []string{"V=SDPP1; a=mldsa87; ph=" + fp}, nil, statusUnable, 1, 0)
	add("sdpp10-not-candidate", "A v=SDPP10 record is not a candidate; the key record next to it verifies.",
		stateSecure, []string{"v=SDPP10; a=mldsa87; ph=" + fp, line}, nil, statusDNSSEC, 1, 0)
	add("unrelated-txt-ignored", "An unrelated TXT record next to the key record is ignored.",
		stateSecure, []string{"google-site-verification=sdpp-test", line}, nil, statusDNSSEC, 1, 0)

	// The content check comes before any lookup.
	add("digest-mismatch", "The vector record over modified content: Invalid, without a lookup.",
		stateSecure, []string{line}, nil, statusInvalid, 0, 0).ContentHex = hex.EncodeToString([]byte("Hello, SDPP?\n"))

	return &dnsFile{
		Protocol: protocol,
		Description: "Key-record and publisher HTTPS outcomes for the mldsa87-detached vector of " +
			"sdpp-test-vectors-02.json: verify its record (or content_hex) with witnesses disabled. Simulate each " +
			"independent resolver returning dns_state and dns_txt at dns_owner (state error makes it fail). Count " +
			"distinct owners, not operators. Opt in to fetchHttpsKey returning https_body (failing when " +
			"null). redirect_cases test redirectAllowed. Generated by libraries/go/cmd/sdpp-vectors.",
		Caveat:        caveat,
		Vector:        "mldsa87-detached",
		DNSOwner:      "key1._sdpp.example.org",
		Cases:         cases,
		WireCases:     buildWireCases(line),
		RedirectCases: buildRedirectCases(),
	}
}

type wireCase struct {
	ID     string `json:"id"`
	Wire   string `json:"wire_base64"`
	Expect string `json:"expect"`
}

// Classify the initial TXT response. Absence of AD alone is not proof of an unsigned delegation.
func buildWireCases(line string) []wireCase {
	const owner = "key1._sdpp.example.org."
	var cases []wireCase
	add := func(id, want string, edit func(*dns.Msg)) {
		q := new(dns.Msg).SetQuestion(owner, dns.TypeTXT)
		q.Id = 0
		m := new(dns.Msg).SetReply(q)
		m.RecursionAvailable, m.AuthenticatedData = true, true
		m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{line[:6], line[6:]}}}
		if edit != nil {
			edit(m)
		}
		wire, err := m.Pack()
		must(err)
		cases = append(cases, wireCase{id, b64(wire), want})
	}
	add("ad", stateSecure, nil)
	add("no-ad", stateIndeterminate, func(m *dns.Msg) { m.AuthenticatedData = false })
	add("checking-disabled", stateError, func(m *dns.Msg) { m.CheckingDisabled = true })
	add("truncated", stateError, func(m *dns.Msg) { m.Truncated = true })
	add("no-recursion", stateError, func(m *dns.Msg) { m.RecursionAvailable = false })
	add("wrong-question", stateError, func(m *dns.Msg) { m.Question[0].Name = "other.example.org." })
	add("servfail", stateError, func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure })
	ede := func(code uint16) func(*dns.Msg) {
		return func(m *dns.Msg) {
			m.SetEdns0(1232, true)
			m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: code}}
		}
	}
	add("ede-bogus", stateError, ede(6))
	add("ede-synthesized", stateSecure, ede(29))
	return cases
}

func buildRedirectCases() []redirectCase {
	const www = "https://www.example.org/.well-known/sdpp/{stem}.json"
	key := key87()
	paths := strings.NewReplacer("{stem}", fileStem(key), "{other}", fileStem(key65()))
	follow, reject := "follow", "reject"
	c := func(domain string, status int, location, expect string) redirectCase {
		return redirectCase{Domain: domain, Selector: "key1", PH: key.fingerprint(), Status: status, Location: paths.Replace(location), Expect: expect}
	}
	return []redirectCase{
		c("example.org", 301, www, follow),
		c("example.org", 302, www, follow),
		c("example.org", 307, www, follow),
		c("example.org", 308, www, follow),
		c("example.org", 303, www, reject),
		c("example.org", 300, www, reject),
		c("example.org", 301, "https://www.example.org:443/.well-known/sdpp/{stem}.json", follow),
		c("example.org", 301, "//www.example.org/.well-known/sdpp/{stem}.json", follow),
		c("www.example.org", 301, "https://example.org/.well-known/sdpp/{stem}.json", follow),
		c("www.example.org", 301, "https://www.www.example.org/.well-known/sdpp/{stem}.json", reject),
		c("www.org", 301, "https://org/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://example.org/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://example.net/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://www.example.org.evil.example/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "http://www.example.org/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://www.example.org:8443/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://www.example.org/.well-known/sdpp/{stem}.json?x=1", reject),
		c("example.org", 301, "https://www.example.org/.well-known/sdpp/{stem}.json#x", reject),
		c("example.org", 301, "https://user@www.example.org/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, "https://www.example.org/.well-known/sdpp/{other}.json", reject),
		c("example.org", 301, "https://www.example.org/.well-known/sdpp/{stem}.txt", reject),
		c("example.org", 301, "https://www.example.org/.well-known/sdpp/{stem}.pub", reject),
		c("example.org", 301, "https://www.example.org/", reject),
		// Scheme and host compare case-insensitively (RFC 3986 Sections 3.1 and 3.2.2); the path does not.
		c("example.org", 301, "HTTPS://WWW.Example.ORG/.well-known/sdpp/{stem}.json", follow),
		c("example.org", 301, "https://www.example.org/.WELL-KNOWN/sdpp/{stem}.json", reject),
		// A Location is an ASCII URI-reference: no Unicode case folding (U+212A KELVIN SIGN lowercases to "k") and no
		// backslash-as-slash parsing.
		c("kiwi.example", 301, "https://www.\u212aiwi.example/.well-known/sdpp/{stem}.json", reject),
		c("example.org", 301, `https:\\www.example.org\.well-known\sdpp\{stem}.json`, reject),
	}
}
