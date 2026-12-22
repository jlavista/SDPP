package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"maps"
	"strings"
)

type negativeFile struct {
	Protocol    string         `json:"protocol"`
	Description string         `json:"description"`
	Caveat      string         `json:"caveat"`
	Cases       []negativeCase `json:"cases"`
}

type dnsAnswer struct {
	State string   `json:"state"`
	TXT   []string `json:"txt"`
}

type generateRecipe struct {
	BaseRecord string `json:"base_record"`
	Lines      int    `json:"lines"`
	TSTFill    int    `json:"tst_fill"`
}

type negativeCase struct {
	ID            string `json:"id"`
	Description   string `json:"description"`
	ContentBase64 string `json:"content_base64"`
	Filename      string `json:"filename"`
	// SidecarBase64 is a JSON string, null for an embedded file, or omitted when Generate is set.
	SidecarBase64        json.RawMessage      `json:"sidecar_base64,omitempty"`
	Generate             *generateRecipe      `json:"generate,omitempty"`
	DNS                  map[string]dnsAnswer `json:"dns"`
	HTTPS                map[string]string    `json:"https"`
	Algorithms           []string             `json:"algorithms"`
	Expect               []string             `json:"expect"`
	ExpectReasonContains string               `json:"expect_reason_contains,omitempty"`
	ExpectKeyLookups     int                  `json:"expect_key_lookups"`
}

const (
	b64Std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// setPadBit returns s with the lowest unused bit of the Base64 character at i set, which makes the
// encoding noncanonical without changing the decoded octets of a lenient decoder.
func setPadBit(s string, i int, alphabet string) string {
	idx := strings.IndexByte(alphabet, s[i])
	check(idx >= 0 && idx&1 == 0, "character %q at %d has no free low bit", s[i], i)
	return s[:i] + string(alphabet[idx|1]) + s[i+1:]
}

func statuses(status string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = status
	}
	return out
}

func sidecarJSON(lines ...string) json.RawMessage {
	s := ""
	for _, l := range lines {
		s += l + "\n"
	}
	return rawSidecar(s)
}

func rawSidecar(s string) json.RawMessage {
	return json.RawMessage(`"` + b64([]byte(s)) + `"`)
}

// pngWithChunk inserts a chunk directly before IEND.
func pngWithChunk(png []byte, ctype string, payload []byte) []byte {
	iend := len(png) - 12
	check(iend > 8 && string(png[iend+4:iend+8]) == "IEND", "sample.png does not end with IEND")
	chunk := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	chunk = append(append(chunk, ctype...), payload...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	out := append([]byte(nil), png[:iend]...)
	return append(append(out, chunk...), png[iend:]...)
}

type negatives struct {
	dns   map[string]dnsAnswer
	cases []negativeCase
}

func (n *negatives) add(c negativeCase) {
	if c.ContentBase64 == "" {
		c.ContentBase64 = b64(helloContent)
	}
	if c.Filename == "" {
		c.Filename = helloFilename
	}
	if c.DNS == nil {
		c.DNS = n.dns
	}
	if c.HTTPS == nil {
		c.HTTPS = map[string]string{}
	}
	n.cases = append(n.cases, c)
}

// lines adds a detached case over helloContent.
func (n *negatives) lines(id, description string, lines []string, expect []string, lookups int) {
	n.add(negativeCase{ID: id, Description: description, SidecarBase64: sidecarJSON(lines...), Expect: expect,
		ExpectKeyLookups: lookups})
}

func (n *negatives) generated(id, description, base string, lines, tstFill int, expect []string, lookups int) {
	n.add(negativeCase{ID: id, Description: description,
		Generate: &generateRecipe{BaseRecord: base, Lines: lines, TSTFill: tstFill}, Expect: expect,
		ExpectKeyLookups: lookups})
}

func buildNegativeVectors(g *gen) any {
	k87, k65 := key87(), key65()
	other87 := newMLKey("mldsa87", seedFrom(0x40))
	r87 := newRec(k87, exampleDomain, "key1", referenceTime, "", helloContent)
	sig87 := k87.sign(signingInput("detached", r87.unsigned()))
	line87 := r87.unsigned() + b64(sig87)
	r65 := newRec(k65, exampleDomain, "key2", referenceTime, helloSourceURL, helloContent)
	line65 := r65.signed(k65, "detached")
	b87 := b64(sig87)

	n := &negatives{dns: map[string]dnsAnswer{
		"key1._sdpp.example.org": {stateSecure, []string{k87.dnsLine()}},
		"key2._sdpp.example.org": {stateSecure, []string{k65.dnsLine()}},
	}}
	ok := []string{statusDNSSEC}
	invalid := []string{statusInvalid}
	unable := []string{statusUnable}

	// mod returns the reference record with one change, signed by the reference key, so that the change is
	// the only defect.
	mod := func(change func(r *rec)) string {
		r := r87
		change(&r)
		return r.signed(k87, "detached")
	}
	// withSig returns the reference record with another b value.
	withSig := func(b string) string { return r87.unsigned() + b }

	// --- Algorithm names ---
	unknown := mod(func(r *rec) { r.alg = "mldsa99" })
	n.lines("algorithm-unknown",
		"A well-formed algorithm name that the verifier does not implement (a=mldsa99) is Unable to verify, "+
			"without a lookup.",
		[]string{unknown}, unable, 0)
	n.lines("algorithm-unknown-32-characters",
		"A well-formed unknown algorithm name of the maximum 32 characters is Unable to verify, without a lookup.",
		[]string{mod(func(r *rec) { r.alg = "mldsa-0123456789abcdefghijklmnop" })}, unable, 0)
	n.lines("algorithm-33-characters",
		"An algorithm name of 33 characters does not match alg-name: Invalid.",
		[]string{mod(func(r *rec) { r.alg = "mldsa-0123456789abcdefghijklmnopq" })}, invalid, 0)
	n.lines("algorithm-uppercase", "An uppercase algorithm name (a=MLDSA87) does not match alg-name: Invalid.",
		[]string{mod(func(r *rec) { r.alg = "MLDSA87" })}, invalid, 0)
	n.lines("algorithm-empty", "An empty algorithm name does not match alg-name: Invalid.",
		[]string{mod(func(r *rec) { r.alg = "" })}, invalid, 0)
	n.lines("algorithm-digit-first", "An algorithm name starting with a digit (a=87mldsa) does not match "+
		"alg-name: Invalid.",
		[]string{mod(func(r *rec) { r.alg = "87mldsa" })}, invalid, 0)

	// --- Key and signature lengths ---
	n.lines("public-key-mldsa65-size-under-mldsa87",
		"a=mldsa87 with a 1952-octet (ML-DSA-65 size) public key: Invalid.",
		[]string{mod(func(r *rec) { r.pk = b64(k65.pk) })}, invalid, 0)
	r65big := r65
	r65big.pk = b64(k87.pk)
	n.lines("public-key-mldsa87-size-under-mldsa65",
		"a=mldsa65 with a 2592-octet (ML-DSA-87 size) public key: Invalid.",
		[]string{r65big.signed(k65, "detached")}, invalid, 0)
	n.lines("signature-one-octet-short", "The reference record with its signature shortened to 4626 octets: Invalid.",
		[]string{withSig(b64(sig87[:len(sig87)-1]))}, invalid, 0)
	n.lines("signature-one-octet-long", "The reference record with one octet appended to its signature (4628 "+
		"octets): Invalid.",
		[]string{withSig(b64(append(append([]byte(nil), sig87...), 0)))}, invalid, 0)
	n.lines("digest-32-octets", "bh holds a 32-octet SHA-256 digest instead of a 64-octet SHA-512 digest: Invalid.",
		[]string{mod(func(r *rec) { r.bh = b64(sha256Of(helloContent)) })}, invalid, 0)

	// --- Base64 ---
	n.lines("signature-nonzero-pad-bits",
		"The signature's last Base64 character has a nonzero unused bit (noncanonical Base64): Invalid.",
		[]string{withSig(setPadBit(b87, len(b87)-3, b64Std))}, invalid, 0)
	i := strings.IndexAny(b87, "+/")
	check(i >= 0, "the reference signature has no + or /")
	urlB := b87[:i] + map[byte]string{'+': "-", '/': "_"}[b87[i]] + b87[i+1:]
	n.lines("signature-base64url-alphabet",
		"The signature uses the URL-safe Base64 alphabet for one character: Invalid.",
		[]string{withSig(urlB)}, invalid, 0)
	n.lines("signature-missing-padding", "The signature without its == padding: Invalid.",
		[]string{withSig(strings.TrimRight(b87, "="))}, invalid, 0)

	// --- Signature and signed fields ---
	flipped := append([]byte(nil), sig87...)
	flipped[0] ^= 0x01
	n.lines("signature-bit-flipped", "The reference record with one signature bit flipped: Invalid, without a "+
		"lookup.",
		[]string{withSig(b64(flipped))}, invalid, 0)
	n.add(negativeCase{ID: "content-modified",
		Description:   "The reference record over modified content (\"Hello, SDPP?\\n\"): Invalid, without a lookup.",
		ContentBase64: b64([]byte("Hello, SDPP?\n")), SidecarBase64: sidecarJSON(line87), Expect: invalid})
	changedT := r87
	changedT.t = "1795284001"
	n.lines("time-modified", "The reference record with t changed after signing: Invalid.",
		[]string{changedT.unsigned() + b87}, invalid, 0)
	changedD := r87
	changedD.domain = "example.com"
	n.lines("domain-modified", "The reference record with d changed to example.com after signing: Invalid, "+
		"without a lookup.",
		[]string{changedD.unsigned() + b87}, invalid, 0)
	changedP := r87
	changedP.pk = b64(other87.pk)
	n.lines("public-key-substituted",
		"The reference record with p replaced by another ML-DSA-87 key after signing: Invalid.",
		[]string{changedP.unsigned() + b87}, invalid, 0)
	n.lines("binding-pdf-in-sidecar",
		"A record signed with binding pdf presented as a detached sidecar: Invalid.",
		[]string{r87.signed(k87, "pdf")}, invalid, 0)

	// --- Timestamp fields (verify runs with tsaRoots null) ---
	n.lines("wit-url", "A witness locator is not a URL.",
		[]string{line87 + "; wit=perma:https://example.org/"}, invalid, 0)
	n.lines("wit-bad-time", "The UTC locator is not a real date.",
		[]string{line87 + "; wit=ia:20260229120000"}, invalid, 0)
	n.lines("wit-five", "More than four witness pointers.",
		[]string{line87 + strings.Repeat("; wit=perma:AB12-CD34", 5)}, invalid, 0)
	n.lines("tst-garbage-not-checked",
		"The reference record with tst=AAAA. Timestamps are not checked, so the record verifies.",
		[]string{line87 + "; tst=AAAA"}, ok, 1)
	n.lines("tst-four", "The reference record with four tst fields: within the limit, verifies.",
		[]string{line87 + strings.Repeat("; tst=AAAA", 4)}, ok, 1)
	n.lines("tst-five", "The reference record with five tst fields: Invalid.",
		[]string{line87 + strings.Repeat("; tst=AAAA", 5)}, invalid, 0)
	n.lines("tst-empty", "The reference record with an empty tst value: Invalid.",
		[]string{line87 + "; tst="}, invalid, 0)
	n.lines("tst-with-space", "A tst value containing a space: Invalid.",
		[]string{line87 + "; tst=AA AA"}, invalid, 0)

	// --- Sidecar framing ---
	n.add(negativeCase{ID: "sidecar-crlf", Description: "The reference record ending in CRLF: Invalid.",
		SidecarBase64: rawSidecar(line87 + "\r\n"), Expect: invalid})
	n.add(negativeCase{ID: "sidecar-missing-final-lf", Description: "The reference record without its final LF: Invalid.",
		SidecarBase64: rawSidecar(line87), Expect: invalid})
	n.add(negativeCase{ID: "sidecar-empty", Description: "An explicitly supplied empty sidecar is invalid framing, " +
		"not unsigned: Invalid.",
		SidecarBase64: rawSidecar(""), Expect: invalid})
	n.add(negativeCase{ID: "sidecar-blank-line", Description: "The reference record followed by a blank line: Invalid.",
		SidecarBase64: rawSidecar(line87 + "\n\n"), Expect: invalid})

	// --- Records, lines and file size ---
	n.generated("records-16", "16 copies of the reference record: within the limit, all verify with one lookup.",
		line87, 16, 0, statuses(statusDNSSEC, 16), 1)
	n.generated("records-17", "17 copies of the reference record: one Invalid result, no lookup.",
		line87, 17, 0, invalid, 0)
	fill := func(lineLen int) int { return lineLen - len(line87) - len("; tst=") }
	n.generated("line-131072-octets", "A record line of exactly 131072 octets (one tst field of A characters): "+
		"verifies.",
		line87, 1, fill(131072), ok, 1)
	n.generated("line-131073-octets", "A record line of 131073 octets: Invalid.",
		line87, 1, fill(131073), invalid, 0)
	n.generated("sidecar-1048576-octets", "Eight lines of 131071 octets plus LF: exactly 1048576 octets, all verify.",
		line87, 8, fill(131071), statuses(statusDNSSEC, 8), 1)
	n.generated("sidecar-1048584-octets", "Eight lines of 131072 octets plus LF: 1048584 octets, Invalid.",
		line87, 8, fill(131072), invalid, 0)

	// An unknown algorithm whose signed part is exactly 65536 octets, then 65537 (one more digit in t).
	big := r87
	big.alg = "mldsa99"
	bigKey := make([]byte, 44409)
	for j := range bigKey {
		bigKey[j] = byte(j * 7)
	}
	big.pk = b64(bigKey)
	bigLine := big.signed(k87, "detached")
	check(len(bigLine) == 65536, "signed part has %d octets", len(bigLine))
	n.lines("signed-part-65536-unknown-algorithm",
		"An unknown algorithm (a=mldsa99) with a 44409-octet key, so that the signed part is exactly 65536 octets: "+
			"Unable to verify.",
		[]string{bigLine}, unable, 0)
	big.t = "17952840000"
	bigLine = big.signed(k87, "detached")
	check(len(bigLine) == 65537, "signed part has %d octets", len(bigLine))
	n.lines("signed-part-65537-unknown-algorithm",
		"The same with t one digit longer, so that the signed part is 65537 octets: Invalid.",
		[]string{bigLine}, invalid, 0)

	// --- Source URI ---
	source := func(uri string) func(r *rec) {
		return func(r *rec) { r.u = base64.RawURLEncoding.EncodeToString([]byte(uri)) }
	}
	long := "https://example.org/" + strings.Repeat("a", 2028)
	n.lines("source-2048-octets", "u decodes to a URI of exactly 2048 octets: verifies.",
		[]string{mod(source(long))}, ok, 1)
	n.lines("source-2049-octets", "u decodes to a URI of 2049 octets: Invalid.",
		[]string{mod(source(long + "a"))}, invalid, 0)
	u := base64.RawURLEncoding.EncodeToString([]byte(helloSourceURL))
	n.lines("source-nonzero-pad-bits", "u with a nonzero unused bit in its last character (noncanonical): Invalid.",
		[]string{mod(func(r *rec) { r.u = setPadBit(u, len(u)-1, b64URL) })}, invalid, 0)
	n.lines("source-padded", "u with = padding: Invalid.",
		[]string{mod(func(r *rec) { r.u = base64.URLEncoding.EncodeToString([]byte(helloSourceURL)) })}, invalid, 0)
	n.lines("source-userinfo", "u decodes to a URI with userinfo: Invalid.",
		[]string{mod(source("https://user@example.org/files/hello.txt"))}, invalid, 0)
	n.lines("source-ftp", "u decodes to an ftp URI: Invalid.",
		[]string{mod(source("ftp://example.org/files/hello.txt"))}, invalid, 0)
	n.lines("source-relative", "u decodes to a relative reference: Invalid.",
		[]string{mod(source("/files/hello.txt"))}, invalid, 0)

	// --- Domain, selector and time syntax ---
	domain := func(d string) func(r *rec) { return func(r *rec) { r.domain = d } }
	n.lines("domain-uppercase", "d=Example.org: Invalid.", []string{mod(domain("Example.org"))}, invalid, 0)
	n.lines("domain-reserved-ldh", "Reserved hyphens at positions 3-4 require a valid A-label.",
		[]string{mod(domain("ab--cd.example"))}, invalid, 0)
	n.lines("domain-unicode-wire", "A Unicode domain in the record is not canonical ASCII.",
		[]string{mod(domain("fa\u00df.example"))}, invalid, 0)
	n.lines("domain-mixed-case-ace", "Do not case-fold received A-labels.",
		[]string{mod(domain("xn--Fa-hia.example"))}, invalid, 0)
	n.lines("domain-mixed-bidi", "An A-label mixing LTR and RTL characters in violation of RFC 5893.",
		[]string{mod(domain("xn--a-0hc.example"))}, invalid, 0)
	n.lines("domain-bidi-sibling", "A digit-only sibling is not an LTR label under the domain-wide Bidi rule.",
		[]string{mod(domain("123.xn--4db.example"))}, invalid, 0)
	n.lines("domain-beyond-unicode-15", "U+1C8A is unassigned in the pinned Unicode 15.0 repertoire.",
		[]string{mod(domain("xn--d4f.example"))}, invalid, 0)
	n.lines("domain-contexto-dot", "U+00B7 is allowed only between two lowercase l characters.",
		[]string{mod(domain("xn--a-fda.example"))}, invalid, 0)
	n.lines("domain-contexto-katakana", "U+30FB requires Han, Hiragana or Katakana in the same label.",
		[]string{mod(domain("xn--a-iju.example"))}, invalid, 0)
	n.lines("domain-single-label", "d=localhost (one label): Invalid.", []string{mod(domain("localhost"))}, invalid, 0)
	n.lines("domain-trailing-dot", "d=example.org. (trailing dot): Invalid.",
		[]string{mod(domain("example.org."))}, invalid, 0)
	n.lines("domain-idna-zwj", "ZWJ without a preceding virama is invalid.",
		[]string{mod(domain("xn--ab-m1t.example"))}, invalid, 0)
	n.lines("domain-idna-zwnj", "ZWNJ outside a joining context is invalid.",
		[]string{mod(domain("xn--ab-j1t.example"))}, invalid, 0)
	n.lines("domain-idna-symbol", "IDNA2008 rejects an A-label encoding an emoji even if UTS 46 accepts it.",
		[]string{mod(domain("xn--ls8h.example"))}, invalid, 0)
	n.lines("domain-ipv4", "d=192.0.2.1 (an IP literal; numeric top-level label): Invalid.",
		[]string{mod(domain("192.0.2.1"))}, invalid, 0)
	n.lines("domain-label-64-octets", "A 64-octet label in d: Invalid.",
		[]string{mod(domain(strings.Repeat("a", 64) + ".org"))}, invalid, 0)
	d242 := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." +
		strings.Repeat("d", 59)
	owner253 := "key1._sdpp." + d242
	check(len(owner253) == 253, "owner has %d octets", len(owner253))
	dns253 := maps.Clone(n.dns)
	dns253[owner253] = dnsAnswer{stateSecure, []string{k87.dnsLine()}}
	n.add(negativeCase{ID: "domain-owner-253-octets",
		Description:   "d of 242 octets, so that the owner name key1._sdpp.<d> is exactly 253 octets: verifies.",
		SidecarBase64: sidecarJSON(mod(domain(d242))), DNS: dns253, Expect: ok, ExpectKeyLookups: 1})
	n.lines("domain-owner-254-octets", "d of 243 octets, so that the owner name is 254 octets: Invalid.",
		[]string{mod(domain(d242 + "d"))}, invalid, 0)
	n.lines("selector-underscore", "s=key_1: Invalid.", []string{mod(func(r *rec) { r.selector = "key_1" })},
		invalid, 0)
	n.lines("time-leading-zero", "t=01795284000: Invalid.", []string{mod(func(r *rec) { r.t = "01795284000" })},
		invalid, 0)
	n.lines("time-maximum", "t=253402300799, the largest allowed value: verifies.",
		[]string{mod(func(r *rec) { r.t = "253402300799" })}, ok, 1)
	n.lines("time-too-large", "t=253402300800: Invalid.", []string{mod(func(r *rec) { r.t = "253402300800" })},
		invalid, 0)

	// --- Local policy ---
	n.add(negativeCase{ID: "policy-refuses-mldsa65",
		Description:   "Local policy accepts only mldsa87; the mldsa65 vector record is Unable to verify, without a lookup.",
		SidecarBase64: sidecarJSON(line65), Algorithms: []string{"mldsa87"}, Expect: unable,
		ExpectReasonContains: "policy"})
	n.add(negativeCase{ID: "policy-accepts-mldsa87",
		Description:   "Local policy accepts only mldsa87; the reference record verifies.",
		SidecarBase64: sidecarJSON(line87), Algorithms: []string{"mldsa87"}, Expect: ok, ExpectKeyLookups: 1})

	// --- Several records ---
	other := mod(domain("other.example"))
	both := maps.Clone(n.dns)
	both["key1._sdpp.other.example"] = dnsAnswer{stateSecure, []string{k87.dnsLine()}}
	n.add(negativeCase{ID: "two-domains", Description: "Independent authorizations by two domains.",
		SidecarBase64: sidecarJSON(line87, other), DNS: both, Expect: statuses(statusDNSSEC, 2), ExpectKeyLookups: 2})
	n.add(negativeCase{ID: "other-domain-invalid", Description: "A bad signature from another domain remains visible.",
		SidecarBase64: sidecarJSON(other, withSig(b64(flipped))), DNS: both,
		Expect: []string{statusDNSSEC, statusInvalid}, ExpectKeyLookups: 1})
	revoked := maps.Clone(n.dns)
	revoked["key2._sdpp.example.org"] = dnsAnswer{stateSecure, []string{"v=SDPP1; a=mldsa65; ph="}}
	n.add(negativeCase{ID: "same-domain-revoked", Description: "The second selector is revoked, not the first.",
		SidecarBase64: sidecarJSON(line87, line65), DNS: revoked,
		Expect: []string{statusDNSSEC, statusRevoked}, ExpectKeyLookups: 2})
	next := mod(func(r *rec) { r.t = "1795284001" })
	n.lines("mixed-valid-and-bad-signature",
		"The reference record and a second record with a flipped signature bit: each is reported.",
		[]string{line87, withSig(b64(flipped))}, []string{statusDNSSEC, statusInvalid}, 1)
	n.lines("same-key-deduplicated", "Two records with the same key: one lookup.",
		[]string{line87, next}, statuses(statusDNSSEC, 2), 1)
	n.lines("two-keys", "Records under key1 (mldsa87) and key2 (mldsa65): two lookups.",
		[]string{line87, line65}, statuses(statusDNSSEC, 2), 2)
	n.lines("future-version-and-valid", "A version 2 line does not suppress the valid record after it.",
		[]string{"v=2; future", line87}, []string{statusUnable, statusDNSSEC}, 1)
	n.lines("unknown-algorithm-and-valid", "A record with an unknown algorithm does not suppress the valid record.",
		[]string{unknown, line87}, []string{statusUnable, statusDNSSEC}, 1)

	// --- Embedded ---
	png := g.input("sample.png")
	pngRec := newRec(k87, exampleDomain, "key1", referenceTime, "", png).signed(k87, "detached")
	n.add(negativeCase{ID: "png-detached-binding",
		Description: "sample.png with an sdPP chunk holding a record over the PNG's C signed with binding detached " +
			"instead of png: Invalid.",
		ContentBase64: b64(pngWithChunk(png, "sdPP", []byte(pngRec+"\n"))), Filename: "sample.png",
		SidecarBase64: json.RawMessage("null"), Expect: invalid})

	return &negativeFile{
		Protocol: protocol,
		Description: "SDPP negative and boundary cases. Run verify over content_base64 with the sidecar (or the " +
			"generate recipe, or the embedded signature when sidecar_base64 is null), the dns and https hooks, " +
			"the algorithms policy and tsaRoots null, and compare the statuses in record order and the number " +
			"of key lookups. Every record is signed by the test-vector keys unless the case says otherwise. " +
			"Generated by libraries/go/cmd/sdpp-vectors.",
		Caveat: caveat,
		Cases:  n.cases,
	}
}
