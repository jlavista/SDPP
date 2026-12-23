package sdpp

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Size limits (draft-lavista-sdpp-00, "Size limits"). A record or file exceeding one is Invalid.
const (
	// MaxSignedPart is the maximum length in octets of a record's signed part, from "v=" through the
	// end of the b value.
	MaxSignedPart = 65536
	// MaxRecordLine is the maximum length in octets of one record line, including every tst field and
	// excluding binding framing and the line end.
	MaxRecordLine = 131072
	// MaxTimestamps is the maximum number of tst fields per record.
	MaxTimestamps = 4
	// MaxRecords is the maximum number of records per file.
	MaxRecords = 16
	// MaxSDPPData is the maximum number of octets of SDPP data per file: all record lines, their line
	// ends and the binding's framing.
	MaxSDPPData = 1048576
	// MaxSourceURI is the maximum length in octets of the decoded u= source URI.
	MaxSourceURI = 2048
	// MaxLookups is the maximum number of distinct DNS owner names a verifier looks up per file.
	MaxLookups = 16
	// MaxHTTPSKeyFile is the maximum size in octets of the publisher HTTPS key file.
	MaxHTTPSKeyFile = 256
)

// Signature algorithm names (the registry of draft-lavista-sdpp-00).
const (
	// AlgorithmMLDSA65 is pure ML-DSA-65 (FIPS 204): 1952-octet public key, 3309-octet signature.
	AlgorithmMLDSA65 = "mldsa65"
	// AlgorithmMLDSA87 is pure ML-DSA-87 (FIPS 204): 2592-octet public key, 4627-octet signature.
	AlgorithmMLDSA87 = "mldsa87"
	// DefaultAlgorithm is the algorithm of GenerateKey("") and RevocationTXTRecord("").
	DefaultAlgorithm = AlgorithmMLDSA87
)

// Algorithms lists the supported algorithm names, default first.
var Algorithms = []string{AlgorithmMLDSA87, AlgorithmMLDSA65}

// Verification status strings (exact text).
const (
	StatusVerifiedDNSSEC       = "Verified (DNSSEC)"
	StatusVerifiedDNSHTTPS     = "Verified (DNS + HTTPS)"
	StatusVerifiedDNS          = "Verified (DNS, 3 resolvers)"
	StatusVerifiedPublicRecord = "Verified (DNS + public record)"
	StatusInvalid              = "Invalid"
	StatusRevoked              = "Revoked"
	StatusUnableToVerify       = "Unable to verify"
	StatusUnsigned             = "Unsigned"
	maxTimestamp               = 253402300799
	identityEncodingFirst      = 0x01
	detachedBinding            = "detached"
	answerSecure               = "secure"
	answerInsecure             = "insecure"
	answerIndeterminate        = "indeterminate"
	evidenceAbsent             = "absent"
	evidenceNotChecked         = "not checked"
	evidenceUntrusted          = "untrusted"
	evidenceTrusted            = "trusted"
	defaultResolverProvider    = "cloudflare"
)

// algorithm describes one supported signature algorithm.
type algorithm struct {
	name         string
	params       mldsa.Parameters
	oidByte      byte // last arc of id-ml-dsa-*: 2.16.840.1.101.3.4.3.<oidByte>
	k, l         byte // FIPS 204 matrix dimensions
	expandedSize int  // FIPS 204 expanded private key length
}

var algorithmTable = []*algorithm{
	{name: AlgorithmMLDSA87, params: mldsa.MLDSA87(), oidByte: 19, k: 8, l: 7, expandedSize: 4896},
	{name: AlgorithmMLDSA65, params: mldsa.MLDSA65(), oidByte: 18, k: 6, l: 5, expandedSize: 4032},
}

func lookupAlgorithm(name string) *algorithm {
	for _, a := range algorithmTable {
		if a.name == name {
			return a
		}
	}
	return nil
}

func algorithmByOID(last byte) *algorithm {
	for _, a := range algorithmTable {
		if a.oidByte == last {
			return a
		}
	}
	return nil
}

// b64Text matches padded Base64 of at least one octet (ABNF b64text).
const b64Text = `(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)`

var (
	labelRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	numericRe = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)
	versionRe = regexp.MustCompile(`^v=([1-9][0-9]{0,3})(?:; [ -~]+)?$`)
	recordRe  = regexp.MustCompile(`^v=1; a=([a-z][a-z0-9-]{0,31}); d=([a-z0-9.-]+); s=([a-z0-9-]+); ` +
		`p=(` + b64Text + `); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; ` +
		`bh=([A-Za-z0-9+/]{86}==); b=(` + b64Text + `)$`)
	keyRecordRe = regexp.MustCompile(`^v=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?$`)
	evidenceRe  = regexp.MustCompile(`^([a-z][a-z0-9-]{0,15})=([!-:<-~]+)$`)
	bindingRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Evidence tail limits: at most maxEvidence unsigned fields after b=, of which at most MaxTimestamps
// are tst and at most maxDNSEvidence dns.
const (
	maxEvidence    = 8
	maxDNSEvidence = 1
)

// signedNames are the field names of the signed part, which an evidence field never uses.
var signedNames = map[string]bool{"v": true, "a": true, "d": true, "s": true, "p": true, "t": true, "u": true, "bh": true, "b": true}

func printable(line []byte) bool {
	if len(line) == 0 {
		return false
	}
	for _, c := range line {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func b64(data []byte) string { return base64.StdEncoding.EncodeToString(data) }

// decode64 decodes canonical padded Base64; size < 0 means any length.
func decode64(value string, size int) ([]byte, error) {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return nil, formatErr("Invalid Base64")
		}
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, formatErr("Invalid Base64")
	}
	if (size >= 0 && len(raw) != size) || b64(raw) != value {
		return nil, formatErr("Wrong length or noncanonical Base64")
	}
	return raw, nil
}

var idnaProfile = idna.New(idna.ValidateForRegistration())

// InputDomain maps user input, never received records, to the canonical ASCII name.
func InputDomain(input string) (string, error) {
	d, err := idna.Lookup.ToASCII(strings.TrimSpace(input))
	if err != nil {
		return "", formatErr("Invalid IDNA domain")
	}
	d = strings.TrimSuffix(d, ".")
	if _, err := owner(d, "a"); err != nil {
		return "", err
	}
	return d, nil
}

// DisplayDomain keeps the wire spelling first and bidi-isolates the Unicode display form.
// It must never be used for a lookup or identity comparison.
func DisplayDomain(domain string) string {
	if !strings.Contains(domain, "xn--") {
		return domain
	}
	if _, err := owner(domain, "a"); err != nil {
		return domain
	}
	decoded, err := idnaProfile.ToUnicode(domain)
	if err != nil || decoded == domain {
		return domain
	}
	display := domain + " (\u2068" + decoded + "\u2069)"
	for label := range strings.SplitSeq(decoded, ".") {
		var script *unicode.RangeTable
		for _, c := range label {
			for _, candidate := range []*unicode.RangeTable{unicode.Latin, unicode.Cyrillic, unicode.Greek, unicode.Arabic, unicode.Hebrew} {
				if unicode.Is(candidate, c) {
					if script != nil && script != candidate {
						return display + " - mixed scripts; check the ASCII spelling"
					}
					script = candidate
					break
				}
			}
		}
	}
	return display
}

// x/net/idna enforces joiners and bidi; also enforce the pinned repertoire and RFC 5892 CONTEXTO.
func validULabel(label string) bool {
	chars := []rune(label)
	var arabic, extended bool
	for i, r := range chars {
		if n, _ := slices.BinarySearch(idnaBoundaries, r+1); n%2 == 0 {
			return false
		}
		switch r {
		case 0xb7:
			if i == 0 || i+1 == len(chars) || chars[i-1] != 'l' || chars[i+1] != 'l' {
				return false
			}
		case 0x375:
			if i+1 == len(chars) || !unicode.Is(unicode.Greek, chars[i+1]) {
				return false
			}
		case 0x5f3, 0x5f4:
			if i == 0 || !unicode.Is(unicode.Hebrew, chars[i-1]) {
				return false
			}
		case 0x30fb:
			if !slices.ContainsFunc(chars, func(c rune) bool {
				return unicode.In(c, unicode.Han, unicode.Katakana, unicode.Hiragana)
			}) {
				return false
			}
		}
		arabic = arabic || r >= 0x660 && r <= 0x669
		extended = extended || r >= 0x6f0 && r <= 0x6f9
	}
	return !arabic || !extended
}

func owner(domain, selector string) (string, error) {
	labels := strings.Split(domain, ".")
	name := selector + "._sdpp." + domain
	ok := len(labels) >= 2 && len(name) <= 253 && labelRe.MatchString(selector)
	for _, l := range labels {
		ok = ok && labelRe.MatchString(l)
	}
	if !ok {
		return "", formatErr("Invalid domain or selector")
	}
	if numericRe.MatchString(labels[len(labels)-1]) {
		return "", formatErr("Signing domain cannot be a numeric host")
	}
	for _, l := range labels {
		if len(l) >= 4 && l[2:4] == "--" && !strings.HasPrefix(l, "xn--") {
			return "", formatErr("Reserved domain label")
		}
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			u, err := idnaProfile.ToUnicode(domain)
			if err != nil {
				return "", formatErr("Invalid IDNA domain")
			}
			for label := range strings.SplitSeq(u, ".") {
				if !validULabel(label) {
					return "", formatErr("Invalid IDNA domain")
				}
			}
			a, err := idnaProfile.ToASCII(u)
			if err != nil {
				return "", formatErr("Invalid IDNA domain")
			}
			if a != domain {
				return "", formatErr("Noncanonical IDNA domain")
			}
			break
		}
	}
	return name, nil
}

const (
	h16    = `[0-9A-Fa-f]{1,4}`
	decOct = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])`
	ipv4   = decOct + `\.` + decOct + `\.` + decOct + `\.` + decOct
	ls32   = `(?:` + h16 + `:` + h16 + `|` + ipv4 + `)`
	ipv6   = `(?:(?:` + h16 + `:){6}` + ls32 +
		`|::(?:` + h16 + `:){5}` + ls32 +
		`|(?:` + h16 + `)?::(?:` + h16 + `:){4}` + ls32 +
		`|(?:(?:` + h16 + `:){0,1}` + h16 + `)?::(?:` + h16 + `:){3}` + ls32 +
		`|(?:(?:` + h16 + `:){0,2}` + h16 + `)?::(?:` + h16 + `:){2}` + ls32 +
		`|(?:(?:` + h16 + `:){0,3}` + h16 + `)?::` + h16 + `:` + ls32 +
		`|(?:(?:` + h16 + `:){0,4}` + h16 + `)?::` + ls32 +
		`|(?:(?:` + h16 + `:){0,5}` + h16 + `)?::` + h16 +
		`|(?:(?:` + h16 + `:){0,6}` + h16 + `)?::)`
	ipvFuture = `[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+`
	pctEnc    = `%[0-9A-Fa-f]{2}`
	pchar     = `(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|` + pctEnc + `)`
	regName   = `(?:[A-Za-z0-9\-._~!$&'()*+,;=]|` + pctEnc + `)*`
)

var sourceRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*)://(\[(?:` + ipv6 + `|` + ipvFuture + `)\]|` + regName + `)(?::[0-9]*)?` +
	`(?:/` + pchar + `*)*(?:\?(?:` + pchar + `|[/?])*)?(?:#(?:` + pchar + `|[/?])*)?$`)

var ipvFutureLooseRe = regexp.MustCompile(`^v[a-fA-F0-9]+\.(?s:.+)$`)

// urlsplitRejects mirrors the ValueError cases of Python 3.12 urllib.parse.urlsplit.
func urlsplitRejects(uri string) bool {
	url := strings.TrimLeft(uri, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	if i := strings.IndexByte(url, ':'); i > 0 && (url[0] >= 'a' && url[0] <= 'z' || url[0] >= 'A' && url[0] <= 'Z') {
		ok := true
		for _, c := range url[:i] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
				ok = false
				break
			}
		}
		if ok {
			url = url[i+1:]
		}
	}
	netloc := ""
	if strings.HasPrefix(url, "//") {
		rest := url[2:]
		end := len(rest)
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			end = j
		}
		netloc = rest[:end]
		open, closed := strings.Contains(netloc, "["), strings.Contains(netloc, "]")
		if open != closed {
			return true
		}
		if open {
			hp := netloc[strings.LastIndex(netloc, "@")+1:]
			var host string
			if k := strings.IndexByte(hp, '['); k >= 0 {
				if k > 0 {
					return true
				}
				br := hp[k+1:]
				host = br
				port := ""
				if e := strings.IndexByte(br, ']'); e >= 0 {
					host, port = br[:e], br[e+1:]
				}
				if port != "" && !strings.HasPrefix(port, ":") {
					return true
				}
			} else {
				host = hp
				if e := strings.IndexByte(hp, ':'); e >= 0 {
					host = hp[:e]
				}
			}
			if strings.HasPrefix(host, "v") {
				if !ipvFutureLooseRe.MatchString(host) {
					return true
				}
			} else if !pyIPv6(host) {
				return true
			}
		}
	}
	if netloc != "" {
		for i := 0; i < len(netloc); i++ {
			if netloc[i] >= 0x80 {
				n := strings.NewReplacer("@", "", ":", "", "#", "", "?", "").Replace(netloc)
				n2 := norm.NFKC.String(n)
				return n != n2 && strings.ContainsAny(n2, "/?#@:")
			}
		}
	}
	return false
}

func pyIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6()
}

func checkSource(uri string) error {
	if urlsplitRejects(uri) {
		return formatErr("Invalid source URI")
	}
	for i := 0; i < len(uri); i++ {
		if uri[i] < '!' || uri[i] > '~' {
			return formatErr("Expected an absolute HTTP(S) source URI without userinfo")
		}
	}
	m := sourceRe.FindStringSubmatch(uri)
	if m == nil || m[2] == "" {
		return formatErr("Expected an absolute HTTP(S) source URI without userinfo")
	}
	scheme := strings.ToLower(m[1])
	if scheme != "http" && scheme != "https" {
		return formatErr("Expected an absolute HTTP(S) source URI without userinfo")
	}
	return nil
}

// Record is a parsed SDPP record line.
type Record struct {
	// Algorithm is the a= value, for example "mldsa87".
	Algorithm string
	Domain    string
	Selector  string
	PublicKey []byte
	Time      int64
	// Digest is the 64-octet SHA-512 content digest (bh).
	Digest    []byte
	Signature []byte
	// Source is the decoded u= URI, or "" when absent.
	Source string
	// TimestampTokens are the Base64 RFC 3161 tokens of the tst evidence fields, in order.
	TimestampTokens []string
	// Unsigned is R, the signed record text through "; b=".
	Unsigned string
	// Evidence is every unsigned evidence field after the b value, in wire order: tst, dns, kh and
	// unknown names alike.
	Evidence []EvidenceField
}

// EvidenceField is one unsigned "; name=value" field after a record's b value.
type EvidenceField struct {
	Name  string
	Value string
}

// evidenceTail splits a version 1 record line into the match of its signed part (through the b
// value) and its evidence fields: up to maxEvidence "; name=value" fields, at most MaxTimestamps tst
// and maxDNSEvidence dns. Other names, including kh, are kept but not interpreted here.
func evidenceTail(line string) ([]string, []EvidenceField, error) {
	signed, rest, tail := line, "", false
	if marker := strings.Index(line, "; b="); marker >= 0 {
		if i := strings.Index(line[marker+4:], "; "); i >= 0 {
			signed, rest, tail = line[:marker+4+i], line[marker+4+i+2:], true
		}
	}
	m := recordRe.FindStringSubmatch(signed)
	if m == nil {
		return nil, nil, formatErr("Malformed SDPP record")
	}
	if len(signed) > MaxSignedPart {
		return nil, nil, formatErr("Signed part exceeds 65536 octets")
	}
	evidence := []EvidenceField{}
	if !tail {
		return m, evidence, nil
	}
	fields := strings.Split(rest, "; ")
	if len(fields) > maxEvidence {
		return nil, nil, formatErr(fmt.Sprintf("More than %d evidence fields", maxEvidence))
	}
	tst, dnsFields, wit := 0, 0, 0
	for _, f := range fields {
		found := evidenceRe.FindStringSubmatch(f)
		if found == nil || signedNames[found[1]] {
			return nil, nil, formatErr("Malformed evidence field")
		}
		evidence = append(evidence, EvidenceField{found[1], found[2]})
		switch found[1] {
		case "tst":
			tst++
		case "dns":
			dnsFields++
		case "wit":
			wit++
			if wit > 4 {
				return nil, nil, formatErr("More than four wit fields")
			}
			if err := CheckWitnessPointer(found[2]); err != nil {
				return nil, nil, err
			}
		}
	}
	if tst > MaxTimestamps {
		return nil, nil, formatErr(fmt.Sprintf("More than %d tst fields", MaxTimestamps))
	}
	if dnsFields > maxDNSEvidence {
		return nil, nil, formatErr("More than one dns field")
	}
	return m, evidence, nil
}

// ParseRecord parses one record line with the strict version 1 grammar and limits. A well-framed
// future version returns an error matching ErrUnsupportedVersion; a well-formed record whose
// algorithm this library does not implement returns one matching ErrUnsupportedAlgorithm (both also
// match ErrUnsupported: Unable to verify). Every other problem matches ErrFormat (Invalid).
func ParseRecord(line string) (*Record, error) {
	r, err := parseRecord(line)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// parseRecord is ParseRecord, except that it also returns the record for an unsupported algorithm.
func parseRecord(line string) (*Record, error) {
	if len(line) > MaxRecordLine {
		return nil, formatErr("Record line exceeds 131072 octets")
	}
	v := versionRe.FindStringSubmatch(line)
	if v == nil {
		return nil, formatErr("Malformed version envelope")
	}
	if v[1] != "1" {
		return nil, unsupportedErr("Unsupported SDPP version " + v[1])
	}
	m, evidence, err := evidenceTail(line)
	if err != nil {
		return nil, err
	}
	signed := m[0]
	tokens := []string{}
	for _, f := range evidence {
		if f.Name == "tst" {
			tokens = append(tokens, f.Value)
		}
	}
	alg, domain, selector, p, ts, url, bh, sig := m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	t, _ := strconv.ParseInt(ts, 10, 64)
	if t > maxTimestamp {
		return nil, formatErr("Timestamp out of range")
	}
	source := ""
	if url != "" {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(url)
		if err != nil {
			if len(url)%4 == 1 {
				return nil, formatErr("Invalid source URI encoding")
			}
			return nil, formatErr("Noncanonical source URI encoding")
		}
		if len(raw) > MaxSourceURI {
			return nil, formatErr("Source URI exceeds 2048 octets")
		}
		for _, c := range raw {
			if c >= 0x80 {
				return nil, formatErr("Invalid source URI encoding")
			}
		}
		if err := checkSource(string(raw)); err != nil {
			return nil, err
		}
		source = string(raw)
	}
	digest, err := decode64(bh, sha512.Size)
	if err != nil {
		return nil, err
	}
	pub, err := decode64(p, -1)
	if err != nil {
		return nil, err
	}
	signature, err := decode64(sig, -1)
	if err != nil {
		return nil, err
	}
	r := &Record{Algorithm: alg, Domain: domain, Selector: selector, PublicKey: pub, Time: t, Digest: digest,
		Signature: signature, Source: source, TimestampTokens: tokens, Unsigned: signed[:len(signed)-len(sig)],
		Evidence: evidence}
	a := lookupAlgorithm(alg)
	if a == nil {
		return r, algorithmErr("Unsupported signature algorithm " + alg)
	}
	if len(pub) != a.params.PublicKeySize() {
		return nil, formatErr("Public key length does not match " + alg)
	}
	if len(signature) != a.params.SignatureSize() {
		return nil, formatErr("Signature length does not match " + alg)
	}
	return r, nil
}

// signingInput returns I = "SDPP1" || 0x00 || binding || 0x00 || R.
func signingInput(unsigned, binding string) ([]byte, error) {
	if !bindingRe.MatchString(binding) {
		return nil, errors.New("sdpp: invalid binding identifier")
	}
	return []byte("SDPP1\x00" + binding + "\x00" + unsigned), nil
}

// signatureValid checks the pure ML-DSA signature (empty context) of a parsed record for a binding.
func signatureValid(r *Record, binding string) bool {
	a := lookupAlgorithm(r.Algorithm)
	msg, err := signingInput(r.Unsigned, binding)
	if a == nil || err != nil {
		return false
	}
	pk, err := mldsa.NewPublicKey(a.params, r.PublicKey)
	return err == nil && mldsa.Verify(pk, msg, r.Signature, nil) == nil
}

// checkHistoryPointerValue requires a kh value: canonical padded Base64 of a 64-octet SHA-512 entry
// hash.
func checkHistoryPointerValue(value string) error {
	if _, err := decode64(value, sha512.Size); err != nil {
		return errors.New("A key history pointer is the canonical Base64 SHA-512 of a history entry")
	}
	return nil
}

// signLine returns one canonical record line (without LF) for a SHA-512 content digest, followed by
// "; kh=<historyPointer>" when historyPointer is not "" (unsigned evidence).
func signLine(digest []byte, key *PrivateKey, domain, selector string, timestamp int64, source, binding string, deterministic bool, historyPointer string, witnessPointers ...string) ([]byte, error) {
	if historyPointer != "" {
		if err := checkHistoryPointerValue(historyPointer); err != nil {
			return nil, err
		}
	}
	if !key.valid() {
		return nil, formatErr("Expected an ML-DSA private key")
	}
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	url := ""
	if source != "" {
		if len(source) > MaxSourceURI {
			return nil, formatErr("Source URI exceeds 2048 octets")
		}
		if err := checkSource(source); err != nil {
			return nil, err
		}
		url = "; u=" + base64.RawURLEncoding.EncodeToString([]byte(source))
	}
	unsigned := "v=1; a=" + key.alg.name + "; d=" + domain + "; s=" + selector + "; p=" + b64(key.PublicKey()) +
		"; t=" + strconv.FormatInt(timestamp, 10) + url + "; bh=" + b64(digest) + "; b="
	msg, err := signingInput(unsigned, binding)
	if err != nil {
		return nil, err
	}
	var sig []byte
	if deterministic {
		sig, err = key.sk.SignDeterministic(msg, nil)
	} else {
		sig, err = key.sk.Sign(nil, msg, nil)
	}
	if err != nil {
		return nil, err
	}
	line := unsigned + b64(sig)
	if historyPointer != "" {
		line += "; kh=" + historyPointer
	}
	line, err = appendWitnesses(line, witnessPointers)
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(line)
	if err != nil {
		return nil, err
	}
	if !signatureValid(r, binding) {
		return nil, errors.New("sdpp: the new signature does not verify")
	}
	return []byte(line), nil
}

// keyRecord is a parsed DNS key record "v=SDPP1; a=<alg>; ph=<fingerprint>[; na=<cutoff>]".
type keyRecord struct {
	line      string
	algorithm string
	ph        []byte // nil for a revocation (empty ph=)
	notAfter  *int64 // the na= retirement cutoff, or nil
}

// keyCandidate reports whether a TXT value is an SDPP key record candidate: "v=SDPP1" followed by ";"
// or the end of the value.
func keyCandidate(s string) bool { return s == "v=SDPP1" || strings.HasPrefix(s, "v=SDPP1;") }

// parseKeyRecord parses one key record line; ok is false when it is malformed (including an na=
// beyond 253402300799). err is set only for a fingerprint that is not canonical Base64.
func parseKeyRecord(line string) (k *keyRecord, ok bool, err error) {
	m := keyRecordRe.FindStringSubmatch(line)
	if m == nil {
		return nil, false, nil
	}
	k = &keyRecord{line: line, algorithm: m[1]}
	if m[3] != "" {
		na, _ := strconv.ParseInt(m[3], 10, 64)
		if na > maxTimestamp {
			return nil, false, nil
		}
		k.notAfter = &na
	}
	if m[2] != "" {
		ph, err := decode64(m[2], sha512.Size)
		if err != nil {
			return nil, true, err
		}
		k.ph = ph
	}
	return k, true, nil
}

func keyRecordFromTXT(txt []string) (*keyRecord, error) {
	var candidates []string
	for _, s := range txt {
		if keyCandidate(s) {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		return nil, discoveryErr("No SDPP key record")
	}
	if len(candidates) > 1 {
		return nil, discoveryErr(fmt.Sprintf("Expected exactly one SDPP key record; found %d", len(candidates)))
	}
	k, ok, err := parseKeyRecord(candidates[0])
	if !ok {
		return nil, discoveryErr("Malformed SDPP key record")
	}
	if err != nil {
		return nil, discoveryErr("Malformed SDPP key record fingerprint")
	}
	return k, nil
}

// httpsLineMatches reports whether a publisher HTTPS body is exactly the DNS key record line,
// optionally followed by one LF or CRLF, within the size limit.
func httpsLineMatches(body []byte, line string) bool {
	if len(body) > MaxHTTPSKeyFile {
		return false
	}
	s := string(body)
	return s == line || s == line+"\n" || s == line+"\r\n"
}

// ParseSidecar splits strict detached framing: 1 to 16 printable-ASCII lines, each at most 131072
// octets and terminated by LF, at most 1048576 octets in total. It returns the lines without LF.
func ParseSidecar(sidecar []byte) ([]string, error) {
	lines, err := splitSidecar(sidecar)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = string(l)
	}
	return out, nil
}

func splitSidecar(sidecar []byte) ([][]byte, error) {
	if len(sidecar) > MaxSDPPData {
		return nil, formatErr("SDPP data exceeds 1048576 octets")
	}
	if len(sidecar) == 0 || sidecar[len(sidecar)-1] != '\n' {
		return nil, formatErr("Invalid detached framing")
	}
	lines := bytes.Split(sidecar[:len(sidecar)-1], []byte("\n"))
	if len(lines) > MaxRecords {
		return nil, formatErr("More than 16 records")
	}
	for _, l := range lines {
		if len(l) > MaxRecordLine {
			return nil, formatErr("Record line exceeds 131072 octets")
		}
		if !printable(l) {
			return nil, formatErr("Invalid detached framing")
		}
	}
	return lines, nil
}

// Answer is the result of a DNS TXT key lookup.
type Answer struct {
	TXT []string `json:"txt"`
	// State is "secure", "insecure" or "indeterminate".
	State string `json:"state"`
}

// TimestampEvidence is one accepted timestamp, numbered from one in wire order.
type TimestampEvidence struct {
	Token     int    `json:"token"`
	Renewal   bool   `json:"renewal"`
	Time      int64  `json:"time"`
	Authority string `json:"authority"`
	TimestampTrust
}

// TimeEvidence summarizes the RFC 3161 timestamp tokens of one record.
type TimeEvidence struct {
	Proofs []TimestampEvidence `json:"proofs"`
	// Status is "absent", "not checked", "untrusted" or "trusted" (at least one direct token passes).
	Status string `json:"status"`
	// Tokens is the number of tst fields.
	Tokens int `json:"tokens"`
	// TrustedTime is the original time: the earliest passing direct token, in Unix seconds.
	TrustedTime *int64 `json:"trusted_time"`
	// AccuracyMs belongs to the earliest trusted direct token; nil means unknown.
	AccuracyMs *float64 `json:"accuracy_ms"`
	// Authority is the TSA of TrustedTime.
	Authority string `json:"authority,omitempty"`
	// RenewedTime is the latest passing renewal token, in Unix seconds.
	RenewedTime *int64 `json:"renewed_time"`
	// RenewedAuthority is the TSA of RenewedTime.
	RenewedAuthority string `json:"renewed_authority,omitempty"`
	// RenewBefore is the earliest certificate notAfter in the validated path of the latest passing
	// token, in Unix seconds (advisory).
	RenewBefore *int64 `json:"renew_before"`
	// Warnings lists ignored tokens, such as a renewal earlier than the token it covers.
	Warnings []string `json:"warnings"`
}

// Result is the verification outcome for one record.
type Result struct {
	*WitnessReport
	Resolvers []string `json:"resolvers,omitempty"`
	Path      string   `json:"path,omitempty"`
	Status    string   `json:"status"`
	Reason    string   `json:"reason"`
	Domain    string   `json:"domain,omitempty"`
	Selector  string   `json:"selector,omitempty"`
	// Algorithm is the record's a= value, or "" when the record could not be parsed.
	Algorithm string `json:"algorithm,omitempty"`
	// Time is the publisher-declared t, or nil when the record could not be parsed.
	Time         *int64        `json:"time"`
	TimeEvidence *TimeEvidence `json:"time_evidence"`
	// KeyNotAfter is the na= retirement cutoff (Unix seconds) of the key record that names this
	// record's key, or nil when that key record has none or was not reached.
	KeyNotAfter *int64 `json:"key_not_after,omitempty"`
}

// Report is the outcome of Verify.
type Report struct {
	DNSSECValidation string `json:"dnssec_validation,omitempty"`
	Resolver         string `json:"resolver,omitempty"`
	// Binding is "detached" when a sidecar is given or the file is not a supported format, and
	// otherwise the file's format identifier, also when the file carries no signature or its block is
	// malformed or outside the profile.
	Binding      string   `json:"binding"`
	Records      []Result `json:"records"`
	KeyLookups   int      `json:"key_lookups"`
	HTTPSLookups int      `json:"https_lookups"`
}

// DomainGroup identifies records by their zero-based position, preserving duplicates.
type DomainGroup struct {
	Domain  *string `json:"domain"`
	Records []int   `json:"records"`
}

type VerificationSummary struct {
	States                 []string      `json:"states"`
	Domains                []DomainGroup `json:"domains"`
	MixedResults           bool          `json:"mixed_results"`
	ExpectedDomainPresent  *bool         `json:"expected_domain_present"`
	AllRecordsVerified     bool          `json:"all_records_verified"`
	ExpectedDomainVerified *bool         `json:"expected_domain_verified"`
	DNSSECValidation       string        `json:"dnssec_validation,omitempty"`
	Resolver               string        `json:"resolver,omitempty"`
}

// Summary distinguishes at least one verified record for a canonical expected domain
// from every record verifying. Neither hides a failed or revoked selector.
func (r *Report) Summary(expected string) VerificationSummary {
	out := VerificationSummary{AllRecordsVerified: IsVerified(r), DNSSECValidation: r.DNSSECValidation, Resolver: r.Resolver}
	if expected != "" {
		out.ExpectedDomainVerified = new(bool)
		out.ExpectedDomainPresent = new(bool)
	}
	groups := map[string]int{}
	for i, row := range r.Records {
		if row.Status != r.Records[0].Status {
			out.MixedResults = true
		}
		if expected != "" && row.Domain == expected {
			*out.ExpectedDomainPresent = true
		}
		state := "Could not check"
		switch row.Status {
		case StatusVerifiedDNSSEC, StatusVerifiedDNSHTTPS, StatusVerifiedDNS, StatusVerifiedPublicRecord:
			state = "Verified"
			if expected != "" && row.Domain == expected {
				*out.ExpectedDomainVerified = true
			}
		case StatusRevoked, StatusInvalid:
			state = "Not verified"
		case StatusUnsigned:
			state = "No signature"
		}
		out.States = append(out.States, state)
		j, found := groups[row.Domain]
		if !found {
			j = len(out.Domains)
			groups[row.Domain] = j
			group := DomainGroup{}
			if row.Domain != "" {
				group.Domain = &row.Domain
			}
			out.Domains = append(out.Domains, group)
		}
		out.Domains[j].Records = append(out.Domains[j].Records, i)
	}
	priority := func(group DomainGroup) int {
		rank := 3
		for _, i := range group.Records {
			switch r.Records[i].Status {
			case StatusVerifiedDNSSEC, StatusVerifiedDNSHTTPS, StatusVerifiedDNS, StatusVerifiedPublicRecord:
				return 0
			case StatusRevoked:
				rank = 1
			case StatusInvalid:
				rank = min(rank, 2)
			}
		}
		return rank
	}
	slices.SortStableFunc(out.Domains, func(a, b DomainGroup) int { return priority(a) - priority(b) })
	return out
}

type timestampValidator func(token, target []byte) (*TimestampProof, error)

func sha512Of(data []byte) []byte {
	sum := sha512.Sum512(data)
	return sum[:]
}

func jointTarget(r *Record, binding string, wire []byte) ([]byte, error) {
	input, err := signingInput(r.Unsigned, binding)
	if err != nil {
		return nil, err
	}
	return cat([]byte("SDPP-DNSSEC1\x00"), sha512Of(input), sha512Of(r.Signature), sha512Of(wire)), nil
}

func directTarget(r *Record, binding string, imprint []byte) []byte {
	if bytes.Equal(imprint, sha512Of(r.Signature)) {
		return r.Signature
	}
	for _, field := range r.Evidence {
		if field.Name != "dns" {
			continue
		}
		dns, err := decode64(field.Value, -1)
		if err != nil || len(dns) > maxDNSBytes {
			return nil
		}
		joint, err := jointTarget(r, binding, dns)
		if err == nil && bytes.Equal(imprint, sha512Of(joint)) {
			return joint
		}
	}
	return nil
}

// checkTime evaluates the tst fields of a record whose signature verified (draft section
// "Verification of timestamps").
func checkTime(r *Record, validate timestampValidator, binding string) *TimeEvidence {
	n := len(r.TimestampTokens)
	ev := &TimeEvidence{Status: evidenceAbsent, Tokens: n, Warnings: []string{}, Proofs: []TimestampEvidence{}}
	if n == 0 {
		return ev
	}
	if validate == nil {
		ev.Status = evidenceNotChecked
		return ev
	}
	ev.Status = evidenceUntrusted
	raws := make([][]byte, n)
	proofs := make([]*TimestampProof, n) // nil unless the token passes
	var chains []string
	var earliestDirect, latestRenewal, latest *TimestampProof
	for i, token := range r.TimestampTokens {
		raw, err := decode64(token, -1)
		if err != nil {
			continue
		}
		raws[i] = raw
		imprint, err := tokenImprint(raw)
		if err != nil {
			continue
		}
		target, renewal := directTarget(r, binding, imprint), false
		if target == nil {
			if i == 0 || raws[i-1] == nil || !bytes.Equal(imprint, sha512Of(raws[i-1])) {
				continue
			}
			target, renewal = raws[i-1], true
			if proofs[i-1] == nil {
				continue
			}
		}
		proof, err := validate(raw, target)
		if err != nil {
			continue
		}
		if renewal && proof.moment().Before(proofs[i-1].moment()) {
			ev.Warnings = append(ev.Warnings, fmt.Sprintf("Timestamp %d renews timestamp %d but has an earlier time; ignored", i+1, i))
			continue
		}
		proofs[i] = proof
		ev.Proofs = append(ev.Proofs, TimestampEvidence{i + 1, renewal, proof.Time, proof.Authority, proof.TimestampTrust})
		if !renewal {
			chains = append(chains, strconv.Itoa(i+1))
		} else {
			chains[len(chains)-1] += " -> " + strconv.Itoa(i+1)
		}
		if renewal {
			if latestRenewal == nil || proof.moment().After(latestRenewal.moment()) {
				latestRenewal = proof
				ev.RenewedTime, ev.RenewedAuthority = Int64(proof.Time), proof.Authority
			}
		} else if earliestDirect == nil || proof.moment().Before(earliestDirect.moment()) {
			earliestDirect = proof
			ev.Status = evidenceTrusted
			ev.TrustedTime, ev.Authority, ev.AccuracyMs = Int64(proof.Time), proof.Authority, proof.AccuracyMs
		}
		if latest == nil || !proof.moment().Before(latest.moment()) {
			latest = proof
		}
	}
	if len(chains) > 1 {
		ev.Warnings = append(ev.Warnings, "Independent timestamp chains (token numbers): "+strings.Join(chains, "; "))
	}
	if latest != nil {
		ev.RenewBefore = Int64(latest.NotAfter)
	}
	return ev
}

type resolveFunc func(name string) (Answer, error)
type confirmFunc func(domain, selector string) ([]byte, error)

type verifier struct {
	primary  string
	pool     ProviderLookup
	witness  WitnessOptions
	resolve  resolveFunc
	confirm  confirmFunc
	validate timestampValidator
	allowed  map[string]bool // nil accepts every supported algorithm
}

// lookup caches the DNS answer and the publisher HTTPS body of one owner name.
type lookup struct {
	providers []string
	answer    Answer
	err       error
	fetched   bool
	body      []byte
	fetchErr  error
}

// verifyCore verifies a framed payload over content with the given SHA-512 digest. payload == nil
// means no signature.
func verifyCore(digest, payload []byte, binding string, v *verifier) *Report {
	report := &Report{Binding: binding, Records: []Result{}}
	if payload == nil {
		reason := "No embedded signature found"
		if binding == detachedBinding {
			reason = "No detached signature supplied"
		}
		report.Records = append(report.Records, Result{Status: StatusUnsigned, Reason: reason})
		return report
	}
	lines, err := splitSidecar(payload)
	if err != nil {
		report.Records = append(report.Records, Result{Status: StatusInvalid, Reason: err.Error()})
		return report
	}
	lookups := map[string]*lookup{}
	for _, line := range lines {
		report.Records = append(report.Records, v.record(string(line), digest, binding, lookups, report))
	}
	return report
}

func (v *verifier) record(line string, digest []byte, binding string, lookups map[string]*lookup, report *Report) Result {
	record, err := parseRecord(line)
	if record == nil {
		status := StatusInvalid
		if errors.Is(err, ErrUnsupported) {
			status = StatusUnableToVerify
		}
		return Result{Status: status, Reason: err.Error()}
	}
	t := record.Time
	res := Result{Domain: record.Domain, Selector: record.Selector, Algorithm: record.Algorithm, Time: &t}
	done := func(status, reason string, ev *TimeEvidence) Result {
		res.Status, res.Reason, res.TimeEvidence = status, reason, ev
		return res
	}
	if err != nil {
		return done(StatusUnableToVerify, err.Error(), nil)
	}
	if v.allowed != nil && !v.allowed[record.Algorithm] {
		return done(StatusUnableToVerify, "Algorithm "+record.Algorithm+" is refused by local policy", nil)
	}
	if !bytes.Equal(digest, record.Digest) {
		return done(StatusInvalid, "Content digest mismatch", nil)
	}
	if !signatureValid(record, binding) {
		return done(StatusInvalid, "Signature does not match the enclosed key", nil)
	}
	evidence := checkTime(record, v.validate, binding)
	name, _ := owner(record.Domain, record.Selector)
	lk, ok := lookups[name]
	if !ok {
		if len(lookups) >= MaxLookups {
			return done(StatusUnableToVerify, "Lookup limit reached (16 owner names per file)", evidence)
		}
		lk = &lookup{}
		lookups[name] = lk
		report.KeyLookups++
		if v.pool != nil {
			lk.answer, lk.providers, lk.err = agreement(name, v.primary, v.pool)
		} else {
			lk.answer, lk.err = v.resolve(name)
		}
	}
	res.Resolvers = lk.providers
	status, reason, notAfter := v.authorize(record, lk, report, &res)
	switch status {
	case StatusVerifiedDNSSEC:
		res.Path = "dnssec"
	case StatusVerifiedDNS:
		res.Path = "dns"
	case StatusVerifiedPublicRecord:
		res.Path = "dns+public-record"
	case StatusVerifiedDNSHTTPS:
		res.Path = "dns+https"
	}
	res.KeyNotAfter = notAfter
	return done(status, reason, evidence)
}

// noTimestampBeforeCutoff is why a key record with na= fails closed without a usable timestamp.
const noTimestampBeforeCutoff = "verification requires a trusted RFC 3161 timestamp before cutoff"

// retired returns "" when a key record's na= retirement cutoff (if any) is met by a trusted
// timestamp whose upper bound is at or before it, and otherwise why the record is Unable to verify.
func (v *verifier) retired(record *Record, notAfter *int64, binding string) string {
	if notAfter == nil {
		return ""
	}
	problem := cutoffProblem(record, v.validate, *notAfter, binding)
	if problem == "" {
		return ""
	}
	return fmt.Sprintf("Key record retired at %s (na=%d); %s",
		time.Unix(*notAfter, 0).UTC().Format("2006-01-02T15:04:05Z"), *notAfter, problem)
}

// authorize applies the key-record outcomes of draft section "Discovery failures and fallback" and
// the key record's na= retirement cutoff. It also returns that cutoff once the key record is known
// to name the record's key.
func (v *verifier) authorize(record *Record, lk *lookup, report *Report, result *Result) (string, string, *int64) {
	if lk.err != nil {
		return StatusUnableToVerify, "DNS lookup failed: " + lk.err.Error(), nil
	}
	secure := lk.answer.State == answerSecure
	if !secure && lk.answer.State != answerInsecure {
		return StatusUnableToVerify, "DNSSEC state is indeterminate; no publisher lookup", nil
	}
	key, err := keyRecordFromTXT(lk.answer.TXT)
	if err != nil {
		return StatusUnableToVerify, err.Error(), nil
	}
	fetch := func() ([]byte, error) {
		if !lk.fetched {
			lk.fetched = true
			report.HTTPSLookups++
			lk.body, lk.fetchErr = v.confirm(record.Domain, record.Selector)
		}
		return lk.body, lk.fetchErr
	}
	if key.ph == nil {
		if secure {
			return StatusRevoked, "DNSSEC-authenticated key record revokes this selector (empty ph=)", nil
		}
		return StatusRevoked, "A resolver reports a revoked selector (empty ph=)", nil
	}
	if key.algorithm != record.Algorithm {
		return StatusUnableToVerify, "DNS key record algorithm " + key.algorithm + " differs from the record's " + record.Algorithm, nil
	}
	if !bytes.Equal(key.ph, sha512Of(record.PublicKey)) {
		return StatusUnableToVerify, "DNS key fingerprint does not match the enclosed key", nil
	}
	notAfter := key.notAfter
	if !secure && len(lk.providers) < 3 {
		return StatusUnableToVerify, "Fewer than three independent DNS answers; no publisher lookup", notAfter
	}
	if problem := v.retired(record, notAfter, report.Binding); problem != "" {
		return StatusUnableToVerify, problem, notAfter
	}
	if secure {
		return StatusVerifiedDNSSEC, "Enclosed key matches the DNSSEC-authenticated key record", notAfter
	}
	if len(v.witness.IDs) > 0 {
		var pointers []string
		for _, f := range record.Evidence {
			if f.Name == "wit" {
				pointers = append(pointers, f.Value)
			}
		}
		public, err := CheckWitnesses(context.Background(), record.Domain, record.Selector, key.line, pointers, v.witness)
		if err != nil {
			return StatusUnableToVerify, err.Error(), notAfter
		}
		result.WitnessReport = public
		if public.Conflict != nil {
			return StatusUnableToVerify, "Newest public key record differs from DNS at " + time.Unix(*public.Conflict, 0).UTC().Format(time.RFC3339), notAfter
		}
		if public.OnRecordSince != nil {
			return StatusVerifiedPublicRecord, "Three resolvers agree and dated captures corroborate the key", notAfter
		}
	}
	if v.confirm == nil {
		return StatusVerifiedDNS, "Three independent resolvers agree on the key record", notAfter
	}
	body, err := fetch()
	if err != nil {
		return StatusUnableToVerify, "Publisher HTTPS key file unavailable: " + err.Error(), notAfter
	}
	if !httpsLineMatches(body, key.line) {
		return StatusUnableToVerify, "Publisher HTTPS line differs from the DNS key record", notAfter
	}
	return StatusVerifiedDNSHTTPS, "Enclosed key matches the DNS key record and the identical publisher HTTPS line", notAfter
}
