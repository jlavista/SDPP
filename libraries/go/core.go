package sdpp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"filippo.io/edwards25519"
	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

const (
	// MaxRecord is the maximum length of one record line in octets.
	MaxRecord = 32768
	// MaxSidecar is the maximum size of a detached sidecar (or embedded payload).
	MaxSidecar = 32 * (MaxRecord + 1)
	// MaxLookups is the maximum number of distinct DNS key lookups per verification.
	MaxLookups = 8
	// KeyPrefix starts every SDPP DNS key record.
	KeyPrefix = "v=SDPP1; k=ed25519; p="
)

// Verification status strings (exact text).
const (
	StatusVerifiedDNSSEC    = "Verified (DNSSEC)"
	StatusVerifiedDNSHTTPS  = "Verified (DNS + HTTPS)"
	StatusInvalid           = "Invalid"
	StatusRevoked           = "Revoked"
	StatusUnableToVerify    = "Unable to verify"
	StatusUnsigned          = "Unsigned"
	maxTimestamp            = 253402300799
	identityEncodingFirst   = 0x01
	detachedBinding         = "detached"
	answerSecure            = "secure"
	answerInsecure          = "insecure"
	answerIndeterminate     = "indeterminate"
	evidenceAbsent          = "absent"
	evidenceNotChecked      = "not checked"
	evidenceUntrusted       = "untrusted"
	evidenceTrusted         = "trusted"
	defaultResolverProvider = "cloudflare"
)

var groupOrder, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

var (
	labelRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	numericRe = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)
	versionRe = regexp.MustCompile(`^v=([1-9][0-9]{0,3})(?:; [ -~]+)?$`)
	recordRe  = regexp.MustCompile(`^v=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); ` +
		`p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)$`)
	tokenRe   = regexp.MustCompile(`^[!-:<-~]+$`)
	bindingRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	lineRe    = regexp.MustCompile(`^[ -~]+$`)
)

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
		if strings.HasPrefix(l, "xn--") {
			u, err := idnaProfile.ToUnicode(domain)
			if err != nil {
				return "", formatErr("Invalid IDNA domain")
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
	Domain    string
	Selector  string
	PublicKey []byte
	Time      int64
	Digest    []byte
	Signature []byte
	// Source is the decoded u= URI, or "" when absent.
	Source string
	// TimestampTokens are the Base64 RFC 3161 tokens appended as "; tst=".
	TimestampTokens []string
	// Unsigned is the signing input text through "b=".
	Unsigned string
}

// ParseRecord parses one record line with the strict grammar of core.parse.
// A well-framed future version returns an error matching ErrUnsupportedVersion;
// every other problem matches ErrFormat.
func ParseRecord(line string) (*Record, error) {
	if len(line) > MaxRecord {
		return nil, formatErr("Record exceeds 32768 octets")
	}
	v := versionRe.FindStringSubmatch(line)
	if v == nil {
		return nil, formatErr("Malformed version envelope")
	}
	if v[1] != "1" {
		return nil, unsupportedErr("Unsupported SDPP version")
	}
	parts := strings.Split(line, "; tst=")
	signed, tokens := parts[0], parts[1:]
	m := recordRe.FindStringSubmatch(signed)
	if m == nil {
		return nil, formatErr("Malformed SDPP record")
	}
	for _, t := range tokens {
		if !tokenRe.MatchString(t) {
			return nil, formatErr("Malformed SDPP record")
		}
	}
	domain, selector, p, ts, url, bh, sig := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	t, _ := strconv.ParseInt(ts, 10, 64)
	if t > maxTimestamp {
		return nil, formatErr("Timestamp out of range")
	}
	source := ""
	if strings.Contains(signed, "; u=") && url != "" {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(url)
		if err != nil {
			if len(url)%4 == 1 {
				return nil, formatErr("Invalid source URI encoding")
			}
			return nil, formatErr("Noncanonical source URI encoding")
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
	pub, err := decode64(p, 32)
	if err != nil {
		return nil, err
	}
	digest, err := decode64(bh, 32)
	if err != nil {
		return nil, err
	}
	signature, err := decode64(sig, 64)
	if err != nil {
		return nil, err
	}
	if tokens == nil {
		tokens = []string{}
	}
	return &Record{domain, selector, pub, t, digest, signature, source, tokens, signed[:len(signed)-len(sig)]}, nil
}

func message(unsigned, binding string) ([]byte, error) {
	if !bindingRe.MatchString(binding) {
		return nil, errors.New("sdpp: invalid binding identifier")
	}
	h := sha256.New()
	h.Write([]byte("SDPP1\x00" + binding + "\x00" + unsigned))
	return h.Sum(nil), nil
}

func signLine(digest []byte, key ed25519.PrivateKey, domain, selector string, timestamp int64, source, binding string) ([]byte, error) {
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, formatErr("Expected an Ed25519 private key")
	}
	url := ""
	if source != "" {
		if err := checkSource(source); err != nil {
			return nil, err
		}
		url = "; u=" + base64.RawURLEncoding.EncodeToString([]byte(source))
	}
	pub := key.Public().(ed25519.PublicKey)
	unsigned := "v=1; a=ed25519-sha256; d=" + domain + "; s=" + selector + "; p=" + b64(pub) + "; t=" +
		strconv.FormatInt(timestamp, 10) + url + "; bh=" + b64(digest) + "; b="
	msg, err := message(unsigned, binding)
	if err != nil {
		return nil, err
	}
	line := unsigned + b64(ed25519.Sign(key, msg))
	if _, err := ParseRecord(line); err != nil {
		return nil, err
	}
	return []byte(line), nil
}

func canonicalPoint(enc []byte) (*edwards25519.Point, bool) {
	if len(enc) != 32 {
		return nil, false
	}
	p, err := new(edwards25519.Point).SetBytes(enc)
	if err != nil || !bytes.Equal(p.Bytes(), enc) {
		return nil, false
	}
	return p, true
}

// validKey reports whether enc is a canonical point whose [8]P is not the identity.
func validKey(enc []byte) bool {
	p, ok := canonicalPoint(enc)
	if !ok {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) != 1
}

// StrictVerify checks an Ed25519 signature with the SDPP strict rules: canonical,
// non-small-order A and R, S < L, and the cofactorless equation.
func StrictVerify(publicKey, signature, msg []byte) bool {
	if !validKey(publicKey) || len(signature) != 64 || !validKey(signature[:32]) {
		return false
	}
	s := make([]byte, 32)
	for i := 0; i < 32; i++ {
		s[i] = signature[63-i]
	}
	if new(big.Int).SetBytes(s).Cmp(groupOrder) >= 0 {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), msg, signature)
}

func keyFromTxt(records []string) ([]byte, error) {
	var candidates []string
	for _, s := range records {
		if s == "v=SDPP1" || s == "v=SDPP1\n" || strings.HasPrefix(s, "v=SDPP1;") {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) != 1 {
		return nil, discoveryErr("Expected exactly one SDPP key record")
	}
	text := candidates[0]
	if !strings.HasPrefix(text, KeyPrefix) {
		return nil, discoveryErr("Malformed DNS key record")
	}
	if text == KeyPrefix {
		return nil, revokedErr("DNS explicitly revokes this selector (empty p=)")
	}
	key, err := decode64(text[len(KeyPrefix):], 32)
	if err != nil {
		return nil, discoveryErr("Malformed DNS public key")
	}
	if !validKey(key) {
		return nil, discoveryErr("Invalid DNS public key")
	}
	return key, nil
}

func keyFromHTTPS(body []byte) ([]byte, error) {
	text := body
	if bytes.HasSuffix(text, []byte("\r\n")) {
		text = text[:len(text)-2]
	} else if bytes.HasSuffix(text, []byte("\n")) {
		text = text[:len(text)-1]
	}
	for _, c := range text {
		if c >= 0x80 {
			return nil, discoveryErr("Invalid publisher HTTPS public key")
		}
	}
	key, err := decode64(string(text), 32)
	if err != nil {
		return nil, discoveryErr("Invalid publisher HTTPS public key")
	}
	return key, nil
}

// ParseSidecar splits detached framing: 1 to 32 printable-ASCII lines, each at most
// 32768 octets, each terminated by LF. It returns the lines without LF.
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
	if !(len(sidecar) > 0 && len(sidecar) <= MaxSidecar) || sidecar[len(sidecar)-1] != '\n' {
		return nil, formatErr("Invalid detached framing")
	}
	lines := bytes.Split(sidecar[:len(sidecar)-1], []byte("\n"))
	if len(lines) > 32 {
		return nil, formatErr("Invalid detached framing")
	}
	for _, l := range lines {
		if len(l) > MaxRecord || !lineRe.Match(l) {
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

// TimeEvidence summarizes the RFC 3161 timestamp tokens of one record.
type TimeEvidence struct {
	// Status is "absent", "not checked", "untrusted" or "trusted".
	Status      string `json:"status"`
	Tokens      int    `json:"tokens"`
	TrustedTime *int64 `json:"trusted_time"`
	Authority   string `json:"authority,omitempty"`
}

// Result is the verification outcome for one record.
type Result struct {
	Status       string        `json:"status"`
	Reason       string        `json:"reason"`
	Domain       string        `json:"domain,omitempty"`
	Selector     string        `json:"selector,omitempty"`
	Time         *int64        `json:"time"`
	TimeEvidence *TimeEvidence `json:"time_evidence"`
}

// Report is the outcome of Verify.
type Report struct {
	// Binding is "detached" or the embedded format identifier.
	Binding      string   `json:"binding"`
	Records      []Result `json:"records"`
	KeyLookups   int      `json:"key_lookups"`
	HTTPSLookups int      `json:"https_lookups"`
}

type timestampValidator func(token, signature []byte) (int64, string, error)

func checkTime(r *Record, validate timestampValidator) *TimeEvidence {
	if len(r.TimestampTokens) == 0 {
		return &TimeEvidence{Status: evidenceAbsent}
	}
	if validate == nil {
		return &TimeEvidence{Status: evidenceNotChecked, Tokens: len(r.TimestampTokens)}
	}
	seen := map[string]bool{}
	var best *TimeEvidence
	for _, token := range r.TimestampTokens {
		if seen[token] {
			continue
		}
		seen[token] = true
		raw, err := decode64(token, -1)
		if err != nil {
			continue
		}
		t, authority, err := validate(raw, r.Signature)
		if err != nil {
			continue
		}
		if best == nil || t < *best.TrustedTime {
			tt := t
			best = &TimeEvidence{Status: evidenceTrusted, Tokens: len(r.TimestampTokens), TrustedTime: &tt, Authority: authority}
		}
	}
	if best != nil {
		return best
	}
	return &TimeEvidence{Status: evidenceUntrusted, Tokens: len(r.TimestampTokens)}
}

type resolveFunc func(name string) (Answer, error)
type confirmFunc func(domain, selector string) ([]byte, error)

func asDiscovery(err error) error {
	if errors.Is(err, ErrDiscovery) {
		return err
	}
	return discoveryErr(err.Error())
}

// verifyCore ports core.verify. sidecar == nil means no signature.
func verifyCore(digest, sidecar []byte, resolve resolveFunc, confirm confirmFunc, validate timestampValidator, binding string) *Report {
	report := &Report{Binding: binding, Records: []Result{}}
	if sidecar == nil {
		reason := "No embedded signature found"
		if binding == detachedBinding {
			reason = "No detached signature supplied"
		}
		report.Records = append(report.Records, Result{Status: StatusUnsigned, Reason: reason})
		return report
	}
	lines, err := splitSidecar(sidecar)
	if err != nil {
		report.Records = append(report.Records, Result{Status: StatusInvalid, Reason: err.Error()})
		return report
	}
	answers := map[string]Answer{}
	answerErrs := map[string]error{}
	confirmations := map[string][]byte{}
	confirmErrs := map[string]error{}
	for _, line := range lines {
		record, err := ParseRecord(string(line))
		if err != nil {
			status := StatusInvalid
			if errors.Is(err, ErrUnsupportedVersion) {
				status = StatusUnableToVerify
			}
			report.Records = append(report.Records, Result{Status: status, Reason: err.Error()})
			continue
		}
		t := record.Time
		meta := Result{Domain: record.Domain, Selector: record.Selector, Time: &t}
		add := func(status, reason string, ev *TimeEvidence) {
			r := meta
			r.Status, r.Reason, r.TimeEvidence = status, reason, ev
			report.Records = append(report.Records, r)
		}
		if !bytes.Equal(digest, record.Digest) {
			add(StatusInvalid, "Content digest mismatch", nil)
			continue
		}
		msg, err := message(record.Unsigned, binding)
		if err != nil || !StrictVerify(record.PublicKey, record.Signature, msg) {
			add(StatusInvalid, "Signature does not match the enclosed key", nil)
			continue
		}
		evidence := checkTime(record, validate)
		name, _ := owner(record.Domain, record.Selector)
		err = func() error {
			_, have := answers[name]
			_, haveErr := answerErrs[name]
			if !have && !haveErr {
				if report.KeyLookups >= MaxLookups {
					return discoveryErr("Lookup limit reached")
				}
				report.KeyLookups++
				a, err := resolve(name)
				if err != nil {
					answerErrs[name] = asDiscovery(err)
				} else {
					answers[name] = a
				}
			}
			if e, ok := answerErrs[name]; ok {
				return e
			}
			answer := answers[name]
			if answer.State != answerSecure && answer.State != answerInsecure {
				return discoveryErr("DNSSEC state is indeterminate; no publisher lookup")
			}
			key, err := keyFromTxt(answer.TXT)
			if err != nil {
				return err
			}
			if !bytes.Equal(key, record.PublicKey) {
				return discoveryErr("DNS key disagrees with the enclosed key")
			}
			if answer.State == answerSecure {
				add(StatusVerifiedDNSSEC, "Enclosed key matches DNSSEC-authenticated TXT", evidence)
				return nil
			}
			_, have = confirmations[name]
			_, haveErr = confirmErrs[name]
			if !have && !haveErr {
				report.HTTPSLookups++
				k, err := confirm(record.Domain, record.Selector)
				if err != nil {
					confirmErrs[name] = asDiscovery(err)
				} else {
					confirmations[name] = k
				}
			}
			if e, ok := confirmErrs[name]; ok {
				return e
			}
			if !bytes.Equal(confirmations[name], key) {
				return discoveryErr("Publisher HTTPS key disagrees with DNS and the enclosed key")
			}
			add(StatusVerifiedDNSHTTPS, "Enclosed key matches DNS TXT and publisher HTTPS", evidence)
			return nil
		}()
		if err != nil {
			status := StatusUnableToVerify
			if errors.Is(err, ErrRevoked) {
				status = StatusRevoked
			}
			add(status, err.Error(), evidence)
		}
	}
	return report
}
