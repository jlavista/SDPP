package sdpp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// --- minimal strict DER reader ---

type tlv struct {
	class       int
	constructed bool
	tag         int
	full, body  []byte
}

func readTLV(b []byte) (tlv, []byte, error) {
	if len(b) < 2 {
		return tlv{}, nil, errors.New("truncated DER")
	}
	t := tlv{class: int(b[0] >> 6), constructed: b[0]&0x20 != 0, tag: int(b[0] & 0x1f)}
	p := 1
	if t.tag == 0x1f {
		if p >= len(b) || b[p] == 0x80 {
			return tlv{}, nil, errors.New("non-minimal DER tag")
		}
		t.tag = 0
		for {
			if p >= len(b) || t.tag > 1<<20 {
				return tlv{}, nil, errors.New("bad DER tag")
			}
			c := b[p]
			p++
			t.tag = t.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		if t.tag < 0x1f {
			return tlv{}, nil, errors.New("non-minimal DER tag")
		}
	}
	if p >= len(b) {
		return tlv{}, nil, errors.New("truncated DER")
	}
	l := int(b[p])
	p++
	if l == 0x80 {
		return tlv{}, nil, errors.New("indefinite length not allowed")
	}
	if l > 0x80 {
		n := l & 0x7f
		if n > 4 || p+n > len(b) {
			return tlv{}, nil, errors.New("bad DER length")
		}
		if b[p] == 0x00 {
			return tlv{}, nil, errors.New("non-minimal DER length")
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[p+i])
		}
		if l < 128 {
			return tlv{}, nil, errors.New("non-minimal DER length")
		}
		p += n
	}
	if l < 0 || p+l > len(b) {
		return tlv{}, nil, errors.New("truncated DER")
	}
	t.full, t.body = b[:p+l], b[p:p+l]
	return t, b[p+l:], nil
}

func readOne(b []byte) (tlv, error) {
	t, rest, err := readTLV(b)
	if err != nil {
		return t, err
	}
	if len(rest) != 0 {
		return t, errors.New("trailing data after DER value")
	}
	return t, nil
}

func children(t tlv) ([]tlv, error) {
	var out []tlv
	b := t.body
	for len(b) > 0 {
		c, rest, err := readTLV(b)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		b = rest
	}
	return out, nil
}

func (t tlv) is(class, tag int) bool { return t.class == class && t.tag == tag }

func (t tlv) universal(tag int) bool { return t.is(0, tag) }

func (t tlv) oid() (string, error) {
	if !t.universal(6) {
		return "", errors.New("expected OBJECT IDENTIFIER")
	}
	var o asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(t.full, &o); err != nil {
		return "", err
	}
	return o.String(), nil
}

func (t tlv) integer() (*big.Int, error) {
	if !t.universal(2) || len(t.body) == 0 {
		return nil, errors.New("expected INTEGER")
	}
	n := new(big.Int).SetBytes(t.body)
	if t.body[0]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(len(t.body)*8)))
	}
	return n, nil
}

func seqOf(t tlv, tag int, min int) ([]tlv, error) {
	if !t.universal(tag) || !t.constructed {
		return nil, errors.New("unexpected DER structure")
	}
	c, err := children(t)
	if err != nil {
		return nil, err
	}
	if len(c) < min {
		return nil, errors.New("unexpected DER structure")
	}
	return c, nil
}

// --- OIDs ---

const (
	oidSignedData   = "1.2.840.113549.1.7.2"
	oidTSTInfo      = "1.2.840.113549.1.9.16.1.4"
	oidSHA256       = "2.16.840.1.101.3.4.2.1"
	oidSHA512       = "2.16.840.1.101.3.4.2.3"
	oidMGF1         = "1.2.840.113549.1.1.8"
	oidMLDSA65      = "2.16.840.1.101.3.4.3.18"
	oidMLDSA87      = "2.16.840.1.101.3.4.3.19"
	oidContentType  = "1.2.840.113549.1.9.3"
	oidMessageDig   = "1.2.840.113549.1.9.4"
	oidSigningCert  = "1.2.840.113549.1.9.16.2.12"
	oidSigningCert2 = "1.2.840.113549.1.9.16.2.47"
)

var digestByOID = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.4": crypto.SHA224,
	oidSHA256:                crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	oidSHA512:                crypto.SHA512,
}

var sigHashByOID = map[string]crypto.Hash{
	"1.2.840.113549.1.1.5":  crypto.SHA1,
	"1.2.840.113549.1.1.14": crypto.SHA224,
	"1.2.840.113549.1.1.11": crypto.SHA256,
	"1.2.840.113549.1.1.12": crypto.SHA384,
	"1.2.840.113549.1.1.13": crypto.SHA512,
	"1.2.840.10045.4.1":     crypto.SHA1,
	"1.2.840.10045.4.3.1":   crypto.SHA224,
	"1.2.840.10045.4.3.2":   crypto.SHA256,
	"1.2.840.10045.4.3.3":   crypto.SHA384,
	"1.2.840.10045.4.3.4":   crypto.SHA512,
}

func algOID(t tlv) (string, []tlv, error) {
	c, err := seqOf(t, 16, 1)
	if err != nil {
		return "", nil, err
	}
	o, err := c[0].oid()
	return o, c[1:], err
}

// --- request ---

type tsReqImprint struct {
	Alg    tsAlg
	Hashed []byte
}

type tsAlg struct {
	Algorithm asn1.ObjectIdentifier
	Params    asn1.RawValue
}

type tsReq struct {
	Version int
	Imprint tsReqImprint
	Nonce   *big.Int
	CertReq bool
}

// timestampRequestFor builds a DER TimeStampReq v1 over SHA-512(target), where target is the decoded
// signature (direct token) or the decoded preceding token (renewal).
func timestampRequestFor(target []byte) ([]byte, error) {
	if len(target) == 0 {
		return nil, errors.New("Nothing to timestamp")
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(target)
	return asn1.Marshal(tsReq{1, tsReqImprint{tsAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, asn1.NullRawValue}, h[:]}, nonce, true})
}

// tokenImprint returns the hashedMessage of a token's SHA-512 message imprint.
func tokenImprint(token []byte) ([]byte, error) {
	_, info, err := tokenInfo(token)
	if err != nil {
		return nil, err
	}
	return info.hashed, nil
}

// --- token parsing ---

type tstInfo struct {
	policy     string
	hashed     []byte
	genTime    time.Time
	genTimeRaw string // the GeneralizedTime contents as encoded
	accuracy   *tlv   // the Accuracy SEQUENCE, nil when absent
	nonce      *big.Int
	tsa        []byte // inner GeneralName DER, nil when absent
}

type signedData struct {
	eContent   []byte
	certs      [][]byte
	signerInfo tlv
}

func parseGeneralizedTime(t tlv) (time.Time, error) {
	if !t.universal(24) {
		return time.Time{}, errors.New("expected GeneralizedTime")
	}
	s := string(t.body)
	if !strings.HasSuffix(s, "Z") || len(s) < 15 {
		return time.Time{}, errors.New("unsupported GeneralizedTime")
	}
	core := s[:14]
	frac := s[14 : len(s)-1]
	tm, err := time.Parse("20060102150405", core)
	if err != nil {
		return time.Time{}, err
	}
	if frac != "" {
		if frac[0] != '.' || len(frac) < 2 {
			return time.Time{}, errors.New("unsupported GeneralizedTime")
		}
		for _, c := range frac[1:] {
			if c < '0' || c > '9' {
				return time.Time{}, errors.New("unsupported GeneralizedTime")
			}
		}
		ns := 0
		digits := frac[1:]
		for i := 0; i < 9; i++ {
			ns *= 10
			if i < len(digits) {
				ns += int(digits[i] - '0')
			}
		}
		tm = tm.Add(time.Duration(ns))
	}
	return tm.UTC(), nil
}

// tokenInfo mirrors timestamps._info.
func tokenInfo(token []byte) (*signedData, *tstInfo, error) {
	ci, err := readOne(token)
	if err != nil {
		return nil, nil, err
	}
	cic, err := seqOf(ci, 16, 2)
	if err != nil {
		return nil, nil, err
	}
	ct, err := cic[0].oid()
	if err != nil {
		return nil, nil, err
	}
	if ct != oidSignedData {
		return nil, nil, evidenceErr("Expected a CMS SignedData timestamp token")
	}
	if !cic[1].is(2, 0) || len(cic) != 2 {
		return nil, nil, errors.New("malformed ContentInfo")
	}
	sdT, err := readOne(cic[1].body)
	if err != nil {
		return nil, nil, err
	}
	sdc, err := seqOf(sdT, 16, 4)
	if err != nil {
		return nil, nil, err
	}
	sd := &signedData{}
	enc, err := seqOf(sdc[2], 16, 1)
	if err != nil {
		return nil, nil, err
	}
	eType, err := enc[0].oid()
	if err != nil {
		return nil, nil, err
	}
	if len(enc) > 1 {
		if !enc[1].is(2, 0) {
			return nil, nil, errors.New("malformed EncapsulatedContentInfo")
		}
		oct, err := readOne(enc[1].body)
		if err != nil || !oct.universal(4) || oct.constructed {
			return nil, nil, errors.New("malformed eContent")
		}
		sd.eContent = oct.body
	}
	if eType != oidTSTInfo || len(sd.eContent) == 0 {
		return nil, nil, evidenceErr("Token does not contain TSTInfo")
	}
	rest := sdc[3:]
	if len(rest) > 0 && rest[0].is(2, 0) {
		certs, err := children(rest[0])
		if err != nil {
			return nil, nil, err
		}
		for _, c := range certs {
			if c.universal(16) {
				sd.certs = append(sd.certs, c.full)
			}
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].is(2, 1) {
		rest = rest[1:]
	}
	if len(rest) != 1 {
		return nil, nil, errors.New("malformed SignedData")
	}
	sis, err := seqOf(rest[0], 17, 0)
	if err != nil {
		return nil, nil, err
	}
	if len(sis) != 1 {
		return nil, nil, errors.New("signer_infos should contain exactly one entry")
	}
	sd.signerInfo = sis[0]

	info, err := parseTSTInfo(sd.eContent)
	if err != nil {
		return nil, nil, err
	}
	return sd, info, nil
}

func parseTSTInfo(der []byte) (*tstInfo, error) {
	t, err := readOne(der)
	if err != nil {
		return nil, err
	}
	c, err := seqOf(t, 16, 5)
	if err != nil {
		return nil, err
	}
	version, err := c[0].integer()
	if err != nil {
		return nil, err
	}
	info := &tstInfo{}
	if info.policy, err = c[1].oid(); err != nil {
		return nil, err
	}
	mi, err := seqOf(c[2], 16, 2)
	if err != nil || len(mi) != 2 {
		return nil, errors.New("malformed MessageImprint")
	}
	alg, _, err := algOID(mi[0])
	if err != nil {
		return nil, err
	}
	if !mi[1].universal(4) {
		return nil, errors.New("malformed MessageImprint")
	}
	info.hashed = mi[1].body
	if _, err := c[3].integer(); err != nil {
		return nil, err
	}
	if info.genTime, err = parseGeneralizedTime(c[4]); err != nil {
		return nil, err
	}
	info.genTimeRaw = string(c[4].body)
	var critical bool
	rest := c[5:]
	if len(rest) > 0 && rest[0].universal(16) {
		accuracy := rest[0]
		info.accuracy = &accuracy
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].universal(1) {
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].universal(2) {
		if info.nonce, err = rest[0].integer(); err != nil {
			return nil, err
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].is(2, 0) {
		inner, err := readOne(rest[0].body)
		if err != nil {
			return nil, err
		}
		info.tsa = inner.full
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].is(2, 1) {
		exts, err := children(rest[0])
		if err != nil {
			return nil, err
		}
		for _, e := range exts {
			ec, err := seqOf(e, 16, 2)
			if err != nil {
				return nil, err
			}
			if len(ec) == 3 && ec[1].universal(1) && len(ec[1].body) == 1 && ec[1].body[0] != 0 {
				critical = true
			}
		}
		rest = rest[1:]
	}
	if len(rest) != 0 {
		return nil, errors.New("malformed TSTInfo")
	}
	if version.Cmp(big.NewInt(1)) != 0 || alg != oidSHA512 || len(info.hashed) != sha512.Size {
		return nil, evidenceErr("Expected version 1 TSTInfo with a SHA-512 imprint")
	}
	if critical {
		return nil, evidenceErr("Unsupported critical TSTInfo extension")
	}
	return info, nil
}

// genTimeForm is the RFC 3161 genTime form YYYYMMDDhhmmss[.f]Z (no trailing zero in the fraction).
var genTimeForm = regexp.MustCompile(`^([0-9]{14})(?:\.([0-9]*[1-9]))?Z$`)

// lastInstant is the latest representable upper bound, 9999-12-31T23:59:59.999999Z.
var lastInstant = time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)

// implicitInteger reads the body of a primitive IMPLICIT INTEGER as a signed big-endian number.
func implicitInteger(t tlv) (int64, error) {
	if t.constructed || len(t.body) == 0 || len(t.body) > 8 {
		return 0, errors.New("malformed INTEGER")
	}
	n := int64(int8(t.body[0]))
	for _, b := range t.body[1:] {
		n = n<<8 | int64(b)
	}
	return n, nil
}

// upperBound returns T_high = genTime + accuracy at microsecond precision (a finer fraction rounds
// up); ok is false when the token omits accuracy. An invalid accuracy or genTime is an error.
func (info *tstInfo) upperBound() (time.Time, bool, error) {
	return info.timeBounds(nil, nil)
}

func (info *tstInfo) timeBounds(accuracyMs **float64, lower *time.Time) (upper time.Time, ok bool, err error) {
	if info.accuracy == nil {
		return time.Time{}, false, nil
	}
	if !info.accuracy.constructed {
		return time.Time{}, false, evidenceErr("Invalid TSTInfo accuracy")
	}
	parts, err := children(*info.accuracy)
	if err != nil {
		return time.Time{}, false, evidenceErr("Invalid TSTInfo accuracy")
	}
	var seconds, millis, micros int64
	i := 0
	if i < len(parts) && parts[i].universal(2) {
		n, err := parts[i].integer()
		if err != nil || n.Sign() < 0 || !n.IsInt64() || n.Int64() > maxTimestamp {
			return time.Time{}, false, evidenceErr("Invalid TSTInfo accuracy")
		}
		seconds = n.Int64()
		i++
	}
	for _, f := range []struct {
		tag   int
		value *int64
	}{{0, &millis}, {1, &micros}} {
		if i < len(parts) && parts[i].is(2, f.tag) {
			n, err := implicitInteger(parts[i])
			if err != nil || n < 1 || n > 999 {
				return time.Time{}, false, evidenceErr("Invalid TSTInfo accuracy")
			}
			*f.value = n
			i++
		}
	}
	if i != len(parts) {
		return time.Time{}, false, evidenceErr("Invalid TSTInfo accuracy")
	}
	m := genTimeForm.FindStringSubmatch(info.genTimeRaw)
	if m == nil {
		return time.Time{}, false, evidenceErr("genTime is not in the RFC 3161 form YYYYMMDDhhmmss[.f]Z")
	}
	exact, err := time.Parse("20060102150405", m[1])
	if err != nil {
		return time.Time{}, false, evidenceErr("Unusable genTime or accuracy: " + err.Error())
	}
	fraction := m[2]
	micro := int64(0)
	for j := 0; j < 6; j++ {
		micro *= 10
		if j < len(fraction) {
			micro += int64(fraction[j] - '0')
		}
	}
	if lower != nil {
		*lower = time.Unix(exact.Unix()-seconds, (micro-millis*1000-micros)*1000).UTC()
	}
	if len(fraction) > 6 && strings.Trim(fraction[6:], "0") != "" {
		micro++
	}
	upper = time.Unix(exact.Unix()+seconds, (micro+millis*1000+micros)*1000).UTC()
	if upper.After(lastInstant) {
		return time.Time{}, false, evidenceErr("Unusable genTime or accuracy: out of range")
	}
	if accuracyMs != nil {
		ms := float64(seconds*1000+millis) + float64(micros)/1000
		*accuracyMs = &ms
	}
	return upper, true, nil
}

// cutoffProblem returns "" when a token over the record's signature passes validate and establishes
// T_high <= notAfter, a key record's na= retirement cutoff (draft "Key records"); otherwise why not.
// Renewal tokens, and tokens that omit accuracy, never qualify. A nil validate passes no token.
func cutoffProblem(r *Record, validate timestampValidator, notAfter int64, binding string) string {
	cutoff := time.Unix(notAfter, 0).UTC()
	passed, exceeded := false, false
	for _, token := range r.TimestampTokens {
		if validate == nil {
			break
		}
		raw, err := decode64(token, -1)
		if err != nil {
			continue
		}
		_, info, err := tokenInfo(raw)
		if err != nil {
			continue
		}
		target := directTarget(r, binding, info.hashed)
		if target == nil {
			continue
		}
		if _, err := validate(raw, target); err != nil {
			continue
		}
		upper, ok, err := info.upperBound()
		if err != nil {
			continue
		}
		passed = true
		if ok && !upper.After(cutoff) {
			return ""
		}
		exceeded = exceeded || ok
	}
	if !passed {
		return noTimestampBeforeCutoff
	}
	if exceeded {
		return "trusted timestamp exceeds retirement cutoff"
	}
	return "the RFC 3161 timestamp omits accuracy (unknown uncertainty)"
}

// --- names ---

var nameFields = map[string]string{
	"2.5.4.3": "Common Name", "2.5.4.4": "Surname", "2.5.4.5": "Serial Number", "2.5.4.6": "Country",
	"2.5.4.7": "Locality", "2.5.4.8": "State/Province", "2.5.4.9": "Street Address", "2.5.4.10": "Organization",
	"2.5.4.11": "Organizational Unit", "2.5.4.12": "Title", "2.5.4.15": "Business Category", "2.5.4.17": "Postal Code",
	"2.5.4.20": "Telephone Number", "2.5.4.41": "Name", "2.5.4.42": "Given Name", "2.5.4.43": "Initials",
	"2.5.4.44": "Generation Qualifier", "2.5.4.45": "Unique Identifier", "2.5.4.46": "DN Qualifier",
	"2.5.4.65": "Pseudonym", "2.5.4.97": "Organization Identifier", "1.2.840.113549.1.9.1": "Email Address",
	"1.3.6.1.4.1.311.60.2.1.1": "Incorporation Locality", "1.3.6.1.4.1.311.60.2.1.2": "Incorporation State/Province",
	"1.3.6.1.4.1.311.60.2.1.3": "Incorporation Country", "0.9.2342.19200300.100.1.1": "User ID",
	"0.9.2342.19200300.100.1.25": "Domain Component", "2.23.133.2.1": "TPM Manufacturer", "2.23.133.2.2": "TPM Model",
	"2.23.133.2.3": "TPM Version", "2.23.133.2.4": "Platform Manufacturer", "2.23.133.2.5": "Platform Model",
	"2.23.133.2.6": "Platform Version", "0.2.262.1.10.7.20": "Name Distinguisher",
}

type nameAttr struct {
	oid   string
	value tlv
}

func parseName(der []byte) ([][]nameAttr, error) {
	t, err := readOne(der)
	if err != nil {
		return nil, err
	}
	rdns, err := seqOf(t, 16, 0)
	if err != nil {
		return nil, err
	}
	var out [][]nameAttr
	for _, r := range rdns {
		atvs, err := seqOf(r, 17, 1)
		if err != nil {
			return nil, err
		}
		var set []nameAttr
		for _, a := range atvs {
			ac, err := seqOf(a, 16, 2)
			if err != nil || len(ac) != 2 {
				return nil, errors.New("malformed AttributeTypeAndValue")
			}
			o, err := ac[0].oid()
			if err != nil {
				return nil, err
			}
			set = append(set, nameAttr{o, ac[1]})
		}
		out = append(out, set)
	}
	return out, nil
}

func stringValue(t tlv) string {
	switch t.tag {
	case 30: // BMPString
		u := make([]uint16, len(t.body)/2)
		for i := range u {
			u[i] = uint16(t.body[2*i])<<8 | uint16(t.body[2*i+1])
		}
		return string(utf16.Decode(u))
	case 28: // UniversalString
		var b strings.Builder
		for i := 0; i+4 <= len(t.body); i += 4 {
			b.WriteRune(rune(uint32(t.body[i])<<24 | uint32(t.body[i+1])<<16 | uint32(t.body[i+2])<<8 | uint32(t.body[i+3])))
		}
		return b.String()
	case 20, 22, 19, 12, 26, 18, 25, 27:
		if t.tag == 20 || t.tag == 22 || t.tag == 26 {
			return latin1(t.body)
		}
		return string(t.body)
	}
	return string(t.body)
}

// humanFriendlyName mirrors asn1crypto Name.human_friendly.
func humanFriendlyName(der []byte) string {
	rdns, err := parseName(der)
	if err != nil {
		return ""
	}
	var keys []string
	values := map[string][]string{}
	last := ""
	for _, rdn := range rdns {
		for _, a := range rdn {
			field, ok := nameFields[a.oid]
			if !ok {
				field = a.oid
			}
			last = field
			if _, seen := values[field]; !seen {
				keys = append(keys, field)
			}
			values[field] = append(values[field], stringValue(a.value))
		}
	}
	if last == "Country" {
		for i, j := 0, len(keys)-1; i < j; i, j = i+1, j-1 {
			keys[i], keys[j] = keys[j], keys[i]
		}
	}
	var parts []string
	for _, k := range keys {
		vs := values[k]
		rev := make([]string, len(vs))
		for i, v := range vs {
			rev[len(vs)-1-i] = v
		}
		parts = append(parts, k+": "+strings.Join(rev, ", "))
	}
	sep := ", "
	for _, p := range parts {
		if strings.Contains(p, ",") {
			sep = "; "
			break
		}
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, sep)
}

func prepValue(t tlv) string {
	if t.tag == 12 || t.tag == 19 || t.tag == 20 || t.tag == 22 || t.tag == 28 || t.tag == 30 || t.tag == 26 {
		return strings.Join(strings.Fields(strings.ToLower(stringValue(t))), " ")
	}
	return string(t.full)
}

// namesEqual approximates asn1crypto Name equality (RFC 5280 caseIgnoreMatch on string values).
func namesEqual(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	ra, err1 := parseName(a)
	rb, err2 := parseName(b)
	if err1 != nil || err2 != nil || len(ra) != len(rb) {
		return false
	}
	for i := range ra {
		if len(ra[i]) != len(rb[i]) {
			return false
		}
		set := map[string]int{}
		for _, x := range ra[i] {
			set[x.oid+"\x00"+prepValue(x.value)]++
		}
		for _, y := range rb[i] {
			k := y.oid + "\x00" + prepValue(y.value)
			if set[k] == 0 {
				return false
			}
			set[k]--
		}
	}
	return true
}

// --- validation ---

func hashBytes(h crypto.Hash, data []byte) ([]byte, error) {
	if !h.Available() {
		return nil, errors.New("unsupported digest algorithm")
	}
	w := h.New()
	w.Write(data)
	return w.Sum(nil), nil
}

type signerInfo struct {
	sidIssuerSerial *tlv
	sidSKI          []byte
	digest          crypto.Hash
	signedAttrs     tlv
	hasAttrs        bool
	sigAlg          tlv
	signature       []byte
}

func parseSignerInfo(t tlv) (*signerInfo, error) {
	c, err := seqOf(t, 16, 5)
	if err != nil {
		return nil, err
	}
	si := &signerInfo{}
	if c[1].universal(16) {
		v := c[1]
		si.sidIssuerSerial = &v
	} else if c[1].is(2, 0) {
		si.sidSKI = c[1].body
	} else {
		return nil, errors.New("malformed SignerIdentifier")
	}
	dOID, _, err := algOID(c[2])
	if err != nil {
		return nil, err
	}
	h, ok := digestByOID[dOID]
	if !ok {
		return nil, fmt.Errorf("unsupported digest algorithm %s", dOID)
	}
	if h == crypto.SHA1 {
		return nil, evidenceErr("SHA-1 signer digest is not acceptable")
	}
	si.digest = h
	rest := c[3:]
	if len(rest) > 0 && rest[0].is(2, 0) {
		si.signedAttrs, si.hasAttrs = rest[0], true
		rest = rest[1:]
	}
	if len(rest) < 2 {
		return nil, errors.New("malformed SignerInfo")
	}
	si.sigAlg = rest[0]
	if !rest[1].universal(4) {
		return nil, errors.New("malformed SignerInfo")
	}
	si.signature = rest[1].body
	return si, nil
}

func (si *signerInfo) attrs() ([][2]any, error) {
	if !si.hasAttrs {
		return nil, nil
	}
	list, err := children(si.signedAttrs)
	if err != nil {
		return nil, err
	}
	var out [][2]any
	for _, a := range list {
		ac, err := seqOf(a, 16, 2)
		if err != nil || len(ac) != 2 {
			return nil, errors.New("malformed attribute")
		}
		o, err := ac[0].oid()
		if err != nil {
			return nil, err
		}
		vals, err := seqOf(ac[1], 17, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, [2]any{o, vals})
	}
	return out, nil
}

func verifyCMSSignature(cert *x509.Certificate, si *signerInfo, signed []byte) error {
	alg, params, err := algOID(si.sigAlg)
	if err != nil {
		return err
	}
	switch pub := cert.PublicKey.(type) {
	case *mldsa.PublicKey:
		// RFC 9882: pure ML-DSA with an empty context over DER(signedAttrs); parameters absent.
		want := map[int]string{mldsa.MLDSA65().PublicKeySize(): oidMLDSA65, mldsa.MLDSA87().PublicKeySize(): oidMLDSA87}
		if expected, ok := want[len(pub.Bytes())]; !ok || alg != expected || len(params) != 0 {
			return errors.New("signature algorithm does not match key")
		}
		return mldsa.Verify(pub, signed, si.signature, nil)
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return errors.New("RSA signer key under 2048 bits")
		}
		if alg == "1.2.840.113549.1.1.10" {
			if len(params) != 1 {
				return errors.New("missing or malformed RSASSA-PSS parameters")
			}
			pc, err := seqOf(params[0], 16, 0)
			if err != nil {
				return err
			}
			h, mgfOID, mgfHash, salt, trailer := crypto.SHA1, oidMGF1, crypto.SHA1, 20, int64(1)
			lastTag := -1
			nullOrAbsent := func(ps []tlv) bool {
				return len(ps) == 0 || (len(ps) == 1 && ps[0].universal(5) && len(ps[0].body) == 0)
			}
			for _, p := range pc {
				if p.class != 2 || !p.constructed || p.tag < 0 || p.tag > 3 || p.tag <= lastTag {
					return errors.New("invalid RSASSA-PSS parameters")
				}
				lastTag = p.tag
				inner, err := readOne(p.body)
				if err != nil {
					return err
				}
				switch p.tag {
				case 0:
					o, hp, err := algOID(inner)
					if err != nil || !nullOrAbsent(hp) {
						return errors.New("invalid PSS hashAlgorithm")
					}
					if h = digestByOID[o]; h == 0 {
						return errors.New("unsupported PSS hash")
					}
				case 1:
					o, mp, err := algOID(inner)
					if err != nil || o != oidMGF1 || len(mp) != 1 {
						return errors.New("unsupported PSS maskGenAlgorithm")
					}
					mgfOID = o
					mho, mhp, err := algOID(mp[0])
					if err != nil || !nullOrAbsent(mhp) {
						return errors.New("invalid PSS MGF1 hashAlgorithm")
					}
					if mgfHash = digestByOID[mho]; mgfHash == 0 {
						return errors.New("unsupported PSS MGF1 hash")
					}
				case 2:
					n, err := inner.integer()
					if err != nil || !n.IsInt64() {
						return errors.New("invalid PSS saltLength")
					}
					sv := n.Int64()
					if sv <= 0 || sv > int64(pub.Size()) {
						return errors.New("invalid PSS saltLength")
					}
					salt = int(sv)
				case 3:
					n, err := inner.integer()
					if err != nil || !n.IsInt64() || n.Int64() != 1 {
						return errors.New("unsupported PSS trailerField")
					}
					trailer = n.Int64()
				}
			}
			if h != crypto.SHA256 && h != crypto.SHA384 && h != crypto.SHA512 {
				return errors.New("unsupported or weak PSS hash")
			}
			if mgfOID != oidMGF1 || mgfHash != h {
				return errors.New("PSS maskGenAlgorithm does not match hashAlgorithm")
			}
			if salt <= 0 || trailer != 1 {
				return errors.New("invalid RSASSA-PSS parameters")
			}
			d, err := hashBytes(h, signed)
			if err != nil {
				return err
			}
			return rsa.VerifyPSS(pub, h, d, si.signature, &rsa.PSSOptions{SaltLength: salt, Hash: h})
		}
		h := si.digest
		if alg != "1.2.840.113549.1.1.1" {
			var ok bool
			if h, ok = sigHashByOID[alg]; !ok || strings.HasPrefix(alg, "1.2.840.10045") {
				return errors.New("unsupported RSA signature algorithm")
			}
		}
		if h == crypto.SHA1 {
			return errors.New("SHA-1 signatures are not acceptable")
		}
		d, err := hashBytes(h, signed)
		if err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(pub, h, d, si.signature)
	case *ecdsa.PublicKey:
		h := si.digest
		if alg != "1.2.840.10045.2.1" {
			var ok bool
			if h, ok = sigHashByOID[alg]; !ok || !strings.HasPrefix(alg, "1.2.840.10045") {
				return errors.New("unsupported ECDSA signature algorithm")
			}
		}
		if h == crypto.SHA1 {
			return errors.New("SHA-1 signatures are not acceptable")
		}
		d, err := hashBytes(h, signed)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(pub, d, si.signature) {
			return errors.New("invalid signature")
		}
		return nil
	}
	return errors.New("unsupported public key")
}

type essID struct {
	hash         crypto.Hash
	certHash     []byte
	issuerSerial *tlv
}

func parseESSIDs(attrValue tlv, v2 bool) ([]essID, error) {
	sc, err := seqOf(attrValue, 16, 1)
	if err != nil {
		return nil, err
	}
	list, err := seqOf(sc[0], 16, 0)
	if err != nil {
		return nil, err
	}
	var out []essID
	for _, item := range list {
		ic, err := seqOf(item, 16, 1)
		if err != nil {
			return nil, err
		}
		id := essID{hash: crypto.SHA1}
		if v2 {
			id.hash = crypto.SHA256
			if ic[0].universal(16) {
				o, _, err := algOID(ic[0])
				if err != nil {
					return nil, err
				}
				h, ok := digestByOID[o]
				if !ok {
					return nil, fmt.Errorf("unsupported ESS hash %s", o)
				}
				id.hash = h
				ic = ic[1:]
			}
		}
		if len(ic) == 0 || !ic[0].universal(4) {
			return nil, errors.New("malformed ESSCertID")
		}
		id.certHash = ic[0].body
		if len(ic) > 1 {
			v := ic[1]
			id.issuerSerial = &v
		}
		out = append(out, id)
	}
	return out, nil
}

func essMatches(cert *x509.Certificate, id essID) bool {
	d, err := hashBytes(id.hash, cert.Raw)
	if err != nil || !bytes.Equal(d, id.certHash) {
		return false
	}
	if id.issuerSerial == nil {
		return true
	}
	isc, err := seqOf(*id.issuerSerial, 16, 2)
	if err != nil {
		return false
	}
	gns, err := seqOf(isc[0], 16, 0)
	if err != nil || len(gns) != 1 || !gns[0].is(2, 4) {
		return false
	}
	inner, err := readOne(gns[0].body)
	if err != nil || !namesEqual(inner.full, cert.RawIssuer) {
		return false
	}
	serial, err := isc[1].integer()
	return err == nil && serial.Cmp(cert.SerialNumber) == 0
}

func findSigner(certs []*x509.Certificate, si *signerInfo) *x509.Certificate {
	for _, c := range certs {
		if si.sidSKI != nil {
			if bytes.Equal(c.SubjectKeyId, si.sidSKI) {
				return c
			}
			continue
		}
		isc, err := seqOf(*si.sidIssuerSerial, 16, 2)
		if err != nil {
			return nil
		}
		serial, err := isc[1].integer()
		if err == nil && serial.Cmp(c.SerialNumber) == 0 && namesEqual(isc[0].full, c.RawIssuer) {
			return c
		}
	}
	return nil
}

var oidEKU = asn1.ObjectIdentifier{2, 5, 29, 37}
var oidKU = asn1.ObjectIdentifier{2, 5, 29, 15}
var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

func findExt(c *x509.Certificate, oid asn1.ObjectIdentifier) (critical bool, value []byte, ok bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e.Critical, e.Value, true
		}
	}
	return false, nil, false
}

// validateTimestamp validates one token whose imprint must be SHA-512(target) against TSA roots.
func validateTimestamp(roots []*x509.Certificate, raw, target []byte) (*TimestampProof, error) {
	p, err := validateTimestampInner(roots, raw, target)
	if err != nil && !errors.Is(err, ErrEvidence) {
		return nil, evidenceErr("Unusable RFC 3161 evidence: " + err.Error())
	}
	return p, err
}

func weakCertSignature(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func validateTimestampInner(roots []*x509.Certificate, raw, target []byte) (*TimestampProof, error) {
	if !(len(raw) > 0 && len(raw) <= MaxRecordLine) || len(target) == 0 {
		return nil, evidenceErr("Unexpected token or target size")
	}
	sd, info, err := tokenInfo(raw)
	if err != nil {
		return nil, err
	}
	imprint := sha512.Sum512(target)
	if !bytes.Equal(info.hashed, imprint[:]) {
		return nil, evidenceErr("Timestamp imprint does not match the SDPP signature")
	}
	si, err := parseSignerInfo(sd.signerInfo)
	if err != nil {
		return nil, err
	}
	attrs, err := si.attrs()
	if err != nil {
		return nil, err
	}
	type essAttr struct {
		v2     bool
		values []tlv
	}
	var ess []essAttr
	seenType := map[string]bool{}
	for _, a := range attrs {
		o := a[0].(string)
		if o == oidSigningCert || o == oidSigningCert2 {
			ess = append(ess, essAttr{o == oidSigningCert2, a[1].([]tlv)})
			seenType[o] = true
		}
	}
	if len(ess) == 0 || len(seenType) != len(ess) {
		return nil, evidenceErr("Missing or repeated signing-certificate attribute")
	}
	moment := info.genTime

	untrusted := evidenceErr("TSA signature or certification path did not validate")
	var certs []*x509.Certificate
	for _, der := range sd.certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	leaf := findSigner(certs, si)
	if leaf == nil {
		return nil, errors.New("signer certificate not found in token")
	}
	// Integrity: content-type and message-digest attributes, then the signature.
	var ctVals, mdVals [][]tlv
	for _, a := range attrs {
		switch a[0].(string) {
		case oidContentType:
			ctVals = append(ctVals, a[1].([]tlv))
		case oidMessageDig:
			mdVals = append(mdVals, a[1].([]tlv))
		}
	}
	if len(ctVals) != 1 || len(ctVals[0]) != 1 {
		return nil, errors.New("Content type not found in signature, or multiple content-type attributes present.")
	}
	if o, err := ctVals[0][0].oid(); err != nil || o != oidTSTInfo {
		return nil, errors.New("Content type did not match expected value tst_info")
	}
	if len(mdVals) != 1 || len(mdVals[0]) != 1 || !mdVals[0][0].universal(4) {
		return nil, errors.New("Message digest not found in signature, or multiple message digest attributes present.")
	}
	contentDigest, err := hashBytes(si.digest, sd.eContent)
	if err != nil {
		return nil, err
	}
	signedAttrs := append([]byte{0x31}, si.signedAttrs.full[1:]...)
	if err := verifyCMSSignature(leaf, si, signedAttrs); err != nil || !bytes.Equal(contentDigest, mdVals[0][0].body) {
		return nil, untrusted
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	inter := x509.NewCertPool()
	for _, c := range certs {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: pool, Intermediates: inter, CurrentTime: moment,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil || len(chains) == 0 {
		return nil, untrusted
	}

	critical, _, has := findExt(leaf, oidEKU)
	if !has || !critical || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping ||
		len(leaf.UnknownExtKeyUsage) != 0 {
		return nil, evidenceErr("TSA signer must have critical, exclusive timestamp-signing EKU")
	}
	if _, _, has := findExt(leaf, oidKU); has && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return nil, evidenceErr("TSA key usage does not permit signing")
	}
	if info.tsa != nil {
		match := false
		gn, err := readOne(info.tsa)
		if err != nil {
			return nil, err
		}
		if gn.is(2, 4) {
			if inner, err := readOne(gn.body); err == nil && namesEqual(inner.full, leaf.RawSubject) {
				match = true
			}
		}
		if _, san, has := findExt(leaf, oidSAN); has && !match {
			if st, err := readOne(san); err == nil {
				if list, err := children(st); err == nil {
					for _, s := range list {
						if bytes.Equal(s.full, info.tsa) {
							match = true
						}
					}
				}
			}
		}
		if !match {
			return nil, evidenceErr("TSA name does not identify signer")
		}
	}
	var parsedESS [][]essID
	for _, attr := range ess {
		if len(attr.values) != 1 {
			return nil, evidenceErr("Invalid signing-certificate attribute")
		}
		ids, err := parseESSIDs(attr.values[0], attr.v2)
		if err != nil {
			return nil, err
		}
		parsedESS = append(parsedESS, ids)
	}
	var pathErr error
	var notAfter time.Time
	var anchor *x509.Certificate
	for _, path := range chains {
		candidateNotAfter := path[0].NotAfter
		var err error
		for i, c := range path {
			if moment.Before(c.NotBefore) || moment.After(c.NotAfter) {
				err = evidenceErr("TSA certificate path not valid at genTime")
				break
			}
			if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
				err = evidenceErr("TSA certificate path uses an RSA key under 2048 bits")
				break
			}
			if i < len(path)-1 && weakCertSignature(c.SignatureAlgorithm) {
				err = evidenceErr("TSA certificate path uses an MD5 or SHA-1 signature")
				break
			}
			if c.NotAfter.Before(candidateNotAfter) {
				candidateNotAfter = c.NotAfter
			}
		}
		if err == nil {
			for _, ids := range parsedESS {
				bad := len(ids) == 0 || !essMatches(leaf, ids[0])
				for _, ref := range ids[min(1, len(ids)):] {
					found := false
					for _, c := range path {
						found = found || essMatches(c, ref)
					}
					bad = bad || !found
				}
				if bad {
					err = evidenceErr("Signing-certificate identifier does not match TSA path")
					break
				}
			}
		}
		if err == nil {
			notAfter = candidateNotAfter
			anchor = path[len(path)-1]
			break
		}
		if pathErr == nil {
			pathErr = err
		}
	}
	if anchor == nil {
		return nil, pathErr
	}
	proof := &TimestampProof{Time: moment.Unix(), Authority: humanFriendlyName(leaf.RawSubject), NotAfter: notAfter.Unix(), genTime: moment}
	proof.AnchorSHA256 = fmt.Sprintf("%x", sha256.Sum256(anchor.Raw))
	proof.TrustSource = "user-supplied"
	if _, _, err := info.timeBounds(&proof.AccuracyMs, nil); err != nil {
		return nil, err
	}
	return proof, nil
}

// responseToken checks a TimeStampResp against its request and the covered target bytes and
// returns the token.
func responseToken(response, query, target []byte) ([]byte, error) {
	tok, err := responseTokenInner(response, query, target)
	if err != nil && !errors.Is(err, ErrEvidence) {
		return nil, evidenceErr("Invalid timestamp exchange: " + err.Error())
	}
	return tok, err
}

func responseTokenInner(response, query, target []byte) ([]byte, error) {
	reqT, err := readOne(query)
	if err != nil {
		return nil, err
	}
	rc, err := seqOf(reqT, 16, 2)
	if err != nil {
		return nil, err
	}
	respT, err := readOne(response)
	if err != nil {
		return nil, err
	}
	pc, err := seqOf(respT, 16, 1)
	if err != nil {
		return nil, err
	}
	status, err := seqOf(pc[0], 16, 1)
	if err != nil {
		return nil, err
	}
	st, err := status[0].integer()
	if err != nil {
		return nil, err
	}
	if !(st.IsInt64() && (st.Int64() == 0 || st.Int64() == 1)) {
		return nil, evidenceErr("The authority did not grant the timestamp request")
	}
	if len(pc) < 2 {
		return nil, errors.New("missing time_stamp_token")
	}
	token := pc[1].full
	_, info, err := tokenInfo(token)
	if err != nil {
		return nil, err
	}
	version, err := rc[0].integer()
	if err != nil {
		return nil, err
	}
	mi, err := seqOf(rc[1], 16, 2)
	if err != nil {
		return nil, err
	}
	alg, _, err := algOID(mi[0])
	if err != nil {
		return nil, err
	}
	var policy string
	var nonce *big.Int
	certReq := false
	for _, f := range rc[2:] {
		switch {
		case f.universal(6):
			if policy, err = f.oid(); err != nil {
				return nil, err
			}
		case f.universal(2):
			if nonce, err = f.integer(); err != nil {
				return nil, err
			}
		case f.universal(1):
			certReq = len(f.body) == 1 && f.body[0] != 0
		}
	}
	h := sha512.Sum512(target)
	if version.Cmp(big.NewInt(1)) != 0 || !certReq || nonce == nil || info.nonce == nil || nonce.Cmp(info.nonce) != 0 ||
		alg != oidSHA512 || !mi[1].universal(4) || !bytes.Equal(mi[1].body, h[:]) ||
		(policy != "" && policy != info.policy) {
		return nil, evidenceErr("Timestamp request, response nonce, policy or selected signature does not match")
	}
	return token, nil
}

// parseRootsPEM mirrors timestamps.load_roots.
func parseRootsPEM(data []byte) ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		roots = append(roots, c)
	}
	if len(roots) == 0 {
		return nil, errors.New("Supply at least one independently trusted TSA CA certificate in PEM format")
	}
	return roots, nil
}
