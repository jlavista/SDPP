package sdpp

import (
	"crypto/sha512"
	"encoding/base32"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxHTTPSKeyFile  = 4096
	MaxPublicKeyFile = MaxHTTPSKeyFile
	keyDirectory     = "/.well-known/sdpp/"
)

// KeyFileStem encodes the first 100 bits of the full SHA-512 fingerprint, not its Base64 text.
func KeyFileStem(ph string) (string, error) {
	if len(ph) != 88 {
		return "", formatErr("Expected a canonical SHA-512 fingerprint")
	}
	raw, err := decode64(ph, sha512.Size)
	if err != nil {
		return "", err
	}
	p := strings.ToLower(base32.StdEncoding.EncodeToString(raw)[:20])
	return strings.Join([]string{p[:4], p[4:8], p[8:12], p[12:16], p[16:]}, "-"), nil
}

func keyPath(domain, selector, ph string) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	stem, err := KeyFileStem(ph)
	if err != nil {
		return "", err
	}
	return keyDirectory + stem + ".json", nil
}

// HTTPSKeyURL returns the JSON URL for a full current or historical fingerprint.
func HTTPSKeyURL(domain, selector, ph string) (string, error) {
	path, err := keyPath(domain, selector, ph)
	if err != nil {
		return "", err
	}
	return "https://" + domain + path, nil
}

// HTTPSKeyFile emits the canonical publisher JSON (including LF) for an active key.
func HTTPSKeyFile(publicKey []byte, domain, selector string, notAfter ...int64) (string, error) {
	line, err := DNSTXTRecord(publicKey, notAfter...)
	if err != nil {
		return "", err
	}
	return HTTPSRecordFile(domain, selector, b64(sha512Of(publicKey)), line, publicKey)
}

func publicationRecord(ph, line string) (*keyRecord, error) {
	k, ok, err := parseKeyRecord(line)
	if !ok || err != nil || lookupAlgorithm(k.algorithm) == nil {
		return nil, formatErr("Malformed DNS key record")
	}
	if k.ph != nil && b64(k.ph) != ph {
		return nil, keyMismatch(ErrKeyHashMismatch)
	}
	return k, nil
}

// HTTPSRecordFile emits the canonical JSON (including LF) for a DNS line at the URL of ph.
// Supply one matching public key for an active record. For a tombstone, omit the key
// and supply the saved original digest as ph.
func HTTPSRecordFile(domain, selector, ph, line string, publicKey ...[]byte) (string, error) {
	if _, err := HTTPSKeyURL(domain, selector, ph); err != nil {
		return "", err
	}
	k, err := publicationRecord(ph, line)
	if err != nil {
		return "", err
	}
	prefix := `{"v":"SDPP1","d":"` + domain + `","s":"` + selector + `","a":"` + k.algorithm + `"`
	if k.ph == nil {
		if len(publicKey) != 0 {
			return "", formatErr("A revocation must omit the public key")
		}
		return prefix + `,"ph":""}` + "\n", nil
	}
	if len(publicKey) != 1 || len(publicKey[0]) != lookupAlgorithm(k.algorithm).params.PublicKeySize() {
		return "", formatErr("Expected one public key of the specified algorithm")
	}
	if b64(sha512Of(publicKey[0])) != ph {
		return "", keyMismatch(ErrKeyHashMismatch)
	}
	body := prefix + `,"p":"` + b64(publicKey[0]) + `","ph":"` + ph + `"`
	if k.notAfter != nil {
		body += `,"na":` + strconv.FormatInt(*k.notAfter, 10)
	}
	return body + "}\n", nil
}

// KeyFileInfo describes a syntactically consistent public file, not proof of authorization or ownership.
type KeyFileInfo struct {
	Domain    string `json:"domain"`
	Selector  string `json:"selector"`
	Algorithm string `json:"algorithm"`
	PH        string `json:"ph"`
	// Revoked describes a file with empty ph=, not an authenticated DNS result.
	// PH is empty. Filename and URL are known only for an explicit historical lookup.
	Revoked   bool   `json:"revoked"`
	NotAfter  *int64 `json:"na,omitempty"`
	PublicKey []byte `json:"-"`
	Filename  string `json:"filename"`
	URL       string `json:"url"`
}

// Match the wire grammar, not equivalent JSON: no escapes, reordered or extra
// members, or whitespace other than the one mandatory terminal LF.
var fileLabels = regexp.MustCompile(`^\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"([a-z][a-z0-9-]{0,31})"` +
	`(?:,"p":"([A-Za-z0-9+/]+={0,2})")?,"ph":"([A-Za-z0-9+/]{86}==)?"(?:,"na":(0|[1-9][0-9]{0,11}))?\}\n$`)

// InspectKeyFile reads a possibly renamed JSON file entirely offline. A revocation
// tombstone retains its labels but cannot supply its own original URL.
func InspectKeyFile(body []byte) (*KeyFileInfo, error) {
	return parsePublicFile(body, false)
}

func parsePublicFile(body []byte, archive bool) (*KeyFileInfo, error) {
	malformed := formatErr("Malformed SDPP public key file")
	if len(body) > MaxPublicKeyFile {
		return nil, malformed
	}
	m := fileLabels.FindStringSubmatch(string(body))
	if m == nil {
		return nil, malformed
	}
	f := &KeyFileInfo{Domain: m[1], Selector: m[2], Algorithm: m[3], PH: m[5]}
	alg := lookupAlgorithm(f.Algorithm)
	if _, err := owner(f.Domain, f.Selector); err != nil || (!archive && alg == nil) {
		return nil, malformed
	}
	if f.PH == "" {
		if m[4] != "" || m[6] != "" {
			return nil, malformed
		}
		f.Revoked = true
		return f, nil
	}
	// Unknown algorithms can only supply conflicting archive evidence. The
	// file limit bounds their key length; still require the complete digest.
	size := -1
	if alg != nil {
		size = alg.params.PublicKeySize()
	}
	key, err := decode64(m[4], size)
	if err != nil || len(key) == 0 {
		return nil, malformed
	}
	if b64(sha512Of(key)) != f.PH {
		return nil, newErr(ErrKeyHashMismatch.Error(), ErrKeyHashMismatch, ErrFormat)
	}
	f.PublicKey = key
	if m[6] != "" {
		na, _ := strconv.ParseInt(m[6], 10, 64)
		if na > maxTimestamp {
			return nil, malformed
		}
		f.NotAfter = &na
	}
	stem, _ := KeyFileStem(f.PH)
	f.Filename = stem + ".json"
	f.URL = "https://" + f.Domain + keyDirectory + f.Filename
	return f, nil
}

func (f *KeyFileInfo) dnsLine() string {
	line := "v=SDPP1; a=" + f.Algorithm + "; ph=" + f.PH
	if f.NotAfter != nil {
		line += "; na=" + strconv.FormatInt(*f.NotAfter, 10)
	}
	return line
}

// PublicFileOwner reads the declared labels even on a revocation tombstone, for
// preventing local selector reuse, including conflicts with unknown algorithms.
// It does not verify ownership.
func PublicFileOwner(body []byte) (domain, selector string, err error) {
	f, err := parsePublicFile(body, true)
	if err != nil {
		return "", "", err
	}
	return f.Domain, f.Selector, nil
}

// CheckKeyPublications rejects conflicting active files before a batch is published.
// Different domains may share a stem; a single URL must have one exact record.
func CheckKeyPublications(bodies ...[]byte) error {
	owners := make(map[string]string)
	records := make(map[string]string)
	for _, body := range bodies {
		f, err := InspectKeyFile(body)
		if err != nil {
			return err
		}
		if f.Revoked {
			return formatErr("A tombstone requires the original publication fingerprint")
		}
		name, _ := owner(f.Domain, f.Selector)
		if old, ok := owners[name]; ok && old != f.PH {
			return formatErr("Selector reuse at " + name)
		}
		if old, ok := records[f.URL]; ok && old != string(body) {
			return formatErr("Conflicting records at " + f.URL)
		}
		owners[name], records[f.URL] = f.PH, string(body)
	}
	return nil
}

func keyMismatch(kind error) error { return newErr(kind.Error(), kind, ErrDiscovery) }

// ValidateKeyFile checks a file against an independently established identity, digest and
// requested basename. Algorithm may be empty for a digest-only diagnostic.
func ValidateKeyFile(body []byte, domain, selector, algorithm, ph, filename string) (*KeyFileInfo, error) {
	return validateKeyFile(body, domain, selector, algorithm, ph, filename, false)
}

func validateKeyFile(body []byte, domain, selector, algorithm, ph, filename string, historical bool) (*KeyFileInfo, error) {
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	stem, err := KeyFileStem(ph)
	if err != nil {
		return nil, err
	}
	if historical {
		filename = stem + ".json"
	}
	f, err := InspectKeyFile(body)
	if err != nil {
		return nil, err
	}
	switch {
	case f.Domain != domain:
		return nil, keyMismatch(ErrDomainMismatch)
	case f.Selector != selector:
		return nil, keyMismatch(ErrSelectorMismatch)
	case algorithm != "" && f.Algorithm != algorithm:
		return nil, keyMismatch(ErrKeyAlgorithmMismatch)
	case historical && f.Revoked:
		f.Filename = filename
		f.URL = "https://" + domain + keyDirectory + filename
	case f.Revoked:
		return nil, discoveryErr("A revocation tombstone cannot confirm an active key")
	case f.PH != ph:
		return nil, keyMismatch(ErrKeyHashMismatch)
	case f.Filename != filename:
		return nil, keyMismatch(ErrKeyFilenameMismatch)
	}
	return f, nil
}

// ValidateLookupKey checks an explicit JSON diagnostic response at the URL
// derived from ph. A matching tombstone identifies an unverified marker at
// that location, not proof of the prior digest or authorization.
func ValidateLookupKey(body []byte, domain, selector, algorithm, ph string) (*KeyFileInfo, error) {
	return validateKeyFile(body, domain, selector, algorithm, ph, "", true)
}

// ValidateHTTPSConfirmation checks the direct publisher response against the
// agreed active DNS line, including any retirement cutoff.
func ValidateHTTPSConfirmation(body []byte, domain, selector, dnsLine string) error {
	k, ok, err := parseKeyRecord(dnsLine)
	if err != nil || !ok || k.ph == nil {
		return formatErr("Expected an active DNS key record")
	}
	if len(body) > MaxHTTPSKeyFile {
		return formatErr("Publisher HTTPS record exceeds the size limit")
	}
	ph := b64(k.ph)
	stem, _ := KeyFileStem(ph)
	f, err := ValidateKeyFile(body, domain, selector, k.algorithm, ph, stem+".json")
	if err != nil {
		return err
	}
	if f.dnsLine() != dnsLine {
		return discoveryErr("Publisher HTTPS retirement cutoff differs from DNS")
	}
	return nil
}

// LookupHTTPSKey explicitly contacts the publisher for a current or historical JSON record.
// It does not consult SDPP DNS, establish trust, or participate in Verify.
func LookupHTTPSKey(domain, selector, algorithm, ph string) (*KeyFileInfo, error) {
	if algorithm != "" && lookupAlgorithm(algorithm) == nil {
		return nil, algorithmErr("Unsupported public key algorithm")
	}
	body, err := FetchHTTPSKey(domain, selector, ph)
	if err != nil {
		return nil, err
	}
	return ValidateLookupKey(body, domain, selector, algorithm, ph)
}
