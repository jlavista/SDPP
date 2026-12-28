package sdpp

import (
	"bytes"
	"crypto/sha512"
	"encoding/base32"
	"regexp"
	"strings"
)

const (
	MaxHTTPSKeyFile  = 512
	MaxPublicKeyFile = 4096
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

func keyPath(domain, selector, ph, ext string) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	stem, err := KeyFileStem(ph)
	if err != nil {
		return "", err
	}
	return keyDirectory + stem + ext, nil
}

func wellKnown(domain, selector, ph, ext string) (string, error) {
	path, err := keyPath(domain, selector, ph, ext)
	if err != nil {
		return "", err
	}
	return "https://" + domain + path, nil
}

// HTTPSKeyURL returns the .txt URL for a full current or historical fingerprint.
func HTTPSKeyURL(domain, selector, ph string) (string, error) {
	return wellKnown(domain, selector, ph, ".txt")
}

// PublicKeyURL returns the optional .pub URL for the same fingerprint.
func PublicKeyURL(domain, selector, ph string) (string, error) {
	return wellKnown(domain, selector, ph, ".pub")
}

func labeledLine(domain, selector, line string) string {
	return "v=SDPP1; d=" + domain + "; s=" + selector + "; " + strings.TrimPrefix(line, "v=SDPP1; ")
}

// HTTPSKeyFile emits the self-identifying hash record, including the optional DNS retirement cutoff.
func HTTPSKeyFile(publicKey []byte, domain, selector string, notAfter ...int64) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	line, err := DNSTXTRecord(publicKey, notAfter...)
	if err != nil {
		return "", err
	}
	return labeledLine(domain, selector, line) + "\n", nil
}

// HTTPSRecordFile labels a canonical DNS line for publication at the URL of ph.
// For a tombstone (empty ph= in DNS), ph must be the saved original digest.
func HTTPSRecordFile(domain, selector, ph, line string) (string, error) {
	if _, err := HTTPSKeyURL(domain, selector, ph); err != nil {
		return "", err
	}
	k, ok, err := parseKeyRecord(line)
	if !ok || err != nil || lookupAlgorithm(k.algorithm) == nil {
		return "", formatErr("Malformed DNS key record")
	}
	if k.ph != nil && b64(k.ph) != ph {
		return "", keyMismatch(ErrKeyHashMismatch)
	}
	return labeledLine(domain, selector, line) + "\n", nil
}

// PublicKeyFile emits the optional labeled raw ML-DSA key file, never used for authorization.
func PublicKeyFile(publicKey []byte, domain, selector string) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	alg, err := KeyAlgorithm(publicKey)
	if err != nil {
		return "", err
	}
	return labeledLine(domain, selector, "a="+alg+"; p="+b64(publicKey)) + "\n", nil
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

var fileLabels = regexp.MustCompile(`^v=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=([a-z][a-z0-9-]{0,31}); (.+)$`)

// InspectKeyFile reads a renamed .txt or .pub entirely offline. A revocation
// tombstone retains its labels but cannot supply its own original URL.
func InspectKeyFile(body []byte) (*KeyFileInfo, error) {
	return parsePublicFile(body, false)
}

func parsePublicFile(body []byte, archive bool) (*KeyFileInfo, error) {
	malformed := formatErr("Malformed SDPP public key file")
	if len(body) > MaxPublicKeyFile {
		return nil, malformed
	}
	line := strings.TrimSuffix(string(body), "\n")
	m := fileLabels.FindStringSubmatch(line)
	if m == nil {
		return nil, malformed
	}
	f := &KeyFileInfo{Domain: m[1], Selector: m[2], Algorithm: m[3]}
	// A syntactically valid archived hash record can contradict the requested
	// record even when this verifier does not implement its algorithm.
	if _, err := owner(f.Domain, f.Selector); err != nil || (!archive && lookupAlgorithm(f.Algorithm) == nil) {
		return nil, malformed
	}
	ext := ".txt"
	if p, ok := strings.CutPrefix(m[4], "p="); ok {
		if archive {
			return nil, malformed
		}
		key, err := decode64(p, lookupAlgorithm(f.Algorithm).params.PublicKeySize())
		if err != nil {
			return nil, malformed
		}
		f.PublicKey, ext = key, ".pub"
		f.PH, _ = KeyFingerprint(key)
	} else {
		if len(body) > MaxHTTPSKeyFile {
			return nil, malformed
		}
		k, ok, err := parseKeyRecord("v=SDPP1; a=" + m[3] + "; " + m[4])
		if !ok || err != nil {
			return nil, malformed
		}
		if k.ph == nil {
			f.Revoked = true
			return f, nil
		}
		f.PH, f.NotAfter = b64(k.ph), k.notAfter
	}
	stem, _ := KeyFileStem(f.PH)
	f.Filename = stem + ext
	f.URL = "https://" + f.Domain + keyDirectory + f.Filename
	return f, nil
}

// PublicFileOwner reads the declared labels even on a revocation tombstone, for
// preventing local selector reuse. It does not verify ownership.
func PublicFileOwner(body []byte) (domain, selector string, err error) {
	f, err := InspectKeyFile(body)
	if err != nil {
		return "", "", err
	}
	return f.Domain, f.Selector, nil
}

// CheckKeyPublications rejects conflicting active files before a batch is published.
// Different domains may share a stem; on one domain both extensions share the same slot.
func CheckKeyPublications(bodies ...[]byte) error {
	type identity struct{ selector, algorithm, ph string }
	slots := make(map[string]identity)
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
		stem, _, _ := strings.Cut(f.Filename, ".")
		slot := f.Domain + "/" + stem
		id := identity{f.Selector, f.Algorithm, f.PH}
		if old, ok := slots[slot]; ok && old != id {
			return formatErr("Conflicting records at " + f.URL)
		}
		if old, ok := owners[name]; ok && old != f.PH {
			return formatErr("Selector reuse at " + name)
		}
		line := strings.TrimSuffix(string(body), "\n")
		if old, ok := records[f.URL]; ok && old != line {
			return formatErr("Conflicting records at " + f.URL)
		}
		slots[slot], owners[name], records[f.URL] = id, f.PH, line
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
		filename = stem + ".txt"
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

// ValidateLookupKey checks an explicit .txt diagnostic response at the URL
// derived from ph. A matching tombstone identifies an unverified marker at
// that location, not proof of the prior digest or authorization.
func ValidateLookupKey(body []byte, domain, selector, algorithm, ph string) (*KeyFileInfo, error) {
	return validateKeyFile(body, domain, selector, algorithm, ph, "", true)
}

// ValidateHTTPSConfirmation checks the direct publisher response against the
// agreed active DNS line. Only this transport permits CRLF in place of LF.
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
	data := body
	if bytes.HasSuffix(body, []byte("\r\n")) {
		data = append(bytes.Clone(body[:len(body)-2]), '\n')
	}
	if _, err := ValidateKeyFile(data, domain, selector, k.algorithm, ph, stem+".txt"); err != nil {
		return err
	}
	if !httpsLineMatches(body, labeledLine(domain, selector, dnsLine)) {
		return discoveryErr("Publisher HTTPS retirement cutoff differs from DNS")
	}
	return nil
}

// LookupHTTPSKey explicitly contacts the publisher for a current or historical hash record.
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
