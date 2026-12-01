package sdpp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Version is the SDPP library API version (libraries/API.md).
const Version = "0.1.0"

// PublicRoots selects PublicTSARootsPEM when passed as VerifyOptions.TSARoots.
const PublicRoots = "public"

// LastRecord selects the last record of a sidecar or embedded payload in TimestampOptions.Record.
const LastRecord = "last"

// Statuses lists every verification status string in documented order.
var Statuses = []string{StatusVerifiedDNSSEC, StatusVerifiedDNSHTTPS, StatusInvalid, StatusRevoked, StatusUnableToVerify, StatusUnsigned}

// SignResult is the outcome of SignFile.
type SignResult struct {
	// Mode is "embedded" or "detached".
	Mode string
	// Format is the embedded binding identifier, or "" in detached mode.
	Format string
	// File is the signed copy (embedded) or the unchanged original (detached).
	File []byte
	// Sidecar is the detached sidecar, or nil in embedded mode.
	Sidecar []byte
}

// OfflineResult is the outcome of VerifyOffline for one record.
type OfflineResult struct {
	Domain   string
	Selector string
	// Time is nil when the record could not be parsed.
	Time   *int64
	Valid  bool
	Reason string
}

// TimestampProof is the outcome of VerifyTimestamp.
type TimestampProof struct {
	Time      int64
	Authority string
}

// SignOptions are the optional arguments of the signing functions.
type SignOptions struct {
	// Source is an absolute HTTP(S) URI stored as u=; "" for none.
	Source string
	// Time is the signing time in Unix seconds; nil means now.
	Time *int64
	// Filename routes text formats such as .html, .js, .css and .json.
	Filename string
	// ExistingSidecar (SignDetached only) keeps its lines and appends the new record.
	ExistingSidecar []byte
	// Detached (SignFile only) disables embedding, which is the default.
	Detached bool
}

// SignFolderOptions are the optional arguments of SignFolder.
type SignFolderOptions struct {
	// Detached writes <file>.sdpp sidecars for every file instead of embedding.
	Detached bool
	// Time is the signing time in Unix seconds; nil means now.
	Time *int64
	// Warn receives warnings; nil writes "warning: ..." lines to standard error.
	Warn func(message string)
}

// VerifyOptions are the optional arguments of Verify.
type VerifyOptions struct {
	// Sidecar is a detached signature; nil uses the embedded signature.
	Sidecar []byte
	// Filename routes text formats.
	Filename string
	// Resolver is "cloudflare" (default), "google" or "quad9".
	Resolver string
	// TSARoots is a PEM bundle, []byte(PublicRoots) for PublicTSARootsPEM, or nil to skip timestamps.
	TSARoots []byte
	// LookupTXT replaces the DNS-over-HTTPS lookup (for tests).
	LookupTXT func(name string) (Answer, error)
	// FetchHTTPSKey replaces the publisher HTTPS key fetch (for tests).
	FetchHTTPSKey func(domain, selector string) ([]byte, error)
}

// TimestampOptions are the optional arguments of TimestampRequest and TimestampAttach.
type TimestampOptions struct {
	// Record is a 1-based record number or LastRecord; "" means "1".
	Record string
	// Filename routes text formats; a name ending in .sdpp forces sidecar handling.
	Filename string
}

// Int64 returns a pointer to v, for SignOptions.Time.
func Int64(v int64) *int64 { return &v }

func when(t *int64) int64 {
	if t == nil {
		return time.Now().Unix()
	}
	return *t
}

// --- 2. Signing ---

// SignDetached returns a detached sidecar (record + LF) over SHA-256 of content, appending to
// opts.ExistingSidecar when given.
func SignDetached(content []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	var lines [][]byte
	if opts.ExistingSidecar != nil {
		var err error
		if lines, err = splitSidecar(opts.ExistingSidecar); err != nil {
			return nil, err
		}
	}
	digest := sha256.Sum256(content)
	line, err := signLine(digest[:], key, domain, selector, when(opts.Time), opts.Source, detachedBinding)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	out = append(append(out, line...), '\n')
	if _, err := splitSidecar(out); err != nil {
		return nil, err
	}
	return out, nil
}

// SignEmbedded returns data with a new record embedded (appended to any existing embedded payload).
func SignEmbedded(data []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	return signEmbedded(data, key, domain, selector, when(opts.Time), opts.Source, opts.Filename)
}

// SignFile embeds a signature when possible (default) and otherwise produces a detached sidecar.
func SignFile(data []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) (*SignResult, error) {
	o := SignOptions{}
	if opts != nil {
		o = *opts
	}
	t := when(o.Time)
	o.Time = &t
	if !o.Detached {
		signed, err := SignEmbedded(data, domain, selector, key, &o)
		if err == nil {
			return &SignResult{Mode: "embedded", Format: DetectFormat(data, o.Filename), File: signed}, nil
		}
		if !errors.Is(err, ErrFormat) {
			return nil, err
		}
	}
	sidecar, err := SignDetached(data, domain, selector, key, &SignOptions{Source: o.Source, Time: &t})
	if err != nil {
		return nil, err
	}
	return &SignResult{Mode: "detached", File: append([]byte(nil), data...), Sidecar: sidecar}, nil
}

// --- 3. Inspecting ---

// DetectFormat returns the embedded binding identifier for a file, or "".
func DetectFormat(data []byte, filename string) string {
	if b := detectBinding(data, filename); b != nil {
		return b.name
	}
	return ""
}

// ExtractEmbedded returns C and the embedded payload, or nil when the file is not a supported container.
func ExtractEmbedded(data []byte, filename string) (*Extracted, error) {
	return extract(data, filename)
}

// StripEmbedded returns C, the exact signed bytes; an error if no embedded signature is present.
func StripEmbedded(data []byte, filename string) ([]byte, error) {
	found, err := extract(data, filename)
	if err != nil {
		return nil, err
	}
	if found == nil || found.Payload == nil {
		return nil, formatErr("No embedded SDPP signature found")
	}
	return found.Content, nil
}

// --- 4. Verifying ---

func signedTarget(data, sidecar []byte, filename string) (string, []byte, []byte, error) {
	if sidecar != nil {
		return detachedBinding, data, sidecar, nil
	}
	found, err := extract(data, filename)
	if err != nil {
		return detachedBinding, nil, nil, err
	}
	if found != nil && found.Payload != nil {
		return found.Format, found.Content, found.Payload, nil
	}
	return detachedBinding, data, nil, nil
}

// VerifyOffline checks digests and strict Ed25519 signatures without network access. It says nothing
// about domain authorization. An unsigned file yields an empty list.
func VerifyOffline(data, sidecar []byte, filename string) ([]OfflineResult, error) {
	binding, content, payload, err := signedTarget(data, sidecar, filename)
	if err != nil {
		return nil, err
	}
	results := []OfflineResult{}
	if payload == nil {
		return results, nil
	}
	lines, err := splitSidecar(payload)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(content)
	for _, line := range lines {
		r, err := ParseRecord(string(line))
		if err != nil {
			results = append(results, OfflineResult{Reason: err.Error()})
			continue
		}
		t := r.Time
		res := OfflineResult{Domain: r.Domain, Selector: r.Selector, Time: &t}
		msg, merr := message(r.Unsigned, binding)
		switch {
		case !bytes.Equal(r.Digest, digest[:]):
			res.Reason = "Content digest mismatch"
		case merr != nil || !StrictVerify(r.PublicKey, r.Signature, msg):
			res.Reason = "Signature does not match the enclosed key"
		default:
			res.Valid, res.Reason = true, "Signature verifies with the enclosed key"
		}
		results = append(results, res)
	}
	return results, nil
}

func checkResolver(name string) (string, error) {
	if name == "" {
		return defaultResolverProvider, nil
	}
	if _, ok := Resolvers[name]; !ok {
		return "", fmt.Errorf("Unknown resolver '%s'; expected one of %s", name, strings.Join(ResolverNames, ", "))
	}
	return name, nil
}

func rootsFrom(pem []byte) ([]*x509.Certificate, error) {
	if string(pem) == PublicRoots {
		pem = []byte(PublicTSARootsPEM)
	}
	return LoadTSARoots(pem)
}

func checkRoots(roots []*x509.Certificate) error {
	if len(roots) == 0 {
		return errors.New("No TSA trust anchor supplied")
	}
	return nil
}

// Verify runs the full SDPP verification procedure, like `sdpp verify`. The error is non-nil only
// for invalid options (unknown resolver, unusable TSA roots); verification failures are statuses.
func Verify(data []byte, opts *VerifyOptions) (*Report, error) {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	resolver, err := checkResolver(opts.Resolver)
	if err != nil {
		return nil, err
	}
	var validate timestampValidator
	if opts.TSARoots != nil {
		roots, err := rootsFrom(opts.TSARoots)
		if err != nil {
			return nil, err
		}
		validate = func(token, signature []byte) (int64, string, error) {
			return validateTimestamp(roots, token, signature)
		}
	}
	resolve := resolveFunc(opts.LookupTXT)
	if resolve == nil {
		resolve = func(name string) (Answer, error) { return dohLookup(name, resolver) }
	}
	confirm := confirmFunc(opts.FetchHTTPSKey)
	if confirm == nil {
		confirm = publisherKey
	}
	binding, content, payload, err := signedTarget(data, opts.Sidecar, opts.Filename)
	if err != nil {
		if !errors.Is(err, ErrFormat) {
			return nil, err
		}
		status := StatusInvalid
		if errors.Is(err, ErrUnsupportedProfile) {
			status = StatusUnableToVerify
		}
		return &Report{Binding: detachedBinding, Records: []Result{{Status: status, Reason: err.Error()}}}, nil
	}
	digest := sha256.Sum256(content)
	return verifyCore(digest[:], payload, resolve, confirm, validate, binding), nil
}

// LookupKey performs the DNS-over-HTTPS TXT lookup at DNSName(domain, selector) with DNSSEC state.
// resolver "" means "cloudflare".
func LookupKey(domain, selector, resolver string) (Answer, error) {
	name, err := owner(domain, selector)
	if err != nil {
		return Answer{}, err
	}
	if resolver, err = checkResolver(resolver); err != nil {
		return Answer{}, err
	}
	return dohLookup(name, resolver)
}

// FetchHTTPSKey returns the 32-byte key served at HTTPSKeyURL (no redirects, size-bounded).
func FetchHTTPSKey(domain, selector string) ([]byte, error) {
	return publisherKey(domain, selector)
}

// IsVerified reports whether every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS).
func IsVerified(report *Report) bool {
	if report == nil || len(report.Records) == 0 {
		return false
	}
	for _, r := range report.Records {
		if r.Status != StatusVerifiedDNSSEC && r.Status != StatusVerifiedDNSHTTPS {
			return false
		}
	}
	return true
}

// --- 5. RFC 3161 timestamps ---

func selectRecord(spec string, count int) (int, error) {
	if spec == "" {
		spec = "1"
	}
	if spec == LastRecord {
		return count - 1, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil {
		return 0, errors.New("--record must be a positive integer or 'last'")
	}
	if n < 1 || n > count {
		return 0, errors.New("--record must identify a line in the supplied signature (starting at 1)")
	}
	return n - 1, nil
}

type tsTarget struct {
	lines    [][]byte
	index    int
	record   *Record
	embedded *Extracted
	binding  *bindingDef
}

func timestampTarget(target []byte, opts *TimestampOptions) (*tsTarget, error) {
	if opts == nil {
		opts = &TimestampOptions{}
	}
	t := &tsTarget{}
	bindingName := detachedBinding
	var err error
	if b := detectBinding(target, opts.Filename); !strings.HasSuffix(strings.ToLower(opts.Filename), ".sdpp") && b != nil {
		found, err := extract(target, opts.Filename)
		if err != nil {
			return nil, err
		}
		if found == nil || found.Payload == nil {
			return nil, errors.New("No embedded SDPP signature found")
		}
		if t.lines, err = splitSidecar(found.Payload); err != nil {
			return nil, err
		}
		bindingName, t.embedded, t.binding = found.Format, found, b
	} else if t.lines, err = splitSidecar(target); err != nil {
		return nil, err
	}
	if t.index, err = selectRecord(opts.Record, len(t.lines)); err != nil {
		return nil, err
	}
	if t.record, err = ParseRecord(string(t.lines[t.index])); err != nil {
		return nil, err
	}
	if t.embedded != nil {
		digest := sha256.Sum256(t.embedded.Content)
		if !bytes.Equal(t.record.Digest, digest[:]) {
			return nil, errors.New("Selected record digest does not match embedded file content")
		}
	}
	msg, err := message(t.record.Unsigned, bindingName)
	if err != nil || !StrictVerify(t.record.PublicKey, t.record.Signature, msg) {
		return nil, errors.New("Selected record has an invalid signature")
	}
	return t, nil
}

// TimestampRequest returns a DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes
// (sidecar or embedded-signature file), after checking that record's signature.
func TimestampRequest(target []byte, opts *TimestampOptions) ([]byte, error) {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return nil, err
	}
	return timestampRequestFor(t.record.Signature)
}

// FetchTimestamp POSTs a TimeStampReq to an HTTP(S) TSA URL (no redirects, 30 s timeout) and returns
// the TimeStampResp bytes.
func FetchTimestamp(url string, request []byte) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, errors.New("Expected an HTTP(S) TSA URL")
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(request))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, evidenceErr(fmt.Sprintf("TSA returned HTTP %d", res.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxRecord+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxRecord {
		return nil, evidenceErr("TSA response exceeds 32768 bytes")
	}
	return body, nil
}

// TimestampAttach validates a TSA response against the request and roots, appends "; tst=<token>" to
// the selected record and returns the new sidecar or embedded-signature file.
func TimestampAttach(target, request, response []byte, roots []*x509.Certificate, opts *TimestampOptions) ([]byte, error) {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return nil, err
	}
	token, err := responseToken(response, request, t.record.Signature)
	if err != nil {
		return nil, err
	}
	if err := checkRoots(roots); err != nil {
		return nil, err
	}
	if _, _, err := validateTimestamp(roots, token, t.record.Signature); err != nil {
		return nil, err
	}
	lines := make([][]byte, len(t.lines))
	copy(lines, t.lines)
	lines[t.index] = append(append([]byte(nil), lines[t.index]...), "; tst="+b64(token)...)
	if len(lines[t.index]) > MaxRecord {
		return nil, errors.New("Timestamp would exceed the 32768-byte record limit")
	}
	if _, err := ParseRecord(string(lines[t.index])); err != nil {
		return nil, err
	}
	payload := append(bytes.Join(lines, []byte("\n")), '\n')
	if t.embedded == nil {
		return payload, nil
	}
	filename := ""
	if opts != nil {
		filename = opts.Filename
	}
	data, err := t.binding.insert(t.embedded.Content, payload)
	if err != nil {
		return nil, err
	}
	check, err := extract(data, filename)
	if err != nil || check == nil || !bytes.Equal(check.Content, t.embedded.Content) || !bytes.Equal(check.Payload, payload) {
		return nil, errors.New("Timestamped embedded signature did not round-trip")
	}
	return data, nil
}

// VerifyTimestamp validates one RFC 3161 token for one 64-byte SDPP signature against TSA roots.
func VerifyTimestamp(token, signature []byte, roots []*x509.Certificate) (*TimestampProof, error) {
	if err := checkRoots(roots); err != nil {
		return nil, err
	}
	t, authority, err := validateTimestamp(roots, token, signature)
	if err != nil {
		return nil, err
	}
	return &TimestampProof{Time: t, Authority: authority}, nil
}

// LoadTSARoots parses a PEM bundle of TSA root certificates (error if empty).
func LoadTSARoots(pem []byte) ([]*x509.Certificate, error) {
	return parseRootsPEM(pem)
}
