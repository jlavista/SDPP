package sdpp

import (
	"bytes"
	"crypto/sha512"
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
const Version = "0.4.0-preview.10"

// PublicRoots selects PublicTSARootsPEM when passed as VerifyOptions.TSARoots.
const PublicRoots = "public"

// LastRecord selects the last record of a sidecar or embedded payload in TimestampOptions.Record.
const LastRecord = "last"

// Statuses lists every verification status string in documented order.
var Statuses = []string{StatusVerifiedDNSSEC, StatusVerifiedDNSHTTPS, StatusVerifiedDNS, StatusVerifiedPublicRecord, StatusInvalid, StatusRevoked, StatusUnableToVerify, StatusUnsigned}

// DefaultTSAURLs are the tool-default RFC 3161 TSAs, in order of preference. The protocol names no TSA.
var DefaultTSAURLs = []string{"http://timestamp.digicert.com", "https://timestamp.sectigo.com"}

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
	// Algorithm is the record's a= value, or "" when the record could not be parsed.
	Algorithm string
	// Time is nil when the record could not be parsed.
	Time *int64
	// Valid reports that the digest matches and the ML-DSA signature verifies with the enclosed key.
	Valid  bool
	Reason string
}

// TimestampTrust identifies the accepted path's trust anchor by SHA-256 of its DER certificate.
type TimestampTrust struct {
	AnchorSHA256 string  `json:"anchor_sha256"`
	TrustSource  string  `json:"trust_source"`
	TrustVersion *string `json:"trust_version"`
}

// TimestampProof is the outcome of VerifyTimestamp.
type TimestampProof struct {
	TimestampTrust
	// Time is the token's genTime in Unix seconds (fraction discarded).
	Time int64
	// Authority names the TSA signer certificate subject.
	Authority string
	// NotAfter is the earliest certificate notAfter in the validated path, in Unix seconds.
	NotAfter int64
	// AccuracyMs is the RFC 3161 uncertainty in milliseconds, or nil if omitted.
	AccuracyMs *float64
	// genTime preserves sub-second genTime for renewal ordering comparisons.
	genTime time.Time
}

func (p *TimestampProof) moment() time.Time {
	if !p.genTime.IsZero() {
		return p.genTime
	}
	return time.Unix(p.Time, 0).UTC()
}

// SignOptions are the optional arguments of the signing functions.
type SignOptions struct {
	// Source is an absolute HTTP(S) URI of at most 2048 octets stored as u=; "" for none.
	Source string
	// Time is the signing time in Unix seconds; nil means now.
	Time *int64
	// Deterministic selects FIPS 204 deterministic signing (for test vectors); the default is hedged.
	Deterministic bool
	// Filename routes text formats such as .html, .js, .css and .json.
	Filename string
	// ExistingSidecar (SignDetached only) keeps its lines and appends the new record.
	ExistingSidecar []byte
	// Detached (SignFile only) disables embedding, which is the default.
	Detached bool
	// EmbedText opts SignFile into embedding JS, CSS and JSON instead of using sidecars.
	EmbedText       bool
	WitnessPointers []string
}

// SignFolderOptions are the optional arguments of SignFolder.
type SignFolderOptions struct {
	// Detached writes <file>.sdpp sidecars for every file instead of embedding.
	Detached bool
	// EmbedText opts into embedding JS, CSS and JSON instead of using sidecars.
	EmbedText bool
	// Time is the signing time in Unix seconds; nil means now.
	Time *int64
	// Deterministic selects FIPS 204 deterministic signing; the default is hedged.
	Deterministic bool
	// Warn receives warnings; nil writes "warning: ..." lines to standard error.
	Warn            func(message string)
	WitnessPointers []string
}

// VerifyOptions are the optional arguments of Verify.
type VerifyOptions struct {
	// LocalDNSSEC checks DNSSEC proofs locally instead of relying on the resolver's AD bit.
	LocalDNSSEC bool
	// Sidecar is a detached signature; nil uses the embedded signature.
	Sidecar []byte
	// Filename routes text formats.
	Filename string
	// Resolver is "cloudflare" (default), "google" or "quad9".
	Resolver string
	// TSARoots is a PEM bundle, []byte(PublicRoots) for PublicTSARootsPEM, or nil to skip timestamps.
	TSARoots []byte
	// Algorithms is the local policy: the accepted algorithm names (nil or empty accepts both). A
	// refused record is Unable to verify, with a reason containing "policy", and causes no lookup.
	Algorithms []string
	// LookupTXT replaces the DNS-over-HTTPS lookup (for tests). name has no trailing dot.
	LookupTXT      func(name string) (Answer, error)
	LookupProvider ProviderLookup
	Witness        WitnessOptions
	// Publisher HTTPS is off by default. Pass sdpp.FetchHTTPSKey or an explicit confirmation callback to opt in.
	FetchHTTPSKey func(domain, selector, ph string) ([]byte, error)
}

// TimestampOptions are the optional arguments of TimestampRequest and TimestampAttach.
type TimestampOptions struct {
	// Record is a 1-based record number or LastRecord; "" means "1".
	Record string
	// Filename routes text formats; a name ending in .sdpp forces sidecar handling.
	Filename string
	// Renew covers the record's last tst (a renewal) instead of its signature.
	Renew bool
	// DNSEvidence requests a joint timestamp and atomic dns + tst attachment. Not for renewal.
	DNSEvidence *DNSSECEvidence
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

// SignDetached returns a detached sidecar (record + LF) over SHA-512 of content with binding
// "detached", appending to opts.ExistingSidecar when given. It is an error if the result would exceed
// 16 records or 1048576 octets.
func SignDetached(content []byte, domain, selector string, key *PrivateKey, opts *SignOptions) ([]byte, error) {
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
	digest := sha512.Sum512(content)
	line, err := signLine(digest[:], key, domain, selector, when(opts.Time), opts.Source, detachedBinding, opts.Deterministic, opts.WitnessPointers...)
	if err != nil {
		return nil, err
	}
	out := append(joinLines(lines), append(line, '\n')...)
	if _, err := splitSidecar(out); err != nil {
		return nil, err
	}
	return out, nil
}

// SignEmbedded returns a copy of data with a new record embedded (appended to any existing embedded
// payload). The input is never modified.
func SignEmbedded(data []byte, domain, selector string, key *PrivateKey, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	return signEmbedded(data, key, domain, selector, when(opts.Time), opts.Source, opts.Filename, opts.Deterministic, opts.WitnessPointers...)
}

// SignFile embeds a signature when possible (default) and otherwise produces a detached sidecar:
// when the file is not a supported format, is outside a profile, or the payload does not fit.
func SignFile(data []byte, domain, selector string, key *PrivateKey, opts *SignOptions) (*SignResult, error) {
	o := SignOptions{}
	if opts != nil {
		o = *opts
	}
	t := when(o.Time)
	o.Time = &t
	if !o.Detached && (o.EmbedText || !preferSidecar(DetectFormat(data, o.Filename))) {
		signed, err := SignEmbedded(data, domain, selector, key, &o)
		if err == nil {
			return &SignResult{Mode: "embedded", Format: DetectFormat(data, o.Filename), File: signed}, nil
		}
		if !errors.Is(err, ErrUnsupportedContainer) && !errors.Is(err, ErrUnsupportedProfile) {
			return nil, err
		}
	}
	sidecar, err := SignDetached(data, domain, selector, key, &SignOptions{Source: o.Source, Time: &t, Deterministic: o.Deterministic, WitnessPointers: o.WitnessPointers})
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

// signedTarget returns the binding, the protected bytes and the SDPP payload (nil when unsigned). The
// binding is "detached" when a sidecar is given or the file is not a supported format, and otherwise
// the detected format: also when the file is unsigned or extract fails (a malformed or out-of-profile
// block), so that a file-level failure reports it.
func signedTarget(data, sidecar []byte, filename string) (string, []byte, []byte, error) {
	if sidecar != nil {
		return detachedBinding, data, sidecar, nil
	}
	found, err := extract(data, filename)
	if err != nil {
		binding := detachedBinding
		if b := detectBinding(data, filename); b != nil {
			binding = b.name
		}
		return binding, nil, nil, err
	}
	if found == nil {
		return detachedBinding, data, nil, nil
	}
	if found.Payload == nil {
		return found.Format, data, nil, nil
	}
	return found.Format, found.Content, found.Payload, nil
}

// VerifyLookupRecord checks exactly one detached record or embedded signature
// before using its identity for an explicit publisher lookup. For a sidecar
// alone the signed digest cannot be checked against content. No network is used.
func VerifyLookupRecord(data []byte, filename string) (*Record, error) {
	binding, payload := detachedBinding, data
	var content []byte
	if !bytes.HasPrefix(data, []byte("v=")) {
		var err error
		binding, content, payload, err = signedTarget(data, nil, filename)
		if err != nil {
			return nil, err
		}
	}
	lines, err := splitSidecar(payload)
	if err != nil || len(lines) != 1 {
		return nil, formatErr("Expected exactly one signed record")
	}
	r, err := ParseRecord(string(lines[0]))
	if err != nil {
		return nil, err
	}
	if (binding != detachedBinding && !bytes.Equal(r.Digest, sha512Of(content))) || !signatureValid(r, binding) {
		return nil, errors.New("Invalid signature or content; publisher not contacted")
	}
	return r, nil
}

// VerifyOffline checks digests and ML-DSA signatures with the enclosed keys, without network access.
// It says nothing about domain authorization. An unsigned file yields an empty list.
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
	digest := sha512.Sum512(content)
	for _, line := range lines {
		r, err := parseRecord(string(line))
		if r == nil {
			results = append(results, OfflineResult{Reason: err.Error()})
			continue
		}
		t := r.Time
		res := OfflineResult{Domain: r.Domain, Selector: r.Selector, Algorithm: r.Algorithm, Time: &t}
		switch {
		case err != nil:
			res.Reason = err.Error()
		case !bytes.Equal(r.Digest, digest[:]):
			res.Reason = "Content digest mismatch"
		case !signatureValid(r, binding):
			res.Reason = "Signature does not match the enclosed key"
		default:
			res.Valid, res.Reason = true, "Signature verifies with the enclosed "+r.Algorithm+" key"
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

func checkPolicy(names []string) (map[string]bool, error) {
	if len(names) == 0 {
		return nil, nil
	}
	allowed := map[string]bool{}
	for _, n := range names {
		if lookupAlgorithm(n) == nil {
			return nil, fmt.Errorf("Unknown algorithm '%s'; expected one of %s", n, strings.Join(Algorithms, ", "))
		}
		allowed[n] = true
	}
	return allowed, nil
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
// for invalid options (unknown resolver or algorithm, unusable TSA roots); verification failures are
// statuses.
func Verify(data []byte, opts *VerifyOptions) (*Report, error) {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	resolver, err := checkResolver(opts.Resolver)
	if err != nil {
		return nil, err
	}
	allowed, err := checkPolicy(opts.Algorithms)
	if err != nil {
		return nil, err
	}
	witness, err := opts.Witness.policy()
	if err != nil {
		return nil, err
	}
	if opts.LookupProvider != nil && (opts.LookupTXT != nil || opts.LocalDNSSEC) {
		return nil, fmt.Errorf("LookupProvider cannot be combined with LookupTXT or LocalDNSSEC")
	}
	v := &verifier{resolve: opts.LookupTXT, confirm: opts.FetchHTTPSKey, allowed: allowed, primary: resolver, pool: opts.LookupProvider, witness: witness}
	if opts.TSARoots != nil {
		roots, err := rootsFrom(opts.TSARoots)
		if err != nil {
			return nil, err
		}
		v.validate = validatorForRoots(roots, string(opts.TSARoots) == PublicRoots)
	}
	if v.resolve == nil && v.pool == nil {
		v.pool = func(name, provider string) (Answer, error) { return lookupMode(name, provider, opts.LocalDNSSEC) }
	} else if opts.LocalDNSSEC {
		return nil, fmt.Errorf("LocalDNSSEC cannot be combined with a classified LookupTXT hook")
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
		return &Report{Binding: binding, Records: []Result{{Status: status, Reason: err.Error()}}}, nil
	}
	digest := sha512.Sum512(content)
	report := verifyCore(digest[:], payload, binding, v)
	if report.KeyLookups > 0 {
		report.Resolver = resolver
		report.DNSSECValidation = "resolver"
		if opts.LocalDNSSEC {
			report.DNSSECValidation = "local"
		}
		if opts.LookupTXT != nil || opts.LookupProvider != nil {
			report.Resolver, report.DNSSECValidation = "", "caller"
		}
	}
	return report, nil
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

// FetchHTTPSKey GETs HTTPSKeyURL(domain, selector, ph) and returns the raw body: HTTPS only, no credentials,
// query or referrer, at most 4096 octets, HTTP 200 and application/json, following at most one redirect
// allowed by RedirectAllowed.
func FetchHTTPSKey(domain, selector, ph string) ([]byte, error) {
	return fetchHTTPSKey(domain, selector, ph)
}

// IsVerified reports whether every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS).
func VerifiedStatus(status string) bool {
	return status == StatusVerifiedDNSSEC || status == StatusVerifiedDNSHTTPS || status == StatusVerifiedDNS || status == StatusVerifiedPublicRecord
}

func IsVerified(report *Report) bool {
	if report == nil || len(report.Records) == 0 {
		return false
	}
	for _, r := range report.Records {
		if !VerifiedStatus(r.Status) {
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
	covered  []byte // decoded signature, joint archival input or preceding token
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
		digest := sha512.Sum512(t.embedded.Content)
		if !bytes.Equal(t.record.Digest, digest[:]) {
			return nil, errors.New("Selected record digest does not match embedded file content")
		}
	}
	if !signatureValid(t.record, bindingName) {
		return nil, errors.New("Selected record has an invalid signature")
	}
	if len(t.record.TimestampTokens) >= MaxTimestamps {
		return nil, errors.New("Selected record already has four timestamps")
	}
	t.covered = t.record.Signature
	if e := opts.DNSEvidence; e != nil {
		if opts.Renew {
			return nil, evidenceErr("Cannot add DNSSEC evidence during renewal")
		}
		if err := e.matches(t.record); err != nil {
			return nil, err
		}
		if t.covered, err = jointTarget(t.record, bindingName, e.wire); err != nil {
			return nil, err
		}
	} else if opts.Renew {
		n := len(t.record.TimestampTokens)
		if n == 0 {
			return nil, errors.New("Selected record has no timestamp to renew")
		}
		if t.covered, err = decode64(t.record.TimestampTokens[n-1], -1); err != nil {
			return nil, errors.New("Selected record's last timestamp is not canonical Base64")
		}
	}
	return t, nil
}

// TimestampRequest returns a DER RFC 3161 TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce,
// certReq true) for the selected record of a sidecar or embedded-signature file, after checking that
// record's digest (embedded) and signature. The imprint covers the decoded signature, the joint
// archival input with opts.DNSEvidence, or the last decoded tst with opts.Renew.
func TimestampRequest(target []byte, opts *TimestampOptions) ([]byte, error) {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return nil, err
	}
	return timestampRequestFor(t.covered)
}

// FetchTimestamp POSTs a TimeStampReq to an HTTP(S) TSA URL (no redirects, 30 s timeout) and returns
// the TimeStampResp bytes (at most 131072 octets).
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
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxRecordLine+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxRecordLine {
		return nil, evidenceErr("TSA response exceeds 131072 bytes")
	}
	return body, nil
}

// TimestampAttach checks a TSA response against the request (status, nonce, imprint, policy),
// validates the token against roots, appends "; tst=<token>" to the selected record and returns the
// new sidecar or embedded-signature file. Use the same opts as for TimestampRequest. On any error,
// including a broken limit or a payload that no longer fits the container, nothing is returned and
// the input is unchanged.
func TimestampAttach(target, request, response []byte, roots []*x509.Certificate, opts *TimestampOptions) ([]byte, error) {
	out, _, err := TimestampAttachWithProof(target, request, response, roots, opts)
	return out, err
}

// TimestampAttachWithProof is TimestampAttach with the validated token's trust and time details.
func TimestampAttachWithProof(target, request, response []byte, roots []*x509.Certificate, opts *TimestampOptions) ([]byte, *TimestampProof, error) {
	out, proofs, err := TimestampAttachResponses(target, roots, opts, TimestampExchange{request, response})
	if err != nil {
		return nil, nil, err
	}
	return out, proofs[0], nil
}

// TimestampExchange holds the DER request and response for one authority.
type TimestampExchange struct {
	Request, Response []byte
}

// TimestampAttachResponses attaches one token or an atomic pair of direct joint
// timestamps. Callers must choose independent operators; different URLs alone
// do not establish independence.
func TimestampAttachResponses(target []byte, roots []*x509.Certificate, opts *TimestampOptions, exchanges ...TimestampExchange) ([]byte, []*TimestampProof, error) {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return nil, nil, err
	}
	joint := opts != nil && opts.DNSEvidence != nil
	if len(exchanges) != 1 && !(joint && len(exchanges) == 2) {
		return nil, nil, evidenceErr("Expected one timestamp or two joint DNSSEC timestamps")
	}
	if err := checkRoots(roots); err != nil {
		return nil, nil, err
	}
	tail := ""
	if joint {
		tail = "; dns=" + b64(opts.DNSEvidence.wire)
	}
	proofs := make([]*TimestampProof, 0, len(exchanges))
	for _, exchange := range exchanges {
		token, err := responseToken(exchange.Response, exchange.Request, t.covered)
		if err != nil {
			return nil, nil, err
		}
		proof, err := validateTimestamp(roots, token, t.covered)
		if err != nil {
			return nil, nil, err
		}
		if joint {
			if err := opts.DNSEvidence.checkTime(token); err != nil {
				return nil, nil, err
			}
		}
		if len(proofs) > 0 && proofs[0].Authority == proof.Authority {
			return nil, nil, evidenceErr("Two distinct timestamp authorities are required")
		}
		proofs = append(proofs, proof)
		tail += "; tst=" + b64(token)
	}
	out, err := t.appendEvidence(tail, opts)
	if err != nil {
		return nil, nil, err
	}
	return out, proofs, nil
}

func (t *tsTarget) appendEvidence(tail string, opts *TimestampOptions) ([]byte, error) {
	lines := make([][]byte, len(t.lines))
	copy(lines, t.lines)
	lines[t.index] = append(bytes.Clone(lines[t.index]), tail...)
	if len(lines[t.index]) > MaxRecordLine {
		return nil, formatErr("Timestamp would exceed the 131072-octet record line limit")
	}
	if _, err := ParseRecord(string(lines[t.index])); err != nil {
		return nil, err
	}
	payload := joinLines(lines)
	if _, err := splitSidecar(payload); err != nil {
		return nil, err
	}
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
	if err != nil {
		return nil, err
	}
	if check == nil || !bytes.Equal(check.Content, t.embedded.Content) || !bytes.Equal(check.Payload, payload) {
		return nil, errors.New("Timestamped embedded signature did not round-trip")
	}
	return data, nil
}

func validatorForRoots(roots []*x509.Certificate, public bool) timestampValidator {
	return func(token, target []byte) (*TimestampProof, error) {
		proof, err := validateTimestamp(roots, token, target)
		if err == nil && public {
			version := PublicTSARootsVersion
			proof.TrustSource, proof.TrustVersion = "built-in", &version
		}
		return proof, err
	}
}

// VerifyPublicTimestamp checks a single token against the built-in reference list.
func VerifyPublicTimestamp(token, target []byte) (*TimestampProof, error) {
	roots, err := LoadTSARoots([]byte(PublicTSARootsPEM))
	if err != nil {
		return nil, err
	}
	return validatorForRoots(roots, true)(token, target)
}

// VerifyTimestamp validates one RFC 3161 token whose imprint must be SHA-512 of target (the decoded
// signature for a direct token, the decoded preceding token for a renewal) against TSA roots.
func VerifyTimestamp(token, target []byte, roots []*x509.Certificate) (*TimestampProof, error) {
	if err := checkRoots(roots); err != nil {
		return nil, err
	}
	return validateTimestamp(roots, token, target)
}

// LoadTSARoots parses a PEM bundle of TSA root certificates (error if empty).
func LoadTSARoots(pem []byte) ([]*x509.Certificate, error) {
	return parseRootsPEM(pem)
}
