package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Publisher readiness is distinct from a reader's live DNS result. Unsigned DNS also needs
// a matching website record and independent witness capture.

const (
	publisherWait = 6 * time.Second
)

// getResponse is one publisher GET, without following redirects.
type getResponse struct {
	Status      int
	ContentType string
	CORS        string
	Location    string
	Body        []byte
	Truncated   bool
}

type publisherGetter func(host, path string, limit int) (*getResponse, error)

// Hooks replaced by tests.
var (
	checkLookup = sdpp.LookupKey
	checkGet    = publisherGet
)

var localNameRe = regexp.MustCompile(`(?:^|\.)(?:localhost|local|internal|home\.arpa)$`)

var (
	v6GlobalUnicast = netip.MustParsePrefix("2000::/3")
	v4PublicExc     = []netip.Prefix{netip.MustParsePrefix("192.0.0.9/32"), netip.MustParsePrefix("192.0.0.10/32")}
	v6PublicExc     = []netip.Prefix{
		netip.MustParsePrefix("2001:1::1/128"), netip.MustParsePrefix("2001:1::2/128"),
		netip.MustParsePrefix("2001:3::/32"), netip.MustParsePrefix("2001:4:112::/48"),
		netip.MustParsePrefix("2001:20::/28"), netip.MustParsePrefix("2001:30::/28"),
	}
	nonPublicNets = func() []netip.Prefix {
		var out []netip.Prefix
		for _, c := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
			"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
			"203.0.113.0/24", "224.0.0.0/3", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
			"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "ff00::/8"} {
			out = append(out, netip.MustParsePrefix(c))
		}
		return out
	}()
)

func publicIP(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.Is6() && !v6GlobalUnicast.Contains(ip) {
		return false
	}
	if ip.Is4() {
		for _, n := range v4PublicExc {
			if n.Contains(ip) {
				return true
			}
		}
	} else {
		for _, n := range v6PublicExc {
			if n.Contains(ip) {
				return true
			}
		}
	}
	for _, n := range nonPublicNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

var errNotPublic = errors.New("the address is not a public Internet address")

func publicClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !publicIP(ap.Addr()) {
			return errNotPublic
		}
		return nil
	}}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:        dialer.DialContext,
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
			DisableCompression: true,
			DisableKeepAlives:  true,
			ForceAttemptHTTP2:  true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// publisherGet performs one GET of https://host+path, connecting only to public addresses and
// without following redirects; it reads at most limit bytes of an HTTP 200 body.
func publisherGet(host, path string, limit int) (*getResponse, error) {
	client := publicClient(publisherWait)
	req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	// Browser verifiers send an Origin; some servers add CORS headers only then.
	req.Header.Set("Origin", "https://sdpp.net")
	req.Header.Set("User-Agent", "sdpp/"+version)
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, err
	}
	defer res.Body.Close()
	out := &getResponse{Status: res.StatusCode, CORS: res.Header.Get("Access-Control-Allow-Origin"),
		Location: res.Header.Get("Location")}
	if mt, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err == nil && len(res.Header.Values("Content-Type")) == 1 {
		out.ContentType = mt
	}
	if res.StatusCode == http.StatusOK {
		if enc := strings.Join(res.Header.Values("Content-Encoding"), ","); enc != "" && !strings.EqualFold(enc, "identity") {
			return nil, errors.New("unexpected publisher content encoding")
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
		if err != nil {
			return nil, err
		}
		out.Body, out.Truncated = body, len(body) > limit
		if out.Truncated {
			out.Body = body[:limit]
		}
	}
	return out, nil
}

func isRedirect(status int) bool {
	return status == 301 || status == 302 || status == 307 || status == 308
}

// finding is one checked item. Level is ok, warning, error or info.
type finding struct {
	Level   string `json:"level"`
	Summary string `json:"summary"`
}

// fileFinding is the check of one publisher file.
type fileFinding struct {
	URL          string  `json:"url"`
	Checked      bool    `json:"checked"`
	OK           bool    `json:"ok"`
	Status       *int    `json:"status"`
	ContentType  *string `json:"content_type"`
	RedirectedTo *string `json:"redirected_to"`
	finding
	Hint   *string `json:"hint"`
	reason string
	body   []byte
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type publisherFileMode int

const (
	browserDiagnostic publisherFileMode = iota
	witnessCapture
)

// A witness must fetch the exact URL. CORS affects browser access, not capture.
func fetchPublisherFile(get publisherGetter, domain, selector, ph string, mode publisherFileMode) *fileFinding {
	if get == nil {
		get = checkGet
	}
	const limit, what = sdpp.MaxHTTPSKeyFile, "JSON key record"
	target, err := sdpp.HTTPSKeyURL(domain, selector, ph)
	if err != nil {
		return &fileFinding{reason: err.Error()}
	}
	path := strings.TrimPrefix(target, "https://"+domain)
	f := &fileFinding{URL: target, Checked: true}
	fail := func(reason, hint string) *fileFinding {
		f.reason, f.Hint = reason, strPtr(hint)
		return f
	}
	if localNameRe.MatchString(domain) {
		return fail("Publisher HTTPS checks require a public DNS hostname.", "")
	}
	corsHint := "Serve the file over valid HTTPS with header Access-Control-Allow-Origin: *."
	res, err := get(domain, path, limit)
	if err != nil {
		return fail(fmt.Sprintf("Request to %s failed: %s.", domain, strings.TrimSuffix(err.Error(), ".")), corsHint)
	}
	f.Status = &res.Status
	f.ContentType = strPtr(res.ContentType)
	if isRedirect(res.Status) || res.Status == http.StatusSeeOther {
		f.RedirectedTo = strPtr(res.Location)
		return fail("Serve the key record at the exact HTTPS URL without redirects.", "")
	}
	if res.Status != http.StatusOK {
		hint := ""
		if res.Status == http.StatusNotFound {
			hint = fmt.Sprintf("Publish the %s at %s.", what, path)
		}
		return fail(fmt.Sprintf("Server returned HTTP %d (expected HTTP 200).", res.Status), hint)
	}
	if res.ContentType != "application/json" {
		return fail(fmt.Sprintf("Content-Type was %s (expected application/json).", orNone(res.ContentType)),
			fmt.Sprintf("Serve the %s with Content-Type: application/json.", what))
	}
	if res.Truncated || len(res.Body) > limit {
		return fail(fmt.Sprintf("Response exceeds the %d-octet limit for the %s.", limit, what), "")
	}
	f.OK, f.body = true, res.Body
	if mode == browserDiagnostic {
		if res.CORS == "*" {
			f.reason = fmt.Sprintf("HTTP 200, %s, CORS-readable.", orNone(res.ContentType))
		} else {
			f.reason = "HTTP 200, application/json. Browser checks need Access-Control-Allow-Origin: *."
			f.Hint = &corsHint
		}
	}
	return f
}

func orNone(contentType string) string {
	if contentType == "" {
		return "no Content-Type"
	}
	return contentType
}

type dnsFinding struct {
	Name      string   `json:"name"`
	State     *string  `json:"state"`
	TXT       []string `json:"txt"`
	Record    *string  `json:"record"`
	Algorithm *string  `json:"algorithm"`
	Revoked   bool     `json:"revoked"`
	finding
}

// checkDomainResult is the check-domain report (JSON keys in snake_case).
type checkDomainResult struct {
	*sdpp.WitnessReport
	Domain            string       `json:"domain"`
	Selector          string       `json:"selector"`
	Resolver          string       `json:"resolver"`
	Verdict           string       `json:"verdict"`
	Ready             bool         `json:"ready"`
	Revoked           bool         `json:"revoked"`
	NotAfter          *int64       `json:"not_after"`
	Retired           bool         `json:"retired"`
	RetirementWarning string       `json:"retirement_warning,omitempty"`
	Summary           string       `json:"summary"`
	DNS               dnsFinding   `json:"dns"`
	HTTPS             *fileFinding `json:"https"`
	// RevocationRecord is the TXT value that would revoke the selector (for an active key).
	RevocationRecord *string `json:"revocation_record"`
	Tombstone        string  `json:"https_revocation,omitempty"`
	PH               string  `json:"ph,omitempty"`
	// Registration is when the registrable domain was registered (RDAP), against lookalike domains:
	// informational, it never changes the verdict.
	Registration *registrationJSON `json:"registration"`
}

type domainCheckOptions struct {
	DNSOnly   bool `json:"dnsOnly"`
	NoWitness bool `json:"noWitness"`
}

// The DNS, publisher and RDAP lookups default to the network.
func checkDomain(domain, selector, resolver string, opts domainCheckOptions, lookup func(domain, selector, resolver string) (sdpp.Answer, error),
	get publisherGetter, fetch signalFetch) (*checkDomainResult, error) {
	if lookup == nil {
		lookup = checkLookup
	}
	owner, err := sdpp.DNSName(domain, selector)
	if err != nil {
		return nil, err
	}
	if localNameRe.MatchString(domain) {
		return nil, errors.New("Domain check requires a public DNS domain name")
	}
	if resolver == "" {
		resolver = sdpp.ResolverNames[0]
	}
	r := &checkDomainResult{Domain: domain, Selector: selector, Resolver: resolver,
		DNS:   dnsFinding{Name: owner, TXT: []string{}},
		HTTPS: &fileFinding{}}
	notReady := func(reason string) {
		r.Verdict, r.Summary = "Not ready: "+reason, reason
	}

	answer, providers, lookupErr := sdpp.LookupAgreement(domain, selector, resolver, lookup)
	if len(providers) > 1 {
		r.Resolver = strings.Join(providers, ", ")
	}
	var rec *keyRecord
	problem := ""
	state := answer.State
	if lookupErr == nil {
		if answer.TXT != nil {
			r.DNS.TXT = answer.TXT
		}
		r.DNS.State = strPtr(state)
		rec, problem = classifyKeyRecord(answer.TXT)
		if rec != nil {
			r.DNS.Record, r.DNS.Algorithm, r.DNS.Revoked = &rec.Line, &rec.Algorithm, rec.Revoked
		}
	}
	registered := false
	if rec != nil {
		registered = rec.Algorithm == sdpp.AlgorithmMLDSA65 || rec.Algorithm == sdpp.AlgorithmMLDSA87
		if !rec.Revoked && registered {
			r.PH = rec.PH
			r.HTTPS.URL, _ = sdpp.HTTPSKeyURL(domain, selector, rec.PH)
		}
	}
	stateText := map[string]string{
		"secure":        "DNSSEC authenticated (AD=1).",
		"insecure":      "Confirmed unsigned delegation (no DNSSEC).",
		"indeterminate": "DNSSEC state indeterminate (a broken DNSSEC chain, or the resolver could not prove the zone unsigned).",
	}[state]
	switch {
	case lookupErr != nil:
		r.DNS.finding = finding{"error", fmt.Sprintf("The DNS lookup failed: %s.", strings.TrimSuffix(lookupErr.Error(), "."))}
	case rec == nil && state == "indeterminate":
		// The library reports an unsigned zone without a key record as indeterminate.
		r.DNS.finding = finding{"error", problem + "."}
	case rec == nil:
		r.DNS.finding = finding{"error", stateText + " " + problem + "."}
	case state == "indeterminate":
		r.DNS.finding = finding{"warning", stateText + " A key record is present, but verifiers cannot rely on it until the DNSSEC state is established."}
	case rec.Revoked:
		r.DNS.finding = finding{"info", stateText + " The key record revokes the selector (empty ph=)."}
	case !registered:
		r.DNS.finding = finding{"error", fmt.Sprintf("%s The key record names a=%s, which is not a registered algorithm (mldsa87 or mldsa65).", stateText, rec.Algorithm)}
	default:
		r.DNS.finding = finding{"ok", fmt.Sprintf("%s One well-formed key record for %s.", stateText, algorithmName(rec.Algorithm))}
	}
	classified := lookupErr == nil && rec != nil && state != "indeterminate"
	checkRetirement := func() {
		if !classified || !registered || rec.NotAfter == nil {
			return
		}
		r.NotAfter = rec.NotAfter
		r.Retired = rec.retired(signalClock().Unix())
		if r.Retired {
			r.DNS.Level = "error"
			r.RetirementWarning = "Key retired at " + formatTime(*rec.NotAfter) + ". Do not sign new files. Historical signatures require a trusted RFC 3161 timestamp with an upper bound at or before the cutoff."
		} else {
			r.DNS.Level = "warning"
			r.RetirementWarning = "Retirement scheduled for " + formatTime(*rec.NotAfter) + ". Every signature requires a trusted RFC 3161 timestamp with an upper bound at or before the cutoff."
		}
	}
	if opts.DNSOnly {
		checkRetirement()
		return r, nil
	}

	httpsMatches := false
	switch {
	case classified && registered && !rec.Revoked && state == "insecure":
		r.HTTPS = fetchPublisherFile(get, domain, selector, rec.PH, browserDiagnostic)
		switch {
		case !r.HTTPS.OK:
			r.HTTPS.finding = finding{"error", r.HTTPS.reason}
		default:
			if err := sdpp.ValidateHTTPSConfirmation(r.HTTPS.body, domain, selector, rec.Line); err != nil {
				r.HTTPS.OK = false
				r.HTTPS.finding = finding{"error", r.HTTPS.reason + " " + err.Error()}
				break
			}
			httpsMatches = true
			r.HTTPS.finding = finding{"ok", r.HTTPS.reason + " The JSON file matches DNS."}
			if r.HTTPS.Hint != nil {
				r.HTTPS.Level = "warning"
			}
		}
	case lookupErr == nil && state == "secure":
		r.HTTPS.finding = finding{"ok", "Not required: DNSSEC already authenticates the key record. Verifiers never contact your server on this path."}
	case lookupErr == nil && state == "indeterminate" && rec != nil:
		r.HTTPS.finding = finding{"info", "Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate."}
	default:
		r.HTTPS.finding = finding{"info", "Not checked: there is no usable DNS key record to confirm."}
	}

	if !opts.NoWitness && classified && registered && state == "insecure" && !rec.Revoked {
		pointers, err := storedPointers(domain, selector, rec.PH)
		if err != nil {
			return nil, err
		}
		r.WitnessReport, err = sdpp.CheckWitnesses(context.Background(), domain, selector, rec.Line, pointers, sdpp.WitnessOptions{Get: witnessGet, Refresh: true})
		if err != nil {
			return nil, err
		}
	}
	checkRetirement()
	switch {
	case lookupErr != nil:
		notReady(fmt.Sprintf("The DNS lookup of %s failed: %s.", owner, strings.TrimSuffix(lookupErr.Error(), ".")))
	case rec == nil:
		notReady(fmt.Sprintf("%s at %s.", problem, owner))
	case state == "indeterminate":
		notReady(fmt.Sprintf("The DNSSEC state of %s could not be established. Verifiers stop here and report Unable to verify, "+
			"without contacting your server (not even for a revocation). Fix DNSSEC validation first.", owner))
	case rec.Revoked && state == "secure":
		r.Verdict, r.Revoked = "Revoked", true
		r.Summary = fmt.Sprintf("Selector %q is revoked, authenticated by DNSSEC. Every signature under it is reported as Revoked.", selector)
	case rec.Revoked:
		r.Verdict, r.Revoked = "Revoked", true
		r.Summary = fmt.Sprintf("DNS revokes selector %q. Use the saved original ph to update the prior URL and request fresh captures.", selector)
	case !registered:
		notReady(fmt.Sprintf("The key record names an unregistered algorithm (a=%s).", rec.Algorithm))
	case r.Retired:
		notReady(r.RetirementWarning)
	case state == "secure":
		r.Verdict, r.Ready = "Ready (DNSSEC)", true
		r.Summary = fmt.Sprintf("%s (selector %q) is ready: files signed with this %s key verify as Verified (DNSSEC). No HTTPS file is required.",
			domain, selector, algorithmName(rec.Algorithm))
		if r.NotAfter != nil {
			r.Summary = "DNSSEC authenticates the published key. No HTTPS file is required."
		}
	case r.WitnessReport != nil && r.Conflict != nil:
		notReady("Newest public key record differs from DNS at " + when(r.Conflict) + ". Check DNS and request fresh captures.")
	case !httpsMatches:
		notReady("Serve the JSON key record at " + r.HTTPS.URL + " as application/json with no redirect and exactly one final LF.")
	case opts.NoWitness:
		notReady("Witness check skipped. Unsigned DNS setup requires a confirmed matching capture.")
	case r.WitnessReport == nil || r.OnRecordSince == nil:
		notReady("Confirm a matching witness capture before using this unsigned DNS key.")
	default:
		r.Verdict, r.Ready = "Ready (DNS + public record)", true
		r.Summary = "Three resolvers and the website record agree. On record since " + when(r.OnRecordSince) + "."
		if r.Recent {
			r.Summary += fmt.Sprintf(" Readers also see a new-key warning until that copy is %d days old.", r.Threshold/86400)
		}
	}
	if r.NotAfter != nil && !r.Retired {
		r.Summary += " Warning: " + r.RetirementWarning
	}
	if classified && registered && !rec.Revoked {
		if line, err := sdpp.RevocationTXTRecord(rec.Algorithm); err == nil {
			r.RevocationRecord = &line
			r.Tombstone, _ = sdpp.HTTPSRecordFile(domain, selector, rec.PH, line)
		}
	}
	now := signalClock().Unix()
	r.Registration = newRegistrationJSON(checkRegistration(domain, fetch.rdap(), now, nil), now)
	return r, nil
}

func (r *checkDomainResult) note() string {
	return signalNote(r.Registration != nil, "the verdict above")
}

// writeCheckDomain prints the human-readable check-domain report.
func writeCheckDomain(w io.Writer, r *checkDomainResult) {
	row := func(label, value string) { fmt.Fprintf(w, "  %-12s %s\n", label, value) }
	more := func(value string) { fmt.Fprintf(w, "  %-13s%s\n", "", value) }
	fmt.Fprintf(w, "%s, selector %q\n", r.Domain, r.Selector)
	row("Verdict", r.Verdict)
	if r.Ready || r.Revoked {
		more(r.Summary)
	} else if r.NotAfter != nil && !r.Retired {
		row("Warning", r.RetirementWarning)
	}
	row("DNS record", fmt.Sprintf("%s (resolver: %s)", r.DNS.Name, r.Resolver))
	more(r.DNS.Summary)
	if r.DNS.Record != nil {
		more(*r.DNS.Record)
	} else {
		for _, t := range r.DNS.TXT {
			more("TXT: " + t)
		}
	}
	for _, line := range witnessRows(r.WitnessReport) {
		row(line[0], line[1])
	}
	row("HTTPS JSON", r.HTTPS.URL)
	more(r.HTTPS.Summary)
	if r.HTTPS.Hint != nil {
		more(*r.HTTPS.Hint)
	}
	if r.RevocationRecord != nil {
		row("To revoke", "replace the DNS key record with: "+*r.RevocationRecord)
		row("Original ph", r.PH)
		row("Website", "at the original .json URL: "+strings.TrimSuffix(r.Tombstone, "\n"))
	}
	if rows := r.Registration.rows(); len(rows) > 0 {
		for _, h := range rows {
			row(h.Label, h.Value)
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, r.note())
	}
}
