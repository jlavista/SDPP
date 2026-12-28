package main

import (
	"bytes"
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
	req.Header.Set("Accept", "text/plain")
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
	if mt, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err == nil {
		out.ContentType = mt
	} else {
		out.ContentType = strings.ToLower(strings.TrimSpace(strings.Split(res.Header.Get("Content-Type"), ";")[0]))
	}
	if res.StatusCode == http.StatusOK {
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

// alternateHost is the one host a publisher redirect may target: www.<domain>, or <domain> without
// its leading "www." label when the rest still has two labels ("" when none).
func alternateHost(domain string) string {
	if rest, ok := strings.CutPrefix(domain, "www."); ok {
		if strings.Contains(rest, ".") {
			return rest
		}
		return ""
	}
	return "www." + domain
}

func isRedirect(status int) bool {
	return status == 301 || status == 302 || status == 307 || status == 308
}

// redirectTarget resolves a Location and applies the publisher redirect rule: one 301, 302, 307 or
// 308 to the same path on the alternate host, over HTTPS on the default port.
func redirectTarget(domain, selector, ph, path string, status int, location string) (string, bool) {
	base, err := url.Parse("https://" + domain + path)
	if err != nil {
		return location, false
	}
	ref, err := url.Parse(location)
	if err != nil {
		return location, false
	}
	u := base.ResolveReference(ref)
	if strings.HasSuffix(path, ".txt") {
		return u.String(), sdpp.RedirectAllowed(domain, selector, ph, status, location)
	}
	// The .pub file follows the same rule as sdpp.RedirectAllowed for the .txt line: a printable
	// ASCII Location without a backslash, query, fragment or userinfo, to the same path on the www or
	// non-www host over HTTPS.
	alt := alternateHost(domain)
	if !isRedirect(status) || alt == "" || strings.ContainsAny(location, "?#\\") {
		return u.String(), false
	}
	for i := 0; i < len(location); i++ {
		if location[i] < '!' || location[i] > '~' {
			return u.String(), false
		}
	}
	host := strings.ToLower(u.Host)
	return u.String(), u.Scheme == "https" && u.User == nil && (host == alt || host == alt+":443") && u.EscapedPath() == path &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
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
func fetchPublisherFile(get publisherGetter, domain, selector, ph, ext string, mode publisherFileMode) *fileFinding {
	if get == nil {
		get = checkGet
	}
	limit, what := sdpp.MaxPublicKeyFile, "public key file"
	fileURL := sdpp.PublicKeyURL
	if ext == ".txt" {
		limit, what = sdpp.MaxHTTPSKeyFile, "key record line"
		fileURL = sdpp.HTTPSKeyURL
	}
	target, err := fileURL(domain, selector, ph)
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
	corsHint := "Serve the file over valid HTTPS with header Access-Control-Allow-Origin: * (also on any redirect response)."
	host := domain
	res, err := get(host, path, limit)
	if err == nil && isRedirect(res.Status) {
		if mode == witnessCapture {
			return fail("Serve the key record at the exact HTTPS URL without redirects.", "")
		}
		target, allowed := redirectTarget(domain, selector, ph, path, res.Status, res.Location)
		f.RedirectedTo = &target
		if !allowed {
			alt := alternateHost(domain)
			if alt == "" {
				alt = "no alternate host"
			}
			return fail(fmt.Sprintf("Redirected to %s; only one redirect to the same path on %s is allowed.", target, alt),
				fmt.Sprintf("Serve the %s directly at %s.", what, f.URL))
		}
		if mode == browserDiagnostic && res.CORS != "*" {
			return fail(fmt.Sprintf("The redirect from %s lacks the header Access-Control-Allow-Origin: *, so browsers cannot follow it.", domain), corsHint)
		}
		host = alternateHost(domain)
		res, err = get(host, path, limit)
		if err == nil && isRedirect(res.Status) {
			next, _ := redirectTarget(host, selector, ph, path, res.Status, res.Location)
			return fail(fmt.Sprintf("Redirected again, to %s; only one redirect to the same path on %s is allowed.", next, host),
				fmt.Sprintf("Serve the %s directly at %s.", what, f.URL))
		}
	}
	if err != nil {
		return fail(fmt.Sprintf("Request to %s failed: %s.", host, strings.TrimSuffix(err.Error(), ".")), corsHint)
	}
	f.Status = &res.Status
	f.ContentType = strPtr(res.ContentType)
	if res.Status != http.StatusOK {
		hint := ""
		if res.Status == http.StatusNotFound {
			hint = fmt.Sprintf("Publish the %s at %s.", what, path)
		}
		return fail(fmt.Sprintf("Server returned HTTP %d (expected HTTP 200).", res.Status), hint)
	}
	if mode == browserDiagnostic && ext != ".txt" && res.CORS != "*" {
		return fail("The response lacks the header Access-Control-Allow-Origin: *, so browser verifiers cannot read it.", corsHint)
	}
	if ext == ".txt" && res.ContentType != "text/plain" {
		return fail(fmt.Sprintf("Content-Type was %s (expected text/plain).", orNone(res.ContentType)),
			fmt.Sprintf("Serve the %s with Content-Type: text/plain.", what))
	}
	if res.Truncated {
		return fail(fmt.Sprintf("Response exceeds the %d-octet limit for the %s.", limit, what), "")
	}
	f.OK, f.body = true, res.Body
	if mode == browserDiagnostic {
		if res.CORS == "*" {
			f.reason = fmt.Sprintf("HTTP 200, %s, CORS-readable.", orNone(res.ContentType))
		} else {
			f.reason = "HTTP 200, text/plain. Browser checks need Access-Control-Allow-Origin: *."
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

func checkPublisherBody(f *fileFinding, domain, selector string, rec *keyRecord) error {
	if strings.HasSuffix(f.URL, ".txt") {
		expected, err := sdpp.HTTPSKeyURL(domain, selector, rec.PH)
		if err != nil || f.URL != expected {
			return sdpp.ErrKeyFilenameMismatch
		}
		return sdpp.ValidateHTTPSConfirmation(f.body, domain, selector, rec.Line)
	}
	filename := strings.TrimPrefix(f.URL, "https://"+domain+"/.well-known/sdpp/")
	_, err := sdpp.ValidateKeyFile(f.body, domain, selector, rec.Algorithm, rec.PH, filename)
	return err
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
	Pub               *fileFinding `json:"pub"`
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
		HTTPS: &fileFinding{}, Pub: &fileFinding{}}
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
			r.Pub.URL, _ = sdpp.PublicKeyURL(domain, selector, rec.PH)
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
		r.HTTPS = fetchPublisherFile(get, domain, selector, rec.PH, ".txt", browserDiagnostic)
		switch {
		case !r.HTTPS.OK:
			r.HTTPS.finding = finding{"error", r.HTTPS.reason}
		default:
			if err := checkPublisherBody(r.HTTPS, domain, selector, rec); err != nil {
				r.HTTPS.OK = false
				r.HTTPS.finding = finding{"error", r.HTTPS.reason + " " + err.Error()}
				break
			}
			httpsMatches = true
			after := ""
			if r.HTTPS.RedirectedTo != nil {
				after = " (after an allowed redirect to " + *r.HTTPS.RedirectedTo + ")"
			}
			r.HTTPS.finding = finding{"ok", r.HTTPS.reason + " The labeled file matches DNS" + after + "."}
			if r.HTTPS.Hint != nil {
				r.HTTPS.Level = "warning"
			}
			if r.HTTPS.RedirectedTo != nil || bytes.HasSuffix(r.HTTPS.body, []byte("\r\n")) {
				r.HTTPS.Level = "warning"
				r.HTTPS.Summary += " For witnesses, avoid redirects and use only an optional final LF."
			}
		}
	case lookupErr == nil && state == "secure":
		r.HTTPS.finding = finding{"ok", "Not required: DNSSEC already authenticates the key record. Verifiers never contact your server on this path."}
	case lookupErr == nil && state == "indeterminate" && rec != nil:
		r.HTTPS.finding = finding{"info", "Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate."}
	default:
		r.HTTPS.finding = finding{"info", "Not checked: there is no usable DNS key record to confirm."}
	}

	pubWrong := ""
	r.Pub.finding = finding{"info", "Not checked: there is no active key record."}
	if classified && registered && !rec.Revoked {
		r.Pub = fetchPublisherFile(get, domain, selector, rec.PH, ".pub", browserDiagnostic)
		if !r.Pub.OK {
			r.Pub.finding = finding{"warning", "Not available (optional): " + r.Pub.reason +
				" Verifiers do not need it; publishing the Base64 public key here helps tools that audit your setup."}
		} else if err := checkPublisherBody(r.Pub, domain, selector, rec); err != nil {
			r.Pub.OK = false
			summary := err.Error()
			r.Pub.finding = finding{"warning", summary + " Verifiers do not use .pub, so signatures still verify; fix or remove this optional file."}
			if rec.NotAfter != nil {
				r.Pub.Summary = summary + " Verifiers do not use .pub; fix or remove this optional file."
			}
			pubWrong = summary
		} else {
			r.Pub.finding = finding{"ok", fmt.Sprintf("Present; its SHA-512 equals ph (%s public key).", algorithmName(rec.Algorithm))}
		}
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
	case !httpsMatches || r.HTTPS.RedirectedTo != nil || bytes.HasSuffix(r.HTTPS.body, []byte("\r\n")):
		notReady("Serve the labeled key record at " + r.HTTPS.URL + " as text/plain with no redirect and at most one final LF.")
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
	if r.Ready && pubWrong != "" {
		r.Summary += " Warning: the optional .pub file is present but wrong (" + pubWrong + "); verifiers do not use .pub."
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
	for _, f := range []struct {
		label string
		f     *fileFinding
	}{{"HTTPS line", r.HTTPS}, {"Public key", r.Pub}} {
		row(f.label, f.f.URL)
		more(f.f.Summary)
		if f.f.Hint != nil {
			more(*f.f.Hint)
		}
	}
	if r.RevocationRecord != nil {
		row("To revoke", "replace the DNS key record with: "+*r.RevocationRecord)
		row("Original ph", r.PH)
		row("Website", "at the original .txt URL: "+strings.TrimSuffix(r.Tombstone, "\n"))
	}
	if rows := r.Registration.rows(); len(rows) > 0 {
		for _, h := range rows {
			row(h.Label, h.Value)
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, r.note())
	}
}
