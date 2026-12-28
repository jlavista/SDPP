package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

func testPublication(t *testing.T, key *sdpp.PrivateKey) (string, string, string, string, string) {
	t.Helper()
	ph, _ := sdpp.KeyFingerprint(key.PublicKey())
	txt, _ := sdpp.HTTPSKeyURL("example.org", "key1", ph)
	pub, _ := sdpp.PublicKeyURL("example.org", "key1", ph)
	body, err := sdpp.HTTPSKeyFile(key.PublicKey(), "example.org", "key1")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(txt, "https://example.org"), strings.TrimPrefix(pub, "https://example.org"), txt, pub, strings.TrimSuffix(body, "\n")
}

func pubFile(t *testing.T, key *sdpp.PrivateKey) string {
	t.Helper()
	body, err := sdpp.PublicKeyFile(sdpp.PublicKey(key), "example.org", "key1")
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// rows formats label/value pairs the way check-domain prints them ("" continues the previous row).
func rows(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		fmt.Fprintf(&b, "  %-13s%s\n", pairs[i], pairs[i+1])
	}
	return b.String()
}

// recordingGet serves responses keyed by "host path" (else HTTP 404) and records each request.
type recordingGet struct {
	responses map[string]*getResponse
	requests  []string
}

func (g *recordingGet) get(host, path string, limit int) (*getResponse, error) {
	g.requests = append(g.requests, host+" "+path)
	if r, ok := g.responses[host+" "+path]; ok {
		res := *r
		if len(res.Body) > limit {
			res.Body, res.Truncated = res.Body[:limit], true
		}
		return &res, nil
	}
	return &getResponse{Status: 404, ContentType: "text/html", CORS: "*"}, nil
}

func served(body string) *getResponse {
	return &getResponse{Status: 200, ContentType: "text/plain", CORS: "*", Body: []byte(body)}
}

func redirect(location string, cors string) *getResponse {
	return &getResponse{Status: 301, ContentType: "text/html", CORS: cors, Location: location}
}

func TestCheckDomainRetirement(t *testing.T) {
	const cutoff = 1750000000
	k := newKey(t, "mldsa87")
	path, _, target, _, website := testPublication(t, k)
	suffix := fmt.Sprintf("; na=%d", cutoff)
	website += suffix
	mockWitnessCapture(t, target, &website)
	for _, state := range []string{"secure", "insecure"} {
		for _, delta := range []int64{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%d", state, delta), func(t *testing.T) {
				freezeSignalClock(t, cutoff+delta)
				z := newZone(state)
				z.publish(t, "example.org", "key1", keyLine(t, k)+suffix)
				fakeCheck(t, z, publisher{path: website})
				wantCode, wantText := 0, "Retirement scheduled"
				if delta > 0 {
					wantCode, wantText = 1, "Not ready: Key retired"
				}
				var result checkDomainResult
				code, errs := runJSON(t, &result, "check-domain", "example.org", "key1", "--json")
				if code != wantCode || errs != "" || result.Ready != (delta <= 0) || result.Retired != (delta > 0) || result.Revoked ||
					result.NotAfter == nil || *result.NotAfter != cutoff || !strings.Contains(result.Summary, "trusted RFC 3161 timestamp") ||
					!strings.Contains(result.RetirementWarning, formatTime(cutoff)) || (state == "insecure" && (result.WitnessReport == nil || result.OnRecordSince == nil)) {
					t.Fatalf("exit %d, %s: %+v", code, errs, result)
				}
				if code, out, _ := runCLI(t, "", "check-domain", "example.org", "key1"); code != wantCode || !strings.Contains(out, wantText) ||
					!strings.Contains(out, "upper bound at or before the cutoff") {
					t.Fatal(code, out)
				}
			})
		}
	}
}

func TestCheckDomain(t *testing.T) {
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	line := keyLine(t, k)
	txtPath, pubPath, txtURL, pubURL, website := testPublication(t, k)
	pub := pubFile(t, k)
	revocation := "v=SDPP1; a=mldsa87; ph="
	owner, _ := sdpp.DNSName("example.org", "key1")
	if owner != "key1._sdpp.example.org" {
		t.Fatalf("owner %s", owner)
	}
	other87, other65 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	ph := strings.TrimPrefix(line, "v=SDPP1; a=mldsa87; ph=")
	ready := "example.org (selector \"key1\") is ready: files signed with this ML-DSA-87 key verify as "
	pubMissing := "Not available (optional): Server returned HTTP 404 (expected HTTP 200). Verifiers do not need it; " +
		"publishing the Base64 public key here helps tools that audit your setup."
	needLine := "Not ready: Serve the labeled key record at " + txtURL + " as text/plain with no redirect and at most one final LF."
	const captureWarning = " For witnesses, avoid redirects and use only an optional final LF."

	type expect struct {
		verdict  string
		dns      string
		https    string
		pub      string
		pubLevel string
		requests []string
	}
	pubNote := " Verifiers do not use .pub, so signatures still verify; fix or remove this optional file."
	cases := []struct {
		name      string
		state     string
		txt       []string
		responses map[string]*getResponse
		want      expect
	}{
		{"pub wrong size", "secure", []string{line}, map[string]*getResponse{"example.org " + pubPath: served(pubFile(t, other65))}, expect{
			verdict: "Ready (DNSSEC)",
			pub:     "sdpp: public key algorithm mismatch" + pubNote,
		}},
		{"pub of another key", "secure", []string{line}, map[string]*getResponse{"example.org " + pubPath: served(pubFile(t, other87))}, expect{
			verdict: "Ready (DNSSEC)",
			pub:     "sdpp: public key hash mismatch" + pubNote,
		}},
		{"pub not Base64", "secure", []string{line}, map[string]*getResponse{"example.org " + pubPath: served("not a key\n")}, expect{
			verdict: "Ready (DNSSEC)",
			pub:     "Malformed SDPP public key file" + pubNote,
		}},
		{"pub missing", "secure", []string{line}, nil, expect{verdict: "Ready (DNSSEC)", pub: pubMissing, requests: []string{"example.org " + pubPath}}},
		{"pub not text/plain", "secure", []string{line}, map[string]*getResponse{
			"example.org " + pubPath: {Status: 200, ContentType: "application/x-mspublisher", CORS: "*", Body: []byte(pub)}}, expect{
			verdict:  "Ready (DNSSEC)",
			pub:      "Present; its SHA-512 equals ph (ML-DSA-87 public key).",
			pubLevel: "ok",
		}},
		{"line with CRLF", "insecure", []string{line}, map[string]*getResponse{"example.org " + txtPath: served(website + "\r\n")}, expect{
			verdict:  needLine,
			https:    "HTTP 200, text/plain, CORS-readable. The labeled file matches DNS." + captureWarning,
			pub:      pubMissing,
			requests: []string{"example.org " + txtPath, "example.org " + pubPath},
		}},
		{"line missing", "insecure", []string{line}, nil, expect{
			verdict: needLine,
			https:   "Server returned HTTP 404 (expected HTTP 200).",
		}},
		{"line differs", "insecure", []string{line}, map[string]*getResponse{"example.org " + txtPath: served(keyLine(t, other87))}, expect{
			verdict: needLine,
			https:   "HTTP 200, text/plain, CORS-readable. Malformed SDPP public key file",
		}},
		{"line too long", "insecure", []string{line}, map[string]*getResponse{"example.org " + txtPath: served(website + strings.Repeat(" ", 513))}, expect{
			https: "Response exceeds the 512-octet limit for the key record line.",
		}},
		{"line as text/html", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath: {Status: 200, ContentType: "text/html", CORS: "*", Body: []byte(website)}}, expect{
			https: "Content-Type was text/html (expected text/plain).",
		}},
		{"line without CORS", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath: {Status: 200, ContentType: "text/plain", Body: []byte(website)}}, expect{
			https: "HTTP 200, text/plain. Browser checks need Access-Control-Allow-Origin: *. The labeled file matches DNS.",
		}},
		{"allowed redirect", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath:     redirect("https://www.example.org"+txtPath, "*"),
			"www.example.org " + txtPath: served(website + "\n"),
			"example.org " + pubPath:     redirect(pubPath, "*"),
		}, expect{
			verdict: needLine,
			https: "HTTP 200, text/plain, CORS-readable. The labeled file matches DNS (after an allowed redirect to " +
				"https://www.example.org" + txtPath + ")." + captureWarning,
			pub:      "Not available (optional): Redirected to " + pubURL + "; only one redirect to the same path on www.example.org is allowed. Verifiers do not need it; publishing the Base64 public key here helps tools that audit your setup.",
			requests: []string{"example.org " + txtPath, "www.example.org " + txtPath, "example.org " + pubPath},
		}},
		{"redirect to another host", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath: redirect("https://cdn.example.net"+txtPath, "*")}, expect{
			https: "Redirected to https://cdn.example.net" + txtPath + "; only one redirect to the same path on www.example.org is allowed.",
		}},
		{"redirect without CORS", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath: redirect("https://www.example.org"+txtPath, "")}, expect{
			https: "The redirect from example.org lacks the header Access-Control-Allow-Origin: *, so browsers cannot follow it.",
		}},
		{"two redirects", "insecure", []string{line}, map[string]*getResponse{
			"example.org " + txtPath:     redirect("https://www.example.org"+txtPath, "*"),
			"www.example.org " + txtPath: redirect("https://example.org"+txtPath, "*")}, expect{
			https: "Redirected again, to " + txtURL + "; only one redirect to the same path on www.example.org is allowed.",
		}},
		{"pub redirect to www", "secure", []string{line}, map[string]*getResponse{
			"example.org " + pubPath:     redirect("HTTPS://WWW.Example.ORG"+pubPath, "*"),
			"www.example.org " + pubPath: served(pub)}, expect{
			verdict:  "Ready (DNSSEC)",
			pub:      "Present; its SHA-512 equals ph (ML-DSA-87 public key).",
			requests: []string{"example.org " + pubPath, "www.example.org " + pubPath},
		}},
		{"revoked, DNSSEC", "secure", []string{revocation}, nil, expect{
			verdict:  "Revoked",
			dns:      "DNSSEC authenticated (AD=1). The key record revokes the selector (empty ph=).",
			pub:      "Not checked: there is no active key record.",
			requests: []string{},
		}},
		{"revoked despite website copy", "insecure", []string{revocation}, map[string]*getResponse{"example.org " + txtPath: served(revocation + "\n")}, expect{
			verdict:  "Revoked",
			requests: []string{},
		}},
		{"revocation without HTTPS", "insecure", []string{revocation}, nil, expect{
			verdict: "Revoked",
		}},
		{"no record", "secure", []string{"v=spf1 -all"}, nil, expect{
			verdict:  "Not ready: No SDPP key record at " + owner + ".",
			dns:      "DNSSEC authenticated (AD=1). No SDPP key record.",
			requests: []string{},
		}},
		{"no record, unsigned zone", "insecure", nil, nil, expect{
			verdict:  "Not ready: The DNS lookup of " + owner + " failed: No SDPP key record.",
			https:    "Not checked: there is no usable DNS key record to confirm.",
			requests: []string{},
		}},
		{"two records", "secure", []string{line, keyLine(t, other87)}, nil, expect{
			verdict: "Not ready: Expected exactly one SDPP key record; found 2 at " + owner + ".",
		}},
		{"malformed record", "secure", []string{"v=SDPP1; a=mldsa87; ph=abc"}, nil, expect{
			dns: "DNSSEC authenticated (AD=1). Malformed DNS key record.",
		}},
		{"Ed25519 record", "secure", []string{"v=SDPP1; a=ed25519; ph=" + ph}, nil, expect{
			verdict: "Not ready: The key record names an unregistered algorithm (a=ed25519).",
			dns:     "DNSSEC authenticated (AD=1). The key record names a=ed25519, which is not a registered algorithm (mldsa87 or mldsa65).",
		}},
		{"indeterminate", "indeterminate", []string{line}, nil, expect{
			verdict: "Not ready: The DNSSEC state of " + owner + " could not be established. Verifiers stop here and report Unable to verify, " +
				"without contacting your server (not even for a revocation). Fix DNSSEC validation first.",
			dns: "DNSSEC state indeterminate (a broken DNSSEC chain, or the resolver could not prove the zone unsigned). A key record " +
				"is present, but verifiers cannot rely on it until the DNSSEC state is established.",
			https:    "Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate.",
			requests: []string{},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := &recordingGet{responses: c.responses}
			lookup := func(domain, selector, resolver string) (sdpp.Answer, error) {
				if domain != "example.org" || selector != "key1" || !slices.Contains(sdpp.ResolverNames[:3], resolver) {
					t.Errorf("lookup %s %s %s", domain, selector, resolver)
				}
				txt := c.txt
				if txt == nil {
					txt = []string{}
				}
				return sdpp.Answer{TXT: txt, State: c.state}, nil
			}
			r, err := checkDomain("example.org", "key1", "", domainCheckOptions{}, lookup, g.get, signalFetch{})
			if err != nil {
				t.Fatal(err)
			}
			if c.want.verdict != "" && r.Verdict != c.want.verdict {
				t.Errorf("verdict %q\nwant    %q", r.Verdict, c.want.verdict)
			}
			if r.Ready != strings.HasPrefix(r.Verdict, "Ready (") || r.Revoked != (r.Verdict == "Revoked") {
				t.Errorf("ready %v, revoked %v for %q", r.Ready, r.Revoked, r.Verdict)
			}
			for _, f := range []struct{ what, got, want string }{{"dns", r.DNS.Summary, c.want.dns}, {"https", r.HTTPS.Summary, c.want.https},
				{"pub", r.Pub.Summary, c.want.pub}} {
				if f.want != "" && f.got != f.want {
					t.Errorf("%s: %q\nwant %q", f.what, f.got, f.want)
				}
			}
			if c.want.pubLevel != "" && r.Pub.Level != c.want.pubLevel {
				t.Errorf("pub level %q, want %q", r.Pub.Level, c.want.pubLevel)
			}
			if c.want.requests != nil && !slices.Equal(g.requests, c.want.requests) {
				t.Errorf("requests %v, want %v", g.requests, c.want.requests)
			}
		})
	}

	// The command: exit codes, the human report and the JSON report.
	z := newZone("secure")
	z.publish(t, "example.org", "key1", line)
	fakeCheck(t, z, publisher{pubPath: pub})
	code, out, errs := runCLI(t, "", "check-domain", " Example.ORG. ", "KEY1")
	want := "example.org, selector \"key1\"\n" + rows(
		"Verdict", "Ready (DNSSEC)",
		"", ready+"Verified (DNSSEC). No HTTPS file is required.",
		"DNS record", owner+" (resolver: cloudflare)",
		"", "DNSSEC authenticated (AD=1). One well-formed key record for ML-DSA-87.",
		"", line,
		"HTTPS line", txtURL,
		"", "Not required: DNSSEC already authenticates the key record. Verifiers never contact your server on this path.",
		"Public key", pubURL,
		"", "Present; its SHA-512 equals ph (ML-DSA-87 public key).",
		"To revoke", "replace the DNS key record with: "+revocation,
		"Original ph", ph, "Website", "at the original .txt URL: v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=",
		"Domain age", "unavailable (network disabled in tests)") +
		"\nDomain age is informational: it never changes the verdict above.\n"
	if code != 0 || out != want || errs != "" {
		t.Errorf("check-domain: exit %d, %q\n%s\nwant\n%s", code, errs, out, want)
	}

	var raw json.RawMessage
	code, _ = runJSON(t, &raw, "check-domain", "example.org", "key1", "--resolver", "quad9", "--json")
	checkKeys(t, "check-domain --json", raw, "domain", "selector", "resolver", "verdict", "ready", "revoked", "summary", "dns", "https",
		"pub", "revocation_record", "registration", "ph", "https_revocation", "not_after", "retired")
	var top map[string]json.RawMessage
	json.Unmarshal(raw, &top)
	checkKeys(t, "check-domain dns", top["dns"], "name", "state", "txt", "record", "algorithm", "revoked", "level", "summary")
	for _, f := range []string{"https", "pub"} {
		checkKeys(t, "check-domain "+f, top[f], "url", "checked", "ok", "status", "content_type", "redirected_to", "level", "summary", "hint")
	}
	var res checkDomainResult
	json.Unmarshal(raw, &res)
	if code != 0 || !res.Ready || res.Resolver != "quad9" || deref(res.DNS.State) != "secure" || deref(res.DNS.Algorithm) != "mldsa87" ||
		res.DNS.Level != "ok" || res.HTTPS.Checked || res.HTTPS.Level != "ok" || !res.Pub.Checked || !res.Pub.OK || res.Pub.Status == nil ||
		*res.Pub.Status != 200 || deref(res.RevocationRecord) != revocation {
		t.Errorf("check-domain --json: exit %d\n%s", code, raw)
	}

	z.state = "insecure"
	code, out, _ = runCLI(t, "", "check-domain", "example.org", "key1")
	if code != 1 || !strings.Contains(out, "  Verdict      "+needLine) || !strings.Contains(out, "No usable capture") ||
		!strings.Contains(out, rows("HTTPS line", txtURL, "", "Server returned HTTP 404 (expected HTTP 200).", "",
			"Publish the key record line at "+txtPath+".", "Public key", pubURL)) {
		t.Errorf("not ready: exit %d\n%s", code, out)
	}
	fakeCheck(t, z, publisher{txtPath: website + "\n", pubPath: pub})
	code, out, _ = runCLI(t, "", "check-domain", "example.org", "key1")
	if code != 1 || !strings.Contains(out, "Not ready: Confirm a matching witness capture") ||
		!strings.Contains(out, rows("To revoke", "replace the DNS key record with: "+revocation)) {
		t.Errorf("missing capture: exit %d\n%s", code, out)
	}
	z.publish(t, "example.org", "key1", revocation)
	fakeCheck(t, z, publisher{txtPath: revocation + "\n"})
	code, out, _ = runCLI(t, "", "check-domain", "example.org", "key1")
	if code != 1 || !strings.HasPrefix(out, "example.org, selector \"key1\"\n"+rows("Verdict", "Revoked", "", "DNS revokes selector \"key1\". Use the saved original ph to update the prior URL and request fresh captures.")) || strings.Contains(out, "To revoke") {
		t.Errorf("revoked: exit %d\n%s", code, out)
	}

	checkLookup = func(string, string, string) (sdpp.Answer, error) { return sdpp.Answer{}, errOffline }
	code, out, _ = runCLI(t, "", "check-domain", "example.org", "key1")
	if code != 1 || !strings.Contains(out, "  Verdict      Not ready: The DNS lookup of "+owner+" failed: network disabled in tests.\n") ||
		!strings.Contains(out, "The DNS lookup failed: network disabled in tests.\n") {
		t.Errorf("lookup failure: exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"printer.local", "key1"}, {"example.org", "bad_selector"}, {"example.org", "key1", "--resolver", "opendns"}} {
		if code, out, errs := runCLI(t, "", append([]string{"check-domain"}, args...)...); code != 2 || out != "" || !strings.HasPrefix(errs, "sdpp: ") {
			t.Errorf("%v: exit %d, %q %q", args, code, out, errs)
		}
	}
	if _, _, errs := runCLI(t, "", "check-domain", "printer.local", "key1"); errs != "sdpp: Domain check requires a public DNS domain name\n" {
		t.Errorf(".local: %q", errs)
	}
}

func TestPublicIPAndOptionalPubWarning(t *testing.T) {
	// IPv6 outside 2000::/3 and special-use IPv4/IPv6 ranges must be rejected.
	for _, raw := range []string{
		"fc00::1", "fd12:3456::1", "3fff::1", "fe80::1", "4000::1", "6000::1", "1000::1",
		"2001:db8::1", "2001::1", "2002::1", "::", "::1", "ff02::1", "::ffff:127.0.0.1",
		"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1",
		"192.0.2.1", "224.0.0.1", "240.0.0.1",
	} {
		if publicIP(netip.MustParseAddr(raw)) {
			t.Errorf("publicIP(%s) = true, want false", raw)
		}
	}
	if publicIP(netip.Addr{}) {
		t.Error("publicIP(invalid) = true, want false")
	}
	for _, raw := range []string{
		"2606:4700:4700::1111", "2001:4860:4860::8888", "2001:1::1",
		"93.184.216.34", "1.1.1.1", "192.0.0.9", "::ffff:93.184.216.34",
	} {
		if !publicIP(netip.MustParseAddr(raw)) {
			t.Errorf("publicIP(%s) = false, want true", raw)
		}
	}

	// A bad optional .pub on a DNSSEC-valid domain reports a warning, stays Ready (DNSSEC), and never
	// claims verifiers cannot confirm the domain.
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	other := newKey(t, sdpp.AlgorithmMLDSA87)
	line := keyLine(t, k)
	_, pubPath, _, _, _ := testPublication(t, k)
	g := &recordingGet{responses: map[string]*getResponse{"example.org " + pubPath: served(pubFile(t, other))}}
	lookup := func(domain, selector, resolver string) (sdpp.Answer, error) {
		return sdpp.Answer{TXT: []string{line}, State: "secure"}, nil
	}
	r, err := checkDomain("example.org", "key1", "", domainCheckOptions{}, lookup, g.get, signalFetch{})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Ready || r.Verdict != "Ready (DNSSEC)" || r.Pub.Level != "warning" {
		t.Fatalf("bad optional .pub: ready=%v verdict=%q pubLevel=%q", r.Ready, r.Verdict, r.Pub.Level)
	}
	if strings.Contains(strings.ToLower(r.Summary), "cannot confirm") || strings.Contains(strings.ToLower(r.Pub.Summary), "cannot confirm") {
		t.Fatalf("bad optional .pub falsely says verifiers cannot confirm: summary=%q pub=%q", r.Summary, r.Pub.Summary)
	}
}
