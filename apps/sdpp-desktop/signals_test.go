package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const rdapURL = "https://rdap.example/domain/example.org"

// rdapCall is a request of the RDAP fetch: the URL, the size limit and the Accept header.
type rdapCall struct {
	url    string
	limit  int
	accept string
}

// rdapServer serves IANA's RDAP bootstrap registry, naming https://rdap.example/ for .org, and the RDAP domain
// object of example.org registered at registered (RFC 3339), or fails with failure when it is not nil; calls
// records each request.
func rdapServer(t *testing.T, registered string, failure error) (fetch func(string, int, string) ([]byte, error), calls *[]rdapCall) {
	t.Helper()
	calls = &[]rdapCall{}
	fetch = func(url string, limit int, accept string) ([]byte, error) {
		*calls = append(*calls, rdapCall{url, limit, accept})
		switch {
		case url == rdapBootstrapURL:
			return jsonBytes(t, map[string]any{"services": []any{
				[]any{[]string{"com"}, []string{"https://rdap.example.com/"}},
				[]any{[]string{"org"}, []string{"http://rdap.example/", "https://rdap.example/"}}}}), nil
		case url != rdapURL:
			t.Errorf("unexpected RDAP request for %s", url)
			return nil, errOffline
		case failure != nil:
			return nil, failure
		}
		return jsonBytes(t, map[string]any{"objectClassName": "domain", "ldhName": "EXAMPLE.ORG", "events": []any{
			map[string]string{"eventAction": "last changed", "eventDate": "2026-11-20T00:00:00Z"},
			map[string]string{"eventAction": "registration", "eventDate": registered}}}), nil
	}
	return fetch, calls
}

// rdapService makes rdapServer the RDAP fetch until the test ends.
func rdapService(t *testing.T, registered string, failure error) *[]rdapCall {
	t.Helper()
	fetch, calls := rdapServer(t, registered, failure)
	old := fetchURL
	t.Cleanup(func() { fetchURL = old })
	fetchURL = fetch
	return calls
}

// foundRegistration is the JSON registration of example.org, registered at registered, with findings.
func foundRegistration(registered int64, findings ...string) string {
	quoted := []string{}
	for _, f := range findings {
		quoted = append(quoted, js(f))
	}
	return fmt.Sprintf(`{"domain": "example.org", "registrable": "example.org", "status": "found", "registered": %d, `+
		`"source": %s, "reason": null, "findings": [%s]}`, registered, js(rdapURL), strings.Join(quoted, ", "))
}

// lastLines is the last n lines of out (all of them when it has fewer).
func lastLines(out string, n int) []string {
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	return lines[max(0, len(lines)-n):]
}

// historySigned signs notes.txt in dir with key1, published in a DNSSEC-signed zone and recorded in a new key
// history of example.org, and serves that history until the test ends.
func historySigned(t *testing.T, dir string) (string, *keyHistory) {
	t.Helper()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, histDomain, "key1")
	s.publish(t, fakeDNS(t, "secure"))
	h := newKeyHistory(t, s.key, newKey(t, sdpp.AlgorithmMLDSA65))
	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	if code, _, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp", "--history",
		writeHistory(t, filepath.Join(dir, "entries.txt"), h.lines))...); code != 0 {
		t.Fatalf("sign: exit %d, %q", code, errs)
	}
	stubHistory(t, func(string) ([]byte, error) { return []byte(historyText(h.lines)), nil })
	return notes, h
}

func TestVerifyHistoryRegistration(t *testing.T) {
	notes, _ := historySigned(t, t.TempDir())
	freezeSignalClock(t, histTime+3*day)
	rdapService(t, "2026-11-22T00:00:00Z", nil)
	code, out, errs := runCLI(t, "", "verify", notes, "--history", "--registration")
	want := []string{
		"  Domain age   example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)",
		"               WARNING: " + recentFinding,
		"",
		"Key history and domain age are informational: they never change the results above."}
	if code != 0 || errs != "" || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") || !slices.Equal(lastLines(out, 4), want) {
		t.Errorf("verify --history --registration: exit %d, %q\n%s\nwant it to end with\n%s", code, errs, out, strings.Join(want, "\n"))
	}
	var raw json.RawMessage
	code, _ = runJSON(t, &raw, "verify", notes, "--history", "--registration", "--json")
	var doc struct{ Registrations map[string]json.RawMessage }
	json.Unmarshal(raw, &doc)
	if keys := orderedKeys(t, raw); code != 0 || len(keys) < 3 ||
		!slices.Equal(keys[len(keys)-3:], []string{"verified", "histories", "registrations"}) || len(doc.Registrations) != 1 {
		t.Fatalf("verify --history --registration --json: exit %d\n%s", code, raw)
	}
	sameJSON(t, "registration", doc.Registrations[histDomain], foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding))
}

func TestVerifyRegistration(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, histDomain, "key1")
	s.publish(t, fakeDNS(t, "secure"))
	freezeSignalClock(t, histTime)
	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	for range 2 {
		if code, _, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp")...); code != 0 {
			t.Fatalf("sign: exit %d, %q", code, errs)
		}
	}
	stubHistory(t, func(string) ([]byte, error) {
		t.Error("verify fetched a key history without --history")
		return nil, errOffline
	})

	// The registration of the signing domain is looked up once for both signatures.
	calls := rdapService(t, "1995-04-30T04:00:00Z", nil)
	code, out, errs := runCLI(t, "", "verify", notes, "--registration")
	if code != 0 || errs != "" || strings.Count(out, "  Result       Verified (DNSSEC)\n") != 2 ||
		strings.Count(out, "  Domain age   example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)\n") != 2 ||
		!strings.HasSuffix(out, "\n\nDomain age is informational: it never changes the results above.\n") {
		t.Errorf("verify --registration: exit %d, %q\n%s", code, errs, out)
	}
	if want := []rdapCall{{rdapBootstrapURL, maxRDAPBootstrap, "application/json"},
		{rdapURL, maxRDAPResponse, "application/rdap+json"}}; !slices.Equal(*calls, want) {
		t.Errorf("RDAP requests %v, want %v", *calls, want)
	}
	registration := func() json.RawMessage {
		t.Helper()
		var raw json.RawMessage
		code, _ := runJSON(t, &raw, "verify", notes, "--registration", "--json")
		var doc struct{ Registrations map[string]json.RawMessage }
		json.Unmarshal(raw, &doc)
		if !slices.Equal(orderedKeys(t, raw), []string{"file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified",
			"registrations"}) || code != 0 || len(doc.Registrations) != 1 {
			t.Fatalf("verify --registration --json: exit %d\n%s", code, raw)
		}
		return doc.Registrations[histDomain]
	}
	sameJSON(t, "registration", registration(), foundRegistration(utc(1995, 4, 30, 4, 0, 0)))

	rdapService(t, "2026-11-16T09:30:00Z", nil)
	code, out, _ = runCLI(t, "", "verify", notes, "--registration")
	if want := []string{"  Domain age   example.org registered 2026-11-16, 5 days ago (RDAP: rdap.example)",
		"               WARNING: " + recentFinding}; code != 0 || !slices.Equal(lastLines(out, 4)[:2], want) {
		t.Errorf("recent registration: exit %d\n%s", code, out)
	}
	rdapService(t, "", errors.New("Unexpected response (HTTP 503)"))
	code, out, _ = runCLI(t, "", "verify", notes, "--registration")
	if code != 0 || lastLines(out, 3)[0] != "  Domain age   unavailable (Unexpected response (HTTP 503))" {
		t.Errorf("RDAP unavailable: exit %d\n%s", code, out)
	}
	sameJSON(t, "unavailable", registration(), `{"domain": "example.org", "registrable": "example.org", "status": "unavailable", `+
		`"registered": null, "source": "`+rdapURL+`", "reason": "Unexpected response (HTTP 503)", "findings": []}`)

	// Off by default, and an unsigned file has no signing domain to look up.
	fetchURL = func(url string, _ int, _ string) ([]byte, error) {
		t.Errorf("verify fetched %s", url)
		return nil, errOffline
	}
	if code, out, _ := runCLI(t, "", "verify", notes); code != 0 || strings.Contains(out, "Domain age") {
		t.Errorf("verify: exit %d\n%s", code, out)
	}
	if code, out, _ := runCLI(t, "", "verify", writeFile(t, filepath.Join(dir, "plain.txt"), []byte("plain\n")),
		"--registration"); code != 1 || strings.Contains(out, "Domain age") {
		t.Errorf("unsigned file: exit %d\n%s", code, out)
	}
}

func TestCheckDomainSignals(t *testing.T) {
	key1, key2 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	h := newKeyHistory(t, key1, key2)
	z := newZone("secure")
	z.publish(t, histDomain, "key1", keyLine(t, key1))
	z.publish(t, histDomain, "key3", keyLine(t, key2))
	fakeCheck(t, z, publisher{})
	freezeSignalClock(t, histTime+3*day)
	split := func(out string) (string, string) {
		t.Helper()
		i := strings.Index(out, "  Key history  ")
		if i < 0 {
			t.Fatalf("no key history rows:\n%s", out)
		}
		return out[:i], out[i:]
	}
	// Offline (the TestMain stubs) first: the rest of the output and the exit code must not change.
	offline, codes := map[string]string{}, map[string]int{}
	for _, selector := range []string{"key1", "key3"} {
		code, out, _ := runCLI(t, "", "check-domain", histDomain, selector)
		offline[selector], _ = split(out)
		codes[selector] = code
	}
	stubHistory(t, func(string) ([]byte, error) { return []byte(historyText(h.lines)), nil })
	calls := rdapService(t, "2026-11-22T00:00:00Z", nil)
	check := func(selector string) string {
		t.Helper()
		*calls = nil
		code, out, _ := runCLI(t, "", "check-domain", histDomain, selector)
		head, tail := split(out)
		if code != codes[selector] || head != offline[selector] {
			t.Errorf("the signals changed check-domain %s: exit %d, not %d\n%s\noffline:\n%s", selector, code, codes[selector], out,
				offline[selector])
		}
		if len(*calls) != 2 {
			t.Errorf("RDAP requests %v", *calls)
		}
		return tail
	}
	age := rows("Domain age", "example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)", "", "WARNING: "+recentFinding)
	if got, want := check("key1"), rows("Key history", "key1 added 2026-11-21, endorsed by root; 3 entries")+age+verdictEnd; got != want {
		t.Errorf("key1:\n%s\nwant\n%s", got, want)
	}
	var doc struct {
		Registration json.RawMessage
	}
	if code, errs := runJSON(t, &doc, "check-domain", histDomain, "key1", "--json"); code != codes["key1"] {
		t.Errorf("check-domain --json: exit %d, %q", code, errs)
	}
	sameJSON(t, "registration", doc.Registration, foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding))

	if got, want := check("key3"), rows("Key history", "WARNING, key3 is not in the key history of example.org",
		"", "WARNING: DNS publishes a key for key3, which the history lacks")+age+verdictEnd; got != want {
		t.Errorf("key3:\n%s\nwant\n%s", got, want)
	}
}
