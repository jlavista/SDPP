package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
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

const (
	registrationDomain  = "example.org"
	registrationTimeNow = int64(1795284000) // 2026-11-21 18:00:00 UTC
)

// js is v as JSON text.
func js(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// orderedKeys returns the keys of a JSON object in document order.
func orderedKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %s", raw)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// sameJSON checks that raw holds the JSON value want, with an object's keys in the same order.
func sameJSON(t *testing.T, what string, raw json.RawMessage, want string) {
	t.Helper()
	var got, expected any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Errorf("%s: not JSON: %q", what, raw)
		return
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatalf("%s: bad expectation %v: %s", what, err, want)
	}
	same := reflect.DeepEqual(got, expected)
	if _, ok := expected.(map[string]any); ok && same {
		same = slices.Equal(orderedKeys(t, raw), orderedKeys(t, []byte(want)))
	}
	if !same {
		t.Errorf("%s:\n got %s\nwant %s", what, raw, want)
	}
}

func TestVerifyRegistration(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, registrationDomain, "key1")
	s.publish(t, fakeDNS(t, "secure"))
	freezeSignalClock(t, registrationTimeNow)
	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	for range 2 {
		if code, _, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp")...); code != 0 {
			t.Fatalf("sign: exit %d, %q", code, errs)
		}
	}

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
		return doc.Registrations[registrationDomain]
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
	writeFile(t, notes, []byte("edited"))
	if code, out, _ := runCLI(t, "", "verify", notes, "--registration"); code != 1 || strings.Contains(out, "Domain age") {
		t.Errorf("invalid file: exit %d\n%s", code, out)
	}
}

func TestCheckDomainSignals(t *testing.T) {
	key1, key2 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	z := newZone("secure")
	z.publish(t, registrationDomain, "key1", keyLine(t, key1))
	z.publish(t, registrationDomain, "key3", keyLine(t, key2))
	fakeCheck(t, z, publisher{})
	freezeSignalClock(t, registrationTimeNow+3*day)
	split := func(out string) (string, string) {
		t.Helper()
		i := strings.Index(out, "  Domain age   ")
		if i < 0 {
			t.Fatalf("no registration rows:\n%s", out)
		}
		return out[:i], out[i:]
	}
	// Offline (the TestMain stubs) first: the rest of the output and the exit code must not change.
	offline, codes := map[string]string{}, map[string]int{}
	for _, selector := range []string{"key1", "key3"} {
		code, out, _ := runCLI(t, "", "check-domain", registrationDomain, selector)
		offline[selector], _ = split(out)
		codes[selector] = code
	}
	calls := rdapService(t, "2026-11-22T00:00:00Z", nil)
	check := func(selector string) string {
		t.Helper()
		*calls = nil
		code, out, _ := runCLI(t, "", "check-domain", registrationDomain, selector)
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
	if got, want := check("key1"), age+"\nDomain age is informational: it never changes the verdict above.\n"; got != want {
		t.Errorf("key1:\n%s\nwant\n%s", got, want)
	}
	var doc struct {
		Registration json.RawMessage
	}
	if code, errs := runJSON(t, &doc, "check-domain", registrationDomain, "key1", "--json"); code != codes["key1"] {
		t.Errorf("check-domain --json: exit %d, %q", code, errs)
	}
	sameJSON(t, "registration", doc.Registration, foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding))

	if got, want := check("key3"), age+"\nDomain age is informational: it never changes the verdict above.\n"; got != want {
		t.Errorf("key3:\n%s\nwant\n%s", got, want)
	}
}
