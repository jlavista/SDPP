package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// The public log of the key history (Sigsum) and the domain age (RDAP): verify --history and --registration,
// history-verify --log and check-domain. The expectations follow python/tests/test_cli.py.

const (
	rdapURL = "https://rdap.example/domain/example.org"
	// cosigned ends the history-verify --log row of an entry that loggedHistory cosigned, two days before the
	// frozen signal clock.
	cosigned = ", 2 days ago, cosigned by witness-a, witness-b"
)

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

// checkedLog is the JSON "log" of a key history whose entries 0, 1, ... (added under selectors) were checked and
// are on public record, as loggedHistory cosigned them.
func checkedLog(selectors ...string) string {
	var entries []string
	for i, selector := range selectors {
		n := int64(i + 1)
		entries = append(entries, fmt.Sprintf(`{"index": %d, "selector": %q, "status": "verified", "time": %d, `+
			`"witnesses": [{"name": "witness-a", "time": %d}, {"name": "witness-b", "time": %d}], "reason": null}`,
			i, selector, histTime+90*n, histTime+60*n, histTime+90*n))
	}
	return `{"status": "checked", "policy": "sdpp-test", "entries": [` + strings.Join(entries, ", ") + `], "reason": null}`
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

func TestVerifyHistoryLog(t *testing.T) {
	notes, h := historySigned(t, t.TempDir())
	useTestPolicies(t)
	freezeSignalClock(t, histTime+3*day)
	files := loggedHistory(t, h.lines, nil, "sdpp-test")
	fetched := serveLog(t, files)
	code, out, errs := runCLI(t, "", "verify", notes, "--history")
	want := []string{
		"  Public log   key history on public record since 2026-11-21 18:01:30 UTC, 2 days ago (Sigsum policy sdpp-test)",
		"               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)",
		"",
		"Key history is informational: it never changes the results above."}
	if code != 0 || errs != "" || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") || !slices.Equal(lastLines(out, 4), want) {
		t.Errorf("verify --history: exit %d, %q\n%s\nwant it to end with\n%s", code, errs, out, strings.Join(want, "\n"))
	}
	if want := []string{"example.org submitter.pub", "example.org 0.proof", "example.org 1.proof"}; !slices.Equal(*fetched, want) {
		t.Errorf("fetched %v, want %v", *fetched, want)
	}
	var doc struct {
		Histories map[string]struct{ Log json.RawMessage }
	}
	if code, errs := runJSON(t, &doc, "verify", notes, "--history", "--json"); code != 0 {
		t.Fatalf("verify --history --json: exit %d, %q", code, errs)
	}
	sameJSON(t, "log", doc.Histories[histDomain].Log, checkedLog("root", "key1"))

	// publicLog is the public log rows of verify --history when served is beside the key history.
	publicLog := func(served map[string][]byte) []string {
		t.Helper()
		serveLog(t, served)
		code, out, _ := runCLI(t, "", "verify", notes, "--history")
		start := strings.Index(out, "  Public log")
		if code != 0 || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") || start < 0 ||
			!strings.Contains(out[start:], "\n\n") {
			t.Fatalf("verify --history: exit %d\n%s", code, out)
		}
		return strings.Split(out[start:start+strings.Index(out[start:], "\n\n")], "\n")
	}
	with := func(name string, data []byte) map[string][]byte {
		served := maps.Clone(files)
		served[name] = data
		return served
	}
	for _, c := range []struct {
		name   string
		served map[string][]byte
		want   []string
	}{
		{"the proof of another entry", map[string][]byte{"submitter.pub": files["submitter.pub"], "0.proof": files["2.proof"]}, []string{
			"  Public log   WARNING: the Sigsum proof for entry #0 does not verify: The leaf signature does not verify for this entry",
			"               no Sigsum proof for entry #1, which added key1: Unexpected response (HTTP 404)"}},
		{"no proof of the first entry", map[string][]byte{"submitter.pub": files["submitter.pub"], "1.proof": files["1.proof"]}, []string{
			"  Public log   public record unknown: no Sigsum proof for entry #0: Unexpected response (HTTP 404)",
			"               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)"}},
		{"an unknown policy", with("submitter.pub", []byte(sshLine(t, "submitter", "", "sdpp-test-x")+"\n")), []string{
			"  Public log   not checked: unknown Sigsum policy 'sdpp-test-x'"}},
		{"an invalid submitter key", with("submitter.pub", []byte("ssh-rsa AAAA\n")), []string{
			"  Public log   WARNING: submitter.pub is invalid: Line 1 of the submitter key file is not an ssh-ed25519 key"}},
		{"no witnesses", loggedHistory(t, h.lines, func(int) []cosigner { return nil }, "sdpp-test-none"), []string{
			"  Public log   key history logged without a time: the Sigsum policy sdpp-test-none requires no witnesses",
			"               key1 logged without a time: the Sigsum policy sdpp-test-none requires no witnesses (entry #1)"}},
	} {
		if got := publicLog(c.served); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
}

func TestVerifyHistoryRegistration(t *testing.T) {
	notes, h := historySigned(t, t.TempDir())
	useTestPolicies(t)
	freezeSignalClock(t, histTime+3*day)
	serveLog(t, loggedHistory(t, h.lines, nil, "sdpp-test"))
	rdapService(t, "2026-11-22T00:00:00Z", nil)
	code, out, errs := runCLI(t, "", "verify", notes, "--history", "--registration")
	want := []string{
		"               key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)",
		"  Domain age   example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)",
		"               WARNING: " + recentFinding,
		"               WARNING: " + earlierFinding,
		"",
		"Key history and domain age are informational: they never change the results above."}
	if code != 0 || errs != "" || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") || !slices.Equal(lastLines(out, 6), want) {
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
	sameJSON(t, "registration", doc.Registrations[histDomain], foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding,
		earlierFinding))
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

func TestHistoryVerifyLog(t *testing.T) {
	h := newKeyHistory(t, newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65))
	folder := filepath.Join(t.TempDir(), "history")
	path := writeHistory(t, filepath.Join(folder, "entries.txt"), h.lines)
	useTestPolicies(t)
	freezeSignalClock(t, histTime+3*day)
	files := loggedHistory(t, h.lines, nil, "sdpp-test")
	for name, data := range files {
		writeFile(t, filepath.Join(folder, name), data)
	}
	code, out, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain, "--log")
	want := []string{
		"  Public log   Sigsum policy sdpp-test",
		"               #0  on public record since 2026-11-21 18:01:30 UTC" + cosigned,
		"               #1  on public record since 2026-11-21 18:03:00 UTC" + cosigned,
		"               #2  on public record since 2026-11-21 18:04:30 UTC" + cosigned}
	if code != 0 || errs != "" || !slices.Equal(lastLines(out, 4), want) {
		t.Errorf("history-verify --log: exit %d, %q\n%s\nwant it to end with\n%s", code, errs, out, strings.Join(want, "\n"))
	}
	var doc struct {
		Findings []findingJSON
		Log      json.RawMessage
	}
	if code, errs := runJSON(t, &doc, "history-verify", path, "--domain", histDomain, "--log", "--json"); code != 0 {
		t.Fatalf("history-verify --log --json: exit %d, %q", code, errs)
	}
	sameJSON(t, "log", doc.Log, checkedLog("root", "key1", "key2"))

	// Each entry whose proof is missing or does not verify is a warning.
	if err := os.Remove(filepath.Join(folder, "1.proof")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(folder, "2.proof"), files["0.proof"])
	code, out, _ = runCLI(t, "", "history-verify", path, "--domain", histDomain, "--log")
	want = []string{
		"  Public log   Sigsum policy sdpp-test",
		"               #0  on public record since 2026-11-21 18:01:30 UTC" + cosigned,
		"               #1  no proof",
		"               #2  the proof does not verify",
		"  Warning      Entry #1 has no Sigsum proof: " + filepath.Join(folder, "1.proof") + " does not exist (log-missing, entry #1)",
		"  Warning      The Sigsum proof of entry #2 does not verify: The leaf signature does not verify for this entry " +
			"(log-invalid, entry #2)"}
	if code != 1 || !slices.Equal(lastLines(out, 6), want) {
		t.Errorf("missing and invalid proofs: exit %d\n%s\nwant it to end with\n%s", code, out, strings.Join(want, "\n"))
	}
	doc.Findings = nil
	code, _ = runJSON(t, &doc, "history-verify", path, "--domain", histDomain, "--log", "--json")
	var warnings []string
	for _, f := range doc.Findings {
		if f.Level == sdpp.HistoryLevelWarning && f.Index != nil {
			warnings = append(warnings, fmt.Sprintf("%s %d", f.Code, *f.Index))
		}
	}
	if code != 1 || !slices.Equal(warnings, []string{"log-missing 1", "log-invalid 2"}) {
		t.Errorf("missing and invalid proofs --json: exit %d, warnings %v", code, warnings)
	}
	if err := os.Remove(filepath.Join(folder, "submitter.pub")); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI(t, "", "history-verify", path, "--domain", histDomain, "--log")
	want = []string{
		"  Public log   not checked",
		"  Warning      The log submitter key file submitter.pub is unavailable, so no Sigsum proof was checked: " +
			filepath.Join(folder, "submitter.pub") + " does not exist (log-unavailable)"}
	if code != 1 || !slices.Equal(lastLines(out, 2), want) {
		t.Errorf("no submitter.pub: exit %d\n%s\nwant it to end with\n%s", code, out, strings.Join(want, "\n"))
	}

	// Without FILE, the log files are fetched from beside the published history.
	stubHistory(t, func(string) ([]byte, error) { return mustRead(t, path), nil })
	fetched := serveLog(t, files)
	code, out, _ = runCLI(t, "", "history-verify", "--domain", histDomain, "--log")
	if code != 0 || !strings.HasPrefix(out, historyURL+": key history of example.org\n") ||
		lastLines(out, 1)[0] != "               #2  on public record since 2026-11-21 18:04:30 UTC"+cosigned {
		t.Errorf("published history: exit %d\n%s", code, out)
	}
	if want := []string{"example.org submitter.pub", "example.org 0.proof", "example.org 1.proof", "example.org 2.proof"}; !slices.Equal(
		*fetched, want) {
		t.Errorf("fetched %v, want %v", *fetched, want)
	}

	broken := writeHistory(t, filepath.Join(folder, "broken.txt"), []string{h.lines[0], h.lines[2]})
	code, out, _ = runCLI(t, "", "history-verify", broken, "--domain", histDomain, "--log")
	if code != 1 || !strings.Contains(out, "\n  Public log   not checked: the key history is invalid\n") {
		t.Errorf("invalid history: exit %d\n%s", code, out)
	}
	doc.Log = nil
	if code, _ := runJSON(t, &doc, "history-verify", broken, "--domain", histDomain, "--log", "--json"); code != 1 ||
		string(doc.Log) != "null" {
		t.Errorf("invalid history --json: exit %d, log %s", code, doc.Log)
	}
}

// check-domain always shows the key history's public log and the domain age, and they never change the verdict.
func TestCheckDomainSignals(t *testing.T) {
	key1, key2 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	h := newKeyHistory(t, key1, key2)
	z := newZone("secure")
	z.publish(t, histDomain, "key1", keyLine(t, key1))
	z.publish(t, histDomain, "key3", keyLine(t, key2))
	fakeCheck(t, z, publisher{})
	useTestPolicies(t)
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
	fetched := serveLog(t, loggedHistory(t, h.lines, nil, "sdpp-test"))
	calls := rdapService(t, "2026-11-22T00:00:00Z", nil)
	check := func(selector string) string {
		t.Helper()
		*fetched, *calls = nil, nil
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
	since := rows("Public log", "key history on public record since 2026-11-21 18:01:30 UTC, 2 days ago (Sigsum policy sdpp-test)")
	age := rows("Domain age", "example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)", "", "WARNING: "+recentFinding,
		"", "WARNING: "+earlierFinding)
	if got, want := check("key1"), rows("Key history", "key1 added 2026-11-21, endorsed by root; 3 entries")+since+
		rows("", "key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)")+age+verdictEnd; got != want {
		t.Errorf("key1:\n%s\nwant\n%s", got, want)
	}
	if want := []string{"example.org submitter.pub", "example.org 0.proof", "example.org 1.proof"}; !slices.Equal(*fetched, want) {
		t.Errorf("fetched %v, want %v", *fetched, want)
	}
	var doc struct {
		History      struct{ Log json.RawMessage }
		Registration json.RawMessage
	}
	if code, errs := runJSON(t, &doc, "check-domain", histDomain, "key1", "--json"); code != codes["key1"] {
		t.Errorf("check-domain --json: exit %d, %q", code, errs)
	}
	sameJSON(t, "log", doc.History.Log, checkedLog("root", "key1"))
	sameJSON(t, "registration", doc.Registration, foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding, earlierFinding))

	// A key the history lacks: only the history's first entry is looked up.
	if got, want := check("key3"), rows("Key history", "WARNING, key3 is not in the key history of example.org",
		"", "WARNING: DNS publishes a key for key3, which the history lacks")+since+age+verdictEnd; got != want {
		t.Errorf("key3:\n%s\nwant\n%s", got, want)
	}
	if want := []string{"example.org submitter.pub", "example.org 0.proof"}; !slices.Equal(*fetched, want) {
		t.Errorf("fetched %v, want %v", *fetched, want)
	}
}
