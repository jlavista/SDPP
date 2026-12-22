package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Key history: keygen --root, the history-* commands, sign --history, verify --history and the key
// history rows of check-domain. The expectations follow python/tests/test_cli.py.

const (
	histDomain = "example.org"
	histTime   = int64(1795284000) // 2026-11-21 18:00:00 UTC
	historyURL = "https://example.org/.well-known/sdpp/history/entries.txt"
	verdictEnd = "\nKey history and domain age are informational: they never change the verdict above.\n"
	// offlineLogJSON is the "log" of a valid key history whose log files cannot be fetched (the TestMain stub).
	offlineLogJSON = `{"status": "unavailable", "policy": null, "entries": [], "reason": "network disabled in tests"}`
)

// The rows check-domain adds after the key history rows when the log files and RDAP cannot be fetched (the
// TestMain stubs): the public log of a valid history and the domain age.
var (
	offlineLog = rows("Public log", "not checked: submitter.pub is unavailable: network disabled in tests")
	offlineAge = rows("Domain age", "unavailable (network disabled in tests)")
)

// must returns a function that fails the test on an error and else returns the value.
func must(t *testing.T) func(string, error) string {
	return func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// histOpts are the options of a key history change made at histTime, endorsed by the root key unless
// root is nil.
func histOpts(root *sdpp.PrivateKey) *sdpp.HistoryOptions {
	when := histTime
	opts := &sdpp.HistoryOptions{Time: &when}
	if root != nil {
		opts.Endorser = &sdpp.HistoryEndorser{Selector: "root", Key: root}
	}
	return opts
}

// keyHistory is a valid key history of example.org: an offline ML-DSA-65 root key, then key1 and key2
// endorsed by it.
type keyHistory struct {
	root, key1, key2 *sdpp.PrivateKey
	lines            []string
}

func newKeyHistory(t *testing.T, key1, key2 *sdpp.PrivateKey) *keyHistory {
	t.Helper()
	h := &keyHistory{root: newKey(t, sdpp.AlgorithmMLDSA65), key1: key1, key2: key2}
	opts := histOpts(nil)
	opts.Root = true
	h.lines = []string{must(t)(sdpp.HistoryAdd(nil, histDomain, "root", h.root, opts))}
	h.lines = append(h.lines, must(t)(sdpp.HistoryAdd(h.lines, histDomain, "key1", key1, histOpts(h.root))))
	h.lines = append(h.lines, must(t)(sdpp.HistoryAdd(h.lines, histDomain, "key2", key2, histOpts(h.root))))
	return h
}

func historyText(lines []string) string {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
	return b.String()
}

func writeHistory(t *testing.T, path string, lines []string) string {
	t.Helper()
	return writeFile(t, path, []byte(historyText(lines)))
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	return strings.Split(strings.TrimSuffix(string(mustRead(t, path)), "\n"), "\n")
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// stubHistory replaces the key history fetch until the test ends.
func stubHistory(t *testing.T, fetch func(domain string) ([]byte, error)) {
	t.Helper()
	old := fetchHistory
	t.Cleanup(func() { fetchHistory = old })
	fetchHistory = fetch
}

// freezeHistoryClock makes histTime the time of new key history entries until the test ends.
func freezeHistoryClock(t *testing.T) {
	t.Helper()
	old := historyClock
	t.Cleanup(func() { historyClock = old })
	historyClock = func() time.Time { return time.Unix(histTime, 0) }
}

// khValues returns the kh evidence values of a record.
func khValues(r *sdpp.Record) []string {
	var values []string
	for _, f := range r.Evidence {
		if f.Name == "kh" {
			values = append(values, f.Value)
		}
	}
	return values
}

func parseRecords(t *testing.T, payload []byte) []*sdpp.Record {
	t.Helper()
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil {
		t.Fatal(err)
	}
	var records []*sdpp.Record
	for _, line := range lines {
		r, err := sdpp.ParseRecord(line)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	return records
}

// embeddedRecords returns the records embedded in a signed file.
func embeddedRecords(t *testing.T, path string) []*sdpp.Record {
	t.Helper()
	found, err := sdpp.ExtractEmbedded(mustRead(t, path), filepath.Base(path))
	if err != nil || found == nil || found.Payload == nil {
		t.Fatalf("%s: no embedded signature (%v)", path, err)
	}
	return parseRecords(t, found.Payload)
}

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

func TestKeygenRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	code, out, errs := runCLI(t, "", "keygen", "--domain", histDomain, "--selector", "root", "--root", "--out-dir", dir,
		"--insecure-plaintext")
	rootPEM := filepath.Join(dir, "root.pem")
	if code != 0 || !slices.Equal(dirNames(t, dir), []string{"root.pem"}) {
		t.Fatalf("keygen --root: exit %d, %q, files %v", code, errs, dirNames(t, dir))
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if !strings.HasPrefix(out, "Created an ML-DSA-87 root key (post-quantum signature) for the key history of example.org, "+
		"selector root:\n  "+rootPEM+"  private key (NOT encrypted): keep it offline") ||
		!strings.Contains(out, "has no key record to publish") || strings.Contains(out, "TXT") ||
		lines[len(lines)-1] != "  sdpp history-add --history entries.txt --domain example.org --selector root --key "+
			shellQuote(rootPEM)+" --root" {
		t.Errorf("keygen --root:\n%s", out)
	}
	if !strings.Contains(errs, "endorse key changes for example.org") {
		t.Errorf("plaintext warning: %q", errs)
	}
	if k, err := sdpp.LoadPrivateKey(mustRead(t, rootPEM), nil); err != nil || k.Algorithm() != sdpp.AlgorithmMLDSA87 {
		t.Errorf("root key: %v", err)
	}

	var raw json.RawMessage
	code, _ = runJSON(t, &raw, "keygen", "--domain", histDomain, "--selector", "root2", "--root", "--out-dir", dir,
		"--insecure-plaintext", "--alg", "mldsa65", "--json")
	if code != 0 {
		t.Errorf("keygen --root --json: exit %d", code)
	}
	sameJSON(t, "keygen --root --json", raw, `{"algorithm": "mldsa65", "domain": "example.org", "selector": "root2", `+
		`"private_key": `+js(filepath.Join(dir, "root2.pem"))+`, "encrypted": false, "root": true}`)
	if names := dirNames(t, dir); !slices.Equal(names, []string{"root.pem", "root2.pem"}) {
		t.Errorf("keygen --root wrote %v", names)
	}
}

func TestHistoryAddRetireRevoke(t *testing.T) {
	freezeHistoryClock(t)
	dir := t.TempDir()
	root, key1, key2 := newKey(t, sdpp.AlgorithmMLDSA65), newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	rootPEM := writeKey(t, filepath.Join(dir, "root.pem"), root)
	key1PEM := writeKey(t, filepath.Join(dir, "key1.pem"), key1)
	key2PEM := writeKey(t, filepath.Join(dir, "key2.pem"), key2)
	history := filepath.Join(dir, "site", "entries.txt")
	common := []string{"--history", history, "--domain", histDomain}
	endorsed := []string{"--endorser", "root", "--endorser-key", rootPEM}

	code, _, errs := runCLI(t, "", argv("history-add", common, "--selector", "root", "--key", rootPEM, "--root", endorsed)...)
	if code != 2 || !strings.Contains(errs, "the first entry of a key history has no endorser") || fileExists(history) {
		t.Fatalf("first entry with an endorser: exit %d, %q", code, errs)
	}
	code, out, errs := runCLI(t, "", argv("history-add", common, "--selector", "root", "--key", rootPEM, "--root",
		"--time", strconv.FormatInt(histTime-3600, 10))...)
	want := strings.Join([]string{
		history,
		"  Entry        #0  2026-11-21 17:00:00 UTC  add root (root key), first key, trusted on first use",
		"  Entries      1",
		"",
		"Next:",
		"1. Publish entries.txt, unchanged, at " + historyURL,
		"2. Log the new entry in the Sigsum transparency log: sdpp history-log " + shellQuote(history) + " --out log-messages",
		"3. Keep " + rootPEM + " offline: a root key has no key record and never signs files",
	}, "\n") + "\n"
	if code != 0 || errs != "" || out != want {
		t.Fatalf("history-add root: exit %d, %q\n%s\nwant\n%s", code, errs, out, want)
	}

	for _, tc := range []struct {
		options []string
		msg     string
	}{
		{nil, "already has entries"},
		{[]string{"--endorser", "root"}, "--endorser and --endorser-key go together"},
		{argv(endorsed, "--unendorsed"), "--unendorsed cannot be combined with --endorser"},
		{argv(endorsed, "--time", "soon"), "--time takes a Unix time"},
		{argv(endorsed, "--not-after", strconv.FormatInt(maxUnix+1, 10)), "--not-after takes a Unix time"},
	} {
		code, _, errs := runCLI(t, "", argv("history-add", common, "--selector", "key1", "--key", key1PEM, tc.options)...)
		if code != 2 || !strings.Contains(errs, tc.msg) || !strings.Contains(errs, "\nUsage: sdpp history-add ") {
			t.Errorf("%v: exit %d, %q", tc.options, code, errs)
		}
	}
	if n := len(readLines(t, history)); n != 1 {
		t.Fatalf("usage errors changed the history: %d entries", n)
	}

	// Without --time the entry is made now.
	var raw json.RawMessage
	code, errs = runJSON(t, &raw, argv("history-add", common, "--selector", "key1", "--key", key1PEM, endorsed, "--json")...)
	lines := readLines(t, history)
	if code != 0 || errs != "" || len(lines) != 2 {
		t.Fatalf("history-add --json: exit %d, %q, %d entries\n%s", code, errs, len(lines), raw)
	}
	sameJSON(t, "history-add --json", raw, fmt.Sprintf(`{"history": %s, "domain": "example.org", "index": 1, "event": "add", `+
		`"selector": "key1", "algorithm": "mldsa87", "root": false, "time": %d, "not_after": null, "endorser": "root", `+
		`"unendorsed": false, "entry": %s, "entries": 2, "url": %s, "key_record": %s}`, js(history), histTime, js(lines[1]),
		js(historyURL), js(keyLine(t, key1))))

	code, out, errs = runCLI(t, "", argv("history-add", common, "--selector", "key2", "--key", key2PEM, "--unendorsed")...)
	if code != 0 || errs != "warning: entry #2 is an unendorsed change: verifiers and monitors flag it\n" ||
		!strings.Contains(out, "  Entry        #2  2026-11-21 18:00:00 UTC  add key2, UNENDORSED\n") ||
		!strings.HasSuffix(out, "3. Then publish the key record of key2 (and its HTTPS copy for witnesses):\n"+
			"     key2._sdpp.example.org TXT \""+keyLine(t, key2)+"\"\n4. Once live, run: sdpp witness save --domain example.org --selector key2\n") {
		t.Errorf("unendorsed add: exit %d, %q\n%s", code, errs, out)
	}

	if code, _, errs := runCLI(t, "", argv("history-retire", common, "--selector", "key1", endorsed)...); code != 2 ||
		!strings.Contains(errs, "the following arguments are required: --not-after") {
		t.Errorf("retire without --not-after: exit %d, %q", code, errs)
	}
	cutoff := strconv.FormatInt(histTime+86400, 10)
	code, out, errs = runCLI(t, "", argv("history-retire", common, "--selector", "key1", "--not-after", cutoff, endorsed)...)
	if code != 0 || errs != "" ||
		!strings.Contains(out, "  Entry        #3  2026-11-21 18:00:00 UTC  retire key1 from 2026-11-22 18:00:00 UTC, endorsed by root\n") ||
		!strings.HasSuffix(out, "3. Give the key record the same cutoff (and its HTTPS copy, if served):\n"+
			"     key1._sdpp.example.org TXT \""+keyLine(t, key1)+"; na="+cutoff+"\"\n4. Once live, run: sdpp witness save --domain example.org --selector key1\n") {
		t.Errorf("retire: exit %d, %q\n%s", code, errs, out)
	}

	code, out, _ = runCLI(t, "", argv("history-revoke", common, "--selector", "key2", endorsed)...)
	_, next, _ := strings.Cut(out, "Next:\n")
	if code != 0 || !strings.Contains(out, "  Entry        #4  2026-11-21 18:00:00 UTC  revoke key2, endorsed by root\n") ||
		!strings.HasPrefix(next, "1. If not done yet, revoke the key record now (and its HTTPS copy, if served):\n"+
			"     key2._sdpp.example.org TXT \"v=SDPP1; a=mldsa65; ph=\"\n2. Publish entries.txt") {
		t.Errorf("revoke: exit %d\n%s", code, out)
	}
	if code, _, errs := runCLI(t, "", argv("history-revoke", common, "--selector", "key2", endorsed)...); code != 2 ||
		!strings.Contains(errs, "key2 is not an active key") {
		t.Errorf("revoking twice: exit %d, %q", code, errs)
	}

	lines = readLines(t, history)
	report, err := sdpp.VerifyHistory(lines, histDomain)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range report.Findings {
		codes = append(codes, f.Code)
	}
	k1, k2 := report.Key("key1"), report.Key("key2")
	if !report.Valid() || !slices.Equal(codes, []string{"genesis", "unendorsed"}) || k1.NotAfter == nil ||
		*k1.NotAfter != histTime+86400 || k2.Revoked == nil || *k2.Revoked != 4 {
		t.Errorf("history: valid %v, findings %v, key1 %+v, key2 %+v", report.Valid(), codes, k1, k2)
	}

	broken := writeHistory(t, filepath.Join(dir, "broken.txt"), []string{lines[0], lines[2]})
	code, _, errs = runCLI(t, "", "history-add", "--history", broken, "--domain", histDomain, "--selector", "key9", "--key",
		key1PEM, "--unendorsed")
	if code != 2 || !strings.Contains(errs, "the key history is invalid at entry #1 (broken-chain)") ||
		!slices.Equal(readLines(t, broken), []string{lines[0], lines[2]}) {
		t.Errorf("broken history: exit %d, %q", code, errs)
	}
}

func TestHistoryVerify(t *testing.T) {
	dir := t.TempDir()
	h := newKeyHistory(t, newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65))
	path := writeHistory(t, filepath.Join(dir, "history", "entries.txt"), h.lines)
	line1, line2 := keyLine(t, h.key1), keyLine(t, h.key2)
	code, out, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain)
	want := strings.Join([]string{
		path + ": key history of example.org",
		"  Result       Valid: 3 entries",
		"  Entries      #0  2026-11-21 18:00:00 UTC  add root (root key), first key, trusted on first use",
		"               #1  2026-11-21 18:00:00 UTC  add key1, endorsed by root",
		"               #2  2026-11-21 18:00:00 UTC  add key2, endorsed by root",
		"  Keys         root: ML-DSA-65 root key, added #0, first key, active",
		"               key1: ML-DSA-87, added #1, endorsed by root, active",
		"               key2: ML-DSA-65, added #2, endorsed by root, active",
	}, "\n") + "\n"
	if code != 0 || errs != "" || out != want {
		t.Fatalf("history-verify: exit %d, %q\n%s\nwant\n%s", code, errs, out, want)
	}

	z := newZone("secure")
	z.publish(t, histDomain, "key1", line1)
	z.publish(t, histDomain, "key2", line2)
	fakeCheck(t, z, publisher{})
	code, out, _ = runCLI(t, "", "history-verify", path, "--domain", histDomain, "--dns")
	if code != 0 || !strings.HasSuffix(out, "\n  DNS          key1: "+line1+"\n               key2: "+line2+
		"\n               root: no key record\n") {
		t.Errorf("--dns: exit %d\n%s", code, out)
	}
	if code, _, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain, "--selector", "key3"); code != 2 ||
		!strings.Contains(errs, "--selector is used with --dns") {
		t.Errorf("--selector without --dns: exit %d, %q", code, errs)
	}

	z.publish(t, histDomain, "key2", line1)
	z.publish(t, histDomain, "key3", line2)
	code, out, _ = runCLI(t, "", "history-verify", path, "--domain", histDomain, "--dns")
	if code != 1 || !strings.HasSuffix(out, "\n  Warning      DNS publishes a different key for key2 than the history (dns-key-changed)\n") {
		t.Errorf("changed key: exit %d\n%s", code, out)
	}
	var raw json.RawMessage
	code, _ = runJSON(t, &raw, "history-verify", path, "--domain", histDomain, "--dns", "--selector", "key3", "--json")
	var result struct {
		Source   string
		Valid    bool
		Entries  []json.RawMessage
		Keys     []json.RawMessage
		Findings []findingJSON
		DNS      json.RawMessage
		Log      json.RawMessage
	}
	json.Unmarshal(raw, &result)
	if code != 1 || !slices.Equal(orderedKeys(t, raw), []string{"domain", "source", "valid", "entries", "keys", "findings", "dns", "log"}) ||
		result.Source != path || !result.Valid || len(result.Entries) != 3 || len(result.Keys) != 3 || string(result.Log) != "null" {
		t.Fatalf("history-verify --json: exit %d\n%s", code, raw)
	}
	var found []string
	for _, f := range result.Findings {
		index := "-"
		if f.Index != nil {
			index = strconv.Itoa(*f.Index)
		}
		found = append(found, f.Code+" "+index+" "+deref(f.Selector))
	}
	if !slices.Equal(found, []string{"genesis 0 ", "dns-key-changed - key2", "not-in-history - key3"}) {
		t.Errorf("findings: %q", found)
	}
	sameJSON(t, "dns", result.DNS, `{"key1": `+js(line1)+`, "key2": `+js(line1)+`, "key3": `+js(line2)+`, "root": null}`)
	sameJSON(t, "entries[1]", result.Entries[1], fmt.Sprintf(`{"index": 1, "event": "add", "selector": "key1", `+
		`"algorithm": "mldsa87", "time": %d, "not_after": null, "root": false, "endorser": "root", "digest": %s}`, histTime,
		js(must(t)(sdpp.HistoryPointer(h.lines[:2])))))
	fingerprint := sha512.Sum512(sdpp.PublicKey(h.root))
	sameJSON(t, "keys[0]", result.Keys[0], `{"selector": "root", "algorithm": "mldsa65", "fingerprint": `+
		js(base64.StdEncoding.EncodeToString(fingerprint[:]))+`, "root": true, "added": 0, "endorsed_by": null, "anchor": 0, `+
		`"not_after": null, "revoked": null}`)

	if code, out, _ := runCLI(t, "", "history-verify", path, "--domain", histDomain, "--pinned",
		writeHistory(t, filepath.Join(dir, "a.txt"), h.lines[:2])); code != 0 {
		t.Errorf("--pinned prefix: exit %d\n%s", code, out)
	}
	seen := writeHistory(t, filepath.Join(dir, "seen.txt"), append(slices.Clone(h.lines[:2]),
		must(t)(sdpp.HistoryAdd(h.lines[:2], histDomain, "key2", h.key2, histOpts(nil)))))
	code, out, _ = runCLI(t, "", "history-verify", path, "--domain", histDomain, "--pinned", seen)
	if code != 1 || !strings.HasSuffix(out, "\n  Warning      The key history no longer extends the copy in "+seen+
		": entry #2 was rewritten or removed (rewritten, entry #2)\n") {
		t.Errorf("--pinned rewritten: exit %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "", "history-verify", seen, "--domain", histDomain)
	if code != 1 || !strings.Contains(out, "  Result       Valid: 3 entries, 1 unendorsed\n") ||
		!strings.HasSuffix(out, "\n  Warning      Unendorsed add of key2: no active key approved it (unendorsed, entry #2)\n") {
		t.Errorf("unendorsed: exit %d\n%s", code, out)
	}

	broken := writeHistory(t, filepath.Join(dir, "broken.txt"), []string{h.lines[0], h.lines[2]})
	code, out, _ = runCLI(t, "", "history-verify", broken, "--domain", histDomain, "--dns")
	if rows := strings.Split(out, "\n"); code != 1 || len(rows) < 2 ||
		rows[1] != "  Result       INVALID at entry #1 (broken-chain): prev is not the SHA-512 of the previous entry" ||
		!strings.Contains(out, "\n  DNS          not compared: the key history is invalid\n") {
		t.Errorf("broken: exit %d\n%s", code, out)
	}
	if code, out, _ := runCLI(t, "", "history-verify", path, "--domain", "example.com"); code != 1 ||
		!strings.Contains(out, "INVALID at entry #0 (wrong-domain)") {
		t.Errorf("wrong domain: exit %d\n%s", code, out)
	}

	served := mustRead(t, path)
	var fetched []string
	stubHistory(t, func(domain string) ([]byte, error) {
		fetched = append(fetched, domain)
		return served, nil
	})
	code, out, _ = runCLI(t, "", "history-verify", "--domain", histDomain)
	if code != 0 || !strings.HasPrefix(out, historyURL+": key history of example.org\n") || !slices.Equal(fetched, []string{histDomain}) {
		t.Errorf("served history: exit %d, fetched %v\n%s", code, fetched, out)
	}
	stubHistory(t, func(string) ([]byte, error) { return nil, errors.New("Key history unavailable: HTTP 404") })
	if code, out, errs := runCLI(t, "", "history-verify", "--domain", histDomain); code != 2 || out != "" ||
		errs != "sdpp: Key history unavailable: HTTP 404\n" {
		t.Errorf("unavailable: exit %d, %q, %q", code, out, errs)
	}
}

func TestHistoryLog(t *testing.T) {
	dir := t.TempDir()
	h := newKeyHistory(t, newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65))
	path := writeHistory(t, filepath.Join(dir, "history", "entries.txt"), h.lines)
	folder, messages := filepath.Dir(path), filepath.Join(dir, "messages")
	message := func(i int) string { return filepath.Join(messages, strconv.Itoa(i)) }
	stubHistory(t, func(string) ([]byte, error) {
		t.Error("history-log fetched a key history")
		return nil, errOffline
	})

	code, out, errs := runCLI(t, "", "history-log", path, "--out", messages)
	if code != 0 || errs != "" || !slices.Equal(dirNames(t, messages), []string{"0", "1", "2"}) {
		t.Fatalf("history-log: exit %d, %q\n%s", code, errs, out)
	}
	for i, line := range h.lines {
		if sum := sha256.Sum256([]byte(line)); !bytes.Equal(mustRead(t, message(i)), sum[:]) {
			t.Errorf("message %d is not the SHA-256 of entry #%d", i, i)
		}
	}
	head := path + ": 3 entries in the key history of example.org\n" +
		"  Messages     " + messages + ": SHA-256 of each entry, 32 octets per file (3 new)\n" +
		"  Proofs       missing for #0, #1, #2\n\n"
	submit := "sigsum-submit --raw-hash -k SUBMITTER_KEY -P sigsum-generic-2025-1 -O " + shellQuote(folder) + " " +
		shellQuote(message(0)) + " " + shellQuote(message(1)) + " " + shellQuote(message(2))
	check := "\n  sigsum-verify --raw-hash -k " + shellQuote(filepath.Join(folder, "submitter.pub")) + " -P sigsum-generic-2025-1 " +
		shellQuote(filepath.Join(folder, "0.proof")) + " < " + shellQuote(message(0)) + "\n"
	if !strings.HasPrefix(out, head) || !strings.Contains(out, "\n  "+submit+"\n  SUBMITTER_KEY is the Sigsum submitter's private key") ||
		!strings.Contains(out, check) ||
		!strings.HasSuffix(out, "https://example.org/.well-known/sdpp/history/submitter.pub. Nothing was sent to a log.\n") {
		t.Errorf("history-log:\n%s", out)
	}

	writeFile(t, filepath.Join(folder, "0.proof"), []byte("version=2\n"))
	code, out, _ = runCLI(t, "", "history-log", path, "--out", messages, "--policy", "sigsum-test-2025-3", "--submitter-key",
		"submit.key")
	if code != 0 || !strings.Contains(out, "(0 new)") || !strings.Contains(out, "  Proofs       present for #0, missing for #1, #2\n") ||
		!strings.Contains(out, "\n  sigsum-submit --raw-hash -k submit.key -P sigsum-test-2025-3 -O "+shellQuote(folder)+" "+
			shellQuote(message(1))+" "+shellQuote(message(2))+"\n  Add -a TOKEN_KEY") {
		t.Errorf("history-log with a proof: exit %d\n%s", code, out)
	}
	for _, i := range []int{1, 2} {
		writeFile(t, filepath.Join(folder, strconv.Itoa(i)+".proof"), []byte("version=2\n"))
	}
	var raw json.RawMessage
	code, _ = runJSON(t, &raw, "history-log", path, "--out", messages, "--json")
	var result struct {
		Domain        string
		Entries       int
		Messages      []json.RawMessage
		MissingProofs []int `json:"missing_proofs"`
		Submit        *string
		Verify        string
	}
	json.Unmarshal(raw, &result)
	if code != 0 || !slices.Equal(orderedKeys(t, raw), []string{"history", "domain", "entries", "policy", "messages", "missing_proofs",
		"submit", "verify"}) || result.Domain != histDomain || result.Entries != 3 || result.MissingProofs == nil ||
		len(result.MissingProofs) != 0 || result.Submit != nil || len(result.Messages) != 3 {
		t.Fatalf("history-log --json: exit %d\n%s", code, raw)
	}
	sum := sha256.Sum256([]byte(h.lines[2]))
	sameJSON(t, "messages[2]", result.Messages[2], `{"index": 2, "path": `+js(message(2))+`, "sha256": `+
		js(hex.EncodeToString(sum[:]))+`, "proof": `+js(filepath.Join(folder, "2.proof"))+`}`)
	if !strings.HasSuffix(result.Verify, shellQuote(filepath.Join(folder, "2.proof"))+" < "+shellQuote(message(2))) {
		t.Errorf("verify: %q", result.Verify)
	}

	writeFile(t, message(1), make([]byte, 32))
	code, _, errs = runCLI(t, "", "history-log", path, "--out", messages)
	if code != 2 || !strings.Contains(errs, "already exists with other content") || !bytes.Equal(mustRead(t, message(1)), make([]byte, 32)) {
		t.Errorf("other content: exit %d, %q", code, errs)
	}
	none := filepath.Join(dir, "none")
	if code, _, errs := runCLI(t, "", "history-log", writeFile(t, filepath.Join(dir, "empty.txt"), nil), "--out", none); code != 2 ||
		!strings.Contains(errs, "has no entries") {
		t.Errorf("empty history: exit %d, %q", code, errs)
	}
	code, _, errs = runCLI(t, "", "history-log", writeHistory(t, filepath.Join(dir, "broken.txt"), []string{h.lines[0], h.lines[2]}),
		"--out", none)
	if code != 2 || !strings.Contains(errs, "the key history is invalid at entry #1 (broken-chain)") ||
		!strings.Contains(errs, "nothing was prepared") || fileExists(none) {
		t.Errorf("broken history: exit %d, %q", code, errs)
	}
	if code, _, errs := runCLI(t, "", "history-log", path); code != 2 || !strings.Contains(errs, "the following arguments are required: --out") {
		t.Errorf("no --out: exit %d, %q", code, errs)
	}
}

// TestKeyHistoryExample checks the example history of the repository (examples/key-history) against its README.
func TestKeyHistoryExample(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "key-history", "entries.txt")
	code, out, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain)
	want := path + ": key history of example.org\n" + `  Result       Valid: 5 entries
  Entries      #0  2026-01-12 15:00:00 UTC  add root (root key), first key, trusted on first use
               #1  2026-01-12 15:10:00 UTC  add key1, endorsed by root
               #2  2026-09-01 14:00:00 UTC  add key2, endorsed by root
               #3  2026-09-01 14:10:00 UTC  retire key1 from 2026-10-01 00:00:00 UTC, endorsed by root
               #4  2026-11-02 16:00:00 UTC  revoke key1, endorsed by root
  Keys         root: ML-DSA-87 root key, added #0, first key, active
               key1: ML-DSA-87, added #1, endorsed by root, retired from 2026-10-01 00:00:00 UTC, revoked #4
               key2: ML-DSA-87, added #2, endorsed by root, active
`
	if code != 0 || errs != "" || out != want {
		t.Fatalf("history-verify: exit %d, %q\n%s\nwant\n%s", code, errs, out, want)
	}

	messages := filepath.Join(t.TempDir(), "messages")
	if code, out, errs := runCLI(t, "", "history-log", path, "--out", messages); code != 0 || errs != "" {
		t.Fatalf("history-log: exit %d, %q\n%s", code, errs, out)
	}
	for i, sum := range []string{
		"8237e30249b8f216f92f84296faffa629bc96e7a9541a3dc5383a1ea226f1df3",
		"65a86354d5f6d25e59746746bd1bcfb78c78a9faee0444da8b1abb8fb932bced",
		"6e2c452cf85e073abb8d5d8098722716872ff8e4de45259f2b499b04b1a543ef",
		"46fc8227997a052f84db8b2b0207fd2921261536ff42e8e05ee30a64cabd0768",
		"6e6635412e3a2efdc4db2b35119306c08901efdc00c0f2c2c2567d2f5491dc1a",
	} {
		if got := hex.EncodeToString(mustRead(t, filepath.Join(messages, strconv.Itoa(i)))); got != sum {
			t.Errorf("message %d: %s, want %s", i, got, sum)
		}
	}

	// check-domain with the key records of the README.
	key2 := "v=SDPP1; a=mldsa87; ph=pe7EzYfeO1lHALK0qsI/MNxRiAkkRgrp0cRXz+nswG2rWfaG/aV+4ODQk1y0vgz0uQl2jiyXpQXxYu/0Pgd65w=="
	z := newZone("secure")
	z.publish(t, histDomain, "key2", key2)
	z.publish(t, histDomain, "key1", "v=SDPP1; a=mldsa87; ph=")
	fakeCheck(t, z, publisher{})
	served := mustRead(t, path)
	stubHistory(t, func(string) ([]byte, error) { return served, nil })
	key1 := "key1 added 2026-01-12, endorsed by root; retired from 2026-10-01; revoked 2026-11-02; 5 entries"
	for _, tc := range []struct {
		selector, record string
		code             int
		rows             string
	}{
		{"key2", key2, 0, rows("Key history", "key2 added 2026-09-01, endorsed by root; 5 entries")},
		{"key1", "v=SDPP1; a=mldsa87; ph=", 1, rows("Key history", key1)},
		{"key1", key2, 0, rows("Key history", key1, "", "WARNING: key1 is revoked in the history but still published")},
	} {
		z.publish(t, histDomain, tc.selector, tc.record)
		if code, out, _ := runCLI(t, "", "check-domain", histDomain, tc.selector); code != tc.code ||
			!strings.HasSuffix(out, "\n"+tc.rows+offlineLog+offlineAge+verdictEnd) {
			t.Errorf("check-domain %s with %q: exit %d\n%s\nwant the rows\n%s", tc.selector, tc.record, code, out, tc.rows)
		}
	}
}

func TestSignWithHistory(t *testing.T) {
	freezeHistoryClock(t)
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, histDomain, "key1")
	s.publish(t, fakeDNS(t, "secure"))
	h := newKeyHistory(t, s.key, newKey(t, sdpp.AlgorithmMLDSA65))
	path := writeHistory(t, filepath.Join(dir, "history", "entries.txt"), h.lines)
	pointer := must(t)(sdpp.HistoryPointer(h.lines))
	verified := func(path string) {
		t.Helper()
		if code, out, _ := runCLI(t, "", "verify", path); code != 0 || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") {
			t.Errorf("verify %s: exit %d\n%s", path, code, out)
		}
	}

	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	code, out, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp", "--history", path)...)
	if code != 0 || errs != "" || !strings.Contains(out, "\n  Signed by    example.org (selector \"key1\")\n"+
		"  Key history  points to entry #2 of "+path+" (kh)\n  Timestamp    ") {
		t.Fatalf("sign --history: exit %d, %q\n%s", code, errs, out)
	}
	if got := khValues(parseRecords(t, mustRead(t, notes+".sdpp"))[0]); !slices.Equal(got, []string{pointer}) {
		t.Errorf("kh %v, want %s", got, pointer)
	}
	verified(notes)

	photo := writeFile(t, filepath.Join(dir, "photo.png"), fixture(t, "sample.png"))
	if code, _, errs := runCLI(t, "", argv("sign", photo, s.opts(), "--embed", "--no-timestamp", "--history", path)...); code != 0 {
		t.Fatalf("sign --embed --history: exit %d, %q", code, errs)
	}
	signed := filepath.Join(dir, "photo-signed.png")
	if got := khValues(embeddedRecords(t, signed)[0]); !slices.Equal(got, []string{pointer}) {
		t.Errorf("embedded kh %v, want %s", got, pointer)
	}
	verified(signed)

	rootPEM := writeKey(t, filepath.Join(dir, "root.pem"), h.root)
	code, _, errs = runCLI(t, "", "sign", notes, "--key", rootPEM, "--domain", histDomain, "--selector", "root", "--no-timestamp",
		"--history", path)
	if code != 2 || !strings.Contains(errs, "root is a root key in the key history") {
		t.Errorf("root key: exit %d, %q", code, errs)
	}
	bad := writeHistory(t, filepath.Join(dir, "bad.txt"), []string{h.lines[0], h.lines[2]})
	code, _, errs = runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp", "--history", bad)...)
	if code != 2 || !strings.Contains(errs, "is invalid at entry #1 (broken-chain)") {
		t.Errorf("invalid history: exit %d, %q", code, errs)
	}
	if code, _, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp", "--history", filepath.Join(dir, "none.txt"))...); code != 2 ||
		!strings.HasPrefix(errs, "sdpp: "+filepath.Join(dir, "none.txt")+": ") {
		t.Errorf("missing history: exit %d, %q", code, errs)
	}

	revoked := append(slices.Clone(h.lines), must(t)(sdpp.HistoryRevoke(h.lines, histDomain, "key1", histOpts(h.root))))
	retired := append(slices.Clone(h.lines), must(t)(sdpp.HistoryRetire(h.lines, histDomain, "key1", histTime-1, histOpts(h.root))))
	for i, tc := range []struct {
		lines    []string
		selector string
		warning  string
	}{
		{h.lines[:1], "key1", "key1 is not in the key history"},
		{h.lines, "key2", "records a different key for key2 than the one signing"},
		{revoked, "key1", "key1 is revoked in the key history"},
		{retired, "key1", "retires key1 from 2026-11-21 17:59:59 UTC"},
	} {
		target := writeHistory(t, filepath.Join(dir, fmt.Sprintf("warn-%d.txt", i)), tc.lines)
		var res signJSON
		code, errs := runJSON(t, &res, "sign", notes, "--key", s.path, "--domain", histDomain, "--selector", tc.selector,
			"--no-timestamp", "--history", target, "--json")
		records := parseRecords(t, mustRead(t, notes+".sdpp"))
		message := strings.TrimSuffix(strings.TrimPrefix(errs, "warning: "), "\n")
		if code != 0 || !strings.Contains(errs, tc.warning) || strings.Count(errs, "\n") != 1 || !slices.Equal(res.Warnings, []string{message}) ||
			!slices.Equal(khValues(records[len(records)-1]), []string{must(t)(sdpp.HistoryPointer(tc.lines))}) {
			t.Errorf("%s: exit %d, %q, warnings %q", tc.warning, code, errs, res.Warnings)
		}
	}

	site := filepath.Join(dir, "site")
	writeFile(t, filepath.Join(site, "a.txt"), []byte("a\n"))
	writeFile(t, filepath.Join(site, "b.png"), fixture(t, "sample.png"))
	writeFile(t, filepath.Join(site, "c.json"), []byte("{\"title\": \"c\"}\n"))
	code, out, errs = runCLI(t, "", argv("sign-folder", site, s.opts(), "--no-timestamp", "--embed", "--history", path)...)
	if code != 0 || errs != "" || out != filepath.Join(site, "a.txt.sdpp")+"\n"+filepath.Join(site, "b.png")+"\n"+filepath.Join(site, "c.json")+"\n" {
		t.Fatalf("sign-folder --history: exit %d, %q\n%s", code, errs, out)
	}
	if got := khValues(parseRecords(t, mustRead(t, filepath.Join(site, "a.txt.sdpp")))[0]); !slices.Equal(got, []string{pointer}) {
		t.Errorf("sign-folder detached kh %v", got)
	}
	for _, name := range []string{"b.png", "c.json"} {
		if got := khValues(embeddedRecords(t, filepath.Join(site, name))[0]); !slices.Equal(got, []string{pointer}) {
			t.Errorf("sign-folder %s embedded kh %v", name, got)
		}
	}
	code, _, errs = runCLI(t, "", "sign-folder", site, "--key", rootPEM, "--domain", histDomain, "--selector", "root",
		"--no-timestamp", "--history", path)
	if code != 2 || !strings.Contains(errs, "root keys must not sign content") {
		t.Errorf("sign-folder with the root key: exit %d, %q", code, errs)
	}
}

func TestVerifyHistory(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, histDomain, "key1")
	s.publish(t, fakeDNS(t, "secure"))
	h := newKeyHistory(t, s.key, newKey(t, sdpp.AlgorithmMLDSA65))
	revoked := append(slices.Clone(h.lines), must(t)(sdpp.HistoryRevoke(h.lines, histDomain, "key1", histOpts(h.root))))
	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	if code, _, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--no-timestamp", "--history",
		writeHistory(t, filepath.Join(dir, "entries.txt"), h.lines))...); code != 0 {
		t.Fatalf("sign: exit %d, %q", code, errs)
	}

	// Off by default: nothing is fetched and the output is unchanged.
	stubHistory(t, func(string) ([]byte, error) {
		t.Error("verify fetched a key history without --history")
		return nil, errOffline
	})
	code, plain, _ := runCLI(t, "", "verify", notes)
	if code != 0 || strings.Contains(plain, "Key history") {
		t.Errorf("verify: exit %d\n%s", code, plain)
	}
	var raw json.RawMessage
	runJSON(t, &raw, "verify", notes, "--json")
	var off struct{ Records []json.RawMessage }
	json.Unmarshal(raw, &off)
	if !slices.Equal(orderedKeys(t, raw), []string{"file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified"}) ||
		slices.Contains(orderedKeys(t, off.Records[0]), "history") {
		t.Errorf("verify --json without --history:\n%s", raw)
	}
	if code, out, _ := runCLI(t, "", "verify", writeFile(t, filepath.Join(dir, "plain.txt"), []byte("plain\n")), "--history"); code != 1 ||
		strings.Contains(out, "Key history") {
		t.Errorf("unsigned file: exit %d\n%s", code, out)
	}

	served := revoked
	var fetched []string
	stubHistory(t, func(domain string) ([]byte, error) {
		fetched = append(fetched, domain)
		return []byte(historyText(served)), nil
	})
	code, out, errs := runCLI(t, "", "verify", notes, "--history")
	want := plain + "  Key history  key1 added 2026-11-21, endorsed by root; revoked 2026-11-21; 4 entries\n" +
		"               The record claims to have been signed when the history had 3 entries\n" +
		"  Public log   not checked: submitter.pub is unavailable: network disabled in tests\n" +
		"\nKey history is informational: it never changes the results above.\n"
	if code != 0 || errs != "" || out != want || !slices.Equal(fetched, []string{histDomain}) {
		t.Errorf("verify --history: exit %d, %q, fetched %v\n%s\nwant\n%s", code, errs, fetched, out, want)
	}

	type verifyDoc struct {
		Records []struct {
			Status  string
			History json.RawMessage
		}
		Histories map[string]json.RawMessage
	}
	var doc verifyDoc
	code, _ = runJSON(t, &raw, "verify", notes, "--history", "--json")
	json.Unmarshal(raw, &doc)
	if code != 0 || !slices.Equal(orderedKeys(t, raw), []string{"file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified",
		"histories"}) || len(doc.Records) != 1 {
		t.Fatalf("verify --history --json: exit %d\n%s", code, raw)
	}
	sameJSON(t, "history", doc.Records[0].History, `{"summary": "Key history: key1 added 2026-11-21, endorsed by root; revoked `+
		`2026-11-21; 4 entries", "findings": [{"index": 2, "level": "note", "code": "pointer-found", "text": "The record claims to `+
		`have been signed when the history had 3 entries", "selector": null}]}`)
	sameJSON(t, "histories", raw[bytes.Index(raw, []byte(`"histories": `))+len(`"histories": `):len(bytes.TrimRight(raw, "\n"))-1],
		`{"example.org": {"url": "`+historyURL+`", "status": "valid", "entries": 4, "error": null, "reason": null, "log": `+
			offlineLogJSON+`}}`)

	after := writeFile(t, filepath.Join(dir, "after.txt"), []byte("after\n"))
	if code, _, _ := runCLI(t, "", argv("sign", after, s.opts(), "--no-timestamp", "--history",
		writeHistory(t, filepath.Join(dir, "revoked.txt"), revoked))...); code != 0 {
		t.Fatalf("sign after: exit %d", code)
	}
	code, out, _ = runCLI(t, "", "verify", after, "--history")
	if code != 0 || !strings.Contains(out, "  Result       Verified (DNSSEC)\n") ||
		!strings.Contains(out, "\n               WARNING: key1 was revoked at or before entry #3\n") {
		t.Errorf("revoked before signing: exit %d\n%s", code, out)
	}

	served = []string{h.lines[0], h.lines[2]}
	doc = verifyDoc{}
	code, _ = runJSON(t, &raw, "verify", notes, "--history", "--json")
	json.Unmarshal(raw, &doc)
	if code != 0 || doc.Records[0].Status != "Verified (DNSSEC)" {
		t.Errorf("invalid history changed the result: exit %d\n%s", code, raw)
	}
	sameJSON(t, "invalid history", doc.Records[0].History, `{"summary": "Key history: INVALID at entry #1 (broken-chain)", "findings": []}`)
	var status struct{ Error, Log json.RawMessage }
	json.Unmarshal(doc.Histories[histDomain], &status)
	sameJSON(t, "invalid history error", status.Error, `{"index": 1, "code": "broken-chain", "text": "prev is not the SHA-512 of the previous entry"}`)
	if string(status.Log) != "null" {
		t.Errorf("the log of an invalid history was checked: %s", status.Log)
	}

	stubHistory(t, func(string) ([]byte, error) { return nil, errors.New("Key history unavailable: HTTP 404") })
	code, out, _ = runCLI(t, "", "verify", notes, "--history")
	if code != 0 || !strings.Contains(out, "\n  Key history  unavailable (Key history unavailable: HTTP 404)\n") {
		t.Errorf("unavailable: exit %d\n%s", code, out)
	}
	doc = verifyDoc{}
	code, _ = runJSON(t, &raw, "verify", notes, "--history", "--json")
	json.Unmarshal(raw, &doc)
	if code != 0 || string(doc.Records[0].History) != "null" {
		t.Errorf("unavailable history: exit %d\n%s", code, raw)
	}
	sameJSON(t, "unavailable", doc.Histories[histDomain], `{"url": "`+historyURL+`", "status": "unavailable", "entries": null, `+
		`"error": null, "reason": "Key history unavailable: HTTP 404", "log": null}`)
}

func TestCheckDomainHistory(t *testing.T) {
	key1, key2 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	h := newKeyHistory(t, key1, key2)
	line1, line2 := keyLine(t, key1), keyLine(t, key2)
	z := newZone("secure")
	z.publish(t, histDomain, "key1", line1)
	fakeCheck(t, z, publisher{})
	served := h.lines
	var fetched []string
	stubHistory(t, func(domain string) ([]byte, error) {
		fetched = append(fetched, domain)
		if served == nil {
			return nil, errors.New("Key history unavailable: HTTP 404")
		}
		return []byte(historyText(served)), nil
	})
	split := func(out string) (string, string) {
		t.Helper()
		i := strings.Index(out, "  Key history  ")
		if i < 0 {
			t.Fatalf("no key history rows:\n%s", out)
		}
		return out[:i], out[i:]
	}
	// check runs check-domain with and without the history and returns the key history rows; the
	// history never changes the rest of the output or the exit code.
	check := func(selector string) string {
		t.Helper()
		saved := served
		served = nil
		code0, out0, _ := runCLI(t, "", "check-domain", histDomain, selector)
		served = saved
		code, out, _ := runCLI(t, "", "check-domain", histDomain, selector)
		base, _ := split(out0)
		head, tail := split(out)
		if code != code0 || head != base {
			t.Errorf("the key history changed check-domain %s: exit %d, not %d\n%s\nwithout it:\n%s", selector, code, code0, out, out0)
		}
		return tail
	}

	if got, want := check("key1"), rows("Key history", "key1 added 2026-11-21, endorsed by root; 3 entries")+offlineLog+offlineAge+
		verdictEnd; got != want {
		t.Errorf("matching key:\n%s\nwant\n%s", got, want)
	}
	if !slices.Equal(fetched, []string{histDomain, histDomain}) {
		t.Errorf("fetched %v", fetched)
	}
	served = nil
	if _, out, _ := runCLI(t, "", "check-domain", histDomain, "key1"); !strings.HasSuffix(out,
		rows("Key history", "unavailable (Key history unavailable: HTTP 404)")+offlineAge+verdictEnd) {
		t.Errorf("unavailable:\n%s", out)
	}
	served = h.lines

	z.publish(t, histDomain, "key1", line2)
	changed := rows("Key history", "key1 added 2026-11-21, endorsed by root; 3 entries",
		"", "WARNING: DNS publishes a different key for key1 than the history") + offlineLog + offlineAge + verdictEnd
	if got := check("key1"); got != changed {
		t.Errorf("changed key:\n%s\nwant\n%s", got, changed)
	}
	z.publish(t, histDomain, "key3", line2)
	if got, want := check("key3"), rows("Key history", "WARNING, key3 is not in the key history of example.org",
		"", "WARNING: DNS publishes a key for key3, which the history lacks")+offlineLog+offlineAge+verdictEnd; got != want {
		t.Errorf("key not in the history:\n%s\nwant\n%s", got, want)
	}
	if got, want := check("key2"), rows("Key history", "key2 added 2026-11-21, endorsed by root; 3 entries",
		"", "WARNING: key2 is active in the history but has no key record")+offlineLog+offlineAge+verdictEnd; got != want {
		t.Errorf("no key record:\n%s\nwant\n%s", got, want)
	}

	// The comparison is skipped when the lookup failed, was indeterminate or found several key records.
	unchanged := rows("Key history", "key1 added 2026-11-21, endorsed by root; 3 entries") + offlineLog + offlineAge + verdictEnd
	z.state = "indeterminate"
	if got := check("key1"); got != unchanged {
		t.Errorf("indeterminate:\n%s", got)
	}
	z.state = "secure"
	checkLookup = func(string, string, string) (sdpp.Answer, error) {
		return sdpp.Answer{TXT: []string{line2, line1}, State: "secure"}, nil
	}
	if got := check("key1"); got != unchanged {
		t.Errorf("several key records:\n%s", got)
	}
	checkLookup = func(string, string, string) (sdpp.Answer, error) { return sdpp.Answer{}, errOffline }
	if got := check("key1"); got != unchanged {
		t.Errorf("lookup failure:\n%s", got)
	}
	checkLookup = z.lookupKey

	broken := []string{h.lines[0], h.lines[2]}
	served = broken
	if got, want := check("key1"), rows("Key history", "INVALID at entry #1 (broken-chain)")+offlineAge+verdictEnd; got != want {
		t.Errorf("invalid history:\n%s\nwant\n%s", got, want)
	}

	// --json: the "history" key, then the "registration" key.
	historyJSON := func() json.RawMessage {
		t.Helper()
		var raw json.RawMessage
		runJSON(t, &raw, "check-domain", histDomain, "key1", "--json")
		if keys := orderedKeys(t, raw); !slices.Equal(keys[len(keys)-2:], []string{"history", "registration"}) {
			t.Errorf("check-domain --json keys %v", keys)
		}
		var top map[string]json.RawMessage
		json.Unmarshal(raw, &top)
		return top["history"]
	}
	served = h.lines
	sameJSON(t, "valid", historyJSON(), `{"url": "`+historyURL+`", "status": "valid", "entries": 3, "summary": "Key history: key1 `+
		`added 2026-11-21, endorsed by root; 3 entries", "findings": [{"index": null, "level": "warning", "code": "dns-key-changed", `+
		`"text": "DNS publishes a different key for key1 than the history", "selector": "key1"}], "error": null, "reason": null, `+
		`"log": `+offlineLogJSON+`}`)
	served = broken
	report, err := sdpp.VerifyHistory(broken, histDomain)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, "invalid", historyJSON(), fmt.Sprintf(`{"url": "`+historyURL+`", "status": "invalid", "entries": %d, "summary": `+
		`"Key history: INVALID at entry #1 (broken-chain)", "findings": [], "error": {"index": 1, "code": "broken-chain", "text": `+
		`"prev is not the SHA-512 of the previous entry"}, "reason": null, "log": null}`, len(report.Entries)))
	served = nil
	sameJSON(t, "unavailable", historyJSON(), `{"url": "`+historyURL+`", "status": "unavailable", "entries": null, "summary": null, `+
		`"findings": [], "error": null, "reason": "Key history unavailable: HTTP 404", "log": null}`)
}

func TestHistoryUsageErrors(t *testing.T) {
	dir := t.TempDir()
	h := filepath.Join(dir, "entries.txt")
	k := filepath.Join(dir, "k.pem")
	add := []string{"history-add", "--history", h, "--domain", "example.org", "--selector", "k1"}
	cases := []struct {
		args []string
		msg  string
	}{
		{argv(add), "the following arguments are required: --key"},
		{argv("history-retire", "--history", h, "--domain", "example.org", "--selector", "k1"),
			"the following arguments are required: --not-after"},
		{argv(add, "--key", k, "--endorser", "root"), "--endorser and --endorser-key go together"},
		{argv(add, "--key", k, "--endorser", "bad!", "--endorser-key", k, "--unendorsed"), "--unendorsed cannot be combined with --endorser"},
		{argv(add, "--key", k, "--time", "-1"), "--time takes a Unix time in seconds, from 0 to 253402300799"},
		{argv(add, "--key", k, "--not-after", "1e9"), "--not-after takes a Unix time in seconds, from 0 to 253402300799"},
		{argv("history-revoke", "--history", h, "--domain", "example.org", "--selector", "k1", "--not-after", "5"),
			"unrecognized arguments: --not-after"},
		{argv("history-verify", "--domain", "example.org", "--selector", "k3"), "--selector is used with --dns"},
		{argv("history-verify", "--domain", "example.org", "--dns", "--resolver", "opendns"),
			"argument --resolver: invalid choice: 'opendns' (choose from 'cloudflare', 'google', 'quad9', 'dnssb')"},
		{argv("history-verify", h), "the following arguments are required: --domain"},
		{argv("history-log", h), "the following arguments are required: --out"},
		{argv("history-log", h, "--out", dir, "--policy", ""), "--policy needs a Sigsum policy name"},
	}
	for _, tc := range cases {
		code, out, errs := runCLI(t, "", tc.args...)
		head := "sdpp: " + tc.msg + "\nUsage: sdpp " + tc.args[0] + " "
		tail := "\nRun \"sdpp help " + tc.args[0] + "\" for details.\n"
		if code != 2 || out != "" || !strings.HasPrefix(errs, head) || !strings.HasSuffix(errs, tail) {
			t.Errorf("%v: exit %d, stdout %q, stderr:\n%s", tc.args, code, out, errs)
		}
	}
	// As in the Python CLI, DOMAIN and --selector are checked first, then the endorser options, then the endorser's
	// name, then --time.
	for _, args := range [][]string{
		argv("history-add", "--history", h, "--domain", "example.org", "--selector", "bad!", "--key", k, "--endorser", "root"),
		argv("history-revoke", "--history", h, "--domain", "bad..org", "--selector", "k1", "--unendorsed", "--endorser", "root"),
		argv(add, "--key", k, "--endorser", "bad!", "--endorser-key", k, "--time", "soon"),
	} {
		if code, out, errs := runCLI(t, "", args...); code != 2 || out != "" || errs != "sdpp: Invalid domain or selector\n" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("usage errors wrote files: %v", entries)
	}
}
