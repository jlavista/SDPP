package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
	"golang.org/x/crypto/ssh"
	"sigsum.org/sigsum-go/pkg/requests"
)

func publishFixture(t *testing.T, n int) ([]string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SIGSUM_TOKEN_DOMAIN", "")
	t.Setenv("SIGSUM_TOKEN_KEY_FILE", "")
	t.Setenv("IA_ACCESS_KEY", "test-access")
	t.Setenv("IA_SECRET_KEY", "test-secret")
	lines := readLines(t, filepath.Join("..", "..", "examples", "key-history", "entries.txt"))[:n]
	path := writeHistory(t, filepath.Join(t.TempDir(), "entries.txt"), lines)
	stubHistory(t, func(d string) ([]byte, error) {
		if d != histDomain {
			t.Fatalf("unexpected domain %q", d)
		}
		return []byte(historyText(lines)), nil
	})
	serveLog(t, nil)
	old := publishClient.Transport
	t.Cleanup(func() { publishClient.Transport = old })
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected publication request: %s %s", r.Method, r.URL)
		return nil, errOffline
	})
	return lines, path
}

func publishResponse(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

const keyFolder = "/.well-known/sdpp/"

// Serve the original signing keys; tests apply retirements and revocations separately.
func publishKeys(t *testing.T, lines []string) publisher {
	t.Helper()
	site := publisher{}
	for _, line := range lines {
		e, err := sdpp.ParseHistoryEntry(line)
		if err != nil {
			t.Fatal(err)
		}
		if e.Event == sdpp.HistoryEventAdd && !e.Root {
			site[keyFolder+e.Selector+".txt"] = must(t)(sdpp.HTTPSKeyFile(e.PublicKey))
			site[keyFolder+e.Selector+".pub"] = must(t)(sdpp.PublicKeyFile(e.PublicKey))
		}
	}
	fakeCheck(t, newZone("secure"), site)
	return site
}

func TestHistoryPublishConsentAndHistory(t *testing.T) {
	lines, path := publishFixture(t, 2)
	site := publishKeys(t, lines)
	delete(site, keyFolder+"key1.pub")
	var result publishResult
	if code, errs := runJSON(t, &result, "history-publish", "--domain", "Example.ORG.", "--archive-link", "--json"); code != 0 ||
		errs != "" || result.URL != historyURL || result.Archive.Status != "manual" || result.Archive.SnapshotURL != "" ||
		result.Archive.SaveURL != wayback+"/save/"+historyURL || result.Archive.SnapshotsURL != wayback+"/web/*/"+historyURL {
		t.Fatalf("manual: %d %s %+v", code, errs, result.Archive)
	}
	if len(result.KeyArchives) != 2 || result.KeyArchives[0].SaveURL != wayback+"/save/https://example.org"+keyFolder+"key1.txt" ||
		result.KeyArchives[1].Status != "not_served" || result.KeyArchives[1].SaveURL != "" || result.KeyArchives[1].Error != "" {
		t.Fatalf("manual key links: %+v", result.KeyArchives)
	}
	bad := writeHistory(t, filepath.Join(t.TempDir(), "entries.txt"), lines[:1])
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "choose"},
		{[]string{"--archive"}, "--confirm"},
		{[]string{"--sigsum", path}, "--confirm"},
		{[]string{"--archive", "--archive-link", "--confirm"}, "either"},
		{[]string{"--sigsum", "--confirm"}, "local entries.txt"},
		{[]string{bad, "--archive", "--sigsum", "--confirm"}, "differs"},
		{[]string{"--archive", "--confirm", "--domain", "https://example.org/"}, "public domain"},
	} {
		code, _, errs := runCLI(t, "", append([]string{"history-publish", "--domain", histDomain}, tc.args...)...)
		if code != 2 || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, errs)
		}
	}
	stubHistory(t, func(string) ([]byte, error) { return []byte(historyText([]string{lines[1]})), nil })
	if code, _, errs := runCLI(t, "", "history-publish", "--domain", histDomain, "--archive", "--confirm"); code != 2 ||
		!strings.Contains(errs, "invalid") {
		t.Errorf("invalid live history: %d %s", code, errs)
	}
	t.Setenv("IA_SECRET_KEY", "")
	if code, _, errs := runCLI(t, "", "history-publish", "--domain", histDomain, "--archive", "--confirm"); code != 2 ||
		!strings.Contains(errs, "IA_SECRET_KEY") || strings.Contains(errs, "test-access") {
		t.Errorf("credentials: %d %s", code, errs)
	}
}

const captureTime = "20261201123456"

func captureStatus(job, target, timestamp string) string {
	return fmt.Sprintf(`{"job_id":%q,"status":"success","timestamp":%q,"original_url":%q}`, job, timestamp, target)
}

func TestHistoryPublishArchive(t *testing.T) {
	lines, path := publishFixture(t, 4)
	site := publishKeys(t, lines)
	site[keyFolder+"key1.txt"] = strings.TrimSuffix(site[keyFolder+"key1.txt"], "\n") + "; na=1790812800\r\n"
	site[keyFolder+"key2.pub"] = strings.TrimSuffix(site[keyFolder+"key2.pub"], "\n")
	site[keyFolder+"history/entries.txt"] = historyText(lines)
	want := []string{"history/entries.txt", "key1.txt", "key1.pub", "key2.txt", "key2.pub"}
	var step int
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		i := step / 4
		if i >= len(want) {
			t.Fatal("unexpected extra capture")
		}
		target := "https://" + histDomain + keyFolder + want[i]
		job, timestamp := fmt.Sprintf("job-%d", i), fmt.Sprintf("2026120112345%d", i)
		step++
		auth := r.Header.Get("Authorization")
		if r.URL.Host != "web.archive.org" || r.URL.Scheme != "https" ||
			(step%4 != 0 && (auth != "LOW test-access:test-secret" || r.Header.Get("Accept") != "application/json")) {
			t.Fatalf("wrong archive destination or authorization at step %d", step)
		}
		switch step % 4 {
		case 1:
			if r.Method != "POST" || r.URL.Path != "/save" || r.ParseForm() != nil || r.PostForm.Get("url") != target ||
				r.PostForm.Get("force_get") != "1" || len(r.PostForm) != 2 {
				t.Fatalf("expected capture of %s, got %s %s %v", target, r.Method, r.URL, r.PostForm)
			}
			return publishResponse(202, fmt.Sprintf(`{"job_id":%q,"url":%q}`, job, target))
		case 2, 3:
			if r.Method != "GET" || r.URL.Path != "/save/status/"+job {
				t.Fatalf("unexpected poll: %s %s", r.Method, r.URL)
			}
			if step%4 == 2 {
				return publishResponse(200, fmt.Sprintf(`{"job_id":%q,"status":"pending"}`, job))
			}
			return publishResponse(200, captureStatus(job, target, timestamp))
		default:
			if auth != "" || r.Method != "GET" || r.URL.String() != wayback+"/web/"+timestamp+"id_/"+target {
				t.Fatalf("unexpected replay: %s %s", r.Method, r.URL)
			}
			return publishResponse(200, site[keyFolder+want[i]])
		}
	})
	code, out, errs := runCLI(t, "", "history-publish", path, "--domain", histDomain, "--archive", "--confirm")
	if code != 0 || step != 4*len(want) || errs != "" {
		t.Errorf("capture: %d %s %s", code, out, errs)
	}
	for i, name := range want {
		snapshot := fmt.Sprintf("%s/web/2026120112345%d/https://%s%s%s", wayback, i, histDomain, keyFolder, name)
		if !strings.Contains(out, snapshot) {
			t.Errorf("missing verified snapshot %s in %s", snapshot, out)
		}
	}
}

func TestArchiveUnconfirmed(t *testing.T) {
	lines, _ := publishFixture(t, 1)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"rejected", 403, "LOW test-access:test-secret"},
		{"bad JSON", 200, "not JSON"},
		{"bad job ID", 200, `{"job_id":"../other"}`},
		{"wrong job", 200, `{"job_id":"job-2","status":"pending"}`},
		{"capture error", 200, `{"status":"error","message":"test-secret"}`},
		{"wrong URL", 200, captureStatus("job-1", "https://other.example.org/", captureTime)},
		{"bad timestamp", 200, captureStatus("job-1", historyURL, "20265599000000")},
		{"stale bytes", 200, captureStatus("job-1", historyURL, captureTime)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/save":
					return publishResponse(200, `{"job_id":"job-1"}`)
				case "/save/status/job-1":
					return publishResponse(tc.status, tc.body)
				default:
					if tc.name != "stale bytes" {
						t.Fatalf("unexpected request %s", r.URL)
					}
					return publishResponse(200, historyText(lines)+"extra")
				}
			})
			var result publishResult
			code, errs := runJSON(t, &result, "history-publish", "--domain", histDomain, "--archive", "--confirm", "--json")
			a := result.Archive
			if code != 2 || errs != "" || a.Status != "unconfirmed" || a.Error == "" || a.SnapshotURL != "" ||
				strings.Contains(a.Error, "test-secret") || a.JobID != "job-1" {
				t.Errorf("archive: %d %s %+v", code, errs, a)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	publishClient.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return publishResponse(200, `{"status":"pending","job_id":"job-1"}`)
	})
	if a := archiveFile(ctx, &fileFinding{URL: historyURL, OK: true}, "LOW test:test"); a.Error == "" || a.SnapshotURL != "" {
		t.Fatalf("pending capture claimed success: %+v", a)
	}
}

func submitterFile(t *testing.T, name string) []byte {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(sigsumKey(t, name), "test submitter")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// Use the actual Sigsum client against a one-leaf test log and its witness.
func serveSubmission(t *testing.T, line string, token bool) *int {
	t.Helper()
	log := newTestLog(t, "log-a")
	witness := sigsumKey(t, "witness-a").Public().(ed25519.PublicKey)
	useTestPolicies(t)
	sigsumPolicies[sigsumPolicy] = fmt.Appendf(nil, "log %x https://log.example.org\nwitness w %x\nquorum w\n",
		log.key.Public().(ed25519.PublicKey), witness)
	calls := 0
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls > 3 || r.URL.Host != "log.example.org" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected request: %s", r.URL)
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /add-leaf":
			if got := r.Header.Get("Sigsum-Token"); token != strings.HasPrefix(got, histDomain+" ") {
				t.Fatalf("unexpected token header (wanted: %t)", token)
			}
			var req requests.Leaf
			if err := req.FromASCII(r.Body); err != nil {
				t.Fatal(err)
			}
			leaf, err := req.Verify()
			if err != nil || req.Message != sha256.Sum256([]byte(line)) {
				t.Fatalf("wrong message or invalid submitter signature: %v", err)
			}
			hash := leaf.ToHash()
			if len(log.hashes) == 0 {
				log.hashes = append(log.hashes, hash[:])
				log.leaves = append(log.leaves, [3][]byte{leaf.Checksum[:], leaf.Signature[:], leaf.KeyHash[:]})
				return publishResponse(202, "")
			}
			if !bytes.Equal(log.hashes[0], hash[:]) {
				t.Fatal("submission changed while waiting for proof")
			}
			return publishResponse(200, "")
		case "GET /get-tree-head":
			_, head, _ := strings.Cut(log.proof(0, 1, []cosigner{{"witness-a", histTime}}), "\n\n")
			return publishResponse(200, head)
		}
		t.Fatalf("unexpected Sigsum endpoint %s", r.URL)
		return nil, errOffline
	})
	return &calls
}

func TestPublishSigsumNewExistingAndRecovered(t *testing.T) {
	lines, path := publishFixture(t, 1)
	dir := filepath.Dir(path)
	t.Setenv("SIGSUM_TOKEN_DOMAIN", histDomain)
	t.Setenv("SIGSUM_TOKEN_KEY_FILE", writeFile(t, filepath.Join(t.TempDir(), "token"), submitterFile(t, "other-submitter")))
	calls := serveSubmission(t, lines[0], true)
	args := []string{"history-publish", path, "--domain", histDomain, "--sigsum", "--confirm", "--json"}
	var first publishResult
	if code, errs := runJSON(t, &first, args...); code != 0 || errs != "" || *calls != 3 || first.Sigsum.Added != 1 ||
		first.Sigsum.CreatedKey == "" || !slices.Equal(first.Sigsum.Files, []string{"submitter.pub", "0.proof"}) {
		t.Fatalf("first: %d %s %+v", code, errs, first.Sigsum)
	}
	private := mustRead(t, first.Sigsum.CreatedKey)
	if !bytes.HasPrefix(private, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) ||
		!slices.Equal(dirNames(t, dir), []string{"0.proof", "entries.txt", "submitter.pub"}) {
		t.Fatal("submitter key was not kept separate from the website")
	}
	if code, out, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain, "--log"); code != 0 {
		t.Fatalf("new proof fails history-verify: %d %s %s", code, out, errs)
	}
	var again publishResult
	if code, errs := runJSON(t, &again, args...); code != 0 || errs != "" || *calls != 3 || again.Sigsum.Existing != 1 ||
		again.Sigsum.Added != 0 || len(again.Sigsum.Files) != 0 || !bytes.Equal(private, mustRead(t, first.Sigsum.CreatedKey)) {
		t.Fatalf("repeat: %d %s %+v", code, errs, again.Sigsum)
	}
	files := map[string][]byte{"submitter.pub": mustRead(t, filepath.Join(dir, "submitter.pub")), "0.proof": mustRead(t, filepath.Join(dir, "0.proof"))}
	serveLog(t, files)
	args[1] = writeHistory(t, filepath.Join(t.TempDir(), "entries.txt"), lines)
	var recovered publishResult
	if code, errs := runJSON(t, &recovered, args...); code != 0 || errs != "" || *calls != 3 || recovered.Sigsum.Existing != 1 ||
		!bytes.Equal(mustRead(t, filepath.Join(filepath.Dir(args[1]), "0.proof")), files["0.proof"]) {
		t.Fatalf("recover: %d %s %+v", code, errs, recovered.Sigsum)
	}
}

func TestPublishSigsumIncompleteDeployment(t *testing.T) {
	lines, path := publishFixture(t, 2)
	useTestPolicies(t)
	sigsumPolicies[sigsumPolicy] = sigsumPolicies["sdpp-test"]
	files := loggedHistory(t, lines, nil, "")
	args := []string{"history-publish", path, "--domain", histDomain, "--sigsum", "--confirm"}
	check := func(want string) {
		t.Helper()
		if code, _, errs := runCLI(t, "", args...); code != 2 || !strings.Contains(errs, want) {
			t.Fatalf("want %q: %d %s", want, code, errs)
		}
		if !slices.Equal(dirNames(t, filepath.Dir(path)), []string{"entries.txt"}) {
			t.Fatal("wrote files before checking the whole history")
		}
	}
	serveLog(t, map[string][]byte{"1.proof": files["1.proof"]})
	check("found 1.proof without submitter.pub")
	serveLog(t, map[string][]byte{"submitter.pub": files["submitter.pub"], "0.proof": files["0.proof"]})
	check("matching private")
	fetchHistoryFile = func(_, name string) ([]byte, error) {
		if name == "1.proof" {
			return nil, errOffline
		}
		return nil, errHTTPNotFound
	}
	check("cannot check the published 1.proof")

	// A complete set of verified proofs doesn't need the private key.
	serveLog(t, files)
	var recovered publishResult
	if code, errs := runJSON(t, &recovered, append(args, "--json")...); code != 0 || errs != "" ||
		recovered.Sigsum.Existing != 2 || recovered.Sigsum.CreatedKey != "" || recovered.Sigsum.Added != 0 ||
		!slices.Equal(recovered.Sigsum.Files, []string{"submitter.pub", "0.proof", "1.proof"}) {
		t.Fatalf("recover without signer: %d %s %+v", code, errs, recovered.Sigsum)
	}
}

func TestPublishSigsumPreflight(t *testing.T) {
	_, path := publishFixture(t, 1)
	folder := filepath.Dir(path)
	key := writeFile(t, filepath.Join(t.TempDir(), "submitter"), submitterFile(t, "submitter"))
	args := []string{"history-publish", path, "--domain", histDomain, "--archive", "--sigsum", "--confirm", "--submitter-key"}
	reject := func(k, want string) {
		t.Helper()
		if code, _, errs := runCLI(t, "", append(args, k)...); code != 2 || !strings.Contains(errs, want) {
			t.Errorf("want %q: %d %s", want, code, errs)
		}
	}
	reject(writeFile(t, filepath.Join(t.TempDir(), "signing.pem"), []byte("-----BEGIN PRIVATE KEY-----\n")), "dedicated")
	t.Setenv("SIGSUM_TOKEN_DOMAIN", histDomain)
	reject(key, "SIGSUM_TOKEN_KEY_FILE")
	t.Setenv("SIGSUM_TOKEN_KEY_FILE", key)
	reject(key, "separate key")
	t.Setenv("SIGSUM_TOKEN_DOMAIN", "")
	t.Setenv("SIGSUM_TOKEN_KEY_FILE", "")
	pub := filepath.Join(folder, "submitter.pub")
	writeFile(t, pub, []byte(sshLine(t, "submitter", "", "sigsum-test-2025-3")))
	reject(key, sigsumPolicy)
	writeFile(t, pub, []byte(sshLine(t, "submitter", "", "")))
	reject(writeFile(t, filepath.Join(t.TempDir(), "other"), submitterFile(t, "other-submitter")), "does not match")
	proof := writeFile(t, filepath.Join(folder, "0.proof"), []byte("broken"))
	reject(key, "does not verify")
	if string(mustRead(t, proof)) != "broken" || string(mustRead(t, pub)) != sshLine(t, "submitter", "", "") {
		t.Fatal("existing proof or public key was overwritten")
	}
}

func serveCapture(t *testing.T, lines []string, snapshots publisher, log http.RoundTripper) *[]string {
	t.Helper()
	var saved []string
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "web.archive.org" {
			if r.Method == http.MethodPost {
				target := r.PostFormValue("url")
				saved = append(saved, target)
				return publishResponse(200, captureStatus("job-1", target, captureTime))
			}
			path, ok := strings.CutPrefix(r.URL.Path, "/web/"+captureTime+"id_/https://"+histDomain)
			if !ok || r.Header.Get("Authorization") != "" {
				t.Fatalf("unexpected replay request: %s", r.URL)
			}
			if path == keyFolder+"history/entries.txt" {
				return publishResponse(200, historyText(lines))
			}
			if body, ok := snapshots[path]; ok {
				return publishResponse(200, body)
			}
			t.Fatalf("unexpected replay of %s", path)
		}
		return log.RoundTrip(r)
	})
	return &saved
}

func TestHistoryPublishKeyFailures(t *testing.T) {
	lines, _ := publishFixture(t, 5)
	site := publishKeys(t, lines)
	old := site[keyFolder+"key1.txt"]
	site[keyFolder+"key1.txt"] = "v=SDPP1; a=mldsa87; ph=\n"
	site[keyFolder+"key1.pub"] = site[keyFolder+"key2.pub"]
	site[keyFolder+"key2.txt"] = old
	saved := serveCapture(t, lines, publisher{
		keyFolder + "key1.txt": old, // A stale snapshot of the now revoked selector.
		keyFolder + "key2.pub": site[keyFolder+"key2.pub"],
	}, publishClient.Transport)
	var result publishResult
	code, errs := runJSON(t, &result, "history-publish", "--domain", histDomain, "--archive", "--confirm", "--json")
	const base = "https://" + histDomain + keyFolder
	if code != 2 || errs != "" || result.Archive.Status != "archived" || len(result.KeyArchives) != 4 ||
		!slices.Equal(*saved, []string{historyURL, base + "key1.txt", base + "key2.pub"}) {
		t.Fatalf("partial key publication: %d %s saved %v, result %+v", code, errs, *saved, result)
	}
	files := result.KeyArchives
	if files[0].Status != "unconfirmed" || files[0].JobID == "" || files[0].SnapshotURL != "" || files[0].Error == "" ||
		files[3].Status != "archived" || files[3].SnapshotURL != wayback+"/web/"+captureTime+"/"+base+"key2.pub" {
		t.Fatalf("independent replays: %+v %+v", files[0], files[3])
	}
	for _, file := range files[1:3] {
		if file.Status != "not_submitted" || !strings.Contains(file.Error, "signed history") || file.SaveURL != "" {
			t.Errorf("wrong key offered for archiving: %+v", file)
		}
	}
}

func TestHistoryPublishBoth(t *testing.T) {
	lines, path := publishFixture(t, 2)
	site := publishKeys(t, lines)
	delete(site, keyFolder+"key1.pub")
	key := writeFile(t, filepath.Join(t.TempDir(), "submitter"), submitterFile(t, "submitter"))
	// The first proof is already public, but its submitter.pub was not deployed.
	first := loggedHistory(t, lines, nil, "")["0.proof"]
	serveLog(t, map[string][]byte{"0.proof": first})
	calls := serveSubmission(t, lines[1], false)
	saved := serveCapture(t, lines, site, publishClient.Transport)
	var result publishResult
	code, errs := runJSON(t, &result, "history-publish", path, "--domain", histDomain, "--archive", "--sigsum",
		"--submitter-key", key, "--confirm", "--json")
	if code != 0 || errs != "" || result.Archive.Status != "archived" || *calls != 3 || result.Sigsum.Added != 1 ||
		!slices.Equal(*saved, []string{historyURL, "https://example.org" + keyFolder + "key1.txt"}) ||
		len(result.KeyArchives) != 2 || result.KeyArchives[1].Status != "not_served" ||
		result.Sigsum.Existing != 1 || !bytes.Equal(first, mustRead(t, filepath.Join(filepath.Dir(path), "0.proof"))) {
		t.Fatalf("combined publication: %d %s %+v %+v", code, errs, result.Archive, result.Sigsum)
	}
	if code, out, errs := runCLI(t, "", "history-verify", path, "--domain", histDomain, "--log"); code != 0 {
		t.Fatalf("mixed proofs fail history-verify: %d %s %s", code, out, errs)
	}
}

func TestHistoryPublishPartialFailure(t *testing.T) {
	lines, path := publishFixture(t, 1)
	serveCapture(t, lines, nil, roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "" || r.URL.Path != "/add-leaf" {
			t.Fatalf("unexpected Sigsum request: %s", r.URL)
		}
		return publishResponse(429, "rate limited")
	}))
	var result publishResult
	code, errs := runJSON(t, &result, "history-publish", path, "--domain", histDomain, "--archive", "--sigsum", "--confirm", "--json")
	if code != 2 || errs != "" || result.Archive.SnapshotURL == "" || result.Sigsum.Error == "" ||
		result.Sigsum.Added != 0 || fileExists(filepath.Join(filepath.Dir(path), "0.proof")) {
		t.Errorf("partial: %d %s %+v %+v", code, errs, result.Archive, result.Sigsum)
	}
}
