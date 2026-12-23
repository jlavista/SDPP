package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

func publishFixture(t *testing.T, n int) ([]string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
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
	lines, _ := publishFixture(t, 2)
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
		{[]string{"--archive", "--archive-link", "--confirm"}, "either"},
		{[]string{bad, "--archive", "--confirm"}, "differs"},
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

func serveCapture(t *testing.T, lines []string, snapshots publisher) *[]string {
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
		t.Fatalf("unexpected host: %s", r.URL.Host)
		return nil, errOffline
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
	})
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
