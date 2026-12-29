package main

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func publishFixture(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("IA_ACCESS_KEY", "test-access")
	t.Setenv("IA_SECRET_KEY", "test-secret")
	old := publishClient.Transport
	t.Cleanup(func() { publishClient.Transport = old })
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected publication request: %s %s", r.Method, r.URL)
		return nil, errOffline
	})
}

func publishResponse(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

const captureTime = "20261201123456"

func captureStatus(job, target, timestamp string) string {
	return fmt.Sprintf(`{"job_id":%q,"status":"success","timestamp":%q,"original_url":%q}`, job, timestamp, target)
}

func TestSaveSelectorAndRememberCapture(t *testing.T) {
	publishFixture(t)
	z := newZone("insecure")
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	txtPath, txtURL, website := testPublication(t, key)
	ph := strings.Split(line, "; ph=")[1]
	z.publish(t, "example.org", "key1", line)
	fakeCheck(t, z, publisher{txtPath: website})
	save := []string{"witness", "save", "--witness", "ia", "--domain", "example.org", "--selector", "key1", "--json"}
	var result witnessResult
	if code, err := runJSON(t, &result, save...); code != 1 || err != "" || result.Saves[0].Link != wayback+"/save/"+txtURL {
		t.Fatal("expected manual link without consent")
	}
	target, job, timestamp := txtURL, "job-1", captureTime
	var step int
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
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
			if auth != "" || r.Header.Get("Accept-Encoding") != "identity" || r.Method != "GET" || r.URL.String() != wayback+"/web/"+timestamp+"id_/"+target {
				t.Fatalf("unexpected replay: %s %s", r.Method, r.URL)
			}
			var buf strings.Builder
			zip := gzip.NewWriter(&buf)
			if _, err := io.WriteString(zip, website); err != nil {
				t.Fatal(err)
			}
			if err := zip.Close(); err != nil {
				t.Fatal(err)
			}
			resp, err := publishResponse(200, buf.String())
			resp.Header.Set("Content-Encoding", "gzip")
			return resp, err
		}
	})
	code, errs := runJSON(t, &result, append(save, "--confirm")...)
	if code != 0 || errs != "" || step != 4 || len(result.Saves) != 1 || result.Saves[0].Link != wayback+"/web/"+captureTime+"/"+target || result.Saves[0].Job != job {
		t.Fatalf("capture: %d %s %+v", code, errs, result)
	}
	if p, err := storedPointers("example.org", "key1", ph); err != nil || len(p) != 1 || p[0] != "ia:"+captureTime {
		t.Fatalf("receipt: %v %v", p, err)
	}
}

func TestArchiveUnconfirmed(t *testing.T) {
	publishFixture(t)
	key := newKey(t, "mldsa87")
	txtPath, txtURL, website := testPublication(t, key)
	ph := strings.Split(keyLine(t, key), "; ph=")[1]
	file := &fileFinding{URL: txtURL, OK: true, body: []byte(website)}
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
		{"different host", 200, captureStatus("job-1", "https://www.example.org"+txtPath, captureTime)},
		{"wrong URL", 200, captureStatus("job-1", "https://other.example.org/", captureTime)},
		{"bad timestamp", 200, captureStatus("job-1", txtURL, "20265599000000")},
		{"stale bytes", 200, captureStatus("job-1", txtURL, captureTime)},
		{"missing LF", 200, captureStatus("job-1", txtURL, captureTime)},
		{"wrong time", 200, captureStatus("job-1", txtURL, captureTime)},
		{"unexpected encoding", 200, captureStatus("job-1", txtURL, captureTime)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/save":
					return publishResponse(200, `{"job_id":"job-1"}`)
				case "/save/status/job-1":
					return publishResponse(tc.status, tc.body)
				default:
					resp, err := publishResponse(200, website)
					switch tc.name {
					case "stale bytes":
						return publishResponse(200, "stale")
					case "missing LF":
						return publishResponse(200, strings.TrimSuffix(website, "\n"))
					case "wrong time":
						resp.Header.Set("Memento-Datetime", "Sun, 06 Nov 1994 08:49:37 GMT")
					case "unexpected encoding":
						resp.Header.Set("Content-Encoding", "gzip")
					default:
						t.Fatalf("unexpected request %s", r.URL)
					}
					return resp, err
				}
			})
			a := saveWitness(t.Context(), file, "ia", witnessRequest{Confirm: true})
			if a.Status != "unconfirmed" || a.Error == "" || a.Link != "" || a.Pointer != "" || strings.Contains(a.Error, "test-secret") {
				t.Errorf("archive: %+v", a)
			}
			if p, err := storedPointers("example.org", "key1", ph); err != nil || len(p) != 0 {
				t.Fatal("unexpected receipt")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	publishClient.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return publishResponse(200, `{"status":"pending","job_id":"job-1"}`)
	})
	if a := archiveFile(ctx, file, "LOW test:test"); a.Error == "" || a.SnapshotURL != "" {
		t.Fatalf("pending capture claimed success: %+v", a)
	}
}
