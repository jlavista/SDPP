package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

func TestWitnessPublisherAndEvidence(t *testing.T) {
	publishFixture(t)
	t.Setenv("PERMA_API_KEY", "fixture-only")
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	z := newZone("insecure")
	z.publish(t, "example.org", "key1", line)
	txtPath, target, website := testPublication(t, key)
	site := publisher{txtPath: website}
	fakeCheck(t, z, site)
	save := []string{"witness", "save", "--domain", "example.org", "--selector", "key1", "--json"}
	var report witnessResult
	if code, err := runJSON(t, &report, save...); code != 1 || err != "" || len(report.Saves) != 3 || report.Saves[0].Link != wayback+"/save/"+target {
		t.Fatalf("manual: %d %s %+v", code, err, report)
	}
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.perma.cc/v1/archives/" || r.Method != "POST" || r.Header.Get("Authorization") != "ApiKey fixture-only" {
			t.Fatalf("unexpected request %s", r.URL)
		}
		return publishResponse(201, `{"guid":"AB12-CD34","url":"`+target+`"}`)
	})
	if code, err := runJSON(t, &report, append(save, "--witness", "perma", "--confirm")...); code != 0 || err != "" || report.Saves[0].Status != "submitted" {
		t.Fatalf("submit: %d %s %+v", code, err, report)
	}
	delete(site, txtPath)
	var status witnessResult
	if code, err := runJSON(t, &status, "witness", "status", "--domain", "example.org", "--selector", "key1", "--json"); code != 0 || err != "" || len(status.Resolvers) != 3 || status.Witnesses[2].Links[0] != "https://perma.cc/AB12-CD34" || status.OnRecordSince != nil {
		t.Fatalf("status: %d %s %+v", code, err, status)
	}
	message := []byte("public example")
	sidecar, err := detachedSign(message, nil, "example", &sdpp.KeyFile{Domain: "example.org", Selector: "key1", Key: key}, "", nil)
	if err != nil || !bytes.Contains(sidecar, []byte("; wit=perma:AB12-CD34")) {
		t.Fatalf("stored pointer: %v", err)
	}
	path := writeFile(t, filepath.Join(t.TempDir(), "example.sdpp"), sidecar)
	if code, _, errs := runCLI(t, "", "evidence", "add-witness", path, "--pointer", "ia:20260101000000"); code != 0 {
		t.Fatal(errs)
	}
	updated := mustRead(t, path)
	if !strings.HasSuffix(string(updated), "; wit=ia:20260101000000\n") {
		t.Fatal("missing additional evidence")
	}
	verified, err := sdpp.Verify(message, &sdpp.VerifyOptions{Sidecar: updated, LookupProvider: func(name, id string) (sdpp.Answer, error) { return z.lookupTXT(name) }, Witness: sdpp.WitnessOptions{Get: witnessGet}})
	if err != nil || !sdpp.IsVerified(verified) || verified.Records[0].Status != sdpp.StatusVerifiedDNS || statusKindForTest(verified.Records[0]) != "Signed by" {
		t.Fatalf("evidence invalidated signature: %v", err)
	}
}

func statusKindForTest(rec sdpp.Result) string { return resultRows(rec)[1][0] }

func TestWitnessRevocationNeedsOriginalPH(t *testing.T) {
	key := newKey(t, "mldsa87")
	ph, _ := sdpp.KeyFingerprint(key.PublicKey())
	path, url, _ := testPublication(t, key)
	z := newZone("secure")
	z.publish(t, "example.org", "key1", "v=SDPP1; a=mldsa87; ph=")
	g := &recordingGet{responses: map[string]*getResponse{"example.org " + path: served(`{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}` + "\n")}}
	req := witnessRequest{Domain: "example.org", Selector: "key1", Action: "save", IDs: []string{"ia"}, Minimum: 1}
	if _, err := runWitness(t.Context(), req, z.lookupKey, g.get); err == nil || len(g.requests) != 0 {
		t.Fatal("guessed tombstone URL")
	}
	req.PH = ph
	out, err := runWitness(t.Context(), req, z.lookupKey, g.get)
	if err != nil || !out.Revoked || out.URL != url || len(g.requests) != 1 {
		t.Fatal(out, err)
	}
}

func mockWitnessCapture(t *testing.T, target string, body *string) {
	t.Helper()
	old := witnessGet
	t.Cleanup(func() { witnessGet = old })
	witnessGet = func(_ context.Context, address string, _ int, at int64) ([]byte, error) {
		if at < 0 {
			u, err := url.Parse(address)
			if err != nil || u.Query().Get("url") != target {
				t.Errorf("wrong capture URL: %s", address)
			}
			if u.Host == "arquivo.pt" {
				return nil, nil
			}
			return []byte(`[["timestamp","original","statuscode","digest"],["20240101000000","` + target + `","200","-"]]`), nil
		}
		if address != "https://web.archive.org/web/20240101000000id_/"+target {
			t.Errorf("wrong replay URL: %s", address)
		}
		return []byte(*body), nil
	}
}

func TestWitnessRevokedStatus(t *testing.T) {
	key := newKey(t, "mldsa87")
	ph, _ := sdpp.KeyFingerprint(key.PublicKey())
	_, target, active := testPublication(t, key)
	const dns = "v=SDPP1; a=mldsa87; ph="
	z := newZone("secure")
	z.publish(t, "example.org", "key1", dns)
	fakeCheck(t, z, nil)
	checkGet = func(string, string, int) (*getResponse, error) {
		t.Fatal("status contacted publisher")
		return nil, errOffline
	}
	args := []string{"witness", "status", "--domain", "example.org", "--selector", "key1", "--witness", "ia"}
	for _, extra := range [][]string{nil, {"--ph", "bad"}} {
		if code, out, _ := runCLI(t, "", argv(args, "--json", extra)...); code != 2 || out != "" {
			t.Fatal("guessed original URL", code, out)
		}
	}
	capture, _ := sdpp.HTTPSRecordFile("example.org", "key1", ph, dns)
	mockWitnessCapture(t, target, &capture)
	args = append(args, "--ph", ph)
	var status witnessResult
	if code, err := runJSON(t, &status, append(args, "--json")...); code != 0 || err != "" || !status.Revoked || status.DNS != dns ||
		status.URL != target || status.WitnessReport == nil || status.OnRecordSince == nil || status.Conflict != nil {
		t.Fatal(code, err, status)
	}
	if code, text, _ := runCLI(t, "", args...); code != 0 || !strings.Contains(text, "Revoked") || !strings.Contains(text, "On record since") {
		t.Fatal(code, text)
	}
	capture = active
	if code, err := runJSON(t, &status, append(args, "--json")...); code != 1 || err != "" || !status.Revoked || status.Conflict == nil || status.OnRecordSince != nil {
		t.Fatal(code, err, status)
	}
}

func TestCheckDomainNoWitness(t *testing.T) {
	z := newZone("insecure")
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	z.publish(t, "example.org", "key1", line)
	txtPath, _, website := testPublication(t, key)
	fakeCheck(t, z, publisher{txtPath: website})
	old := witnessGet
	t.Cleanup(func() { witnessGet = old })
	witnessGet = func(context.Context, string, int, int64) ([]byte, error) {
		t.Error("unexpected archive request")
		return nil, errOffline
	}
	var result checkDomainResult
	code, errs := runJSON(t, &result, "check-domain", "example.org", "key1", "--no-witness", "--json")
	if code != 1 || errs != "" || result.Ready || !strings.Contains(result.Verdict, "Witness check skipped") || !result.HTTPS.OK || result.WitnessReport != nil {
		t.Fatalf("check without witnesses: %d %s %+v", code, errs, result)
	}
}

func TestCheckDomainUnsignedPublication(t *testing.T) {
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	z := newZone("insecure")
	z.publish(t, "example.org", "key1", line)
	txtPath, txtURL, website := testPublication(t, key)
	site := publisher{txtPath: website}
	fakeCheck(t, z, site)
	old := witnessGet
	t.Cleanup(func() { witnessGet = old })
	stamp, capture := "", website
	witnessGet = func(_ context.Context, address string, _ int, _ int64) ([]byte, error) {
		switch {
		case strings.HasPrefix(address, "https://web.archive.org/cdx/"):
			if stamp == "" {
				return []byte("[]"), nil
			}
			return []byte(`[["timestamp","original","statuscode","digest"],["` + stamp + `","` + txtURL + `","200","-"]]`), nil
		case address == "https://web.archive.org/web/"+stamp+"id_/"+txtURL:
			return []byte(capture), nil
		default:
			return nil, errOffline
		}
	}
	check := func(code int, want string) checkDomainResult {
		t.Helper()
		var result checkDomainResult
		got, errs := runJSON(t, &result, "check-domain", "example.org", "key1", "--json")
		if got != code || errs != "" || result.Ready != (code == 0) || !strings.Contains(result.Verdict, want) {
			t.Fatalf("want %d %s, got %d %s %s", code, want, got, result.Verdict, errs)
		}
		return result
	}
	check(1, "Confirm a matching witness capture")
	stamp = time.Now().UTC().Add(-time.Hour).Format("20060102150405")
	const note = "Readers also see a new-key warning until that copy is 30 days old."
	fresh := check(0, "Ready (DNS + public record)")
	if !fresh.Recent || !strings.Contains(fresh.Summary, note) || witnessRows(fresh.WitnessReport)[1][1] !=
		"WARNING: the oldest matching copy is less than 30 days old; make sure you expect a new key" {
		t.Fatalf("missing new-key warning: %+v", fresh)
	}
	if _, out, _ := runCLI(t, "", "check-domain", "example.org", "key1"); !strings.Contains(out, "\n  Public record On record since ") {
		t.Fatalf("label and value run together: %s", out)
	}
	t.Run("verify accepts the fresh Wayback copy without contacting the publisher", func(t *testing.T) {
		fakeDNS(t, "insecure").publish(t, "example.org", "key1", line)
		dir := t.TempDir()
		file := writeFile(t, filepath.Join(dir, "news.txt"), []byte("news"))
		pem := writeKey(t, filepath.Join(dir, "key1.pem"), key, "example.org", "key1")
		if code, _, errs := runCLI(t, "", "sign", file, "--key", pem, "--no-timestamp"); code != 0 {
			t.Fatal(errs)
		}
		var result verifyJSON
		code, errs := runJSON(t, &result, "verify", file, "--witness", "ia", "--confirm-publisher", "--json")
		if code != 0 || !result.Verified || result.HTTPSLookups != 0 || len(result.Records) != 1 {
			t.Fatalf("verify: exit %d, %s, %+v", code, errs, result)
		}
		r := result.Records[0]
		if r.Status != sdpp.StatusVerifiedPublicRecord || r.WitnessReport == nil || !r.Recent || r.OnRecordSince == nil {
			t.Fatalf("expected a verified public record with a warning, got %+v", r)
		}
	})
	stamp = time.Now().UTC().Add(-31 * 24 * time.Hour).Format("20060102150405")
	if old := check(0, "Ready (DNS + public record)"); old.Recent || strings.Contains(old.Summary, note) {
		t.Fatalf("unexpected new-key warning: %+v", old)
	}
	_, _, capture = testPublication(t, newKey(t, "mldsa65"))
	check(1, "Newest public key record differs")
	capture = website
	site[txtPath] = strings.TrimSuffix(website, "\n") + "\r\n"
	check(1, "Serve the JSON key record")
	site[txtPath] = website
	check(0, "Ready (DNS + public record)")
	z.publish(t, "example.org", "key1", "v=SDPP1; a=mldsa87; ph=")
	check(1, "Revoked")
}

func TestWitnessRejectsUnexpectedTarget(t *testing.T) {
	publishFixture(t)
	key := newKey(t, "mldsa87")
	z := newZone("secure")
	z.publish(t, "example.org", "key1", keyLine(t, key))
	txtPath, _, website := testPublication(t, key)
	fakeCheck(t, z, publisher{txtPath: strings.TrimSuffix(website, "\n") + "\r\n"})
	for _, args := range [][]string{
		{"witness", "save", "--domain", "example.org", "--selector", "key1", "--confirm"},
		{"witness", "save", "--domain", "example.org", "--selector", "key1", "--pointer", "https://invalid.example"},
		{"witness", "status", "--domain", "example.org", "--selector", "key1", "--witness", "unknown"},
		{"verify", "example", "--no-witness", "--witness", "ia"},
		{"verify", "example", "--min-witnesses", "0"},
	} {
		if code, _, errs := runCLI(t, "", args...); code != 2 || errs == "" {
			t.Fatalf("accepted %v", args)
		}
	}
	for _, response := range []*getResponse{
		redirect("https://www.example.org"+txtPath, "*"),
		served(strings.TrimSuffix(website, "\n")),
		served(strings.Replace(website, "key1", "key2", 1)),
		served(strings.Replace(website, `}`, `,"na":0}`, 1)),
		{Status: 200, ContentType: "text/plain", Body: []byte(website)},
		{Status: 200, ContentType: "text/html", Body: []byte(keyLine(t, key))},
	} {
		g := &recordingGet{responses: map[string]*getResponse{"example.org " + txtPath: response}}
		req := witnessRequest{Action: "save", Domain: "example.org", Selector: "key1", Minimum: 1}
		if _, err := runWitness(t.Context(), req, z.lookupKey, g.get); err == nil || len(g.requests) != 1 {
			t.Errorf("expected rejection at original URL, got %v after %v", err, g.requests)
		}
	}
}
