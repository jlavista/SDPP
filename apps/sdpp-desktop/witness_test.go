package main

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

func TestWitnessPublisherAndEvidence(t *testing.T) {
	publishFixture(t, 2)
	t.Setenv("PERMA_API_KEY", "fixture-only")
	const target = "https://example.org/.well-known/sdpp/key1.txt"
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	z := newZone("insecure")
	z.publish(t, "example.org", "key1", line)
	site := publisher{txtPath: line + "\n"}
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
	sidecar, err := detachedSign(message, nil, "example", key, "example.org", "key1", "", "", nil)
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

func TestCheckDomainNoWitness(t *testing.T) {
	z := newZone("insecure")
	line := keyLine(t, newKey(t, "mldsa87"))
	z.publish(t, "example.org", "key1", line)
	fakeCheck(t, z, publisher{txtPath: line})
	old := witnessGet
	t.Cleanup(func() { witnessGet = old })
	witnessGet = func(context.Context, string, int, int64) ([]byte, error) {
		t.Error("unexpected archive request")
		return nil, errOffline
	}
	var result checkDomainResult
	code, errs := runJSON(t, &result, "check-domain", "example.org", "key1", "--no-witness", "--json")
	if code != 0 || errs != "" || result.Verdict != "Ready (DNS, 3 resolvers)" || !result.HTTPS.OK || result.WitnessReport != nil {
		t.Fatalf("check without witnesses: %d %s %+v", code, errs, result)
	}
}

func TestWitnessRejectsUnexpectedTarget(t *testing.T) {
	publishFixture(t, 2)
	key := newKey(t, "mldsa87")
	z := newZone("secure")
	z.publish(t, "example.org", "key1", keyLine(t, key))
	fakeCheck(t, z, publisher{txtPath: keyLine(t, key) + "\r\n"})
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
		{Status: 200, ContentType: "text/html", Body: []byte(keyLine(t, key))},
	} {
		g := &recordingGet{responses: map[string]*getResponse{"example.org " + txtPath: response}}
		req := witnessRequest{Action: "save", Domain: "example.org", Selector: "key1", Minimum: 1}
		if _, err := runWitness(t.Context(), req, z.lookupKey, g.get); err == nil || len(g.requests) != 1 {
			t.Errorf("expected rejection at original URL, got %v after %v", err, g.requests)
		}
	}
}
