package main

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	key := newKey(t, "mldsa87")
	line := keyLine(t, key)
	z.publish(t, "example.org", "key1", line)
	fakeCheck(t, z, publisher{txtPath: line})
	h := newKeyHistory(t, key, newKey(t, "mldsa65"))
	stubHistory(t, func(string) ([]byte, error) { return []byte(historyText(h.lines)), nil })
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
	z.publish(t, histDomain, "key1", line)
	site := publisher{txtPath: line + "\n"}
	fakeCheck(t, z, site)
	h := newKeyHistory(t, key, newKey(t, "mldsa65"))
	served := h.lines
	stubHistory(t, func(string) ([]byte, error) { return []byte(historyText(served)), nil })
	old := witnessGet
	t.Cleanup(func() { witnessGet = old })
	stamp, capture := "", line
	witnessGet = func(_ context.Context, address string, _ int, _ int64) ([]byte, error) {
		switch {
		case strings.HasPrefix(address, "https://web.archive.org/cdx/"):
			if stamp == "" {
				return []byte("[]"), nil
			}
			return []byte(`[["timestamp","original","statuscode","digest"],["` + stamp + `","` + txtURL + `","200","-"]]`), nil
		case address == "https://web.archive.org/web/"+stamp+"id_/"+txtURL:
			return []byte(capture + "\n"), nil
		default:
			return nil, errOffline
		}
	}
	check := func(code int, want string) {
		t.Helper()
		var result checkDomainResult
		got, errs := runJSON(t, &result, "check-domain", histDomain, "key1", "--json")
		if got != code || errs != "" || result.Ready != (code == 0) || !strings.Contains(result.Verdict, want) {
			t.Fatalf("want %d %s, got %d %s %s", code, want, got, result.Verdict, errs)
		}
	}
	check(1, "Confirm a matching witness capture")
	stamp = time.Now().UTC().Add(-time.Hour).Format("20060102150405")
	check(0, "Ready (DNS + witness)")
	stamp = time.Now().UTC().Add(-31 * 24 * time.Hour).Format("20060102150405")
	check(0, "Ready (DNS + public record)")
	capture = keyLine(t, h.key2)
	check(1, "Newest public key record differs")
	capture = line
	site[txtPath] = line + "\r\n"
	check(1, "Serve the exact DNS line")
	site[txtPath] = line
	served = []string{h.lines[0], h.lines[2]}
	check(1, "valid signed key history")
	served = newKeyHistory(t, h.key2, key).lines
	check(1, "valid signed key history")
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
