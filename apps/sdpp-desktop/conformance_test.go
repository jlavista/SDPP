package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

func readFixtureJSON(t *testing.T, name string, v any) {
	t.Helper()
	if err := json.Unmarshal(mustRead(t, filepath.Join("..", "..", "fixtures", name)), v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type testVector struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	Selector   string `json:"selector"`
	DNSOwner   string `json:"dns_owner"`
	ContentHex string `json:"content_hex"`
	Record     string `json:"record"`
}

func fixtureVector(t *testing.T, id string) testVector {
	t.Helper()
	var f struct {
		Vectors []testVector `json:"vectors"`
	}
	readFixtureJSON(t, "sdpp-test-vectors-02.json", &f)
	for _, v := range f.Vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %s not found", id)
	return testVector{}
}

func TestCLIPublicationContract(t *testing.T) {
	type publicationCase struct {
		ID, Body string
		Exit     int
		JSON     any
	}
	var fixture struct {
		Inspect []publicationCase
		Save    []struct {
			publicationCase
			Domain, Selector, DNS, PH, Pointer string
			IDs                                []string
		}
	}
	readFixtureJSON(t, "sdpp-cli-publication-01.json", &fixture)
	check := func(t *testing.T, c publicationCase, args ...string) {
		t.Helper()
		code, out, stderr := runCLI(t, "", append(args, "--json")...)
		if code != c.Exit {
			t.Fatalf("exit %d, expected %d: %s %s", code, c.Exit, out, stderr)
		}
		if c.Exit == 2 {
			if out != "" || stderr == "" {
				t.Fatalf("expected only an error: %q %q", out, stderr)
			}
			return
		}
		var got any
		if err := json.Unmarshal([]byte(out), &got); err != nil || !reflect.DeepEqual(got, c.JSON) {
			t.Fatalf("got %s, want %#v (%v)", out, c.JSON, err)
		}
	}
	for _, c := range fixture.Inspect {
		t.Run("inspect/"+c.ID, func(t *testing.T) {
			path := writeFile(t, filepath.Join(t.TempDir(), "renamed.json"), []byte(c.Body))
			check(t, c, "inspect-key", path)
		})
	}
	for _, c := range fixture.Save {
		t.Run("save/"+c.ID, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			for _, name := range []string{"IA_ACCESS_KEY", "IA_SECRET_KEY", "PERMA_API_KEY"} {
				t.Setenv(name, "")
			}
			z := newZone("insecure")
			z.publish(t, c.Domain, c.Selector, c.DNS)
			site := publisher{}
			if c.JSON != nil {
				site[strings.TrimPrefix(c.JSON.(map[string]any)["url"].(string), "https://"+c.Domain)] = c.Body
			}
			fakeCheck(t, z, site)
			args := []string{"witness", "save", "--domain", c.Domain, "--selector", c.Selector, "--witness", strings.Join(c.IDs, ",")}
			if c.PH != "" {
				args = append(args, "--ph", c.PH)
			}
			if c.Pointer != "" {
				args = append(args, "--pointer", c.Pointer)
			}
			check(t, c.publicationCase, args...)
		})
	}
}

type dnsAssuranceFixture struct {
	Vector   string `json:"vector"`
	DNSOwner string `json:"dns_owner"`
	Cases    []struct {
		ID                   string   `json:"id"`
		DNSState             string   `json:"dns_state"`
		DNSTXT               []string `json:"dns_txt"`
		HTTPSBody            *string  `json:"https_body"`
		ContentHex           string   `json:"content_hex"`
		Expect               string   `json:"expect"`
		ExpectReasonContains string   `json:"expect_reason_contains"`
		ExpectKeyLookups     int      `json:"expect_key_lookups"`
		ExpectHTTPSLookups   int      `json:"expect_https_lookups"`
	} `json:"cases"`
	RedirectCases []struct {
		PH       string `json:"ph"`
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
		Status   int    `json:"status"`
		Location string `json:"location"`
		Expect   string `json:"expect"`
	} `json:"redirect_cases"`
}

// TestDNSAssuranceFixture runs every key-record and publisher-HTTPS case of
// sdpp-dns-assurance-cases-02.json through "sdpp verify --json".
func TestDNSAssuranceFixture(t *testing.T) {
	var f dnsAssuranceFixture
	readFixtureJSON(t, "sdpp-dns-assurance-cases-02.json", &f)
	v := fixtureVector(t, f.Vector)
	if len(f.Cases) == 0 || f.DNSOwner != v.DNSOwner {
		t.Fatalf("%d cases, owner %s", len(f.Cases), f.DNSOwner)
	}
	t.Logf("%d DNS assurance cases", len(f.Cases))
	dir := t.TempDir()
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			content, err := hex.DecodeString(v.ContentHex)
			if c.ContentHex != "" {
				content, err = hex.DecodeString(c.ContentHex)
			}
			if err != nil {
				t.Fatal(err)
			}
			path := writeFile(t, filepath.Join(dir, c.ID+".bin"), content)
			writeFile(t, path+".sdpp", []byte(v.Record+"\n"))
			keyCalls, httpsCalls := 0, 0
			oldTXT, oldHTTPS := verifyLookupProvider, verifyFetchHTTPSKey
			defer func() { verifyLookupProvider, verifyFetchHTTPSKey = oldTXT, oldHTTPS }()
			verifyLookupProvider = func(name, provider string) (sdpp.Answer, error) {
				if provider == "cloudflare" {
					keyCalls++
				}
				if name != v.DNSOwner {
					t.Errorf("lookup of %s", name)
				}
				if c.DNSState == "error" {
					return sdpp.Answer{}, errors.New("resolver failure")
				}
				return sdpp.Answer{TXT: c.DNSTXT, State: c.DNSState}, nil
			}
			verifyFetchHTTPSKey = func(domain, selector, ph string) ([]byte, error) {
				httpsCalls++
				if domain != v.Domain || selector != v.Selector {
					t.Errorf("fetch of %s/%s", domain, selector)
				}
				if c.HTTPSBody == nil {
					return nil, errors.New("HTTP 404")
				}
				return []byte(*c.HTTPSBody), nil
			}
			var res verifyJSON
			code, errs := runJSON(t, &res, "verify", path, "--no-witness", "--confirm-publisher", "--json")
			want := 1
			if strings.HasPrefix(c.Expect, "Verified") {
				want = 0
			}
			if code != want || errs != "" || len(res.Records) != 1 {
				t.Fatalf("exit %d (want %d), %d records, %s", code, want, len(res.Records), errs)
			}
			r := res.Records[0]
			if r.Status != c.Expect || !strings.Contains(r.Reason, c.ExpectReasonContains) {
				t.Errorf("%s: %s, want %s (reason containing %q)", r.Status, r.Reason, c.Expect, c.ExpectReasonContains)
			}
			if res.KeyLookups != c.ExpectKeyLookups || res.HTTPSLookups != c.ExpectHTTPSLookups ||
				keyCalls != c.ExpectKeyLookups || httpsCalls != c.ExpectHTTPSLookups {
				t.Errorf("lookups %d/%d (hooks %d/%d), want %d/%d", res.KeyLookups, res.HTTPSLookups, keyCalls, httpsCalls,
					c.ExpectKeyLookups, c.ExpectHTTPSLookups)
			}
		})
	}
}

type negativeVectorsFixture struct {
	Cases []struct {
		ID            string  `json:"id"`
		ContentBase64 string  `json:"content_base64"`
		Filename      string  `json:"filename"`
		SidecarBase64 *string `json:"sidecar_base64"`
		Generate      *struct {
			BaseRecord string `json:"base_record"`
			Lines      int    `json:"lines"`
			TSTFill    int    `json:"tst_fill"`
		} `json:"generate"`
		DNS map[string]struct {
			State string   `json:"state"`
			TXT   []string `json:"txt"`
		} `json:"dns"`
		HTTPS                map[string]string `json:"https"`
		Algorithms           []string          `json:"algorithms"`
		Expect               []string          `json:"expect"`
		ExpectReasonContains string            `json:"expect_reason_contains"`
		ExpectKeyLookups     int               `json:"expect_key_lookups"`
	} `json:"cases"`
}

// TestNegativeVectorsFixture runs every case of sdpp-negative-vectors-00.json through
// "sdpp verify --json --no-tsa" (the fixture's null tsaRoots), with --sidecar for detached cases.
func TestNegativeVectorsFixture(t *testing.T) {
	var f negativeVectorsFixture
	readFixtureJSON(t, "sdpp-negative-vectors-00.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no negative cases")
	}
	t.Logf("%d negative cases", len(f.Cases))
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			content, err := base64.StdEncoding.DecodeString(c.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			path := writeFile(t, filepath.Join(dir, c.Filename), content)
			args := []string{"verify", path, "--confirm-publisher", "--json", "--no-tsa"}
			var sidecar []byte
			switch {
			case c.Generate != nil:
				line := c.Generate.BaseRecord
				if c.Generate.TSTFill > 0 {
					line += "; tst=" + strings.Repeat("A", c.Generate.TSTFill)
				}
				sidecar = []byte(strings.Repeat(line+"\n", c.Generate.Lines))
			case c.SidecarBase64 != nil:
				if sidecar, err = base64.StdEncoding.DecodeString(*c.SidecarBase64); err != nil {
					t.Fatal(err)
				}
			}
			if c.Generate != nil || c.SidecarBase64 != nil {
				args = append(args, "--sidecar", writeFile(t, filepath.Join(dir, "signatures.sdpp"), sidecar))
			}
			if c.Algorithms != nil {
				args = append(args, "--algorithms", strings.Join(c.Algorithms, ","))
			}
			keyCalls := 0
			oldTXT, oldHTTPS := verifyLookupProvider, verifyFetchHTTPSKey
			defer func() { verifyLookupProvider, verifyFetchHTTPSKey = oldTXT, oldHTTPS }()
			verifyLookupProvider = func(name, provider string) (sdpp.Answer, error) {
				if provider == "cloudflare" {
					keyCalls++
				}
				a, ok := c.DNS[name]
				switch {
				case !ok:
					return sdpp.Answer{TXT: []string{}, State: "secure"}, nil
				case a.State == "error":
					return sdpp.Answer{}, errors.New("resolver failure")
				}
				return sdpp.Answer{TXT: a.TXT, State: a.State}, nil
			}
			verifyFetchHTTPSKey = func(domain, selector, ph string) ([]byte, error) {
				if b, ok := c.HTTPS[domain+"/"+selector]; ok {
					return []byte(b), nil
				}
				return nil, errors.New("HTTP 404")
			}
			var res verifyJSON
			code, errs := runJSON(t, &res, args...)
			got := make([]string, len(res.Records))
			for i, r := range res.Records {
				got[i] = r.Status
			}
			if strings.Join(got, "|") != strings.Join(c.Expect, "|") {
				reason := ""
				if len(res.Records) > 0 {
					reason = res.Records[0].Reason
				}
				t.Fatalf("statuses %q, want %q (first reason: %s)", got, c.Expect, reason)
			}
			want := 0
			for _, s := range c.Expect {
				if !strings.HasPrefix(s, "Verified") {
					want = 1
				}
			}
			if code != want || errs != "" {
				t.Errorf("exit %d (want %d), stderr %q", code, want, errs)
			}
			if c.ExpectReasonContains != "" && !strings.Contains(res.Records[0].Reason, c.ExpectReasonContains) {
				t.Errorf("reason %q does not contain %q", res.Records[0].Reason, c.ExpectReasonContains)
			}
			if res.KeyLookups != c.ExpectKeyLookups || keyCalls != c.ExpectKeyLookups {
				t.Errorf("key lookups %d (hook %d), want %d", res.KeyLookups, keyCalls, c.ExpectKeyLookups)
			}
		})
	}
}

// Only direct confirmation can follow the narrow alternate-host redirect.
func TestRedirectFixture(t *testing.T) {
	var f dnsAssuranceFixture
	readFixtureJSON(t, "sdpp-dns-assurance-cases-02.json", &f)
	if len(f.RedirectCases) == 0 {
		t.Fatal("no redirect cases")
	}
	t.Logf("%d redirect cases", len(f.RedirectCases))
	for _, c := range f.RedirectCases {
		if got := sdpp.RedirectAllowed(c.Domain, c.Selector, c.PH, c.Status, c.Location); got != (c.Expect == "follow") {
			t.Errorf("%s/%s %d %q: follow=%v, want %s", c.Domain, c.Selector, c.Status, c.Location, got, c.Expect)
		}
		stem, _ := sdpp.KeyFileStem(c.PH)
		path := "/.well-known/sdpp/" + stem + ".json"
		g := &recordingGet{responses: map[string]*getResponse{c.Domain + " " + path: {Status: c.Status, Location: c.Location, CORS: "*"}}}
		if got := fetchPublisherFile(g.get, c.Domain, c.Selector, c.PH, browserDiagnostic); got.OK || len(g.requests) != 1 {
			t.Errorf("publication followed redirect %q: %v", c.Location, g.requests)
		}
	}
}
