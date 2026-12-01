package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const (
	testSeedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testPublic  = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
	testHost    = "127.0.0.1:49999"
)

func testSeed(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(testSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "embedded", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testServer(t *testing.T) *server {
	t.Helper()
	s := newServer(testHost)
	s.saveDir = t.TempDir()
	s.keysDir = filepath.Join(t.TempDir(), "keys")
	s.lookupTXT = func(name string) (sdpp.Answer, error) {
		if name == "key1._sdpp.example.org" || name == "key1._sdpp.example.org." {
			return sdpp.Answer{TXT: []string{sdpp.KeyPrefix + testPublic}, State: "secure"}, nil
		}
		return sdpp.Answer{State: "secure"}, nil
	}
	s.fetchHTTPSKey = func(domain, selector string) ([]byte, error) { return nil, os.ErrNotExist }
	return s
}

type call struct {
	method, path string
	body         []byte
	token        string
	host         string
	header       map[string]string
}

func (s *server) do(c call) *httptest.ResponseRecorder {
	if c.method == "" {
		c.method = http.MethodPost
	}
	req := httptest.NewRequest(c.method, c.path, bytes.NewReader(c.body))
	req.Host = s.host
	if c.host != "" {
		req.Host = c.host
	}
	if c.token != "-" {
		tok := s.token
		if c.token != "" {
			tok = c.token
		}
		req.Header.Set("X-SDPP-Token", tok)
	}
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func (s *server) postJSON(t *testing.T, path string, v any, out any) int {
	t.Helper()
	body, _ := json.Marshal(v)
	rec := s.do(call{path: path, body: body})
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: bad JSON %q", path, rec.Body.String())
		}
	}
	return rec.Code
}

func (s *server) upload(t *testing.T, name string, data []byte) fileInfo {
	t.Helper()
	rec := s.do(call{path: "/api/upload?name=" + name, body: data})
	if rec.Code != http.StatusOK {
		t.Fatalf("upload %s: %d %s", name, rec.Code, rec.Body.String())
	}
	var info fileInfo
	json.Unmarshal(rec.Body.Bytes(), &info)
	return info
}

func TestSecurityChecks(t *testing.T) {
	s := testServer(t)
	cases := []struct {
		name string
		c    call
		want int
	}{
		{"index with token", call{method: "GET", path: "/?t=" + s.token, token: "-"}, 200},
		{"index without token", call{method: "GET", path: "/", token: "-"}, 403},
		{"wrong token", call{method: "GET", path: "/api/info", token: "nope"}, 403},
		{"rebinding host", call{method: "GET", path: "/api/info", host: "evil.example:49999"}, 403},
		{"localhost alias", call{method: "GET", path: "/api/info", host: "localhost:49999"}, 403},
		{"cross origin post", call{path: "/api/ping", header: map[string]string{"Origin": "http://evil.example"}}, 403},
		{"cross site post", call{path: "/api/ping", header: map[string]string{"Sec-Fetch-Site": "cross-site"}}, 403},
		{"same origin post", call{path: "/api/ping", header: map[string]string{"Origin": "http://" + testHost, "Sec-Fetch-Site": "same-origin"}}, 200},
		{"asset", call{method: "GET", path: "/assets/app.js", token: "-", header: map[string]string{}}, 403},
		{"asset with token", call{method: "GET", path: "/assets/app.js?t=" + s.token, token: "-"}, 200},
		{"no index via assets", call{method: "GET", path: "/assets/index.html"}, 404},
		{"unknown download", call{method: "GET", path: "/download/abc"}, 404},
	}
	for _, tc := range cases {
		rec := s.do(tc.c)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("%s: missing CSP", tc.name)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header set", tc.name)
		}
	}
	page := s.do(call{method: "GET", path: "/?t=" + s.token, token: "-"}).Body.String()
	if !strings.Contains(page, s.token) || strings.Contains(page, "{{TOKEN}}") {
		t.Error("index page does not carry the token")
	}
}

type signResult struct {
	signResponse
	Error string `json:"error"`
	Field string `json:"field"`
}

type verifyResult struct {
	verifyResponse
	Error string `json:"error"`
}

func TestSignVerifyRoundTrip(t *testing.T) {
	s := testServer(t)
	key := s.upload(t, "key1-private.seed", testSeed(t))
	if !key.IsKey || key.Encrypted || key.Selector != "key1" {
		t.Fatalf("key not recognised: %+v", key)
	}
	cases := []struct {
		name     string
		data     []byte
		embed    bool
		mode     string
		files    []string
		binding  string
		location string
	}{
		{"sample.png", fixture(t, "sample.png"), true, "embedded", []string{"sample-signed.png"}, "png", "embedded"},
		{"notes.txt", []byte("hello from the desktop app\n"), true, "detached", []string{"notes.txt", "notes.txt.sdpp"}, "detached", "detached"},
		{"photo.jpg", fixture(t, "sample.jpg"), false, "detached", []string{"photo.jpg", "photo.jpg.sdpp"}, "detached", "detached"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := s.upload(t, tc.name, tc.data)
			var res signResult
			code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "key": key.ID, "domain": "Example.org",
				"selector": "key1", "embed": tc.embed}, &res)
			if code != 200 {
				t.Fatalf("sign: %d %s", code, res.Error)
			}
			if res.Mode != tc.mode || len(res.Files) != len(tc.files) || res.Domain != "example.org" || res.PublicKey != testPublic {
				t.Fatalf("unexpected sign result: %+v", res.signResponse)
			}
			for i, f := range res.Files {
				if f.Name != tc.files[i] || filepath.Dir(f.Path) != s.saveDir {
					t.Fatalf("file %d: %+v", i, f)
				}
			}
			// Download the outputs through the API, then verify them as a fresh upload.
			get := func(id string) []byte {
				rec := s.do(call{method: "GET", path: "/download/" + id})
				if rec.Code != 200 {
					t.Fatalf("download: %d", rec.Code)
				}
				return rec.Body.Bytes()
			}
			signed := s.upload(t, res.Files[0].Name, get(res.Files[0].ID))
			req := map[string]any{"file": signed.ID}
			if len(res.Files) == 2 {
				if !bytes.Equal(get(res.Files[0].ID), tc.data) {
					t.Fatal("detached signing changed the original")
				}
				req["sidecar"] = s.upload(t, res.Files[1].Name, get(res.Files[1].ID)).ID
			}
			var v verifyResult
			if code := s.postJSON(t, "/api/verify", req, &v); code != 200 {
				t.Fatalf("verify: %d %s", code, v.Error)
			}
			if !v.Verified || v.Binding != tc.binding || v.Signature != tc.location || len(v.Records) != 1 {
				t.Fatalf("unexpected verify result: %+v", v.verifyResponse)
			}
			r := v.Records[0]
			if r.Status != sdpp.StatusVerifiedDNSSEC || r.Kind != "verified" || r.Domain != "example.org" || !r.OfflineValid || r.Record == "" {
				t.Fatalf("unexpected record: %+v", r)
			}

			// A tampered file must come back Invalid.
			bad := append([]byte(nil), get(res.Files[0].ID)...)
			if tc.mode == "embedded" {
				bad = append(bad[:len(bad)-1], bad[len(bad)-1]^1)
			} else {
				bad = append(bad, '!')
			}
			req["file"] = s.upload(t, tc.name, bad).ID
			s.postJSON(t, "/api/verify", req, &v)
			if v.Verified || v.Records[0].Kind != "invalid" {
				t.Fatalf("tampered file not rejected: %+v", v.Records)
			}
		})
	}
}

func TestSignErrorsAndUnsigned(t *testing.T) {
	s := testServer(t)
	file := s.upload(t, "a.txt", []byte("x"))
	var res signResult
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "domain": "example.org", "selector": "key1"}, &res); code != 400 || res.Field != "key" {
		t.Fatalf("missing key: %d %+v", code, res)
	}
	pem, err := sdpp.ExportPrivateKey(ed25519.NewKeyFromSeed(testSeed(t)), []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	key := s.upload(t, "press1-private.pem", []byte(pem))
	if !key.Encrypted || key.Selector != "press1" {
		t.Fatalf("encrypted key not detected: %+v", key)
	}
	body := map[string]any{"file": file.ID, "key": key.ID, "domain": "example.org", "selector": "key1"}
	if code := s.postJSON(t, "/api/sign", body, &res); code != 400 || res.Field != "passphrase" {
		t.Fatalf("missing passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "wrong passphrase"
	if code := s.postJSON(t, "/api/sign", body, &res); code != 400 || res.Field != "passphrase" {
		t.Fatalf("wrong passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "correct horse"
	body["domain"] = ""
	if code := s.postJSON(t, "/api/sign", body, &res); code != 400 || res.Field != "domain" {
		t.Fatalf("missing domain: %d %+v", code, res)
	}
	body["domain"] = "example.org"
	if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || res.Mode != "detached" {
		t.Fatalf("sign with passphrase: %d %+v", code, res)
	}

	var v verifyResult
	plain := s.upload(t, "plain.png", fixture(t, "sample.png"))
	if code := s.postJSON(t, "/api/verify", map[string]any{"file": plain.ID}, &v); code != 200 {
		t.Fatalf("verify unsigned: %d %s", code, v.Error)
	}
	if v.Verified || v.Signature != "none" || v.Records[0].Status != sdpp.StatusUnsigned {
		t.Fatalf("unsigned: %+v", v.verifyResponse)
	}
}

func TestSignNextToPickedFile(t *testing.T) {
	s := testServer(t)
	dir := t.TempDir()
	orig := filepath.Join(dir, "report.txt")
	os.WriteFile(orig, []byte("v1"), 0o644)
	e := &entry{name: "report.txt", path: orig}
	s.addEntry(e)
	key := s.upload(t, "key1.seed", testSeed(t))
	body := map[string]any{"file": e.id, "key": key.ID, "domain": "example.org", "selector": "key1", "embed": true}
	var res signResult
	if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || !res.NextTo || len(res.Files) != 2 || res.Files[0].Path != orig {
		t.Fatalf("sign next to: %d %+v", code, res)
	}
	// Signing again appends to the current sidecar instead of creating a second one.
	if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || !res.Updated || res.RecordCount != 2 {
		t.Fatalf("second signature: %d %+v", code, res)
	}
	var v verifyResult
	s.postJSON(t, "/api/verify", map[string]any{"file": e.id}, &v)
	if !v.Verified || len(v.Records) != 2 || v.SidecarName != "report.txt.sdpp" {
		t.Fatalf("verify next to: %+v", v.verifyResponse)
	}
	if rec := s.do(call{path: "/api/reveal", body: []byte(`{"path":"C:\\Windows\\win.ini"}`)}); rec.Code != 400 {
		t.Fatalf("reveal of an unknown path allowed: %d", rec.Code)
	}
}

func TestKeygenAndCheckDomain(t *testing.T) {
	s := testServer(t)
	var short apiError
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "passphrase": "short"}, &short); code != 400 || short.Field != "passphrase" {
		t.Fatalf("short passphrase: %d %+v", code, short)
	}
	var k map[string]any
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "Example.com", "selector": "press1", "passphrase": "a long passphrase"}, &k); code != 200 {
		t.Fatalf("keygen: %d %v", code, k)
	}
	path := k["path"].(string)
	if filepath.Base(path) != "press1-private.pem" || k["dnsName"] != "press1._sdpp.example.com" {
		t.Fatalf("keygen result: %v", k)
	}
	pem, _ := os.ReadFile(path)
	key, err := sdpp.LoadPrivateKey(pem, []byte("a long passphrase"))
	if err != nil || !isEncryptedKey(pem) {
		t.Fatalf("saved key: %v", err)
	}
	pub := k["publicKey"].(string)
	if k["txt"] != sdpp.KeyPrefix+pub || !strings.Contains(k["httpsBody"].(string), pub) {
		t.Fatalf("published forms: %v", k)
	}
	if rec := s.do(call{method: "GET", path: "/download/" + k["httpsId"].(string)}); rec.Code != 200 || !strings.Contains(rec.Body.String(), pub) {
		t.Fatalf("https file download: %d", rec.Code)
	}
	_ = key

	published := ""
	state := "insecure"
	s.lookupKey = func(domain, selector, resolver string) (sdpp.Answer, error) {
		if published == "" {
			return sdpp.Answer{State: state}, nil
		}
		return sdpp.Answer{TXT: []string{sdpp.KeyPrefix + published}, State: state}, nil
	}
	httpsKey := ""
	s.fetchHTTPSKey = func(domain, selector string) ([]byte, error) {
		if httpsKey == "" {
			return nil, io.EOF
		}
		return base64.StdEncoding.DecodeString(httpsKey)
	}
	check := func() map[string]any {
		var out map[string]any
		if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": "example.com", "selector": "press1", "publicKey": pub}, &out); code != 200 {
			t.Fatalf("check: %d %v", code, out)
		}
		return out
	}
	steps := []struct {
		published, httpsKey, state, kind, title string
	}{
		{"", "", "insecure", "other", "No key published yet"},
		{testPublic, "", "secure", "invalid", "A different key is published"},
		{pub, "", "insecure", "other", "Almost there: publish the HTTPS key file"},
		{pub, pub, "insecure", "verified", "Ready: Verified (DNS + HTTPS)"},
		{pub, "", "secure", "verified", "Ready: Verified (DNSSEC)"},
	}
	for _, st := range steps {
		published, httpsKey, state = st.published, st.httpsKey, st.state
		out := check()
		if out["kind"] != st.kind || out["title"] != st.title {
			t.Errorf("published=%v https=%v state=%s: got %v / %v", st.published != "", st.httpsKey != "", st.state, out["kind"], out["title"])
		}
	}
}

func TestIdle(t *testing.T) {
	s := testServer(t)
	now := s.lastPing
	if s.idle(now, 0, 0) {
		t.Fatal("idle before the first ping")
	}
	s.do(call{path: "/api/ping"})
	if rec := s.do(call{path: "/api/bye?t=" + s.token, token: "-"}); rec.Code != http.StatusNoContent {
		t.Fatalf("bye: %d", rec.Code)
	}
	s.mu.Lock()
	s.lastPing = s.lastPing.Add(-time.Second)
	bye := s.byeAt
	s.mu.Unlock()
	if s.idle(bye.Add(10e9), 20e9, 300e9) || !s.idle(bye.Add(30e9), 20e9, 300e9) {
		t.Fatal("bye grace period not honoured")
	}
	s.do(call{path: "/api/ping"})
	s.mu.Lock()
	last := s.lastPing
	s.mu.Unlock()
	if s.idle(last.Add(30e9), 20e9, 300e9) {
		t.Fatal("ping after bye should keep the app alive")
	}
}
