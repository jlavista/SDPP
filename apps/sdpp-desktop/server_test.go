//go:build !cli

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"hash/crc32"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const testHost = "127.0.0.1:49999"

// testServer returns a server that saves into temporary folders and looks keys up in a
// DNSSEC-signed fake zone.
func testServer(t *testing.T) (*server, *zone) {
	t.Helper()
	s := newServer(testHost)
	s.saveDir = t.TempDir()
	s.keysDir = filepath.Join(t.TempDir(), "keys")
	z := newZone("secure")
	s.lookupTXT, s.fetchHTTPSKey = z.lookupTXT, z.fetchHTTPSKey
	return s, z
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

func (s *server) download(t *testing.T, id string) []byte {
	t.Helper()
	rec := s.do(call{method: "GET", path: "/download/" + id})
	if rec.Code != 200 {
		t.Fatalf("download: %d", rec.Code)
	}
	return rec.Body.Bytes()
}

// uploadKey uploads the key file of key for selector._sdpp.domain (encrypted with passphrase unless it is empty).
func (s *server) uploadKey(t *testing.T, key *sdpp.PrivateKey, domain, selector, passphrase string) fileInfo {
	t.Helper()
	var pass []byte
	if passphrase != "" {
		pass = []byte(passphrase)
	}
	return s.upload(t, "key%20(1).pem", keyText(t, key, domain, selector, pass))
}

func TestSecurityChecks(t *testing.T) {
	s, _ := testServer(t)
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
	if !strings.Contains(page, s.token) || strings.Contains(page, "{{TOKEN}}") || strings.Contains(page, "25519") {
		t.Error("the index page does not carry the token, or mentions Ed25519")
	}
	for _, asset := range []string{"app.js", "app.css"} {
		if body := s.do(call{method: "GET", path: "/assets/" + asset}).Body.String(); strings.Contains(body, "25519") {
			t.Errorf("%s mentions Ed25519", asset)
		}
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
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, "example.org", "key1", keyLine(t, k))
	key := s.uploadKey(t, k, "example.org", "key1", "")
	if !key.IsKey || key.Encrypted || key.SignsFor != "key1._sdpp.example.org" || key.Name != "key (1).pem" {
		t.Fatalf("key not recognised: %+v", key)
	}
	cases := []struct {
		name      string
		data      []byte
		embed     bool
		mode      string
		files     []string
		binding   string
		signature string
	}{
		{"sample.png", fixture(t, "sample.png"), true, "embedded", []string{"sample-signed.png"}, "png", "embedded"},
		{"notes.txt", []byte("hello from the desktop app\n"), true, "detached", []string{"notes.txt", "notes.txt.sdpp"}, "detached", "detached"},
		{"photo.jpg", fixture(t, "sample.jpg"), false, "detached", []string{"photo.jpg", "photo.jpg.sdpp"}, "detached", "detached"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := s.upload(t, tc.name, tc.data)
			var res signResult
			code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "key": key.ID, "embed": tc.embed, "timestamp": false}, &res)
			if code != 200 {
				t.Fatalf("sign: %d %s", code, res.Error)
			}
			if res.Mode != tc.mode || len(res.Files) != len(tc.files) || res.Domain != "example.org" || res.DNSName != "key1._sdpp.example.org" ||
				res.Algorithm != "mldsa87" || res.AlgorithmLabel != "ML-DSA-87, post-quantum signature" || res.TimestampRequested ||
				res.Timestamp != nil || len(res.Warnings) != 0 || res.RecordCount != 1 ||
				!strings.HasPrefix(res.Records, "v=1; a=mldsa87; d=example.org; s=key1; ") {
				t.Fatalf("unexpected sign result: %+v", res.signResponse)
			}
			for i, f := range res.Files {
				if f.Name != tc.files[i] || filepath.Dir(f.Path) != s.saveDir {
					t.Fatalf("file %d: %+v", i, f)
				}
			}
			// Download the outputs through the API, then verify them as a fresh upload.
			signed := s.upload(t, res.Files[0].Name, s.download(t, res.Files[0].ID))
			req := map[string]any{"file": signed.ID}
			if len(res.Files) == 2 {
				if !bytes.Equal(s.download(t, res.Files[0].ID), tc.data) {
					t.Fatal("detached signing changed the original")
				}
				req["sidecar"] = s.upload(t, res.Files[1].Name, s.download(t, res.Files[1].ID)).ID
			}
			var v verifyResult
			if code := s.postJSON(t, "/api/verify", req, &v); code != 200 {
				t.Fatalf("verify: %d %s", code, v.Error)
			}
			if !v.Verified || v.Binding != tc.binding || v.Signature != tc.signature || len(v.Records) != 1 || v.KeyLookups != 1 {
				t.Fatalf("unexpected verify result: %+v", v.verifyResponse)
			}
			r := v.Records[0]
			if r.Status != sdpp.StatusVerifiedDNSSEC || r.Kind != "verified" || r.Domain != "example.org" || r.Algorithm != "mldsa87" ||
				r.AlgorithmLabel != "ML-DSA-87, post-quantum signature" || !r.OfflineValid || r.Record == "" || r.TimeStatus != "absent" ||
				!slices.Contains(r.Details, detailRow{"Algorithm", "ML-DSA-87, post-quantum signature"}) {
				t.Fatalf("unexpected record: %+v", r)
			}

			req["expectedDomain"] = "other.example.org"
			var mismatch verifyResult
			if s.postJSON(t, "/api/verify", req, &mismatch) != 200 || mismatch.Verified || !mismatch.DomainMismatch {
				t.Fatalf("expected exact domain mismatch: %+v", mismatch)
			}
			req["expectedDomain"] = "example.org"
			var matched verifyResult
			if s.postJSON(t, "/api/verify", req, &matched) != 200 || !matched.Verified || matched.DomainMismatch {
				t.Fatalf("expected domain match: %+v", matched)
			}

			// A tampered file must come back Invalid.
			bad := s.download(t, res.Files[0].ID)
			if tc.mode == "embedded" {
				bad = tamperPNG(t, bad)
			} else {
				bad = append(bad, '!')
			}
			req["file"] = s.upload(t, tc.name, bad).ID
			req["expectedDomain"] = "other.example.org"
			var tv verifyResult
			s.postJSON(t, "/api/verify", req, &tv)
			if !tv.DomainMismatch {
				t.Fatal("expected-domain must check invalid records too")
			}
			if tv.Verified || len(tv.Records) != 1 || tv.Records[0].Status != sdpp.StatusInvalid || tv.Records[0].Kind != "invalid" ||
				tv.Records[0].Reason != "Content digest mismatch" {
				t.Fatalf("tampered file not rejected: %+v", tv.Records)
			}
		})
	}
}

// tamperPNG changes one byte of the image data, keeping every chunk well formed.
func tamperPNG(t *testing.T, png []byte) []byte {
	t.Helper()
	out := append([]byte(nil), png...)
	for pos := 8; pos+12 <= len(out); {
		n := int(binary.BigEndian.Uint32(out[pos:]))
		end := pos + 12 + n
		if end > len(out) {
			break
		}
		if string(out[pos+4:pos+8]) == "IDAT" && n > 0 {
			out[pos+8] ^= 1
			binary.BigEndian.PutUint32(out[end-4:], crc32.ChecksumIEEE(out[pos+4:end-4]))
			return out
		}
		pos = end
	}
	t.Fatal("no IDAT chunk in the PNG")
	return nil
}

// Timestamps are on by default: DigiCert, then Sectigo; a failure is only a warning.
func TestSignTimestamps(t *testing.T) {
	n := newFakeTSANet(t)
	n.serve(sectigo, testTSA(t, "rsa"))
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA65)
	z.publish(t, "example.org", "key1", keyLine(t, k))
	key := s.uploadKey(t, k, "example.org", "key1", "")
	sign := func(extra map[string]any) (int, signResult) {
		t.Helper()
		body := map[string]any{"file": s.upload(t, "a.txt", []byte("a\n")).ID, "key": key.ID}
		maps.Copy(body, extra)
		var res signResult
		return s.postJSON(t, "/api/sign", body, &res), res
	}
	code, res := sign(nil)
	if code != 200 || !res.TimestampRequested || res.Timestamp == nil || res.Timestamp.URL != sectigo ||
		!strings.Contains(res.Timestamp.Authority, "SDPP Test TSA") || res.Timestamp.Text != formatTime(res.Timestamp.Time) ||
		res.Timestamp.NotAfterText == "" || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "No lasting DNSSEC proof") {
		t.Fatalf("sign: %d %+v", code, res)
	}
	sameCalls(t, "sign", n.callLog(), digicert, sectigo)
	req := map[string]any{"file": s.upload(t, "a.txt", []byte("a\n")).ID, "sidecar": s.upload(t, "a.txt.sdpp", s.download(t, res.Files[1].ID)).ID}
	var v verifyResult
	if s.postJSON(t, "/api/verify", req, &v); !v.Verified || v.Records[0].TimeStatus != "trusted" || v.Records[0].Tokens != 1 ||
		len(v.Records[0].Proofs) != 1 || v.Records[0].Proofs[0].TimestampTrust != res.Timestamp.TimestampTrust ||
		res.Timestamp.TrustSource != "user-supplied" || len(res.Timestamp.AnchorSHA256) != 64 ||
		v.Records[0].TrustedTime != res.Timestamp.Text || v.Records[0].RenewBefore != res.Timestamp.NotAfterText {
		t.Errorf("verify: %+v", v.Records)
	}
	req["tsaRoots"] = "none"
	var nv verifyResult
	if s.postJSON(t, "/api/verify", req, &nv); !nv.Verified || nv.Records[0].TimeStatus != "not checked" || nv.Records[0].TrustedTime != "" {
		t.Errorf("verify without roots: %+v", nv.Records)
	}

	evidence := map[string]any{"file": req["file"], "sidecar": req["sidecar"], "record": 1, "line": v.Records[0].Record, "renew": true}
	var saved map[string]string
	n.reset()
	if code := s.postJSON(t, "/api/verification-evidence", evidence, &saved); code != 400 || len(n.callLog()) != 0 {
		t.Fatalf("renewal without consent: %d", code)
	}
	evidence["confirm"] = true
	if code := s.postJSON(t, "/api/verification-evidence", evidence, &saved); code != 200 || saved["renewBefore"] == "" ||
		!bytes.HasPrefix(s.download(t, saved["id"]), []byte(v.Records[0].Record+"; tst=")) {
		t.Fatalf("renewal did not keep the original signature and timestamp: %d %v", code, saved)
	}

	n.reset()
	n.serve(sectigo, testTSA(t, "rsa"), tsaStep{status: 400})
	code, res = sign(map[string]any{"noDnsEvidence": true})
	if code != 200 || res.Timestamp != nil || len(res.Files) != 2 || len(res.Warnings) != 1 ||
		!strings.HasPrefix(res.Warnings[0], "No trusted timestamp was added: no timestamp authority answered (") ||
		!strings.HasSuffix(res.Warnings[0], ". The signature is valid without one; to add one later, run: sdpp timestamp \""+res.Files[1].Path+"\" --in-place") ||
		!fileExists(res.Files[1].Path) {
		t.Errorf("failed timestamp: %d %+v", code, res)
	}

	n.reset()
	n.serve("https://tsa.example/tsr", testTSA(t, "rsa"))
	if code, res := sign(map[string]any{"tsaUrl": "https://tsa.example/tsr"}); code != 200 || res.Timestamp == nil ||
		res.Timestamp.URL != "https://tsa.example/tsr" {
		t.Errorf("tsaUrl: %d %+v", code, res)
	}
	sameCalls(t, "tsaUrl", n.callLog(), "https://tsa.example/tsr")
	n.reset()
	if code, res := sign(map[string]any{"tsaUrl": "ftp://tsa.example"}); code != 400 || res.Field != "tsa" || len(n.callLog()) != 0 {
		t.Errorf("bad tsaUrl: %d %+v", code, res)
	}
	if code, res := sign(map[string]any{"timestamp": false}); code != 200 || res.TimestampRequested || res.Timestamp != nil ||
		len(res.Warnings) != 0 || len(n.callLog()) != 0 {
		t.Errorf("no timestamp: %d %+v", code, res)
	}
}

func TestSignErrors(t *testing.T) {
	s, _ := testServer(t)
	file := s.upload(t, "a.txt", []byte("x"))
	sign := func(body map[string]any) (int, signResult) {
		t.Helper()
		var res signResult
		body["file"], body["timestamp"] = file.ID, false
		return s.postJSON(t, "/api/sign", body, &res), res
	}
	if code, res := sign(map[string]any{}); code != 400 || res.Field != "key" ||
		res.Error != "Choose your private key file (.pem)" {
		t.Errorf("missing key: %d %+v", code, res)
	}
	key := s.uploadKey(t, newKey(t, sdpp.AlgorithmMLDSA87), "example.org", "press1", "correct horse")
	if !key.IsKey || !key.Encrypted || key.SignsFor != "press1._sdpp.example.org" {
		t.Fatalf("encrypted key not detected: %+v", key)
	}
	body := map[string]any{"key": key.ID}
	if code, res := sign(body); code != 400 || res.Field != "passphrase" || res.Error != "This key is protected with a passphrase. Enter it to sign" {
		t.Errorf("missing passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "wrong passphrase"
	if code, res := sign(body); code != 400 || res.Field != "passphrase" || res.Error != "Wrong passphrase, or the key file is not supported" {
		t.Errorf("wrong passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "correct horse"
	if code, res := sign(map[string]any{"key": key.ID, "passphrase": "correct horse", "source": "not a uri"}); code != 400 || res.Field != "source" {
		t.Errorf("bad source: %d %+v", code, res)
	}
	// A request cannot name another signer.
	body["domain"], body["selector"] = "example.net", "other"
	if code, res := sign(body); code != 200 || res.Mode != "detached" || res.Algorithm != "mldsa87" || res.Domain != "example.org" ||
		res.Selector != "press1" {
		t.Errorf("sign with passphrase: %d %+v", code, res)
	}

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	unlabeled := s.upload(t, "Legacy.pem", edPEM)
	if unlabeled.IsKey || !strings.HasPrefix(unlabeled.KeyProblem, `The key file must begin with the lines "SDPP-Domain: <domain>"`) {
		t.Errorf("unlabeled key: %+v", unlabeled)
	}
	if code, res := sign(map[string]any{"key": unlabeled.ID}); code != 400 || res.Field != "key" ||
		!strings.HasPrefix(res.Error, `Legacy.pem: The key file must begin with the lines "SDPP-Domain: <domain>"`) {
		t.Errorf("unlabeled key: %d %+v", code, res)
	}
	ed := s.upload(t, "Legacy.pem", append([]byte("SDPP-Domain: example.org\nSDPP-Selector: key1\n\n"), edPEM...))
	if code, res := sign(map[string]any{"key": ed.ID}); code != 400 || res.Field != "key" ||
		res.Error != "Legacy.pem is not an ML-DSA key. SDPP signs with ML-DSA-87 or ML-DSA-65 keys only: create one in Keys" {
		t.Errorf("Ed25519 key: %d %+v", code, res)
	}
}

// The app checks the published key before it signs, unless DNS evidence or timestamps are off, and a
// refused key leaves nothing behind.
func TestSignChecksPublishedKey(t *testing.T) {
	newFakeTSANet(t)
	s, _ := testServer(t)
	key := s.uploadKey(t, newKey(t, sdpp.AlgorithmMLDSA65), "example.org", "key1", "")
	folder := t.TempDir()
	writeFile(t, filepath.Join(folder, "a.txt"), []byte("a"))
	calls := setSignLookup(t, func() (sdpp.Answer, error) {
		return sdpp.Answer{TXT: []string{keyLine(t, newKey(t, sdpp.AlgorithmMLDSA65))}, State: "secure"}, nil
	})
	request := func(path string, extra map[string]any) (int, apiError) {
		t.Helper()
		body := map[string]any{"file": s.upload(t, "a.txt", []byte("a")).ID, "folder": folder, "key": key.ID}
		maps.Copy(body, extra)
		var e apiError
		return s.postJSON(t, path, body, &e), e
	}
	for i, path := range []string{"/api/sign", "/api/sign-folder"} {
		if code, e := request(path, nil); code != 400 || e.Field != "key" || *calls != i+1 ||
			e.Error != "DNS has a different key at key1._sdpp.example.org. Nothing was signed" {
			t.Errorf("%s: %d %+v, %d lookups", path, code, e, *calls)
		}
	}
	for _, dir := range []string{s.saveDir, folder} {
		if found, _ := filepath.Glob(filepath.Join(dir, "*.sdpp")); len(found) != 0 {
			t.Errorf("a refused key wrote %v", found)
		}
	}
	for _, off := range []map[string]any{{"timestamp": false}, {"noDnsEvidence": true}} {
		if code, e := request("/api/sign", off); code != 200 || *calls != 2 {
			t.Errorf("%v: %d %+v, %d lookups", off, code, e, *calls)
		}
	}
	setSignLookup(t, func() (sdpp.Answer, error) { return sdpp.Answer{}, errOffline })
	if _, e := request("/api/sign", nil); e.Error != "DNS could not confirm the key for key1._sdpp.example.org (network disabled in tests). "+
		"Nothing was signed. To sign without checking DNS, turn off “Include DNSSEC evidence”" {
		t.Errorf("DNS failure: %+v", e)
	}
}

// The app signs with the key it showed, even if the file on disk is replaced afterwards.
func TestPickedKeyIsPinned(t *testing.T) {
	s, _ := testServer(t)
	var k keygenResponse
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "passphrase": "a long passphrase"}, &k); code != 200 {
		t.Fatalf("keygen: %d", code)
	}
	writeKey(t, k.Path, newKey(t, sdpp.AlgorithmMLDSA65), "example.net", "other")
	var res signResult
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": s.upload(t, "a.txt", []byte("a")).ID, "key": k.KeyID,
		"passphrase": "a long passphrase", "timestamp": false}, &res); code != 200 || res.DNSName != "press1._sdpp.example.com" || res.Algorithm != "mldsa87" {
		t.Errorf("sign: %d %+v", code, res)
	}
}

func TestVerifyUnsignedAndUnreadable(t *testing.T) {
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, "example.org", "key1", keyLine(t, k))
	var v verifyResult
	plain := s.upload(t, "plain.png", fixture(t, "sample.png"))
	if code := s.postJSON(t, "/api/verify", map[string]any{"file": plain.ID}, &v); code != 200 {
		t.Fatalf("verify unsigned: %d %s", code, v.Error)
	}
	if v.Verified || v.Signature != "none" || v.Binding != "png" || v.BindingLabel != "PNG image" || v.Records[0].Status != sdpp.StatusUnsigned {
		t.Errorf("unsigned: %+v", v.verifyResponse)
	}
	if plain.Signed != "" || plain.Format != "png" {
		t.Errorf("unsigned upload: %+v", plain)
	}

	signed, err := sdpp.SignEmbedded(fixture(t, "sample.png"), "example.org", "key1", k, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info := s.upload(t, "signed.png", signed); info.Signed != "embedded" {
		t.Errorf("signed upload: %+v", info)
	}
	bad := s.upload(t, "bad.png", duplicateSDPPChunk(t, signed))
	if code := s.postJSON(t, "/api/verify", map[string]any{"file": bad.ID}, &v); code != 200 || v.Verified || v.Signature != "unreadable" ||
		v.Binding != "png" || len(v.Records) != 1 || v.Records[0].Status != sdpp.StatusInvalid || v.Records[0].Kind != "invalid" {
		t.Errorf("malformed: %d %+v", code, v.verifyResponse)
	}
}

func TestSignNextToPickedFile(t *testing.T) {
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, "example.org", "key1", keyLine(t, k))
	dir := t.TempDir()
	orig := writeFile(t, filepath.Join(dir, "report.txt"), []byte("v1"))
	e := &entry{name: "report.txt", path: orig}
	s.addEntry(e)
	key := s.uploadKey(t, k, "example.org", "key1", "")
	body := map[string]any{"file": e.id, "key": key.ID, "embed": true, "timestamp": false}
	var res signResult
	if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || !res.NextTo || res.Folder != dir || len(res.Files) != 2 ||
		res.Files[0].Path != orig || res.Files[1].Path != orig+".sdpp" || res.Updated || len(res.Warnings) != 0 {
		t.Fatalf("sign next to: %d %+v", code, res)
	}
	// A second signer appends to the current sidecar instead of creating another one.
	k2 := newKey(t, sdpp.AlgorithmMLDSA65)
	z.publish(t, "example.net", "press", keyLine(t, k2))
	key2 := s.uploadKey(t, k2, "example.net", "press", "")
	var res2 signResult
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": e.id, "key": key2.ID, "timestamp": false}, &res2); code != 200 || !res2.Updated || res2.RecordCount != 2 || len(res2.Files) != 2 || res2.Files[1].Path != orig+".sdpp" {
		t.Fatalf("second signature: %d %+v", code, res2)
	}
	if string(mustRead(t, orig)) != "v1" || fileExists(filepath.Join(dir, "report-2.txt")) {
		t.Error("the picked original was changed or copied")
	}
	var v verifyResult
	s.postJSON(t, "/api/verify", map[string]any{"file": e.id}, &v)
	if !v.Verified || len(v.Records) != 2 || v.SidecarName != "report.txt.sdpp" || v.Signature != "detached" ||
		v.Records[0].Domain != "example.org" || v.Records[1].Domain != "example.net" || v.Records[1].Kind != "verified" {
		t.Fatalf("verify next to: %+v", v.verifyResponse)
	}

	png := writeFile(t, filepath.Join(dir, "photo.png"), fixture(t, "sample.png"))
	pe := &entry{name: "photo.png", path: png}
	s.addEntry(pe)
	body["file"] = pe.id
	for _, want := range []string{"photo-signed.png", "photo-signed-2.png"} {
		var res signResult
		if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || res.Mode != "embedded" || len(res.Files) != 1 ||
			res.Files[0].Path != filepath.Join(dir, want) || res.FormatLabel != "PNG image" || res.Format != "png" {
			t.Fatalf("embed next to: %d %+v", code, res)
		}
	}
	if !bytes.Equal(mustRead(t, png), fixture(t, "sample.png")) || fileExists(png+".sdpp") {
		t.Error("the picked original was changed")
	}

	if rec := s.do(call{path: "/api/reveal", body: []byte(`{"path":"C:\\Windows\\win.ini"}`)}); rec.Code != 400 {
		t.Fatalf("reveal of an unknown path allowed: %d", rec.Code)
	}
	if rec := s.do(call{path: "/api/save-as", body: []byte(`{"id":"nope"}`)}); rec.Code != 400 || !strings.Contains(rec.Body.String(), "Unknown file") {
		t.Fatalf("save-as of an unknown result: %d %s", rec.Code, rec.Body)
	}
	if rec := s.do(call{path: "/api/save-as", body: []byte(`{"id":"` + res.Files[0].ID + `"}`)}); rec.Code != 400 || !strings.Contains(rec.Body.String(), "not available") {
		t.Fatalf("save-as without native dialogs: %d %s", rec.Code, rec.Body)
	}
}

func TestSignFolderAPI(t *testing.T) {
	s, _ := testServer(t)
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	b := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.net", "press")
	folder := filepath.Join(dir, "media")
	photo := writeFile(t, filepath.Join(folder, "photo.jpg"), fixture(t, "sample.jpg"))
	image := writeFile(t, filepath.Join(folder, "image.png"), fixture(t, "sample.png"))
	notes := writeFile(t, filepath.Join(folder, "notes.txt"), []byte("notes"))
	if code, _, errs := runCLI(t, "", argv("sign", photo, b.opts(), "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}
	key := s.uploadKey(t, a.key, "example.org", "key1", "")
	body := map[string]any{"folder": folder, "key": key.ID, "embed": true, "timestamp": false}
	signFolder := func(body map[string]any) (int, signFolderResponse) {
		t.Helper()
		var res signFolderResponse
		return s.postJSON(t, "/api/sign-folder", body, &res), res
	}
	if code, res := signFolder(body); code != 200 || res.Error != "" || res.Detached || res.Domain != "example.org" ||
		!slices.Equal(res.Written, []string{image, notes + ".sdpp", photo + ".sdpp"}) || len(res.Files) != 3 || res.TimestampRequested ||
		!slices.Equal(res.Warnings, []string{photo + ": photo.jpg.sdpp holds other signers' signatures, which embedding would invalidate by " +
			"changing the file; signing in photo.jpg.sdpp instead"}) {
		t.Fatalf("sign-folder: %d %+v", code, res)
	}
	if code, res := signFolder(body); code != 200 || len(res.Written) != 0 || len(res.Warnings) != 0 {
		t.Errorf("second run: %d %+v", code, res)
	}
	var e apiError
	if code := s.postJSON(t, "/api/sign-folder", map[string]any{"key": key.ID}, &e); code != 400 ||
		e.Field != "folder" || e.Error != "Choose the folder to sign" {
		t.Errorf("no folder: %d %+v", code, e)
	}
	if code := s.postJSON(t, "/api/sign-folder", map[string]any{"folder": notes, "key": key.ID}, &e); code != 400 ||
		e.Field != "folder" || e.Error != notes+" is not a folder" {
		t.Errorf("a file: %d %+v", code, e)
	}

	// Timestamps: one per new file, at least 15 s apart at Sectigo; failures are one warning.
	n := newFakeTSANet(t)
	n.serve(sectigo, testTSA(t, "rsa"))
	other := filepath.Join(dir, "other")
	for _, name := range []string{"1.txt", "2.txt"} {
		writeFile(t, filepath.Join(other, name), []byte(name))
	}
	body = map[string]any{"folder": other, "key": key.ID, "noDnsEvidence": true}
	if code, res := signFolder(body); code != 200 || !res.Detached || !res.TimestampRequested || res.Timestamped != 2 ||
		len(res.Files) != 2 || res.Files[0].Timestamp == nil || res.Files[1].Timestamp == nil || len(res.Warnings) != 0 {
		t.Fatalf("timestamped folder: %d %+v", code, res)
	}
	sameCalls(t, "sign-folder", n.callLog(), digicert, sectigo, sectigo)
	sameSleeps(t, "sign-folder", n.sleepLog(), 15*time.Second)
	for _, name := range []string{"3.txt", "4.txt"} {
		writeFile(t, filepath.Join(other, name), []byte(name))
	}
	n.serve(sectigo, testTSA(t, "rsa"), tsaStep{status: 400}, tsaStep{status: 400})
	if code, res := signFolder(body); code != 200 || len(res.Written) != 2 || res.Timestamped != 0 ||
		len(res.Warnings) != 2 || !strings.Contains(res.Warnings[0], "3.txt.sdpp: no timestamp was added") ||
		!strings.Contains(res.Warnings[1], "4.txt.sdpp: no timestamp was added") {
		t.Errorf("failed timestamps: %d %+v", code, res)
	}
}

func TestKeygenAPI(t *testing.T) {
	s, _ := testServer(t)
	var e apiError
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "passphrase": "short"}, &e); code != 400 ||
		e.Field != "passphrase" || e.Error != "Choose a passphrase of at least 8 characters" {
		t.Errorf("short passphrase: %d %+v", code, e)
	}
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "alg": "ed25519",
		"passphrase": "a long passphrase"}, &e); code != 400 || e.Field != "alg" || e.Error != "Choose ML-DSA-87 or ML-DSA-65" {
		t.Errorf("Ed25519: %d %+v", code, e)
	}
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "passphrase": "a long passphrase"}, &e); code != 400 ||
		e.Field != "selector" {
		t.Errorf("no selector: %d %+v", code, e)
	}
	var raw json.RawMessage
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "Example.com", "selector": "Press1", "passphrase": "a long passphrase"}, &raw); code != 200 {
		t.Fatalf("keygen: %d %s", code, raw)
	}
	checkKeys(t, "keygen", raw, "keyId", "keyName", "encrypted", "path", "folder", "files", "algorithm", "algorithmName", "algorithmLabel", "domain",
		"selector", "signsFor", "dnsName", "txt", "zoneLine", "httpsUrl", "httpsBody", "revocation", "ph", "httpsRevocation")
	var k keygenResponse
	json.Unmarshal(raw, &k)
	pemText := mustRead(t, k.Path)
	saved, err := sdpp.LoadKeyFile(pemText, []byte("a long passphrase"))
	if err != nil || saved.Domain != "example.com" || saved.Selector != "press1" || !bytes.Contains(pemText, []byte("\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n")) {
		t.Fatalf("saved key: %+v %v", saved, err)
	}
	line := keyLine(t, saved.Key)
	ph, _ := sdpp.KeyFingerprint(saved.Key.PublicKey())
	stem, _ := sdpp.KeyFileStem(ph)
	body, _ := sdpp.HTTPSKeyFile(saved.Key.PublicKey(), "example.com", "press1")
	if k.KeyName != "press1.pem" || k.Path != filepath.Join(s.keysDir, "press1.pem") || k.Folder != s.keysDir || k.Algorithm != "mldsa87" ||
		k.AlgorithmName != "ML-DSA-87" || k.AlgorithmLabel != "ML-DSA-87, post-quantum signature" || k.Domain != "example.com" ||
		k.Selector != "press1" || k.SignsFor != "press1._sdpp.example.com" || k.DNSName != "press1._sdpp.example.com" || k.TXT != line || !strings.HasPrefix(line, "v=SDPP1; a=mldsa87; ph=") ||
		k.ZoneLine != `press1._sdpp.example.com. IN TXT "`+line+`"` || k.HTTPSURL != "https://example.com/.well-known/sdpp/"+stem+".json" ||
		k.HTTPSBody != body || k.PH != ph || k.Tombstone != `{"v":"SDPP1","d":"example.com","s":"press1","a":"mldsa87","ph":""}`+"\n" ||
		k.Revocation != "v=SDPP1; a=mldsa87; ph=" {
		t.Errorf("keygen result: %s", raw)
	}
	roles := []string{}
	for _, f := range k.Files {
		roles = append(roles, f.Role+" "+f.Name)
	}
	if !slices.Equal(roles, []string{"private press1.pem", "record " + stem + ".json"}) ||
		string(s.download(t, k.Files[1].ID)) != body {
		t.Errorf("key files: %v", roles)
	}

	// The new key can sign at once; a second key with the same selector does not overwrite it.
	var res signResult
	file := s.upload(t, "a.txt", []byte("a"))
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "key": k.KeyID, "passphrase": "a long passphrase",
		"timestamp": false}, &res); code != 200 || res.DNSName != "press1._sdpp.example.com" {
		t.Errorf("sign with the new key: %d %+v", code, res)
	}
	var k2 keygenResponse
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "alg": "mldsa65",
		"passphrase": "a long passphrase"}, &k2); code != 400 || fileExists(filepath.Join(s.keysDir, "press1-2.pem")) {
		t.Errorf("second key: %d %+v", code, k2)
	}
	if !bytes.Equal(mustRead(t, k.Path), pemText) {
		t.Error("the first key was overwritten")
	}
}

func TestLoadKeyAndExportWebFilesAPI(t *testing.T) {
	s, _ := testServer(t)
	var k keygenResponse
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1",
		"passphrase": "a long passphrase"}, &k); code != 200 {
		t.Fatalf("keygen: %d", code)
	}
	// Load an existing encrypted key into the wizard.
	var e apiError
	if code := s.postJSON(t, "/api/load-key", map[string]any{"key": k.KeyID, "passphrase": "wrong"}, &e); code != 400 || e.Field != "passphrase" {
		t.Errorf("wrong passphrase: %d %+v", code, e)
	}
	var loaded keygenResponse
	if code := s.postJSON(t, "/api/load-key", map[string]any{"key": k.KeyID, "passphrase": "a long passphrase"}, &loaded); code != 200 ||
		!loaded.Encrypted || loaded.Domain != "example.com" || loaded.Selector != "press1" || loaded.SignsFor != k.SignsFor ||
		loaded.TXT != k.TXT || loaded.HTTPSBody != k.HTTPSBody || loaded.DNSName != k.DNSName || len(loaded.Files) != 1 {
		t.Fatalf("load-key: %d %+v", code, loaded)
	}

	if res := s.do(call{method: "GET", path: "/download/" + loaded.Files[0].ID}); res.Header().Get("Content-Type") != "application/json" || res.Body.String() != k.HTTPSBody {
		t.Fatal("incorrect download type or bytes")
	}
	// Export one public record into <site>/.well-known/sdpp/.
	siteDir := t.TempDir()
	var exported struct {
		Dir   string      `json:"dir"`
		Files []savedFile `json:"files"`
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": siteDir, "domain": k.Domain, "ph": k.PH, "selector": "press1", "recordId": loaded.Files[0].ID,
	}, &exported); code != 200 {
		t.Fatalf("export-web-files: %d", code)
	}
	wantDir := filepath.Join(siteDir, ".well-known", "sdpp")
	if exported.Dir != wantDir || len(exported.Files) != 1 {
		t.Fatalf("export result: %+v", exported)
	}
	stem, _ := sdpp.KeyFileStem(k.PH)
	path := filepath.Join(wantDir, stem+".json")
	if entries, _ := os.ReadDir(wantDir); len(entries) != 1 || string(mustRead(t, path)) != k.HTTPSBody {
		t.Errorf("expected one exact JSON file")
	}
	t.Run("migrate alongside legacy files", func(t *testing.T) {
		site := t.TempDir()
		dest := filepath.Join(site, ".well-known", "sdpp")
		if err := os.MkdirAll(dest, 0755); err != nil {
			t.Fatal(err)
		}
		prefix := "v=SDPP1; d=example.com; s=press1; a=mldsa87; "
		legacy := filepath.Join(dest, stem+".txt")
		writeFile(t, legacy, []byte(prefix+"ph=\n"))
		req := map[string]any{"folder": site, "domain": k.Domain, "ph": k.PH, "selector": k.Selector, "recordId": k.Files[1].ID}
		if code := s.postJSON(t, "/api/export-web-files", req, &e); code != 400 || fileExists(filepath.Join(dest, stem+".json")) {
			t.Fatal("export next to legacy revocation", code)
		}
		active := prefix + "ph=" + k.PH + "\n"
		writeFile(t, legacy, []byte(active))
		var record struct{ P string }
		if err := json.Unmarshal([]byte(k.HTTPSBody), &record); err != nil {
			t.Fatal(err)
		}
		pub := filepath.Join(dest, stem+".pub")
		raw := prefix + "p=" + record.P + "\n"
		writeFile(t, pub, []byte(raw))
		if code := s.postJSON(t, "/api/export-web-files", req, &exported); code != 200 || string(mustRead(t, legacy)) != active || string(mustRead(t, pub)) != raw || string(mustRead(t, filepath.Join(dest, stem+".json"))) != k.HTTPSBody {
			t.Fatal("matching legacy companions not preserved", code)
		}
	})
	writeFile(t, path, []byte("already here"))
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": siteDir, "domain": k.Domain, "ph": k.PH, "selector": k.Selector, "recordId": loaded.Files[0].ID,
	}, &e); code != 400 || string(mustRead(t, path)) != "already here" {
		t.Fatal("partial export or clobbered existing public key")
	}
	// Refuse private .pem output IDs and invalid selectors.
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": t.TempDir(), "domain": k.Domain, "ph": k.PH, "selector": "press1", "recordId": k.Files[0].ID,
	}, &e); code != 400 {
		t.Errorf("exporting private key as recordId should fail: %d", code)
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": t.TempDir(), "domain": k.Domain, "ph": k.PH, "selector": "../evil", "recordId": loaded.Files[0].ID,
	}, &e); code != 400 {
		t.Errorf("invalid selector should fail: %d", code)
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": filepath.Join(siteDir, "does-not-exist"), "selector": "press1", "recordId": loaded.Files[0].ID,
	}, &e); code != 400 {
		t.Errorf("missing folder should fail: %d", code)
	}
}

func TestLookupRequiresExpectedDestination(t *testing.T) {
	s, _ := testServer(t)
	v := fixtureVector(t, "mldsa87-detached")
	record := s.upload(t, "signed.sdpp", []byte(v.Record+"\n"))
	calls := 0
	s.fetchHTTPSKey = func(d, selector, ph string) ([]byte, error) {
		calls++
		return []byte(`{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}` + "\n"), nil
	}
	for _, req := range []keyLookup{
		{Record: record.ID},
		{Domain: "other.org", Selector: v.Selector, Record: record.ID},
		{Domain: v.Domain, Selector: "different", Record: record.ID},
	} {
		var e apiError
		if code := s.postJSON(t, "/api/lookup-key", req, &e); code != 400 || calls != 0 {
			t.Fatal(code, calls, e)
		}
	}
	var out diagnostic
	req := keyLookup{Domain: v.Domain, Selector: v.Selector, Record: record.ID}
	if code := s.postJSON(t, "/api/lookup-key", req, &out); code != 200 || calls != 1 || !out.Revoked || out.Verified || out.URL == "" {
		t.Fatal(code, calls, out)
	}
}

func TestCheckDomainAPI(t *testing.T) {
	s, _ := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z := newZone("secure")
	p := publisher{}
	s.lookupKey, s.get = z.lookupKey, p.get
	// checkResponse embeds a pointer to an unexported type, which encoding/json cannot allocate.
	type checkResult struct {
		checkDomainResult
		Kind string `json:"kind"`
	}
	check := func(want int) (checkResult, json.RawMessage) {
		t.Helper()
		var raw json.RawMessage
		if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": "Example.org", "selector": "key1", "resolver": "google"}, &raw); code != want {
			t.Fatalf("check: %d %s", code, raw)
		}
		var out checkResult
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out, raw
	}
	out, raw := check(200)
	checkKeys(t, "check-domain", raw, "domain", "selector", "resolver", "verdict", "ready", "revoked", "summary", "dns", "https",
		"revocation_record", "registration", "kind", "registrationRows", "registrationNote", "not_after", "retired")
	if out.Kind != "other" || out.Verdict != "Not ready: No SDPP key record at key1._sdpp.example.org." || out.Resolver != "google" {
		t.Errorf("no key: %s", raw)
	}
	z.publish(t, "example.org", "key1", keyLine(t, k))
	if out, raw := check(200); out.Kind != "verified" || out.Verdict != "Ready (DNSSEC)" || out.HTTPS.Checked {
		t.Errorf("ready: %s", raw)
	}
	z.publish(t, "example.org", "key1", keyLine(t, k)+"; na=0")
	if out, raw := check(200); out.Kind != "invalid" || out.Ready || out.Revoked || !out.Retired || !strings.Contains(out.Summary, "Historical signatures") {
		t.Errorf("retired: %s", raw)
	}
	z.publish(t, "example.org", "key1", "v=SDPP1; a=mldsa87; ph=")
	if out, raw := check(200); out.Kind != "invalid" || out.Verdict != "Revoked" {
		t.Errorf("revoked: %s", raw)
	}
	var e apiError
	if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": "printer.local", "selector": "key1"}, &e); code != 400 ||
		e.Field != "domain" || e.Error != "Domain check requires a public DNS domain name" {
		t.Errorf(".local: %d %+v", code, e)
	}
	if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": "example.org"}, &e); code != 400 || e.Field != "selector" {
		t.Errorf("no selector: %d %+v", code, e)
	}
}

func TestSetupDNSOnly(t *testing.T) {
	s, _ := testServer(t)
	line := keyLine(t, newKey(t, sdpp.AlgorithmMLDSA87))
	z := newZone("insecure")
	z.publish(t, "example.org", "key1", line)
	g := &recordingGet{}
	s.lookupKey, s.get = z.lookupKey, g.get
	s.fetchURL = func(string, int, string) ([]byte, error) {
		t.Error("DNS check requested registration")
		return nil, errOffline
	}
	req := map[string]any{"domain": "example.org", "selector": "key1", "dnsOnly": true}
	var out checkDomainResult
	if code := s.postJSON(t, "/api/check-domain", req, &out); code != 200 || deref(out.DNS.Record) != line ||
		len(g.requests) != 0 || out.WitnessReport != nil || out.HTTPS != nil || out.Ready {
		t.Fatalf("DNS-only check: %d %+v, requests: %v", code, out, g.requests)
	}
}

func TestIdle(t *testing.T) {
	s, _ := testServer(t)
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

func TestSignalsAPI(t *testing.T) {
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, registrationDomain, "key1", keyLine(t, k))
	content := []byte("notes\n")
	sidecar, err := sdpp.SignDetached(content, registrationDomain, "key1", k, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"file": s.upload(t, "notes.txt", content).ID, "sidecar": s.upload(t, "notes.txt.sdpp", sidecar).ID}
	freezeSignalClock(t, registrationTimeNow+3*day)
	var calls *[]rdapCall
	s.fetchURL, calls = rdapServer(t, "2026-11-22T00:00:00Z", nil)
	reset := func() { *calls = nil }

	type verifyDoc struct {
		Records []struct {
			Status           string          `json:"status"`
			RegistrationRows json.RawMessage `json:"registrationRows"`
		} `json:"records"`
		RegistrationNote string `json:"registrationNote"`
	}
	verify := func(registration bool) verifyDoc {
		t.Helper()
		reset()
		body["registration"] = registration
		var doc verifyDoc
		if code := s.postJSON(t, "/api/verify", body, &doc); code != 200 || len(doc.Records) != 1 ||
			doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC {
			t.Fatalf("verify: %d %+v", code, doc)
		}
		return doc
	}
	ageRows := `{"label": "Domain age", "value": "example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)"}, ` +
		`{"label": "", "value": ` + js("WARNING: "+recentFinding) + `, "level": "warning"}`

	doc := verify(false)
	if doc.RegistrationNote != "" || doc.Records[0].RegistrationRows != nil || len(*calls) != 0 {
		t.Fatal("registration must be opt-in")
	}
	doc = verify(true)
	if doc.RegistrationNote != "Domain age is informational: it never changes the results above." || len(*calls) != 2 {
		t.Errorf("registration: note %q, RDAP requests %v", doc.RegistrationNote, *calls)
	}
	sameJSON(t, "registration", doc.Records[0].RegistrationRows, `[`+ageRows+`]`)

	s.lookupKey, s.get = z.lookupKey, publisher{}.get
	reset()
	var check struct {
		Verdict          string          `json:"verdict"`
		Registration     json.RawMessage `json:"registration"`
		RegistrationRows json.RawMessage `json:"registrationRows"`
		RegistrationNote string          `json:"registrationNote"`
	}
	if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": registrationDomain, "selector": "key1"}, &check); code != 200 ||
		check.Verdict != "Ready (DNSSEC)" || check.RegistrationNote != "Domain age is informational: it never changes the verdict above." {
		t.Fatalf("check-domain: %d %+v", code, check)
	}
	sameJSON(t, "check-domain rows", check.RegistrationRows, `[`+ageRows+`]`)
	sameJSON(t, "check-domain registration", check.Registration, foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding))
	if len(*calls) != 2 {
		t.Errorf("check-domain RDAP requests %v", *calls)
	}
}
