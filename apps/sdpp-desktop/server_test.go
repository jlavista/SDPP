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
	"errors"
	"hash/crc32"
	"maps"
	"net/http"
	"net/http/httptest"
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

// uploadKey uploads key as an unencrypted PEM file (or encrypted with passphrase).
func (s *server) uploadKey(t *testing.T, name string, key *sdpp.PrivateKey, passphrase string) fileInfo {
	t.Helper()
	var pass []byte
	if passphrase != "" {
		pass = []byte(passphrase)
	}
	text, err := sdpp.ExportPrivateKey(key, pass)
	if err != nil {
		t.Fatal(err)
	}
	return s.upload(t, name, []byte(text))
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
	key := s.uploadKey(t, "key1.pem", k, "")
	if !key.IsKey || key.Encrypted || key.Selector != "key1" {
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
			code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "key": key.ID, "domain": "Example.org",
				"selector": "key1", "embed": tc.embed, "timestamp": false}, &res)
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
	key := s.uploadKey(t, "key1.pem", k, "")
	sign := func(extra map[string]any) (int, signResult) {
		t.Helper()
		body := map[string]any{"file": s.upload(t, "a.txt", []byte("a\n")).ID, "key": key.ID, "domain": "example.org", "selector": "key1"}
		maps.Copy(body, extra)
		var res signResult
		return s.postJSON(t, "/api/sign", body, &res), res
	}
	code, res := sign(nil)
	if code != 200 || !res.TimestampRequested || res.Timestamp == nil || res.Timestamp.URL != sectigo ||
		!strings.Contains(res.Timestamp.Authority, "SDPP Test TSA") || res.Timestamp.Text != formatTime(res.Timestamp.Time) ||
		res.Timestamp.NotAfterText == "" || len(res.Warnings) != 0 {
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

	n.reset()
	n.serve(sectigo, testTSA(t, "rsa"), tsaStep{status: 400})
	code, res = sign(nil)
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
	if code, res := sign(map[string]any{"domain": "example.org", "selector": "key1"}); code != 400 || res.Field != "key" ||
		res.Error != "Choose your private key file (.pem)" {
		t.Errorf("missing key: %d %+v", code, res)
	}
	key := s.uploadKey(t, "press1.pem", newKey(t, sdpp.AlgorithmMLDSA87), "correct horse")
	if !key.IsKey || !key.Encrypted || key.Selector != "press1" {
		t.Fatalf("encrypted key not detected: %+v", key)
	}
	body := map[string]any{"key": key.ID, "domain": "example.org", "selector": "press1"}
	if code, res := sign(body); code != 400 || res.Field != "passphrase" || res.Error != "This key is protected with a passphrase. Enter it to sign" {
		t.Errorf("missing passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "wrong passphrase"
	if code, res := sign(body); code != 400 || res.Field != "passphrase" || res.Error != "Wrong passphrase, or the key file is not supported" {
		t.Errorf("wrong passphrase: %d %+v", code, res)
	}
	body["passphrase"] = "correct horse"
	for _, c := range []struct{ field, value, want string }{
		{"domain", "", "Enter the domain you are signing for"},
		{"selector", " ", "Enter the key selector"},
		{"source", "not a uri", ""},
	} {
		b := map[string]any{"key": key.ID, "passphrase": "correct horse", "domain": "example.org", "selector": "press1"}
		b[c.field] = c.value
		if code, res := sign(b); code != 400 || res.Field != c.field || (c.want != "" && res.Error != c.want) {
			t.Errorf("%s %q: %d %+v", c.field, c.value, code, res)
		}
	}
	if code, res := sign(body); code != 200 || res.Mode != "detached" || res.Algorithm != "mldsa87" {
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
	ed := s.upload(t, "Legacy.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if code, res := sign(map[string]any{"key": ed.ID, "domain": "example.org", "selector": "key1"}); code != 400 || res.Field != "key" ||
		res.Error != "Legacy.pem is not an ML-DSA key. SDPP signs with ML-DSA-87 or ML-DSA-65 keys only: create one in Keys" {
		t.Errorf("Ed25519 key: %d %+v", code, res)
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
	key := s.uploadKey(t, "key1.pem", k, "")
	body := map[string]any{"file": e.id, "key": key.ID, "domain": "example.org", "selector": "key1", "embed": true, "timestamp": false}
	var res signResult
	if code := s.postJSON(t, "/api/sign", body, &res); code != 200 || !res.NextTo || res.Folder != dir || len(res.Files) != 2 ||
		res.Files[0].Path != orig || res.Files[1].Path != orig+".sdpp" || res.Updated || len(res.Warnings) != 0 {
		t.Fatalf("sign next to: %d %+v", code, res)
	}
	// A second signer appends to the current sidecar instead of creating another one.
	k2 := newKey(t, sdpp.AlgorithmMLDSA65)
	z.publish(t, "example.net", "press", keyLine(t, k2))
	key2 := s.uploadKey(t, "press.pem", k2, "")
	var res2 signResult
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": e.id, "key": key2.ID, "domain": "example.net", "selector": "press",
		"timestamp": false}, &res2); code != 200 || !res2.Updated || res2.RecordCount != 2 || len(res2.Files) != 2 || res2.Files[1].Path != orig+".sdpp" {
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
	key := s.uploadKey(t, "key1.pem", a.key, "")
	body := map[string]any{"folder": folder, "key": key.ID, "domain": "Example.org", "selector": "key1", "embed": true, "timestamp": false}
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
	if code := s.postJSON(t, "/api/sign-folder", map[string]any{"key": key.ID, "domain": "example.org", "selector": "key1"}, &e); code != 400 ||
		e.Field != "folder" || e.Error != "Choose the folder to sign" {
		t.Errorf("no folder: %d %+v", code, e)
	}
	if code := s.postJSON(t, "/api/sign-folder", map[string]any{"folder": notes, "key": key.ID, "domain": "example.org", "selector": "key1"}, &e); code != 400 ||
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
	body = map[string]any{"folder": other, "key": key.ID, "domain": "example.org", "selector": "key1"}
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
		!slices.Equal(res.Warnings, []string{"No trusted timestamp was added to 2 of the 2 signed files (no timestamp authority answered). " +
			"The signatures are valid without one; to add one later, run: sdpp timestamp FILE --in-place"}) {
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
		"selector", "dnsName", "txt", "zoneLine", "httpsUrl", "httpsBody", "pubUrl", "pubBody", "revocation")
	var k keygenResponse
	json.Unmarshal(raw, &k)
	pemText := mustRead(t, k.Path)
	key, err := sdpp.LoadPrivateKey(pemText, []byte("a long passphrase"))
	if err != nil || !isEncryptedKey(pemText) {
		t.Fatalf("saved key: %v", err)
	}
	line := keyLine(t, key)
	pub := pubFile(t, key)
	if k.KeyName != "press1.pem" || k.Path != filepath.Join(s.keysDir, "press1.pem") || k.Folder != s.keysDir || k.Algorithm != "mldsa87" ||
		k.AlgorithmName != "ML-DSA-87" || k.AlgorithmLabel != "ML-DSA-87, post-quantum signature" || k.Domain != "example.com" ||
		k.Selector != "press1" || k.DNSName != "press1._sdpp.example.com" || k.TXT != line || !strings.HasPrefix(line, "v=SDPP1; a=mldsa87; ph=") ||
		k.ZoneLine != `press1._sdpp.example.com. IN TXT "`+line+`"` || k.HTTPSURL != "https://example.com/.well-known/sdpp/press1.txt" ||
		k.HTTPSBody != line+"\n" || k.PubURL != "https://example.com/.well-known/sdpp/press1.pub" || k.PubBody != pub ||
		k.Revocation != "v=SDPP1; a=mldsa87; ph=" {
		t.Errorf("keygen result: %s", raw)
	}
	roles := []string{}
	for _, f := range k.Files {
		roles = append(roles, f.Role+" "+f.Name)
	}
	if !slices.Equal(roles, []string{"private press1.pem", "record press1.txt", "public press1.pub"}) ||
		string(s.download(t, k.Files[1].ID)) != line+"\n" || string(s.download(t, k.Files[2].ID)) != pub {
		t.Errorf("key files: %v", roles)
	}

	// The new key can sign at once; a second key with the same selector does not overwrite it.
	var res signResult
	file := s.upload(t, "a.txt", []byte("a"))
	if code := s.postJSON(t, "/api/sign", map[string]any{"file": file.ID, "key": k.KeyID, "passphrase": "a long passphrase",
		"domain": "example.com", "selector": "press1", "timestamp": false}, &res); code != 200 {
		t.Errorf("sign with the new key: %d %+v", code, res)
	}
	var k2 keygenResponse
	if code := s.postJSON(t, "/api/keygen", map[string]any{"domain": "example.com", "selector": "press1", "alg": "mldsa65",
		"passphrase": "a long passphrase"}, &k2); code != 200 || k2.KeyName != "press1-2.pem" || k2.Algorithm != "mldsa65" ||
		!strings.HasPrefix(k2.TXT, "v=SDPP1; a=mldsa65; ph=") || k2.Revocation != "v=SDPP1; a=mldsa65; ph=" {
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
	if code := s.postJSON(t, "/api/load-key", map[string]any{"key": k.KeyID, "passphrase": "wrong",
		"domain": "example.com", "selector": "press1"}, &e); code != 400 || e.Field != "passphrase" {
		t.Errorf("wrong passphrase: %d %+v", code, e)
	}
	var loaded keygenResponse
	if code := s.postJSON(t, "/api/load-key", map[string]any{"key": k.KeyID, "passphrase": "a long passphrase",
		"domain": "example.com", "selector": "press1"}, &loaded); code != 200 || !loaded.Encrypted ||
		loaded.TXT != k.TXT || loaded.PubBody != k.PubBody || loaded.DNSName != k.DNSName || len(loaded.Files) != 2 {
		t.Fatalf("load-key: %d %+v", code, loaded)
	}

	// Export website files into <site>/.well-known/sdpp/.
	siteDir := t.TempDir()
	var exported struct {
		Dir   string      `json:"dir"`
		Files []savedFile `json:"files"`
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": siteDir, "selector": "press1", "txtId": loaded.Files[0].ID, "pubId": loaded.Files[1].ID,
	}, &exported); code != 200 {
		t.Fatalf("export-web-files: %d", code)
	}
	wantDir := filepath.Join(siteDir, ".well-known", "sdpp")
	if exported.Dir != wantDir || len(exported.Files) != 2 {
		t.Fatalf("export result: %+v", exported)
	}
	if string(mustRead(t, filepath.Join(wantDir, "press1.txt"))) != k.HTTPSBody {
		t.Errorf("exported .txt mismatch")
	}
	if string(mustRead(t, filepath.Join(wantDir, "press1.pub"))) != k.PubBody {
		t.Errorf("exported .pub mismatch")
	}
	// Refuse private .pem output IDs and invalid selectors.
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": siteDir, "selector": "press1", "txtId": k.Files[0].ID, "pubId": loaded.Files[1].ID,
	}, &e); code != 400 {
		t.Errorf("exporting private key as txtId should fail: %d", code)
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": siteDir, "selector": "../evil", "txtId": loaded.Files[0].ID, "pubId": loaded.Files[1].ID,
	}, &e); code != 400 {
		t.Errorf("invalid selector should fail: %d", code)
	}
	if code := s.postJSON(t, "/api/export-web-files", map[string]any{
		"folder": filepath.Join(siteDir, "does-not-exist"), "selector": "press1", "txtId": loaded.Files[0].ID, "pubId": loaded.Files[1].ID,
	}, &e); code != 400 {
		t.Errorf("missing folder should fail: %d", code)
	}
}

func TestCheckDomainAPI(t *testing.T) {
	s, _ := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z := newZone("secure")
	p := publisher{pubPath: pubFile(t, k)}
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
	checkKeys(t, "check-domain", raw, "domain", "selector", "resolver", "verdict", "ready", "revoked", "summary", "dns", "https", "pub",
		"revocation_record", "history", "registration", "kind", "historyRows", "historyNote")
	if out.Kind != "other" || out.Verdict != "Not ready: No SDPP key record at key1._sdpp.example.org." || out.Resolver != "google" {
		t.Errorf("no key: %s", raw)
	}
	z.publish(t, "example.org", "key1", keyLine(t, k))
	if out, raw := check(200); out.Kind != "verified" || out.Verdict != "Ready (DNSSEC)" || !out.Pub.OK {
		t.Errorf("ready: %s", raw)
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
	s.fetchHistory = func(string) ([]byte, error) {
		t.Error("DNS check requested history")
		return nil, errOffline
	}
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

// Key history in the app: the key history file of Sign, the opt-in of Verify and the rows of Check
// domain, with the checks and texts of the command line (history_test.go).

func TestSignHistoryAPI(t *testing.T) {
	freezeHistoryClock(t)
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, histDomain, "key1", keyLine(t, k))
	h := newKeyHistory(t, k, newKey(t, sdpp.AlgorithmMLDSA65))
	pointer := must(t)(sdpp.HistoryPointer(h.lines))
	key, root := s.uploadKey(t, "key1.pem", k, ""), s.uploadKey(t, "root.pem", h.root, "")
	hist := s.upload(t, "entries.txt", []byte(historyText(h.lines)))
	file := s.upload(t, "notes.txt", []byte("notes\n"))
	sign := func(body map[string]any) (int, signResult, json.RawMessage) {
		t.Helper()
		body["file"], body["domain"], body["timestamp"] = file.ID, histDomain, false
		if body["key"] == nil {
			body["key"], body["selector"] = key.ID, "key1"
		}
		var raw json.RawMessage
		code := s.postJSON(t, "/api/sign", body, &raw)
		var res signResult
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		return code, res, raw
	}
	kh := func(res signResult) []string {
		t.Helper()
		records := parseRecords(t, s.download(t, res.Files[len(res.Files)-1].ID))
		return khValues(records[len(records)-1])
	}

	code, res, _ := sign(map[string]any{"history": hist.ID})
	if code != 200 || res.KeyHistory != "points to entry #2 of entries.txt (kh)" || len(res.Warnings) != 0 || len(res.Files) != 2 {
		t.Fatalf("sign with a key history: %d %s", code, res.Error)
	}
	if got := kh(res); !slices.Equal(got, []string{pointer}) {
		t.Errorf("kh %v, want %s", got, pointer)
	}
	// Without a key history file, the record and the response are unchanged.
	if code, res, raw := sign(map[string]any{}); code != 200 || bytes.Contains(raw, []byte(`"keyHistory"`)) || kh(res) != nil {
		t.Errorf("sign without a key history: %d %s", code, raw)
	}
	// The history's warnings, as for sign --history: the record still points to its newest entry.
	revoked := append(slices.Clone(h.lines), must(t)(sdpp.HistoryRevoke(h.lines, histDomain, "key1", histOpts(h.root))))
	code, res, _ = sign(map[string]any{"history": s.upload(t, "revoked.txt", []byte(historyText(revoked))).ID})
	if code != 200 || res.KeyHistory != "points to entry #3 of revoked.txt (kh)" ||
		!slices.Equal(res.Warnings, []string{"key1 is revoked in the key history revoked.txt (entry #3); a revoked key must not sign"}) ||
		!slices.Equal(kh(res), []string{must(t)(sdpp.HistoryPointer(revoked))}) {
		t.Errorf("revoked key: %d %+v", code, res)
	}

	broken := s.upload(t, "broken.txt", []byte(historyText([]string{h.lines[0], h.lines[2]})))
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"unknown file", map[string]any{"history": "nope"}, ""},
		{"unreadable history", map[string]any{"history": s.upload(t, "crlf.txt", []byte(h.lines[0]+"\r\n")).ID},
			"The key history crlf.txt cannot be read: Empty line, line over 131072 octets, or octet outside printable ASCII"},
		{"invalid history", map[string]any{"history": broken.ID},
			"The key history broken.txt is invalid at entry #1 (broken-chain): prev is not the SHA-512 of the previous entry"},
		{"root key", map[string]any{"history": hist.ID, "key": root.ID, "selector": "root"},
			`Key "root" is a root key in the key history entries.txt: root keys must not sign content`},
	} {
		if code, res, _ := sign(tc.body); code != 400 || res.Field != "history" || (tc.want != "" && res.Error != tc.want) {
			t.Errorf("%s: %d %+v", tc.name, code, res)
		}
	}

	folder := filepath.Join(t.TempDir(), "site")
	notes := writeFile(t, filepath.Join(folder, "a.txt"), []byte("a\n"))
	body := map[string]any{"folder": folder, "key": key.ID, "domain": histDomain, "selector": "key1", "timestamp": false, "history": hist.ID}
	var fres signFolderResponse
	if code := s.postJSON(t, "/api/sign-folder", body, &fres); code != 200 || fres.KeyHistory != "points to entry #2 of entries.txt (kh)" ||
		!slices.Equal(fres.Written, []string{notes + ".sdpp"}) {
		t.Fatalf("sign-folder with a key history: %d %+v", code, fres)
	}
	if got := khValues(parseRecords(t, mustRead(t, notes+".sdpp"))[0]); !slices.Equal(got, []string{pointer}) {
		t.Errorf("sign-folder kh %v", got)
	}
	body["key"], body["selector"] = root.ID, "root"
	var e apiError
	if code := s.postJSON(t, "/api/sign-folder", body, &e); code != 400 || e.Field != "history" ||
		e.Error != `Key "root" is a root key in the key history entries.txt: root keys must not sign content` {
		t.Errorf("sign-folder with the root key: %d %+v", code, e)
	}
}

// The public log row of a valid key history and the domain age row when the log files and RDAP cannot be fetched
// (the TestMain stubs).
const (
	offlineLogRow = `{"label": "Public log", "value": "not checked: submitter.pub is unavailable: network disabled in tests"}`
	offlineAgeRow = `{"label": "Domain age", "value": "unavailable (network disabled in tests)"}`
)

func TestVerifyHistoryAPI(t *testing.T) {
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, histDomain, "key1", keyLine(t, k))
	h := newKeyHistory(t, k, newKey(t, sdpp.AlgorithmMLDSA65))
	revoked := append(slices.Clone(h.lines), must(t)(sdpp.HistoryRevoke(h.lines, histDomain, "key1", histOpts(h.root))))
	// signed uploads content with a sidecar whose record points to the newest entry of lines.
	signed := func(name string, lines []string) (fileInfo, fileInfo) {
		t.Helper()
		content := []byte(name + "\n")
		sidecar, err := sdpp.SignDetached(content, histDomain, "key1", k, &sdpp.SignOptions{HistoryPointer: must(t)(sdpp.HistoryPointer(lines))})
		if err != nil {
			t.Fatal(err)
		}
		return s.upload(t, name, content), s.upload(t, name+".sdpp", sidecar)
	}
	type verifyDoc struct {
		Records []struct {
			Status  string          `json:"status"`
			History json.RawMessage `json:"history"`
		} `json:"records"`
		HistoryNote string `json:"historyNote"`
	}
	verify := func(body map[string]any) (verifyDoc, json.RawMessage) {
		t.Helper()
		var raw json.RawMessage
		if code := s.postJSON(t, "/api/verify", body, &raw); code != 200 {
			t.Fatalf("verify: %d %s", code, raw)
		}
		var doc verifyDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc, raw
	}
	file, sidecar := signed("notes.txt", h.lines)
	body := map[string]any{"file": file.ID, "sidecar": sidecar.ID}

	// Off by default: nothing is fetched and the response is unchanged.
	s.fetchHistory = func(string) ([]byte, error) {
		t.Error("verify fetched a key history without the opt-in")
		return nil, errOffline
	}
	_, plain := verify(body)
	body["history"] = false
	if doc, raw := verify(body); !bytes.Equal(raw, plain) || bytes.Contains(raw, []byte(`"history`)) ||
		doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC {
		t.Errorf("verify without the key history:\n%s\n%s", plain, raw)
	}

	served := revoked
	var fetched []string
	s.fetchHistory = func(domain string) ([]byte, error) {
		fetched = append(fetched, domain)
		if served == nil {
			return nil, errors.New("Key history unavailable: HTTP 404")
		}
		return []byte(historyText(served)), nil
	}
	body["history"] = true
	doc, _ := verify(body)
	if doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC || doc.HistoryNote != "Key history is informational: it never changes the results above." ||
		!slices.Equal(fetched, []string{histDomain}) {
		t.Errorf("verify with the key history: %+v, fetched %v", doc, fetched)
	}
	sameJSON(t, "history rows", doc.Records[0].History, `[{"label": "Key history", "value": "key1 added 2026-11-21, endorsed by root; `+
		`revoked 2026-11-21; 4 entries"}, {"label": "", "value": "The record claims to have been signed when the history had 3 entries", `+
		`"level": "note"}, `+offlineLogRow+`]`)

	after, afterSidecar := signed("after.txt", revoked)
	doc, _ = verify(map[string]any{"file": after.ID, "sidecar": afterSidecar.ID, "history": true})
	sameJSON(t, "revoked before signing", doc.Records[0].History, `[{"label": "Key history", "value": "key1 added 2026-11-21, endorsed by `+
		`root; revoked 2026-11-21; 4 entries"}, {"label": "", "value": "The record claims to have been signed when the history had 4 entries", `+
		`"level": "note"}, {"label": "", "value": "WARNING: key1 was revoked at or before entry #3", "level": "warning"}, `+offlineLogRow+`]`)
	if doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC {
		t.Errorf("the key history changed the result: %+v", doc)
	}

	served = nil
	if doc, _ := verify(body); doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC || doc.HistoryNote == "" {
		t.Errorf("unavailable: %+v", doc)
	} else {
		sameJSON(t, "unavailable", doc.Records[0].History, `[{"label": "Key history", "value": "unavailable (Key history unavailable: HTTP 404)"}]`)
	}

	// An unsigned file has no record to look up.
	fetched = nil
	unsigned := s.upload(t, "plain.txt", []byte("plain\n"))
	if doc, raw := verify(map[string]any{"file": unsigned.ID, "history": true}); doc.Records[0].Status != sdpp.StatusUnsigned ||
		bytes.Contains(raw, []byte(`"history`)) || fetched != nil {
		t.Errorf("unsigned file: %s, fetched %v", raw, fetched)
	}
}

func TestHistoryPublishKeyFilesAPI(t *testing.T) {
	lines, _ := publishFixture(t, 4)
	site := publishKeys(t, lines)
	s, _ := testServer(t)
	s.get = func(host, path string, limit int) (*getResponse, error) {
		if host != histDomain {
			t.Fatalf("unexpected key host %s", host)
		}
		switch path {
		case keyFolder + "key1.pub":
			return &getResponse{Status: 302, Location: "https://other.example.org/key1.pub"}, nil
		case keyFolder + "key2.txt":
			return &getResponse{Status: 503}, nil
		}
		res, err := site.get(host, path, limit)
		res.CORS = ""
		return res, err
	}
	var result publishResult
	req := map[string]string{"domain": histDomain, "archive": "manual"}
	if code := s.postJSON(t, "/api/history-publish", req, &result); code != 200 || len(result.KeyArchives) != 4 {
		t.Fatalf("manual links: %d %+v", code, result)
	}
	// The live key1 record lacks the retirement cutoff; neither it, an unsafe
	// redirect nor a transient error should produce a save link or a silent skip.
	for i, reason := range []string{"signed history", "redirect", "503"} {
		file := result.KeyArchives[i]
		if file.Status != "not_submitted" || !strings.Contains(file.Error, reason) || file.SaveURL != "" {
			t.Errorf("expected %q for %s: %+v", reason, file.URL, file)
		}
	}
	if file := result.KeyArchives[3]; file.Status != "manual" || file.SaveURL != wayback+"/save/https://example.org"+keyFolder+"key2.pub" {
		t.Errorf("valid public key: %+v", file)
	}
}

func TestHistoryPublishAPI(t *testing.T) {
	lines, path := publishFixture(t, 1)
	s, _ := testServer(t)
	const endpoint = "/api/history-publish"
	var manual publishResult
	if code := s.postJSON(t, endpoint, map[string]any{"domain": histDomain, "archive": "manual"}, &manual); code != 200 ||
		manual.Archive.Status != "manual" || manual.Archive.SnapshotURL != "" || manual.Sigsum != nil {
		t.Fatalf("manual capture: %d %+v", code, manual)
	}
	req := map[string]any{"domain": histDomain, "archive": "auto", "access": "ui-access", "secret": "ui-secret",
		"history": s.upload(t, "entries.txt", mustRead(t, path)).ID, "sigsum": true}
	var failure apiError
	if code := s.postJSON(t, endpoint, req, &failure); code != 400 || !strings.Contains(failure.Error, "onfirm") {
		t.Fatalf("missing consent: %d %s", code, failure.Error)
	}
	req["confirm"] = true
	req["submitter"] = s.upload(t, "submitter", submitterFile(t, "submitter")).ID
	calls := serveSubmission(t, lines[0], false)
	logTransport := publishClient.Transport
	publishClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "web.archive.org" {
			if r.Header.Get("Authorization") != "LOW ui-access:ui-secret" || r.URL.Path != "/save" {
				t.Fatal("wrong credentials or destination")
			}
			return publishResponse(503, "ui-secret")
		}
		return logTransport.RoundTrip(r)
	})
	var res struct {
		publishResult
		Saved []savedFile `json:"saved"`
	}
	code := s.postJSON(t, endpoint, req, &res)
	if code != 200 || res.Archive.Error == "" || res.Archive.SnapshotURL != "" || *calls != 3 ||
		res.Sigsum.Added != 1 || len(res.Saved) != 2 || res.Sigsum.Folder != filepath.Join(s.saveDir, "sdpp-history-"+histDomain) {
		t.Fatalf("independent results: %d %+v %+v files: %d", code, res.Archive, res.Sigsum, len(res.Saved))
	}
	data, _ := json.Marshal(res)
	if bytes.Contains(data, []byte("ui-secret")) || bytes.Contains(data, []byte("ui-access")) || bytes.Contains(data, []byte("PRIVATE KEY")) {
		t.Fatal("credential in API response")
	}
	for i, name := range []string{"submitter.pub", "0.proof"} {
		file := res.Saved[i]
		if file.Name != name || !bytes.Equal(s.download(t, file.ID), mustRead(t, filepath.Join(res.Sigsum.Folder, name))) {
			t.Fatalf("wrong output for %s", name)
		}
	}
}

func TestCheckDomainHistoryAPI(t *testing.T) {
	s, z := testServer(t)
	key1, key2 := newKey(t, sdpp.AlgorithmMLDSA87), newKey(t, sdpp.AlgorithmMLDSA65)
	h := newKeyHistory(t, key1, key2)
	z.publish(t, histDomain, "key1", keyLine(t, key1))
	s.lookupKey, s.get = z.lookupKey, publisher{}.get
	type checkDoc struct {
		Verdict     string          `json:"verdict"`
		Kind        string          `json:"kind"`
		Summary     string          `json:"summary"`
		History     json.RawMessage `json:"history"`
		HistoryRows json.RawMessage `json:"historyRows"`
		HistoryNote string          `json:"historyNote"`
	}
	check := func() checkDoc {
		t.Helper()
		var raw json.RawMessage
		if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": histDomain, "selector": "key1"}, &raw); code != 200 {
			t.Fatalf("check: %d %s", code, raw)
		}
		var doc checkDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.HistoryNote != "Key history and domain age are informational: they never change the verdict above." {
			t.Errorf("note: %s", raw)
		}
		return doc
	}

	// The default fetches are offline in tests.
	base := check()
	sameJSON(t, "offline", base.HistoryRows, `[{"label": "Key history", "value": "unavailable (network disabled in tests)"}, `+
		offlineAgeRow+`]`)

	s.fetchHistory = func(string) ([]byte, error) { return []byte(historyText(h.lines)), nil }
	doc := check()
	sameJSON(t, "valid", doc.HistoryRows, `[{"label": "Key history", "value": "key1 added 2026-11-21, endorsed by root; 3 entries"}, `+
		offlineLogRow+`, `+offlineAgeRow+`]`)
	var history struct{ Status, Summary string }
	if err := json.Unmarshal(doc.History, &history); err != nil || history.Status != "valid" ||
		history.Summary != "Key history: key1 added 2026-11-21, endorsed by root; 3 entries" {
		t.Errorf("history: %s", doc.History)
	}
	if doc.Verdict != base.Verdict || doc.Kind != base.Kind || doc.Summary != base.Summary || doc.Verdict != "Ready (DNSSEC)" {
		t.Errorf("the key history changed the verdict: %+v, not %+v", doc, base)
	}

	z.publish(t, histDomain, "key1", keyLine(t, key2))
	doc = check()
	sameJSON(t, "changed key", doc.HistoryRows, `[{"label": "Key history", "value": "key1 added 2026-11-21, endorsed by root; 3 entries"}, `+
		`{"label": "", "value": "WARNING: DNS publishes a different key for key1 than the history", "level": "warning"}, `+
		offlineLogRow+`, `+offlineAgeRow+`]`)
	if doc.Verdict != base.Verdict || doc.Kind != base.Kind {
		t.Errorf("the key history changed the verdict: %+v", doc)
	}
}

// The public log and the domain age in the app: /api/verify on request, /api/check-domain always, through the
// server's hooks.
func TestSignalsAPI(t *testing.T) {
	s, z := testServer(t)
	k := newKey(t, sdpp.AlgorithmMLDSA87)
	z.publish(t, histDomain, "key1", keyLine(t, k))
	h := newKeyHistory(t, k, newKey(t, sdpp.AlgorithmMLDSA65))
	content := []byte("notes\n")
	sidecar, err := sdpp.SignDetached(content, histDomain, "key1", k, &sdpp.SignOptions{HistoryPointer: must(t)(sdpp.HistoryPointer(h.lines))})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"file": s.upload(t, "notes.txt", content).ID, "sidecar": s.upload(t, "notes.txt.sdpp", sidecar).ID}
	useTestPolicies(t)
	freezeSignalClock(t, histTime+3*day)
	var histories, fetched []string
	s.fetchHistory = func(domain string) ([]byte, error) {
		histories = append(histories, domain)
		return []byte(historyText(h.lines)), nil
	}
	files := loggedHistory(t, h.lines, nil, "sdpp-test")
	s.fetchHistoryFile = func(domain, name string) ([]byte, error) {
		fetched = append(fetched, domain+" "+name)
		if data, ok := files[name]; ok {
			return data, nil
		}
		return nil, errors.New("Unexpected response (HTTP 404)")
	}
	var calls *[]rdapCall
	s.fetchURL, calls = rdapServer(t, "2026-11-22T00:00:00Z", nil)
	reset := func() { histories, fetched, *calls = nil, nil, nil }

	type verifyDoc struct {
		Records []struct {
			Status  string          `json:"status"`
			History json.RawMessage `json:"history"`
		} `json:"records"`
		HistoryNote string `json:"historyNote"`
	}
	verify := func(history, registration bool) verifyDoc {
		t.Helper()
		reset()
		body["history"], body["registration"] = history, registration
		var doc verifyDoc
		if code := s.postJSON(t, "/api/verify", body, &doc); code != 200 || len(doc.Records) != 1 ||
			doc.Records[0].Status != sdpp.StatusVerifiedDNSSEC {
			t.Fatalf("verify: %d %+v", code, doc)
		}
		return doc
	}
	keyRow := `{"label": "Key history", "value": "key1 added 2026-11-21, endorsed by root; 3 entries"}`
	logRows := `{"label": "Public log", "value": "key history on public record since 2026-11-21 18:01:30 UTC, 2 days ago (Sigsum policy ` +
		`sdpp-test)"}, {"label": "", "value": "key1 on public record since 2026-11-21 18:03:00 UTC, 2 days ago (entry #1)"}`
	ageRows := `{"label": "Domain age", "value": "example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)"}, ` +
		`{"label": "", "value": ` + js("WARNING: "+recentFinding) + `, "level": "warning"}`
	earlierRow := `{"label": "", "value": ` + js("WARNING: "+earlierFinding) + `, "level": "warning"}`

	doc := verify(true, true)
	if doc.HistoryNote != "Key history and domain age are informational: they never change the results above." {
		t.Errorf("note %q", doc.HistoryNote)
	}
	sameJSON(t, "key history and registration", doc.Records[0].History, `[`+keyRow+`, {"label": "", "value": "The record claims `+
		`to have been signed when the history had 3 entries", "level": "note"}, `+logRows+`, `+ageRows+`, `+earlierRow+`]`)
	if !slices.Equal(fetched, []string{"example.org submitter.pub", "example.org 0.proof", "example.org 1.proof"}) || len(*calls) != 2 {
		t.Errorf("fetched %v, RDAP requests %v", fetched, *calls)
	}
	doc = verify(false, true)
	if doc.HistoryNote != "Domain age is informational: it never changes the results above." || histories != nil || fetched != nil ||
		len(*calls) != 2 {
		t.Errorf("registration only: note %q, fetched %v %v", doc.HistoryNote, histories, fetched)
	}
	sameJSON(t, "registration only", doc.Records[0].History, `[`+ageRows+`]`)

	s.lookupKey, s.get = z.lookupKey, publisher{}.get
	reset()
	var check struct {
		Verdict      string                        `json:"verdict"`
		History      struct{ Log json.RawMessage } `json:"history"`
		Registration json.RawMessage               `json:"registration"`
		HistoryRows  json.RawMessage               `json:"historyRows"`
		HistoryNote  string                        `json:"historyNote"`
	}
	if code := s.postJSON(t, "/api/check-domain", map[string]any{"domain": histDomain, "selector": "key1"}, &check); code != 200 ||
		check.Verdict != "Ready (DNSSEC)" || check.HistoryNote != "Key history and domain age are informational: they never change the verdict above." {
		t.Fatalf("check-domain: %d %+v", code, check)
	}
	sameJSON(t, "check-domain rows", check.HistoryRows, `[`+keyRow+`, `+logRows+`, `+ageRows+`, `+earlierRow+`]`)
	sameJSON(t, "check-domain log", check.History.Log, checkedLog("root", "key1"))
	sameJSON(t, "check-domain registration", check.Registration, foundRegistration(utc(2026, 11, 22, 0, 0, 0), recentFinding,
		earlierFinding))
	if !slices.Equal(fetched, []string{"example.org submitter.pub", "example.org 0.proof", "example.org 1.proof"}) || len(*calls) != 2 {
		t.Errorf("check-domain fetched %v, RDAP requests %v", fetched, *calls)
	}
}
