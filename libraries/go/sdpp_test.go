package sdpp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func fixturesDir() string {
	if d := os.Getenv("SDPP_FIXTURES"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "fixtures")
}

func loadFixture(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixturesDir(), name))
	if err != nil {
		t.Skipf("fixtures not found (set SDPP_FIXTURES): %v", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

type vectors struct {
	Positive struct {
		SeedHex         string `json:"seed_hex"`
		PublicKeyBase64 string `json:"public_key_base64"`
		DNSOwner        string `json:"dns_owner"`
		DNSTxt          string `json:"dns_txt"`
		ContentHex      string `json:"content_hex"`
		HTTPSURL        string `json:"https_url"`
		HTTPSBody       string `json:"https_body"`
		SignatureInput  string `json:"signature_input_hex"`
		SignatureBase64 string `json:"signature_base64"`
		Record          string `json:"record"`
	} `json:"positive"`
	Strict []struct {
		ID        string `json:"id"`
		Message   string `json:"message_hex"`
		PublicKey string `json:"public_key_base64"`
		Signature string `json:"signature_base64"`
	} `json:"strict_ed25519_negative_tests"`
	Envelopes []struct {
		Record   string `json:"record"`
		Expected string `json:"expected"`
	} `json:"version_envelopes"`
}

type embeddedCase struct {
	Binding  string `json:"binding"`
	Record   string `json:"record"`
	Unsigned string `json:"unsigned_base64"`
	Signed   string `json:"signed_base64"`
}

type stampFixture struct {
	TrustedTime int64  `json:"trusted_time"`
	RootPEM     string `json:"tsa_root_pem"`
	Token       string `json:"token_base64"`
}

const vectorTime = 1795284000

var textNames = map[string]string{"html": "page.html", "js": "app.js", "css": "site.css", "json": "data.json"}

func flipOffset(format string, u, s []byte) int {
	switch format {
	case "png":
		return 40
	case "jpeg":
		return len(s) - 40
	case "webp", "gif":
		return 24
	case "pdf":
		return 200
	case "mov", "mp4":
		return len(u) - 40
	case "webm":
		return 80
	case "mp3":
		return 600
	case "docx", "xlsx", "pptx":
		return 100
	case "html":
		return 60
	case "js":
		return 20
	case "css":
		return 15
	case "json":
		return 12
	}
	panic(format)
}

type env struct {
	v        vectors
	key      []byte
	content  []byte
	sidecar  []byte
	public   []byte
	other    []byte
	secure   func(string) (Answer, error)
	embedded []embeddedCase
	stamp    stampFixture
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{}
	loadFixture(t, "sdpp-test-vectors-00.json", &e.v)
	var emb struct {
		Cases []embeddedCase `json:"cases"`
	}
	loadFixture(t, "sdpp-embedded-vectors-00.json", &emb)
	e.embedded = emb.Cases
	loadFixture(t, "sdpp-timestamp-example-00.json", &e.stamp)
	seed, _ := hex.DecodeString(e.v.Positive.SeedHex)
	key, err := LoadPrivateKey(seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.key = key
	e.content, _ = hex.DecodeString(e.v.Positive.ContentHex)
	e.sidecar = []byte(e.v.Positive.Record + "\n")
	e.public, _ = base64.StdEncoding.DecodeString(e.v.Positive.PublicKeyBase64)
	otherKey, _ := LoadPrivateKey(bytes.Repeat([]byte{1}, 32), nil)
	e.other = PublicKey(otherKey)
	txt := e.v.Positive.DNSTxt
	e.secure = func(string) (Answer, error) { return Answer{TXT: []string{txt}, State: "secure"}, nil }
	return e
}

func noLookup(t *testing.T) func(string) (Answer, error) {
	return func(string) (Answer, error) {
		t.Error("unexpected DNS lookup")
		return Answer{}, errors.New("no network")
	}
}

func noHTTPS(t *testing.T) func(string, string) ([]byte, error) {
	return func(string, string) ([]byte, error) {
		t.Error("unexpected HTTPS lookup")
		return nil, errors.New("no network")
	}
}

func unb64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// --- 1, 2: vectors and strict Ed25519 ---

func TestKeyHelpers(t *testing.T) {
	e := setup(t)
	p := e.v.Positive
	if b64(PublicKey(e.key)) != p.PublicKeyBase64 {
		t.Fatal("public key")
	}
	if n, _ := DNSName("example.org", "key1"); n+"." != p.DNSOwner {
		t.Fatal("dns name", n)
	}
	if r, _ := DNSTxtRecord(PublicKey(e.key)); r != p.DNSTxt {
		t.Fatal("txt", r)
	}
	if RevocationTxtRecord() != "v=SDPP1; k=ed25519; p=" {
		t.Fatal("revocation")
	}
	if u, _ := HTTPSKeyURL("example.org", "key1"); u != p.HTTPSURL {
		t.Fatal("url", u)
	}
	if f, _ := HTTPSKeyFile(PublicKey(e.key)); f != p.HTTPSBody {
		t.Fatal("body", f)
	}
	for _, bad := range [][2]string{{"example", "key1"}, {"Example.org", "key1"}, {"example.123", "k"}, {"example.org", "_k"}} {
		if _, err := DNSName(bad[0], bad[1]); !errors.Is(err, ErrFormat) {
			t.Errorf("DNSName%v = %v", bad, err)
		}
	}
	plain, err := ExportPrivateKey(e.key, nil)
	if err != nil || !strings.HasPrefix(plain, "-----BEGIN PRIVATE KEY-----") {
		t.Fatal(plain, err)
	}
	if k, err := LoadPrivateKey([]byte(plain), nil); err != nil || !bytes.Equal(PublicKey(k), e.public) {
		t.Fatal("reload plain", err)
	}
	locked, err := ExportPrivateKey(e.key, []byte("correct horse"))
	if err != nil || !strings.HasPrefix(locked, "-----BEGIN ENCRYPTED PRIVATE KEY-----") {
		t.Fatal(locked, err)
	}
	if k, err := LoadPrivateKey([]byte(locked), []byte("correct horse")); err != nil || !bytes.Equal(PublicKey(k), e.public) {
		t.Fatal("reload locked", err)
	}
	for _, pass := range [][]byte{nil, []byte("wrong")} {
		if _, err := LoadPrivateKey([]byte(locked), pass); err == nil {
			t.Errorf("loaded with passphrase %q", pass)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	if _, err := LoadPrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil); err == nil {
		t.Error("loaded an EC key")
	}
	if k, err := GenerateKey(); err != nil || len(PublicKey(k)) != 32 {
		t.Fatal("generate", err)
	}
}

func TestPositiveVectorAndStrictEd25519(t *testing.T) {
	e := setup(t)
	p := e.v.Positive
	out, err := SignDetached(e.content, "example.org", "key1", e.key, &SignOptions{Time: Int64(vectorTime)})
	if err != nil || !bytes.Equal(out, e.sidecar) {
		t.Fatalf("SignDetached = %q, %v", out, err)
	}
	r, err := ParseRecord(p.Record)
	if err != nil || r.Domain != "example.org" || r.Selector != "key1" || r.Time != vectorTime || r.Source != "" || len(r.TimestampTokens) != 0 {
		t.Fatalf("ParseRecord = %+v, %v", r, err)
	}
	if b64(r.Signature) != p.SignatureBase64 {
		t.Fatal("signature")
	}
	if hex.EncodeToString([]byte("SDPP1\x00detached\x00"+r.Unsigned)) != p.SignatureInput {
		t.Fatal("signature input")
	}
	if res, err := VerifyOffline(e.content, e.sidecar, ""); err != nil || len(res) != 1 || !res[0].Valid {
		t.Fatal("offline", res, err)
	}
	for _, c := range e.v.Strict {
		if StrictVerify(unb64(c.PublicKey), unb64(c.Signature), mustHex(c.Message)) {
			t.Errorf("%s accepted", c.ID)
		}
	}
	var bounds struct {
		Tests []struct {
			Name, Key, Sig, Msg string
			Accept              bool
		} `json:"tests"`
	}
	loadFixture(t, "ed25519-boundaries.json", &bounds)
	for _, c := range bounds.Tests {
		if StrictVerify(mustHex(c.Key), mustHex(c.Sig), []byte(c.Msg)) != c.Accept {
			t.Errorf("%s: want %v", c.Name, c.Accept)
		}
	}
}

func TestVersionEnvelopes(t *testing.T) {
	e := setup(t)
	for _, c := range e.v.Envelopes {
		_, err := ParseRecord(c.Record)
		want := ErrFormat
		if c.Expected == StatusUnableToVerify {
			want = ErrUnsupportedVersion
		}
		if !errors.Is(err, want) {
			t.Errorf("%q: %v", c.Record, err)
		}
		if c.Expected != StatusUnableToVerify && errors.Is(err, ErrUnsupportedVersion) {
			t.Errorf("%q: unsupported, want format", c.Record)
		}
		rep, err := Verify(e.content, &VerifyOptions{Sidecar: []byte(c.Record + "\n"), LookupTXT: noLookup(t), FetchHTTPSKey: noHTTPS(t)})
		if err != nil || rep.Records[0].Status != c.Expected {
			t.Errorf("%q: %+v %v", c.Record, rep, err)
		}
	}
}

func TestFramingAndLookupOrder(t *testing.T) {
	e := setup(t)
	s := e.sidecar
	rep := func(b []byte) string { return string(b) }
	cases := []struct {
		data   []byte
		status string
	}{
		{nil, StatusUnsigned}, {[]byte{}, StatusInvalid}, {s[:len(s)-1], StatusInvalid},
		{bytes.ReplaceAll(s, []byte("\n"), []byte("\r\n")), StatusInvalid}, {bytes.Repeat(s, 33), StatusInvalid},
		{[]byte("v=2; other\n"), StatusUnableToVerify}, {bytes.Replace(s, []byte("ed25519-sha256"), []byte("future"), 1), StatusInvalid},
		{bytes.Replace(s, []byte("example.org"), []byte("xn--a.org"), 1), StatusInvalid},
		{bytes.Replace(s, []byte("; p="+e.v.Positive.PublicKeyBase64), nil, 1), StatusInvalid},
		{bytes.Replace(s, []byte(e.v.Positive.PublicKeyBase64), []byte(b64(e.other)), 1), StatusInvalid},
	}
	for _, c := range cases {
		r := verifyCore(sha(e.content), c.data, noLookup(t), noHTTPS(t), nil, "detached")
		if r.Records[0].Status != c.status {
			t.Errorf("%q: %s", rep(c.data), r.Records[0].Status)
		}
	}
	data := append(append(append(append([]byte{}, s...), "bad\n"...), bytes.Replace(s, []byte("1795284000"), []byte("1795284001"), 1)...), s...)
	r := verifyCore(sha(e.content), data, e.secure, noHTTPS(t), nil, "detached")
	var got []string
	for _, x := range r.Records {
		got = append(got, x.Status)
	}
	if strings.Join(got, ",") != "Verified (DNSSEC),Invalid,Invalid,Verified (DNSSEC)" || r.KeyLookups != 1 {
		t.Fatal(got, r.KeyLookups)
	}
	prefix := append(append([]byte{}, s[:len(s)-1]...), "; tst="...)
	longest := append(prefix, bytes.Repeat([]byte("!"), MaxRecord-len(prefix))...)
	full := bytes.Repeat(append(append([]byte{}, longest...), '\n'), 32)
	if r := verifyCore(sha(e.content), full, e.secure, noHTTPS(t), nil, "detached"); r.Records[31].Status != StatusVerifiedDNSSEC {
		t.Error("longest record", r.Records[31])
	}
	if r := verifyCore(sha(e.content), append(append([]byte{}, longest...), "!\n"...), e.secure, noHTTPS(t), nil, "detached"); r.Records[0].Status != StatusInvalid {
		t.Error("over-long record")
	}
	for _, suffix := range []string{"; p=other", "; tst=AA==; b=extra", "; tst=", "; tst=has space"} {
		d := append(append(append([]byte{}, s[:len(s)-1]...), suffix...), '\n')
		if r := verifyCore(sha(e.content), d, e.secure, noHTTPS(t), nil, "detached"); r.Records[0].Status != StatusInvalid {
			t.Errorf("%s: %s", suffix, r.Records[0].Status)
		}
	}
}

func sha(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func TestProtocolNegativeCases(t *testing.T) {
	e := setup(t)
	status := func(content, sidecar []byte, resolve func(string) (Answer, error), opts VerifyOptions) Result {
		opts.Sidecar, opts.LookupTXT, opts.FetchHTTPSKey = sidecar, resolve, noHTTPS(t)
		rep, err := Verify(content, &opts)
		if err != nil {
			t.Fatal(err)
		}
		return rep.Records[0]
	}
	if r := status(append(append([]byte{}, e.content...), 'x'), e.sidecar, noLookup(t), VerifyOptions{}); r.Status != StatusInvalid {
		t.Error("modified content", r)
	}
	moved := bytes.Replace(e.sidecar, []byte("t=1795284000"), []byte("t=1795284001"), 1)
	if r := status(e.content, moved, noLookup(t), VerifyOptions{}); r.Reason != "Signature does not match the enclosed key" {
		t.Error("moved time", r)
	}
	nonc := bytes.Replace(e.sidecar, []byte("p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="), []byte("p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh="), 1)
	if r := status(e.content, nonc, noLookup(t), VerifyOptions{}); r.Status != StatusInvalid {
		t.Error("noncanonical", r)
	}
	if r := status(e.content, e.sidecar, func(string) (Answer, error) { return Answer{State: "secure"}, nil }, VerifyOptions{}); r.Status != StatusUnableToVerify {
		t.Error("missing key", r)
	}
	if r := status(e.content, e.sidecar, func(string) (Answer, error) {
		return Answer{TXT: []string{RevocationTxtRecord()}, State: "insecure"}, nil
	}, VerifyOptions{}); r.Status != StatusRevoked {
		t.Error("revoked", r)
	}
	stamped := []byte(e.v.Positive.Record + "; tst=" + e.stamp.Token + "\n")
	if r := status(e.content, stamped, e.secure, VerifyOptions{TSARoots: []byte(PublicRoots)}); r.Status != StatusVerifiedDNSSEC || r.TimeEvidence.Status != "untrusted" {
		t.Error("untrusted timestamp", r, r.TimeEvidence)
	}
	if rep, _ := Verify(e.content, nil); rep.Records[0].Status != StatusUnsigned || IsVerified(rep) {
		t.Error("unsigned", rep)
	}
	var pdfCase, htmlCase embeddedCase
	for _, c := range e.embedded {
		switch c.Binding {
		case "pdf":
			pdfCase = c
		case "html":
			htmlCase = c
		}
	}
	unsigned, signed := unb64(pdfCase.Unsigned), unb64(pdfCase.Signed)
	det, _ := SignDetached(unsigned, "example.org", "key1", e.key, &SignOptions{Time: Int64(vectorTime)})
	forged := bytes.Replace(signed, []byte(pdfCase.Record), det[:len(det)-1], 1)
	if bytes.Equal(forged, signed) {
		t.Fatal("forgery unchanged")
	}
	if r := status(forged, nil, noLookup(t), VerifyOptions{}); r.Reason != "Signature does not match the enclosed key" {
		t.Error("pdf binding", r)
	}
	broken := append(unb64(htmlCase.Signed), "<p>after</p>\n"...)
	if r := status(broken, nil, noLookup(t), VerifyOptions{Filename: "page.html"}); r.Status != StatusInvalid {
		t.Error("misplaced html block", r)
	}
	if _, err := Verify(e.content, &VerifyOptions{Resolver: "nope"}); err == nil || err.Error() != "Unknown resolver 'nope'; expected one of cloudflare, google, quad9" {
		t.Error(err)
	}
}

// --- 3: DNS assurance cases ---

func TestDNSAssuranceCases(t *testing.T) {
	e := setup(t)
	var f struct {
		Cases []map[string]any `json:"cases"`
	}
	loadFixture(t, "sdpp-dns-assurance-cases-00.json", &f)
	for _, c := range f.Cases {
		t.Run(c["id"].(string), func(t *testing.T) {
			str := func(k string) string { s, _ := c[k].(string); return s }
			_, hasHTTPS := c["https_key"]
			resolve := func(name string) (Answer, error) {
				if name+"." != e.v.Positive.DNSOwner {
					t.Error("owner", name)
				}
				if c["resolver_trusted"] == false || str("transport") == "https-authentication-failed" || str("dnssec_status") == "bogus" || str("dnssec_status") == "resolver-error" {
					return Answer{}, discoveryErr("Simulated discovery failure")
				}
				txt := map[string][]string{
					"different": {KeyPrefix + b64(e.other)}, "p=": {KeyPrefix}, "invalid-base64": {KeyPrefix + "!"},
					"missing": {}, "two-sdpp-candidates": {e.v.Positive.DNSTxt, e.v.Positive.DNSTxt},
				}[str("key_record")]
				if txt == nil {
					txt = []string{e.v.Positive.DNSTxt}
				}
				state := str("dnssec_status")
				if state != "secure" && state != "insecure" {
					state = "indeterminate"
				}
				return Answer{TXT: txt, State: state}, nil
			}
			confirm := func(domain, selector string) ([]byte, error) {
				if !hasHTTPS {
					t.Error("unexpected publisher contact")
				}
				switch str("https_key") {
				case "unavailable":
					return nil, errors.New("Simulated HTTPS failure")
				case "match":
					return e.public, nil
				}
				return e.other, nil
			}
			content := e.content
			changed := str("digest") == "mismatch"
			if changed {
				content = append(append([]byte{}, content...), '!')
			}
			rep, err := Verify(content, &VerifyOptions{Sidecar: e.sidecar, LookupTXT: resolve, FetchHTTPSKey: confirm})
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Split(str("expect"), ";")[0]
			if rep.Records[0].Status != want {
				t.Errorf("status %q, want %q (%s)", rep.Records[0].Status, want, rep.Records[0].Reason)
			}
			lookups := 1
			if changed {
				lookups = 0
			}
			https := 0
			if hasHTTPS {
				https = 1
			}
			if rep.KeyLookups != lookups || rep.HTTPSLookups != https {
				t.Errorf("lookups %d/%d", rep.KeyLookups, rep.HTTPSLookups)
			}
		})
	}
}

// --- 4: timestamp fixture ---

func TestPublishedTimestampExample(t *testing.T) {
	e := setup(t)
	token := unb64(e.stamp.Token)
	sig := unb64(e.v.Positive.SignatureBase64)
	roots, err := LoadTSARoots([]byte(e.stamp.RootPEM))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := VerifyTimestamp(token, sig, roots)
	if err != nil || proof.Time != e.stamp.TrustedTime || !strings.Contains(proof.Authority, "SDPP TEST ONLY") {
		t.Fatal(proof, err)
	}
	public, err := LoadTSARoots([]byte(PublicTSARootsPEM))
	if err != nil || len(public) < 10 {
		t.Fatal(len(public), err)
	}
	if _, err := VerifyTimestamp(token, sig, public); !errors.Is(err, ErrEvidence) {
		t.Error("public roots accepted the test token", err)
	}
	if _, err := VerifyTimestamp(token, sig, nil); err == nil {
		t.Error("no roots")
	}
	if _, err := LoadTSARoots(nil); err == nil {
		t.Error("empty bundle")
	}
	stamped := []byte(e.v.Positive.Record + "; tst=" + e.stamp.Token + "\n")
	rep, err := Verify(e.content, &VerifyOptions{Sidecar: stamped, TSARoots: []byte(e.stamp.RootPEM), LookupTXT: e.secure})
	if err != nil {
		t.Fatal(err)
	}
	ev := rep.Records[0].TimeEvidence
	if ev.Status != "trusted" || ev.TrustedTime == nil || *ev.TrustedTime != e.stamp.TrustedTime {
		t.Fatal(ev)
	}
	if r, _ := ParseRecord(string(stamped[:len(stamped)-1])); len(r.TimestampTokens) != 1 || r.TimestampTokens[0] != e.stamp.Token {
		t.Fatal("tokens")
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if _, err := VerifyTimestamp(token, bad, roots); err == nil || err.Error() != "Timestamp imprint does not match the SDPP signature" {
		t.Error(err)
	}
}

// --- 5: embedded vectors ---

func TestAllEmbeddedVectors(t *testing.T) {
	e := setup(t)
	var names []string
	for _, c := range e.embedded {
		names = append(names, c.Binding)
	}
	if strings.Join(names, ",") != strings.Join(SupportedFormats, ",") {
		t.Fatal(names, SupportedFormats)
	}
	for _, c := range e.embedded {
		t.Run(c.Binding, func(t *testing.T) {
			unsigned, signed := unb64(c.Unsigned), unb64(c.Signed)
			name := textNames[c.Binding]
			found, err := ExtractEmbedded(signed, "")
			if err != nil || found.Format != c.Binding || !bytes.Equal(found.Content, unsigned) || string(found.Payload) != c.Record+"\n" {
				t.Fatal("extract", err)
			}
			if DetectFormat(signed, "") != c.Binding {
				t.Error("detect")
			}
			if s, err := StripEmbedded(signed, ""); err != nil || !bytes.Equal(s, unsigned) {
				t.Error("strip", err)
			}
			rep, err := Verify(signed, &VerifyOptions{LookupTXT: e.secure, FetchHTTPSKey: noHTTPS(t)})
			if err != nil || rep.Binding != c.Binding || rep.Records[0].Status != StatusVerifiedDNSSEC {
				t.Error("verify", rep, err)
			}
			if res, err := VerifyOffline(signed, nil, ""); err != nil || !res[0].Valid {
				t.Error("offline", res, err)
			}
			again, err := SignEmbedded(unsigned, "example.org", "key1", e.key, &SignOptions{Time: Int64(vectorTime), Filename: name})
			if err != nil || !bytes.Equal(again, signed) {
				t.Error("re-sign", err)
			}
			res, err := SignFile(unsigned, "example.org", "key1", e.key, &SignOptions{Time: Int64(vectorTime), Filename: name})
			if err != nil || res.Mode != "embedded" || res.Format != c.Binding || !bytes.Equal(res.File, signed) || res.Sidecar != nil {
				t.Error("SignFile", err)
			}
			flipped := append([]byte{}, signed...)
			flipped[flipOffset(c.Binding, unsigned, signed)] ^= 1
			rep, err = Verify(flipped, &VerifyOptions{LookupTXT: e.secure, FetchHTTPSKey: noHTTPS(t)})
			if err != nil || rep.Records[0].Status != StatusInvalid {
				t.Error("flipped", rep.Records[0], err)
			}
		})
	}
}

func TestSignFileFallbackAndCoSigning(t *testing.T) {
	e := setup(t)
	plain := []byte("plain text")
	if x, err := ExtractEmbedded(plain, ""); x != nil || err != nil {
		t.Fatal(x, err)
	}
	if DetectFormat(plain, "notes.txt") != "" {
		t.Fatal("detect")
	}
	if _, err := StripEmbedded(plain, ""); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	res, err := SignFile(plain, "example.org", "key1", e.key, &SignOptions{Time: Int64(vectorTime)})
	if err != nil || res.Mode != "detached" || res.Format != "" || !bytes.Equal(res.File, plain) {
		t.Fatal(res, err)
	}
	if r, _ := VerifyOffline(res.File, res.Sidecar, ""); !r[0].Valid {
		t.Fatal("offline")
	}
	k2, _ := GenerateKey()
	co, err := SignDetached(plain, "example.com", "k2", k2, &SignOptions{ExistingSidecar: res.Sidecar, Source: "https://example.com/notes.txt"})
	if err != nil {
		t.Fatal(err)
	}
	lines, err := ParseSidecar(co)
	if err != nil || len(lines) != 2 {
		t.Fatal(lines, err)
	}
	if r, _ := ParseRecord(lines[1]); r.Source != "https://example.com/notes.txt" {
		t.Fatal(r.Source)
	}
	png := unb64(e.embedded[0].Unsigned)
	if r, _ := SignFile(png, "example.org", "key1", e.key, &SignOptions{Detached: true, Time: Int64(vectorTime)}); r.Mode != "detached" {
		t.Fatal(r.Mode)
	}
}

func TestSignFolder(t *testing.T) {
	e := setup(t)
	root := t.TempDir()
	png := unb64(e.embedded[0].Unsigned)
	os.Mkdir(filepath.Join(root, "sub"), 0o755)
	os.WriteFile(filepath.Join(root, "sub", "image.png"), png, 0o644)
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(root, ".hidden"), []byte("skip"), 0o644)
	os.Mkdir(filepath.Join(root, ".git"), 0o755)
	os.WriteFile(filepath.Join(root, ".git", "x.txt"), []byte("skip"), 0o644)
	written, err := SignFolder(root, "example.org", "key1", e.key, nil)
	if err != nil {
		t.Fatal(err)
	}
	var base []string
	for _, w := range written {
		base = append(base, filepath.Base(w))
	}
	sort.Strings(base)
	if strings.Join(base, ",") != "image.png,notes.txt.sdpp" {
		t.Fatal(base)
	}
	if again, err := SignFolder(root, "example.org", "key1", e.key, nil); err != nil || len(again) != 0 {
		t.Fatal(again, err)
	}
	img, _ := os.ReadFile(filepath.Join(root, "sub", "image.png"))
	if rep, _ := Verify(img, &VerifyOptions{LookupTXT: e.secure}); !IsVerified(rep) {
		t.Fatal("image", rep)
	}
	sc, _ := os.ReadFile(filepath.Join(root, "notes.txt.sdpp"))
	if rep, _ := Verify([]byte("hello"), &VerifyOptions{Sidecar: sc, LookupTXT: e.secure}); !IsVerified(rep) {
		t.Fatal("notes", rep)
	}
	// A changed file is re-signed, dropping its stale record; another signer's current record is kept.
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello!"), 0o644)
	k2, _ := GenerateKey()
	if w, err := SignFolder(root, "example.com", "k2", k2, &SignFolderOptions{Detached: true}); err != nil || len(w) != 2 {
		t.Fatal(w, err)
	}
	if w, err := SignFolder(root, "example.org", "key1", e.key, &SignFolderOptions{Detached: true}); err != nil || len(w) != 2 {
		t.Fatal(w, err)
	}
	sc, _ = os.ReadFile(filepath.Join(root, "notes.txt.sdpp"))
	if lines, _ := ParseSidecar(sc); len(lines) != 2 || !strings.Contains(lines[0], "d=example.com") {
		t.Fatal(lines)
	}
	if _, err := SignFolder(filepath.Join(root, "missing"), "example.org", "key1", e.key, nil); err == nil {
		t.Fatal("missing folder")
	}
}

func TestDNSWireHelpers(t *testing.T) {
	if got := unescapeTXT(`a\"b\\c\009`); string(got) != "a\"b\\c\t" {
		t.Fatalf("%q", got)
	}
}
