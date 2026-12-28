package sdpp

// Conformance tests: every fixture in ../../fixtures, run as libraries/API.md "Conformance" describes.

import (
	"bytes"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureProtocol = "draft-lavista-sdpp-00"

func TestDomainPresentation(t *testing.T) {
	name, err := InputDomain("EX\u0430MPLE.org.")
	if err != nil || name != "xn--exmple-4nf.org" || !strings.Contains(DisplayDomain(name), "mixed scripts") {
		t.Fatalf("mixed-script display: %s, %v", DisplayDomain(name), err)
	}
	if display := DisplayDomain("xn--e1afmkfd.org"); !strings.Contains(display, "\u2068") || strings.Contains(display, "mixed scripts") {
		t.Fatalf("separate scripts in different labels: %s", display)
	}
}

type fixtureHeader struct {
	Protocol    string `json:"protocol"`
	Description string `json:"description"`
	Caveat      string `json:"caveat"`
}

func readFixture(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var h fixtureHeader
	_ = json.Unmarshal(data, &h)
	if h.Protocol != fixtureProtocol || h.Description == "" || !strings.Contains(h.Caveat, "TEST") {
		t.Fatalf("%s: bad header %+v", name, h)
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- Hooks ---

type fixtureAnswer struct {
	State string   `json:"state"`
	TXT   []string `json:"txt"`
}

// fixtureNet implements the lookupTxt and fetchHttpsKey hooks and counts their calls.
type fixtureNet struct {
	t          *testing.T
	dns        func(name string) (Answer, error)
	https      func(domain, selector, ph string) ([]byte, error)
	keyCalls   int
	httpsCalls int
}

func (n *fixtureNet) options(o VerifyOptions) *VerifyOptions {
	o.LookupTXT = func(name string) (Answer, error) {
		n.keyCalls++
		if strings.HasSuffix(name, ".") {
			n.t.Errorf("lookup name %q has a trailing dot", name)
		}
		return n.dns(name)
	}
	o.FetchHTTPSKey = func(domain, selector, ph string) ([]byte, error) {
		n.httpsCalls++
		return n.https(domain, selector, ph)
	}
	return &o
}

var errHook = errors.New("unavailable (test hook)")

func answerFor(a fixtureAnswer) (Answer, error) {
	if a.State == "error" {
		return Answer{}, errHook
	}
	return Answer{TXT: a.TXT, State: a.State}, nil
}

func checkReport(t *testing.T, report *Report, err error, expect []string, reason string) {
	t.Helper()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	got := make([]string, len(report.Records))
	for i, r := range report.Records {
		got[i] = r.Status
	}
	if strings.Join(got, "|") != strings.Join(expect, "|") {
		t.Fatalf("statuses %q, want %q (first reason: %s)", got, expect, report.Records[0].Reason)
	}
	if reason != "" && !strings.Contains(report.Records[0].Reason, reason) {
		t.Fatalf("reason %q does not contain %q", report.Records[0].Reason, reason)
	}
}

// --- sdpp-test-vectors-01.json ---

type fixtureVector struct {
	ID                   string  `json:"id"`
	Algorithm            string  `json:"algorithm"`
	SeedHex              string  `json:"seed_hex"`
	PrivateKeyPEM        string  `json:"private_key_pem"`
	PublicKeyBase64      string  `json:"public_key_base64"`
	KeyFingerprintBase64 string  `json:"key_fingerprint_base64"`
	Domain               string  `json:"domain"`
	Selector             string  `json:"selector"`
	DNSOwner             string  `json:"dns_owner"`
	DNSTXT               string  `json:"dns_txt"`
	HTTPSURL             string  `json:"https_url"`
	HTTPSBody            string  `json:"https_body"`
	PubURL               string  `json:"pub_url"`
	PubBody              string  `json:"pub_body"`
	Binding              string  `json:"binding"`
	Time                 int64   `json:"time"`
	Source               *string `json:"source"`
	ContentHex           string  `json:"content_hex"`
	ContentHashBase64    string  `json:"content_hash_base64"`
	SigningInputHex      string  `json:"signing_input_hex"`
	SignatureBase64      string  `json:"signature_base64"`
	Record               string  `json:"record"`
}

type testVectorsFixture struct {
	fixtureHeader
	WitnessTails []string        `json:"witness_tails"`
	Vectors      []fixtureVector `json:"vectors"`
	KeyFiles     []struct {
		ID          string  `json:"id"`
		Description string  `json:"description"`
		PEM         string  `json:"pem"`
		Passphrase  *string `json:"passphrase"`
		Expect      string  `json:"expect"`
		Algorithm   string  `json:"algorithm"`
		SeedHex     string  `json:"seed_hex"`
	} `json:"key_files"`
	VersionEnvelopes []struct {
		Record string `json:"record"`
		Expect string `json:"expect"`
	} `json:"version_envelopes"`
}

func loadTestVectors(t *testing.T) *testVectorsFixture {
	t.Helper()
	var f testVectorsFixture
	readFixture(t, "sdpp-test-vectors-01.json", &f)
	return &f
}

func vectorByID(t *testing.T, id string) fixtureVector {
	t.Helper()
	for _, v := range loadTestVectors(t).Vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %s not found", id)
	return fixtureVector{}
}

// secureNet answers every owner with a DNSSEC-secure answer holding the given key lines and fails HTTPS.
func secureNet(t *testing.T, lines map[string]string) *fixtureNet {
	return &fixtureNet{t: t,
		dns: func(name string) (Answer, error) {
			if l, ok := lines[name]; ok {
				return Answer{TXT: []string{l}, State: "secure"}, nil
			}
			return Answer{TXT: []string{}, State: "secure"}, nil
		},
		https: func(string, string, string) ([]byte, error) {
			t.Error("HTTPS contacted on the DNSSEC path")
			return nil, errHook
		},
	}
}

func TestFixtureTestVectors(t *testing.T) {
	f := loadTestVectors(t)
	if len(f.Vectors) < 2 || f.Vectors[0].ID != "mldsa87-detached" {
		t.Fatalf("unexpected vectors")
	}
	for _, v := range f.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			key, err := NewPrivateKey(v.Algorithm, mustHex(t, v.SeedHex))
			if err != nil {
				t.Fatal(err)
			}
			pk := key.PublicKey()
			if b64(pk) != v.PublicKeyBase64 {
				t.Fatal("public key from seed differs")
			}
			loaded, err := LoadPrivateKey([]byte(v.PrivateKeyPEM), nil)
			if err != nil || loaded.Algorithm() != v.Algorithm || !bytes.Equal(loaded.Seed(), key.Seed()) {
				t.Fatalf("private_key_pem: %v", err)
			}
			label := "SDPP-Domain: " + v.Domain + "\nSDPP-Selector: " + v.Selector + "\n\n"
			if text, err := ExportPrivateKey(key, v.Domain, v.Selector, nil); err != nil || text != label+v.PrivateKeyPEM {
				t.Fatalf("ExportPrivateKey differs: %v", err)
			}
			if a, err := KeyAlgorithm(pk); err != nil || a != v.Algorithm {
				t.Fatalf("KeyAlgorithm = %q, %v", a, err)
			}
			text := map[string][2]string{}
			fp, _ := KeyFingerprint(pk)
			text["key_fingerprint_base64"] = [2]string{fp, v.KeyFingerprintBase64}
			name, _ := DNSName(v.Domain, v.Selector)
			text["dns_owner"] = [2]string{name, v.DNSOwner}
			txt, _ := DNSTXTRecord(pk)
			text["dns_txt"] = [2]string{txt, v.DNSTXT}
			u, _ := HTTPSKeyURL(v.Domain, v.Selector, v.KeyFingerprintBase64)
			text["https_url"] = [2]string{u, v.HTTPSURL}
			body, _ := HTTPSKeyFile(pk, v.Domain, v.Selector)
			text["https_body"] = [2]string{body, v.HTTPSBody}
			u, _ = PublicKeyURL(v.Domain, v.Selector, v.KeyFingerprintBase64)
			text["pub_url"] = [2]string{u, v.PubURL}
			body, _ = PublicKeyFile(pk, v.Domain, v.Selector)
			text["pub_body"] = [2]string{body, v.PubBody}
			content := mustHex(t, v.ContentHex)
			digest := sha512.Sum512(content)
			text["content_hash_base64"] = [2]string{b64(digest[:]), v.ContentHashBase64}
			for field, got := range text {
				if got[0] != got[1] {
					t.Errorf("%s = %q, want %q", field, got[0], got[1])
				}
			}

			r, err := ParseRecord(v.Record)
			if err != nil {
				t.Fatal(err)
			}
			input := "SDPP1\x00" + v.Binding + "\x00" + r.Unsigned
			if hex.EncodeToString([]byte(input)) != v.SigningInputHex || v.Record != r.Unsigned+v.SignatureBase64 {
				t.Fatal("signing input or record differs")
			}
			source := ""
			if v.Source != nil {
				source = *v.Source
			}
			if r.Algorithm != v.Algorithm || r.Time != v.Time || !bytes.Equal(r.PublicKey, pk) || r.Source != source ||
				r.Domain != v.Domain || r.Selector != v.Selector || !bytes.Equal(r.Digest, digest[:]) {
				t.Fatalf("parsed record differs: %+v", r)
			}
			opts := &SignOptions{Time: Int64(v.Time), Deterministic: true, Source: source}
			sidecar, err := SignDetached(content, v.Domain, v.Selector, key, opts)
			if err != nil || string(sidecar) != v.Record+"\n" {
				t.Fatalf("deterministic record differs: %v", err)
			}
			opts.Deterministic = false
			hedged, err := SignDetached(content, v.Domain, v.Selector, key, opts)
			if err != nil || bytes.Equal(hedged, sidecar) || !strings.HasPrefix(string(hedged), r.Unsigned) ||
				len(hedged) != len(sidecar) {
				t.Fatalf("hedged record: %v", err)
			}
			for _, sc := range [][]byte{sidecar, hedged} {
				res, err := VerifyOffline(content, sc, "")
				if err != nil || len(res) != 1 || !res[0].Valid || res[0].Algorithm != v.Algorithm {
					t.Fatalf("VerifyOffline: %v %+v", err, res)
				}
				n := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT})
				report, err := Verify(content, n.options(VerifyOptions{Sidecar: sc}))
				checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
				if report.Records[0].Algorithm != v.Algorithm || report.Records[0].Domain != v.Domain {
					t.Fatalf("result %+v", report.Records[0])
				}
			}
		})
	}
	for _, k := range f.KeyFiles {
		t.Run("key-"+k.ID, func(t *testing.T) {
			var pass []byte
			if k.Passphrase != nil {
				pass = []byte(*k.Passphrase)
			}
			key, err := LoadPrivateKey([]byte(k.PEM), pass)
			switch k.Expect {
			case "load":
				if err != nil {
					t.Fatal(err)
				}
				if key.Algorithm() != k.Algorithm || hex.EncodeToString(key.Seed()) != k.SeedHex {
					t.Fatalf("loaded %s %x", key.Algorithm(), key.Seed())
				}
			case "reject":
				if err == nil {
					t.Fatal("loaded a key that must be refused")
				}
			default:
				t.Fatalf("expect %q", k.Expect)
			}
		})
	}
	hello := []byte("Hello, SDPP!\n")
	for i, e := range f.VersionEnvelopes {
		n := &fixtureNet{t: t,
			dns: func(string) (Answer, error) {
				t.Errorf("envelope %d: lookup", i)
				return Answer{}, errHook
			},
			https: func(string, string, string) ([]byte, error) { return nil, errHook },
		}
		report, err := Verify(hello, n.options(VerifyOptions{Sidecar: []byte(e.Record + "\n")}))
		if err != nil || len(report.Records) != 1 || report.Records[0].Status != e.Expect {
			t.Errorf("envelope %q: %v %+v, want %s", e.Record, err, report, e.Expect)
		}
	}
}

// --- sdpp-keyfile-vectors-00.json ---

func TestFixtureKeyFiles(t *testing.T) {
	var f struct {
		fixtureHeader
		Cases []struct {
			ID          string  `json:"id"`
			Description string  `json:"description"`
			File        string  `json:"file"`
			Passphrase  *string `json:"passphrase"`
			Expect      string  `json:"expect"`
			Domain      string  `json:"domain"`
			Selector    string  `json:"selector"`
			Encrypted   bool    `json:"encrypted"`
			Algorithm   string  `json:"algorithm"`
			SeedHex     string  `json:"seed_hex"`
			Error       string  `json:"error_contains"`
		} `json:"cases"`
	}
	readFixture(t, "sdpp-keyfile-vectors-00.json", &f)
	expects := map[string]int{}
	for _, c := range f.Cases {
		expects[c.Expect]++
		var pass []byte
		if c.Passphrase != nil {
			pass = []byte(*c.Passphrase)
		}
		label, labelErr := KeyFileLabel([]byte(c.File))
		k, err := LoadKeyFile([]byte(c.File), pass)
		if c.Expect == "load" {
			if labelErr != nil || err != nil || label != (KeyLabel{c.Domain, c.Selector, c.Encrypted}) || k.Domain != c.Domain ||
				k.Selector != c.Selector || k.Key.Algorithm() != c.Algorithm || hex.EncodeToString(k.Key.Seed()) != c.SeedHex {
				t.Errorf("%s: %+v %v, %+v %v", c.ID, label, labelErr, k, err)
			}
			continue
		}
		for _, err := range []error{labelErr, err} {
			if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), c.Error) {
				t.Errorf("%s: %v, want an error with %q", c.ID, err, c.Error)
			}
		}
	}
	if expects["load"] == 0 || expects["reject"] == 0 || len(expects) != 2 {
		t.Fatalf("cases: %v", expects)
	}
}

// --- sdpp-negative-vectors-00.json ---

type negativeFixture struct {
	fixtureHeader
	Cases []struct {
		ID            string          `json:"id"`
		Description   string          `json:"description"`
		ContentBase64 string          `json:"content_base64"`
		Filename      string          `json:"filename"`
		SidecarBase64 json.RawMessage `json:"sidecar_base64"`
		Generate      *struct {
			BaseRecord string `json:"base_record"`
			Lines      int    `json:"lines"`
			TSTFill    int    `json:"tst_fill"`
		} `json:"generate"`
		DNS                  map[string]fixtureAnswer `json:"dns"`
		HTTPS                map[string]string        `json:"https"`
		Algorithms           []string                 `json:"algorithms"`
		Expect               []string                 `json:"expect"`
		ExpectReasonContains string                   `json:"expect_reason_contains"`
		ExpectKeyLookups     int                      `json:"expect_key_lookups"`
	} `json:"cases"`
}

func TestFixtureNegativeVectors(t *testing.T) {
	var f negativeFixture
	readFixture(t, "sdpp-negative-vectors-00.json", &f)
	seen := map[string]bool{}
	for _, c := range f.Cases {
		if seen[c.ID] {
			t.Fatalf("duplicate id %s", c.ID)
		}
		seen[c.ID] = true
		t.Run(c.ID, func(t *testing.T) {
			var sidecar []byte
			switch {
			case c.Generate != nil:
				if c.SidecarBase64 != nil {
					t.Fatal("generate and sidecar_base64")
				}
				line := c.Generate.BaseRecord
				if c.Generate.TSTFill > 0 {
					line += "; tst=" + strings.Repeat("A", c.Generate.TSTFill)
				}
				sidecar = []byte(strings.Repeat(line+"\n", c.Generate.Lines))
			case string(c.SidecarBase64) == "null":
			default:
				var s string
				if err := json.Unmarshal(c.SidecarBase64, &s); err != nil {
					t.Fatal(err)
				}
				sidecar = mustB64(t, s)
			}
			n := &fixtureNet{t: t,
				dns: func(name string) (Answer, error) {
					if a, ok := c.DNS[name]; ok {
						return answerFor(a)
					}
					return Answer{TXT: []string{}, State: "secure"}, nil
				},
				https: func(domain, selector, ph string) ([]byte, error) {
					if b, ok := c.HTTPS[domain+"/"+selector]; ok {
						return []byte(b), nil
					}
					return nil, errHook
				},
			}
			report, err := Verify(mustB64(t, c.ContentBase64), n.options(VerifyOptions{
				Sidecar: sidecar, Filename: c.Filename, Algorithms: c.Algorithms}))
			checkReport(t, report, err, c.Expect, c.ExpectReasonContains)
			if report.KeyLookups != c.ExpectKeyLookups || n.keyCalls != c.ExpectKeyLookups {
				t.Fatalf("key lookups %d (hook %d), want %d", report.KeyLookups, n.keyCalls, c.ExpectKeyLookups)
			}
		})
	}
}

// --- sdpp-dns-assurance-cases-01.json ---

type dnsFixture struct {
	fixtureHeader
	Vector   string `json:"vector"`
	DNSOwner string `json:"dns_owner"`
	Cases    []struct {
		ID                   string   `json:"id"`
		Description          string   `json:"description"`
		DNSState             string   `json:"dns_state"`
		DNSTXT               []string `json:"dns_txt"`
		HTTPSBody            *string  `json:"https_body"`
		ContentHex           string   `json:"content_hex"`
		Expect               string   `json:"expect"`
		ExpectReasonContains string   `json:"expect_reason_contains"`
		ExpectKeyLookups     int      `json:"expect_key_lookups"`
		ExpectHTTPSLookups   int      `json:"expect_https_lookups"`
	} `json:"cases"`
	WireCases []struct {
		ID, Expect string
		Wire       []byte `json:"wire_base64"`
	} `json:"wire_cases"`
	RedirectCases []struct {
		PH       string `json:"ph"`
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
		Status   int    `json:"status"`
		Location string `json:"location"`
		Expect   string `json:"expect"`
	} `json:"redirect_cases"`
}

func TestFixtureDNSAssurance(t *testing.T) {
	var f dnsFixture
	readFixture(t, "sdpp-dns-assurance-cases-01.json", &f)
	v := vectorByID(t, "mldsa87-detached")
	if f.Vector != v.ID || f.DNSOwner != v.DNSOwner {
		t.Fatalf("vector %s, owner %s", f.Vector, f.DNSOwner)
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			content := mustHex(t, v.ContentHex)
			if c.ContentHex != "" {
				content = mustHex(t, c.ContentHex)
			}
			n := &fixtureNet{t: t,
				dns: func(name string) (Answer, error) {
					if name != v.DNSOwner {
						t.Fatalf("lookup of %s", name)
					}
					return answerFor(fixtureAnswer{State: c.DNSState, TXT: c.DNSTXT})
				},
				https: func(domain, selector, ph string) ([]byte, error) {
					if domain != v.Domain || selector != v.Selector || ph != v.KeyFingerprintBase64 {
						t.Fatalf("fetch of %s/%s", domain, selector)
					}
					if c.HTTPSBody == nil {
						return nil, errHook
					}
					return []byte(*c.HTTPSBody), nil
				},
			}
			opts := n.options(VerifyOptions{Sidecar: []byte(v.Record + "\n")})
			opts.LookupTXT = nil
			opts.LookupProvider = func(name, provider string) (Answer, error) {
				if provider == "cloudflare" {
					n.keyCalls++
				}
				return n.dns(name)
			}
			opts.Witness.IDs = []string{}
			report, err := Verify(content, opts)
			checkReport(t, report, err, []string{c.Expect}, c.ExpectReasonContains)
			if report.KeyLookups != c.ExpectKeyLookups || report.HTTPSLookups != c.ExpectHTTPSLookups ||
				n.keyCalls != c.ExpectKeyLookups || n.httpsCalls != c.ExpectHTTPSLookups {
				t.Fatalf("lookups %d/%d (hooks %d/%d), want %d/%d", report.KeyLookups, report.HTTPSLookups,
					n.keyCalls, n.httpsCalls, c.ExpectKeyLookups, c.ExpectHTTPSLookups)
			}
		})
	}
	for _, c := range f.RedirectCases {
		if got := RedirectAllowed(c.Domain, c.Selector, c.PH, c.Status, c.Location); got != (c.Expect == "follow") {
			t.Errorf("RedirectAllowed(%s, %s, %d, %s) = %v, want %s", c.Domain, c.Selector, c.Status, c.Location,
				got, c.Expect)
		}
	}
}

// --- sdpp-embedded-vectors-00.json ---

type embeddedVector struct {
	ID                  string   `json:"id"`
	Binding             string   `json:"binding"`
	Filename            string   `json:"filename"`
	ContentSHA512Base64 string   `json:"content_sha512_base64"`
	Records             []string `json:"records"`
	UnsignedBase64      string   `json:"unsigned_base64"`
	SignedBase64        string   `json:"signed_base64"`
	Expect              string   `json:"expect"`
}

type embeddedFixture struct {
	fixtureHeader
	Vector   string           `json:"vector"`
	DNSOwner string           `json:"dns_owner"`
	DNSTXT   string           `json:"dns_txt"`
	Cases    []embeddedVector `json:"cases"`
	Profiles []struct {
		ID, Filename, Detect, Mode string
		Input                      string `json:"input_base64"`
	} `json:"profiles"`
}

// embeddedCase returns a case of the embedded fixture by id.
func embeddedCase(t *testing.T, id string) embeddedVector {
	t.Helper()
	for _, c := range loadEmbedded(t).Cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("embedded case %s not found", id)
	return embeddedVector{}
}

// flipOffset is a byte of C (outside the SDPP payload and the container fields that frame it) per binding.
func flipOffset(binding string, unsigned, signed []byte) int {
	switch binding {
	case "png":
		return 40
	case "jpeg", "mp3":
		return len(signed) - 40
	case "webp", "gif":
		return 24
	case "pdf":
		return 200
	case "mov", "mp4":
		return len(unsigned) - 40
	case "webm":
		return 80
	case "docx", "xlsx", "pptx":
		return 100
	case "html":
		return len(signed) - 40
	case "js":
		return 20
	case "css":
		return 15
	case "json":
		return 12
	}
	panic(binding)
}

func loadEmbedded(t *testing.T) *embeddedFixture {
	t.Helper()
	var f embeddedFixture
	readFixture(t, "sdpp-embedded-vectors-00.json", &f)
	return &f
}

func TestFixtureEmbeddedVectors(t *testing.T) {
	f := loadEmbedded(t)
	v := vectorByID(t, f.Vector)
	if f.DNSOwner != v.DNSOwner || f.DNSTXT != v.DNSTXT {
		t.Fatal("dns_owner or dns_txt differ from the vector")
	}
	key, err := NewPrivateKey(v.Algorithm, mustHex(t, v.SeedHex))
	if err != nil {
		t.Fatal(err)
	}
	var bindings []string
	for _, c := range f.Cases {
		if c.Expect == "" && c.ID == c.Binding {
			bindings = append(bindings, c.Binding)
		}
	}
	if strings.Join(bindings, ",") != strings.Join(SupportedFormats, ",") {
		t.Fatalf("bindings %v, want %v", bindings, SupportedFormats)
	}
	if len(f.Profiles) == 0 {
		t.Fatal("missing embedded profile vectors")
	}
	for _, c := range f.Profiles {
		t.Run(c.ID, func(t *testing.T) {
			input := mustB64(t, c.Input)
			if got := DetectFormat(input, c.Filename); got != c.Detect {
				t.Fatalf("DetectFormat = %q, want %q", got, c.Detect)
			}
			res, err := SignFile(input, v.Domain, v.Selector, key, &SignOptions{Filename: c.Filename})
			if err != nil || res.Mode != c.Mode {
				t.Fatalf("SignFile: %v, want %s", err, c.Mode)
			}
			result := res.File
			if res.Sidecar == nil {
				result, err = StripEmbedded(result, c.Filename)
			}
			if err != nil || !bytes.Equal(result, input) {
				t.Fatalf("input bytes changed: %v", err)
			}
		})
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			signed := mustB64(t, c.SignedBase64)
			n := secureNet(t, map[string]string{f.DNSOwner: f.DNSTXT})
			report, err := Verify(signed, n.options(VerifyOptions{Filename: c.Filename}))
			if c.Expect != "" {
				checkReport(t, report, err, []string{c.Expect}, "")
				if report.Binding != c.Binding || report.Records[0].Domain != "" || report.Records[0].Algorithm != "" || n.keyCalls != 0 {
					t.Fatalf("file-level failure: %+v, %d lookups", report, n.keyCalls)
				}
				if _, err := ExtractEmbedded(signed, c.Filename); !errors.Is(err, ErrFormat) {
					t.Fatalf("ExtractEmbedded: %v", err)
				}
				if res, err := VerifyOffline(signed, nil, c.Filename); !errors.Is(err, ErrFormat) {
					t.Fatalf("VerifyOffline: %v %+v", err, res)
				}
				return
			}
			unsigned := mustB64(t, c.UnsignedBase64)
			payload := strings.Join(c.Records, "\n") + "\n"
			want := make([]string, len(c.Records))
			for i := range want {
				want[i] = StatusVerifiedDNSSEC
			}
			checkReport(t, report, err, want, "")
			if report.Binding != c.Binding || n.keyCalls != 1 {
				t.Fatalf("binding %s, %d lookups", report.Binding, n.keyCalls)
			}
			digest := sha512.Sum512(unsigned)
			if b64(digest[:]) != c.ContentSHA512Base64 {
				t.Fatal("content_sha512_base64")
			}
			found, err := ExtractEmbedded(signed, c.Filename)
			if err != nil || found.Format != c.Binding || !bytes.Equal(found.Content, unsigned) || string(found.Payload) != payload {
				t.Fatalf("ExtractEmbedded: %v", err)
			}
			if DetectFormat(signed, c.Filename) != c.Binding || DetectFormat(unsigned, c.Filename) != c.Binding {
				t.Fatal("DetectFormat")
			}
			if s, err := StripEmbedded(signed, c.Filename); err != nil || !bytes.Equal(s, unsigned) {
				t.Fatalf("StripEmbedded: %v", err)
			}
			if _, err := StripEmbedded(unsigned, c.Filename); !errors.Is(err, ErrFormat) {
				t.Fatalf("StripEmbedded(unsigned): %v", err)
			}
			offline, err := VerifyOffline(signed, nil, c.Filename)
			if err != nil || len(offline) != len(c.Records) {
				t.Fatalf("VerifyOffline: %v", err)
			}
			for _, r := range offline {
				if !r.Valid || r.Algorithm != v.Algorithm {
					t.Fatalf("VerifyOffline: %+v", r)
				}
			}
			again := unsigned
			for i := range c.Records {
				opts := &SignOptions{Time: Int64(v.Time + int64(i)), Deterministic: true, Filename: c.Filename, EmbedText: true}
				if i == 0 {
					res, err := SignFile(again, v.Domain, v.Selector, key, opts)
					if err != nil || res.Mode != "embedded" || res.Format != c.Binding || res.Sidecar != nil {
						t.Fatalf("SignFile: %v", err)
					}
				}
				if again, err = SignEmbedded(again, v.Domain, v.Selector, key, opts); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(again, signed) {
				t.Fatal("deterministic re-signing differs")
			}
			flipped := append([]byte(nil), signed...)
			flipped[flipOffset(c.Binding, unsigned, signed)] ^= 1
			if x, err := ExtractEmbedded(flipped, c.Filename); err == nil && (x == nil || bytes.Equal(x.Content, unsigned) || string(x.Payload) != payload) {
				t.Fatal("the flip is not in C")
			}
			report, err = Verify(flipped, secureNet(t, nil).options(VerifyOptions{Filename: c.Filename}))
			if err != nil || len(report.Records) == 0 || report.Records[0].Status != StatusInvalid {
				t.Fatalf("flipped: %v %+v", err, report)
			}
		})
	}
}

// The ZIP comment of an Office file holds at most 65,535 octets: six mldsa87 records fit, a seventh does
// not, and SignFile then falls back to a sidecar without touching the file.
func TestOfficeCapacity(t *testing.T) {
	f := loadEmbedded(t)
	v := vectorByID(t, f.Vector)
	key, _ := NewPrivateKey(v.Algorithm, mustHex(t, v.SeedHex))
	for _, c := range f.Cases {
		if c.ID != "docx" && c.ID != "xlsx" && c.ID != "pptx" {
			continue
		}
		file := mustB64(t, c.SignedBase64)
		for i := 1; i < 6; i++ {
			var err error
			if file, err = SignEmbedded(file, v.Domain, v.Selector, key, &SignOptions{Time: Int64(v.Time + int64(i))}); err != nil {
				t.Fatalf("%s record %d: %v", c.ID, i+1, err)
			}
		}
		before := append([]byte(nil), file...)
		if _, err := SignEmbedded(file, v.Domain, v.Selector, key, &SignOptions{Time: Int64(v.Time + 6)}); !errors.Is(err, ErrFormat) {
			t.Fatalf("%s: seventh record: %v", c.ID, err)
		}
		res, err := SignFile(file, v.Domain, v.Selector, key, &SignOptions{Time: Int64(v.Time + 6)})
		if err != nil || res.Mode != "detached" || res.Format != "" || !bytes.Equal(res.File, before) || !bytes.Equal(file, before) {
			t.Fatalf("%s: SignFile: %v %+v", c.ID, err, res)
		}
		report, err := Verify(file, secureNet(t, map[string]string{f.DNSOwner: f.DNSTXT}).options(VerifyOptions{Sidecar: res.Sidecar}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		report, err = Verify(file, secureNet(t, map[string]string{f.DNSOwner: f.DNSTXT}).options(VerifyOptions{}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC, StatusVerifiedDNSSEC,
			StatusVerifiedDNSSEC, StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
	}
}

// --- sdpp-timestamp-example-00.json ---

type fixtureEvidence struct {
	Proofs           []TimestampEvidence `json:"proofs"`
	Status           string              `json:"status"`
	Tokens           int                 `json:"tokens"`
	TrustedTime      *int64              `json:"trusted_time"`
	AccuracyMs       *float64            `json:"accuracy_ms"`
	Authority        *string             `json:"authority"`
	RenewedTime      *int64              `json:"renewed_time"`
	RenewedAuthority *string             `json:"renewed_authority"`
	RenewBefore      *int64              `json:"renew_before"`
	Warnings         []string            `json:"warnings"`
}

type timestampFixture struct {
	fixtureHeader
	Vector                     string          `json:"vector"`
	TSARootPEM                 string          `json:"tsa_root_pem"`
	DirectToken                string          `json:"direct_token_base64"`
	DirectTime                 int64           `json:"direct_time"`
	RenewalToken               string          `json:"renewal_token_base64"`
	RenewalTime                int64           `json:"renewal_time"`
	BackdatedRenewalToken      string          `json:"backdated_renewal_token_base64"`
	BackdatedRenewalTime       int64           `json:"backdated_renewal_time"`
	RecordWithTokens           string          `json:"record_with_tokens"`
	TestDNSRoot                map[string]any  `json:"test_dns_root"`
	JointRecord                string          `json:"record_with_joint_token"`
	TamperedRecord             string          `json:"record_with_tampered_token"`
	ExpectedTimeEvidence       fixtureEvidence `json:"expected_time_evidence"`
	RecordWithBackdatedRenewal string          `json:"record_with_backdated_renewal"`
	ExpectedBackdatedEvidence  fixtureEvidence `json:"expected_backdated_time_evidence"`
	PQ                         struct {
		TSARootPEM      string `json:"tsa_root_pem"`
		Token           string `json:"token_base64"`
		Time            int64  `json:"time"`
		Authority       string `json:"authority"`
		RecordWithToken string `json:"record_with_token"`
	} `json:"pq"`
}

func sameInt64(a, b *int64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// checkEvidence compares TimeEvidence with an expectation; warnings are compared by count.
func checkEvidence(t *testing.T, got *TimeEvidence, want fixtureEvidence) {
	t.Helper()
	if got == nil || got.Status != want.Status || got.Tokens != want.Tokens || !sameInt64(got.TrustedTime, want.TrustedTime) ||
		(want.Proofs != nil && jsonText(got.Proofs) != jsonText(want.Proofs)) || (want.Status != "trusted" && len(got.Proofs) != 0) ||
		(got.AccuracyMs == nil) != (want.AccuracyMs == nil) || (got.AccuracyMs != nil && *got.AccuracyMs != *want.AccuracyMs) ||
		got.Authority != deref(want.Authority) || !sameInt64(got.RenewedTime, want.RenewedTime) ||
		got.RenewedAuthority != deref(want.RenewedAuthority) || !sameInt64(got.RenewBefore, want.RenewBefore) ||
		got.Warnings == nil || len(got.Warnings) != len(want.Warnings) {
		t.Fatalf("time evidence %s, want %s", jsonText(got), jsonText(want))
	}
}

func TestFixtureTimestampTrust(t *testing.T) {
	var f struct {
		fixtureHeader
		ContentHex string            `json:"content_hex"`
		Record     string            `json:"record"`
		Public     TimestampEvidence `json:"expected_public"`
		Custom     TimestampEvidence `json:"expected_custom"`
		NoAnchors  json.RawMessage   `json:"expected_without_anchors"`
	}
	readFixture(t, "sdpp-timestamp-trust-00.json", &f)
	record, err := ParseRecord(f.Record)
	if err != nil {
		t.Fatal(err)
	}
	line, err := DNSTXTRecord(record.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	net := secureNet(t, map[string]string{"pq1._sdpp.sdpp.net": line})
	for _, c := range []struct {
		roots []byte
		want  []TimestampEvidence
	}{
		{[]byte(PublicRoots), []TimestampEvidence{f.Public}},
		{[]byte(PublicTSARootsPEM), []TimestampEvidence{f.Custom}},
		{nil, []TimestampEvidence{}},
	} {
		report, err := Verify(mustHex(t, f.ContentHex), net.options(VerifyOptions{Sidecar: []byte(f.Record + "\n"), TSARoots: c.roots}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		ev := report.Records[0].TimeEvidence
		if jsonText(ev.Proofs) != jsonText(c.want) || (ev.TrustedTime != nil) != (c.roots != nil) {
			t.Errorf("unexpected timestamp provenance: %s, want %s", jsonText(ev.Proofs), jsonText(c.want))
		}
	}
	proof, err := VerifyPublicTimestamp(mustB64(t, record.TimestampTokens[0]), record.Signature)
	if err != nil || proof.AnchorSHA256 != f.Public.AnchorSHA256 || deref(proof.TrustVersion) != PublicTSARootsVersion {
		t.Fatalf("public proof %+v, %v", proof, err)
	}
}

func TestFixtureTimestampExample(t *testing.T) {
	var f timestampFixture
	readFixture(t, "sdpp-timestamp-example-00.json", &f)
	v := vectorByID(t, f.Vector)
	if f.RecordWithTokens != v.Record+"; tst="+f.DirectToken+"; tst="+f.RenewalToken ||
		f.RecordWithBackdatedRenewal != v.Record+"; tst="+f.DirectToken+"; tst="+f.BackdatedRenewalToken ||
		f.PQ.RecordWithToken != v.Record+"; tst="+f.PQ.Token {
		t.Fatal("the records are not the vector's record followed by the listed tokens")
	}
	if !(f.BackdatedRenewalTime < f.DirectTime && f.DirectTime < f.RenewalTime) {
		t.Fatal("times")
	}
	roots, err := LoadTSARoots([]byte(f.TSARootPEM))
	if err != nil {
		t.Fatal(err)
	}
	pqRoots, err := LoadTSARoots([]byte(f.PQ.TSARootPEM))
	if err != nil {
		t.Fatal(err)
	}
	public, err := LoadTSARoots([]byte(PublicTSARootsPEM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTSARoots(nil); err == nil {
		t.Fatal("LoadTSARoots accepted an empty bundle")
	}
	sig, direct, pqToken := mustB64(t, v.SignatureBase64), mustB64(t, f.DirectToken), mustB64(t, f.PQ.Token)
	for _, c := range []struct {
		name          string
		token, target []byte
		roots, other  []*x509.Certificate
		time          int64
		authority     string
	}{
		{"direct", direct, sig, roots, pqRoots, f.DirectTime, deref(f.ExpectedTimeEvidence.Authority)},
		{"renewal", mustB64(t, f.RenewalToken), direct, roots, pqRoots, f.RenewalTime, deref(f.ExpectedTimeEvidence.RenewedAuthority)},
		{"backdated-renewal", mustB64(t, f.BackdatedRenewalToken), direct, roots, pqRoots, f.BackdatedRenewalTime, deref(f.ExpectedTimeEvidence.Authority)},
		{"pq", pqToken, sig, pqRoots, roots, f.PQ.Time, f.PQ.Authority},
	} {
		t.Run(c.name, func(t *testing.T) {
			proof, err := VerifyTimestamp(c.token, c.target, c.roots)
			if err != nil {
				t.Fatal(err)
			}
			if proof.Time != c.time || proof.Authority != c.authority || proof.NotAfter <= proof.Time ||
				(c.name != "pq" && proof.NotAfter != *f.ExpectedTimeEvidence.RenewBefore) {
				t.Fatalf("proof %+v", proof)
			}
			if _, err := VerifyTimestamp(c.token, c.target, nil); err == nil {
				t.Error("verified without roots")
			}
			for _, other := range [][]*x509.Certificate{c.other, public} {
				if _, err := VerifyTimestamp(c.token, c.target, other); !errors.Is(err, ErrEvidence) {
					t.Errorf("verified with another root: %v", err)
				}
			}
			bad := append([]byte(nil), c.target...)
			bad[0] ^= 1
			if _, err := VerifyTimestamp(c.token, bad, c.roots); !errors.Is(err, ErrEvidence) {
				t.Errorf("verified over another target: %v", err)
			}
		})
	}

	content := mustHex(t, v.ContentHex)
	evidence := func(record string, tsaRoots []byte) *TimeEvidence {
		t.Helper()
		n := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT})
		report, err := Verify(content, n.options(VerifyOptions{Sidecar: []byte(record + "\n"), TSARoots: tsaRoots}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		return report.Records[0].TimeEvidence
	}
	rootPEM := []byte(f.TSARootPEM)
	checkEvidence(t, evidence(f.RecordWithTokens, rootPEM), f.ExpectedTimeEvidence)
	if evidence(f.JointRecord, rootPEM).Status != "trusted" || evidence(f.TamperedRecord, rootPEM).Status != "untrusted" {
		t.Fatal("incorrect joint or tampered timestamp status")
	}
	checkEvidence(t, evidence(f.RecordWithBackdatedRenewal, rootPEM), f.ExpectedBackdatedEvidence)
	// Without roots the tokens are not checked; with other roots none passes.
	checkEvidence(t, evidence(f.RecordWithTokens, nil), fixtureEvidence{Status: "not checked", Tokens: 2, Warnings: []string{}})
	untrusted := fixtureEvidence{Status: "untrusted", Tokens: 2, Warnings: []string{}}
	checkEvidence(t, evidence(f.RecordWithTokens, []byte(f.PQ.TSARootPEM)), untrusted)
	checkEvidence(t, evidence(f.RecordWithTokens, []byte(PublicRoots)), untrusted)
	// A renewal passes only when the token it covers passes.
	checkEvidence(t, evidence(v.Record+"; tst="+f.RenewalToken, rootPEM), fixtureEvidence{Status: "untrusted", Tokens: 1, Warnings: []string{}})
	checkEvidence(t, evidence(v.Record+"; tst="+f.PQ.Token+"; tst="+f.RenewalToken, rootPEM), untrusted)

	// Go verifies the RFC 9882 ML-DSA-87 token.
	pqProof, err := VerifyTimestamp(pqToken, sig, pqRoots)
	if err != nil {
		t.Fatal(err)
	}
	checkEvidence(t, evidence(f.PQ.RecordWithToken, []byte(f.PQ.TSARootPEM)), fixtureEvidence{Status: "trusted", Tokens: 1,
		TrustedTime: &f.PQ.Time, AccuracyMs: f.ExpectedTimeEvidence.AccuracyMs, Authority: &f.PQ.Authority, RenewBefore: &pqProof.NotAfter, Warnings: []string{}})
	// With both roots: the trusted time is the earliest passing direct token, whatever the order, and
	// renew_before comes from the latest passing token.
	both := append(append([]byte(nil), rootPEM...), f.PQ.TSARootPEM...)
	checkEvidence(t, evidence(v.Record+"; tst="+f.PQ.Token+"; tst="+f.DirectToken, both), fixtureEvidence{Status: "trusted", Tokens: 2,
		TrustedTime: &f.DirectTime, AccuracyMs: f.ExpectedTimeEvidence.AccuracyMs, Authority: f.ExpectedTimeEvidence.Authority, RenewBefore: &pqProof.NotAfter,
		Warnings: []string{"Independent timestamp chains (token numbers): 1; 2"}})
	branched := evidence(f.RecordWithTokens+"; tst="+f.DirectToken, rootPEM)
	if len(branched.Warnings) != 1 || branched.Warnings[0] != "Independent timestamp chains (token numbers): 1 -> 2; 3" {
		t.Fatalf("unexpected timestamp chains: %v", branched.Warnings)
	}
}
