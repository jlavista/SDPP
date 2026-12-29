package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

var errOffline = errors.New("network disabled in tests")

// signDNS answers the check of a signing key: writeKey and uploadKey publish their keys in it.
var signDNS = newZone("secure")

// TestMain keeps every test offline: DNS lookups, publisher HTTPS fetches and timestamp requests
// fail unless a test installs a mock, and nothing really sleeps.
func TestMain(m *testing.M) {
	collectDNS = func([]byte, *sdpp.TimestampOptions) (*sdpp.DNSSECEvidence, error) { return nil, errOffline }
	signLookup = signDNS.lookupKey
	tsaSend = func(string, []byte) ([]byte, error) {
		return nil, &tsaError{msg: "cannot connect: " + errOffline.Error(), retry: true, unreachable: true}
	}
	tsaSleep = func(time.Duration) {}
	verifyLookupProvider = func(string, string) (sdpp.Answer, error) { return sdpp.Answer{}, errOffline }
	verifyFetchHTTPSKey = func(string, string, string) ([]byte, error) { return nil, errOffline }
	checkLookup = func(string, string, string) (sdpp.Answer, error) { return sdpp.Answer{}, errOffline }
	checkGet = func(string, string, int) (*getResponse, error) { return nil, errOffline }
	witnessGet = func(context.Context, string, int, int64) ([]byte, error) { return nil, errOffline }
	fetchURL = func(string, int, string) ([]byte, error) { return nil, errOffline }
	publishClient.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errOffline })
	archivePoll = 0
	os.Exit(m.Run())
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "embedded", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

// runJSON runs a command that prints JSON and decodes its output into v.
func runJSON(t *testing.T, v any, args ...string) (int, string) {
	t.Helper()
	code, out, errs := runCLI(t, "", args...)
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("%v: exit %d, output is not JSON (%v): %q %s", args, code, err, out, errs)
	}
	return code, errs
}

// jsonKeys returns the sorted keys of a JSON object.
func jsonKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func checkKeys(t *testing.T, what string, raw json.RawMessage, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := jsonKeys(t, raw); !slices.Equal(got, want) {
		t.Errorf("%s keys: got %v, want %v", what, got, want)
	}
}

func newKey(t *testing.T, alg string) *sdpp.PrivateKey {
	t.Helper()
	k, err := sdpp.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keyText publishes key for selector._sdpp.domain in signDNS and returns its key file, unencrypted
// when passphrase is nil (fast to load).
func keyText(t *testing.T, key *sdpp.PrivateKey, domain, selector string, passphrase []byte) []byte {
	t.Helper()
	text, err := sdpp.ExportPrivateKey(key, domain, selector, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	signDNS.publish(t, domain, selector, keyLine(t, key))
	return []byte(text)
}

func writeKey(t *testing.T, path string, key *sdpp.PrivateKey, domain, selector string) string {
	t.Helper()
	return writeFile(t, path, keyText(t, key, domain, selector, nil))
}

// keyLine is the DNS TXT key record of key.
func keyLine(t *testing.T, key *sdpp.PrivateKey) string {
	t.Helper()
	line, err := sdpp.DNSTXTRecord(sdpp.PublicKey(key))
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// zone is a fake DNS zone: owner name (selector._sdpp.domain) -> key record line, all with one
// DNSSEC state. A simulated website needs the actual public key, not just its digest.
type zone struct {
	state   string
	records map[string]string
	keys    map[string][]byte
}

func newZone(state string) *zone {
	return &zone{state: state, records: map[string]string{}, keys: map[string][]byte{}}
}

// fakeDNS answers the key lookups of "sdpp verify" from a new zone until the test ends.
func fakeDNS(t *testing.T, state string) *zone {
	t.Helper()
	z := newZone(state)
	oldTXT, oldHTTPS := verifyLookupProvider, verifyFetchHTTPSKey
	t.Cleanup(func() { verifyLookupProvider, verifyFetchHTTPSKey = oldTXT, oldHTTPS })
	verifyLookupProvider, verifyFetchHTTPSKey = z.lookupProvider, z.fetchHTTPSKey
	return z
}

func (z *zone) lookupProvider(name, _ string) (sdpp.Answer, error) {
	return z.lookupTXT(name)
}

func (z *zone) publish(t *testing.T, domain, selector, line string) {
	t.Helper()
	owner, err := sdpp.DNSName(domain, selector)
	if err != nil {
		t.Fatal(err)
	}
	z.records[owner] = line
}

func (z *zone) lookupTXT(name string) (sdpp.Answer, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if line, ok := z.records[name]; ok {
		return sdpp.Answer{TXT: []string{line}, State: z.state}, nil
	}
	return sdpp.Answer{TXT: []string{}, State: z.state}, nil
}

func (z *zone) fetchHTTPSKey(domain, selector, ph string) ([]byte, error) {
	owner, err := sdpp.DNSName(domain, selector)
	if err != nil {
		return nil, err
	}
	if line, ok := z.records[owner]; ok && z.state == "insecure" {
		body, err := sdpp.HTTPSRecordFile(domain, selector, ph, line, z.keys[ph])
		return []byte(body), err
	}
	return nil, errors.New("HTTP 404")
}

// lookupKey is the check-domain lookup (sdpp.LookupKey) answered from the zone.
func (z *zone) lookupKey(domain, selector, _ string) (sdpp.Answer, error) {
	owner, err := sdpp.DNSName(domain, selector)
	if err != nil {
		return sdpp.Answer{}, err
	}
	return z.lookupTXT(owner)
}

// publisher serves the files of a fake publisher web site to check-domain: path -> body, HTTP 200,
// application/json and CORS-readable; any other path is HTTP 404.
type publisher map[string]string

func (p publisher) get(_, path string, limit int) (*getResponse, error) {
	body, ok := p[path]
	if !ok {
		return &getResponse{Status: 404, ContentType: "text/html", CORS: "*"}, nil
	}
	res := &getResponse{Status: 200, ContentType: "application/json", CORS: "*", Body: []byte(body)}
	if len(body) > limit {
		res.Body, res.Truncated = res.Body[:limit], true
	}
	return res, nil
}

// fakeCheck answers the lookups and fetches of "sdpp check-domain" until the test ends.
func fakeCheck(t *testing.T, z *zone, p publisher) {
	t.Helper()
	oldLookup, oldGet := checkLookup, checkGet
	t.Cleanup(func() { checkLookup, checkGet = oldLookup, oldGet })
	checkLookup, checkGet = z.lookupKey, p.get
}

// duplicateSDPPChunk returns a signed PNG with a second copy of its sdPP chunk: a malformed embedded block.
func duplicateSDPPChunk(t *testing.T, png []byte) []byte {
	t.Helper()
	for pos := 8; pos+12 <= len(png); {
		end := pos + 12 + int(binary.BigEndian.Uint32(png[pos:]))
		if end > len(png) {
			break
		}
		if string(png[pos+4:pos+8]) == "sdPP" {
			out := append([]byte(nil), png[:end]...)
			out = append(out, png[pos:end]...)
			return append(out, png[end:]...)
		}
		pos = end
	}
	t.Fatal("no sdPP chunk in the PNG")
	return nil
}
