package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// argv flattens strings and string slices into one argument list.
func argv(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		default:
			panic(fmt.Sprintf("argv: %T", p))
		}
	}
	return out
}

// signer is a signing identity of the tests: an unencrypted key file for domain/selector.
type signer struct {
	key      *sdpp.PrivateKey
	path     string
	domain   string
	selector string
}

func newSigner(t *testing.T, dir, alg, domain, selector string) *signer {
	t.Helper()
	k := newKey(t, alg)
	return &signer{key: k, path: writeKey(t, filepath.Join(dir, selector+".pem"), k, domain, selector), domain: domain, selector: selector}
}

// opts are the sign options naming this signer.
func (s *signer) opts() []string { return []string{"--key", s.path} }

// signingAs is the first line of standard error when s signs.
func (s *signer) signingAs(dnsChecked bool) string {
	if dnsChecked {
		return "Signing as " + s.selector + "._sdpp." + s.domain + "\n"
	}
	return "Signing as " + s.selector + "._sdpp." + s.domain + " (DNS not checked)\n"
}

func (s *signer) publish(t *testing.T, z *zone) {
	z.publish(t, s.domain, s.selector, keyLine(t, s.key))
}

func TestHelpAndVersion(t *testing.T) {
	usage := usageText()
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"-help"}} {
		if code, out, errs := runCLI(t, "", args...); code != 0 || out != usage || errs != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	if !strings.HasPrefix(usage, "sdpp "+version+" - ") || strings.Contains(usage, "25519") {
		t.Errorf("main help:\n%s", usage)
	}
	for name := range commands {
		if !strings.Contains(usage, "\n  "+name+" ") {
			t.Errorf("the main help does not list %s", name)
		}
	}
	for _, topic := range slices.Sorted(maps.Keys(commandHelp)) {
		if topic == "app" && !guiAvailable {
			continue // clionly_test.go
		}
		h, _ := helpFor(topic)
		if !strings.HasPrefix(h, "Usage: sdpp "+topic) || strings.Contains(h, "25519") {
			t.Errorf("help %s:\n%s", topic, h)
		}
		for _, args := range [][]string{{"help", topic}, {topic, "--help"}, {topic, "-h"}} {
			if code, out, errs := runCLI(t, "", args...); code != 0 || out != h+"\n" || errs != "" {
				t.Errorf("%v: exit %d, stderr %q, stdout:\n%s", args, code, errs, out)
			}
		}
	}
	want := fmt.Sprintf("sdpp %s (SDPP library %s)\n", version, sdpp.Version)
	for _, arg := range []string{"version", "--version", "-version", "-v"} {
		if code, out, _ := runCLI(t, "", arg); code != 0 || out != want {
			t.Errorf("%s: exit %d, %q", arg, code, out)
		}
	}
	for _, args := range [][]string{{"frobnicate"}, {"help", "frobnicate"}} {
		if code, out, errs := runCLI(t, "", args...); code != 2 || out != "" || errs != "sdpp: unknown command 'frobnicate'\n\n"+usage {
			t.Errorf("%v: exit %d, stderr %q", args, code, errs)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))
	s := []string{"--key", filepath.Join(dir, "k.pem")}
	keygen := []string{"keygen", "--domain", "example.org", "--selector", "k1", "--out-dir", dir}
	cases := []struct {
		args []string
		msg  string
	}{
		{argv("keygen", "--domain", "example.org"), "the following arguments are required: --selector"},
		{argv(keygen, "--alg", "ed25519"), "argument --alg: invalid choice: 'ed25519' (choose from 'mldsa87', 'mldsa65')"},
		{argv(keygen, "--https-out", "k1.json"), "unrecognized arguments: --https-out"},
		{argv(keygen, "--insecure-plaintext", "--passphrase-env", "P"), "--insecure-plaintext cannot be combined with --passphrase-env"},
		{argv(keygen, "--key", filepath.Join(dir, "k1.txt")),
			"--key must not use a public file extension (.txt or .pub)"},
		{argv("sign"), "the following arguments are required: FILE, --key"},
		{argv("sign", file, s, "--domain", "example.org"), "unrecognized arguments: --domain"},
		{argv("sign", file, s, "--selector", "k1"), "unrecognized arguments: --selector"},
		{argv("sign-folder", dir, s, "--domain", "example.org"), "unrecognized arguments: --domain"},
		{argv("sign-folder", dir, s, "--selector", "k1"), "unrecognized arguments: --selector"},
		{argv("sign", file, s, "--timestamp", "http://timestamp.digicert.com"), "unrecognized arguments: --timestamp"},
		{argv("sign", file, s, "--tsa-roots", "public"), "unrecognized arguments: --tsa-roots"},
		{argv("sign", file, s, "--no-timestamp", "--tsa", "http://timestamp.digicert.com"), "--no-timestamp cannot be combined with --tsa or --tsa-ca"},
		{argv("sign", file, s, "--tsa", "pq"),
			"--tsa pq (the experimental post-quantum timestamp authority) requires --tsa-ca PATH: its root is not in the built-in list"},
		{argv("sign", file, s, "--tsa", "ftp://tsa.example"), "--tsa must be an http:// or https:// URL"},
		{argv("sign", file, "extra.txt", s), "unrecognized arguments: extra.txt"},
		{argv("sign", file, "--key"), "argument --key: expected one argument"},
		{argv("sign-folder", dir, s, "--tsa-roots", "public"), "unrecognized arguments: --tsa-roots"},
		{argv("verify", file, "--resolver", "opendns"), "argument --resolver: invalid choice: 'opendns' (choose from 'cloudflare', 'google', 'quad9', 'dnssb')"},
		{argv("verify", file, "--no-tsa", "--tsa-ca", "roots.pem"), "--no-tsa cannot be combined with --tsa-ca"},
		{argv("verify", file, "--no-tsa", "--tsa-roots", "none"), "--tsa-roots cannot be combined with --tsa-ca or --no-tsa"},
		{argv("verify", file, "--algorithms", "ed25519"), "--algorithms takes a comma-separated list of mldsa87, mldsa65"},
		{argv("check-domain", "example.org"), "the following arguments are required: SELECTOR"},
		{argv("strip", file), "the following arguments are required: --out"},
		{argv("timestamp", file), "give exactly one of --out FILE or --in-place"},
		{argv("timestamp", file, "--in-place", "--out", "b.sdpp"), "give exactly one of --out FILE or --in-place"},
		{argv("timestamp", file, "--in-place", "--tsa-roots", "public"), "unrecognized arguments: --tsa-roots"},
		{argv("timestamp", file, "--in-place", "--record", "0"), "--record must be a positive integer or 'last'"},
		{argv("timestamp-attach", file, "--request", "r.tsq", "--response", "r.tsr", "--out", "o.sdpp", "--tsa-roots", "public"),
			"unrecognized arguments: --tsa-roots"},
	}
	for _, tc := range cases {
		code, out, errs := runCLI(t, "", tc.args...)
		head := "sdpp: " + tc.msg + "\nUsage: sdpp " + tc.args[0] + " "
		tail := "\nRun \"sdpp help " + tc.args[0] + "\" for details.\n"
		if code != 2 || out != "" || !strings.HasPrefix(errs, head) || !strings.HasSuffix(errs, tail) {
			t.Errorf("%v: exit %d, stdout %q, stderr:\n%s", tc.args, code, out, errs)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("usage errors wrote files: %v", entries)
	}

	// Other failures print only the message.
	missing := filepath.Join(dir, "missing.png")
	if code, out, errs := runCLI(t, "", "verify", missing); code != 2 || out != "" ||
		!strings.HasPrefix(errs, "sdpp: "+missing+": ") || strings.Contains(errs, "Usage:") {
		t.Errorf("missing file: exit %d, %q", code, errs)
	}
	if code, _, errs := runCLI(t, "", "sign-folder", file, "--key", "k.pem"); code != 2 ||
		errs != "sdpp: "+file+" is not a folder\n" {
		t.Errorf("sign-folder of a file: exit %d, %q", code, errs)
	}
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SDPP_TEST_PASS", "correct horse battery")
	t.Setenv("SDPP_TEST_UNSET", "")
	args := []string{"keygen", "--domain", "example.org", "--selector", "news", "--out-dir", dir, "--passphrase-env", "SDPP_TEST_PASS"}
	code, out, errs := runCLI(t, "", args...)
	if code != 0 || errs != "" {
		t.Fatalf("keygen: exit %d, %s", code, errs)
	}
	keyPath := filepath.Join(dir, "news.pem")
	created87, err := sdpp.LoadKeyFile(mustRead(t, keyPath), []byte("correct horse battery"))
	if err != nil || created87.Key.Algorithm() != sdpp.AlgorithmMLDSA87 || created87.Domain != "example.org" || created87.Selector != "news" {
		t.Fatalf("private key: %+v %v", created87, err)
	}
	if label, err := sdpp.KeyFileLabel(mustRead(t, keyPath)); err != nil || !label.Encrypted {
		t.Error("the private key is not encrypted")
	}
	key := created87.Key
	line := keyLine(t, key)
	ph, _ := sdpp.KeyFingerprint(key.PublicKey())
	stem, _ := sdpp.KeyFileStem(ph)
	txtPath, pubPath := filepath.Join(dir, stem+".txt"), filepath.Join(dir, stem+".pub")
	prefix := "v=SDPP1; d=example.org; s=news; a=mldsa87; "
	if !strings.HasPrefix(line, "v=SDPP1; a=mldsa87; ph=") || string(mustRead(t, txtPath)) != prefix+"ph="+ph+"\n" {
		t.Fatalf("key record file %q, want the line %q", mustRead(t, txtPath), line)
	}
	if string(mustRead(t, pubPath)) != prefix+"p="+base64.StdEncoding.EncodeToString(key.PublicKey())+"\n" {
		t.Fatal("public key file mismatch")
	}
	want := "Created an ML-DSA-87 key (post-quantum signature) for example.org, selector news:\n" +
		"  " + keyPath + "  private key (encrypted): keep it private and backed up, never publish it\n" +
		"  " + txtPath + "  key record\n" +
		"  " + pubPath + "  public key\n\n" +
		"Use DNSSEC if possible. Never reuse a selector, even after revocation or deletion.\n" +
		"1. Publish this DNS TXT record:\n" +
		"     Name   news._sdpp.example.org\n" +
		"     Value  " + line + "\n" +
		"2. For unsigned DNS, serve " + stem + ".txt, unchanged and without redirects, at\n" +
		"     https://example.org/.well-known/sdpp/" + stem + ".txt\n" +
		"3. Recommended: serve " + stem + ".pub at\n" +
		"     https://example.org/.well-known/sdpp/" + stem + ".pub\n" +
		"4. For unsigned DNS, request a capture and confirm a matching replay before signing:\n" +
		"     sdpp witness save --domain example.org --selector news\n" +
		"     sdpp witness status --domain example.org --selector news\n" +
		"Save the original ph for revocation: " + ph + "\nAt the original .txt URL, the revocation file is:\n" + prefix + "ph=\n"
	if out != want {
		t.Errorf("keygen output:\n%s\nwant:\n%s", out, want)
	}

	// Never overwrite: a second run fails and changes nothing.
	before := mustRead(t, keyPath)
	code, out, errs = runCLI(t, "", args...)
	if code != 2 || out != "" || errs != "sdpp: "+keyPath+" already exists; refusing to overwrite it\n" || !bytes.Equal(mustRead(t, keyPath), before) {
		t.Errorf("second keygen: exit %d, %q", code, errs)
	}
	other := t.TempDir()
	writeFile(t, filepath.Join(other, "download.pub"), mustRead(t, pubPath))
	code, _, errs = runCLI(t, "", "keygen", "--domain", "example.org", "--selector", "news", "--out-dir", other, "--insecure-plaintext")
	if entries, _ := os.ReadDir(other); code != 2 || !strings.Contains(errs, "already used") || len(entries) != 1 {
		t.Errorf("keygen next to an existing .pub: exit %d, %q, %d files", code, errs, len(entries))
	}

	// ML-DSA-65, unencrypted, as JSON.
	var raw json.RawMessage
	code, errs = runJSON(t, &raw, "keygen", "--domain", "example.org", "--selector", "k65", "--alg", "mldsa65", "--out-dir", dir,
		"--insecure-plaintext", "--json")
	checkKeys(t, "keygen --json", raw, "algorithm", "domain", "selector", "dns_name", "dns_txt", "https_url", "https_file",
		"pub_url", "pub_file", "private_key", "encrypted", "ph", "https_revocation")
	var created createdKey
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	k65 := filepath.Join(dir, "k65.pem")
	stem, _ = sdpp.KeyFileStem(created.PH)
	if code != 0 || created.Algorithm != "mldsa65" || created.Encrypted || created.KeyFile != k65 || created.DNSName != "k65._sdpp.example.org" ||
		created.HTTPSURL != "https://example.org/.well-known/sdpp/"+stem+".txt" || created.PubURL != "https://example.org/.well-known/sdpp/"+stem+".pub" ||
		created.HTTPSFile != filepath.Join(dir, stem+".txt") || created.PubFile != filepath.Join(dir, stem+".pub") ||
		!strings.HasPrefix(created.DNSTXT, "v=SDPP1; a=mldsa65; ph=") {
		t.Errorf("keygen --json: exit %d, %+v", code, created)
	}
	if errs != "warning: the private key "+k65+" is NOT encrypted (--insecure-plaintext): anyone who can read it can sign as example.org\n" {
		t.Errorf("plaintext warning: %q", errs)
	}
	plain, err := sdpp.LoadKeyFile(mustRead(t, k65), nil)
	if err != nil || plain.Selector != "k65" || plain.Key.Algorithm() != sdpp.AlgorithmMLDSA65 || keyLine(t, plain.Key) != created.DNSTXT {
		t.Errorf("ML-DSA-65 key: %v", err)
	}

	// Passphrases from a standard input that is not a terminal: one line per prompt.
	for _, tc := range []struct {
		name, stdin, err string
	}{
		{"match", "a passphrase\r\na passphrase\r\n", ""},
		{"mismatch", "a passphrase\nanother one\n", "Passphrases must be nonempty and match"},
		{"empty", "\n", "Passphrases must be nonempty and match"},
		{"eof", "", "no passphrase given (use --passphrase-env NAME when not running in a terminal)"},
	} {
		d := t.TempDir()
		code, _, errs := runCLI(t, tc.stdin, "keygen", "--domain", "example.org", "--selector", "k1", "--out-dir", d)
		entries, _ := os.ReadDir(d)
		if tc.err == "" {
			if _, err := sdpp.LoadKeyFile(mustRead(t, filepath.Join(d, "k1.pem")), []byte("a passphrase")); code != 0 || err != nil {
				t.Errorf("%s: exit %d, %s %v", tc.name, code, errs, err)
			}
		} else if code != 2 || errs != "sdpp: "+tc.err+"\n" || len(entries) != 0 {
			t.Errorf("%s: exit %d, %q, %d files", tc.name, code, errs, len(entries))
		}
	}
	d := t.TempDir()
	code, _, errs = runCLI(t, "", "keygen", "--domain", "example.org", "--selector", "k1", "--out-dir", d, "--passphrase-env", "SDPP_TEST_UNSET")
	if entries, _ := os.ReadDir(d); code != 2 || errs != "sdpp: Environment variable SDPP_TEST_UNSET is not set or empty\n" || len(entries) != 0 {
		t.Errorf("unset passphrase variable: exit %d, %q", code, errs)
	}
}

func TestSignKeys(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("hello\n"))
	enc := keyText(t, newKey(t, sdpp.AlgorithmMLDSA65), "example.org", "k1", []byte("open sesame"))
	keyPath := writeFile(t, filepath.Join(dir, "k1.pem"), enc)
	const signingAs = "Signing as k1._sdpp.example.org (DNS not checked)\n"
	t.Setenv("SDPP_TEST_PASS", "open sesame")
	t.Setenv("SDPP_TEST_UNSET", "")
	sign := func(stdin, key string, extra ...string) (int, string) {
		os.Remove(file + ".sdpp")
		code, _, errs := runCLI(t, stdin, argv("sign", file, "--key", key, "--no-timestamp", extra)...)
		if code != 0 && fileExists(file+".sdpp") {
			t.Errorf("a failed sign wrote %s.sdpp", file)
		}
		return code, errs
	}
	if code, errs := sign("", keyPath, "--passphrase-env", "SDPP_TEST_PASS"); code != 0 {
		t.Errorf("passphrase from the environment: exit %d, %s", code, errs)
	}
	if code, errs := sign("open sesame\n", keyPath); code != 0 {
		t.Errorf("passphrase from stdin: exit %d, %s", code, errs)
	}
	if code, errs := sign("wrong\n", keyPath); code != 2 || !strings.HasPrefix(errs, signingAs+"sdpp: cannot load private key (wrong passphrase") {
		t.Errorf("wrong passphrase: exit %d, %q", code, errs)
	}
	if code, errs := sign("", keyPath); code != 2 || errs != signingAs+"sdpp: no passphrase given (use --passphrase-env NAME when not running in a terminal)\n" {
		t.Errorf("no passphrase: exit %d, %q", code, errs)
	}
	if code, errs := sign("", keyPath, "--passphrase-env", "SDPP_TEST_UNSET"); code != 2 ||
		errs != signingAs+"sdpp: Environment variable SDPP_TEST_UNSET is not set or empty\n" {
		t.Errorf("unset variable: exit %d, %q", code, errs)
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
	edPath := writeFile(t, filepath.Join(dir, "ed.pem"), append([]byte("SDPP-Domain: example.org\nSDPP-Selector: k1\n\n"), edPEM...))
	if code, errs := sign("", edPath); code != 2 || !strings.Contains(errs, "expected ML-DSA-65 or ML-DSA-87") {
		t.Errorf("Ed25519 key: exit %d, %q", code, errs)
	}
}

func TestSignDetachedAndEmbedded(t *testing.T) {
	n := newFakeTSANet(t)
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	b := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.net", "press")
	a.publish(t, z)
	b.publish(t, z)

	report := writeFile(t, filepath.Join(dir, "report.txt"), []byte("quarterly report\n"))
	code, out, errs := runCLI(t, "", argv("sign", report, a.opts(), "--no-timestamp")...)
	want := report + ".sdpp\n" +
		"  Signature    detached (.sdpp)\n" +
		"  Algorithm    ML-DSA-87 (post-quantum signature)\n" +
		"  Signed by    example.org (selector \"key1\")\n" +
		"  Timestamp    none (--no-timestamp)\n"
	if code != 0 || errs != a.signingAs(false) || out != want {
		t.Fatalf("sign: exit %d, stderr %q, stdout:\n%s", code, errs, out)
	}

	// A second signer appends its record to the .sdpp file.
	var raw json.RawMessage
	code, errs = runJSON(t, &raw, argv("sign", report, b.opts(), "--no-timestamp", "--json")...)
	checkKeys(t, "sign --json", raw, "path", "mode", "format", "algorithm", "domain", "selector", "dns_txt", "timestamp", "warnings")
	var res signJSON
	json.Unmarshal(raw, &res)
	if code != 0 || errs != b.signingAs(false) || res.DNSTXT != keyLine(t, b.key) || res.Path != report+".sdpp" || res.Mode != "detached" || res.Format != nil || res.Algorithm != "mldsa65" ||
		res.Domain != "example.net" || res.Selector != "press" || res.Timestamp != nil || !strings.Contains(string(raw), `"warnings": []`) {
		t.Errorf("sign --json: exit %d, %s", code, raw)
	}
	code, out, _ = runCLI(t, "", "verify", report)
	if code != 0 || !strings.HasPrefix(out, report+": signatures in "+report+".sdpp\n\nSignature 1 of 2\n  Result       Verified (DNSSEC)\n") ||
		!strings.Contains(out, "\nSignature 2 of 2\n  Result       Verified (DNSSEC)\n  Signed by    example.net (selector \"press\")\n"+
			"  Algorithm    ML-DSA-65 (post-quantum signature)\n  Authorized   DNSSEC-signed key record at press._sdpp.example.net\n") {
		t.Errorf("verify: exit %d:\n%s", code, out)
	}

	var policy verifyJSON
	for _, mode := range []struct {
		flags []string
		exit  int
	}{{nil, 1}, {[]string{"--any-expected"}, 0}} {
		args := append([]string{"verify", report, "--expected-domain", "EXAMPLE.NET.", "--json"}, mode.flags...)
		code, errs := runJSON(t, &policy, args...)
		if code != mode.exit || errs != "" || policy.Verified != (mode.exit == 0) || !policy.Summary.AllRecordsVerified ||
			policy.Summary.ExpectedDomainVerified == nil || !*policy.Summary.ExpectedDomainVerified || len(policy.Records) != 2 {
			t.Fatalf("expected-domain policy: exit %d, %s, %+v", code, errs, policy)
		}
	}

	// Embedded in a PNG image.
	png := writeFile(t, filepath.Join(dir, "photo.png"), fixture(t, "sample.png"))
	signedPNG := filepath.Join(dir, "photo-signed.png")
	code, out, errs = runCLI(t, "", argv("sign", png, a.opts(), "--embed", "--no-timestamp")...)
	if code != 0 || errs != a.signingAs(false) || !strings.HasPrefix(out, signedPNG+"\n  Signature    embedded in the PNG image\n") || fileExists(png+".sdpp") {
		t.Fatalf("sign --embed: exit %d, %s\n%s", code, errs, out)
	}
	code, out, _ = runCLI(t, "", "verify", signedPNG)
	if code != 0 || !strings.HasPrefix(out, signedPNG+": signature embedded in the PNG image\n\n  Result       Verified (DNSSEC)\n") {
		t.Errorf("verify embedded: exit %d:\n%s", code, out)
	}
	if code, _, errs := runCLI(t, "", argv("sign", png, a.opts(), "--embed", "--no-timestamp")...); code != 2 ||
		errs != "sdpp: "+signedPNG+" already exists; refusing to overwrite it\n" {
		t.Errorf("sign --embed over an existing file: exit %d, %q", code, errs)
	}
	stripped := filepath.Join(dir, "stripped.png")
	if code, out, _ := runCLI(t, "", "strip", signedPNG, "--out", stripped); code != 0 || out != stripped+"\n" ||
		!bytes.Equal(mustRead(t, stripped), fixture(t, "sample.png")) {
		t.Errorf("strip: exit %d, %q", code, out)
	}
	if code, _, errs := runCLI(t, "", "strip", signedPNG, "--out", stripped); code != 2 || !strings.Contains(errs, "already exists") {
		t.Errorf("strip over an existing file: exit %d, %q", code, errs)
	}
	taken := writeFile(t, filepath.Join(dir, "taken.png"), []byte("x"))
	if code, _, errs := runCLI(t, "", argv("sign", png, a.opts(), "--embed", "--out", taken, "--no-timestamp")...); code != 2 ||
		!strings.Contains(errs, "already exists") || string(mustRead(t, taken)) != "x" {
		t.Errorf("sign --out over an existing file: exit %d, %q", code, errs)
	}

	// A format without an embedded signature falls back to FILE.sdpp with a note.
	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("notes\n"))
	code, out, errs = runCLI(t, "", argv("sign", notes, a.opts(), "--embed", "--no-timestamp")...)
	if code != 0 || errs != a.signingAs(false)+"note: notes.txt cannot carry an embedded signature (not a format that can carry an embedded signature); writing "+
		notes+".sdpp instead\n" || !strings.HasPrefix(out, notes+".sdpp\n  Signature    detached (.sdpp)\n") {
		t.Errorf("sign --embed of a text file: exit %d, %q\n%s", code, errs, out)
	}
	if calls := n.callLog(); len(calls) != 0 {
		t.Errorf("--no-timestamp contacted %v", calls)
	}
}

// officeFixture is the unsigned DOCX document of sdpp-embedded-vectors-00.json.
func officeFixture(t *testing.T) []byte {
	t.Helper()
	var f struct {
		Cases []struct {
			ID       string `json:"id"`
			Unsigned string `json:"unsigned_base64"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join("..", "..", "fixtures", "sdpp-embedded-vectors-00.json")), &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		if c.ID == "docx" {
			b, err := base64.StdEncoding.DecodeString(c.Unsigned)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatal("no docx case in sdpp-embedded-vectors-00.json")
	return nil
}

// An Office document's ZIP comment holds at most 65,535 bytes: six ML-DSA-87 records fit, and the
// seventh signature goes into a .sdpp file with a note saying why.
func TestSignOfficeCapacity(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t, sdpp.AlgorithmMLDSA87)
	var s *signer
	in := writeFile(t, filepath.Join(dir, "memo.docx"), officeFixture(t))
	for i := 1; i <= 7; i++ {
		selector := fmt.Sprintf("k%d", i)
		s = &signer{key, writeKey(t, filepath.Join(dir, selector+".pem"), key, "example.org", selector), "example.org", selector}
		out := filepath.Join(dir, fmt.Sprintf("memo%d.docx", i))
		code, stdout, errs := runCLI(t, "", argv("sign", in, s.opts(), "--embed", "--out", out, "--no-timestamp")...)
		if i < 7 {
			if code != 0 || errs != s.signingAs(false) || !strings.HasPrefix(stdout, out+"\n  Signature    embedded in the Word document\n") {
				t.Fatalf("signature %d: exit %d, %q\n%s", i, code, errs, stdout)
			}
			in = out
			continue
		}
		note := s.signingAs(false) + "note: memo6.docx cannot carry an embedded signature (DOCX ZIP comment exceeds 65535 bytes); writing " + out + " instead\n"
		if code != 0 || errs != note || !strings.HasPrefix(stdout, out+"\n  Signature    detached (.sdpp)\n") || fileExists(in+".sdpp") || !fileExists(out) {
			t.Errorf("signature 7: exit %d, %q\n%s", code, errs, stdout)
		}
	}
	// Without --out, the 7th signature falls back to memo6.docx.sdpp.
	code, stdout, errs := runCLI(t, "", argv("sign", in, s.opts(), "--embed", "--no-timestamp")...)
	defaultNote := s.signingAs(false) + "note: memo6.docx cannot carry an embedded signature (DOCX ZIP comment exceeds 65535 bytes); writing " + in + ".sdpp instead\n"
	if code != 0 || errs != defaultNote || !strings.HasPrefix(stdout, in+".sdpp\n  Signature    detached (.sdpp)\n") || !fileExists(in+".sdpp") {
		t.Errorf("signature 7 default fallback: exit %d, %q\n%s", code, errs, stdout)
	}
	var embedded inspectResult
	runJSON(t, &embedded, "inspect", filepath.Join(dir, "memo5.docx"), "--json")
	if embedded.Signature != "embedded" || len(embedded.Records) != 5 {
		t.Errorf("memo5.docx: %s, %d records", embedded.Signature, len(embedded.Records))
	}
}

func TestSignEmbedOutFallback(t *testing.T) {
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	s.publish(t, z)

	notes := writeFile(t, filepath.Join(dir, "notes.txt"), []byte("hello detached fallback\n"))
	customOut := filepath.Join(dir, "custom.sdpp")
	code, stdout, errs := runCLI(t, "", argv("sign", notes, s.opts(), "--embed", "--out", customOut, "--no-timestamp")...)
	wantNote := s.signingAs(false) + "note: notes.txt cannot carry an embedded signature (not a format that can carry an embedded signature); writing " + customOut + " instead\n"
	if code != 0 || errs != wantNote || !strings.HasPrefix(stdout, customOut+"\n  Signature    detached (.sdpp)\n") {
		t.Fatalf("sign --embed --out fallback: exit %d, errs=%q\n%s", code, errs, stdout)
	}
	if !fileExists(customOut) || fileExists(notes+".sdpp") {
		t.Fatalf("expected %s to exist and %s.sdpp not to exist", customOut, notes)
	}
	code, out, errs := runCLI(t, "", "verify", notes, "--sidecar", customOut, "--no-tsa")
	if code != 0 || errs != "" || !strings.Contains(out, "Verified (DNSSEC)") {
		t.Fatalf("verify custom sidecar: exit %d, errs=%q\n%s", code, errs, out)
	}
}

func TestInspectKeyRevocation(t *testing.T) {
	const line = "v=SDPP1; d=press.example.org; s=key1; a=mldsa87; ph="
	path := writeFile(t, filepath.Join(t.TempDir(), "download.txt"), []byte(line+"\n"))
	var d diagnostic
	if code, err := runJSON(t, &d, "inspect-key", path, "--json"); code != 0 || err != "" || !d.Consistent || d.Verified || !d.Revoked || d.Domain != "press.example.org" || d.Selector != "key1" || d.Algorithm != "mldsa87" || d.PH != "" || d.Filename != "" || d.URL != "" {
		t.Fatal(code, err, d)
	}
	if code, out, err := runCLI(t, "", "inspect-key", path); code != 0 || !strings.Contains(out, "Revoked file") || !strings.Contains(out, "unknown without the original fingerprint") || strings.Contains(out, "https://") {
		t.Fatal(code, out, err)
	}
	writeFile(t, path, []byte(line+"\r\n"))
	if code, _, _ := runCLI(t, "", "inspect-key", path); code != 2 {
		t.Fatal("accepted CRLF offline")
	}
}

func TestPublicFileDiagnostics(t *testing.T) {
	v := fixtureVector(t, "mldsa87-detached")
	r, err := sdpp.ParseRecord(v.Record)
	if err != nil {
		t.Fatal(err)
	}
	ph, _ := sdpp.KeyFingerprint(r.PublicKey)
	body, _ := sdpp.HTTPSKeyFile(r.PublicKey, r.Domain, r.Selector)
	pub, _ := sdpp.PublicKeyFile(r.PublicKey, r.Domain, r.Selector)
	dir := t.TempDir()
	record := writeFile(t, filepath.Join(dir, "signed.sdpp"), []byte(v.Record+"\n"))
	oldGet, oldDNS := verifyFetchHTTPSKey, verifyLookupProvider
	t.Cleanup(func() { verifyFetchHTTPSKey, verifyLookupProvider = oldGet, oldDNS })
	verifyLookupProvider = func(string, string) (sdpp.Answer, error) { t.Fatal("unexpected DNS"); return sdpp.Answer{}, errOffline }
	calls := 0
	verifyFetchHTTPSKey = func(d, s, p string) ([]byte, error) {
		calls++
		if d != r.Domain || s != r.Selector || p != ph {
			t.Fatalf("wrong identity: %s/%s/%s", d, s, p)
		}
		return []byte(body), nil
	}
	for ext, data := range map[string]string{".txt": body, ".pub": pub} {
		path := writeFile(t, filepath.Join(dir, "download.txt"), []byte(data))
		var d diagnostic
		if code, err := runJSON(t, &d, "inspect-key", path, "--json"); code != 0 || err != "" || !d.Consistent || d.Verified || d.URL != "https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3"+ext || calls != 0 {
			t.Fatal(code, err, d)
		}
	}
	for _, args := range [][]string{{"--record", record}, {"--domain", "Example.org.", "--selector", "key1", "--ph", ph}} {
		var d diagnostic
		if code, err := runJSON(t, &d, argv("lookup-key", "--json", args)...); code != 0 || err != "" || d.Verified || d.PH != ph {
			t.Fatal(code, err, d)
		}
	}
	for _, extra := range [][]string{{"--domain", r.Domain}, {"--selector", r.Selector}, {"--ph", ph}, {"--ph="}, {"--domain", r.Domain, "--selector", r.Selector}} {
		if code, out, _ := runCLI(t, "", argv("lookup-key", "--json", "--record", record, extra)...); code != 2 || out != "" || calls != 2 {
			t.Fatal("mixed identity flags", extra)
		}
	}
	for _, invalid := range []string{
		strings.Replace(v.Record, r.Domain, "other.example", 1) + "\n",
		v.Record + "\n" + v.Record + "\n",
		"unsigned\n",
	} {
		path := writeFile(t, filepath.Join(dir, "invalid.sdpp"), []byte(invalid))
		if code, out, _ := runCLI(t, "", "lookup-key", "--json", "--record", path); code != 2 || out != "" || calls != 2 {
			t.Fatal("invalid signature triggered a lookup")
		}
	}
	body = strings.Replace(body, ph, "", 1)
	var raw json.RawMessage
	if code, err := runJSON(t, &raw, "lookup-key", "--domain", r.Domain, "--selector", r.Selector, "--ph", ph, "--json"); code != 0 || err != "" {
		t.Fatal(code, err)
	}
	checkKeys(t, "historical marker", raw, "domain", "selector", "algorithm", "ph", "not_after", "filename", "url", "revoked", "consistent", "verified")
	var marker map[string]any
	if err := json.Unmarshal(raw, &marker); err != nil || marker["ph"] != nil || marker["not_after"] != nil || marker["revoked"] != true || marker["verified"] != false ||
		marker["filename"] != "gh7q-lenc-mzts-7hep-z4d3.txt" || marker["url"] != "https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt" {
		t.Fatal(string(raw), err)
	}
}

func TestLookupEmbeddedChecksContent(t *testing.T) {
	key := newKey(t, "mldsa87")
	signed, err := sdpp.SignEmbedded([]byte("const note = 'original';\n"), "example.org", "key1", key, &sdpp.SignOptions{Filename: "note.js"})
	if err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, filepath.Join(t.TempDir(), "note.js"), signed)
	old := verifyFetchHTTPSKey
	t.Cleanup(func() { verifyFetchHTTPSKey = old })
	calls := 0
	verifyFetchHTTPSKey = func(d, s, ph string) ([]byte, error) {
		calls++
		body, err := sdpp.HTTPSKeyFile(key.PublicKey(), d, s)
		return []byte(body), err
	}
	if code, _, err := runCLI(t, "", "lookup-key", "--record", path); code != 0 || calls != 1 {
		t.Fatal(code, err)
	}
	writeFile(t, path, bytes.Replace(signed, []byte("original"), []byte("tampered"), 1))
	if code, _, err := runCLI(t, "", "lookup-key", "--record", path); code != 2 || calls != 1 || !strings.Contains(err, "content") {
		t.Fatal(code, calls, err)
	}
}

func TestVerifyResults(t *testing.T) {
	newFakeTSANet(t)
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	a.publish(t, z)
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("signed text\n"))
	if code, _, errs := runCLI(t, "", argv("sign", file, a.opts(), "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}

	code, out, errs := runCLI(t, "", "verify", file, "--json")
	t.Logf("sdpp verify --json:\n%s", out)
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &top); err != nil {
		t.Fatalf("exit %d, %s %s", code, out, errs)
	}
	checkKeys(t, "verify --json", []byte(out), "file", "binding", "records", "key_lookups", "https_lookups", "summary", "verified")
	var records []json.RawMessage
	json.Unmarshal(top["records"], &records)
	if len(records) != 1 {
		t.Fatalf("records: %s", top["records"])
	}
	checkKeys(t, "record", records[0], "path", "status", "reason", "domain", "selector", "algorithm", "time", "time_evidence", "resolvers")
	var rec map[string]json.RawMessage
	json.Unmarshal(records[0], &rec)
	checkKeys(t, "time_evidence", rec["time_evidence"], "status", "tokens", "trusted_time", "authority", "renewed_time",
		"renewed_authority", "renew_before", "warnings", "accuracy_ms", "proofs")
	var res verifyJSON
	json.Unmarshal([]byte(out), &res)
	r := res.Records[0]
	if code != 0 || !res.Verified || res.File != file || res.Binding != "detached" || res.KeyLookups != 1 || res.HTTPSLookups != 0 ||
		r.Status != sdpp.StatusVerifiedDNSSEC || deref(r.Domain) != "example.org" || deref(r.Selector) != "key1" ||
		deref(r.Algorithm) != "mldsa87" || r.Time == nil || r.TimeEvidence == nil || r.TimeEvidence.Status != "absent" ||
		r.TimeEvidence.Tokens != 0 || r.TimeEvidence.TrustedTime != nil || r.TimeEvidence.Warnings == nil {
		t.Errorf("verify --json: exit %d, %+v %+v", code, res, r.TimeEvidence)
	}
	for domain, wantCode := range map[string]int{"example.org": 0, "sub.example.org": 1} {
		code, out, errs := runCLI(t, "", "verify", file, "--expected-domain", domain, "--json")
		var matching verifyJSON
		if err := json.Unmarshal([]byte(out), &matching); err != nil || code != wantCode ||
			matching.Verified != (wantCode == 0) || matching.ExpectedDomain != domain {
			t.Fatalf("expected %s: exit %d, %s %s", domain, code, out, errs)
		}
	}
	code, out, _ = runCLI(t, "", "verify", file)
	if code != 0 || !strings.HasPrefix(out, file+": signatures in "+file+".sdpp\n\n"+
		"  Result       Verified (DNSSEC)\n"+
		"  Signed by    example.org (selector \"key1\")\n"+
		"  Algorithm    ML-DSA-87 (post-quantum signature)\n"+
		"  Authorized   DNSSEC-signed key record at key1._sdpp.example.org\n"+
		"  Signed at    ") ||
		!strings.HasSuffix(out, " (stated by the signer)\n  Resolvers    cloudflare\n  Timestamp    none (the signing time is only the signer's claim)\n") ||
		strings.Contains(strings.ToLower(out), "post-quantum verified") {
		t.Errorf("verify: exit %d:\n%s", code, out)
	}

	// The publisher is contacted only after opt-in, never to obtain missing votes.
	z.state = "insecure"
	code, _ = runJSON(t, &res, "verify", file, "--json")
	if code != 0 || res.HTTPSLookups != 0 || !res.Verified || res.Records[0].Status != sdpp.StatusVerifiedDNS {
		t.Fatal("three matching answers should verify without publisher contact")
	}
	code, out, _ = runCLI(t, "", "verify", file, "--confirm-publisher")
	_, _, url, _, _ := testPublication(t, a.key)
	if code != 0 || !strings.Contains(out, "  Result       Verified (DNS + HTTPS)\n") || !strings.Contains(out, "  Authorized   key record at "+
		"key1._sdpp.example.org (zone not DNSSEC-signed) and the matching labeled HTTPS file at "+url+"\n") {
		t.Errorf("verify (DNS + HTTPS): exit %d:\n%s", code, out)
	}
	runJSON(t, &res, "verify", file, "--confirm-publisher", "--json")
	if res.KeyLookups != 1 || res.HTTPSLookups != 1 {
		t.Errorf("lookups %d/%d", res.KeyLookups, res.HTTPSLookups)
	}
	z.state = "secure"

	statuses := func(args ...string) (int, string, string) {
		t.Helper()
		var res verifyJSON
		code, _ := runJSON(t, &res, append(append([]string{"verify"}, args...), "--json")...)
		if len(res.Records) != 1 {
			t.Fatalf("%v: %d records", args, len(res.Records))
		}
		return code, res.Records[0].Status, res.Records[0].Reason
	}
	if code, status, reason := statuses(file, "--algorithms", "mldsa65"); code != 1 || status != sdpp.StatusUnableToVerify ||
		reason != "Algorithm mldsa87 is refused by local policy" {
		t.Errorf("--algorithms mldsa65: exit %d, %s: %s", code, status, reason)
	}
	if code, status, _ := statuses(file, "--algorithms", "mldsa65, mldsa87"); code != 0 || status != sdpp.StatusVerifiedDNSSEC {
		t.Errorf("--algorithms mldsa65,mldsa87: exit %d, %s", code, status)
	}
	revocation, err := sdpp.RevocationTXTRecord(sdpp.AlgorithmMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	z.publish(t, "example.org", "key1", revocation)
	if code, status, _ := statuses(file); code != 1 || status != sdpp.StatusRevoked {
		t.Errorf("revoked: exit %d, %s", code, status)
	}
	z.publish(t, "example.org", "key1", keyLine(t, newKey(t, sdpp.AlgorithmMLDSA87)))
	if code, status, reason := statuses(file); code != 1 || status != sdpp.StatusUnableToVerify || !strings.Contains(reason, "fingerprint") {
		t.Errorf("another key published: exit %d, %s: %s", code, status, reason)
	}
	a.publish(t, z)
	verifyLookupProvider = func(string, string) (sdpp.Answer, error) { return sdpp.Answer{}, errors.New("resolver unreachable") }
	if code, status, reason := statuses(file); code != 1 || status != sdpp.StatusUnableToVerify || !strings.Contains(reason, "DNS lookup failed") {
		t.Errorf("lookup failure: exit %d, %s: %s", code, status, reason)
	}
	verifyLookupProvider = z.lookupProvider
	os.WriteFile(file, []byte("tampered text\n"), 0o644)
	if code, status, reason := statuses(file); code != 1 || status != sdpp.StatusInvalid || reason != "Content digest mismatch" {
		t.Errorf("tampered: exit %d, %s: %s", code, status, reason)
	}

	// Unsigned and malformed files (the binding names the format, not where a signature is).
	png := writeFile(t, filepath.Join(dir, "plain.png"), fixture(t, "sample.png"))
	code, out, _ = runCLI(t, "", "verify", png)
	if code != 1 || !strings.HasPrefix(out, png+": no signature found\n\n  Summary      No signature\n  Result       Unsigned\n") {
		t.Errorf("unsigned: exit %d:\n%s", code, out)
	}
	runJSON(t, &res, "verify", png, "--json")
	if res.Binding != "png" || res.Verified || res.Records[0].Status != sdpp.StatusUnsigned {
		t.Errorf("unsigned --json: %+v", res)
	}
	if code, _, errs := runCLI(t, "", argv("sign", png, a.opts(), "--embed", "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}
	dup := writeFile(t, filepath.Join(dir, "dup.png"), duplicateSDPPChunk(t, mustRead(t, filepath.Join(dir, "plain-signed.png"))))
	code, out, _ = runCLI(t, "", "verify", dup)
	if code != 1 || !strings.HasPrefix(out, dup+": the signature embedded in the PNG image could not be read\n\n  Summary      Not verified\n  Result       Invalid\n") {
		t.Errorf("malformed: exit %d:\n%s", code, out)
	}
	if code, status, reason := statuses(dup); code != 1 || status != sdpp.StatusInvalid || !strings.Contains(reason, "Multiple SDPP chunks") {
		t.Errorf("malformed --json: exit %d, %s: %s", code, status, reason)
	}
	if code, _, errs := runCLI(t, "", "inspect", dup); code != 2 || !strings.HasPrefix(errs, "sdpp: ") || !strings.Contains(errs, "Multiple SDPP chunks") {
		t.Errorf("inspect malformed: exit %d, %q", code, errs)
	}
}

func TestInspect(t *testing.T) {
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	b := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.net", "press")
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("text\n"))
	for _, s := range []*signer{a, b} {
		if code, _, errs := runCLI(t, "", argv("sign", file, s.opts(), "--no-timestamp", "--source", "https://example.org/a.txt")...); code != 0 {
			t.Fatal(errs)
		}
	}
	code, out, _ := runCLI(t, "", "inspect", file, "--json")
	checkKeys(t, "inspect --json", []byte(out), "file", "format", "signature", "sidecar", "records")
	var res inspectResult
	json.Unmarshal([]byte(out), &res)
	if code != 0 || res.File != file || res.Format != nil || res.Signature != "detached" || deref(res.Sidecar) != file+".sdpp" || len(res.Records) != 2 {
		t.Fatalf("inspect --json: exit %d, %s", code, out)
	}
	var records []json.RawMessage
	var top map[string]json.RawMessage
	json.Unmarshal([]byte(out), &top)
	json.Unmarshal(top["records"], &records)
	checkKeys(t, "inspect record", records[0], "algorithm", "domain", "selector", "time", "source", "timestamps", "valid", "reason", "record")
	r := res.Records[1]
	if deref(r.Algorithm) != "mldsa65" || deref(r.Domain) != "example.net" || deref(r.Selector) != "press" || r.Time == nil ||
		deref(r.Source) != "https://example.org/a.txt" || r.Timestamps == nil || *r.Timestamps != 0 || !r.Valid ||
		!strings.HasPrefix(r.Record, "v=1; a=mldsa65; d=example.net; s=press; p=") {
		t.Errorf("record 2: %+v", r)
	}
	code, out, _ = runCLI(t, "", "inspect", file)
	if code != 0 || !strings.HasPrefix(out, file+"\n  Format       not an embeddable format (.sdpp signatures only)\n  Signature    "+file+".sdpp, 2 records\n\nRecord 1\n"+
		"  Algorithm    ML-DSA-87 (post-quantum signature)\n  Domain       example.org\n  Selector     key1\n") ||
		!strings.Contains(out, "  Source       https://example.org/a.txt\n  Timestamps   0\n  Signature    intact: ") ||
		!strings.Contains(out, "\nRecord 2\n") {
		t.Errorf("inspect: exit %d:\n%s", code, out)
	}
	os.WriteFile(file, []byte("changed\n"), 0o644)
	if code, out, _ := runCLI(t, "", "inspect", file); code != 0 || !strings.Contains(out, "  Signature    NOT VALID: ") {
		t.Errorf("inspect of a changed file: exit %d:\n%s", code, out)
	}
	png := writeFile(t, filepath.Join(dir, "plain.png"), fixture(t, "sample.png"))
	if code, out, _ := runCLI(t, "", "inspect", png); code != 0 || out != png+"\n  Format       PNG image (png)\n  Signature    none found\n" {
		t.Errorf("inspect unsigned: exit %d:\n%s", code, out)
	}
}
