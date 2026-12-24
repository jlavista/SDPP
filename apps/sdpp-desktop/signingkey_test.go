package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// setSignLookup replaces the DNS check of signing keys until the test ends and counts its calls.
func setSignLookup(t *testing.T, answer func() (sdpp.Answer, error)) *int {
	t.Helper()
	calls, saved := 0, signLookup
	t.Cleanup(func() { signLookup = saved })
	signLookup = func(domain, selector, resolver string) (sdpp.Answer, error) {
		calls++
		if resolver != "cloudflare" {
			t.Errorf("asked %s", resolver)
		}
		return answer()
	}
	return &calls
}

// dnsError wraps a library sentinel the way lookups do.
func dnsError(kind error, text string) error { return fmt.Errorf("%w: %s", kind, text) }

// What DNS says about a key decides whether it may sign, before anything is written.
func TestSigningKeyCheck(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.org", "key1")
	line, other := keyLine(t, s.key), keyLine(t, newKey(t, sdpp.AlgorithmMLDSA65))
	past, future := time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix()
	const name = "key1._sdpp.example.org"
	const unpublished = "DNS has no key record at " + name + " yet. Signatures verify only once it is published"
	unconfirmed := func(problem string) string {
		return "DNS could not confirm the key for " + name + " (" + problem + "). Nothing was signed. To sign without checking DNS, add --no-dns-evidence"
	}
	txt := func(state string, values ...string) func() (sdpp.Answer, error) {
		return func() (sdpp.Answer, error) { return sdpp.Answer{TXT: values, State: state}, nil }
	}
	fails := func(err error) func() (sdpp.Answer, error) {
		return func() (sdpp.Answer, error) { return sdpp.Answer{}, err }
	}
	cases := []struct {
		id            string
		answer        func() (sdpp.Answer, error)
		warning, stop string
	}{
		{"secure", txt("secure", line), "", ""},
		{"insecure", txt("insecure", "v=spf1 -all", line), "", ""},
		{"nxdomain", fails(dnsError(sdpp.ErrNoName, "NXDOMAIN")), unpublished, ""},
		{"nodata", txt("indeterminate"), unpublished, ""},
		{"other-txt", txt("secure", "v=spf1 -all"), unpublished, ""},
		{"unreachable", fails(dnsError(sdpp.ErrResolverUnavailable, "timeout")),
			"DNS could not be reached to check " + name + " (resolver unavailable: timeout)", ""},
		{"future-cutoff", txt("secure", fmt.Sprintf("%s; na=%d", line, future)), "The key at " + name + " retires on " + formatTime(future) +
			". Every signature needs a trusted timestamp by then to verify", ""},
		{"past-cutoff", txt("secure", fmt.Sprintf("%s; na=%d", line, past)), "", "The key at " + name + " was retired on " + formatTime(past) +
			". Nothing was signed"},
		{"other-key", txt("secure", other), "", "DNS has a different key at " + name + ". Nothing was signed"},
		{"other-algorithm", txt("secure", strings.Replace(line, "mldsa65", "mldsa87", 1)), "", "DNS has a different key at " + name + ". Nothing was signed"},
		{"revoked", txt("secure", "v=SDPP1; a=mldsa65; ph="), "", "DNS says the key at " + name + " is revoked. Nothing was signed"},
		{"revoked-unproven", txt("indeterminate", "v=SDPP1; a=mldsa65; ph="), "", "DNS says the key at " + name + " is revoked. Nothing was signed"},
		{"several", txt("secure", line, other), "", unconfirmed("Expected exactly one SDPP key record; found 2")},
		{"malformed", txt("secure", line+";"), "", unconfirmed("Malformed DNS key record")},
		{"indeterminate", txt("indeterminate", line), "", unconfirmed("DNSSEC status unknown")},
		{"servfail", fails(errors.New("Unusable DNS response (SERVFAIL)")), "", unconfirmed("Unusable DNS response (SERVFAIL)")},
	}
	for _, folder := range []bool{false, true} {
		for _, tc := range cases {
			work := filepath.Join(dir, fmt.Sprint(folder), tc.id)
			file := writeFile(t, filepath.Join(work, "a.txt"), []byte("a"))
			calls := setSignLookup(t, tc.answer)
			command := argv("sign", file, s.opts(), "--tsa", "https://tsa.invalid.example/tsr")
			if folder {
				command = argv("sign-folder", work, s.opts(), "--tsa", "https://tsa.invalid.example/tsr")
			}
			code, out, errs := runCLI(t, "", command...)
			want := s.signingAs(true)
			if tc.warning != "" {
				want += "warning: " + tc.warning + "\n"
			}
			if tc.stop != "" {
				if code != 2 || out != "" || errs != want+"sdpp: "+tc.stop+"\n" || fileExists(file+".sdpp") {
					t.Errorf("%s: exit %d, %q", tc.id, code, errs)
				}
			} else if code != 0 || !strings.HasPrefix(errs, want) || strings.Contains(strings.TrimPrefix(errs, want), "retire") || !fileExists(file+".sdpp") {
				t.Errorf("%s: exit %d, %q", tc.id, code, errs)
			}
			if *calls != 1 {
				t.Errorf("%s: %d lookups", tc.id, *calls)
			}
			// The same key signs without asking DNS when DNS evidence or timestamps are off.
			for _, option := range []string{"--no-dns-evidence", "--no-timestamp"} {
				os.Remove(file + ".sdpp")
				args := argv(command[0], command[1], s.opts(), option)
				if code, _, errs := runCLI(t, "", args...); code != 0 || !strings.HasPrefix(errs, s.signingAs(false)) || *calls != 1 {
					t.Errorf("%s %s: exit %d, %q, %d lookups", tc.id, option, code, errs, *calls)
				}
			}
		}
	}
	var res signJSON
	file := writeFile(t, filepath.Join(dir, "json.txt"), []byte("a"))
	setSignLookup(t, fails(dnsError(sdpp.ErrNoName, "NXDOMAIN")))
	if code, _ := runJSON(t, &res, argv("sign", file, s.opts(), "--json")...); code != 0 || len(res.Warnings) == 0 || res.Warnings[0] != unpublished {
		t.Errorf("--json warnings: exit %d, %+v", code, res)
	}
}

// Only the label says what a key signs for: not its file name, and never an unlabeled key.
func TestKeyFileNames(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t, sdpp.AlgorithmMLDSA65)
	path := writeKey(t, filepath.Join(dir, "press9 (1).pem"), key, "example.org", "key1")
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))
	var res signJSON
	if code, errs := runJSON(t, &res, "sign", file, "--key", path, "--no-timestamp", "--json"); code != 0 || res.Domain != "example.org" ||
		res.Selector != "key1" || errs != "Signing as key1._sdpp.example.org (DNS not checked)\n" {
		t.Errorf("renamed key: exit %d, %q %+v", code, errs, res)
	}
	os.Remove(file + ".sdpp")

	text := string(mustRead(t, path))
	_, bare, _ := strings.Cut(text, "\n\n")
	encrypted, err := sdpp.ExportPrivateKey(key, "example.org", "key1", []byte("a passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	_, bareEncrypted, _ := strings.Cut(encrypted, "\n\n")
	for name, data := range map[string]string{"example.org-key1.pem": bare, "key1.pem": bareEncrypted} {
		p := writeFile(t, filepath.Join(dir, name), []byte(data))
		for _, command := range [][]string{{"sign", file}, {"sign-folder", dir}} {
			code, out, errs := runCLI(t, "a passphrase\n", argv(command, "--key", p, "--no-timestamp")...)
			if code != 2 || out != "" || fileExists(file+".sdpp") ||
				!strings.HasPrefix(errs, "sdpp: "+p+": The key file must begin with the lines \"SDPP-Domain: <domain>\" and \"SDPP-Selector: <selector>\"") {
				t.Errorf("%s %s: exit %d, %q", command[0], name, code, errs)
			}
		}
	}

	// A look-alike domain is spelled out before the passphrase is asked for.
	mixed := writeKey(t, filepath.Join(dir, "mixed.pem"), key, "xn--exmple-4nf.org", "key1")
	if code, _, errs := runCLI(t, "", "sign", file, "--key", mixed, "--no-timestamp"); code != 0 ||
		!strings.HasPrefix(errs, "Signing as key1._sdpp.xn--exmple-4nf.org (") || !strings.Contains(errs, "mixed scripts; check the ASCII spelling (DNS not checked)\n") {
		t.Errorf("mixed-script domain: exit %d, %q", code, errs)
	}
}
