package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func inspectJSON(t *testing.T, args ...string) inspectResult {
	t.Helper()
	code, out, errs := runCLI(t, "", append([]string{"inspect", "--json"}, args...)...)
	if code != 0 {
		t.Fatalf("inspect %v: %d %s", args, code, errs)
	}
	var res inspectResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("inspect JSON: %v %q", err, out)
	}
	return res
}

func TestCLIKeygenSignInspect(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "press1-private.pem")
	t.Setenv("SDPP_TEST_PASS", "a long passphrase")

	code, out, errs := runCLI(t, "", "keygen", "--key", key, "--domain", "example.com", "--selector", "press1", "--passphrase-env", "SDPP_TEST_PASS")
	if code != 0 || !strings.HasPrefix(out, "press1._sdpp.example.com. IN TXT \"v=SDPP1; k=ed25519; p=") {
		t.Fatalf("keygen: %d %q %s", code, out, errs)
	}
	pem, _ := os.ReadFile(key)
	if !isEncryptedKey(pem) {
		t.Fatal("keygen did not encrypt the key")
	}
	if code, _, _ := runCLI(t, "", "keygen", "--key", key, "--domain", "example.com", "--selector", "press1", "--passphrase-env", "SDPP_TEST_PASS"); code != 2 {
		t.Fatalf("keygen overwrote an existing key: %d", code)
	}
	pub := strings.TrimSuffix(strings.SplitN(out, "p=", 2)[1], "\"\n")

	png := filepath.Join(dir, "photo.png")
	os.WriteFile(png, fixture(t, "sample.png"), 0o644)
	txt := filepath.Join(dir, "notes.txt")
	os.WriteFile(txt, []byte("plain text\n"), 0o644)

	// Embedded: one new file next to the original.
	code, out, errs = runCLI(t, "", "sign", png, "--embed", "--key", key, "--domain", "example.com", "--selector", "press1", "--passphrase-env", "SDPP_TEST_PASS")
	if code != 0 || strings.TrimSpace(out) != filepath.Join(dir, "photo-signed.png") {
		t.Fatalf("sign --embed: %d %q %s", code, out, errs)
	}
	res := inspectJSON(t, filepath.Join(dir, "photo-signed.png"))
	if res.Format != "png" || res.Location != "embedded" || len(res.Records) != 1 || !res.Records[0].Valid ||
		res.Records[0].Domain != "example.com" || res.Records[0].PublicKey != pub {
		t.Fatalf("inspect embedded: %+v", res)
	}

	// --embed on a format without a binding falls back to a sidecar; the passphrase is prompted for.
	code, out, errs = runCLI(t, "a long passphrase\n", "sign", "--embed", "--key", key, "--domain", "example.com", "--selector", "press1", txt)
	if code != 0 || strings.TrimSpace(out) != txt+".sdpp" || !strings.Contains(errs, "cannot carry an embedded signature") {
		t.Fatalf("sign fallback: %d %q %s", code, out, errs)
	}
	res = inspectJSON(t, txt)
	if res.Location != "detached" || len(res.Records) != 1 || !res.Records[0].Valid {
		t.Fatalf("inspect detached: %+v", res)
	}

	// Signing again must not overwrite the existing sidecar.
	if code, _, errs := runCLI(t, "", "sign", txt, "--key", key, "--domain", "example.com", "--selector", "press1", "--passphrase-env", "SDPP_TEST_PASS"); code != 2 || !strings.Contains(errs, "exists") {
		t.Fatalf("sign overwrote the sidecar: %d %s", code, errs)
	}

	// Tampering is reported by the offline check.
	os.WriteFile(txt, []byte("plain text!\n"), 0o644)
	if res = inspectJSON(t, txt); res.Records[0].Valid {
		t.Fatal("tampered file reported intact")
	}

	// Strip returns the exact original.
	stripped := filepath.Join(dir, "stripped.png")
	if code, _, errs := runCLI(t, "", "strip", filepath.Join(dir, "photo-signed.png"), "--out", stripped); code != 0 {
		t.Fatalf("strip: %s", errs)
	}
	if a, b := fixture(t, "sample.png"), mustRead(t, stripped); !bytes.Equal(a, b) {
		t.Fatal("strip did not restore the original")
	}

	// Wrong passphrase is an error (exit 2).
	t.Setenv("SDPP_TEST_PASS", "wrong")
	if code, _, _ := runCLI(t, "", "sign", png, "--out", filepath.Join(dir, "x.sdpp"), "--key", key, "--domain", "example.com", "--selector", "press1", "--passphrase-env", "SDPP_TEST_PASS"); code != 2 {
		t.Fatalf("wrong passphrase: %d", code)
	}
}

func TestCLISignFolderAndUsage(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "key1.seed")
	os.WriteFile(seed, testSeed(t), 0o600)
	folder := filepath.Join(dir, "site")
	os.MkdirAll(filepath.Join(folder, "img"), 0o755)
	os.WriteFile(filepath.Join(folder, "index.txt"), []byte("hi"), 0o644)
	os.WriteFile(filepath.Join(folder, "img", "a.png"), fixture(t, "sample.png"), 0o644)
	code, out, errs := runCLI(t, "", "sign-folder", folder, "--embed", "--key", seed, "--domain", "example.org", "--selector", "key1")
	if code != 0 || len(strings.Fields(out)) != 2 {
		t.Fatalf("sign-folder: %d %q %s", code, out, errs)
	}
	if res := inspectJSON(t, filepath.Join(folder, "img", "a.png")); res.Location != "embedded" || !res.Records[0].Valid {
		t.Fatalf("folder png: %+v", res)
	}
	if code, out, _ := runCLI(t, "", "sign-folder", folder, "--embed", "--key", seed, "--domain", "example.org", "--selector", "key1"); code != 0 || out != "" {
		t.Fatalf("second sign-folder should be a no-op: %q", out)
	}

	for _, args := range [][]string{{"bogus"}, {"sign"}, {"verify"}, {"verify", "x", "--resolver", "nope"}, {"keygen", "--key", "k"}} {
		if code, _, _ := runCLI(t, "", args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, out, _ := runCLI(t, "", "version"); code != 0 || !strings.HasPrefix(out, "sdpp ") {
		t.Errorf("version: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, "", "help", "verify"); code != 0 || !strings.Contains(out, "--sidecar") {
		t.Errorf("help verify: %d %q", code, out)
	}
}

func TestCLIVerifyLive(t *testing.T) {
	if os.Getenv("SDPP_LIVE") != "1" {
		t.Skip("set SDPP_LIVE=1 to verify the live sample at https://sdpp.net/examples/dispatch.txt")
	}
	dir := t.TempDir()
	for _, name := range []string{"dispatch.txt", "dispatch.txt.sdpp"} {
		data, err := httpGet("https://sdpp.net/examples/" + name)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name), data, 0o644)
	}
	code, out, errs := runCLI(t, "", "verify", filepath.Join(dir, "dispatch.txt"))
	if code != 0 || !strings.Contains(out, "Verified") {
		t.Fatalf("live verify: %d %s %s", code, out, errs)
	}
	code, out, _ = runCLI(t, "", "verify", "--json", "--resolver", "google", filepath.Join(dir, "dispatch.txt"))
	var v verifyJSON
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Resolver != "google" || len(v.Records) == 0 {
		t.Fatalf("live verify --json: %d %s", code, out)
	}
}

func httpGet(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
