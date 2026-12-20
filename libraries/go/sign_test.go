package sdpp

// Unit tests for libraries/API.md section 2 (signing) and the JPEG segmentation rule.

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// embeddedInput returns the unsigned input and file name of an embedded fixture case.
func embeddedInput(t *testing.T, id string) ([]byte, string) {
	t.Helper()
	c := embeddedCase(t, id)
	return mustB64(t, c.UnsignedBase64), c.Filename
}

// vectorKey returns a test vector with its private key.
func vectorKey(t *testing.T, id string) (fixtureVector, *PrivateKey) {
	t.Helper()
	v := vectorByID(t, id)
	key, err := NewPrivateKey(v.Algorithm, mustHex(t, v.SeedHex))
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}

func parseOne(t *testing.T, sidecar []byte) *Record {
	t.Helper()
	lines, err := ParseSidecar(sidecar)
	if err != nil || len(lines) == 0 {
		t.Fatalf("ParseSidecar: %v", err)
	}
	r, err := ParseRecord(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignDetached(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	v65, key65 := vectorKey(t, "mldsa65-detached-source")
	content := mustHex(t, v.ContentHex)

	before := time.Now().Unix()
	r := parseOne(t, mustSign(t, content, key, nil))
	if after := time.Now().Unix(); r.Time < before || r.Time > after {
		t.Fatalf("default time %d not in [%d, %d]", r.Time, before, after)
	}

	// Deterministic signing reproduces the vector; hedged signatures differ and verify.
	det := &SignOptions{Time: Int64(v.Time), Deterministic: true}
	if got := string(mustSign(t, content, key, det)); got != v.Record+"\n" {
		t.Fatal("deterministic signature differs from the vector")
	}
	for _, c := range []struct {
		v    fixtureVector
		key  *PrivateKey
		size int
	}{{v, key, 4627}, {v65, key65, 3309}} {
		opts := &SignOptions{Time: Int64(c.v.Time)}
		a, b := mustSign(t, content, c.key, opts), mustSign(t, content, c.key, opts)
		ra, rb := parseOne(t, a), parseOne(t, b)
		if bytes.Equal(ra.Signature, rb.Signature) || len(ra.Signature) != c.size || len(rb.Signature) != c.size {
			t.Fatalf("%s: hedged signatures are equal or of the wrong size", c.v.Algorithm)
		}
		if i := strings.Index(string(a), "; b="); i < 0 || string(a[:i]) != string(b[:i]) {
			t.Fatalf("%s: hedged records differ before b=", c.v.Algorithm)
		}
		for _, sidecar := range [][]byte{a, b} {
			res, err := VerifyOffline(content, sidecar, "")
			if err != nil || len(res) != 1 || !res[0].Valid || res[0].Algorithm != c.v.Algorithm {
				t.Fatalf("%s: hedged signature does not verify: %v %+v", c.v.Algorithm, err, res)
			}
		}
	}

	// Source URIs: absolute HTTP(S), printable ASCII, no userinfo, at most 2048 octets.
	long := "https://example.org/" + strings.Repeat("a", MaxSourceURI-20)
	for _, src := range []string{long, "http://example.org", "https://example.org/files/a.txt?x=1#frag", "https://[2001:db8::1]:8443/x"} {
		if r := parseOne(t, mustSign(t, content, key, &SignOptions{Source: src})); r.Source != src {
			t.Fatalf("source %q read back as %q", src, r.Source)
		}
	}
	for _, src := range []string{long + "a", "ftp://example.org/x", "https://user@example.org/x", "https://user:pw@example.org/x",
		"/relative/path", "example.org/x", "https:///x", "https://example.org/a b", "https://example.org/\u00fc",
		"javascript:alert(1)", "https://example.org/\x7f"} {
		if _, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{Source: src}); !errors.Is(err, ErrFormat) {
			t.Errorf("source %q: %v", src, err)
		}
	}

	// Times 0 to 253402300799 (9999-12-31T23:59:59Z).
	for _, tm := range []int64{0, 253402300799} {
		if r := parseOne(t, mustSign(t, content, key, &SignOptions{Time: Int64(tm)})); r.Time != tm {
			t.Fatalf("time %d read back as %d", tm, r.Time)
		}
	}
	for _, tm := range []int64{-1, 253402300800} {
		if _, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{Time: Int64(tm)}); !errors.Is(err, ErrFormat) {
			t.Errorf("time %d: %v", tm, err)
		}
	}
	for _, k := range []*PrivateKey{nil, {}} {
		if _, err := SignDetached(content, v.Domain, v.Selector, k, nil); !errors.Is(err, ErrFormat) {
			t.Errorf("key %v: %v", k, err)
		}
	}
	if _, err := SignDetached(content, "localhost", v.Selector, key, nil); !errors.Is(err, ErrFormat) {
		t.Errorf("single-label domain: %v", err)
	}

	// ExistingSidecar: at most 16 records and 1048576 octets in total.
	line := strings.TrimSuffix(v.Record, "\n")
	existing := []byte(strings.Repeat(line+"\n", MaxRecords-1))
	out, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{ExistingSidecar: existing, Time: Int64(v.Time), Deterministic: true})
	if err != nil || string(out) != string(existing)+line+"\n" {
		t.Fatalf("16th record: %v", err)
	}
	if _, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{ExistingSidecar: out}); !errors.Is(err, ErrFormat) {
		t.Errorf("17th record: %v", err)
	}
	if _, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{ExistingSidecar: []byte(line)}); !errors.Is(err, ErrFormat) {
		t.Errorf("existing sidecar without its final LF: %v", err)
	}
	for _, extra := range []int{0, 1} {
		// Eight printable filler lines of at most 131072 octets that leave exactly room for the record (+1 over).
		room := MaxSDPPData - (len(line) + 1) + extra
		filler := make([]byte, 0, room)
		for i := 0; i < 8; i++ {
			n := room/8 - 1
			if i == 0 {
				n += room % 8
			}
			filler = append(append(filler, bytes.Repeat([]byte{'x'}, n)...), '\n')
		}
		out, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{ExistingSidecar: filler, Time: Int64(v.Time)})
		if extra == 0 && (err != nil || len(out) != MaxSDPPData) {
			t.Errorf("exactly %d octets: %d %v", MaxSDPPData, len(out), err)
		}
		if extra == 1 && !errors.Is(err, ErrFormat) {
			t.Errorf("%d octets: %v", MaxSDPPData+1, err)
		}
	}
}

func mustSign(t *testing.T, content []byte, key *PrivateKey, opts *SignOptions) []byte {
	t.Helper()
	out, err := SignDetached(content, "example.org", "key1", key, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// HistoryPointer adds the unsigned evidence field "; kh=<pointer>" to the new record of every signing
// function, leaves earlier records alone, and must be canonical Base64 of 64 octets.
func TestSignHistoryPointer(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	content := mustHex(t, v.ContentHex)
	png, _ := embeddedInput(t, "png")
	keys := map[string]string{v.DNSOwner: v.DNSTXT}
	pointer, err := HistoryPointer([]string{"an entry", "the newest entry"})
	if err != nil {
		t.Fatal(err)
	}
	checkPointer := func(t *testing.T, payload []byte) {
		t.Helper()
		lines, err := ParseSidecar(payload)
		if err != nil || len(lines) == 0 {
			t.Fatalf("ParseSidecar: %v", err)
		}
		last := lines[len(lines)-1]
		r, err := ParseRecord(last)
		if err != nil || !strings.HasSuffix(last, "; kh="+pointer) || len(r.Evidence) != 1 || r.Evidence[0] != (EvidenceField{"kh", pointer}) {
			t.Fatalf("record %q: %v", last, err)
		}
		for _, line := range lines[:len(lines)-1] {
			if strings.Contains(line, "; kh=") {
				t.Fatalf("an earlier record gained a pointer: %q", line)
			}
		}
	}
	verified := func(t *testing.T, data []byte, opts VerifyOptions, n int) {
		t.Helper()
		report, err := Verify(data, secureNet(t, keys).options(opts))
		checkReport(t, report, err, slices.Repeat([]string{StatusVerifiedDNSSEC}, n), "")
	}

	sidecar, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{HistoryPointer: pointer})
	if err != nil {
		t.Fatal(err)
	}
	checkPointer(t, sidecar)
	verified(t, content, VerifyOptions{Sidecar: sidecar}, 1)
	appended, err := SignDetached(content, v.Domain, v.Selector, key, &SignOptions{ExistingSidecar: mustSign(t, content, key, nil), HistoryPointer: pointer})
	if err != nil {
		t.Fatal(err)
	}
	checkPointer(t, appended)
	verified(t, content, VerifyOptions{Sidecar: appended}, 2)

	embedded, err := SignEmbedded(png, v.Domain, v.Selector, key, &SignOptions{Filename: "image.png", HistoryPointer: pointer})
	if err != nil {
		t.Fatal(err)
	}
	cosigned, err := SignEmbedded(embedded, v.Domain, v.Selector, key, &SignOptions{Filename: "image.png"})
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{embedded} {
		x, err := ExtractEmbedded(data, "image.png")
		if err != nil {
			t.Fatal(err)
		}
		checkPointer(t, x.Payload)
	}
	if x, err := ExtractEmbedded(cosigned, "image.png"); err != nil || bytes.Count(x.Payload, []byte("; kh=")) != 1 {
		t.Fatalf("co-signed payload: %v", err)
	}
	verified(t, embedded, VerifyOptions{Filename: "image.png"}, 1)

	res, err := SignFile(png, v.Domain, v.Selector, key, &SignOptions{HistoryPointer: pointer})
	if err != nil || res.Mode != "embedded" {
		t.Fatalf("SignFile: %v", err)
	}
	if x, err := ExtractEmbedded(res.File, ""); err != nil {
		t.Fatal(err)
	} else {
		checkPointer(t, x.Payload)
	}
	res, err = SignFile([]byte("hello"), v.Domain, v.Selector, key, &SignOptions{HistoryPointer: pointer})
	if err != nil || res.Mode != "detached" {
		t.Fatalf("SignFile detached: %v", err)
	}
	checkPointer(t, res.Sidecar)
	verified(t, []byte("hello"), VerifyOptions{Sidecar: res.Sidecar}, 1)

	root := t.TempDir()
	for name, data := range map[string][]byte{"image.png": png, "notes.txt": []byte("hello")} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	written, err := SignFolder(root, v.Domain, v.Selector, key, &SignFolderOptions{HistoryPointer: pointer, Warn: func(string) {}})
	if err != nil || len(written) != 2 {
		t.Fatalf("SignFolder: %v %v", written, err)
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if x, err := ExtractEmbedded(read("image.png"), "image.png"); err != nil {
		t.Fatal(err)
	} else {
		checkPointer(t, x.Payload)
	}
	checkPointer(t, read("notes.txt.sdpp"))
	detached := t.TempDir()
	if err := os.WriteFile(filepath.Join(detached, "image.png"), png, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignFolder(detached, v.Domain, v.Selector, key, &SignFolderOptions{Detached: true, HistoryPointer: pointer}); err != nil {
		t.Fatal(err)
	}
	sc, err := os.ReadFile(filepath.Join(detached, "image.png.sdpp"))
	if err != nil {
		t.Fatal(err)
	}
	checkPointer(t, sc)

	for _, bad := range []string{"AAAA", pointer[:86] + "=", pointer[:85] + "B==", pointer + " ", " " + pointer, "kh=" + pointer} {
		opts := &SignOptions{HistoryPointer: bad}
		if _, err := SignDetached(content, v.Domain, v.Selector, key, opts); err == nil {
			t.Errorf("SignDetached accepted the pointer %q", bad)
		}
		if _, err := SignEmbedded(png, v.Domain, v.Selector, key, opts); err == nil {
			t.Errorf("SignEmbedded accepted the pointer %q", bad)
		}
		if _, err := SignFile([]byte("hello"), v.Domain, v.Selector, key, opts); err == nil {
			t.Errorf("SignFile accepted the pointer %q", bad)
		}
		if _, err := SignFolder(detached, v.Domain, v.Selector, key, &SignFolderOptions{HistoryPointer: bad}); err == nil {
			t.Errorf("SignFolder accepted the pointer %q", bad)
		}
	}
}

func TestSignFile(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	v65, key65 := vectorKey(t, "mldsa65-detached-source")
	png, _ := embeddedInput(t, "png")
	original := bytes.Clone(png)
	keys := map[string]string{v.DNSOwner: v.DNSTXT}

	res, err := SignFile(png, v.Domain, v.Selector, key, nil)
	if err != nil || res.Mode != "embedded" || res.Format != "png" || res.Sidecar != nil {
		t.Fatalf("SignFile(png): %v %+v", err, res)
	}
	report, err := Verify(res.File, secureNet(t, keys).options(VerifyOptions{}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")

	// Co-signing appends a second record for another domain to the same embedded payload.
	cosigned, err := SignFile(res.File, v65.Domain, v65.Selector, key65, &SignOptions{Filename: "photo.png"})
	if err != nil || cosigned.Mode != "embedded" {
		t.Fatalf("co-signing: %v", err)
	}
	n := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT, v65.DNSOwner: v65.DNSTXT})
	report, err = Verify(cosigned.File, n.options(VerifyOptions{}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
	if report.KeyLookups != 2 || n.keyCalls != 2 || report.Records[0].Selector != "key1" || report.Records[1].Selector != "key2" {
		t.Fatalf("co-signed report %+v", report)
	}

	detached, err := SignFile(png, v.Domain, v.Selector, key, &SignOptions{Detached: true})
	if err != nil || detached.Mode != "detached" || detached.Format != "" || !bytes.Equal(detached.File, png) || detached.Sidecar == nil {
		t.Fatalf("Detached: %v %+v", err, detached)
	}
	detached.File[0] ^= 1
	for _, c := range []struct {
		name, filename string
		data           []byte
	}{
		{"text", "", []byte("hello")},
		{"invalid-json", "data.json", []byte(`{"a":`)},
		{"unknown-binary", "blob.bin", []byte{0, 1, 2, 3}},
	} {
		data := bytes.Clone(c.data)
		res, err := SignFile(data, v.Domain, v.Selector, key, &SignOptions{Filename: c.filename})
		if err != nil || res.Mode != "detached" || res.Format != "" || !bytes.Equal(res.File, c.data) {
			t.Fatalf("%s: %v %+v", c.name, err, res)
		}
		report, err := Verify(res.File, secureNet(t, keys).options(VerifyOptions{Sidecar: res.Sidecar}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		if !bytes.Equal(data, c.data) {
			t.Fatalf("%s: input modified", c.name)
		}
	}
	if _, err := SignFile(png, "Example.org", v.Selector, key, nil); !errors.Is(err, ErrFormat) {
		t.Errorf("invalid domain: %v", err)
	}
	if !bytes.Equal(png, original) {
		t.Fatal("SignFile modified its input")
	}
}

func TestAtomicSidecarPermissions(t *testing.T) {
	dir := t.TempDir()
	control, sidecar := filepath.Join(dir, "ordinary"), filepath.Join(dir, "notes.sdpp")
	if err := os.WriteFile(control, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	mode := func(name string) os.FileMode {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	check := func(want os.FileMode) {
		t.Helper()
		if err := replaceFile(sidecar, []byte("record\n")); err != nil {
			t.Fatal(err)
		}
		if got := mode(sidecar); got != want {
			t.Fatalf("sidecar permissions: got %o, want %o", got, want)
		}
	}
	check(mode(control))
	if err := os.Chmod(sidecar, 0o600); err != nil {
		t.Fatal(err)
	}
	check(mode(sidecar))
}

func TestSignFolder(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	png, _ := embeddedInput(t, "png")
	root, err := os.MkdirTemp(".", ".sdpp-folder-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	write := func(name string, data []byte) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write("sub/image.png", png)
	write("notes.txt", []byte("hello"))
	write("bad.json", []byte(`{"a":`))
	write(".hidden", []byte("skip"))
	write(".git/x.txt", []byte("skip"))
	var warnings []string
	opts := &SignFolderOptions{EmbedText: true, Warn: func(m string) { warnings = append(warnings, m) }}
	bases := func(paths []string) string {
		var out []string
		for _, p := range paths {
			out = append(out, filepath.Base(p))
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	written, err := SignFolder(root, v.Domain, v.Selector, key, opts)
	if err != nil || bases(written) != "bad.json.sdpp,image.png,notes.txt.sdpp" {
		t.Fatalf("first run: %v %v", written, err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "bad.json: ") || !strings.HasSuffix(warnings[0], "; signing in bad.json.sdpp instead") {
		t.Fatalf("warnings %q", warnings)
	}
	if again, err := SignFolder(root, v.Domain, v.Selector, key, opts); err != nil || len(again) != 0 || len(warnings) != 1 {
		t.Fatalf("second run: %v %v %q", again, err, warnings)
	}
	keys := map[string]string{v.DNSOwner: v.DNSTXT}
	report, err := Verify(read("sub/image.png"), secureNet(t, keys).options(VerifyOptions{}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
	for _, name := range []string{"notes.txt", "bad.json"} {
		report, err := Verify(read(name), secureNet(t, keys).options(VerifyOptions{Sidecar: read(name + ".sdpp")}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
	}
	if _, err := os.Stat(filepath.Join(root, ".hidden.sdpp")); err == nil {
		t.Fatal("a dot-file was signed")
	}

	// A changed file is re-signed and its stale record dropped; another domain's current record is
	// kept; a file whose embedded set holds the signer's current record gets no sidecar.
	write("notes.txt", []byte("hello!"))
	k2, _ := GenerateKey(AlgorithmMLDSA65)
	if w, err := SignFolder(root, "example.com", "k2", k2, &SignFolderOptions{Detached: true, Warn: opts.Warn}); err != nil || len(w) != 3 {
		t.Fatalf("example.com run: %v %v", w, err)
	}
	if w, err := SignFolder(root, v.Domain, v.Selector, key, &SignFolderOptions{Detached: true, Warn: opts.Warn}); err != nil ||
		bases(w) != "notes.txt.sdpp" {
		t.Fatalf("detached run: %v %v", w, err)
	}
	lines, err := ParseSidecar(read("notes.txt.sdpp"))
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], "; d=example.com; s=k2; ") || !strings.Contains(lines[1], "; d=example.org; s=key1; ") {
		t.Fatalf("notes.txt.sdpp: %q %v", lines, err)
	}
	if lines, err := ParseSidecar(read("sub/image.png.sdpp")); err != nil || len(lines) != 1 || !strings.Contains(lines[0], "; d=example.com; s=k2; ") {
		t.Fatalf("image.png.sdpp: %q %v", lines, err)
	}
	k2txt, _ := DNSTXTRecord(k2.PublicKey())
	n := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT, "k2._sdpp.example.com": k2txt})
	report, err = Verify(read("notes.txt"), n.options(VerifyOptions{Sidecar: read("notes.txt.sdpp")}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
	if len(warnings) != 1 {
		t.Fatalf("detached runs warned: %q", warnings)
	}
	for _, missing := range []string{filepath.Join(root, "missing"), filepath.Join(root, "notes.txt")} {
		if _, err := SignFolder(missing, v.Domain, v.Selector, key, opts); err == nil || !strings.Contains(err.Error(), "is not a folder") {
			t.Errorf("%s: %v", missing, err)
		}
	}
	if _, err := SignFolder(root, "Example.org", v.Selector, key, opts); err == nil {
		t.Error("signed with an invalid domain")
	}
}

// The co-signing scenarios of API.md signFolder (T1-T4, the same in every library), plus the other
// reasons a supported file gets a sidecar: a stale sidecar, a payload that does not fit, and a
// malformed block.
func TestSignFolderCoSigners(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	png, _ := embeddedInput(t, "png")
	keys := map[string]string{v.DNSOwner: v.DNSTXT, "k._sdpp.other.example": v.DNSTXT}
	at := func(i int) *int64 { return Int64(v.Time + int64(i)) }
	opts := &SignOptions{Time: at(0), Deterministic: true}
	folder := func(files map[string][]byte) string {
		t.Helper()
		root, err := os.MkdirTemp(".", ".sdpp-folder-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(root, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	read := func(root, name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	exists := func(root, name string) bool {
		_, err := os.Stat(filepath.Join(root, name))
		return err == nil
	}
	var warnings []string
	sign := func(root string, detached bool) []string {
		t.Helper()
		written, err := SignFolder(root, v.Domain, v.Selector, key, &SignFolderOptions{Detached: detached, Time: at(100),
			Deterministic: true, Warn: func(m string) { warnings = append(warnings, m) }})
		if err != nil {
			t.Fatal(err)
		}
		return written
	}
	mustDetached := func(content []byte, domain, selector string) []byte {
		t.Helper()
		out, err := SignDetached(content, domain, selector, key, opts)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// T1: embedding would invalidate another signer's current detached record, so the file is
	// co-signed in its sidecar and left unchanged.
	others := mustDetached(png, "other.example", "k")
	root := folder(map[string][]byte{"a.png": png, "a.png.sdpp": others})
	written := sign(root, false)
	if !slices.Equal(written, []string{filepath.Join(root, "a.png.sdpp")}) || !bytes.Equal(read(root, "a.png"), png) {
		t.Fatalf("T1: written %q", written)
	}
	lines, err := ParseSidecar(read(root, "a.png.sdpp"))
	if err != nil || len(lines) != 2 || lines[0]+"\n" != string(others) || !strings.Contains(lines[1], "; d=example.org; s=key1; ") {
		t.Fatalf("T1: sidecar %q %v", lines, err)
	}
	if len(warnings) != 1 || warnings[0] != filepath.Join(root, "a.png")+": a.png.sdpp holds other signers' signatures, "+
		"which embedding would invalidate by changing the file; signing in a.png.sdpp instead" {
		t.Fatalf("T1: warnings %q", warnings)
	}
	report, err := Verify(png, secureNet(t, keys).options(VerifyOptions{Sidecar: read(root, "a.png.sdpp")}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")

	// T2: a second run writes nothing and stays silent.
	if written := sign(root, false); len(written) != 0 || len(warnings) != 1 || !bytes.Equal(read(root, "a.png"), png) {
		t.Fatalf("T2: %q %q", written, warnings)
	}

	for _, prior := range [][]byte{[]byte("v=2; future\n"), append([]byte("v=2; future\n"), others...)} {
		warnings = nil
		root = folder(map[string][]byte{"a.png": png, "a.png.sdpp": prior})
		if len(sign(root, false)) != 0 || len(warnings) != 1 || !bytes.Equal(read(root, "a.png.sdpp"), prior) || !bytes.Equal(read(root, "a.png"), png) {
			t.Fatal("unsupported record must leave the entire file pair unchanged with a warning")
		}
	}

	// T3: in detached mode, a file whose embedded set holds this signer's current record is skipped.
	signedPNG, err := SignEmbedded(png, v.Domain, v.Selector, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	warnings = nil
	root = folder(map[string][]byte{"a.png": signedPNG})
	if written := sign(root, true); len(written) != 0 || len(warnings) != 0 || exists(root, "a.png.sdpp") || !bytes.Equal(read(root, "a.png"), signedPNG) {
		t.Fatalf("T3: %q %q", written, warnings)
	}

	// T4: this signer's sidecar record moves into the file; so does a stale sidecar of another signer.
	for _, prior := range [][]byte{mustDetached(png, v.Domain, v.Selector), mustDetached([]byte("old"), "other.example", "k")} {
		root = folder(map[string][]byte{"a.png": png, "a.png.sdpp": prior})
		written := sign(root, false)
		if !slices.Equal(written, []string{filepath.Join(root, "a.png")}) || exists(root, "a.png.sdpp") || len(warnings) != 0 {
			t.Fatalf("T4: %q %q", written, warnings)
		}
		report, err := Verify(read(root, "a.png"), secureNet(t, keys).options(VerifyOptions{Filename: "a.png"}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		if report.Binding != "png" || report.Records[0].Domain != v.Domain || *report.Records[0].Time != v.Time+100 {
			t.Fatalf("T4: %+v", report)
		}
	}

	// A payload that does not fit (a 17th record) and a malformed block fall back to a sidecar with
	// one warning that names the reason; the next run is silent.
	full := png
	for i := 0; i < MaxRecords; i++ {
		if full, err = SignEmbedded(full, "other.example", "k", key, &SignOptions{Time: at(i), Deterministic: true}); err != nil {
			t.Fatal(err)
		}
	}
	gap := mustB64(t, embeddedCase(t, "jpeg-segment-gap").SignedBase64)
	root = folder(map[string][]byte{"full.png": full, "gap.jpg": gap})
	written = sign(root, false)
	if !slices.Equal(written, []string{filepath.Join(root, "full.png.sdpp"), filepath.Join(root, "gap.jpg.sdpp")}) ||
		!bytes.Equal(read(root, "full.png"), full) || !bytes.Equal(read(root, "gap.jpg"), gap) {
		t.Fatalf("fallbacks: %q", written)
	}
	_, gapErr := ExtractEmbedded(gap, "gap.jpg")
	if gapErr == nil || !slices.Equal(warnings, []string{
		filepath.Join(root, "full.png") + ": More than 16 records; signing in full.png.sdpp instead",
		filepath.Join(root, "gap.jpg") + ": " + gapErr.Error() + "; signing in gap.jpg.sdpp instead",
	}) {
		t.Fatalf("fallback warnings %q", warnings)
	}
	if written := sign(root, false); len(written) != 0 || len(warnings) != 2 {
		t.Fatalf("fallbacks again: %q %q", written, warnings)
	}
	report, err = Verify(full, secureNet(t, keys).options(VerifyOptions{Sidecar: read(root, "full.png.sdpp")}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
}

// jpegBlocks returns the length fields of the APP15 "SDPP\0" segments of a JPEG file.
func jpegBlocks(t *testing.T, data []byte) []int {
	t.Helper()
	segs, err := jpegSegments(data)
	if err != nil {
		t.Fatal(err)
	}
	var lengths []int
	for _, s := range segs {
		if isJpegBlock(data, s) {
			lengths = append(lengths, s.end-s.start-2)
		}
	}
	return lengths
}

func TestJPEGSegmentation(t *testing.T) {
	jpeg, _ := embeddedInput(t, "jpeg")
	for _, c := range []struct {
		size    int
		lengths []int
	}{
		{1, []int{10}},
		{65526, []int{65535}},
		{65527, []int{65535, 10}},
		{131052, []int{65535, 65535}},
		{131053, []int{65535, 65535, 10}},
	} {
		payload := bytes.Repeat([]byte{'r'}, c.size)
		out, err := jpegInsert(jpeg, payload)
		if err != nil {
			t.Fatalf("%d octets: %v", c.size, err)
		}
		if got := jpegBlocks(t, out); !slices.Equal(got, c.lengths) {
			t.Fatalf("%d octets: segment lengths %v, want %v", c.size, got, c.lengths)
		}
		content, got, found, err := jpegSplit(out)
		if err != nil || !found || !bytes.Equal(got, payload) || !bytes.Equal(content, jpeg) {
			t.Fatalf("%d octets: split: %v", c.size, err)
		}
		if _, err := jpegInsert(out, []byte("x")); err == nil {
			t.Fatalf("%d octets: inserted into a JPEG that already has an SDPP block", c.size)
		}
	}
	if _, err := jpegInsert(jpeg, nil); err == nil {
		t.Fatal("inserted an empty payload")
	}
}

func TestVerifyMisc(t *testing.T) {
	if IsVerified(nil) || IsVerified(&Report{}) {
		t.Fatal("IsVerified of an empty report")
	}
	png, filename := embeddedInput(t, "png")
	pdf, pdfName := embeddedInput(t, "pdf")
	// An unsigned file reports its format when it is a supported one, and "detached" otherwise.
	for _, c := range []struct {
		data             []byte
		filename         string
		binding, message string
	}{
		{[]byte("hello"), "", "detached", "No detached signature supplied"},
		{[]byte{0, 1, 2, 3, 0xff}, "blob.bin", "detached", "No detached signature supplied"},
		{png, filename, "png", "No embedded signature found"},
		{png, "", "png", "No embedded signature found"},
		{pdf, pdfName, "pdf", "No embedded signature found"},
		{[]byte(`{"a": 1}`), "data.json", "json", "No embedded signature found"},
	} {
		n := secureNet(t, nil)
		report, err := Verify(c.data, n.options(VerifyOptions{Filename: c.filename}))
		checkReport(t, report, err, []string{StatusUnsigned}, c.message)
		if report.Binding != c.binding || report.KeyLookups != 0 || n.keyCalls != 0 || IsVerified(report) {
			t.Fatalf("unsigned %s: %+v", c.binding, report)
		}
		if res, err := VerifyOffline(c.data, nil, c.filename); err != nil || len(res) != 0 {
			t.Fatalf("VerifyOffline(unsigned): %v %+v", err, res)
		}
	}
	// File-level failures report the detected format: a malformed block is Invalid, a signed file
	// outside the profile (here a PDF that mentions /ByteRange) is Unable to verify, and neither is
	// looked up. A malformed sidecar reports "detached".
	gap := embeddedCase(t, "jpeg-segment-gap")
	signedPDF := mustB64(t, embeddedCase(t, "pdf").SignedBase64)
	nl := bytes.IndexByte(signedPDF, '\n') + 1
	outside := cat(signedPDF[:nl], []byte("%/ByteRange\n"), signedPDF[nl:])
	for _, c := range []struct {
		data, sidecar     []byte
		filename, binding string
		status, reason    string
		kind              error
	}{
		{mustB64(t, gap.SignedBase64), nil, gap.Filename, "jpeg", StatusInvalid, "", ErrEmbed},
		{mustB64(t, gap.SignedBase64), nil, "", "jpeg", StatusInvalid, "", ErrEmbed},
		{outside, nil, pdfName, "pdf", StatusUnableToVerify, "outside the supported profile", ErrUnsupportedProfile},
		{png, []byte("v=SDPP1; a=mldsa87\r\n"), filename, "detached", StatusInvalid, "", nil},
	} {
		n := secureNet(t, nil)
		report, err := Verify(c.data, n.options(VerifyOptions{Filename: c.filename, Sidecar: c.sidecar}))
		checkReport(t, report, err, []string{c.status}, c.reason)
		if report.Binding != c.binding || report.Records[0].Domain != "" || report.Records[0].Algorithm != "" || n.keyCalls != 0 {
			t.Fatalf("file-level failure %s: %+v", c.binding, report)
		}
		if c.kind != nil {
			if res, err := VerifyOffline(c.data, nil, c.filename); !errors.Is(err, c.kind) {
				t.Fatalf("VerifyOffline %s: %v %+v", c.binding, err, res)
			}
		}
	}
	for _, opts := range []VerifyOptions{{Resolver: "opendns"}, {Algorithms: []string{"mldsa44"}}, {Algorithms: []string{"MLDSA87"}},
		{TSARoots: []byte("not a PEM bundle")}} {
		if report, err := Verify([]byte("x"), secureNet(t, nil).options(opts)); err == nil {
			t.Errorf("%+v: %+v", opts, report)
		}
	}
}

// buildObjStmPDF builds a minimal PDF 1.5 with an XRef stream and one FlateDecode /ObjStm carrying
// compressed object 2 (whose body is obj2Body).
func buildObjStmPDF(t *testing.T, obj2Body string) []byte {
	t.Helper()
	flate := func(in []byte) []byte {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		if _, err := w.Write(in); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.5\n")

	off1 := out.Len()
	out.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

	hdr := "2 0 "
	rawObjStm := []byte(hdr + obj2Body)
	compObjStm := flate(rawObjStm)
	off3 := out.Len()
	fmt.Fprintf(&out, "3 0 obj\n<< /Type /ObjStm /N 1 /First %d /Filter /FlateDecode /Length %d >>\nstream\n", len(hdr), len(compObjStm))
	out.Write(compObjStm)
	out.WriteString("\nendstream\nendobj\n")

	off4 := out.Len()
	// XRef entries for objects 0..4 with /W [1 4 1]:
	// 0: free (0, 0, 255), 1: off1, 2: compressed in obj 3 index 0, 3: off3, 4: off4
	var xrefRaw bytes.Buffer
	writeRow := func(kind byte, a int, b byte) {
		xrefRaw.Write([]byte{kind, byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a), b})
	}
	writeRow(0, 0, 255)
	writeRow(1, off1, 0)
	writeRow(2, 3, 0)
	writeRow(1, off3, 0)
	writeRow(1, off4, 0)
	compXRef := flate(xrefRaw.Bytes())
	fmt.Fprintf(&out, "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n", len(compXRef))
	out.Write(compXRef)
	out.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(&out, "startxref\n%d\n%%%%EOF\n", off4)
	return out.Bytes()
}

func TestPDFHardening(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	opts := &SignOptions{Time: Int64(v.Time), Deterministic: true, Filename: "doc.pdf"}
	keys := map[string]string{v.DNSOwner: v.DNSTXT}

	// 1. Clean compressed /ObjStm PDF signs and verifies cleanly.
	cleanObjStm := buildObjStmPDF(t, "<< /Type /Pages /Kids [] /Count 0 >>")
	signedClean, err := SignEmbedded(cleanObjStm, v.Domain, v.Selector, key, opts)
	if err != nil {
		t.Fatalf("clean /ObjStm PDF rejected: %v", err)
	}
	report, err := Verify(signedClean, secureNet(t, keys).options(VerifyOptions{Filename: "doc.pdf"}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")

	// 2. Duplicate PDF dictionary key is rejected.
	dupKey := buildObjStmPDF(t, "<< /Type /Pages /Type /Pages /Kids [] /Count 0 >>")
	if _, err := SignEmbedded(dupKey, v.Domain, v.Selector, key, opts); !errors.Is(err, ErrUnsupportedProfile) && !errors.Is(err, ErrUnsupportedContainer) {
		t.Errorf("duplicate dict key inside /ObjStm: got %v, want profile/container error", err)
	}
	// Also test duplicate dictionary key in top-level object.
	topDup := bytes.Replace(cleanObjStm, []byte("/Type /Catalog /Pages 2 0 R"), []byte("/Type /Catalog /Type /Catalog"), 1)
	if _, err := SignEmbedded(topDup, v.Domain, v.Selector, key, opts); err == nil {
		t.Errorf("duplicate top-level dict key accepted")
	}

	// 3. /ObjStm hiding /Encrypt or /ByteRange is rejected.
	for _, hidden := range []struct {
		name string
		body string
	}{
		{"hidden /Encrypt", "<< /Type /Pages /Kids [] /Count 0 /Encrypt 9 0 R >>"},
		{"hidden /ByteRange", "<< /Type /Pages /Kids [] /Count 0 /ByteRange [0 1 2 3] >>"},
		{"hidden /Type /Sig", "<< /Type /Sig /Contents <00> >>"},
	} {
		pdf := buildObjStmPDF(t, hidden.body)
		if _, err := SignEmbedded(pdf, v.Domain, v.Selector, key, opts); err == nil {
			t.Errorf("%s inside /ObjStm accepted", hidden.name)
		}
	}

	// 4. Duplicate %SDPP-BEGIN block in a signed PDF yields ErrEmbed -> StatusInvalid (not Unable to verify).
	signedPDF := mustB64(t, embeddedCase(t, "pdf").SignedBase64)
	nl := bytes.IndexByte(signedPDF, '\n') + 1
	dupBlock := cat(signedPDF[:nl], []byte("%SDPP-BEGIN\n%SDPP fake\n%SDPP-END\n"), signedPDF[nl:])
	if _, err := ExtractEmbedded(dupBlock, "dup.pdf"); !errors.Is(err, ErrEmbed) {
		t.Errorf("duplicate %%SDPP-BEGIN: ExtractEmbedded err = %v, want ErrEmbed", err)
	}
	report, err = Verify(dupBlock, secureNet(t, keys).options(VerifyOptions{Filename: "dup.pdf"}))
	checkReport(t, report, err, []string{StatusInvalid}, "")
}

func TestSignFileAndSignFolderSecurity(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	opts := &SignOptions{Time: Int64(v.Time), Deterministic: true}

	// SignFile propagates ErrEmbed on a malformed embedded block instead of falling back to detached.
	gap := mustB64(t, embeddedCase(t, "jpeg-segment-gap").SignedBase64)
	if res, err := SignFile(gap, v.Domain, v.Selector, key, &SignOptions{Filename: "gap.jpg", Time: Int64(v.Time)}); !errors.Is(err, ErrEmbed) || res != nil {
		t.Fatalf("SignFile on malformed embedded block: res=%+v err=%v, want ErrEmbed", res, err)
	}
	// SignFile still falls back to detached for unsupported containers and unsupported profiles.
	if res, err := SignFile([]byte("plain text\n"), v.Domain, v.Selector, key, &SignOptions{Filename: "notes.txt", Time: Int64(v.Time)}); err != nil || res.Mode != "detached" {
		t.Fatalf("SignFile on .txt: res=%+v err=%v", res, err)
	}
	signedPDF := mustB64(t, embeddedCase(t, "pdf").SignedBase64)
	nl := bytes.IndexByte(signedPDF, '\n') + 1
	outsidePDF := cat(signedPDF[:nl], []byte("%/ByteRange\n"), signedPDF[nl:])
	if res, err := SignFile(outsidePDF, v.Domain, v.Selector, key, &SignOptions{Filename: "outside.pdf", Time: Int64(v.Time)}); err != nil || res.Mode != "detached" {
		t.Fatalf("SignFile on outside-profile PDF: res=%+v err=%v", res, err)
	}

	// SignFolder must NOT skip a file carrying a forged record with the same d=/s= (corrupted signature
	// or different public key).
	dir := t.TempDir()
	content := []byte("important document\n")
	docPath := filepath.Join(dir, "doc.txt")
	if err := os.WriteFile(docPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	validSidecar, err := SignDetached(content, v.Domain, v.Selector, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the signature bytes in validSidecar while keeping digest, d=, s=, and p= intact.
	idx := bytes.Index(validSidecar, []byte("; b="))
	if idx < 0 {
		t.Fatal("missing ; b=")
	}
	forged := bytes.Clone(validSidecar)
	if forged[idx+5] == 'A' {
		forged[idx+5] = 'B'
	} else {
		forged[idx+5] = 'A'
	}
	if err := os.WriteFile(docPath+".sdpp", forged, 0o600); err != nil {
		t.Fatal(err)
	}
	written, err := SignFolder(dir, v.Domain, v.Selector, key, &SignFolderOptions{Time: Int64(v.Time + 1), Deterministic: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(written, []string{docPath + ".sdpp"}) {
		t.Fatalf("SignFolder skipped forged sidecar: written=%q", written)
	}
	gotSidecar, err := os.ReadFile(docPath + ".sdpp")
	if err != nil {
		t.Fatal(err)
	}
	report, err := Verify(content, secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT}).options(VerifyOptions{Sidecar: gotSidecar}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")

	// Also verify SignFolder does not skip when another key signed with the same domain & selector.
	otherKey, err := GenerateKey(AlgorithmMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	otherSidecar, err := SignDetached(content, v.Domain, v.Selector, otherKey, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docPath+".sdpp", otherSidecar, 0o600); err != nil {
		t.Fatal(err)
	}
	written, err = SignFolder(dir, v.Domain, v.Selector, key, &SignFolderOptions{Time: Int64(v.Time + 2), Deterministic: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(written, []string{docPath + ".sdpp"}) {
		t.Fatalf("SignFolder skipped different-key same-selector sidecar: written=%q", written)
	}

	// Symlink traversal check: symlinks to files/directories outside folder must be skipped (never signed or traversed).
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	realFile := filepath.Join(symDir, "real.txt")
	if err := os.WriteFile(realFile, []byte("inside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(symDir, "link.txt")); err == nil {
		_ = os.Symlink(outside, filepath.Join(symDir, "linkdir"))
		written, err = SignFolder(symDir, v.Domain, v.Selector, key, &SignFolderOptions{Time: Int64(v.Time), Deterministic: true})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(written, []string{realFile + ".sdpp"}) {
			t.Fatalf("SignFolder followed symlink: written=%q", written)
		}
		if _, err := os.Stat(secret + ".sdpp"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("SignFolder wrote outside target folder via symlink")
		}
		// A symlink sidecar must be refused (never overwritten or deleted).
		targetFile := filepath.Join(symDir, "side.txt")
		if err := os.WriteFile(targetFile, []byte("side\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, targetFile+".sdpp"); err == nil {
			if _, err := SignFolder(symDir, v.Domain, v.Selector, key, &SignFolderOptions{Time: Int64(v.Time)}); err == nil {
				t.Fatalf("SignFolder accepted symlink sidecar")
			}
		}
	}
}
