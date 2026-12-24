package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const (
	digicert = "http://timestamp.digicert.com"
	sectigo  = "https://timestamp.sectigo.com"
)

func sameCalls(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: requests %v, want %v", what, got, want)
	}
}

func sameSleeps(t *testing.T, what string, got []time.Duration, want ...time.Duration) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: sleeps %v, want %v", what, got, want)
	}
}

// timeEvidence verifies file and returns the time evidence of its only record.
func timeEvidence(t *testing.T, args ...string) *timeEvidenceJSON {
	t.Helper()
	var res verifyJSON
	code, errs := runJSON(t, &res, append(append([]string{"verify"}, args...), "--json")...)
	if code != 0 || len(res.Records) != 1 || res.Records[0].TimeEvidence == nil {
		t.Fatalf("verify %v: exit %d, %+v %s", args, code, res, errs)
	}
	return res.Records[0].TimeEvidence
}

func TestDefaultAuthorities(t *testing.T) {
	if !slices.Equal(defaultTSAURLs, []string{digicert, sectigo}) || pqTSAURL != "https://tsa.beatquantum.com/cnsa" {
		t.Fatalf("authorities %v, %s", defaultTSAURLs, pqTSAURL)
	}
}

func TestSigningDNSPrivacy(t *testing.T) {
	n := newFakeTSANet(t)
	n.serve(digicert, testTSA(t, "rsa"))
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	file := writeFile(t, filepath.Join(dir, "private.txt"), []byte("private"))
	count := 0
	saved, savedLookup := collectDNS, signLookup
	t.Cleanup(func() { collectDNS, signLookup = saved, savedLookup })
	collectDNS = func(target []byte, opts *sdpp.TimestampOptions) (*sdpp.DNSSECEvidence, error) {
		count++
		return saved(target, opts)
	}
	signLookup = func(domain, selector, resolver string) (sdpp.Answer, error) {
		count++
		return savedLookup(domain, selector, resolver)
	}
	for i, args := range [][]string{{"--no-timestamp"}, {"--no-dns-evidence"}, {}} {
		var res signJSON
		code, stderr := runJSON(t, &res, argv("sign", file, a.opts(), args, "--json")...)
		if code != 0 || len(n.callLog()) != i || (i == 0) != (res.Timestamp == nil) {
			t.Fatalf("%v: %d %s", args, code, stderr)
		}
		if i < 2 && (count != 0 || stderr != a.signingAs(false)) {
			t.Fatalf("%v: made %d lookups: %s", args, count, stderr)
		}
		if i == 2 && (count != 2 || len(res.Warnings) != 1 || !strings.Contains(stderr, "No lasting DNSSEC proof")) {
			t.Fatalf("missing fallback warning: %s", stderr)
		}
	}
}

// DigiCert fails three times (with backoff), then Sectigo answers.
func TestSignTimestampFallback(t *testing.T) {
	n := newFakeTSANet(t)
	rsa := testTSA(t, "rsa")
	n.serve(digicert, rsa, tsaStep{status: 503}, tsaStep{status: 503}, tsaStep{status: 503})
	n.serve(sectigo, rsa)
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	a.publish(t, z)
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("stamped\n"))

	var raw json.RawMessage
	code, errs := runJSON(t, &raw, argv("sign", file, a.opts(), "--no-dns-evidence", "--json")...)
	var res signJSON
	json.Unmarshal(raw, &res)
	sameCalls(t, "fallback", n.callLog(), digicert, digicert, digicert, sectigo)
	sameSleeps(t, "fallback", n.sleepLog(), 2*time.Second, 4*time.Second)
	if code != 0 || res.Timestamp == nil || res.Timestamp.URL != sectigo || !strings.Contains(res.Timestamp.Authority, "SDPP Test TSA") ||
		res.Timestamp.Time == 0 || res.Timestamp.NotAfter <= res.Timestamp.Time || len(res.Warnings) != 0 {
		t.Fatalf("sign: exit %d, %s %s", code, raw, errs)
	}
	var stamp map[string]json.RawMessage
	json.Unmarshal(raw, &stamp)
	checkKeys(t, "sign --json timestamp", stamp["timestamp"], "time", "authority", "not_after", "url",
		"anchor_sha256", "trust_source", "trust_version")
	if errs != a.signingAs(false)+digicert+": TSA returned HTTP 503; retrying in 2 s\n"+digicert+": TSA returned HTTP 503; retrying in 4 s\n" {
		t.Errorf("progress: %q", errs)
	}

	e := timeEvidence(t, file)
	if len(e.Proofs) != 1 || e.Proofs[0].AnchorSHA256 != res.Timestamp.AnchorSHA256 ||
		len(e.Proofs[0].AnchorSHA256) != 64 || e.Proofs[0].TrustSource != "user-supplied" || e.Proofs[0].TrustVersion != nil {
		t.Fatalf("test root provenance: %+v", e.Proofs)
	}
	if e.Status != "trusted" || e.Tokens != 1 || e.TrustedTime == nil || *e.TrustedTime != res.Timestamp.Time ||
		!strings.Contains(deref(e.Authority), "SDPP Test TSA") || e.RenewBefore == nil {
		t.Errorf("time evidence: %+v", e)
	}
	_, out, _ := runCLI(t, "", "verify", file)
	if !strings.Contains(out, "user-supplied, anchor SHA-256 "+res.Timestamp.AnchorSHA256) {
		t.Errorf("missing trust details: %s", out)
	}
	if !strings.Contains(out, "\n  Timestamp    "+formatTime(res.Timestamp.Time)+" by "+deref(e.Authority)+" (trusted)\n  Accuracy     ") {
		t.Errorf("verify:\n%s", out)
	}
	for _, args := range [][]string{{file, "--no-tsa"}, {file, "--tsa-roots", "none"}} {
		if e := timeEvidence(t, args...); e.Status != "not checked" || e.Tokens != 1 || e.TrustedTime != nil {
			t.Errorf("%v: %+v", args, e)
		}
	}
	_, out, _ = runCLI(t, "", "verify", file, "--no-tsa")
	if !strings.Contains(out, "\n  Timestamp    1 token, not checked\n") {
		t.Errorf("verify --no-tsa:\n%s", out)
	}
	pqRoots := writeFile(t, filepath.Join(dir, "pq-roots.pem"), testTSA(t, "mldsa87").rootPEM())
	if e := timeEvidence(t, file, "--tsa-ca", pqRoots); e.Status != "untrusted" || e.TrustedTime != nil {
		t.Errorf("--tsa-ca with another root: %+v", e)
	}
}

func TestRetryAfter(t *testing.T) {
	n := newFakeTSANet(t)
	rsa := testTSA(t, "rsa")
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.org", "key1")
	a.publish(t, z)

	n.serve(digicert, rsa, tsaStep{status: 429, retryAfter: "7"})
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a\n"))
	code, _, errs := runCLI(t, "", argv("sign", file, a.opts(), "--no-dns-evidence")...)
	sameCalls(t, "429", n.callLog(), digicert, digicert)
	sameSleeps(t, "429", n.sleepLog(), 7*time.Second)
	if code != 0 || errs != a.signingAs(false)+digicert+": TSA returned HTTP 429; retrying in 7 s\n" {
		t.Errorf("429: exit %d, %q", code, errs)
	}

	// A Retry-After beyond two minutes is not waited for: the next authority is asked (here it
	// cannot be reached) and the file is still signed, with a warning.
	n.reset()
	n.serve(digicert, rsa, tsaStep{status: 503, retryAfter: "500"})
	other := writeFile(t, filepath.Join(dir, "b.txt"), []byte("b\n"))
	code, out, errs := runCLI(t, "", argv("sign", other, a.opts(), "--no-dns-evidence")...)
	sameCalls(t, "Retry-After 500", n.callLog(), digicert, sectigo)
	sameSleeps(t, "Retry-After 500", n.sleepLog())
	target := other + ".sdpp"
	want := a.signingAs(false) + "warning: " + target + ": no timestamp was added (no timestamp authority answered (" + digicert +
		": TSA returned HTTP 503; asked to wait 500 s; " + sectigo + ": cannot connect: no such host)). The signature is valid " +
		"without one; add a trusted time later with: sdpp timestamp " + target + " --in-place\n"
	if code != 0 || errs != want || !strings.HasSuffix(out, "  Timestamp    none (see the warning)\n") || !fileExists(target) {
		t.Errorf("Retry-After 500: exit %d, stderr %q\n%s", code, errs, out)
	}
	if e := timeEvidence(t, other); e.Status != "absent" {
		t.Errorf("unstamped file: %+v", e)
	}
}

// sign-folder timestamps one file at a time, at least 15 s apart at Sectigo; DigiCert, unreachable
// for the first file, is not asked again.
func TestSignFolderPacing(t *testing.T) {
	n := newFakeTSANet(t)
	n.serve(sectigo, testTSA(t, "rsa"))
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	a.publish(t, z)
	folder := filepath.Join(dir, "docs")
	for _, name := range []string{"a.txt", "b.txt", filepath.Join("sub", "c.txt"), ".hidden"} {
		writeFile(t, filepath.Join(folder, name), []byte(name))
	}
	code, out, errs := runCLI(t, "", argv("sign-folder", folder, a.opts(), "--no-dns-evidence")...)
	files := []string{filepath.Join(folder, "a.txt"), filepath.Join(folder, "b.txt"), filepath.Join(folder, "sub", "c.txt")}
	if code != 0 || out != files[0]+".sdpp\n"+files[1]+".sdpp\n"+files[2]+".sdpp\n" {
		t.Fatalf("sign-folder: exit %d, %s\n%s", code, errs, out)
	}
	sameCalls(t, "sign-folder", n.callLog(), digicert, sectigo, sectigo, sectigo)
	sameSleeps(t, "sign-folder", n.sleepLog(), 15*time.Second, 15*time.Second)
	if strings.Count(errs, "waiting 15 s before the next request to timestamp.sectigo.com\n") != 2 ||
		strings.Count(errs, "Timestamped ") != 3 || strings.Contains(errs, "warning:") {
		t.Errorf("progress:\n%s", errs)
	}
	for _, f := range files {
		if e := timeEvidence(t, f); e.Status != "trusted" {
			t.Errorf("%s: %+v", f, e)
		}
	}
	if fileExists(filepath.Join(folder, ".hidden.sdpp")) {
		t.Error("a hidden file was signed")
	}

	// A second run finds every file signed: it writes nothing and makes no request.
	n.reset()
	if code, out, errs := runCLI(t, "", argv("sign-folder", folder, a.opts())...); code != 0 || out != "" || errs != a.signingAs(true) || len(n.callLog()) != 0 {
		t.Errorf("second run: exit %d, %q %q %v", code, out, errs, n.callLog())
	}

	// JSON, and a timestamp failure that is only a warning.
	writeFile(t, filepath.Join(folder, "d.txt"), []byte("d"))
	n.serve(sectigo, testTSA(t, "rsa"), tsaStep{status: 400})
	var raw json.RawMessage
	code, errs = runJSON(t, &raw, argv("sign-folder", folder, a.opts(), "--json")...)
	checkKeys(t, "sign-folder --json", raw, "folder", "algorithm", "domain", "selector", "dns_txt", "files", "warnings")
	var res signFolderJSON
	json.Unmarshal(raw, &res)
	d := filepath.Join(folder, "d.txt.sdpp")
	if code != 0 || res.Folder != folder || res.Domain != "example.org" || res.Selector != "key1" || res.Algorithm != "mldsa87" ||
		res.DNSTXT != keyLine(t, a.key) || len(res.Files) != 1 || res.Files[0].Path != d || res.Files[0].Timestamp != nil ||
		len(res.Warnings) != 1 || !strings.HasPrefix(res.Warnings[0], d+": no timestamp was added (") || !strings.Contains(errs, "warning: "+d) {
		t.Errorf("sign-folder --json: exit %d, %s\n%s", code, raw, errs)
	}
}

// With --embed, a file whose .sdpp holds another signer's current signature is co-signed in the
// .sdpp file (embedding would invalidate it), with one warning; a second run is silent.
func TestSignFolderCoSigner(t *testing.T) {
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	b := newSigner(t, dir, sdpp.AlgorithmMLDSA65, "example.net", "press")
	a.publish(t, z)
	b.publish(t, z)
	folder := filepath.Join(dir, "media")
	photo := writeFile(t, filepath.Join(folder, "photo.jpg"), fixture(t, "sample.jpg"))
	image := writeFile(t, filepath.Join(folder, "image.png"), fixture(t, "sample.png"))
	notes := writeFile(t, filepath.Join(folder, "notes.txt"), []byte("notes"))
	if code, _, errs := runCLI(t, "", argv("sign", photo, b.opts(), "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}
	var res signFolderJSON
	code, errs := runJSON(t, &res, argv("sign-folder", folder, a.opts(), "--embed", "--no-timestamp", "--json")...)
	paths := []string{}
	for _, f := range res.Files {
		paths = append(paths, f.Path)
	}
	warning := photo + ": photo.jpg.sdpp holds other signers' signatures, which embedding would invalidate by changing the file; " +
		"signing in photo.jpg.sdpp instead"
	if code != 0 || !slices.Equal(paths, []string{image, notes + ".sdpp", photo + ".sdpp"}) || !slices.Equal(res.Warnings, []string{warning}) ||
		errs != a.signingAs(false)+"warning: "+warning+"\n" {
		t.Fatalf("sign-folder --embed: exit %d, %v %q\n%s", code, paths, res.Warnings, errs)
	}
	if !bytes.Equal(mustRead(t, photo), fixture(t, "sample.jpg")) || bytes.Equal(mustRead(t, image), fixture(t, "sample.png")) ||
		fileExists(image+".sdpp") {
		t.Error("photo.jpg was changed, or image.png was not signed in place")
	}
	code, out, _ := runCLI(t, "", "verify", photo)
	if code != 0 || !strings.Contains(out, "Signature 2 of 2\n  Result       Verified (DNSSEC)\n  Signed by    example.org") {
		t.Errorf("co-signed photo: exit %d\n%s", code, out)
	}
	if code, out, _ := runCLI(t, "", "verify", image); code != 0 || !strings.HasPrefix(out, image+": signature embedded in the PNG image\n") {
		t.Errorf("embedded image: exit %d\n%s", code, out)
	}
	if code, out, errs := runCLI(t, "", argv("sign-folder", folder, a.opts(), "--embed", "--no-timestamp")...); code != 0 || out != "" || errs != a.signingAs(false) {
		t.Errorf("second run: exit %d, %q %q", code, out, errs)
	}
	// Detached signing skips the image that already carries this signer's embedded signature.
	if code, out, errs := runCLI(t, "", argv("sign-folder", folder, a.opts(), "--no-timestamp")...); code != 0 || out != "" || errs != a.signingAs(false) {
		t.Errorf("detached run: exit %d, %q %q", code, out, errs)
	}
}

func TestTimestampCommand(t *testing.T) {
	n := newFakeTSANet(t)
	rsa := testTSA(t, "rsa")
	n.serve(digicert, rsa)
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	a.publish(t, z)
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a\n"))
	if code, _, errs := runCLI(t, "", argv("sign", file, a.opts(), "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}
	sidecar := file + ".sdpp"
	code, out, errs := runCLI(t, "", "timestamp", sidecar, "--in-place", "--no-dns-evidence")
	sameCalls(t, "timestamp", n.callLog(), digicert)
	if code != 0 || errs != "" || !strings.HasPrefix(out, sidecar+"\n  Timestamp    ") ||
		!strings.Contains(out, "(http://timestamp.digicert.com); user-supplied, anchor SHA-256 ") || !strings.Contains(out, "\n  Renew before ") {
		t.Fatalf("timestamp --in-place: exit %d, %s\n%s", code, errs, out)
	}
	if e := timeEvidence(t, file); e.Status != "trusted" {
		t.Errorf("after timestamp: %+v", e)
	}
	beforePreserve := mustRead(t, sidecar)
	n.reset()
	renamed := writeFile(t, filepath.Join(dir, "signature.txt"), beforePreserve)
	if code, _, stderr := runCLI(t, "", "preserve", renamed, "--confirm"); code != 2 ||
		!strings.Contains(stderr, "No embedded signature") || len(n.callLog()) != 0 {
		t.Fatalf("a renamed sidecar is not the content: %d %s", code, stderr)
	}
	for _, params := range [][]string{{}, {"--confirm"}} {
		if code, _, stderr := runCLI(t, "", argv("preserve", file, params)...); code != 2 ||
			!bytes.Equal(mustRead(t, sidecar), beforePreserve) || len(n.callLog()) != 0 ||
			(len(params) == 0 && !strings.Contains(stderr, "consent")) {
			t.Fatalf("failed preservation must not add a bare timestamp: %d %s", code, stderr)
		}
	}

	// A renewal over the last timestamp.
	n.advance(time.Hour)
	renewed := filepath.Join(dir, "renewed.sdpp")
	var raw json.RawMessage
	code, errs = runJSON(t, &raw, "timestamp", sidecar, "--renew", "--out", renewed, "--json")
	checkKeys(t, "timestamp --json", raw, "path", "record", "renew", "timestamp")
	var res struct {
		Path      string     `json:"path"`
		Record    any        `json:"record"`
		Renew     bool       `json:"renew"`
		Timestamp *stampJSON `json:"timestamp"`
	}
	json.Unmarshal(raw, &res)
	if code != 0 || res.Path != renewed || res.Record != "last" || !res.Renew || res.Timestamp == nil || res.Timestamp.URL != digicert {
		t.Fatalf("timestamp --renew: exit %d, %s %s", code, raw, errs)
	}
	e := timeEvidence(t, file, "--sidecar", renewed)
	if e.Status != "trusted" || e.Tokens != 2 || e.RenewedTime == nil || *e.RenewedTime != res.Timestamp.Time || e.RenewedAuthority == nil ||
		len(e.Proofs) != 2 || !e.Proofs[1].Renewal || e.Proofs[1].AnchorSHA256 != res.Timestamp.AnchorSHA256 {
		t.Errorf("renewed evidence: %+v", e)
	}
	_, out, _ = runCLI(t, "", "verify", file, "--sidecar", renewed)
	if !strings.Contains(out, "\n  Renewed      "+formatTime(res.Timestamp.Time)+" by ") {
		t.Errorf("verify renewed:\n%s", out)
	}
	if code, _, err := runCLI(t, "", "renew", sidecar); code != 0 ||
		!bytes.HasPrefix(mustRead(t, sidecar), beforePreserve[:len(beforePreserve)-1]) || timeEvidence(t, file).Tokens != 2 {
		t.Fatalf("renew alias: exit %d, %s", code, err)
	}

	// Errors leave the file unchanged; an existing --out is refused before any request.
	before := mustRead(t, sidecar)
	n.reset()
	code, _, errs = runCLI(t, "", "timestamp", sidecar, "--in-place", "--tsa", "https://tsa.invalid.example/tsr")
	sameCalls(t, "--tsa", n.callLog(), "https://tsa.invalid.example/tsr")
	if code != 2 || !strings.HasPrefix(errs, "sdpp: no timestamp was added; "+sidecar+" is unchanged: no timestamp authority answered (") ||
		!bytes.Equal(mustRead(t, sidecar), before) {
		t.Errorf("unreachable --tsa: exit %d, %q", code, errs)
	}
	n.reset()
	if code, _, errs := runCLI(t, "", "timestamp", sidecar, "--out", renewed); code != 2 || !strings.Contains(errs, "already exists") || len(n.callLog()) != 0 {
		t.Errorf("existing --out: exit %d, %q, %v", code, errs, n.callLog())
	}
	if code, _, errs := runCLI(t, "", "timestamp", file, "--in-place"); code != 2 || !strings.HasPrefix(errs, "sdpp: ") || len(n.callLog()) != 0 {
		t.Errorf("unsigned target: exit %d, %q", code, errs)
	}
}

// Offline timestamps: request, any authority, attach; --tsa-ca files may contain comment lines.
func TestTimestampRequestAttach(t *testing.T) {
	rsa := testTSA(t, "rsa")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	z := fakeDNS(t, "secure")
	a.publish(t, z)
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a\n"))
	if code, _, errs := runCLI(t, "", argv("sign", file, a.opts(), "--no-timestamp")...); code != 0 {
		t.Fatal(errs)
	}
	roots := writeFile(t, filepath.Join(dir, "roots.pem"), []byte("# SDPP test roots\n# (comments are ignored)\n"+string(rsa.rootPEM())+"# end\n"))
	respond := func(request, response string) {
		t.Helper()
		r, err := rsa.respond(mustRead(t, request), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, response, r)
	}
	req := filepath.Join(dir, "a.tsq")
	if code, _, errs := runCLI(t, "", "timestamp-request", file+".sdpp", "--out", req); code != 0 || !fileExists(req) {
		t.Fatalf("timestamp-request: exit %d, %s", code, errs)
	}
	if code, _, errs := runCLI(t, "", "timestamp-request", file+".sdpp", "--out", req); code != 2 || !strings.Contains(errs, "already exists") {
		t.Errorf("timestamp-request over an existing file: exit %d, %q", code, errs)
	}
	respond(req, filepath.Join(dir, "a.tsr"))
	stamped := filepath.Join(dir, "stamped.sdpp")
	if code, _, errs := runCLI(t, "", "timestamp-attach", file+".sdpp", "--request", req, "--response", filepath.Join(dir, "a.tsr"),
		"--out", stamped, "--tsa-ca", roots); code != 0 {
		t.Fatalf("timestamp-attach: exit %d, %s", code, errs)
	}
	if e := timeEvidence(t, file, "--sidecar", stamped, "--tsa-ca", roots); e.Status != "trusted" || e.Tokens != 1 {
		t.Errorf("attached: %+v", e)
	}

	// A renewal request is recognized when attaching.
	renewReq := filepath.Join(dir, "renew.tsq")
	if code, _, errs := runCLI(t, "", "timestamp-request", stamped, "--out", renewReq, "--renew"); code != 0 {
		t.Fatalf("timestamp-request --renew: exit %d, %s", code, errs)
	}
	respond(renewReq, filepath.Join(dir, "renew.tsr"))
	renewed := filepath.Join(dir, "renewed.sdpp")
	if code, _, errs := runCLI(t, "", "timestamp-attach", stamped, "--request", renewReq, "--response", filepath.Join(dir, "renew.tsr"),
		"--out", renewed, "--tsa-ca", roots); code != 0 {
		t.Fatalf("timestamp-attach (renewal): exit %d, %s", code, errs)
	}
	if e := timeEvidence(t, file, "--sidecar", renewed, "--tsa-ca", roots); e.Status != "trusted" || e.Tokens != 2 || e.RenewedTime == nil {
		t.Errorf("renewal: %+v", e)
	}

	empty := writeFile(t, filepath.Join(dir, "empty.pem"), []byte("# no certificates here\n"))
	code, _, errs := runCLI(t, "", "timestamp-attach", file+".sdpp", "--request", req, "--response", filepath.Join(dir, "a.tsr"),
		"--out", filepath.Join(dir, "x.sdpp"), "--tsa-ca", empty)
	if code != 2 || errs != "sdpp: "+empty+": Supply at least one independently trusted TSA CA certificate in PEM format\n" ||
		fileExists(filepath.Join(dir, "x.sdpp")) {
		t.Errorf("roots without certificates: exit %d, %q", code, errs)
	}
}

// --tsa pq asks only the post-quantum authority, validates against --tsa-ca and never falls back.
func TestPostQuantumTSA(t *testing.T) {
	n := newFakeTSANet(t)
	pq := testTSA(t, "mldsa87")
	n.serve(pqTSAURL, pq)
	n.serve(digicert, testTSA(t, "rsa"))
	z := fakeDNS(t, "secure")
	dir := t.TempDir()
	a := newSigner(t, dir, sdpp.AlgorithmMLDSA87, "example.org", "key1")
	a.publish(t, z)
	pqRoots := writeFile(t, filepath.Join(dir, "pq-root.pem"), pq.rootPEM())
	file := writeFile(t, filepath.Join(dir, "a.txt"), []byte("a\n"))
	code, out, errs := runCLI(t, "", argv("sign", file, a.opts(), "--no-dns-evidence", "--tsa", "pq", "--tsa-ca", pqRoots)...)
	sameCalls(t, "--tsa pq", n.callLog(), pqTSAURL)
	if code != 0 || errs != a.signingAs(false) || !strings.Contains(out, "  Timestamp    ") || !strings.Contains(out, "SDPP Test PQ TSA") ||
		!strings.Contains(out, "("+pqTSAURL+")") {
		t.Fatalf("sign --tsa pq: exit %d, %s\n%s", code, errs, out)
	}
	if e := timeEvidence(t, file, "--tsa-ca", pqRoots); e.Status != "trusted" || !strings.Contains(deref(e.Authority), "SDPP Test PQ TSA") {
		t.Errorf("with the PQ root: %+v", e)
	}
	if e := timeEvidence(t, file); e.Status != "untrusted" {
		t.Errorf("with the built-in roots: %+v", e)
	}

	n.reset()
	n.serve(pqTSAURL, pq, tsaStep{status: 500}, tsaStep{status: 500}, tsaStep{status: 500})
	other := writeFile(t, filepath.Join(dir, "b.txt"), []byte("b\n"))
	code, _, errs = runCLI(t, "", argv("sign", other, a.opts(), "--tsa", "pq", "--tsa-ca", pqRoots)...)
	sameCalls(t, "--tsa pq failing", n.callLog(), pqTSAURL, pqTSAURL, pqTSAURL)
	if code != 0 || !strings.Contains(errs, "warning: "+other+".sdpp: no timestamp was added (") {
		t.Errorf("failing PQ authority: exit %d, %q", code, errs)
	}
}
