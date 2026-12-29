package sdpp

// Interoperability with the Python library (libraries/API.md "Conformance" item 7): keys, signed files and timestamp
// tokens made by one library are read by the other, and both report the same results. The tests run
// testdata/pyref.py and are skipped unless SDPP_PYTHON names a Python interpreter with the dependencies of
// python/sdpp and python/sdpp/__init__.py declares __version__ = "0.4.0-preview.10". SDPP_PYTHON_SRC overrides ../../python.
// With SDPP_REQUIRE_FIXTURES=1 they fail instead of being skipped.

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlavista/SDPP/libraries/go/internal/testtsa"
	"github.com/miekg/dns"
)

// python runs testdata/pyref.py on one JSON request and returns the JSON reply.
func python(t *testing.T, req any) []byte {
	t.Helper()
	skip := func(reason string) {
		t.Helper()
		if os.Getenv("SDPP_REQUIRE_FIXTURES") == "1" {
			t.Fatal("Python interoperability is required: " + reason)
		}
		t.Skip(reason)
	}
	interpreter := os.Getenv("SDPP_PYTHON")
	if interpreter == "" {
		skip("set SDPP_PYTHON to run the Python interoperability tests")
	}
	src := os.Getenv("SDPP_PYTHON_SRC")
	if src == "" {
		src = filepath.Join("..", "..", "python")
	}
	src, err := filepath.Abs(src)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := os.ReadFile(filepath.Join(src, "sdpp", "__init__.py")); err != nil ||
		!bytes.Contains(version, []byte(`__version__ = "0.4.0-preview.10"`)) {
		skip(`python/sdpp does not declare __version__ = "0.4.0-preview.10"`)
	}
	in, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(interpreter, filepath.Join("testdata", "pyref.py"))
	cmd.Env = append(os.Environ(), "PYTHONPATH="+src+string(os.PathListSeparator)+filepath.Join(src, "tests"),
		"PYTHONIOENCODING=utf-8")
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, stderr.String())
	}
	return out
}

// pyDecode fails on a Python error reply and otherwise decodes the reply into out (nil discards it).
func pyDecode(t *testing.T, raw []byte, out any) {
	t.Helper()
	var failed struct {
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(raw, &failed); err != nil {
		t.Fatalf("python reply %.200q: %v", raw, err)
	}
	if failed.Error != nil {
		t.Fatalf("python: %s", *failed.Error)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("python reply: %v", err)
		}
	}
}

// pyRef runs one request; []byte values travel as Base64, as pyref.py expects.
func pyRef(t *testing.T, req map[string]any, out any) {
	t.Helper()
	pyDecode(t, python(t, req), out)
}

// pyBatch runs independent requests in one Python process and returns the raw replies in order.
func pyBatch(t *testing.T, reqs []map[string]any) []json.RawMessage {
	t.Helper()
	var res struct {
		Results []json.RawMessage `json:"results"`
	}
	pyDecode(t, python(t, map[string]any{"batch": reqs}), &res)
	if len(res.Results) != len(reqs) {
		t.Fatalf("python returned %d replies for %d requests", len(res.Results), len(reqs))
	}
	return res.Results
}

func optional(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// pyVerify is a verify request whose lookupTxt hook answers lines[name] as DNSSEC-secure (missing names: no TXT)
// and whose fetchHttpsKey hook fails, like secureNet.
func pyVerify(data, sidecar []byte, filename string, lines map[string]string, tsaRoots string) map[string]any {
	answers := map[string][]string{}
	for name, line := range lines {
		answers[name] = []string{line}
	}
	return map[string]any{"op": "verify", "data": data, "sidecar": sidecar, "filename": optional(filename),
		"dns": answers, "tsa_roots": optional(tsaRoots)}
}

func goVerify(t *testing.T, data, sidecar []byte, filename string, lines map[string]string, tsaRoots string) *Report {
	t.Helper()
	o := VerifyOptions{Sidecar: sidecar, Filename: filename}
	if tsaRoots != "" {
		o.TSARoots = []byte(tsaRoots)
	}
	report, err := Verify(data, secureNet(t, lines).options(o))
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// sameReport fails unless Go and Python report the same binding, lookup counts and per-record results. Reason and
// warning texts may differ between libraries, so warnings are only counted.
func sameReport(t *testing.T, name string, goReport, pyReport *Report) {
	t.Helper()
	norm := func(r *Report) string {
		c := *r
		c.Records = make([]Result, len(r.Records))
		for i, x := range r.Records {
			x.Reason = ""
			if x.TimeEvidence != nil {
				ev := *x.TimeEvidence
				ev.Warnings = make([]string, len(ev.Warnings))
				x.TimeEvidence = &ev
			}
			c.Records[i] = x
		}
		return jsonText(c)
	}
	if norm(goReport) != norm(pyReport) {
		t.Errorf("%s: the reports differ\nGo:     %s\nPython: %s", name, jsonText(goReport), jsonText(pyReport))
	}
}

// interopKeys returns both test-vector keys and the DNS lines that authorize them.
func interopKeys(t *testing.T) ([]fixtureVector, []*PrivateKey, map[string]string) {
	t.Helper()
	v87, k87 := vectorKey(t, "mldsa87-detached")
	v65, k65 := vectorKey(t, "mldsa65-detached-source")
	return []fixtureVector{v87, v65}, []*PrivateKey{k87, k65}, map[string]string{v87.DNSOwner: v87.DNSTXT, v65.DNSOwner: v65.DNSTXT}
}

type interopInput struct {
	name, filename string
	data           []byte
}

// interopInputs is a text file plus the unsigned sample of every embedded binding.
func interopInputs(t *testing.T) []interopInput {
	t.Helper()
	inputs := []interopInput{{"text", "notes.txt", []byte("Interop sample\r\n")}}
	for _, c := range loadEmbedded(t).Cases {
		if c.ID == c.Binding {
			inputs = append(inputs, interopInput{c.Binding, c.Filename, mustB64(t, c.UnsignedBase64)})
		}
	}
	if len(inputs) != 1+len(SupportedFormats) {
		t.Fatalf("%d inputs", len(inputs))
	}
	return inputs
}

func (in interopInput) binding() string {
	if in.name == "text" {
		return detachedBinding
	}
	return in.name
}

// payloadOf returns the record lines of a signed result: the sidecar or the embedded payload.
func payloadOf(t *testing.T, file, sidecar []byte, filename string) []string {
	t.Helper()
	payload := sidecar
	if payload == nil {
		found, err := ExtractEmbedded(file, filename)
		if err != nil || found == nil || found.Payload == nil {
			t.Fatalf("no embedded payload: %v", err)
		}
		payload = found.Payload
	}
	lines, err := ParseSidecar(payload)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestInteropKeys(t *testing.T) {
	vectors, keys, _ := interopKeys(t)
	for i, v := range vectors {
		key := keys[i]
		locked, err := ExportPrivateKey(key, v.Domain, v.Selector, []byte("correct horse"))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ExportPrivateKey(key, v.Domain, v.Selector, nil)
		if err != nil {
			t.Fatal(err)
		}
		active, err := HTTPSKeyFile(key.PublicKey(), v.Domain, v.Selector)
		if err != nil {
			t.Fatal(err)
		}
		res := pyBatch(t, []map[string]any{
			{"op": "load_key", "file": locked, "passphrase": "correct horse"},
			{"op": "load_key", "file": plain},
			{"op": "export_key", "seed": v.SeedHex, "algorithm": v.Algorithm, "domain": v.Domain, "selector": v.Selector, "passphrase": "pw"},
			{"op": "export_key", "seed": v.SeedHex, "algorithm": v.Algorithm, "domain": v.Domain, "selector": v.Selector},
			{"op": "publication", "body": active, "cutoff": v.Time},
		})
		var publisher struct{ URL, Active, Retired, Revoked string }
		pyDecode(t, res[4], &publisher)
		retired, _ := HTTPSKeyFile(key.PublicKey(), v.Domain, v.Selector, v.Time)
		revoke, _ := RevocationTXTRecord(v.Algorithm)
		revoked, _ := HTTPSRecordFile(v.Domain, v.Selector, v.KeyFingerprintBase64, revoke)
		if publisher.URL != v.HTTPSURL || publisher.Active != active || publisher.Retired != retired || publisher.Revoked != revoked {
			t.Fatalf("%s: Go and Python publisher URLs or exact JSON file bytes differ", v.ID)
		}
		for _, raw := range res[:2] {
			var loaded struct {
				Domain    string `json:"domain"`
				Selector  string `json:"selector"`
				Algorithm string `json:"algorithm"`
				Public    string `json:"public"`
			}
			pyDecode(t, raw, &loaded)
			if loaded.Domain != v.Domain || loaded.Selector != v.Selector || loaded.Algorithm != v.Algorithm || loaded.Public != hex.EncodeToString(key.PublicKey()) {
				t.Fatalf("%s: Python read the Go-exported key as %s %.32s", v.ID, loaded.Algorithm, loaded.Public)
			}
		}
		for j, pass := range [][]byte{[]byte("pw"), nil} {
			var exported struct {
				File string `json:"file"`
			}
			pyDecode(t, res[2+j], &exported)
			got, err := LoadKeyFile([]byte(exported.File), pass)
			if err != nil || got.Domain != v.Domain || got.Selector != v.Selector || got.Key.Algorithm() != v.Algorithm ||
				!bytes.Equal(got.Key.Seed(), key.Seed()) {
				t.Fatalf("%s: Go could not read the Python-exported key: %v", v.ID, err)
			}
			if pass == nil && exported.File != plain {
				t.Errorf("%s: the unencrypted key file differs between Go and Python", v.ID)
			}
			if pass != nil {
				if _, err := LoadKeyFile([]byte(exported.File), []byte("wrong")); !errors.Is(err, ErrFormat) {
					t.Errorf("%s: wrong passphrase: %v", v.ID, err)
				}
			}
		}
	}
}

// Go signs every input twice (a hedged record, then a deterministic one with the other key); Python reports
// exactly what Go reports.
func TestInteropGoSignsPythonVerifies(t *testing.T) {
	vectors, keys, lines := interopKeys(t)
	inputs := interopInputs(t)
	var reqs []map[string]any
	var want []*Report
	for i, in := range inputs {
		a, b := i%2, 1-i%2
		res, err := SignFile(in.data, vectors[a].Domain, vectors[a].Selector, keys[a],
			&SignOptions{Filename: in.filename, EmbedText: true, Source: "https://example.org/files/" + in.filename, Time: Int64(vectors[a].Time)})
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		file, sidecar := res.File, res.Sidecar
		o := &SignOptions{Filename: in.filename, Time: Int64(vectors[b].Time + 1), Deterministic: true}
		if sidecar != nil {
			o.ExistingSidecar = sidecar
			sidecar, err = SignDetached(file, vectors[b].Domain, vectors[b].Selector, keys[b], o)
		} else {
			file, err = SignEmbedded(file, vectors[b].Domain, vectors[b].Selector, keys[b], o)
		}
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		report := goVerify(t, file, sidecar, in.filename, lines, "")
		checkReport(t, report, nil, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
		if report.Binding != in.binding() || report.KeyLookups != 2 {
			t.Fatalf("%s: binding %s, %d key lookups", in.name, report.Binding, report.KeyLookups)
		}
		want = append(want, report)
		reqs = append(reqs, pyVerify(file, sidecar, in.filename, lines, ""))
	}
	for i, raw := range pyBatch(t, reqs) {
		var got Report
		pyDecode(t, raw, &got)
		sameReport(t, inputs[i].name, want[i], &got)
	}
}

type pySigned struct {
	Mode    string  `json:"mode"`
	Format  *string `json:"format"`
	File    []byte  `json:"file"`
	Sidecar []byte  `json:"sidecar"`
}

// Python signs every input; Go verifies it, lays out its own signature identically, and adds a second record that
// Python verifies. Python also adds a record to Go's embedded block.
func TestInteropPythonSignsGoVerifies(t *testing.T) {
	vectors, keys, lines := interopKeys(t)
	inputs := interopInputs(t)
	var reqs []map[string]any
	for i, in := range inputs {
		v := vectors[i%2]
		reqs = append(reqs, map[string]any{"op": "sign", "seed": v.SeedHex, "algorithm": v.Algorithm, "data": in.data,
			"domain": v.Domain, "selector": v.Selector, "time": v.Time, "filename": in.filename,
			"source": "https://example.org/files/" + in.filename})
	}
	var second []map[string]any
	var want []*Report
	var names []string
	for i, raw := range pyBatch(t, reqs) {
		in, a, b := inputs[i], i%2, 1-i%2
		v := vectors[a]
		var py pySigned
		pyDecode(t, raw, &py)
		wantMode := "embedded"
		if in.name == "text" {
			wantMode = "detached"
		}
		if py.Mode != wantMode || (py.Format == nil) != (wantMode == "detached") || (py.Format != nil && *py.Format != in.name) {
			t.Fatalf("%s: Python mode %s format %v", in.name, py.Mode, py.Format)
		}
		report := goVerify(t, py.File, py.Sidecar, in.filename, lines, "")
		checkReport(t, report, nil, []string{StatusVerifiedDNSSEC}, "")
		r := report.Records[0]
		if report.Binding != in.binding() || r.Domain != v.Domain || r.Selector != v.Selector || r.Algorithm != v.Algorithm ||
			r.Time == nil || *r.Time != v.Time {
			t.Fatalf("%s: %s", in.name, jsonText(report))
		}
		if wantMode == "embedded" {
			if c, err := StripEmbedded(py.File, in.filename); err != nil || !bytes.Equal(c, in.data) {
				t.Fatalf("%s: C differs from the unsigned input: %v", in.name, err)
			}
		}

		// Go lays out the same signature identically: same lengths and the same record text up to b=.
		mine, err := SignFile(in.data, v.Domain, v.Selector, keys[a],
			&SignOptions{Filename: in.filename, EmbedText: true, Time: Int64(v.Time), Source: "https://example.org/files/" + in.filename})
		if err != nil {
			t.Fatal(err)
		}
		pyLines, goLines := payloadOf(t, py.File, py.Sidecar, in.filename), payloadOf(t, mine.File, mine.Sidecar, in.filename)
		if mine.Mode != py.Mode || len(mine.File) != len(py.File) || len(mine.Sidecar) != len(py.Sidecar) ||
			len(pyLines) != 1 || len(goLines) != 1 {
			t.Fatalf("%s: Go and Python layouts differ", in.name)
		}
		pr, err := ParseRecord(pyLines[0])
		if err != nil {
			t.Fatal(err)
		}
		gr, err := ParseRecord(goLines[0])
		if err != nil {
			t.Fatal(err)
		}
		if pr.Unsigned != gr.Unsigned {
			t.Fatalf("%s: records differ before b=\nGo:     %.120s\nPython: %.120s", in.name, gr.Unsigned, pr.Unsigned)
		}

		// Go adds a record to Python's block or sidecar; Python adds one to Go's embedded block.
		o := &SignOptions{Filename: in.filename, Time: Int64(vectors[b].Time + 1)}
		file, sidecar := py.File, py.Sidecar
		if sidecar != nil {
			o.ExistingSidecar = sidecar
			sidecar, err = SignDetached(file, vectors[b].Domain, vectors[b].Selector, keys[b], o)
		} else {
			file, err = SignEmbedded(file, vectors[b].Domain, vectors[b].Selector, keys[b], o)
		}
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		report = goVerify(t, file, sidecar, in.filename, lines, "")
		checkReport(t, report, nil, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
		want = append(want, report)
		names = append(names, in.name)
		second = append(second, pyVerify(file, sidecar, in.filename, lines, ""))
		if wantMode == "embedded" {
			second = append(second, map[string]any{"op": "sign", "seed": vectors[b].SeedHex, "algorithm": vectors[b].Algorithm,
				"data": mine.File, "domain": vectors[b].Domain, "selector": vectors[b].Selector, "time": vectors[b].Time + 1,
				"filename": in.filename})
			want = append(want, nil)
			names = append(names, in.name)
		}
	}
	for i, raw := range pyBatch(t, second) {
		if want[i] != nil {
			var got Report
			pyDecode(t, raw, &got)
			sameReport(t, names[i], want[i], &got)
			continue
		}
		var py pySigned
		pyDecode(t, raw, &py)
		report := goVerify(t, py.File, py.Sidecar, second[i]["filename"].(string), lines, "")
		checkReport(t, report, nil, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
		if py.Mode != "embedded" || report.Binding != names[i] {
			t.Fatalf("%s: Python did not add its record to Go's embedded block: %s %s", names[i], py.Mode, report.Binding)
		}
	}
}

// Unsigned files and malformed JPEG segmentation get the same report from both libraries.
func TestInteropUnsignedAndMalformed(t *testing.T) {
	png, _ := embeddedInput(t, "png")
	inputs := []interopInput{{"sample.png", "sample.png", png}, {"data.bin", "data.bin", []byte{0, 1, 2, 3}}}
	for _, c := range loadEmbedded(t).Cases {
		if c.Expect != "" {
			inputs = append(inputs, interopInput{c.ID, c.Filename, mustB64(t, c.SignedBase64)})
		}
	}
	var reqs []map[string]any
	for _, in := range inputs {
		reqs = append(reqs, pyVerify(in.data, nil, in.filename, nil, ""))
	}
	for i, raw := range pyBatch(t, reqs) {
		in := inputs[i]
		var got Report
		pyDecode(t, raw, &got)
		report := goVerify(t, in.data, nil, in.filename, nil, "")
		sameReport(t, in.name, report, &got)
		reason := map[string]string{"sample.png": "No embedded signature found", "data.bin": "No detached signature supplied"}[in.name]
		if reason != "" && (report.Records[0].Reason != reason || got.Records[0].Reason != reason) {
			t.Errorf("%s: reasons %q (Go) and %q (Python), want %q", in.name, report.Records[0].Reason, got.Records[0].Reason, reason)
		}
	}
}

// pyStamp has a fresh Python test TSA (python/tests/tsa_helper.py) answer Go's request and attaches the token
// with Go. It returns the new target and the TSA root.
func pyStamp(t *testing.T, target []byte, opts *TimestampOptions, epoch int64, v2 bool) ([]byte, string) {
	t.Helper()
	query, err := TimestampRequest(target, opts)
	if err != nil {
		t.Fatal(err)
	}
	var tsa struct {
		Root  string `json:"root"`
		Reply []byte `json:"reply"`
	}
	pyRef(t, map[string]any{"op": "tsa", "request": query, "epoch": epoch, "v2": v2}, &tsa)
	roots, err := LoadTSARoots([]byte(tsa.Root))
	if err != nil {
		t.Fatal(err)
	}
	out, err := TimestampAttach(target, query, tsa.Reply, roots, opts)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	return out, tsa.Root
}

func TestInteropTimestamps(t *testing.T) {
	const genTime, renewTime = 1795284060, 1795285060 // tsa_helper.GEN_TIME and 1000 s later
	v, _ := vectorKey(t, "mldsa87-detached")
	v65, key65 := vectorKey(t, "mldsa65-detached-source")
	lines := map[string]string{v.DNSOwner: v.DNSTXT, v65.DNSOwner: v65.DNSTXT}
	content, sig := mustHex(t, v.ContentHex), mustB64(t, v.SignatureBase64)
	sidecar := []byte(v.Record + "\n")

	// Go's TimeStampReq is the one Python builds for the same imprint, apart from the random nonce.
	query, err := TimestampRequest(sidecar, nil)
	if err != nil {
		t.Fatal(err)
	}
	var same struct {
		Same bool `json:"same"`
	}
	if pyRef(t, map[string]any{"op": "request_check", "request": query, "covered": sig}, &same); !same.Same {
		t.Fatal("Go's TimeStampReq differs from Python's")
	}

	png := embeddedCase(t, "png")
	signedPNG := mustB64(t, png.SignedBase64)
	cosigned, err := SignEmbedded(signedPNG, v65.Domain, v65.Selector, key65,
		&SignOptions{Time: Int64(v65.Time), Deterministic: true, Filename: png.Filename})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		target   []byte
		filename string
		v2       bool
	}{
		{"sidecar", sidecar, "", true},
		{"png", signedPNG, png.Filename, false}, // ESS signing-certificate v1
		{"png-cosigned", cosigned, png.Filename, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A direct token from one Python TSA and a renewal from another, both attached by Go.
			direct, rootA := pyStamp(t, c.target, &TimestampOptions{Record: LastRecord, Filename: c.filename}, genTime, c.v2)
			renewed, rootB := pyStamp(t, direct, &TimestampOptions{Record: LastRecord, Filename: c.filename, Renew: true}, renewTime, true)
			data, side := renewed, []byte(nil)
			if c.name == "sidecar" {
				data, side = content, renewed
			} else if before, err := StripEmbedded(c.target, c.filename); err != nil || !bytes.Equal(before, mustB64(t, png.UnsignedBase64)) {
				t.Fatalf("C changed: %v", err)
			}
			roots := rootA + rootB
			report := goVerify(t, data, side, c.filename, lines, roots)
			ev := report.Records[len(report.Records)-1].TimeEvidence
			if !IsVerified(report) || ev == nil || ev.Status != "trusted" || ev.Tokens != 2 || ev.TrustedTime == nil ||
				*ev.TrustedTime != genTime || ev.RenewedTime == nil || *ev.RenewedTime != renewTime ||
				!strings.Contains(ev.Authority, "SDPP TEST ONLY") || ev.RenewBefore == nil {
				t.Fatalf("Go evidence %s", jsonText(report))
			}
			var got Report
			pyRef(t, pyVerify(data, side, c.filename, lines, roots), &got)
			sameReport(t, c.name, report, &got)

			// verifyTimestamp agrees on the direct token.
			pl := payloadOf(t, data, side, c.filename)
			r, err := ParseRecord(pl[len(pl)-1])
			if err != nil || len(r.TimestampTokens) != 2 {
				t.Fatal(err)
			}
			token := mustB64(t, r.TimestampTokens[0])
			proof, err := VerifyTimestamp(token, r.Signature, mustRoots(t, rootA))
			if err != nil {
				t.Fatal(err)
			}
			var pyProof struct {
				Time      int64  `json:"time"`
				Authority string `json:"authority"`
				NotAfter  int64  `json:"not_after"`
			}
			pyRef(t, map[string]any{"op": "verify_timestamp", "token": token, "target": r.Signature, "roots": rootA}, &pyProof)
			if proof.Time != pyProof.Time || proof.Authority != pyProof.Authority || proof.NotAfter != pyProof.NotAfter {
				t.Fatalf("Go %+v, Python %+v", proof, pyProof)
			}
		})
	}

	// Go refuses a response under another root, a response to another request and a TSA certificate whose
	// timeStamping EKU is not critical; the input is left unchanged.
	original := bytes.Clone(sidecar)
	var good, lax struct {
		Root  string `json:"root"`
		Reply []byte `json:"reply"`
	}
	res := pyBatch(t, []map[string]any{{"op": "tsa", "request": query}, {"op": "tsa", "request": query, "eku_critical": false}})
	pyDecode(t, res[0], &good)
	pyDecode(t, res[1], &lax)
	if _, err := TimestampAttach(sidecar, query, good.Reply, mustRoots(t, lax.Root), nil); !errors.Is(err, ErrEvidence) {
		t.Errorf("another root: %v", err)
	}
	other, err := TimestampRequest(sidecar, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TimestampAttach(sidecar, other, good.Reply, mustRoots(t, good.Root), nil); err == nil {
		t.Error("attached a response to another request")
	}
	if _, err := TimestampAttach(sidecar, query, lax.Reply, mustRoots(t, lax.Root), nil); err == nil ||
		err.Error() != "TSA signer must have critical, exclusive timestamp-signing EKU" {
		t.Errorf("non-critical EKU: %v", err)
	}
	if !bytes.Equal(sidecar, original) {
		t.Error("input modified")
	}
}

// Python requests and attaches a token from Go's test TSA; both libraries verify it. Python reports no trusted
// time for the fixture's ML-DSA-87 token, which Go verifies (libraries/API.md, Conformance item 4).
func TestInteropGoTSA(t *testing.T) {
	v, _ := vectorKey(t, "mldsa87-detached")
	lines := map[string]string{v.DNSOwner: v.DNSTXT}
	content, sidecar := mustHex(t, v.ContentHex), []byte(v.Record+"\n")
	tsa, err := testtsa.New(testtsa.Config{
		Algorithm:    testtsa.RSA,
		RootName:     pkix.Name{Organization: []string{"SDPP TEST ONLY"}, CommonName: "SDPP TEST ONLY Go interop root"},
		LeafName:     pkix.Name{Organization: []string{"SDPP TEST ONLY"}, CommonName: "SDPP TEST ONLY Go interop TSA"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		RootNotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		LeafNotAfter: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	root := string(tsa.RootPEM())
	var req struct {
		Request []byte `json:"request"`
	}
	pyRef(t, map[string]any{"op": "request", "target": sidecar}, &req)
	response, err := tsa.Respond(req.Request, time.Unix(1795284060, 0))
	if err != nil {
		t.Fatal(err)
	}
	var attached struct {
		Out []byte `json:"out"`
	}
	pyRef(t, map[string]any{"op": "attach", "target": sidecar, "request": req.Request, "response": response, "roots": root}, &attached)
	report := goVerify(t, content, attached.Out, "", lines, root)
	ev := report.Records[0].TimeEvidence
	if !IsVerified(report) || ev == nil || ev.Status != "trusted" || ev.TrustedTime == nil || *ev.TrustedTime != 1795284060 ||
		ev.RenewBefore == nil || *ev.RenewBefore != tsa.Leaf.NotAfter.Unix() {
		t.Fatalf("Go evidence %s", jsonText(report))
	}

	var f timestampFixture
	readFixture(t, "sdpp-timestamp-example-00.json", &f)
	pqSidecar := []byte(f.PQ.RecordWithToken + "\n")
	res := pyBatch(t, []map[string]any{
		pyVerify(content, attached.Out, "", lines, root),
		pyVerify(content, pqSidecar, "", lines, f.PQ.TSARootPEM),
	})
	var got, pq Report
	pyDecode(t, res[0], &got)
	sameReport(t, "go-tsa", report, &got)
	pyDecode(t, res[1], &pq)
	if !IsVerified(&pq) || pq.Records[0].TimeEvidence == nil || pq.Records[0].TimeEvidence.Status != "untrusted" {
		t.Fatalf("Python on the ML-DSA token: %s", jsonText(pq))
	}
	if goPQ := goVerify(t, content, pqSidecar, "", lines, f.PQ.TSARootPEM); goPQ.Records[0].TimeEvidence.Status != "trusted" {
		t.Fatalf("Go on the ML-DSA token: %s", jsonText(goPQ))
	}
}

func mustRoots(t *testing.T, pem string) []*x509.Certificate {
	t.Helper()
	roots, err := LoadTSARoots([]byte(pem))
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

// An NSEC3 opt-out proof signed by dnspython (python/tests/wire_fixture.py) is accepted, and rejected when the
// parent key is not authenticated or the signature is forged.
func TestInteropOptOutProof(t *testing.T) {
	for _, alg := range []uint8{dns.RSASHA256, dns.ECDSAP256SHA256} {
		var res struct {
			Denial []byte `json:"denial"`
			Keys   []byte `json:"keys"`
		}
		pyRef(t, map[string]any{"op": "opt_out", "algorithm": alg}, &res)
		denial, keys := new(dns.Msg), new(dns.Msg)
		if err := denial.Unpack(res.Denial); err != nil {
			t.Fatal(err)
		}
		if err := keys.Unpack(res.Keys); err != nil {
			t.Fatal(err)
		}
		if !authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Fatalf("alg %d: valid opt-out proof rejected", alg)
		}
		keys.AuthenticatedData = false
		if authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Fatalf("alg %d: unauthenticated parent key accepted", alg)
		}
		keys.AuthenticatedData = true
		sig := denial.Ns[len(denial.Ns)-1].(*dns.RRSIG)
		raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
		sig.Signature = base64.StdEncoding.EncodeToString(make([]byte, len(raw)))
		if authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Fatalf("alg %d: forged proof accepted", alg)
		}
	}
}
