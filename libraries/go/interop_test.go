package sdpp

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// pyRef runs testdata/pyref.py with the Python reference implementation. Set SDPP_PYTHON to a Python
// interpreter that has the reference package's dependencies (cryptography, asn1crypto, pyhanko,
// dnspython, httpx); SDPP_PYTHON_SRC overrides the default ../../python source folder.
func pyRef(t *testing.T, req map[string]any) map[string]any {
	t.Helper()
	python := os.Getenv("SDPP_PYTHON")
	if python == "" {
		t.Skip("set SDPP_PYTHON to run the Python interoperability tests")
	}
	src := os.Getenv("SDPP_PYTHON_SRC")
	if src == "" {
		src = filepath.Join("..", "..", "python")
	}
	src, _ = filepath.Abs(src)
	in, _ := json.Marshal(req)
	cmd := exec.Command(python, filepath.Join("testdata", "pyref.py"))
	cmd.Env = append(os.Environ(), "PYTHONPATH="+src+string(os.PathListSeparator)+filepath.Join(src, "tests"), "PYTHONIOENCODING=utf-8")
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, stderr.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("python output %q: %v", out, err)
	}
	if msg, ok := res["error"]; ok {
		t.Fatalf("python error: %v", msg)
	}
	return res
}

func enc(b []byte) any {
	if b == nil {
		return nil
	}
	return base64.StdEncoding.EncodeToString(b)
}

func dec(v any) []byte {
	s, _ := v.(string)
	if s == "" {
		return nil
	}
	return unb64(s)
}

func pyStatuses(res map[string]any) []string {
	var out []string
	for _, r := range res["records"].([]any) {
		out = append(out, r.(map[string]any)["status"].(string))
	}
	return out
}

// --- 6: interoperability with the Python reference ---

func TestInteropKeys(t *testing.T) {
	e := setup(t)
	locked, _ := ExportPrivateKey(e.key, []byte("correct horse"))
	res := pyRef(t, map[string]any{"op": "load_key", "pem": locked, "passphrase": "correct horse"})
	if res["public"] != hex.EncodeToString(e.public) {
		t.Fatal("Python could not read the Go-encrypted key", res)
	}
	plain, _ := ExportPrivateKey(e.key, nil)
	if res := pyRef(t, map[string]any{"op": "load_key", "pem": plain}); res["public"] != hex.EncodeToString(e.public) {
		t.Fatal("plain", res)
	}
	pyPEM := pyRef(t, map[string]any{"op": "export_key", "seed": e.v.Positive.SeedHex, "passphrase": "pw"})["pem"].(string)
	k, err := LoadPrivateKey([]byte(pyPEM), []byte("pw"))
	if err != nil || !bytes.Equal(PublicKey(k), e.public) {
		t.Fatal("Go could not read the `sdpp keygen` key", err)
	}
}

func interopInputs(t *testing.T, e *env) []struct {
	name, filename string
	data           []byte
} {
	inputs := []struct {
		name, filename string
		data           []byte
	}{
		{"text", "notes.txt", []byte("Interop sample\r\n")},
	}
	for _, c := range e.embedded {
		inputs = append(inputs, struct {
			name, filename string
			data           []byte
		}{c.Binding, textNames[c.Binding], unb64(c.Unsigned)})
	}
	return inputs
}

func TestInteropGoSignsPythonVerifies(t *testing.T) {
	e := setup(t)
	key, _ := GenerateKey()
	txt, _ := DNSTxtRecord(PublicKey(key))
	for _, in := range interopInputs(t, e) {
		t.Run(in.name, func(t *testing.T) {
			res, err := SignFile(in.data, "interop.example", "go1", key, &SignOptions{Filename: in.filename, Source: "https://interop.example/x"})
			if err != nil {
				t.Fatal(err)
			}
			py := pyRef(t, map[string]any{"op": "verify", "data": enc(res.File), "sidecar": enc(res.Sidecar), "filename": in.filename, "txt": []string{txt}})
			if got := strings.Join(pyStatuses(py), ","); got != StatusVerifiedDNSSEC {
				t.Fatalf("Python verify: %v", py)
			}
			if in.name != "text" && (py["binding"] != in.name || res.Mode != "embedded") {
				t.Fatalf("binding %v mode %s", py["binding"], res.Mode)
			}
			// Same inputs, same bytes: the Python reference reproduces the Go signature exactly.
			seed := key.Seed()
			r, _ := ParseRecord(strings.Split(string(firstPayload(t, res)), "\n")[0])
			again := pyRef(t, map[string]any{"op": "sign", "seed": hex.EncodeToString(seed), "data": enc(in.data), "domain": "interop.example",
				"selector": "go1", "time": r.Time, "filename": in.filename, "source": "https://interop.example/x"})
			if !bytes.Equal(dec(again["file"]), res.File) || !bytes.Equal(dec(again["sidecar"]), res.Sidecar) {
				t.Fatal("Python signature bytes differ from Go")
			}
		})
	}
}

func firstPayload(t *testing.T, res *SignResult) []byte {
	if res.Sidecar != nil {
		return res.Sidecar
	}
	x, err := ExtractEmbedded(res.File, "")
	if err != nil || x == nil {
		t.Fatal(err)
	}
	return x.Payload
}

func TestInteropPythonSignsGoVerifies(t *testing.T) {
	e := setup(t)
	seed := bytes.Repeat([]byte{7}, 32)
	key, _ := LoadPrivateKey(seed, nil)
	txt, _ := DNSTxtRecord(PublicKey(key))
	lookup := func(string) (Answer, error) { return Answer{TXT: []string{txt}, State: "secure"}, nil }
	for _, in := range interopInputs(t, e) {
		t.Run(in.name, func(t *testing.T) {
			py := pyRef(t, map[string]any{"op": "sign", "seed": hex.EncodeToString(seed), "data": enc(in.data), "domain": "interop.example",
				"selector": "py1", "time": 1795284000, "filename": in.filename})
			file, sidecar := dec(py["file"]), dec(py["sidecar"])
			rep, err := Verify(file, &VerifyOptions{Sidecar: sidecar, Filename: in.filename, LookupTXT: lookup, FetchHTTPSKey: noHTTPS(t)})
			if err != nil || !IsVerified(rep) {
				t.Fatalf("Go verify: %+v %v", rep, err)
			}
			if py["mode"] == "embedded" && rep.Binding != py["format"] {
				t.Fatal(rep.Binding, py["format"])
			}
			mine, err := SignFile(in.data, "interop.example", "py1", key, &SignOptions{Time: Int64(1795284000), Filename: in.filename})
			if err != nil || !bytes.Equal(mine.File, file) || !bytes.Equal(mine.Sidecar, sidecar) {
				t.Fatal("Go signature bytes differ from Python", err)
			}
		})
	}
}

func TestInteropTimestamps(t *testing.T) {
	e := setup(t)
	sig := unb64(e.v.Positive.SignatureBase64)
	query, err := TimestampRequest(e.sidecar, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := pyRef(t, map[string]any{"op": "request_check", "request": enc(query), "signature": enc(sig)}); res["same"] != true {
		t.Fatal("TimeStampReq differs from timestamps.request")
	}
	py := pyRef(t, map[string]any{"op": "verify_timestamp", "token": e.stamp.Token, "signature": enc(sig), "roots": e.stamp.RootPEM})
	roots, _ := LoadTSARoots([]byte(e.stamp.RootPEM))
	proof, err := VerifyTimestamp(unb64(e.stamp.Token), sig, roots)
	if err != nil || proof.Authority != py["authority"] || float64(proof.Time) != py["time"] {
		t.Fatalf("Go %+v vs Python %v (%v)", proof, py, err)
	}

	var png embeddedCase
	for _, c := range e.embedded {
		if c.Binding == "png" {
			png = c
		}
	}
	signedPNG := unb64(png.Signed)
	k2, _ := GenerateKey()
	cosigned, err := SignEmbedded(signedPNG, "example.com", "k2", k2, &SignOptions{Time: Int64(vectorTime)})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) (Answer, error) {
		if strings.HasSuffix(name, "example.org") {
			return Answer{TXT: []string{e.v.Positive.DNSTxt}, State: "secure"}, nil
		}
		return Answer{State: "secure"}, nil
	}
	for i, target := range [][]byte{e.sidecar, signedPNG, cosigned} {
		opts := &TimestampOptions{Record: LastRecord}
		query, err := TimestampRequest(target, opts)
		if err != nil {
			t.Fatal(err)
		}
		tsa := pyRef(t, map[string]any{"op": "tsa", "request": enc(query), "v2": i != 1})
		rootPEM := tsa["root"].(string)
		roots, _ := LoadTSARoots([]byte(rootPEM))
		out, err := TimestampAttach(target, query, dec(tsa["reply"]), roots, opts)
		if err != nil {
			t.Fatalf("attach %d: %v", i, err)
		}
		var vo VerifyOptions
		data := out
		if i == 0 {
			data, vo.Sidecar = e.content, out
		}
		vo.TSARoots, vo.LookupTXT = []byte(rootPEM), lookup
		rep, err := Verify(data, &vo)
		if err != nil {
			t.Fatal(err)
		}
		ev := rep.Records[len(rep.Records)-1].TimeEvidence
		if ev.Status != "trusted" || *ev.TrustedTime != 1795284060 {
			t.Fatalf("target %d: %+v", i, ev)
		}
		if i > 0 {
			if c, err := StripEmbedded(out, ""); err != nil || !bytes.Equal(c, unb64(png.Unsigned)) {
				t.Fatal("strip after attach", err)
			}
		}
		pv := pyRef(t, map[string]any{"op": "verify", "data": enc(data), "sidecar": enc(vo.Sidecar), "tsa_roots": rootPEM, "txt": []string{e.v.Positive.DNSTxt}})
		recs := pv["records"].([]any)
		pev := recs[len(recs)-1].(map[string]any)["evidence"].([]any)
		if pev[0] != "trusted" || pev[1] != float64(1795284060) || pev[2] != ev.Authority {
			t.Fatalf("Python evidence %v vs Go %+v", pev, ev)
		}
		// A different TSA root does not validate the response.
		other := pyRef(t, map[string]any{"op": "tsa", "request": enc(query)})
		if _, err := TimestampAttach(target, query, dec(tsa["reply"]), mustRoots(other["root"].(string)), opts); err == nil {
			t.Fatal("attached with the wrong root")
		}
	}
	query, _ = TimestampRequest(e.sidecar, nil)
	tsa := pyRef(t, map[string]any{"op": "tsa", "request": enc(query), "eku_critical": false})
	if _, err := TimestampAttach(e.sidecar, query, dec(tsa["reply"]), mustRoots(tsa["root"].(string)), nil); err == nil ||
		err.Error() != "TSA signer must have critical, exclusive timestamp-signing EKU" {
		t.Fatal(err)
	}
	other, _ := TimestampRequest(e.sidecar, nil)
	if _, err := TimestampAttach(e.sidecar, other, dec(tsa["reply"]), mustRoots(tsa["root"].(string)), nil); err == nil {
		t.Fatal("attached a response to a different request")
	}
	if _, err := TimestampRequest(bytes.Replace(e.sidecar, []byte("t=1795284000"), []byte("t=1795284001"), 1), nil); err == nil ||
		err.Error() != "Selected record has an invalid signature" {
		t.Fatal(err)
	}
	if _, err := TimestampRequest(e.sidecar, &TimestampOptions{Record: "2"}); err == nil {
		t.Fatal("record 2")
	}
}

func mustRoots(pem string) []*x509.Certificate {
	r, err := LoadTSARoots([]byte(pem))
	if err != nil {
		panic(err)
	}
	return r
}

func TestInteropOptOutProof(t *testing.T) {
	for _, alg := range []int{8, 13} {
		res := pyRef(t, map[string]any{"op": "opt_out", "algorithm": alg})
		denial, keys := new(dns.Msg), new(dns.Msg)
		if err := denial.Unpack(dec(res["denial"])); err != nil {
			t.Fatal(err)
		}
		if err := keys.Unpack(dec(res["keys"])); err != nil {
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

// --- DNS wire handling (offline) ---

func TestReadResponseAliasChunkedTXTAndEDE(t *testing.T) {
	e := setup(t)
	name := e.v.Positive.DNSOwner
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeTXT)
	query.Id = 0
	query.SetEdns0(1232, true)
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.AuthenticatedData, reply.RecursionAvailable = true, true
	reply.Extra = nil
	txt := e.v.Positive.DNSTxt
	reply.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.example.org."},
		&dns.TXT{Hdr: dns.RR_Header{Name: "alias.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{txt[:6], txt[6:]}},
	}
	wire := func(m *dns.Msg) []byte {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	msg, err := readResponse(query, wire(reply))
	if err != nil {
		t.Fatal(err)
	}
	a, err := readTXT(name, msg)
	if err != nil || len(a.TXT) != 1 || a.TXT[0] != txt || a.State != "secure" {
		t.Fatal(a, err)
	}
	wrong := new(dns.Msg)
	wrong.SetQuestion("wrong.example.org.", dns.TypeTXT)
	wrong.Id = 0
	if _, err := readResponse(wrong, wire(reply)); err == nil {
		t.Fatal("mismatched question accepted")
	}
	withEDE := func(code uint16, text string) *dns.Msg {
		m := reply.Copy()
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
		m.Extra = []dns.RR{opt}
		return m
	}
	for _, code := range []uint16{dns.ExtendedErrorCodeDNSBogus, dns.ExtendedErrorCodeStaleAnswer} {
		if _, err := readResponse(query, wire(withEDE(code, ""))); err == nil {
			t.Errorf("EDE %d accepted", code)
		}
	}
	if _, err := readResponse(query, wire(withEDE(dns.ExtendedErrorCodeSynthesized, "Result from negative cache"))); err != nil {
		t.Error("synthesized EDE rejected", err)
	}
}

func TestUnsignedDelegationRequiresZoneCut(t *testing.T) {
	name := "key1._sdpp.example.org."
	zone := "example.org."
	soa := func(owner string) dns.RR {
		rr, _ := dns.NewRR(owner + " 60 IN SOA ns.example. hostmaster.example. 1 1 1 1 1")
		return rr
	}
	resolver := func(proven, zoneCut bool) dnsQuery {
		return func(qname string, qtype uint16) (*dns.Msg, error) {
			m := new(dns.Msg)
			m.SetQuestion(qname, qtype)
			m.Response = true
			switch {
			case qtype == dns.TypeSOA && qname == name:
				m.Ns = append(m.Ns, soa(zone))
			case qtype == dns.TypeDS && qname == zone:
				m.Ns = append(m.Ns, soa("org."))
				m.AuthenticatedData = proven
			case qtype == dns.TypeSOA && qname == zone && zoneCut:
				m.Answer = append(m.Answer, soa(zone))
			}
			return m, nil
		}
	}
	for _, c := range []struct{ proven, cut, want bool }{{true, true, true}, {false, true, false}, {true, false, false}} {
		if got, err := unsignedDelegation(name, resolver(c.proven, c.cut)); err != nil || got != c.want {
			t.Errorf("%+v: %v %v", c, got, err)
		}
	}
}

func TestPublicAddressFilter(t *testing.T) {
	for addr, want := range map[string]bool{"9.9.9.9": true, "127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false,
		"169.254.1.1": false, "100.64.0.1": false, "::1": false, "fe80::1": false, "2606:4700::1111": true, "224.0.0.1": false} {
		if got := publicAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// --- 7: live check ---

func TestLiveSDPPNet(t *testing.T) {
	if os.Getenv("SDPP_LIVE") != "1" {
		t.Skip("set SDPP_LIVE=1 to run the live DNS/HTTPS check")
	}
	get := func(url string) []byte {
		c := &http.Client{Timeout: 20 * time.Second}
		res, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("%s: HTTP %d", url, res.StatusCode)
		}
		return b
	}
	content := get("https://sdpp.net/examples/dispatch.txt")
	sidecar := get("https://sdpp.net/examples/dispatch.txt.sdpp")
	rep, err := Verify(content, &VerifyOptions{Sidecar: sidecar})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Records) != 1 || rep.Records[0].Status != StatusVerifiedDNSHTTPS || rep.Records[0].Domain != "sdpp.net" || rep.Records[0].Selector != "demo1" {
		t.Fatalf("%+v", rep.Records)
	}
	t.Logf("live: %s — %s", rep.Records[0].Status, rep.Records[0].Reason)
	a, err := LookupKey("sdpp.net", "demo1", "")
	if err != nil || a.State != "insecure" {
		t.Fatal(a, err)
	}
	if k, err := FetchHTTPSKey("sdpp.net", "demo1"); err != nil || len(k) != 32 {
		t.Fatal(k, err)
	}
	for _, r := range ResolverNames[1:] {
		if a, err := LookupKey("sdpp.net", "demo1", r); err != nil || a.State != "insecure" {
			t.Errorf("%s: %+v %v", r, a, err)
		}
	}
}
