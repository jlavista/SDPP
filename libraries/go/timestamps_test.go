package sdpp

// Unit tests for libraries/API.md section 5 (RFC 3161 timestamps) with in-memory test TSAs: the request,
// attaching to sidecars and embedded signatures, renewal chains, limits, container capacity and
// FetchTimestamp. TestFixtureTimestampExample covers the published fixture tokens.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jlavista/SDPP/libraries/go/internal/testtsa"
)

// Every test TSA is valid from 2026-01-01; its root for ten years and its TSA certificate for five.
var tsaStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// genTimes: 2026-11-21, one year later and two years later.
const (
	tsDirect   int64 = 1795284060
	tsRenewal  int64 = 1826820060
	tsRenewal2 int64 = 1858356060
)

func newTestTSA(t *testing.T, alg, label string) (*testtsa.TSA, []byte) {
	t.Helper()
	tsa, err := testtsa.New(testtsa.Config{
		Algorithm:    alg,
		RootName:     pkix.Name{CommonName: "SDPP TEST ONLY " + label + " Root"},
		LeafName:     pkix.Name{CommonName: "SDPP TEST ONLY " + label + " TSA"},
		NotBefore:    tsaStart,
		RootNotAfter: tsaStart.AddDate(10, 0, 0),
		LeafNotAfter: tsaStart.AddDate(5, 0, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tsa, tsa.RootPEM()
}

func rootsOf(t *testing.T, pems ...[]byte) []*x509.Certificate {
	t.Helper()
	roots, err := LoadTSARoots(bytes.Join(pems, nil))
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

// stampAt requests a token for the selected record of target, has tsa grant it at the Unix time at and
// attaches it, checking that target itself is not modified.
func stampAt(t *testing.T, tsa *testtsa.TSA, rootPEM, target []byte, at int64, opts *TimestampOptions) []byte {
	t.Helper()
	before := bytes.Clone(target)
	query, err := TimestampRequest(target, opts)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := tsa.Respond(query, time.Unix(at, 0))
	if err != nil {
		t.Fatal(err)
	}
	out, err := TimestampAttach(target, query, reply, rootsOf(t, rootPEM), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(target, before) {
		t.Fatal("TimestampAttach modified its input")
	}
	return out
}

// tsq is the TimeStampReq written by TimestampRequest (no reqPolicy, no extensions).
type tsq struct {
	Version        int
	MessageImprint struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}
	Nonce   *big.Int
	CertReq bool
}

func parseTSQ(t *testing.T, query []byte) tsq {
	t.Helper()
	var req tsq
	rest, err := asn1.Unmarshal(query, &req)
	sha512OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	if err != nil || len(rest) != 0 || req.Version != 1 || !req.CertReq || req.Nonce == nil || req.Nonce.Sign() < 0 ||
		req.Nonce.BitLen() > 128 || !req.MessageImprint.HashAlgorithm.Algorithm.Equal(sha512OID) ||
		len(req.MessageImprint.HashedMessage) != sha512.Size {
		t.Fatalf("TimeStampReq %x: %+v %v", query, req, err)
	}
	return req
}

func sha512Sum(data []byte) []byte {
	h := sha512.Sum512(data)
	return h[:]
}

func TestTimestampRequest(t *testing.T) {
	v87 := vectorByID(t, "mldsa87-detached")
	v65 := vectorByID(t, "mldsa65-detached-source")
	sidecar := []byte(v87.Record + "\n" + v65.Record + "\n")
	h87, h65 := sha512Sum(mustB64(t, v87.SignatureBase64)), sha512Sum(mustB64(t, v65.SignatureBase64))
	imprint := func(target []byte, opts *TimestampOptions) []byte {
		t.Helper()
		query, err := TimestampRequest(target, opts)
		if err != nil {
			t.Fatal(err)
		}
		return parseTSQ(t, query).MessageImprint.HashedMessage
	}

	// The imprint is SHA-512 of the selected record's decoded signature.
	for _, c := range []struct {
		opts *TimestampOptions
		want []byte
	}{
		{nil, h87},
		{&TimestampOptions{Record: "1"}, h87},
		{&TimestampOptions{Record: "2"}, h65},
		{&TimestampOptions{Record: LastRecord}, h65},
		{&TimestampOptions{Record: "2", Filename: "hello.txt.sdpp"}, h65},
	} {
		if got := imprint(sidecar, c.opts); !bytes.Equal(got, c.want) {
			t.Errorf("%+v: imprint %x", c.opts, got)
		}
	}
	a, _ := TimestampRequest(sidecar, nil)
	b, _ := TimestampRequest(sidecar, nil)
	if parseTSQ(t, a).Nonce.Cmp(parseTSQ(t, b).Nonce) == 0 {
		t.Error("two requests share a nonce")
	}

	// With Renew it is SHA-512 of the decoded last tst, which must exist.
	stamped := []byte(v87.Record + "; tst=AAAA; tst=AQIDBAUG\n")
	if got := imprint(stamped, nil); !bytes.Equal(got, h87) {
		t.Errorf("direct imprint %x", got)
	}
	if got := imprint(stamped, &TimestampOptions{Renew: true}); !bytes.Equal(got, sha512Sum([]byte{1, 2, 3, 4, 5, 6})) {
		t.Errorf("renewal imprint %x", got)
	}
	if _, err := TimestampRequest(sidecar, &TimestampOptions{Renew: true}); err == nil || !strings.Contains(err.Error(), "no timestamp to renew") {
		t.Errorf("Renew without tst: %v", err)
	}
	full := []byte(v87.Record + strings.Repeat("; tst=AAAA", MaxTimestamps) + "\n")
	for _, renew := range []bool{false, true} {
		if _, err := TimestampRequest(full, &TimestampOptions{Renew: renew}); err == nil || !strings.Contains(err.Error(), "four timestamps") {
			t.Errorf("fifth tst (renew %v): %v", renew, err)
		}
	}

	// The selected record must exist and its signature verify.
	for _, spec := range []string{"0", "3", "-1", "x", "1.5"} {
		if _, err := TimestampRequest(sidecar, &TimestampOptions{Record: spec}); err == nil {
			t.Errorf("record %q accepted", spec)
		}
	}
	forged := []byte(v87.Record)
	i := strings.Index(v87.Record, "; b=") + 100
	if forged[i] == 'A' {
		forged[i] = 'B'
	} else {
		forged[i] = 'A'
	}
	if _, err := TimestampRequest(append(forged, '\n'), nil); err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Errorf("forged signature: %v", err)
	}
	png, name := embeddedInput(t, "png")
	for _, c := range []struct {
		target []byte
		name   string
	}{{png, name}, {[]byte("not a sidecar"), ""}, {nil, ""}} {
		if _, err := TimestampRequest(c.target, &TimestampOptions{Filename: c.name}); err == nil {
			t.Errorf("%q: no error for a target without a signature", c.name)
		}
	}
}

// A direct token, a renewal from another TSA and a renewal of that renewal; a renewal counts only when
// the token it covers passes, and at most four tokens fit a record.
func TestTimestampChain(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	content, sig := mustHex(t, v.ContentHex), mustB64(t, v.SignatureBase64)
	rsaTSA, rsaRoot := newTestTSA(t, testtsa.RSA, "RSA")
	pqTSA, pqRoot := newTestTSA(t, testtsa.MLDSA65, "ML-DSA-65")
	both := append(bytes.Clone(rsaRoot), pqRoot...)

	sidecar := stampAt(t, rsaTSA, rsaRoot, []byte(v.Record+"\n"), tsDirect, nil)
	sidecar = stampAt(t, pqTSA, pqRoot, sidecar, tsRenewal, &TimestampOptions{Renew: true})
	sidecar = stampAt(t, rsaTSA, rsaRoot, sidecar, tsRenewal2, &TimestampOptions{Renew: true})
	r := parseOne(t, sidecar)
	if !strings.HasPrefix(string(sidecar), v.Record+"; tst=") || len(r.TimestampTokens) != 3 {
		t.Fatalf("sidecar %.200q", sidecar)
	}
	var tokens [3][]byte
	for i := range tokens {
		tokens[i] = mustB64(t, r.TimestampTokens[i])
	}
	var proofs [3]*TimestampProof
	for i, c := range []struct {
		target []byte
		roots  []byte
		time   int64
	}{{sig, rsaRoot, tsDirect}, {tokens[0], pqRoot, tsRenewal}, {tokens[1], rsaRoot, tsRenewal2}} {
		p, err := VerifyTimestamp(tokens[i], c.target, rootsOf(t, c.roots))
		if err != nil || p.Time != c.time || p.NotAfter != tsaStart.AddDate(5, 0, 0).Unix() {
			t.Fatalf("token %d: %+v %v", i+1, p, err)
		}
		proofs[i] = p
	}
	rsaName, pqName := "Common Name: SDPP TEST ONLY RSA TSA", "Common Name: SDPP TEST ONLY ML-DSA-65 TSA"
	if proofs[0].Authority != rsaName || proofs[1].Authority != pqName {
		t.Fatalf("authorities %q, %q", proofs[0].Authority, proofs[1].Authority)
	}

	evidence := func(sidecar, tsaRoots []byte) *TimeEvidence {
		t.Helper()
		n := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT})
		report, err := Verify(content, n.options(VerifyOptions{Sidecar: sidecar, TSARoots: tsaRoots}))
		checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
		return report.Records[0].TimeEvidence
	}
	direct, renewed2 := tsDirect, tsRenewal2
	accuracy := 1000.0
	notAfter := tsaStart.AddDate(5, 0, 0).Unix()
	checkEvidence(t, evidence(sidecar, both), fixtureEvidence{Status: "trusted", Tokens: 3, TrustedTime: &direct, AccuracyMs: &accuracy,
		Authority: &rsaName, RenewedTime: &renewed2, RenewedAuthority: &rsaName, RenewBefore: &notAfter, Warnings: []string{}})
	// Without the ML-DSA-65 root the second token fails, and so does the third, which covers it.
	checkEvidence(t, evidence(sidecar, rsaRoot), fixtureEvidence{Status: "trusted", Tokens: 3, TrustedTime: &direct, AccuracyMs: &accuracy,
		Authority: &rsaName, RenewBefore: &notAfter, Warnings: []string{}})
	checkEvidence(t, evidence(sidecar, pqRoot), fixtureEvidence{Status: "untrusted", Tokens: 3, Warnings: []string{}})
	checkEvidence(t, evidence(sidecar, nil), fixtureEvidence{Status: "not checked", Tokens: 3, Warnings: []string{}})
	// The renewals alone, without the direct token, establish nothing.
	lines := strings.Split(strings.TrimSuffix(string(sidecar), "\n"), "; tst=")
	checkEvidence(t, evidence([]byte(lines[0]+"; tst="+lines[2]+"; tst="+lines[3]+"\n"), both),
		fixtureEvidence{Status: "untrusted", Tokens: 2, Warnings: []string{}})

	// A fourth token fits; a fifth cannot be requested.
	full := stampAt(t, pqTSA, pqRoot, sidecar, tsRenewal2+60, &TimestampOptions{Renew: true})
	renewed4 := tsRenewal2 + 60
	checkEvidence(t, evidence(full, both), fixtureEvidence{Status: "trusted", Tokens: 4, TrustedTime: &direct, AccuracyMs: &accuracy,
		Authority: &rsaName, RenewedTime: &renewed4, RenewedAuthority: &pqName, RenewBefore: &notAfter, Warnings: []string{}})
	for _, renew := range []bool{false, true} {
		if _, err := TimestampRequest(full, &TimestampOptions{Renew: renew}); err == nil {
			t.Errorf("fifth tst requested (renew %v)", renew)
		}
	}
}

// Attaching rewrites an embedded block, including a JPEG block split across APP15 segments, and keeps C.
func TestTimestampEmbedded(t *testing.T) {
	v87, key87 := vectorKey(t, "mldsa87-detached")
	v65, key65 := vectorKey(t, "mldsa65-detached-source")
	tsa, root := newTestTSA(t, testtsa.RSA, "RSA")
	net := map[string]string{v87.DNSOwner: v87.DNSTXT, v65.DNSOwner: v65.DNSTXT}

	png, name := embeddedInput(t, "png")
	signed, err := SignEmbedded(png, v87.Domain, v87.Selector, key87, &SignOptions{Filename: name, Time: Int64(v87.Time)})
	if err != nil {
		t.Fatal(err)
	}
	if signed, err = SignEmbedded(signed, v65.Domain, v65.Selector, key65, &SignOptions{Filename: name, Time: Int64(v65.Time)}); err != nil {
		t.Fatal(err)
	}
	out := stampAt(t, tsa, root, signed, tsDirect, &TimestampOptions{Record: LastRecord, Filename: name})
	if c, err := StripEmbedded(out, name); err != nil || !bytes.Equal(c, png) {
		t.Fatalf("C changed: %v", err)
	}
	report, err := Verify(out, secureNet(t, net).options(VerifyOptions{Filename: name, TSARoots: root}))
	checkReport(t, report, err, []string{StatusVerifiedDNSSEC, StatusVerifiedDNSSEC}, "")
	if ev := report.Records[1].TimeEvidence; report.Binding != "png" || report.Records[0].TimeEvidence.Status != "absent" ||
		ev.Status != "trusted" || ev.TrustedTime == nil || *ev.TrustedTime != tsDirect {
		t.Fatalf("%s", jsonText(report))
	}

	c := embeddedCase(t, "jpeg-multisegment")
	jpeg := mustB64(t, c.SignedBase64)
	before := jpegBlocks(t, jpeg)
	out = stampAt(t, tsa, root, jpeg, tsDirect, &TimestampOptions{Record: LastRecord, Filename: c.Filename})
	after := jpegBlocks(t, out)
	if len(before) != 2 || len(after) != 2 || after[0] != 65535 || after[1] <= before[1] {
		t.Fatalf("APP15 segment lengths %v, then %v", before, after)
	}
	if got, err := StripEmbedded(out, c.Filename); err != nil || !bytes.Equal(got, mustB64(t, c.UnsignedBase64)) {
		t.Fatalf("C changed: %v", err)
	}
	report, err = Verify(out, secureNet(t, net).options(VerifyOptions{Filename: c.Filename, TSARoots: root}))
	checkReport(t, report, err, slices.Repeat([]string{StatusVerifiedDNSSEC}, 7), "")
	if report.Records[6].TimeEvidence.Status != "trusted" || report.Records[5].TimeEvidence.Status != "absent" {
		t.Fatalf("%s", jsonText(report.Records))
	}
}

// Every failure returns no output and leaves the input unchanged.
func TestTimestampAttachErrors(t *testing.T) {
	v87 := vectorByID(t, "mldsa87-detached")
	v65 := vectorByID(t, "mldsa65-detached-source")
	sidecar := []byte(v87.Record + "\n" + v65.Record + "\n")
	tsa, root := newTestTSA(t, testtsa.RSA, "RSA")
	_, otherRoot := newTestTSA(t, testtsa.RSA, "Other")
	roots := rootsOf(t, root)
	at := time.Unix(tsDirect, 0)
	respond := func(query []byte, at time.Time) []byte {
		t.Helper()
		reply, err := tsa.Respond(query, at)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	query, _ := TimestampRequest(sidecar, nil)
	second, _ := TimestampRequest(sidecar, nil)
	noNonce, err := tsa.Token(mustB64(t, v87.SignatureBase64), testtsa.TokenOptions{Time: at})
	if err != nil {
		t.Fatal(err)
	}
	otherImprint, err := tsa.Token(mustB64(t, v65.SignatureBase64),
		testtsa.TokenOptions{Time: at, Nonce: parseTSQ(t, query).Nonce, TSAName: true})
	if err != nil {
		t.Fatal(err)
	}
	attach := func(name string, target, response []byte, roots []*x509.Certificate, opts *TimestampOptions, kind error) {
		t.Helper()
		before := bytes.Clone(target)
		out, err := TimestampAttach(target, query, response, roots, opts)
		if err == nil || out != nil || (kind != nil && !errors.Is(err, kind)) {
			t.Errorf("%s: %v (%d octets)", name, err, len(out))
		}
		if !bytes.Equal(target, before) {
			t.Errorf("%s: input modified", name)
		}
	}
	attach("rejected", sidecar, testtsa.Response(2, nil), roots, nil, ErrEvidence)
	attach("granted without a token", sidecar, testtsa.Response(0, nil), roots, nil, ErrEvidence)
	attach("not a TimeStampResp", sidecar, []byte("garbage"), roots, nil, ErrEvidence)
	attach("another request's response", sidecar, respond(second, at), roots, nil, ErrEvidence)
	attach("token over another signature", sidecar, testtsa.Response(0, otherImprint), roots, nil, ErrEvidence)
	attach("token without the nonce", sidecar, testtsa.Response(0, noNonce), roots, nil, ErrEvidence)
	attach("genTime after the TSA certificate expired", sidecar, respond(query, tsaStart.AddDate(6, 0, 0)), roots, nil, ErrEvidence)
	attach("genTime before the TSA certificate", sidecar, respond(query, tsaStart.AddDate(-1, 0, 0)), roots, nil, ErrEvidence)
	attach("untrusted root", sidecar, respond(query, at), rootsOf(t, otherRoot), nil, ErrEvidence)
	attach("no roots", sidecar, respond(query, at), nil, nil, nil)
	attach("other record selected", sidecar, respond(query, at), roots, &TimestampOptions{Record: "2"}, ErrEvidence)
	if _, err := TimestampAttach(sidecar, query, respond(query, at), roots, nil); err != nil {
		t.Fatalf("control: %v", err)
	}

	// The new line would exceed 131,072 octets.
	fill := (MaxRecordLine - len(v87.Record) - len("; tst=") - 8) / 4 * 4
	long := []byte(v87.Record + "; tst=" + strings.Repeat("A", fill) + "\n")
	longQuery, err := TimestampRequest(long, nil)
	if err != nil {
		t.Fatal(err)
	}
	query = longQuery
	attach("line limit", long, respond(longQuery, at), roots, nil, ErrFormat)

	// The sidecar would exceed 1,048,576 octets: nine lines that leave less room than one token.
	fill = (MaxSDPPData/9 - 1 - 7 - len(v87.Record) - len("; tst=")) / 4 * 4
	line := v87.Record + "; tst=" + strings.Repeat("A", fill) + "\n"
	large := []byte(strings.Repeat(line, 9))
	if _, err := ParseSidecar(large); err != nil || len(large) < MaxSDPPData-1000 {
		t.Fatalf("%d octets: %v", len(large), err)
	}
	if query, err = TimestampRequest(large, nil); err != nil {
		t.Fatal(err)
	}
	attach("SDPP data limit", large, respond(query, at), roots, nil, ErrFormat)
}

// An Office ZIP comment holds at most 65,535 octets: with six mldsa87 records an RSA token still fits,
// an ML-DSA-87 token does not, and the file is left unchanged.
func TestTimestampOfficeCapacity(t *testing.T) {
	v, key := vectorKey(t, "mldsa87-detached")
	c := embeddedCase(t, "docx")
	docx := mustB64(t, c.SignedBase64)
	for i := 1; i < 6; i++ {
		var err error
		if docx, err = SignEmbedded(docx, v.Domain, v.Selector, key, &SignOptions{Time: Int64(v.Time + int64(i))}); err != nil {
			t.Fatal(err)
		}
	}
	opts := &TimestampOptions{Record: LastRecord, Filename: c.Filename}
	rsaTSA, rsaRoot := newTestTSA(t, testtsa.RSA, "RSA")
	stampAt(t, rsaTSA, rsaRoot, docx, tsDirect, opts)

	pqTSA, pqRoot := newTestTSA(t, testtsa.MLDSA87, "ML-DSA-87")
	query, err := TimestampRequest(docx, opts)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := pqTSA.Respond(query, time.Unix(tsDirect, 0))
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(docx)
	out, err := TimestampAttach(docx, query, reply, rootsOf(t, pqRoot), opts)
	if !errors.Is(err, ErrFormat) || out != nil || !bytes.Equal(docx, before) {
		t.Fatalf("ML-DSA-87 token: %v (%d octets)", err, len(out))
	}
	if !strings.Contains(err.Error(), "65535") {
		t.Fatalf("error %q does not name the capacity", err)
	}
}

func TestFetchTimestamp(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	sidecar := []byte(v.Record + "\n")
	tsa, root := newTestTSA(t, testtsa.RSA, "RSA")
	query, err := TimestampRequest(sidecar, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := tsa.Respond(query, time.Unix(tsDirect, 0))
	if err != nil {
		t.Fatal(err)
	}
	var method, contentType string
	var received []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tsa":
			method, contentType = r.Method, r.Header.Get("Content-Type")
			received, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/timestamp-reply")
			w.Write(reply)
		case "/limit":
			w.Write(make([]byte, MaxRecordLine))
		case "/oversized":
			w.Write(make([]byte, MaxRecordLine+1))
		case "/redirect":
			http.Redirect(w, r, "/tsa", http.StatusFound)
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	got, err := FetchTimestamp(srv.URL+"/tsa", query)
	if err != nil || !bytes.Equal(got, reply) || method != http.MethodPost || contentType != "application/timestamp-query" ||
		!bytes.Equal(received, query) {
		t.Fatalf("%v: %s %q, %d octets received", err, method, contentType, len(received))
	}
	if _, err := TimestampAttach(sidecar, query, got, rootsOf(t, root), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := FetchTimestamp(srv.URL+"/limit", query); err != nil || len(got) != MaxRecordLine {
		t.Errorf("131,072-octet response: %v", err)
	}
	for _, path := range []string{"/oversized", "/redirect", "/unavailable"} {
		if _, err := FetchTimestamp(srv.URL+path, query); !errors.Is(err, ErrEvidence) {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, url := range []string{"ftp://timestamp.example/", "timestamp.digicert.com", ""} {
		if _, err := FetchTimestamp(url, query); err == nil {
			t.Errorf("%q accepted", url)
		}
	}
}

func TestLoadTSARoots(t *testing.T) {
	for _, bad := range [][]byte{
		nil,
		[]byte("garbage"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	} {
		if _, err := LoadTSARoots(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if bad != nil {
			v := vectorByID(t, "mldsa87-detached")
			opts := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT}).options(VerifyOptions{Sidecar: []byte(v.Record + "\n"), TSARoots: bad})
			if _, err := Verify(mustHex(t, v.ContentHex), opts); err == nil {
				t.Errorf("Verify accepted TSA roots %q", bad)
			}
		}
	}
	// The built-in bundle holds the roots of the default TSAs (DigiCert, then Sectigo).
	roots, err := LoadTSARoots([]byte(PublicTSARootsPEM))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range roots {
		names = append(names, r.Subject.CommonName)
	}
	for _, want := range []string{"DigiCert Trusted Root G4", "USERTrust RSA Certification Authority"} {
		if !slices.Contains(names, want) {
			t.Errorf("PublicTSARootsPEM lacks %s: %q", want, names)
		}
	}
	if !slices.Equal(DefaultTSAURLs, []string{"http://timestamp.digicert.com", "https://timestamp.sectigo.com"}) {
		t.Errorf("DefaultTSAURLs %q", DefaultTSAURLs)
	}
}

func TestSubsecondRenewalMonotonicity(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	sig := mustB64(t, v.SignatureBase64)
	tsa, rootPEM := newTestTSA(t, testtsa.RSA, "Subsec")

	tok1, err := tsa.Token(sig, testtsa.TokenOptions{Time: time.Unix(tsDirect, 500_000_000).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	earlierRenewal, err := tsa.Token(tok1, testtsa.TokenOptions{Time: time.Unix(tsDirect, 200_000_000).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	laterRenewal, err := tsa.Token(tok1, testtsa.TokenOptions{Time: time.Unix(tsDirect, 700_000_000).UTC()})
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.StdEncoding.EncodeToString
	net := secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT})
	content := mustHex(t, v.ContentHex)

	// Earlier sub-second renewal (t.200Z after t.500Z) must be ignored with the standard warning.
	sidecarEarlier := []byte(v.Record + "; tst=" + b64(tok1) + "; tst=" + b64(earlierRenewal) + "\n")
	report, err := Verify(content, net.options(VerifyOptions{Sidecar: sidecarEarlier, TSARoots: rootPEM}))
	if err != nil {
		t.Fatal(err)
	}
	ev := report.Records[0].TimeEvidence
	if ev.Status != "trusted" || ev.TrustedTime == nil || *ev.TrustedTime != tsDirect || ev.RenewedTime != nil {
		t.Fatalf("earlier subsecond renewal should be ignored: %+v", ev)
	}
	wantWarn := []string{"Timestamp 2 renews timestamp 1 but has an earlier time; ignored"}
	if !slices.Equal(ev.Warnings, wantWarn) {
		t.Fatalf("warnings = %q, want %q", ev.Warnings, wantWarn)
	}

	// Later sub-second renewal (t.700Z after t.500Z) must be accepted cleanly.
	sidecarLater := []byte(v.Record + "; tst=" + b64(tok1) + "; tst=" + b64(laterRenewal) + "\n")
	report, err = Verify(content, net.options(VerifyOptions{Sidecar: sidecarLater, TSARoots: rootPEM}))
	if err != nil {
		t.Fatal(err)
	}
	ev = report.Records[0].TimeEvidence
	if ev.Status != "trusted" || ev.RenewedTime == nil || *ev.RenewedTime != tsDirect || len(ev.Warnings) != 0 {
		t.Fatalf("later subsecond renewal should pass: %+v", ev)
	}
}

func TestRSAPSSParametersAndDERMinimality(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &priv.PublicKey}
	signed := []byte("signed-attributes-bytes")
	digest256 := sha256.Sum256(signed)

	sigSalt32, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest256[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	sigSalt20, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest256[:], &rsa.PSSOptions{SaltLength: 20, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}

	derOID := func(o asn1.ObjectIdentifier) []byte {
		b, err := asn1.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	derInt := func(n int) []byte {
		b, err := asn1.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	derTag := func(tag byte, body ...[]byte) []byte {
		var inner []byte
		for _, p := range body {
			inner = append(inner, p...)
		}
		return derWrap(tag, inner)
	}
	oidPSS := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1Val := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA256Val := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA1Val := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	sha256Alg := derTag(0x30, derOID(oidSHA256Val))
	sha1Alg := derTag(0x30, derOID(oidSHA1Val))
	mgf1SHA256 := derTag(0x30, derOID(oidMGF1Val), sha256Alg)
	mgf1SHA1 := derTag(0x30, derOID(oidMGF1Val), sha1Alg)
	badMGF := derTag(0x30, derOID(oidSHA256Val), sha256Alg)

	checkPSS := func(name string, sigAlgDER, sig []byte, wantOK bool) {
		t.Helper()
		algTLV, err := readOne(sigAlgDER)
		if err != nil {
			t.Fatalf("%s: readOne: %v", name, err)
		}
		err = verifyCMSSignature(cert, &signerInfo{digest: crypto.SHA256, sigAlg: algTLV, signature: sig}, signed)
		if wantOK && err != nil {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
		if !wantOK && err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}

	// Valid PSS with explicit saltLength=32 and trailerField=1.
	valid32 := derTag(0x30, derOID(oidPSS), derTag(0x30,
		derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA256), derTag(0xA2, derInt(32)), derTag(0xA3, derInt(1))))
	checkPSS("valid salt=32", valid32, sigSalt32, true)

	// Valid PSS with default saltLength=20 (omitted [2]).
	validDefault20 := derTag(0x30, derOID(oidPSS), derTag(0x30,
		derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA256)))
	checkPSS("valid default salt=20", validDefault20, sigSalt20, true)

	// Invalid maskGenAlgorithm cases (omitted defaults to MGF1-SHA1, explicit MGF1-SHA1, non-MGF1 OID).
	checkPSS("omitted maskGenAlgorithm (defaults to MGF1-SHA1)",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA2, derInt(32)))), sigSalt32, false)
	checkPSS("mismatched maskGenAlgorithm MGF1-SHA1",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA1), derTag(0xA2, derInt(32)))), sigSalt32, false)
	checkPSS("non-MGF1 maskGenAlgorithm OID",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA1, badMGF), derTag(0xA2, derInt(32)))), sigSalt32, false)

	// Invalid trailerField != 1.
	checkPSS("trailerField=2",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA256), derTag(0xA2, derInt(32)), derTag(0xA3, derInt(2)))), sigSalt32, false)

	// saltLength=0 must be rejected (must never trigger Go's rsa.PSSSaltLengthAuto == 0).
	checkPSS("saltLength=0",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA256), derTag(0xA2, derInt(0)))), sigSalt32, false)
	checkPSS("saltLength=-1",
		derTag(0x30, derOID(oidPSS), derTag(0x30, derTag(0xA0, sha256Alg), derTag(0xA1, mgf1SHA256), derTag(0xA2, derInt(-1)))), sigSalt32, false)

	// Non-minimal DER encodings rejected by readTLV.
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"long-form length < 128", []byte{0x04, 0x81, 0x03, 1, 2, 3}},
		{"leading zero in multi-byte length", append([]byte{0x04, 0x82, 0x00, 0x80}, make([]byte, 128)...)},
		{"indefinite length", []byte{0x30, 0x80, 0x00, 0x00}},
		{"non-minimal high tag < 31", []byte{0x1f, 0x10, 0x00}},
		{"leading zero in high tag", []byte{0x1f, 0x80, 0x20, 0x00}},
	} {
		if _, _, err := readTLV(c.raw); err == nil {
			t.Errorf("readTLV accepted %s (%x)", c.name, c.raw)
		}
	}
}

func derWrap(tag byte, body []byte) []byte {
	n := len(body)
	var hdr []byte
	switch {
	case n < 128:
		hdr = []byte{tag, byte(n)}
	case n < 256:
		hdr = []byte{tag, 0x81, byte(n)}
	default:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	}
	return append(hdr, body...)
}
