package main

// An offline RFC 3161 time-stamping authority for the tests, adapted from
// libraries/go/internal/testtsa (an internal package this module cannot import): a self-signed
// root and a TSA certificate with a critical timeStamping extended key usage, RSA-2048 (like the
// default authorities) or ML-DSA-87 (like the post-quantum one of --tsa pq).
// TEST ONLY: never use these authorities to timestamp real content.

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

var (
	mockOIDSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	mockOIDTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	mockOIDContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	mockOIDMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	mockOIDSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	mockOIDSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	mockOIDSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	mockOIDRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	mockOIDMLDSA87       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	mockOIDExtKeyUsage   = asn1.ObjectIdentifier{2, 5, 29, 37}
	mockOIDTimeStamping  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	mockPolicy           = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 3161, 1}
)

type mockTSA struct {
	root, leaf *x509.Certificate
	alg        string
	key        crypto.Signer
	mu         sync.Mutex
	serial     int64
}

func mockKey(alg string) (crypto.Signer, error) {
	if alg == "mldsa87" {
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return rsa.GenerateKey(rand.Reader, 2048)
}

func mockCert(template, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// newMockTSA creates an authority with fresh keys: alg is "rsa" or "mldsa87".
func newMockTSA(alg string) (*mockTSA, error) {
	rootKey, err := mockKey(alg)
	if err != nil {
		return nil, err
	}
	leafKey, err := mockKey(alg)
	if err != nil {
		return nil, err
	}
	name := "SDPP Test TSA"
	if alg == "mldsa87" {
		name = "SDPP Test PQ TSA"
	}
	notBefore := time.Now().Add(-24 * time.Hour)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " Root", Organization: []string{"SDPP TEST ONLY"}},
		NotBefore: notBefore, NotAfter: notBefore.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, err := mockCert(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{mockOIDTimeStamping})
	if err != nil {
		return nil, err
	}
	leaf, err := mockCert(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name, Organization: []string{"SDPP TEST ONLY"}},
		NotBefore: notBefore, NotAfter: notBefore.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature,
		// crypto/x509 marks a generated EKU extension non-critical; RFC 3161 requires it critical.
		ExtraExtensions: []pkix.Extension{{Id: mockOIDExtKeyUsage, Critical: true, Value: eku}},
	}, root, leafKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	return &mockTSA{root: root, leaf: leaf, alg: alg, key: leafKey}, nil
}

func (m *mockTSA) rootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.root.Raw})
}

func (m *mockTSA) token(hashAlg, hashed []byte, at time.Time, nonce *big.Int, policy asn1.ObjectIdentifier) ([]byte, error) {
	if policy == nil {
		policy = mockPolicy
	}
	m.mu.Lock()
	m.serial++
	serial := m.serial
	m.mu.Unlock()
	fields := [][]byte{
		derInt(big.NewInt(1)),
		derOID(policy),
		derSeq(hashAlg, derOctets(hashed)),
		derInt(big.NewInt(serial)),
		derTLV(0x18, []byte(at.UTC().Format("20060102150405Z"))),
		derSeq(derInt(big.NewInt(1))),
	}
	if nonce != nil {
		fields = append(fields, derInt(nonce))
	}
	fields = append(fields, derTLV(0xA0, derTLV(0xA4, m.leaf.RawSubject)))
	info := derSeq(fields...)
	signerInfo, digestAlg, err := m.signerInfo(info)
	if err != nil {
		return nil, err
	}
	signedData := derSeq(
		derInt(big.NewInt(3)),
		derSetOf(digestAlg),
		derSeq(derOID(mockOIDTSTInfo), derTLV(0xA0, derOctets(info))),
		derSortedSet(0xA0, m.leaf.Raw, m.root.Raw),
		derSetOf(signerInfo),
	)
	return derSeq(derOID(mockOIDSignedData), derTLV(0xA0, signedData)), nil
}

func (m *mockTSA) signerInfo(eContent []byte) (signerInfo, digestAlg []byte, err error) {
	var sigAlg, essCertID, digest []byte
	if m.alg == "mldsa87" {
		d, certHash := sha512.Sum512(eContent), sha512.Sum512(m.leaf.Raw)
		digest, digestAlg, sigAlg = d[:], derSeq(derOID(mockOIDSHA512)), derSeq(derOID(mockOIDMLDSA87))
		essCertID = derSeq(derSeq(derOID(mockOIDSHA512)), derOctets(certHash[:]))
	} else {
		d, certHash := sha256.Sum256(eContent), sha256.Sum256(m.leaf.Raw)
		digest, digestAlg, sigAlg = d[:], derSeq(derOID(mockOIDSHA256), derNull), derSeq(derOID(mockOIDRSAEncryption), derNull)
		issuerSerial := derSeq(derSeq(derTLV(0xA4, m.leaf.RawIssuer)), derInt(m.leaf.SerialNumber))
		essCertID = derSeq(derOctets(certHash[:]), issuerSerial)
	}
	attrs := derSetOf(
		derAttr(mockOIDContentType, derOID(mockOIDTSTInfo)),
		derAttr(mockOIDMessageDigest, derOctets(digest)),
		derAttr(mockOIDSigningCertV2, derSeq(derSeq(essCertID))),
	)
	var sig []byte
	switch k := m.key.(type) {
	case *rsa.PrivateKey:
		h := sha256.Sum256(attrs)
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
	case *mldsa.PrivateKey:
		sig, err = k.Sign(rand.Reader, attrs, nil)
	default:
		err = errors.New("mock TSA: unsupported key")
	}
	if err != nil {
		return nil, nil, err
	}
	signerInfo = derSeq(
		derInt(big.NewInt(1)),
		derSeq(m.leaf.RawIssuer, derInt(m.leaf.SerialNumber)),
		digestAlg,
		append([]byte{0xA0}, attrs[1:]...),
		sigAlg,
		derOctets(sig),
	)
	return signerInfo, digestAlg, nil
}

type mockTimeStampReq struct {
	Version        int
	MessageImprint struct {
		HashAlgorithm asn1.RawValue
		HashedMessage []byte
	}
	ReqPolicy  asn1.ObjectIdentifier `asn1:"optional"`
	Nonce      *big.Int              `asn1:"optional"`
	CertReq    bool                  `asn1:"optional"`
	Extensions asn1.RawValue         `asn1:"optional,tag:0"`
}

// respond answers a DER TimeStampReq with a granted TimeStampResp whose token has genTime at.
func (m *mockTSA) respond(request []byte, at time.Time) ([]byte, error) {
	var req mockTimeStampReq
	rest, err := asn1.Unmarshal(request, &req)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 || req.Version != 1 {
		return nil, errors.New("mock TSA: malformed TimeStampReq")
	}
	token, err := m.token(req.MessageImprint.HashAlgorithm.FullBytes, req.MessageImprint.HashedMessage, at, req.Nonce, req.ReqPolicy)
	if err != nil {
		return nil, err
	}
	return derSeq(derSeq(derInt(big.NewInt(0))), token), nil
}

var (
	mockTSAsMu sync.Mutex
	mockTSAs   = map[string]*mockTSA{}
)

// testTSA returns the shared mock authority for alg ("rsa" or "mldsa87"), created on first use.
func testTSA(t *testing.T, alg string) *mockTSA {
	t.Helper()
	mockTSAsMu.Lock()
	defer mockTSAsMu.Unlock()
	if m := mockTSAs[alg]; m != nil {
		return m
	}
	m, err := newMockTSA(alg)
	if err != nil {
		t.Fatal(err)
	}
	mockTSAs[alg] = m
	return m
}

// tsaStep is one scripted failure of a fake authority: an HTTP status and an optional Retry-After.
type tsaStep struct {
	status     int
	retryAfter string
}

type fakeAuthority struct {
	srv   *httptest.Server
	tsa   *mockTSA
	steps []tsaStep
}

// fakeTSANet routes timestamp requests for chosen URLs to local mock authorities, with a fake
// clock that only sleeping advances. A URL without an authority cannot be reached.
type fakeTSANet struct {
	t           *testing.T
	mu          sync.Mutex
	now         time.Time
	authorities map[string]*fakeAuthority
	calls       []string
	sleeps      []time.Duration
}

// newFakeTSANet installs the fake network until the test ends and trusts the RSA mock root in
// place of the built-in public roots.
func newFakeTSANet(t *testing.T) *fakeTSANet {
	t.Helper()
	n := &fakeTSANet{t: t, now: time.Now().UTC().Truncate(time.Second), authorities: map[string]*fakeAuthority{}}
	oldSend, oldSleep, oldClock, oldRoots := tsaSend, tsaSleep, tsaClock, builtinTSARoots
	t.Cleanup(func() { tsaSend, tsaSleep, tsaClock, builtinTSARoots = oldSend, oldSleep, oldClock, oldRoots })
	builtinTSARoots = string(testTSA(t, "rsa").rootPEM())
	tsaSend = func(rawURL string, request []byte) ([]byte, error) {
		n.mu.Lock()
		n.calls = append(n.calls, rawURL)
		a := n.authorities[rawURL]
		n.mu.Unlock()
		if a == nil {
			return nil, &tsaError{msg: "cannot connect: no such host", retry: true, unreachable: true}
		}
		return tsaPost(a.srv.URL, request)
	}
	tsaSleep = func(d time.Duration) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.sleeps = append(n.sleeps, d)
		n.now = n.now.Add(d)
	}
	tsaClock = func() time.Time {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.now
	}
	return n
}

// serve answers requests to rawURL with tsa, after failing once per step.
func (n *fakeTSANet) serve(rawURL string, tsa *mockTSA, steps ...tsaStep) {
	a := &fakeAuthority{tsa: tsa, steps: steps}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		var step *tsaStep
		if len(a.steps) > 0 {
			step = &a.steps[0]
			a.steps = a.steps[1:]
		}
		at := n.now
		n.mu.Unlock()
		if step != nil {
			if step.retryAfter != "" {
				w.Header().Set("Retry-After", step.retryAfter)
			}
			w.WriteHeader(step.status)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/timestamp-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		response, err := a.tsa.respond(body, at)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(response)
	}))
	n.t.Cleanup(a.srv.Close)
	n.mu.Lock()
	n.authorities[rawURL] = a
	n.mu.Unlock()
}

func (n *fakeTSANet) callLog() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.calls)
}

func (n *fakeTSANet) sleepLog() []time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.sleeps)
}

func (n *fakeTSANet) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls, n.sleeps = nil, nil
}

// advance moves the fake clock forward without recording a sleep.
func (n *fakeTSANet) advance(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.now = n.now.Add(d)
}

// --- DER ---

func derTLV(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func derSeq(parts ...[]byte) []byte { return derTLV(0x30, parts...) }

func derSortedSet(tag byte, parts ...[]byte) []byte {
	sorted := slices.Clone(parts)
	slices.SortFunc(sorted, bytes.Compare)
	return derTLV(tag, sorted...)
}

func derSetOf(parts ...[]byte) []byte { return derSortedSet(0x31, parts...) }

func derOctets(b []byte) []byte { return derTLV(0x04, b) }

var derNull = []byte{0x05, 0x00}

func derAttr(typ asn1.ObjectIdentifier, value []byte) []byte {
	return derSeq(derOID(typ), derSetOf(value))
}

func derMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func derOID(o asn1.ObjectIdentifier) []byte { return derMarshal(o) }

func derInt(n *big.Int) []byte { return derMarshal(n) }
