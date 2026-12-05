// Package testtsa is an in-memory RFC 3161 time-stamping authority for the SDPP tests and the fixture
// generator: a self-signed root and a TSA certificate with a critical, exclusive timeStamping extended key
// usage. It builds the CMS by hand and does not use the sdpp package. Its private keys exist only in memory
// and are never exported.
//
// TEST ONLY: never use these authorities to timestamp real content.
package testtsa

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
	"fmt"
	"math/big"
	"slices"
	"time"
)

// Key algorithms of a TSA.
const (
	// RSA is RSA-2048: SignerInfo digest SHA-256 (NULL parameters), signature algorithm rsaEncryption
	// (PKCS #1 v1.5 over DER(signedAttrs)), ESSCertIDv2 with the default SHA-256 hash and issuerSerial.
	RSA = "rsa"
	// MLDSA65 and MLDSA87 sign per RFC 9882: SignerInfo digest SHA-512 and signature algorithm
	// id-ml-dsa-65 or id-ml-dsa-87, both with absent parameters; pure ML-DSA with an empty context over
	// DER(signedAttrs); ESSCertIDv2 with an explicit SHA-512 hash and no issuerSerial.
	MLDSA65 = "mldsa65"
	MLDSA87 = "mldsa87"
)

// Policy is the default TSA policy, under the documentation enterprise number of RFC 5612.
var Policy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 3161, 1}

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidMLDSA65       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidExtKeyUsage   = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidTimeStamping  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
)

// Config describes a TSA.
type Config struct {
	Algorithm    string    // RSA, MLDSA65 or MLDSA87 (both certificates)
	RootName     pkix.Name // subject of the self-signed root
	LeafName     pkix.Name // subject of the TSA certificate
	NotBefore    time.Time // start of both validity periods
	RootNotAfter time.Time
	LeafNotAfter time.Time
}

// TSA is an in-memory time-stamping authority.
type TSA struct {
	Root, Leaf *x509.Certificate
	alg        string
	key        crypto.Signer
	serial     int64
}

func newKey(alg string) (crypto.Signer, error) {
	switch alg {
	case RSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("testtsa: unknown algorithm %q", alg)
}

func create(template, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// New creates a TSA with fresh keys.
func New(c Config) (*TSA, error) {
	rootKey, err := newKey(c.Algorithm)
	if err != nil {
		return nil, err
	}
	leafKey, err := newKey(c.Algorithm)
	if err != nil {
		return nil, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: c.RootName, NotBefore: c.NotBefore, NotAfter: c.RootNotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, err := create(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{oidTimeStamping})
	if err != nil {
		return nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: c.LeafName, NotBefore: c.NotBefore, NotAfter: c.LeafNotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature,
		// crypto/x509 marks a generated EKU extension non-critical; RFC 3161 requires it critical.
		ExtraExtensions: []pkix.Extension{{Id: oidExtKeyUsage, Critical: true, Value: eku}},
	}
	leaf, err := create(leafTemplate, root, leafKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	return &TSA{Root: root, Leaf: leaf, alg: c.Algorithm, key: leafKey}, nil
}

// RootPEM returns the root certificate as PEM.
func (t *TSA) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: t.Root.Raw})
}

// TokenOptions describes one token.
type TokenOptions struct {
	Time    time.Time             // genTime, in whole seconds
	Nonce   *big.Int              // nil: no nonce
	Policy  asn1.ObjectIdentifier // nil: Policy
	TSAName bool                  // include tsa: the directoryName of the TSA certificate subject
}

// Token returns a DER timestamp token (a CMS ContentInfo) whose messageImprint is SHA-512(target), with
// NULL hash parameters as in the requests of the sdpp package.
func (t *TSA) Token(target []byte, o TokenOptions) ([]byte, error) {
	h := sha512.Sum512(target)
	return t.token(seq(oid(oidSHA512), null), h[:], o)
}

func (t *TSA) token(hashAlg, hashed []byte, o TokenOptions) ([]byte, error) {
	policy := o.Policy
	if policy == nil {
		policy = Policy
	}
	t.serial++
	fields := [][]byte{
		integer(big.NewInt(1)),
		oid(policy),
		seq(hashAlg, octets(hashed)),
		integer(big.NewInt(t.serial)),
		tlv(0x18, []byte(o.Time.UTC().Format("20060102150405.999999999Z"))),
		seq(integer(big.NewInt(1))), // accuracy: one second
	}
	if o.Nonce != nil {
		fields = append(fields, integer(o.Nonce))
	}
	if o.TSAName {
		fields = append(fields, tlv(0xA0, tlv(0xA4, t.Leaf.RawSubject)))
	}
	info := seq(fields...)
	signerInfo, digestAlg, err := t.signerInfo(info)
	if err != nil {
		return nil, err
	}
	signedData := seq(
		integer(big.NewInt(3)),
		setOf(digestAlg),
		seq(oid(oidTSTInfo), tlv(0xA0, octets(info))),
		sortedSet(0xA0, t.Leaf.Raw, t.Root.Raw), // certificates [0] IMPLICIT
		setOf(signerInfo),
	)
	return seq(oid(oidSignedData), tlv(0xA0, signedData)), nil
}

func (t *TSA) signerInfo(eContent []byte) (signerInfo, digestAlg []byte, err error) {
	var sigAlg, essCertID, digest []byte
	switch t.alg {
	case RSA:
		d, certHash := sha256.Sum256(eContent), sha256.Sum256(t.Leaf.Raw)
		digest, digestAlg, sigAlg = d[:], seq(oid(oidSHA256), null), seq(oid(oidRSAEncryption), null)
		issuerSerial := seq(seq(tlv(0xA4, t.Leaf.RawIssuer)), integer(t.Leaf.SerialNumber))
		essCertID = seq(octets(certHash[:]), issuerSerial)
	case MLDSA65, MLDSA87:
		d, certHash := sha512.Sum512(eContent), sha512.Sum512(t.Leaf.Raw)
		digest, digestAlg = d[:], seq(oid(oidSHA512))
		sigAlg = seq(oid(oidMLDSA87))
		if t.alg == MLDSA65 {
			sigAlg = seq(oid(oidMLDSA65))
		}
		essCertID = seq(seq(oid(oidSHA512)), octets(certHash[:]))
	}
	attrs := setOf(
		attribute(oidContentType, oid(oidTSTInfo)),
		attribute(oidMessageDigest, octets(digest)),
		attribute(oidSigningCertV2, seq(seq(essCertID))),
	)
	var sig []byte
	switch k := t.key.(type) {
	case *rsa.PrivateKey:
		h := sha256.Sum256(attrs)
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
	case *mldsa.PrivateKey:
		sig, err = k.Sign(rand.Reader, attrs, nil)
	default:
		err = errors.New("testtsa: unsupported key")
	}
	if err != nil {
		return nil, nil, err
	}
	signerInfo = seq(
		integer(big.NewInt(1)),
		seq(t.Leaf.RawIssuer, integer(t.Leaf.SerialNumber)),
		digestAlg,
		append([]byte{0xA0}, attrs[1:]...), // signedAttrs [0] IMPLICIT
		sigAlg,
		octets(sig),
	)
	return signerInfo, digestAlg, nil
}

type timeStampReq struct {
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

// Respond answers a DER TimeStampReq with a granted TimeStampResp whose token has genTime at, echoes the
// request's hash algorithm, imprint, policy and nonce, and names the TSA.
func (t *TSA) Respond(request []byte, at time.Time) ([]byte, error) {
	var req timeStampReq
	rest, err := asn1.Unmarshal(request, &req)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 || req.Version != 1 {
		return nil, errors.New("testtsa: malformed TimeStampReq")
	}
	token, err := t.token(req.MessageImprint.HashAlgorithm.FullBytes, req.MessageImprint.HashedMessage,
		TokenOptions{Time: at, Nonce: req.Nonce, Policy: req.ReqPolicy, TSAName: true})
	if err != nil {
		return nil, err
	}
	return Response(0, token), nil
}

// Response returns a DER TimeStampResp with the given PKIStatus (0 granted, 2 rejection, ...) and, when
// token is not nil, the token.
func Response(status int, token []byte) []byte {
	parts := [][]byte{seq(integer(big.NewInt(int64(status))))}
	if token != nil {
		parts = append(parts, token)
	}
	return seq(parts...)
}

// --- DER ---

func tlv(tag byte, parts ...[]byte) []byte {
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

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

// sortedSet returns a DER SET OF (or an IMPLICIT-tagged one): the encodings in ascending order.
func sortedSet(tag byte, parts ...[]byte) []byte {
	sorted := slices.Clone(parts)
	slices.SortFunc(sorted, bytes.Compare)
	return tlv(tag, sorted...)
}

func setOf(parts ...[]byte) []byte { return sortedSet(0x31, parts...) }

func octets(b []byte) []byte { return tlv(0x04, b) }

var null = []byte{0x05, 0x00}

func attribute(typ asn1.ObjectIdentifier, value []byte) []byte { return seq(oid(typ), setOf(value)) }

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func oid(o asn1.ObjectIdentifier) []byte { return mustMarshal(o) }

func integer(n *big.Int) []byte { return mustMarshal(n) }
