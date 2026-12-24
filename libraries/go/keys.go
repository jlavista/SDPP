package sdpp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// PBKDF2Iterations is the iteration count used by ExportPrivateKey.
const PBKDF2Iterations = 600000

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Scheme pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// PrivateKey is an SDPP signing key: an algorithm name plus a 32-byte ML-DSA seed (FIPS 204 ξ).
// Create one with GenerateKey, NewPrivateKey, LoadKeyFile or LoadPrivateKey.
type PrivateKey struct {
	alg *algorithm
	sk  *mldsa.PrivateKey
}

// Algorithm returns the key's algorithm name, AlgorithmMLDSA65 or AlgorithmMLDSA87.
func (k *PrivateKey) Algorithm() string { return k.alg.name }

// Seed returns a copy of the 32-byte ML-DSA seed.
func (k *PrivateKey) Seed() []byte { return append([]byte(nil), k.sk.Bytes()...) }

// PublicKey returns the raw ML-DSA public key (1952 or 2592 octets).
func (k *PrivateKey) PublicKey() []byte { return k.sk.PublicKey().Bytes() }

func (k *PrivateKey) valid() bool { return k != nil && k.alg != nil && k.sk != nil }

func keyErr(msg string) error { return newErr("sdpp: "+msg, ErrFormat) }

func checkAlgorithm(name string) (*algorithm, error) {
	if name == "" {
		name = DefaultAlgorithm
	}
	if a := lookupAlgorithm(name); a != nil {
		return a, nil
	}
	return nil, keyErr(fmt.Sprintf("unknown algorithm '%s'; expected one of %s", name, strings.Join(Algorithms, ", ")))
}

// GenerateKey returns a new random private key. algorithm "" means DefaultAlgorithm (mldsa87).
func GenerateKey(algorithm string) (*PrivateKey, error) {
	a, err := checkAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.GenerateKey(a.params)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{a, sk}, nil
}

// NewPrivateKey returns the private key for a 32-byte seed. algorithm "" means DefaultAlgorithm.
func NewPrivateKey(algorithm string, seed []byte) (*PrivateKey, error) {
	a, err := checkAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	return newKey(a, seed)
}

func newKey(a *algorithm, seed []byte) (*PrivateKey, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, keyErr("an ML-DSA seed must be 32 octets")
	}
	sk, err := mldsa.NewPrivateKey(a.params, seed)
	if err != nil {
		return nil, keyErr(err.Error())
	}
	return &PrivateKey{a, sk}, nil
}

// PublicKey returns the raw ML-DSA public key of key (1952 or 2592 octets).
func PublicKey(key *PrivateKey) []byte { return key.PublicKey() }

// KeyAlgorithm returns the algorithm of a raw public key, which follows from its length:
// AlgorithmMLDSA65 (1952 octets) or AlgorithmMLDSA87 (2592 octets). For a private key use
// (*PrivateKey).Algorithm.
func KeyAlgorithm(publicKey []byte) (string, error) {
	for _, a := range algorithmTable {
		if len(publicKey) == a.params.PublicKeySize() {
			return a.name, nil
		}
	}
	return "", keyErr("expected a raw ML-DSA-65 (1952-octet) or ML-DSA-87 (2592-octet) public key")
}

func pbkdf2Key(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	u := make([]byte, hashLen)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0], buf[1], buf[2], buf[3] = byte(block>>24), byte(block>>16), byte(block>>8), byte(block)
		prf.Write(buf)
		u = prf.Sum(u[:0])
		t := append([]byte(nil), u...)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// LoadPrivateKey loads a bare ML-DSA-65 or ML-DSA-87 private key from PEM. It ignores the label of an
// SDPP key file; use LoadKeyFile to learn which domain and selector the key signs for. It accepts:
//   - "PRIVATE KEY": PKCS#8 (RFC 9881) in the seed form or the both form (seed and expanded key; the
//     expanded key's first 128 octets ρ‖K‖tr must match the seed). The expanded-only form is refused
//     because the seed is required.
//   - "ENCRYPTED PRIVATE KEY": the same inside PBES2 / PBKDF2 (HMAC-SHA256 or HMAC-SHA1) /
//     AES-128/192/256-CBC.
//
// passphrase is required (nonempty) for an encrypted key and ignored otherwise. Every failure,
// including a wrong passphrase or another key algorithm, matches ErrFormat.
func LoadPrivateKey(data, passphrase []byte) (*PrivateKey, error) {
	encrypted := bytes.Contains(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
	if encrypted && passphrase == nil {
		return nil, keyErr("this private key is encrypted; a passphrase is required")
	}
	if encrypted && len(passphrase) == 0 {
		return nil, keyErr("passphrase must be nonempty")
	}
	fail := func(msg string) error {
		return keyErr("cannot load private key (wrong passphrase or unsupported key file): " + msg)
	}
	var der []byte
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fail("no PEM private key found")
		}
		if encrypted && block.Type == "ENCRYPTED PRIVATE KEY" {
			plain, err := decryptPKCS8(block.Bytes, passphrase)
			if err != nil {
				return nil, fail(err.Error())
			}
			der = plain
			break
		}
		if !encrypted && block.Type == "PRIVATE KEY" {
			der = block.Bytes
			break
		}
	}
	key, err := parsePKCS8(der)
	if encrypted && err != nil {
		return nil, fail(err.Error())
	}
	return key, err
}

// derNext reads one DER element with a low tag number and a minimal definite length.
func derNext(b []byte) (tag byte, body, rest []byte, ok bool) {
	if len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, false
	}
	n, i := int(b[1]), 2
	if n >= 0x80 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k || b[2] == 0 {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		if n < 0x80 {
			return 0, nil, nil, false
		}
		i = 2 + k
	}
	if len(b)-i < n {
		return 0, nil, nil, false
	}
	return b[0], b[i : i+n], b[i+n:], true
}

// oidMLDSA is the DER encoding of id-ml-dsa-* (2.16.840.1.101.3.4.3.x) without its last octet.
var oidMLDSA = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03}

func parsePKCS8(der []byte) (*PrivateKey, error) {
	malformed := keyErr("malformed PKCS#8 private key")
	tag, body, rest, ok := derNext(der)
	if !ok || tag != 0x30 || len(rest) != 0 {
		return nil, malformed
	}
	tag, version, body, ok := derNext(body)
	if !ok || tag != 0x02 || len(version) != 1 || version[0] > 1 {
		return nil, malformed
	}
	tag, algID, body, ok := derNext(body)
	if !ok || tag != 0x30 {
		return nil, malformed
	}
	tag, oid, params, ok := derNext(algID)
	if !ok || tag != 0x06 {
		return nil, malformed
	}
	var a *algorithm
	if len(oid) == len(oidMLDSA)+1 && bytes.HasPrefix(oid, oidMLDSA) {
		a = algorithmByOID(oid[len(oidMLDSA)])
	}
	if a == nil {
		return nil, keyErr("unsupported private key algorithm; expected ML-DSA-65 or ML-DSA-87")
	}
	if len(params) != 0 {
		return nil, keyErr("ML-DSA key algorithm parameters must be absent")
	}
	tag, priv, body, ok := derNext(body)
	if !ok || tag != 0x04 {
		return nil, malformed
	}
	if tag, _, r, ok := derNext(body); ok && tag == 0xa0 {
		body = r // attributes
	}
	var public []byte
	if len(body) != 0 {
		tag, bits, r, ok := derNext(body)
		if !ok || tag != 0x81 || version[0] != 1 || len(r) != 0 || len(bits) < 1 || bits[0] != 0 {
			return nil, malformed
		}
		public = bits[1:]
	}
	key, err := parseMLDSAPrivateKey(a, priv)
	if err != nil {
		return nil, err
	}
	if public != nil && !bytes.Equal(public, key.PublicKey()) {
		return nil, keyErr("PKCS#8 public key does not match the private key")
	}
	return key, nil
}

// parseMLDSAPrivateKey decodes the RFC 9881 ML-DSA-PrivateKey CHOICE.
func parseMLDSAPrivateKey(a *algorithm, priv []byte) (*PrivateKey, error) {
	malformed := keyErr("malformed ML-DSA private key")
	tag, body, rest, ok := derNext(priv)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}
	switch tag {
	case 0x80: // seed [0] IMPLICIT OCTET STRING (SIZE (32))
		if len(body) != mldsa.PrivateKeySize {
			return nil, malformed
		}
		return newKey(a, body)
	case 0x04: // expandedKey
		return nil, keyErr("expanded-only ML-DSA private keys are not supported; the seed is required")
	case 0x30: // both SEQUENCE { seed, expandedKey }
		tag, seed, r, ok := derNext(body)
		if !ok || tag != 0x04 || len(seed) != mldsa.PrivateKeySize {
			return nil, malformed
		}
		tag, expanded, end, ok := derNext(r)
		if !ok || tag != 0x04 || len(end) != 0 {
			return nil, malformed
		}
		key, err := newKey(a, seed)
		if err != nil {
			return nil, err
		}
		if len(expanded) != a.expandedSize || subtle.ConstantTimeCompare(expanded[:128], expandedPrefix(a, seed, key.PublicKey())) != 1 {
			return nil, keyErr("ML-DSA expanded private key does not match its seed")
		}
		return key, nil
	}
	return nil, malformed
}

// expandedPrefix returns ρ ‖ K ‖ tr, the first 128 octets of the FIPS 204 expanded private key.
func expandedPrefix(a *algorithm, seed, public []byte) []byte {
	h := sha3.SumSHAKE256(append(append([]byte(nil), seed...), a.k, a.l), 128)
	out := append(append([]byte(nil), h[:32]...), h[96:128]...)
	return append(out, sha3.SumSHAKE256(public, 64)...)
}

func decryptPKCS8(der, passphrase []byte) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed EncryptedPrivateKeyInfo")
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("only PBES2 encryption is supported")
	}
	var params pbes2Params
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed PBES2 parameters")
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("only PBKDF2 is supported")
	}
	var kdf pbkdf2Params
	if rest, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed PBKDF2 parameters")
	}
	h := sha1.New
	switch {
	case len(kdf.PRF.Algorithm) == 0 || kdf.PRF.Algorithm.Equal(oidHMACSHA1):
	case kdf.PRF.Algorithm.Equal(oidHMACSHA256):
		h = sha256.New
	default:
		return nil, fmt.Errorf("unsupported PBKDF2 PRF")
	}
	var keyLen int
	switch {
	case params.Scheme.Algorithm.Equal(oidAES128CBC):
		keyLen = 16
	case params.Scheme.Algorithm.Equal(oidAES192CBC):
		keyLen = 24
	case params.Scheme.Algorithm.Equal(oidAES256CBC):
		keyLen = 32
	default:
		return nil, fmt.Errorf("unsupported encryption scheme")
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != keyLen {
		return nil, fmt.Errorf("PBKDF2 key length does not match the cipher")
	}
	if kdf.Iterations < 1 || kdf.Iterations > 10000000 {
		return nil, fmt.Errorf("unsupported PBKDF2 iteration count")
	}
	var iv []byte
	if rest, err := asn1.Unmarshal(params.Scheme.Parameters.FullBytes, &iv); err != nil || len(rest) != 0 || len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("malformed AES-CBC IV")
	}
	if len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("bad decrypt")
	}
	block, _ := aes.NewCipher(pbkdf2Key(passphrase, kdf.Salt, kdf.Iterations, keyLen, h))
	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, fmt.Errorf("bad decrypt")
	}
	for _, c := range plain[len(plain)-pad:] {
		if int(c) != pad {
			return nil, fmt.Errorf("bad decrypt")
		}
	}
	return plain[:len(plain)-pad], nil
}

// seedPKCS8 returns the seed-only RFC 9881 PKCS#8 encoding.
func seedPKCS8(a *algorithm, seed []byte) []byte {
	der := []byte{0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09}
	der = append(der, oidMLDSA...)
	der = append(der, a.oidByte, 0x04, 0x22, 0x80, 0x20)
	return append(der, seed...)
}

func encryptPKCS8(der, passphrase, salt, iv []byte) ([]byte, error) {
	block, _ := aes.NewCipher(pbkdf2Key(passphrase, salt, PBKDF2Iterations, 32, sha256.New))
	pad := aes.BlockSize - len(der)%aes.BlockSize
	plain := append(append([]byte(nil), der...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	null := asn1.RawValue{FullBytes: []byte{5, 0}}
	kdfParams, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: PBKDF2Iterations,
		PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: null}})
	if err != nil {
		return nil, err
	}
	ivDER, _ := asn1.Marshal(iv)
	pbes2, err := asn1.Marshal(pbes2Params{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfParams}},
		Scheme: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2}},
		Data:      ct,
	})
}

// ExportPrivateKey returns the private key file for LoadKeyFile: the domain and selector the key signs
// for, then PKCS#8 PEM text in the RFC 9881 seed-only form. With a nil passphrase the key is
// unencrypted ("PRIVATE KEY"); otherwise it is an "ENCRYPTED PRIVATE KEY" with PBES2 /
// PBKDF2-HMAC-SHA256 (16-byte random salt, 600,000 iterations) / AES-256-CBC (16-byte random IV).
func ExportPrivateKey(key *PrivateKey, domain, selector string, passphrase []byte) (string, error) {
	if !key.valid() {
		return "", keyErr("expected an ML-DSA private key")
	}
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	der := seedPKCS8(key.alg, key.Seed())
	if passphrase == nil {
		return keyFileText(domain, selector, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))), nil
	}
	if len(passphrase) == 0 {
		return "", keyErr("passphrase must be nonempty")
	}
	salt, iv := make([]byte, 16), make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	out, err := encryptPKCS8(der, passphrase, salt, iv)
	if err != nil {
		return "", err
	}
	return keyFileText(domain, selector, string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: out}))), nil
}

// KeyFingerprint returns Base64(SHA-512(publicKey)), the ph value of the key record (88 characters).
func KeyFingerprint(publicKey []byte) (string, error) {
	if _, err := KeyAlgorithm(publicKey); err != nil {
		return "", err
	}
	sum := sha512.Sum512(publicKey)
	return b64(sum[:]), nil
}

// DNSName returns "<selector>._sdpp.<domain>", validating labels exactly like record parsing.
func DNSName(domain, selector string) (string, error) { return owner(domain, selector) }

// DNSTXTRecord returns the key record "v=SDPP1; a=<algorithm>; ph=<KeyFingerprint>", followed by
// "; na=<notAfter>" when a notAfter retirement cutoff (Unix seconds, 0 to 253402300799) is given.
// At most one notAfter may be given.
func DNSTXTRecord(publicKey []byte, notAfter ...int64) (string, error) {
	alg, err := KeyAlgorithm(publicKey)
	if err != nil {
		return "", err
	}
	if len(notAfter) > 1 {
		return "", errors.New("Expected at most one na retirement cutoff")
	}
	fp, _ := KeyFingerprint(publicKey)
	line := "v=SDPP1; a=" + alg + "; ph=" + fp
	if len(notAfter) == 1 {
		if notAfter[0] < 0 || notAfter[0] > maxTimestamp {
			return "", errors.New("na is a Unix time from 0 to 253402300799")
		}
		line += "; na=" + strconv.FormatInt(notAfter[0], 10)
	}
	return line, nil
}

// RevocationTXTRecord returns the revocation key record "v=SDPP1; a=<algorithm>; ph=". algorithm ""
// means DefaultAlgorithm.
func RevocationTXTRecord(algorithm string) (string, error) {
	a, err := checkAlgorithm(algorithm)
	if err != nil {
		return "", err
	}
	return "v=SDPP1; a=" + a.name + "; ph=", nil
}

func wellKnown(domain, selector, ext string) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	return "https://" + domain + "/.well-known/sdpp/" + selector + ext, nil
}

// HTTPSKeyURL returns "https://<domain>/.well-known/sdpp/<selector>.txt".
func HTTPSKeyURL(domain, selector string) (string, error) { return wellKnown(domain, selector, ".txt") }

// HTTPSKeyFile returns the body to serve at HTTPSKeyURL: DNSTXTRecord(publicKey, notAfter...) + LF,
// byte-identical to the DNS key record line.
func HTTPSKeyFile(publicKey []byte, notAfter ...int64) (string, error) {
	line, err := DNSTXTRecord(publicKey, notAfter...)
	if err != nil {
		return "", err
	}
	return line + "\n", nil
}

// PublicKeyURL returns "https://<domain>/.well-known/sdpp/<selector>.pub".
func PublicKeyURL(domain, selector string) (string, error) {
	return wellKnown(domain, selector, ".pub")
}

// PublicKeyFile returns the optional discovery file served at PublicKeyURL: Base64(publicKey) + LF.
// Verifiers never use it.
func PublicKeyFile(publicKey []byte) (string, error) {
	if _, err := KeyAlgorithm(publicKey); err != nil {
		return "", err
	}
	return b64(publicKey) + "\n", nil
}
