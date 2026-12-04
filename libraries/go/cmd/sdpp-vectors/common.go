package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash"
	"strconv"
)

// Everything in this generator is built by hand from draft-lavista-sdpp-00 and API.md, independently of
// the sdpp package; the one exception is the container placement of the embedded vectors (embedded.go).
// The expected results are written by hand; the Go tests prove that the library meets them.

const (
	protocol = "draft-lavista-sdpp-00"
	caveat   = "TEST MATERIAL ONLY. The seeds, private keys, passphrases and TSA certificates in this file are " +
		"public. Never use them to sign, authorize or timestamp real content. example.org has no SDPP key records."

	statusDNSSEC   = "Verified (DNSSEC)"
	statusHTTPS    = "Verified (DNS + HTTPS)"
	statusInvalid  = "Invalid"
	statusRevoked  = "Revoked"
	statusUnable   = "Unable to verify"
	referenceTime  = 1795284000
	exampleDomain  = "example.org"
	helloFilename  = "hello.txt"
	helloSourceURL = "https://example.org/files/hello.txt"
)

var helloContent = []byte("Hello, SDPP!\n")

// panicErr carries an error out of a builder; run converts it back.
type panicErr struct{ err error }

func must(err error) {
	if err != nil {
		panic(panicErr{err})
	}
}

func check(ok bool, format string, args ...any) {
	if !ok {
		panic(panicErr{fmt.Errorf(format, args...)})
	}
}

func run[T any](build func() T) (out T, err error) {
	defer func() {
		if r := recover(); r != nil {
			p, ok := r.(panicErr)
			if !ok {
				panic(r)
			}
			err = p.err
		}
	}()
	return build(), nil
}

// encodeJSON writes UTF-8 JSON with a 2-space indent, LF line ends and a trailing LF.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func sha512Of(b []byte) []byte {
	h := sha512.Sum512(b)
	return h[:]
}

func sha256Of(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func strPtr(s string) *string { return &s }

// seedFrom returns the 32 octets start, start+1, ..., start+31.
func seedFrom(start byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

// --- ML-DSA keys ---

type mlKey struct {
	alg  string
	seed []byte
	sk   *mldsa.PrivateKey
	pk   []byte
}

var mlParams = map[string]struct {
	params  func() mldsa.Parameters
	oidLast int
	pkLen   int
	sigLen  int
	k, l    byte
}{
	"mldsa65": {mldsa.MLDSA65, 18, 1952, 3309, 6, 5},
	"mldsa87": {mldsa.MLDSA87, 19, 2592, 4627, 8, 7},
}

func newMLKey(alg string, seed []byte) *mlKey {
	p, ok := mlParams[alg]
	check(ok, "unknown algorithm %s", alg)
	sk, err := mldsa.NewPrivateKey(p.params(), seed)
	must(err)
	pk := sk.PublicKey().Bytes()
	check(len(pk) == p.pkLen, "%s public key has %d octets", alg, len(pk))
	return &mlKey{alg, append([]byte(nil), seed...), sk, pk}
}

// sign is FIPS 204 deterministic pure ML-DSA with an empty context.
func (k *mlKey) sign(msg []byte) []byte {
	sig, err := k.sk.SignDeterministic(msg, nil)
	must(err)
	check(len(sig) == mlParams[k.alg].sigLen, "%s signature has %d octets", k.alg, len(sig))
	return sig
}

func (k *mlKey) fingerprint() string { return b64(sha512Of(k.pk)) }

func (k *mlKey) dnsLine() string { return "v=SDPP1; a=" + k.alg + "; ph=" + k.fingerprint() }

// --- Records ---

// rec is a version 1 signature record before signing. Every field is text so that malformed values can be
// written.
type rec struct {
	alg, domain, selector, pk, t, u, bh string
}

func newRec(k *mlKey, domain, selector string, t int64, source string, content []byte) rec {
	r := rec{alg: k.alg, domain: domain, selector: selector, pk: b64(k.pk), t: strconv.FormatInt(t, 10), bh: b64(sha512Of(content))}
	if source != "" {
		r.u = base64.RawURLEncoding.EncodeToString([]byte(source))
	}
	return r
}

// unsigned returns R, the record through the empty "b=".
func (r rec) unsigned() string {
	s := "v=1; a=" + r.alg + "; d=" + r.domain + "; s=" + r.selector + "; p=" + r.pk + "; t=" + r.t
	if r.u != "" {
		s += "; u=" + r.u
	}
	return s + "; bh=" + r.bh + "; b="
}

// signingInput returns I = "SDPP1" || 0x00 || binding || 0x00 || R.
func signingInput(binding, unsigned string) []byte {
	return []byte("SDPP1\x00" + binding + "\x00" + unsigned)
}

// signed returns the complete record line, signed by k for binding.
func (r rec) signed(k *mlKey, binding string) string {
	u := r.unsigned()
	return u + b64(k.sign(signingInput(binding, u)))
}

// --- DER and PKCS#8 ---

func der(tag byte, parts ...[]byte) []byte {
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

func derSeq(parts ...[]byte) []byte { return der(0x30, parts...) }

func derSet(parts ...[]byte) []byte { return der(0x31, parts...) }

func derOctets(b []byte) []byte { return der(0x04, b) }

func derOID(arcs ...int) []byte {
	b, err := asn1.Marshal(asn1.ObjectIdentifier(arcs))
	must(err)
	return b
}

func derInt(n int64) []byte {
	b, err := asn1.Marshal(n)
	must(err)
	return b
}

var derNull = []byte{0x05, 0x00}

var (
	oidMLDSA44     = []int{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidEd25519     = []int{1, 3, 101, 112}
	oidPBES2       = []int{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2      = []int{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256  = []int{1, 2, 840, 113549, 2, 9}
	oidAES128CBC   = []int{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES256CBC   = []int{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidSHA256      = []int{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA512      = []int{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidMLDSA87     = []int{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidMLDSAPrefix = []int{2, 16, 840, 1, 101, 3, 4, 3}
)

func mldsaOID(alg string) []int {
	return append(append([]int(nil), oidMLDSAPrefix...), mlParams[alg].oidLast)
}

// pkcs8 returns OneAsymmetricKey v1 with an absent-parameters AlgorithmIdentifier.
func pkcs8(oid []int, privateKey []byte) []byte {
	return derSeq(derInt(0), derSeq(derOID(oid...)), derOctets(privateKey))
}

// seedPKCS8 is the RFC 9881 seed form: [0] IMPLICIT OCTET STRING (SIZE (32)).
func seedPKCS8(k *mlKey) []byte { return pkcs8(mldsaOID(k.alg), der(0x80, k.seed)) }

func pemText(kind string, b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
}

type pbes2 struct {
	sha256PRF bool // false: HMAC-SHA1, the DER DEFAULT, so the prf field is omitted
	iter      int
	keyLen    int // 16: AES-128-CBC, 32: AES-256-CBC
	salt, iv  []byte
}

// encrypt returns an ENCRYPTED PRIVATE KEY PEM (PKCS#8 EncryptedPrivateKeyInfo, PBES2 per RFC 8018).
func (p pbes2) encrypt(plain []byte, passphrase string) string {
	h := sha1.New
	if p.sha256PRF {
		h = sha256.New
	}
	dk, err := pbkdf2.Key(func() hash.Hash { return h() }, passphrase, p.salt, p.iter, p.keyLen)
	must(err)
	block, err := aes.NewCipher(dk)
	must(err)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, p.iv).CryptBlocks(ct, padded)
	kdf := [][]byte{derOctets(p.salt), derInt(int64(p.iter))}
	if p.sha256PRF {
		kdf = append(kdf, derSeq(derOID(oidHMACSHA256...), derNull))
	}
	enc := oidAES128CBC
	if p.keyLen == 32 {
		enc = oidAES256CBC
	}
	info := derSeq(
		derSeq(derOID(oidPBES2...), derSeq(
			derSeq(derOID(oidPBKDF2...), derSeq(kdf...)),
			derSeq(derOID(enc...), derOctets(p.iv)))),
		derOctets(ct))
	return pemText("ENCRYPTED PRIVATE KEY", info)
}

func bytesFrom(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}
