package sdpp

// Unit tests for libraries/API.md section 1 (keys): generation, PKCS#8 export and every accepted and
// refused private key encoding.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"hash"
	"strconv"
	"strings"
	"testing"
)

// testSeed returns the 32 octets start, start+1, ..., start+31.
func testSeed(start byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

// derTLV encodes one DER element with a definite length.
func derTLV(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func pemText(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func mustASN1(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testMLDSAOID is the DER OBJECT IDENTIFIER id-ml-dsa-65 or id-ml-dsa-87 (RFC 9881).
var testMLDSAOID = map[string][]byte{
	AlgorithmMLDSA65: {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12},
	AlgorithmMLDSA87: {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13},
}

func TestGenerateKey(t *testing.T) {
	for _, c := range []struct {
		alg, want         string
		public, signature int
	}{
		{"", AlgorithmMLDSA87, 2592, 4627},
		{AlgorithmMLDSA87, AlgorithmMLDSA87, 2592, 4627},
		{AlgorithmMLDSA65, AlgorithmMLDSA65, 1952, 3309},
	} {
		a, err := GenerateKey(c.alg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := GenerateKey(c.alg)
		if err != nil {
			t.Fatal(err)
		}
		if a.Algorithm() != c.want || len(a.PublicKey()) != c.public || len(a.Seed()) != 32 || bytes.Equal(a.Seed(), b.Seed()) {
			t.Fatalf("GenerateKey(%q): %s with a %d-octet public key", c.alg, a.Algorithm(), len(a.PublicKey()))
		}
		again, err := NewPrivateKey(c.alg, a.Seed())
		if err != nil || again.Algorithm() != c.want || !bytes.Equal(again.PublicKey(), a.PublicKey()) ||
			!bytes.Equal(PublicKey(a), a.PublicKey()) {
			t.Fatalf("NewPrivateKey(%q): %v", c.alg, err)
		}
		if alg, err := KeyAlgorithm(a.PublicKey()); err != nil || alg != c.want {
			t.Fatalf("KeyAlgorithm = %q, %v", alg, err)
		}
		seed := a.Seed()
		seed[0] ^= 1
		if !bytes.Equal(a.Seed(), again.Seed()) {
			t.Fatal("Seed exposes the key's own storage")
		}
		sidecar, err := SignDetached([]byte("x"), "example.org", "key1", a, &SignOptions{Time: Int64(1)})
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseRecord(strings.TrimSuffix(string(sidecar), "\n"))
		if err != nil || r.Algorithm != c.want || len(r.Signature) != c.signature || len(r.PublicKey) != c.public {
			t.Fatalf("record: %v", err)
		}
	}
	for _, bad := range []string{"mldsa44", "MLDSA87", "ml-dsa-87", "mldsa87 ", "ed25519", "slhdsa"} {
		if _, err := GenerateKey(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("GenerateKey(%q): %v", bad, err)
		}
		if _, err := NewPrivateKey(bad, testSeed(0)); !errors.Is(err, ErrFormat) {
			t.Errorf("NewPrivateKey(%q): %v", bad, err)
		}
		if _, err := RevocationTXTRecord(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("RevocationTXTRecord(%q): %v", bad, err)
		}
	}
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := NewPrivateKey("", make([]byte, n)); !errors.Is(err, ErrFormat) {
			t.Errorf("%d-octet seed: %v", n, err)
		}
	}
}

func TestKeyTextHelpers(t *testing.T) {
	for alg, want := range map[string]string{"": "v=SDPP1; a=mldsa87; ph=", AlgorithmMLDSA87: "v=SDPP1; a=mldsa87; ph=",
		AlgorithmMLDSA65: "v=SDPP1; a=mldsa65; ph="} {
		if got, err := RevocationTXTRecord(alg); err != nil || got != want {
			t.Errorf("RevocationTXTRecord(%q) = %q, %v", alg, got, err)
		}
	}
	for n, want := range map[int]string{1952: AlgorithmMLDSA65, 2592: AlgorithmMLDSA87} {
		pk := bytes.Repeat([]byte{7}, n)
		if alg, err := KeyAlgorithm(pk); err != nil || alg != want {
			t.Errorf("KeyAlgorithm(%d octets) = %q, %v", n, alg, err)
		}
		sum := sha512.Sum512(pk)
		ph := b64(sum[:])
		txt, err := DNSTXTRecord(pk)
		if err != nil || txt != "v=SDPP1; a="+want+"; ph="+ph {
			t.Errorf("DNSTXTRecord: %q, %v", txt, err)
		}
		if body, err := HTTPSKeyFile(pk, "example.org", "key1"); err != nil || body != labeledLine("example.org", "key1", txt)+"\n" {
			t.Errorf("HTTPSKeyFile: %q, %v", body, err)
		}
		if body, err := PublicKeyFile(pk, "example.org", "key1"); err != nil || body != "v=SDPP1; d=example.org; s=key1; a="+want+"; p="+b64(pk)+"\n" {
			t.Errorf("PublicKeyFile: %v", err)
		}
		if fp, err := KeyFingerprint(pk); err != nil || fp != ph || len(fp) != 88 {
			t.Errorf("KeyFingerprint: %q, %v", fp, err)
		}
	}
	for _, n := range []int{0, 1, 32, 1312, 1951, 1953, 2591, 2593} {
		pk := make([]byte, n)
		if _, err := KeyAlgorithm(pk); !errors.Is(err, ErrFormat) {
			t.Errorf("KeyAlgorithm(%d octets): %v", n, err)
		}
		if _, err := KeyFingerprint(pk); !errors.Is(err, ErrFormat) {
			t.Errorf("KeyFingerprint(%d octets): %v", n, err)
		}
		if _, err := DNSTXTRecord(pk); !errors.Is(err, ErrFormat) {
			t.Errorf("DNSTXTRecord(%d octets): %v", n, err)
		}
		if _, err := HTTPSKeyFile(pk, "example.org", "key1"); !errors.Is(err, ErrFormat) {
			t.Errorf("HTTPSKeyFile(%d octets): %v", n, err)
		}
		if _, err := PublicKeyFile(pk, "example.org", "key1"); !errors.Is(err, ErrFormat) {
			t.Errorf("PublicKeyFile(%d octets): %v", n, err)
		}
	}
	for _, c := range []struct{ domain, selector, owner string }{
		{"example.org", "key1", "key1._sdpp.example.org"},
		{"sub.example.co.uk", "k-1", "k-1._sdpp.sub.example.co.uk"},
		{"xn--bcher-kva.example", "2026", "2026._sdpp.xn--bcher-kva.example"},
		{"xn--e1afmkfd.xn--80akhbyknj4f", "key1", "key1._sdpp.xn--e1afmkfd.xn--80akhbyknj4f"},
		{"xn--mgbh0fb.xn--kgbechtv", "key1", "key1._sdpp.xn--mgbh0fb.xn--kgbechtv"},
		{"xn--fiqs8s.example", "key1", "key1._sdpp.xn--fiqs8s.example"},
		{"a.b", "s", "s._sdpp.a.b"},
	} {
		name, err := DNSName(c.domain, c.selector)
		https, err2 := HTTPSKeyURL(c.domain, c.selector, abcPH)
		pub, err3 := PublicKeyURL(c.domain, c.selector, abcPH)
		base := "https://" + c.domain + "/.well-known/sdpp/3wxt-limt-mf5l-vtcb-one2"
		if err != nil || err2 != nil || err3 != nil || name != c.owner || https != base+".txt" || pub != base+".pub" {
			t.Errorf("%s/%s: %q %q %q (%v %v %v)", c.domain, c.selector, name, https, pub, err, err2, err3)
		}
	}
	long := strings.Repeat("a", 63)
	for _, c := range []struct{ domain, selector string }{
		{"Example.org", "key1"}, {"example.org", "Key1"}, {"example.org.", "key1"}, {"org", "key1"}, {"", "key1"},
		{"example.org", ""}, {"exa_mple.org", "key1"}, {"example.org", "key_1"}, {"example.org", "a.b"},
		{"example..org", "key1"}, {"-example.org", "key1"}, {"example-.org", "key1"}, {"example.org", "-k"},
		{"example.123", "key1"}, {"192.0.2.1", "key1"}, {"example.0x1f", "key1"}, {"example.0x", "key1"},
		{long + "a.org", "key1"}, {long + "." + long + "." + long + "." + long[:55] + ".org", "key1"},
		{"xn--a.example", "key1"}, {"xn--ls8h.example", "key1"}, {"bücher.example", "key1"}, {"example.org", "k1 "},
	} {
		if _, err := DNSName(c.domain, c.selector); !errors.Is(err, ErrFormat) {
			t.Errorf("DNSName(%q, %q): %v", c.domain, c.selector, err)
		}
		if _, err := HTTPSKeyURL(c.domain, c.selector, abcPH); !errors.Is(err, ErrFormat) {
			t.Errorf("HTTPSKeyURL(%q, %q): %v", c.domain, c.selector, err)
		}
		if _, err := PublicKeyURL(c.domain, c.selector, abcPH); !errors.Is(err, ErrFormat) {
			t.Errorf("PublicKeyURL(%q, %q): %v", c.domain, c.selector, err)
		}
	}
	// The owner name may have 253 octets, not 254.
	domain := long + "." + long + "." + long + "." + strings.Repeat("c", 48) + ".org"
	if name, err := DNSName(domain, "s1"); err != nil || len(name) != 253 {
		t.Errorf("253-octet owner: %d %v", len(name), err)
	}
	if _, err := DNSName(domain, "s12"); !errors.Is(err, ErrFormat) {
		t.Errorf("254-octet owner: %v", err)
	}
}

// DNSTXTRecord and HTTPSKeyFile append one optional na= retirement cutoff, which parses back.
func TestKeyRecordNotAfter(t *testing.T) {
	pk := bytes.Repeat([]byte{7}, 2592)
	plain, err := DNSTXTRecord(pk)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{0, 1767225600, 253402300799} {
		want := plain + "; na=" + strconv.FormatInt(n, 10)
		txt, err := DNSTXTRecord(pk, n)
		if err != nil || txt != want {
			t.Errorf("DNSTXTRecord(%d) = %q, %v", n, txt, err)
		}
		if body, err := HTTPSKeyFile(pk, "example.org", "key1", n); err != nil || body != labeledLine("example.org", "key1", want)+"\n" {
			t.Errorf("HTTPSKeyFile(%d) = %q, %v", n, body, err)
		}
		if k, ok, err := parseKeyRecord(txt); !ok || err != nil || k.notAfter == nil || *k.notAfter != n {
			t.Errorf("parseKeyRecord(%q): %v %v", txt, ok, err)
		}
	}
	for _, c := range []struct {
		notAfter []int64
		err      string
	}{
		{[]int64{-1}, "na is a Unix time from 0 to 253402300799"},
		{[]int64{253402300800}, "na is a Unix time from 0 to 253402300799"},
		{[]int64{1, 2}, "Expected at most one na retirement cutoff"},
	} {
		if _, err := DNSTXTRecord(pk, c.notAfter...); err == nil || err.Error() != c.err {
			t.Errorf("DNSTXTRecord(%v): %v", c.notAfter, err)
		}
		if _, err := HTTPSKeyFile(pk, "example.org", "key1", c.notAfter...); err == nil || err.Error() != c.err {
			t.Errorf("HTTPSKeyFile(%v): %v", c.notAfter, err)
		}
	}
	if _, err := DNSTXTRecord(make([]byte, 5), 1); !errors.Is(err, ErrFormat) {
		t.Errorf("short key with na: %v", err)
	}
}

// seedDER returns the RFC 9881 seed-only PKCS#8 encoding, written out from the RFC's ASN.1.
func seedDER(alg string, seed []byte) []byte {
	return derTLV(0x30, []byte{0x02, 0x01, 0x00}, derTLV(0x30, testMLDSAOID[alg]), derTLV(0x04, derTLV(0x80, seed)))
}

func TestExportPrivateKey(t *testing.T) {
	params := map[string]mldsa.Parameters{AlgorithmMLDSA65: mldsa.MLDSA65(), AlgorithmMLDSA87: mldsa.MLDSA87()}
	for _, alg := range Algorithms {
		seed := testSeed(0x40)
		key, err := NewPrivateKey(alg, seed)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ExportPrivateKey(key, "example.org", "key1", nil)
		if err != nil {
			t.Fatal(err)
		}
		bare, labeled := strings.CutPrefix(plain, "SDPP-Domain: example.org\nSDPP-Selector: key1\n\n")
		block, rest := pem.Decode([]byte(bare))
		if !labeled || !strings.HasPrefix(bare, "-----BEGIN PRIVATE KEY-----\n") || block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 || !bytes.Equal(block.Bytes, seedDER(alg, seed)) {
			t.Fatalf("%s: unencrypted export is not the seed-only PKCS#8 form", alg)
		}
		wantHex := "3034020100300b06096086480165030403" + map[string]string{AlgorithmMLDSA65: "12", AlgorithmMLDSA87: "13"}[alg] +
			"04228020" + hex.EncodeToString(seed)
		if hex.EncodeToString(block.Bytes) != wantHex {
			t.Fatalf("%s: %x", alg, block.Bytes)
		}
		// The standard library reads and writes the same encoding.
		std, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if sk, ok := std.(*mldsa.PrivateKey); err != nil || !ok || !bytes.Equal(sk.Bytes(), seed) ||
			!bytes.Equal(sk.PublicKey().Bytes(), key.PublicKey()) {
			t.Fatalf("%s: x509.ParsePKCS8PrivateKey: %v", alg, err)
		}
		sk, _ := mldsa.NewPrivateKey(params[alg], seed)
		if der, err := x509.MarshalPKCS8PrivateKey(sk); err != nil || !bytes.Equal(der, block.Bytes) {
			t.Fatalf("%s: x509.MarshalPKCS8PrivateKey differs: %v", alg, err)
		}
		loaded, err := LoadKeyFile([]byte(plain), []byte("ignored"))
		if err != nil || loaded.Domain != "example.org" || loaded.Selector != "key1" || loaded.Key.Algorithm() != alg ||
			!bytes.Equal(loaded.Key.Seed(), seed) {
			t.Fatalf("%s: reload: %+v %v", alg, loaded, err)
		}
	}

	key, _ := NewPrivateKey("", testSeed(0x80))
	pass := []byte("correct horse battery staple")
	locked, err := ExportPrivateKey(key, "example.org", "key1", pass)
	if err != nil {
		t.Fatal(err)
	}
	if label, err := KeyFileLabel([]byte(locked)); err != nil || label != (KeyLabel{"example.org", "key1", true}) {
		t.Fatalf("label: %+v %v", label, err)
	}
	block, _ := pem.Decode([]byte(locked))
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("encrypted export is not an ENCRYPTED PRIVATE KEY")
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	var scheme struct{ KDF, Cipher pkix.AlgorithmIdentifier }
	var kdf struct {
		Salt       []byte
		Iterations int
		KeyLength  int                      `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	var iv []byte
	if rest, err := asn1.Unmarshal(block.Bytes, &info); err != nil || len(rest) != 0 {
		t.Fatalf("EncryptedPrivateKeyInfo: %v", err)
	}
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &scheme); err != nil || len(rest) != 0 {
		t.Fatalf("PBES2-params: %v", err)
	}
	if rest, err := asn1.Unmarshal(scheme.KDF.Parameters.FullBytes, &kdf); err != nil || len(rest) != 0 {
		t.Fatalf("PBKDF2-params: %v", err)
	}
	if rest, err := asn1.Unmarshal(scheme.Cipher.Parameters.FullBytes, &iv); err != nil || len(rest) != 0 {
		t.Fatalf("AES-CBC IV: %v", err)
	}
	if !info.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}) ||
		!scheme.KDF.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}) ||
		!scheme.Cipher.Algorithm.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}) ||
		!kdf.PRF.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}) ||
		!bytes.Equal(kdf.PRF.Parameters.FullBytes, []byte{5, 0}) ||
		kdf.Iterations != 600000 || len(kdf.Salt) != 16 || kdf.KeyLength != 0 || len(iv) != 16 {
		t.Fatalf("PBES2 parameters: %+v %+v", scheme, kdf)
	}
	dk, err := pbkdf2.Key(sha256.New, string(pass), kdf.Salt, kdf.Iterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	aesBlock, _ := aes.NewCipher(dk)
	decrypted := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(aesBlock, iv).CryptBlocks(decrypted, info.Data)
	if want := seedDER(AlgorithmMLDSA87, testSeed(0x80)); !bytes.Equal(decrypted, append(want, bytes.Repeat([]byte{10}, 10)...)) {
		t.Fatalf("decrypted %x", decrypted)
	}
	if again, _ := ExportPrivateKey(key, "example.org", "key1", pass); again == locked {
		t.Fatal("two encrypted exports share their salt and IV")
	}
	loaded, err := LoadKeyFile([]byte(locked), pass)
	if err != nil || !bytes.Equal(loaded.Key.Seed(), key.Seed()) || loaded.Key.Algorithm() != AlgorithmMLDSA87 {
		t.Fatalf("reload: %v", err)
	}
	invalid, err := encryptPKCS8([]byte("not a private key"), pass, kdf.Salt, iv)
	if err != nil {
		t.Fatal(err)
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: invalid})
	if _, err := LoadPrivateKey(bad, pass); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "wrong passphrase or unsupported key file") {
		t.Errorf("invalid encrypted key: %v", err)
	}
	for _, c := range []struct {
		pass []byte
		want string
	}{{nil, "passphrase is required"}, {[]byte{}, "nonempty"}, {[]byte("correct horse battery stapler"), "wrong passphrase"}} {
		if _, err := LoadKeyFile([]byte(locked), c.pass); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("passphrase %q: %v", c.pass, err)
		}
	}
	for _, k := range []*PrivateKey{nil, {}} {
		if _, err := ExportPrivateKey(k, "example.org", "key1", nil); !errors.Is(err, ErrFormat) {
			t.Errorf("ExportPrivateKey(%v): %v", k, err)
		}
	}
	if _, err := ExportPrivateKey(key, "example.org", "key1", []byte{}); !errors.Is(err, ErrFormat) {
		t.Errorf("empty passphrase: %v", err)
	}
	for _, name := range [][2]string{{"", "key1"}, {"example.org", ""}, {"Example.org", "key1"}, {"example.org\nX", "key1"}} {
		if _, err := ExportPrivateKey(key, name[0], name[1], nil); !errors.Is(err, ErrFormat) {
			t.Errorf("ExportPrivateKey for %q: %v", name, err)
		}
	}
}

type pbeCase struct {
	name       string
	prf        asn1.ObjectIdentifier // nil: absent, which means HMAC-SHA1
	prfHash    func() hash.Hash
	scheme     asn1.ObjectIdentifier
	aesKey     int // length of the derived key that encrypts
	keyLength  int // PBKDF2-params keyLength; 0: absent
	iterations int // encoded iteration count
	ivLen      int
	load       bool
}

// pbes2PEM encrypts a PKCS#8 key with PBES2 written out independently of the library.
func pbes2PEM(t *testing.T, plain []byte, pass string, c pbeCase) []byte {
	t.Helper()
	salt, iv := bytes.Repeat([]byte{0xa5}, 16), bytes.Repeat([]byte{0x3c}, 16)
	dk, err := pbkdf2.Key(c.prfHash, pass, salt, min(max(c.iterations, 1), 100000), c.aesKey)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(dk)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	data := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	params := struct {
		Salt       []byte
		Iterations int
		KeyLength  int                      `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
	}{Salt: salt, Iterations: c.iterations, KeyLength: c.keyLength}
	if c.prf != nil {
		params.PRF = pkix.AlgorithmIdentifier{Algorithm: c.prf, Parameters: asn1.NullRawValue}
	}
	pbes2 := mustASN1(t, struct{ KDF, Cipher pkix.AlgorithmIdentifier }{
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12},
			Parameters: asn1.RawValue{FullBytes: mustASN1(t, params)}},
		pkix.AlgorithmIdentifier{Algorithm: c.scheme, Parameters: asn1.RawValue{FullBytes: mustASN1(t, iv[:c.ivLen])}},
	})
	return pemText("ENCRYPTED PRIVATE KEY", mustASN1(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13},
		Parameters: asn1.RawValue{FullBytes: pbes2}}, data}))
}

func TestLoadPrivateKeyEncryptionVariants(t *testing.T) {
	seed := testSeed(0x20)
	plain := seedDER(AlgorithmMLDSA65, seed)
	sha1PRF, sha256PRF := asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	aes128, aes192, aes256 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22},
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	for _, c := range []pbeCase{
		{"sha1-default-aes192-keylength", nil, sha1.New, aes192, 24, 24, 1000, 16, true},
		{"sha1-explicit-aes256", sha1PRF, sha1.New, aes256, 32, 0, 1000, 16, true},
		{"sha256-aes128-keylength", sha256PRF, sha256.New, aes128, 16, 16, 2048, 16, true},
		{"keylength-mismatch", sha256PRF, sha256.New, aes256, 32, 16, 1000, 16, false},
		{"hmac-sha512", asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}, sha512.New, aes256, 32, 0, 1000, 16, false},
		{"zero-iterations", sha256PRF, sha256.New, aes256, 32, 0, 0, 16, false},
		{"absurd-iterations", sha256PRF, sha256.New, aes256, 32, 0, 10000001, 16, false},
		{"des-ede3-cbc", sha256PRF, sha256.New, asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}, 32, 0, 1000, 16, false},
		{"short-iv", sha256PRF, sha256.New, aes256, 32, 0, 1000, 8, false},
	} {
		key, err := LoadPrivateKey(pbes2PEM(t, plain, "pw", c), []byte("pw"))
		if c.load && (err != nil || key.Algorithm() != AlgorithmMLDSA65 || !bytes.Equal(key.Seed(), seed)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.load && !errors.Is(err, ErrFormat) {
			t.Errorf("%s: loaded (%v)", c.name, err)
		}
	}
	// PBES1 (PKCS #12 pbeWithSHAAnd3-KeyTripleDES-CBC) is not supported.
	pbes1 := mustASN1(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3},
		Parameters: asn1.RawValue{FullBytes: mustASN1(t, struct {
			Salt       []byte
			Iterations int
		}{make([]byte, 8), 2048})}}, make([]byte, 64)})
	if _, err := LoadPrivateKey(pemText("ENCRYPTED PRIVATE KEY", pbes1), []byte("pw")); !errors.Is(err, ErrFormat) {
		t.Errorf("PBES1: %v", err)
	}
}

func TestLoadPrivateKeyEncodings(t *testing.T) {
	seed := testSeed(0x60)
	key, _ := NewPrivateKey(AlgorithmMLDSA87, seed)
	pub := key.PublicKey()
	oid := testMLDSAOID[AlgorithmMLDSA87]
	alg := derTLV(0x30, oid)
	priv := derTLV(0x04, derTLV(0x80, seed))
	v0, v1, v2 := []byte{2, 1, 0}, []byte{2, 1, 1}, []byte{2, 1, 2}
	pubField := derTLV(0x81, []byte{0}, pub)
	badPub := append([]byte(nil), pub...)
	badPub[len(badPub)-1] ^= 1
	// FIPS 204 KeyGen: (rho, rho', K) = SHAKE256(seed || k || l, 128) and tr = SHAKE256(pk, 64) start the
	// expanded key (rho || K || tr || ...); ML-DSA-87 has k = 8, l = 7 and a 4896-octet expanded key.
	h := sha3.SumSHAKE256(append(append([]byte(nil), seed...), 8, 7), 128)
	prefix := append(append(append([]byte(nil), h[:32]...), h[96:]...), sha3.SumSHAKE256(pub, 64)...)
	both := func(seed, prefix []byte, size int) []byte {
		expanded := append(append([]byte(nil), prefix...), make([]byte, size-len(prefix))...)
		return derTLV(0x04, derTLV(0x30, derTLV(0x04, seed), derTLV(0x04, expanded)))
	}
	badRho := append([]byte(nil), prefix...)
	badRho[0] ^= 1
	for _, c := range []struct {
		name string
		der  []byte
		load bool
	}{
		{"v0-seed", derTLV(0x30, v0, alg, priv), true},
		{"v1-seed", derTLV(0x30, v1, alg, priv), true},
		{"v1-public-key", derTLV(0x30, v1, alg, priv, pubField), true},
		{"attributes", derTLV(0x30, v0, alg, priv, derTLV(0xa0)), true},
		{"v1-attributes-public-key", derTLV(0x30, v1, alg, priv, derTLV(0xa0), pubField), true},
		{"v1-wrong-public-key", derTLV(0x30, v1, alg, priv, derTLV(0x81, []byte{0}, badPub)), false},
		{"v0-public-key", derTLV(0x30, v0, alg, priv, pubField), false},
		{"version-2", derTLV(0x30, v2, alg, priv), false},
		{"null-parameters", derTLV(0x30, v0, derTLV(0x30, oid, []byte{5, 0}), priv), false},
		{"trailing-data", append(derTLV(0x30, v0, alg, priv), 0), false},
		{"trailing-field", derTLV(0x30, v0, alg, priv, []byte{4, 0}), false},
		{"seed-31", derTLV(0x30, v0, alg, derTLV(0x04, derTLV(0x80, seed[:31]))), false},
		{"seed-33", derTLV(0x30, v0, alg, derTLV(0x04, derTLV(0x80, seed, []byte{0}))), false},
		{"bare-seed", derTLV(0x30, v0, alg, derTLV(0x04, seed)), false},
		{"both-short-expanded-key", derTLV(0x30, v0, alg, both(seed, prefix, 4895)), false},
		{"both-wrong-rho", derTLV(0x30, v0, alg, both(seed, badRho, 4896)), false},
		{"both-short-seed", derTLV(0x30, v0, alg, both(seed[:31], prefix, 4896)), false},
		{"both-mldsa65-size", derTLV(0x30, v0, alg, both(seed, prefix, 4032)), false},
		{"mldsa65-oid", derTLV(0x30, v0, derTLV(0x30, testMLDSAOID[AlgorithmMLDSA65]), both(seed, prefix, 4032)), false},
		{"empty", nil, false},
	} {
		got, err := LoadPrivateKey(pemText("PRIVATE KEY", c.der), nil)
		if c.load && (err != nil || got.Algorithm() != AlgorithmMLDSA87 || !bytes.Equal(got.Seed(), seed)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.load && !errors.Is(err, ErrFormat) {
			t.Errorf("%s: loaded (%v)", c.name, err)
		}
	}
	good := derTLV(0x30, v0, alg, priv)
	cert := pemText("CERTIFICATE", []byte{0x30, 0x00})
	for _, c := range []struct {
		name string
		data []byte
		load bool
	}{
		{"certificate-first", append(cert, pemText("PRIVATE KEY", good)...), true},
		{"raw-der", good, false},
		{"raw-seed", seed, false},
		{"other-pem-type", pemText("RSA PRIVATE KEY", good), false},
		{"certificate-only", cert, false},
		{"empty", nil, false},
	} {
		got, err := LoadPrivateKey(c.data, nil)
		if c.load && (err != nil || !bytes.Equal(got.Seed(), seed)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.load && !errors.Is(err, ErrFormat) {
			t.Errorf("%s: loaded (%v)", c.name, err)
		}
	}
}
