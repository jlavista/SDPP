package sdpp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"hash"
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

// GenerateKey returns a new random Ed25519 private key (32-byte seed).
func GenerateKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
}

// PublicKey returns the raw 32-byte Ed25519 public key of key.
func PublicKey(key ed25519.PrivateKey) []byte {
	return append([]byte(nil), key.Public().(ed25519.PublicKey)...)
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

// LoadPrivateKey loads a raw 32-byte seed, an unencrypted PKCS#8 PEM ("PRIVATE KEY") or an
// encrypted PKCS#8 PEM ("ENCRYPTED PRIVATE KEY": PBES2 / PBKDF2 HMAC-SHA1 or HMAC-SHA256 /
// AES-128/192/256-CBC). passphrase is required (nonempty) for encrypted keys and ignored otherwise.
func LoadPrivateKey(data, passphrase []byte) (ed25519.PrivateKey, error) {
	if len(data) == 32 && !bytes.HasPrefix(data, []byte("-----")) {
		return ed25519.NewKeyFromSeed(data), nil
	}
	encrypted := bytes.Contains(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
	if encrypted && passphrase == nil {
		return nil, errors.New("sdpp: this private key is encrypted; a passphrase is required")
	}
	if encrypted && len(passphrase) == 0 {
		return nil, errors.New("sdpp: passphrase must be nonempty")
	}
	fail := func(msg string) error {
		return errors.New("sdpp: cannot load private key (wrong passphrase or unsupported key file): " + msg)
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
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fail(err.Error())
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("sdpp: expected an Ed25519 private key")
	}
	return ed, nil
}

func decryptPKCS8(der, passphrase []byte) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed EncryptedPrivateKeyInfo")
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, errors.New("only PBES2 encryption is supported")
	}
	var params pbes2Params
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed PBES2 parameters")
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, errors.New("only PBKDF2 is supported")
	}
	var kdf pbkdf2Params
	if rest, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed PBKDF2 parameters")
	}
	h := sha1.New
	switch {
	case len(kdf.PRF.Algorithm) == 0 || kdf.PRF.Algorithm.Equal(oidHMACSHA1):
	case kdf.PRF.Algorithm.Equal(oidHMACSHA256):
		h = sha256.New
	default:
		return nil, errors.New("unsupported PBKDF2 PRF")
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
		return nil, errors.New("unsupported encryption scheme")
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != keyLen {
		return nil, errors.New("PBKDF2 key length does not match the cipher")
	}
	if kdf.Iterations < 1 || kdf.Iterations > 10000000 {
		return nil, errors.New("unsupported PBKDF2 iteration count")
	}
	var iv []byte
	if rest, err := asn1.Unmarshal(params.Scheme.Parameters.FullBytes, &iv); err != nil || len(rest) != 0 || len(iv) != aes.BlockSize {
		return nil, errors.New("malformed AES-CBC IV")
	}
	if len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, errors.New("bad decrypt")
	}
	block, _ := aes.NewCipher(pbkdf2Key(passphrase, kdf.Salt, kdf.Iterations, keyLen, h))
	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, errors.New("bad decrypt")
	}
	for _, c := range plain[len(plain)-pad:] {
		if int(c) != pad {
			return nil, errors.New("bad decrypt")
		}
	}
	return plain[:len(plain)-pad], nil
}

// ExportPrivateKey returns PKCS#8 PEM text. With a nil passphrase the key is unencrypted;
// otherwise it is encrypted with PBES2 / PBKDF2-HMAC-SHA256 (16-byte random salt,
// 600,000 iterations) / AES-256-CBC, readable by LoadPrivateKey, OpenSSL and Python cryptography.
func ExportPrivateKey(key ed25519.PrivateKey, passphrase []byte) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("sdpp: expected an Ed25519 private key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	if passphrase == nil {
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
	}
	if len(passphrase) == 0 {
		return "", errors.New("sdpp: passphrase must be nonempty")
	}
	salt, iv := make([]byte, 16), make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	block, _ := aes.NewCipher(pbkdf2Key(passphrase, salt, PBKDF2Iterations, 32, sha256.New))
	pad := aes.BlockSize - len(der)%aes.BlockSize
	plain := append(append([]byte(nil), der...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	null := asn1.RawValue{FullBytes: []byte{5, 0}}
	kdfParams, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: PBKDF2Iterations,
		PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: null}})
	if err != nil {
		return "", err
	}
	ivDER, _ := asn1.Marshal(iv)
	pbes2, err := asn1.Marshal(pbes2Params{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfParams}},
		Scheme: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	if err != nil {
		return "", err
	}
	out, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2}},
		Data:      ct,
	})
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: out})), nil
}

// DNSName returns "<selector>._sdpp.<domain>", validating labels exactly like core.owner.
func DNSName(domain, selector string) (string, error) { return owner(domain, selector) }

// DNSTxtRecord returns "v=SDPP1; k=ed25519; p=<Base64>" for a 32-byte public key.
func DNSTxtRecord(public []byte) (string, error) {
	if len(public) != 32 {
		return "", errors.New("sdpp: expected a 32-byte Ed25519 public key")
	}
	return KeyPrefix + b64(public), nil
}

// RevocationTxtRecord returns "v=SDPP1; k=ed25519; p=" (full revocation of a selector).
func RevocationTxtRecord() string { return KeyPrefix }

// HTTPSKeyURL returns "https://<domain>/.well-known/sdpp/<selector>.txt".
func HTTPSKeyURL(domain, selector string) (string, error) {
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	return "https://" + domain + "/.well-known/sdpp/" + selector + ".txt", nil
}

// HTTPSKeyFile returns the body to serve at HTTPSKeyURL: Base64 key + LF.
func HTTPSKeyFile(public []byte) (string, error) {
	if len(public) != 32 {
		return "", errors.New("sdpp: expected a 32-byte Ed25519 public key")
	}
	return b64(public) + "\n", nil
}
