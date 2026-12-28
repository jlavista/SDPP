package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/base32"
	"encoding/hex"
	"strings"
)

type testVectorsFile struct {
	Protocol         string     `json:"protocol"`
	Description      string     `json:"description"`
	Caveat           string     `json:"caveat"`
	Vectors          []vector   `json:"vectors"`
	KeyFiles         []keyFile  `json:"key_files"`
	VersionEnvelopes []envelope `json:"version_envelopes"`
	WitnessTails     []string   `json:"witness_tails"`
}

type vector struct {
	ID                   string  `json:"id"`
	Algorithm            string  `json:"algorithm"`
	SeedHex              string  `json:"seed_hex"`
	PrivateKeyPEM        string  `json:"private_key_pem"`
	PublicKeyBase64      string  `json:"public_key_base64"`
	KeyFingerprintBase64 string  `json:"key_fingerprint_base64"`
	Domain               string  `json:"domain"`
	Selector             string  `json:"selector"`
	DNSOwner             string  `json:"dns_owner"`
	DNSTXT               string  `json:"dns_txt"`
	HTTPSURL             string  `json:"https_url"`
	HTTPSBody            string  `json:"https_body"`
	PubURL               string  `json:"pub_url"`
	PubBody              string  `json:"pub_body"`
	Binding              string  `json:"binding"`
	Time                 int64   `json:"time"`
	Source               *string `json:"source"`
	ContentHex           string  `json:"content_hex"`
	ContentHashBase64    string  `json:"content_hash_base64"`
	SigningInputHex      string  `json:"signing_input_hex"`
	SignatureBase64      string  `json:"signature_base64"`
	Record               string  `json:"record"`
}

type keyFile struct {
	ID          string  `json:"id"`
	Description string  `json:"description"`
	PEM         string  `json:"pem"`
	Passphrase  *string `json:"passphrase"`
	Expect      string  `json:"expect"`
	Algorithm   string  `json:"algorithm,omitempty"`
	SeedHex     string  `json:"seed_hex,omitempty"`
}

type envelope struct {
	Record string `json:"record"`
	Expect string `json:"expect"`
}

const testPassphrase = "sdpp test passphrase"

// The keys of the two vectors. key87 (seed 000102...1f) is the reference key used by every other fixture.
func key87() *mlKey { return newMLKey("mldsa87", seedFrom(0x00)) }

func key65() *mlKey { return newMLKey("mldsa65", seedFrom(0x20)) }

func fileStem(k *mlKey) string {
	p := strings.ToLower(base32.StdEncoding.EncodeToString(sha512Of(k.pk))[:20])
	return strings.Join([]string{p[:4], p[4:8], p[8:12], p[12:16], p[16:]}, "-")
}

func labeled(domain, selector, line string) string {
	return strings.Replace(line, "v=SDPP1; ", "v=SDPP1; d="+domain+"; s="+selector+"; ", 1)
}

func makeVector(id string, k *mlKey, domain, selector, binding string, t int64, source string, content []byte) vector {
	unsigned := newRec(k, domain, selector, t, source, content).unsigned()
	input := signingInput(binding, unsigned)
	sig := k.sign(input)
	base := "https://" + domain + "/.well-known/sdpp/" + fileStem(k)
	v := vector{
		ID:                   id,
		Algorithm:            k.alg,
		SeedHex:              hex.EncodeToString(k.seed),
		PrivateKeyPEM:        pemText("PRIVATE KEY", seedPKCS8(k)),
		PublicKeyBase64:      b64(k.pk),
		KeyFingerprintBase64: k.fingerprint(),
		Domain:               domain,
		Selector:             selector,
		DNSOwner:             selector + "._sdpp." + domain,
		DNSTXT:               k.dnsLine(),
		HTTPSURL:             base + ".txt",
		HTTPSBody:            labeled(domain, selector, k.dnsLine()) + "\n",
		PubURL:               base + ".pub",
		PubBody:              labeled(domain, selector, "v=SDPP1; a="+k.alg+"; p="+b64(k.pk)) + "\n",
		Binding:              binding,
		Time:                 t,
		ContentHex:           hex.EncodeToString(content),
		ContentHashBase64:    b64(sha512Of(content)),
		SigningInputHex:      hex.EncodeToString(input),
		SignatureBase64:      b64(sig),
		Record:               unsigned + b64(sig),
	}
	if source != "" {
		v.Source = strPtr(source)
	}
	return v
}

// expandedPrefix returns the first 128 octets of the FIPS 204 expanded private key: rho || K || tr, where
// rho and K are octets 0-31 and 96-127 of SHAKE256(seed || k || l, 128) and tr = SHAKE256(pk, 64).
func expandedPrefix(k *mlKey) []byte {
	p := mlParams[k.alg]
	x := sha3.SumSHAKE256(append(append([]byte(nil), k.seed...), p.k, p.l), 128)
	return append(append(append([]byte(nil), x[0:32]...), x[96:128]...), sha3.SumSHAKE256(k.pk, 64)...)
}

func rfcExpanded(k *mlKey, hexText string, size int) []byte {
	x, err := hex.DecodeString(hexText)
	must(err)
	check(len(x) == size, "%s expanded key has %d octets", k.alg, len(x))
	check(bytes.Equal(x[:128], expandedPrefix(k)), "%s expanded key does not match the seed", k.alg)
	return x
}

func bothPKCS8(k *mlKey, expanded []byte) []byte {
	return pkcs8(mldsaOID(k.alg), derSeq(derOctets(k.seed), derOctets(expanded)))
}

func buildKeyFiles(k87 *mlKey) []keyFile {
	seed87 := hex.EncodeToString(k87.seed)
	sha256AES256 := pbes2{sha256PRF: true, iter: 600000, keyLen: 32, salt: bytesFrom(0xa0, 16), iv: bytesFrom(0xb0, 16)}
	sha1AES128 := pbes2{sha256PRF: false, iter: 2048, keyLen: 16, salt: bytesFrom(0xc0, 16), iv: bytesFrom(0xd0, 16)}
	encrypted := sha256AES256.encrypt(seedPKCS8(k87), testPassphrase)

	rfc65 := newMLKey("mldsa65", seedFrom(0x00))
	rfc87 := newMLKey("mldsa87", seedFrom(0x00))
	x65 := rfcExpanded(rfc65, rfc9881ExpandedMLDSA65, 4032)
	x87 := rfcExpanded(rfc87, rfc9881ExpandedMLDSA87, 4896)
	flipped := append([]byte(nil), x65...)
	flipped[100] ^= 0x01

	return []keyFile{
		{
			ID: "mldsa87-pbes2-sha256-aes256",
			Description: "The mldsa87-detached vector key, encrypted the way exportPrivateKey does it: PBES2, " +
				"PBKDF2-HMAC-SHA256 with 600000 iterations and a 16-octet salt, AES-256-CBC.",
			PEM: encrypted, Passphrase: strPtr(testPassphrase), Expect: "load", Algorithm: "mldsa87", SeedHex: seed87,
		},
		{
			ID: "mldsa87-pbes2-sha1-aes128",
			Description: "The same key encrypted with PBES2, PBKDF2-HMAC-SHA1 (the DEFAULT PRF, so the prf field is " +
				"absent) with 2048 iterations, and AES-128-CBC.",
			PEM:        sha1AES128.encrypt(seedPKCS8(k87), testPassphrase),
			Passphrase: strPtr(testPassphrase), Expect: "load", Algorithm: "mldsa87", SeedHex: seed87,
		},
		{
			ID: "mldsa65-both",
			Description: "The RFC 9881 Appendix C ML-DSA-65 example key in the both form: the seed and the matching " +
				"expanded key.",
			PEM: pemText("PRIVATE KEY", bothPKCS8(rfc65, x65)), Expect: "load", Algorithm: "mldsa65",
			SeedHex: hex.EncodeToString(rfc65.seed),
		},
		{
			ID: "mldsa87-both",
			Description: "The RFC 9881 Appendix C ML-DSA-87 example key in the both form: the seed and the matching " +
				"expanded key.",
			PEM: pemText("PRIVATE KEY", bothPKCS8(rfc87, x87)), Expect: "load", Algorithm: "mldsa87",
			SeedHex: hex.EncodeToString(rfc87.seed),
		},
		{
			ID: "mldsa65-both-mismatch",
			Description: "The mldsa65-both key with octet 100 of the expanded key flipped. The octet lies inside tr " +
				"(octets 64-127), so the 128-octet prefix check also refuses it.",
			PEM: pemText("PRIVATE KEY", bothPKCS8(rfc65, flipped)), Expect: "reject",
		},
		{
			ID:          "mldsa65-expanded-only",
			Description: "The RFC 9881 expandedKey-only form, which is refused.",
			PEM:         pemText("PRIVATE KEY", pkcs8(mldsaOID("mldsa65"), derOctets(x65))), Expect: "reject",
		},
		{
			ID:          "mldsa87-wrong-passphrase",
			Description: "The mldsa87-pbes2-sha256-aes256 key with a wrong passphrase.",
			PEM:         encrypted, Passphrase: strPtr("wrong passphrase"), Expect: "reject",
		},
		{
			ID:          "mldsa87-missing-passphrase",
			Description: "The mldsa87-pbes2-sha256-aes256 key without a passphrase.",
			PEM:         encrypted, Expect: "reject",
		},
		{
			ID:          "mldsa44-seed",
			Description: "An ML-DSA-44 seed key (OID 2.16.840.1.101.3.4.3.17); ML-DSA-44 is not an SDPP algorithm.",
			PEM:         pemText("PRIVATE KEY", pkcs8(oidMLDSA44, der(0x80, seedFrom(0x00)))), Expect: "reject",
		},
		{
			ID:          "ed25519",
			Description: "An Ed25519 PKCS#8 key (OID 1.3.101.112); Ed25519 is not supported.",
			PEM:         pemText("PRIVATE KEY", pkcs8(oidEd25519, derOctets(seedFrom(0x00)))), Expect: "reject",
		},
	}
}

func buildVersionEnvelopes() []envelope {
	return []envelope{
		{"v=2", statusUnable},
		{"v=9999; future syntax", statusUnable},
		{"v=1234; x", statusUnable},
		{"v=2;  x", statusUnable},
		{"v=0; future", statusInvalid},
		{"v=02; future", statusInvalid},
		{"v=10000; future", statusInvalid},
		{"v=-1; future", statusInvalid},
		{"V=2; future", statusInvalid},
		{" v=2; future", statusInvalid},
		{"v=2;", statusInvalid},
		{"v=2; ", statusInvalid},
		{"v=2;future", statusInvalid},
		{"v=2; future\tsyntax", statusInvalid},
		{"v=1", statusInvalid},
		{"v=1; future", statusInvalid},
	}
}

func buildTestVectors() *testVectorsFile {
	k87, k65 := key87(), key65()
	return &testVectorsFile{
		Protocol: protocol,
		Description: "SDPP version 1 test vectors: deterministic ML-DSA records (the reference vector mldsa87-detached " +
			"and an mldsa65 record with a source URL), PEM key files that must load or be refused, and version " +
			"envelopes with the expected status of a sidecar holding that one line. Generated by " +
			"libraries/go/cmd/sdpp-vectors.",
		Caveat: caveat,
		Vectors: []vector{
			makeVector("mldsa87-detached", k87, exampleDomain, "key1", "detached", referenceTime, "", helloContent),
			makeVector("mldsa65-detached-source", k65, exampleDomain, "key2", "detached", referenceTime, helloSourceURL, helloContent),
			makeVector("idn-sharp-s", k87, "xn--fa-hia.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-tibetan-tsheg", k87, "xn--nbd.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-virama-zwj", k87, "xn--11b2ezcw70k.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-virama-zwnj", k87, "xn--11b2ezcs70k.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-dotless-i", k87, "xn--cfa.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-cherokee", k87, "xn--58d.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-arabic", k87, "xn--mgbh0fb.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-catalan", k87, "xn--ll-0ea.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("idn-kawi-unicode-15", k87, "xn--v43d.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("domain-label-63", k87, "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.example", "key1", "detached", referenceTime, "", helloContent),
			makeVector("mldsa87-idn", k87, "xn--e1afmkfd.xn--p1ai", "key1", "detached", referenceTime, "", helloContent),
		},
		KeyFiles:         buildKeyFiles(k87),
		VersionEnvelopes: buildVersionEnvelopes(),
		WitnessTails: []string{
			"; wit=perma:AB12-CD34",
			"; wit=ia:20261222025507; wit=arquivo:20260101120000; wit=future:v1.2_3; wit=perma:AB12-CD34",
		},
	}
}
