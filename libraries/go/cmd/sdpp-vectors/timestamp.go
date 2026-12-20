package main

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
	"github.com/jlavista/SDPP/libraries/go/internal/testtsa"
	"github.com/miekg/dns"
)

// Times of sdpp-timestamp-example-00.json, in Unix seconds.
const (
	directTime      = 1795284060 // 2026-11-21T18:01:00Z, one minute after the vector's t
	renewalTime     = 1826820060 // 2027-11-21T18:01:00Z
	backdatedTime   = 1795284000 // 2026-11-21T18:00:00Z, earlier than the token it renews
	pqTime          = 1795284120 // 2026-11-21T18:02:00Z
	tsaNotBefore    = 1767225600 // 2026-01-01T00:00:00Z
	tsaRootNotAfter = 2082758400 // 2036-01-01T00:00:00Z
	tsaLeafNotAfter = 1924992000 // 2031-01-01T00:00:00Z, the earliest notAfter of each path
)

const (
	tsaOrganization = "SDPP Test Material"
	classicalRootCN = "SDPP TEST ONLY Root"
	classicalTSACN  = "SDPP TEST ONLY TSA"
	pqRootCN        = "SDPP TEST ONLY ML-DSA-87 Root"
	pqTSACN         = "SDPP TEST ONLY ML-DSA-87 TSA"
	// The authority is the subject of the TSA certificate (O=..., CN=...) formatted like asn1crypto
	// Name.human_friendly: the attributes in reverse order, separated by ", ".
	classicalAuthority = "Common Name: SDPP TEST ONLY TSA, Organization: SDPP Test Material"
	pqAuthority        = "Common Name: SDPP TEST ONLY ML-DSA-87 TSA, Organization: SDPP Test Material"
	// Warnings are compared by count; the text is informative.
	backdatedWarning = "Timestamp 2 renews timestamp 1 but has an earlier time; ignored"
)

type timestampFile struct {
	Protocol                   string         `json:"protocol"`
	Description                string         `json:"description"`
	Caveat                     string         `json:"caveat"`
	Vector                     string         `json:"vector"`
	TSARootPEM                 string         `json:"tsa_root_pem"`
	DirectToken                string         `json:"direct_token_base64"`
	DNSRoot                    map[string]any `json:"test_dns_root"`
	JointRecord                string         `json:"record_with_joint_token"`
	TamperedRecord             string         `json:"record_with_tampered_token"`
	DirectTime                 int64          `json:"direct_time"`
	RenewalToken               string         `json:"renewal_token_base64"`
	RenewalTime                int64          `json:"renewal_time"`
	BackdatedRenewalToken      string         `json:"backdated_renewal_token_base64"`
	BackdatedRenewalTime       int64          `json:"backdated_renewal_time"`
	RecordWithTokens           string         `json:"record_with_tokens"`
	ExpectedTimeEvidence       timeEvidence   `json:"expected_time_evidence"`
	RecordWithBackdatedRenewal string         `json:"record_with_backdated_renewal"`
	ExpectedBackdatedEvidence  timeEvidence   `json:"expected_backdated_time_evidence"`
	PQ                         pqTimestamp    `json:"pq"`
}

type timeEvidence struct {
	Status           string   `json:"status"`
	Tokens           int      `json:"tokens"`
	TrustedTime      *int64   `json:"trusted_time"`
	AccuracyMs       int      `json:"accuracy_ms"`
	Authority        *string  `json:"authority"`
	RenewedTime      *int64   `json:"renewed_time"`
	RenewedAuthority *string  `json:"renewed_authority"`
	RenewBefore      *int64   `json:"renew_before"`
	Warnings         []string `json:"warnings"`
	Proofs           []sdpp.TimestampEvidence `json:"proofs"`
}

type pqTimestamp struct {
	TSARootPEM      string `json:"tsa_root_pem"`
	Token           string `json:"token_base64"`
	Time            int64  `json:"time"`
	Authority       string `json:"authority"`
	RecordWithToken string `json:"record_with_token"`
}

func int64Ptr(n int64) *int64 { return &n }

func newTestTSA(alg, rootCN, tsaCN string) *testtsa.TSA {
	tsa, err := testtsa.New(testtsa.Config{
		Algorithm:    alg,
		RootName:     pkix.Name{Organization: []string{tsaOrganization}, CommonName: rootCN},
		LeafName:     pkix.Name{Organization: []string{tsaOrganization}, CommonName: tsaCN},
		NotBefore:    time.Unix(tsaNotBefore, 0),
		RootNotAfter: time.Unix(tsaRootNotAfter, 0),
		LeafNotAfter: time.Unix(tsaLeafNotAfter, 0),
	})
	must(err)
	check(tsa.Leaf.NotAfter.Unix() == tsaLeafNotAfter && tsa.Root.NotAfter.Unix() == tsaRootNotAfter, "TSA validity")
	return tsa
}

// stamp returns a token over target at Unix time at, carrying a random 128-bit nonce like a response to a
// request of the sdpp package.
func stamp(tsa *testtsa.TSA, target []byte, at int64) []byte {
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	must(err)
	token, err := tsa.Token(target, testtsa.TokenOptions{Time: time.Unix(at, 0), Nonce: nonce, TSAName: true})
	must(err)
	check(len(token) <= 131072, "token of %d octets", len(token))
	return token
}

// A private test hierarchy, never a production trust anchor. The archive is a flat sequence
// of uncompressed RRs: signed DNSKEY sets, signed DS delegations and the publisher TXT.
func archiveExample(line string) ([]byte, map[string]any) {
	var bag []byte
	var anchor map[string]any
	var parent *dns.DNSKEY
	var parentSigner crypto.Signer
	add := func(rr dns.RR, key *dns.DNSKEY, signer crypto.Signer) {
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
			Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
			Inception: directTime - 3600, Expiration: directTime + 3600}
		must(sig.Sign(signer, []dns.RR{rr}))
		must(sig.Verify(key, []dns.RR{rr}))
		for _, item := range []dns.RR{rr, sig} {
			buf := make([]byte, dns.Len(item))
			n, err := dns.PackRR(item, buf, 0, nil, false)
			must(err)
			bag = append(bag, buf[:n]...)
		}
	}
	for _, zone := range []string{".", "org.", "example.org."} {
		key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
			Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
		private, err := key.Generate(256)
		must(err)
		ds := key.ToDS(dns.SHA256)
		if parent == nil {
			anchor = map[string]any{"id": "SDPP-TEST-ONLY", "keyTag": ds.KeyTag, "algorithm": ds.Algorithm,
				"digestType": ds.DigestType, "digest": strings.ToUpper(ds.Digest), "validFrom": 0, "validUntil": nil}
		} else {
			add(ds, parent, parentSigner)
		}
		parent, parentSigner = key, private.(crypto.Signer)
		add(key, parent, parentSigner)
	}
	add(&dns.TXT{Hdr: dns.RR_Header{Name: "key1._sdpp.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
		Txt: []string{line}}, parent, parentSigner)
	return bag, anchor
}

func buildTimestampExample(*gen) any {
	k := key87()
	record := newRec(k, exampleDomain, "key1", referenceTime, "", helloContent).signed(k, "detached")
	sig, err := base64.StdEncoding.DecodeString(record[strings.LastIndex(record, "; b=")+4:])
	must(err)

	// Fresh authorities on every run; their private keys never leave memory.
	classical := newTestTSA(testtsa.RSA, classicalRootCN, classicalTSACN)
	direct := stamp(classical, sig, directTime)
	dns, root := archiveExample(k.dnsLine())
	input := []byte("SDPP1\x00detached\x00" + record[:strings.LastIndex(record, "; b=")+4])
	joint := stamp(classical, concat([]byte("SDPP-DNSSEC1\x00"), sha512Of(input), sha512Of(sig), sha512Of(dns)), directTime)
	tampered := append([]byte(nil), direct...)
	tampered[len(tampered)-1] ^= 1
	renewal := stamp(classical, direct, renewalTime)
	backdated := stamp(classical, direct, backdatedTime)
	pq := newTestTSA(testtsa.MLDSA87, pqRootCN, pqTSACN)
	pqToken := stamp(pq, sig, pqTime)

	withTokens := record + "; tst=" + b64(direct) + "; tst=" + b64(renewal)
	withBackdated := record + "; tst=" + b64(direct) + "; tst=" + b64(backdated)
	withPQ := record + "; tst=" + b64(pqToken)
	for _, line := range []string{withTokens, withBackdated, withPQ} {
		check(len(line) <= 131072, "record line of %d octets", len(line))
	}
	trust := sdpp.TimestampTrust{AnchorSHA256: fmt.Sprintf("%x", sha256.Sum256(classical.Root.Raw)), TrustSource: "user-supplied"}
	proofs := []sdpp.TimestampEvidence{
		{Token: 1, Time: directTime, Authority: classicalAuthority, TimestampTrust: trust},
		{Token: 2, Renewal: true, Time: renewalTime, Authority: classicalAuthority, TimestampTrust: trust},
	}
	return &timestampFile{
		Protocol: protocol,
		Description: "RFC 3161 timestamp tokens for the mldsa87-detached vector of sdpp-test-vectors-00.json, issued by " +
			"two in-memory test-only TSAs whose private keys were discarded: an RSA-2048 TSA (a direct token, a renewal " +
			"of it, and a backdated renewal that is ignored with a warning) and an ML-DSA-87 TSA signing per RFC 9882 " +
			"(pq). The joint token binds a signed DNSSEC test chain under test_dns_root, never a public anchor. Every regeneration creates new authorities, so this file is not byte-for-byte reproducible.",
		Caveat:                caveat,
		Vector:                "mldsa87-detached",
		TSARootPEM:            string(classical.RootPEM()),
		DirectToken:           b64(direct),
		DNSRoot:               root,
		JointRecord:           record + "; dns=" + b64(dns) + "; tst=" + b64(joint),
		TamperedRecord:        record + "; tst=" + b64(tampered),
		DirectTime:            directTime,
		RenewalToken:          b64(renewal),
		RenewalTime:           renewalTime,
		BackdatedRenewalToken: b64(backdated),
		BackdatedRenewalTime:  backdatedTime,
		RecordWithTokens:      withTokens,
		ExpectedTimeEvidence: timeEvidence{
			Status: "trusted", Tokens: 2,
			TrustedTime: int64Ptr(directTime), AccuracyMs: 1000, Authority: strPtr(classicalAuthority),
			RenewedTime: int64Ptr(renewalTime), RenewedAuthority: strPtr(classicalAuthority),
			RenewBefore: int64Ptr(tsaLeafNotAfter), Warnings: []string{},
			Proofs: proofs,
		},
		RecordWithBackdatedRenewal: withBackdated,
		ExpectedBackdatedEvidence: timeEvidence{
			Status: "trusted", Tokens: 2,
			TrustedTime: int64Ptr(directTime), AccuracyMs: 1000, Authority: strPtr(classicalAuthority),
			RenewBefore: int64Ptr(tsaLeafNotAfter), Warnings: []string{backdatedWarning},
			Proofs: proofs[:1],
		},
		PQ: pqTimestamp{
			TSARootPEM:      string(pq.RootPEM()),
			Token:           b64(pqToken),
			Time:            pqTime,
			Authority:       pqAuthority,
			RecordWithToken: withPQ,
		},
	}
}
