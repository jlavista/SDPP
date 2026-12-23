package sdpp

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"time"

	"github.com/miekg/dns"
)

const maxDNSBytes = 16384

// DNSSECEvidence holds only locally authenticated RRsets and the signatures used
// to authenticate them. It cannot be populated from an untrusted resolver's AD bit.
type DNSSECEvidence struct {
	name        string
	key         *keyRecord
	wire        []byte
	count       int
	from, until time.Time
}

func strongDNSKey(key *dns.DNSKEY) bool {
	if key.Algorithm != dns.RSASHA256 && key.Algorithm != dns.RSASHA512 {
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(raw) < 3 {
		return false
	}
	// RFC 3110: one or three length octets, the exponent, then the modulus.
	offset := 1 + int(raw[0])
	if raw[0] == 0 {
		offset = 3 + int(binary.BigEndian.Uint16(raw[1:3]))
	}
	return offset < len(raw) && new(big.Int).SetBytes(raw[offset:]).BitLen() >= 1024
}

func (e *DNSSECEvidence) add(set []dns.RR, sig *dns.RRSIG, now time.Time) error {
	if e.count+len(set)+1 > 64 {
		return evidenceErr("DNSSEC chain exceeds 64 records")
	}
	// Unwrap RFC 1982 serial times relative to the live validation instant.
	start := time.Unix(now.Unix()+int64(int32(sig.Inception-uint32(now.Unix()))), 0)
	duration := sig.Expiration - sig.Inception
	end := start.Add(time.Duration(duration) * time.Second)
	if duration >= 1<<31 || now.Before(start) || now.After(end) {
		return evidenceErr("DNSSEC signature is outside its validity window")
	}
	if e.from.Before(start) {
		e.from = start
	}
	if e.until.IsZero() || e.until.After(end) {
		e.until = end
	}
	for _, rr := range append(set, sig) {
		buf := make([]byte, dns.Len(rr))
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			return evidenceErr("Cannot encode DNSSEC evidence: " + err.Error())
		}
		if len(e.wire)+n > maxDNSBytes {
			return evidenceErr("DNSSEC chain exceeds 16384 octets")
		}
		e.wire = append(e.wire, buf[:n]...)
		e.count++
	}
	return nil
}

func (e *DNSSECEvidence) matches(r *Record) error {
	name, err := DNSName(r.Domain, r.Selector)
	if err != nil || e.name != name || e.key == nil || len(e.wire) == 0 {
		return evidenceErr("DNSSEC evidence does not cover this selector")
	}
	if e.key.ph == nil {
		return revokedErr("DNSSEC key record revokes this selector")
	}
	if e.key.algorithm != r.Algorithm || !bytes.Equal(e.key.ph, sha512Of(r.PublicKey)) {
		return evidenceErr("DNSSEC key record does not match the signing key")
	}
	return canArchive(r)
}

func canArchive(r *Record) error {
	if len(r.Evidence)+2 > maxEvidence {
		return evidenceErr("Not enough evidence fields for dns and tst")
	}
	for _, field := range r.Evidence {
		if field.Name == "dns" {
			return evidenceErr("Record already carries DNS evidence; it will not be replaced")
		}
	}
	return nil
}

// CheckPreservation requires the selected record to be authorized before adding
// recipient evidence. A new timestamp must not bootstrap a retired key.
func (e *DNSSECEvidence) CheckPreservation(target []byte, opts *TimestampOptions, roots []*x509.Certificate) error {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return err
	}
	if err := e.matches(t.record); err != nil {
		return err
	}
	if e.key.notAfter != nil {
		binding := detachedBinding
		if t.embedded != nil {
			binding = t.embedded.Format
		}
		if problem := cutoffProblem(t.record, validatorForRoots(roots, false), *e.key.notAfter, binding); problem != "" {
			return evidenceErr("Key is retired: " + problem)
		}
	}
	return nil
}

func (e *DNSSECEvidence) checkTime(token []byte) error {
	_, info, err := tokenInfo(token)
	if err != nil {
		return err
	}
	var lower time.Time
	upper, ok, err := info.timeBounds(nil, &lower)
	if err != nil {
		return err
	}
	if !ok {
		return evidenceErr("Timestamp omits accuracy; cannot establish the DNSSEC validity window")
	}
	if lower.Before(e.from) || upper.After(e.until) {
		return evidenceErr("DNSSEC chain does not cover the full timestamp interval")
	}
	if e.key.notAfter != nil && upper.After(time.Unix(*e.key.notAfter, 0)) {
		return evidenceErr("Timestamp exceeds the key retirement cutoff")
	}
	return nil
}

// CollectDNSSECEvidence checks the selected signature before any network access,
// then authenticates its key using DNSSEC over Cloudflare DoH. Pass the result
// in TimestampOptions for both TimestampRequest and TimestampAttach.
func CollectDNSSECEvidence(target []byte, opts *TimestampOptions) (*DNSSECEvidence, error) {
	t, err := timestampTarget(target, opts)
	if err != nil {
		return nil, err
	}
	if opts != nil && (opts.Renew || opts.DNSEvidence != nil) {
		return nil, evidenceErr("DNSSEC evidence requires a new direct timestamp")
	}
	if err := canArchive(t.record); err != nil {
		return nil, err
	}
	name, err := DNSName(t.record.Domain, t.record.Selector)
	if err != nil {
		return nil, err
	}
	e := &DNSSECEvidence{name: name}
	answer, err := lookupTXT(name, "cloudflare", true, e)
	if err != nil {
		return nil, err
	}
	if answer.State != answerSecure {
		return nil, discoveryErr("No DNSSEC-authenticated key record")
	}
	if e.key, err = keyRecordFromTXT(answer.TXT); err != nil {
		return nil, err
	}
	if err := e.matches(t.record); err != nil {
		return nil, err
	}
	return e, nil
}
