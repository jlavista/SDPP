package main

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// signLookup asks DNS for the key record of a domain and selector. Tests replace it.
var signLookup = sdpp.LookupKey

// signerName is the DNS name a key signs for, with the Unicode form of an international domain.
func signerName(domain, selector string) string {
	return selector + "._sdpp." + sdpp.DisplayDomain(domain)
}

// unconfirmedKey means DNS gave no usable answer about a key, unlike an answer that rules it out.
type unconfirmedKey struct{ name, problem string }

func (e *unconfirmedKey) Error() string {
	return fmt.Sprintf("DNS could not confirm the key for %s (%s). Nothing was signed", e.name, e.problem)
}

// checkSigningKey compares k with the key record published for its domain and selector, before
// anything is signed or written. It asks one resolver: this protects the signer from the wrong key,
// and authorizes nothing for readers. The warning is for a key that can sign but does not verify yet.
func checkSigningKey(k *sdpp.KeyFile) (warning string, err error) {
	name := k.Selector + "._sdpp." + k.Domain
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf(format+". Nothing was signed", args...)
	}
	unpublished := fmt.Sprintf("DNS has no key record at %s yet. Signatures verify only once it is published", name)
	answer, err := signLookup(k.Domain, k.Selector, "cloudflare")
	switch {
	case errors.Is(err, sdpp.ErrNoName):
		return unpublished, nil
	case errors.Is(err, sdpp.ErrResolverUnavailable):
		return fmt.Sprintf("DNS could not be reached to check %s (%s)", name, errorMessage(err)), nil
	case err != nil:
		return "", &unconfirmedKey{name, errorMessage(err)}
	}
	rec, problem := classifyKeyRecord(answer.TXT)
	if problem == noKeyRecord {
		return unpublished, nil
	}
	if problem != "" {
		return "", &unconfirmedKey{name, problem}
	}
	if rec.Revoked {
		return refuse("DNS says the key at %s is revoked", name)
	}
	hash := sha512.Sum512(k.Key.PublicKey())
	if rec.Algorithm != k.Key.Algorithm() || !bytes.Equal(rec.Hash, hash[:]) {
		return refuse("DNS has a different key at %s", name)
	}
	if answer.State != "secure" && answer.State != "insecure" {
		return "", &unconfirmedKey{name, "DNSSEC status unknown"}
	}
	if rec.NotAfter != nil {
		if *rec.NotAfter < time.Now().Unix() {
			return refuse("The key at %s was retired on %s", name, formatTime(*rec.NotAfter))
		}
		return fmt.Sprintf("The key at %s retires on %s. Every signature needs a trusted timestamp by then to verify",
			name, formatTime(*rec.NotAfter)), nil
	}
	return "", nil
}
