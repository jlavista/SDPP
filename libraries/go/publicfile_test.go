package sdpp

import (
	"errors"
	"strings"
	"testing"
)

const abcPH = "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=="

func TestKeyFileStem(t *testing.T) {
	ph := b64(sha512Of([]byte("abc")))
	stem, err := KeyFileStem(ph)
	if err != nil || ph != abcPH || stem != "3wxt-limt-mf5l-vtcb-one2" {
		t.Fatalf("%s %s %v", ph, stem, err)
	}
	for _, bad := range []string{"", ph[:86], ph[:85] + "x==", b64(make([]byte, 63)), b64(make([]byte, 65)), ph + "\n"} {
		if _, err := KeyFileStem(bad); !errors.Is(err, ErrFormat) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bit := range []byte{8, 16} {
		raw := mustB64(t, ph)
		raw[12] ^= bit
		changed := b64(raw)
		got, _ := KeyFileStem(changed)
		if (got == stem) != (bit == 8) {
			t.Errorf("bit %d: %q", bit, got)
		}
	}
}

func TestInspectPublicFiles(t *testing.T) {
	for _, id := range []string{"mldsa87-detached", "mldsa65-detached-source"} {
		v := vectorByID(t, id)
		ph, url, body := v.KeyFingerprintBase64, v.HTTPSURL, v.HTTPSBody
		f, err := InspectKeyFile([]byte(body))
		if err != nil || f.Domain != v.Domain || f.Selector != v.Selector || f.PH != ph || f.URL != url || !strings.HasSuffix(url, "/"+f.Filename) {
			t.Fatal(f, err)
		}
		if b64(f.PublicKey) != v.PublicKeyBase64 || f.dnsLine() != v.DNSTXT {
			t.Fatal("wrong public key or DNS record")
		}
		for _, replace := range [][2]string{
			{`"d":"example.org",`, ""}, {v.Selector, ""}, {v.Domain, "Example.org"}, {v.Domain, "example.org."},
			{v.Domain, "*.example.org"}, {v.Selector, "k.1"}, {v.Algorithm, "unknown"}, {v.PublicKeyBase64, ""},
			{`}`, `,"na":01}`}, {`}`, `,"na":253402300800}`}, {`}`, `,"na":"1"}`}, {`}`, `,"na":1.0}`},
			{`}`, `,"na":1e3}`}, {`}`, `,"na":-1}`}, {`"s":`, `"s":"x","s":`}, {"/", `\/`},
			{"\n", ""}, {"\n", "\n\n"}, {"\n", "\r\n"}, {"\n", "\r"},
		} {
			if _, err := InspectKeyFile([]byte(strings.Replace(body, replace[0], replace[1], 1))); !errors.Is(err, ErrFormat) {
				t.Error(replace, err)
			}
		}
		for _, c := range []struct {
			d, s, a, digest, name string
			target                error
		}{
			{"sub.example.org", v.Selector, v.Algorithm, ph, f.Filename, ErrDomainMismatch},
			{v.Domain, "other", v.Algorithm, ph, f.Filename, ErrSelectorMismatch},
			{v.Domain, v.Selector, "other", ph, f.Filename, ErrKeyAlgorithmMismatch},
			{v.Domain, v.Selector, v.Algorithm, abcPH, f.Filename, ErrKeyHashMismatch},
			{v.Domain, v.Selector, v.Algorithm, ph, "download.json", ErrKeyFilenameMismatch},
		} {
			if _, err := ValidateKeyFile([]byte(body), c.d, c.s, c.a, c.digest, c.name); !errors.Is(err, c.target) {
				t.Error(c, err)
			}
		}
	}
	v := vectorByID(t, "mldsa87-detached")
	for _, bad := range []string{v.DNSTXT, v.PublicKeyBase64, strings.Replace(v.HTTPSBody, "mldsa87", "mldsa65", 1),
		"v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=" + v.KeyFingerprintBase64 + "\n"} {
		if _, err := InspectKeyFile([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Error(err)
		}
	}
}

func TestInspectRevocationAndDirectFraming(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	const tombstone = `{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}`
	const revoked = "v=SDPP1; a=mldsa87; ph="
	if got, err := HTTPSRecordFile(v.Domain, v.Selector, v.KeyFingerprintBase64, revoked); err != nil || got != tombstone+"\n" {
		t.Fatal(got, err)
	}
	for _, bad := range []struct {
		line string
		keys [][]byte
	}{
		{v.DNSTXT, nil}, {v.DNSTXT, [][]byte{make([]byte, 2592)}}, {revoked, [][]byte{mustB64(t, v.PublicKeyBase64)}},
	} {
		if _, err := HTTPSRecordFile(v.Domain, v.Selector, v.KeyFingerprintBase64, bad.line, bad.keys...); err == nil {
			t.Error("accepted missing or mismatched key material")
		}
	}
	body := []byte(tombstone + "\n")
	f, err := InspectKeyFile(body)
	if err != nil || !f.Revoked || f.Domain != v.Domain || f.Selector != v.Selector || f.Algorithm != v.Algorithm || f.PH != "" || f.Filename != "" || f.URL != "" || f.NotAfter != nil {
		t.Fatal(f, err)
	}
	if _, err := ValidateKeyFile(body, v.Domain, v.Selector, v.Algorithm, v.KeyFingerprintBase64, "gh7q-lenc-mzts-7hep-z4d3.json"); err == nil {
		t.Error("validated tombstone as active")
	}
	if CheckKeyPublications(body) == nil || ValidateHTTPSConfirmation(body, v.Domain, v.Selector, v.DNSTXT) == nil {
		t.Error("accepted tombstone in active publication")
	}
	for _, suffix := range []string{"", "\r\n", "\r", "\n\n", "; na=1", "; ph="} {
		if _, err := InspectKeyFile([]byte(tombstone + suffix)); !errors.Is(err, ErrFormat) {
			t.Errorf("accepted tombstone suffix %q", suffix)
		}
	}
	for _, bad := range []string{strings.Replace(tombstone, `}`, `,"na":1}`, 1) + "\n", strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, "", 1)} {
		if _, err := InspectKeyFile([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Error("accepted tombstone with p or na")
		}
	}
}

func TestHistoricalLookupIndependentOfDNS(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	newKey := vectorByID(t, "mldsa65-detached-source")
	live, _ := HTTPSKeyURL(v.Domain, v.Selector, newKey.KeyFingerprintBase64)
	if live == v.HTTPSURL {
		t.Fatal("same URL across rotation")
	}

	t.Run("historical revocation", func(t *testing.T) {
		tombstone, _ := HTTPSRecordFile(v.Domain, v.Selector, v.KeyFingerprintBase64, "v=SDPP1; a=mldsa87; ph=")
		calls := stubPublisher(t, map[string]publisherReply{v.Domain: {body: tombstone}})
		info, err := LookupHTTPSKey(v.Domain, v.Selector, v.Algorithm, v.KeyFingerprintBase64)
		if err != nil || !info.Revoked || info.PH != "" || info.URL != v.HTTPSURL || !strings.HasSuffix(info.URL, "/"+info.Filename) ||
			len(*calls) != 1 || "https://"+(*calls)[0] != info.URL {
			t.Fatal(info, err, *calls)
		}
		for _, c := range []struct {
			body string
			want error
		}{
			{strings.Replace(tombstone, v.Domain, "other.org", 1), ErrDomainMismatch},
			{strings.Replace(tombstone, v.Selector, "other", 1), ErrSelectorMismatch},
			{strings.Replace(tombstone, v.Algorithm, "mldsa65", 1), ErrKeyAlgorithmMismatch},
			{strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, abcPH, 1), ErrKeyHashMismatch},
		} {
			if _, err := ValidateLookupKey([]byte(c.body), v.Domain, v.Selector, v.Algorithm, v.KeyFingerprintBase64); !errors.Is(err, c.want) {
				t.Errorf("got %v; want %v", err, c.want)
			}
		}
	})

	calls := stubPublisher(t, map[string]publisherReply{v.Domain: {body: v.HTTPSBody}})
	result, err := Verify(mustHex(t, v.ContentHex), &VerifyOptions{Sidecar: []byte(v.Record + "\n"), LookupTXT: func(string) (Answer, error) { return Answer{State: "secure", TXT: []string{newKey.DNSTXT}}, nil }, FetchHTTPSKey: FetchHTTPSKey})
	if err != nil || IsVerified(result) || len(*calls) != 0 {
		t.Fatal(result, err)
	}
	record, err := ParseRecord(v.Record)
	if err != nil {
		t.Fatal(err)
	}
	ph, _ := KeyFingerprint(record.PublicKey)
	f, err := LookupHTTPSKey(record.Domain, record.Selector, record.Algorithm, ph)
	if err != nil || f.URL != v.HTTPSURL || len(*calls) != 1 || "https://"+(*calls)[0] != v.HTTPSURL {
		t.Fatal(f, err, *calls)
	}
}

func TestPublicationConflicts(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	body := []byte(v.HTTPSBody)
	otherDomain := strings.Replace(v.HTTPSBody, v.Domain, "sub.example.org", 1)
	if err := CheckKeyPublications(body, body, []byte(otherDomain)); err != nil {
		t.Fatal(err)
	}
	raw := mustB64(t, v.KeyFingerprintBase64)
	raw[63] ^= 1
	for _, bad := range []string{
		strings.Replace(v.HTTPSBody, v.Selector, "other", 1),
		strings.Replace(vectorByID(t, "mldsa65-detached-source").HTTPSBody, "key2", "key1", 1),
		strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, b64(raw), 1),
		strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, abcPH, 1),
		strings.Replace(v.HTTPSBody, `}`, `,"na":1}`, 1),
	} {
		if err := CheckKeyPublications(body, []byte(bad)); err == nil {
			t.Error("allowed conflicting publication")
		}
	}
}
