package sdpp

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

type evidenceDNS struct {
	Name string `json:"name"`
	TXT  string `json:"txt"`
}

type evidenceVectors struct {
	fixtureHeader
	EvidenceTail struct {
		BaseRecord string        `json:"base_record"`
		ContentHex string        `json:"content_hex"`
		DNS        []evidenceDNS `json:"dns"`
		Cases      []struct {
			ID           string     `json:"id"`
			Description  string     `json:"description"`
			Tail         string     `json:"tail"`
			Expect       string     `json:"expect"`
			Evidence     [][]string `json:"evidence"`
			ExpectStatus string     `json:"expect_status"`
		} `json:"cases"`
	} `json:"evidence_tail"`
	KeyRecordCutoff struct {
		Vector              string `json:"vector"`
		TSARootPEM          string `json:"tsa_root_pem"`
		ContentHex          string `json:"content_hex"`
		DNSOwner            string `json:"dns_owner"`
		TrustedTime         int64  `json:"trusted_time"`
		AccuracySeconds     int64  `json:"accuracy_seconds"`
		RecordWithTokens    string `json:"record_with_tokens"`
		RecordWithoutTokens string `json:"record_without_tokens"`
		Cases               []struct {
			ID                   string  `json:"id"`
			Description          string  `json:"description"`
			DNSTXT               string  `json:"dns_txt"`
			Tokens               bool    `json:"tokens"`
			TSARoots             bool    `json:"tsa_roots"`
			Expect               string  `json:"expect"`
			ExpectReasonContains *string `json:"expect_reason_contains"`
		} `json:"cases"`
	} `json:"key_record_cutoff"`
}

func sameJSON(t *testing.T, what string, got, want any) {
	t.Helper()
	g, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	w, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g, w) {
		t.Fatalf("%s:\n got %s\nwant %s", what, g, w)
	}
}

func verifyEvidenceCase(t *testing.T, line string, dns []evidenceDNS, contentHex string, tsaRoots []byte) Result {
	t.Helper()
	txt := map[string]string{}
	for _, item := range dns {
		txt[item.Name] = item.TXT
	}
	n := secureNet(t, txt)
	report, err := Verify(mustHex(t, contentHex), n.options(VerifyOptions{Sidecar: []byte(line + "\n"), TSARoots: tsaRoots}))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if n.httpsCalls != 0 || len(report.Records) != 1 {
		t.Fatalf("%d HTTPS calls, %d records", n.httpsCalls, len(report.Records))
	}
	return report.Records[0]
}

func TestFixtureEvidenceAndCutoff(t *testing.T) {
	var v evidenceVectors
	readFixture(t, "sdpp-evidence-vectors-00.json", &v)
	if len(v.EvidenceTail.Cases) == 0 || len(v.KeyRecordCutoff.Cases) == 0 {
		t.Fatal("missing evidence or retirement cases")
	}

	for _, c := range v.EvidenceTail.Cases {
		t.Run("evidence-tail/"+c.ID, func(t *testing.T) {
			section := v.EvidenceTail
			line := section.BaseRecord + c.Tail
			record, err := ParseRecord(line)
			if c.Expect == "parse" {
				if err != nil {
					t.Fatal(err)
				}
				evidence := [][]string{}
				for _, f := range record.Evidence {
					evidence = append(evidence, []string{f.Name, f.Value})
				}
				sameJSON(t, "Evidence", evidence, c.Evidence)
			} else if !errors.Is(err, ErrFormat) {
				t.Fatalf("ParseRecord: %v", err)
			}
			if r := verifyEvidenceCase(t, line, section.DNS, section.ContentHex, nil); r.Status != c.ExpectStatus {
				t.Fatalf("status %q (%s), want %q", r.Status, r.Reason, c.ExpectStatus)
			}
		})
	}

	for _, c := range v.KeyRecordCutoff.Cases {
		t.Run("key-record-cutoff/"+c.ID, func(t *testing.T) {
			section := v.KeyRecordCutoff
			record := section.RecordWithoutTokens
			if c.Tokens {
				record = section.RecordWithTokens
			}
			var roots []byte
			if c.TSARoots {
				roots = []byte(section.TSARootPEM)
			}
			r := verifyEvidenceCase(t, record, []evidenceDNS{{Name: section.DNSOwner, TXT: c.DNSTXT}}, section.ContentHex, roots)
			if r.Status != c.Expect {
				t.Fatalf("status %q (%s), want %q", r.Status, r.Reason, c.Expect)
			}
			if c.ExpectReasonContains != nil && !strings.Contains(r.Reason, *c.ExpectReasonContains) {
				t.Fatalf("reason %q does not contain %q", r.Reason, *c.ExpectReasonContains)
			}
			// KeyNotAfter (a Go addition) is the matched key record's na.
			_, na, hasNA := strings.Cut(c.DNSTXT, "; na=")
			if r.Status == "Verified (DNSSEC)" && (r.KeyNotAfter == nil) == hasNA {
				t.Fatalf("KeyNotAfter %v for %q", r.KeyNotAfter, c.DNSTXT)
			}
			if r.KeyNotAfter != nil && strconv.FormatInt(*r.KeyNotAfter, 10) != na {
				t.Fatalf("KeyNotAfter %d, want %s", *r.KeyNotAfter, na)
			}
		})
	}
}
