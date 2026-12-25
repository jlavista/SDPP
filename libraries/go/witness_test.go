package sdpp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWitnessCases(t *testing.T) {
	var f struct {
		URL, Record    string
		Now, Threshold int64
		Captures       map[string]struct {
			ID, URL, Body string
			Status        int
			At            int64
		}
		Cases []struct {
			ID, Expected             string
			Captures                 []string
			MinWitnesses             int
			OnRecordSince, FirstSeen *int64
			Recent                   bool
		}
		DNS []struct {
			Answers  []string
			Expected string
			Witness  bool
		}
		Pointers []struct {
			Values []string
			Valid  bool
		}
		Indexes struct {
			IA      json.RawMessage
			Arquivo string
		}
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "sdpp-witness-cases-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			var rows []Witness
			for _, name := range c.Captures {
				r := f.Captures[name]
				line := strings.TrimSuffix(r.Body, "\n")
				if _, ok, err := parseKeyRecord(line); !ok || err != nil || r.Status != 200 || r.URL != f.URL {
					continue
				}
				rows = append(rows, Witness{ID: r.ID, Observations: []Observation{{At: r.At, Match: line == f.Record}}})
			}
			got := assessWitnesses(rows, f.Now, f.Threshold, c.MinWitnesses)
			if !reflect.DeepEqual(got.OnRecordSince, c.OnRecordSince) || got.Recent != c.Recent || (got.Conflict != nil) != (c.Expected == StatusUnableToVerify) ||
				(c.FirstSeen != nil && !reflect.DeepEqual(got.FirstSeen, c.FirstSeen)) {
				t.Fatalf("wrong timeline: %+v", got)
			}
		})
	}
	v := vectorByID(t, "mldsa87-detached")
	for _, p := range f.Pointers {
		updated, err := AddWitnesses([]byte(v.Record+"\n"), "test.sdpp", func(string, string) ([]string, error) { return p.Values, nil })
		if (err == nil) != p.Valid {
			t.Fatalf("pointer %q: %v", p.Values, err)
		}
		if err == nil {
			r, err := ParseRecord(strings.TrimSuffix(string(updated), "\n"))
			if err != nil || !signatureValid(r, "detached") {
				t.Fatal("adding pointers changed signed bytes")
			}
		}
	}
	for _, c := range f.DNS {
		var contacted atomic.Bool
		opts := VerifyOptions{Sidecar: []byte(v.Record + "\n"), LookupProvider: func(name, id string) (Answer, error) {
			r := c.Answers[slices.Index(ResolverNames, id)]
			a := Answer{[]string{v.DNSTXT}, "insecure"}
			switch r {
			case "timeout":
				return Answer{}, ErrResolverUnavailable
			case "revoked":
				a.TXT = []string{"v=SDPP1; a=mldsa87; ph="}
			case "changed":
				a.TXT = []string{f.Record}
			case "indeterminate", "secure":
				a.State = r
			}
			return a, nil
		}, Witness: WitnessOptions{Get: func(context.Context, string, int, int64) ([]byte, error) {
			contacted.Store(true)
			return nil, errors.New("offline")
		}}}
		report, err := Verify(mustHex(t, v.ContentHex), &opts)
		checkReport(t, report, err, []string{c.Expected}, "")
		if contacted.Load() != c.Witness || report.HTTPSLookups != 0 || IsVerified(report) != strings.HasPrefix(c.Expected, "Verified") {
			t.Errorf("unexpected lookups or success: %+v", report)
		}
	}
	get := func(_ context.Context, addr string, limit int, at int64) ([]byte, error) {
		if strings.Contains(addr, "cdx?") {
			if strings.HasPrefix(addr, "https://arquivo.pt/") {
				return []byte(f.Indexes.Arquivo), nil
			}
			return f.Indexes.IA, nil
		}
		if !strings.HasSuffix(addr, "id_/"+f.URL) {
			t.Errorf("unexpected URL: %s", addr)
		}
		return []byte(v.DNSTXT + "\n"), nil
	}
	opts := VerifyOptions{Sidecar: []byte(v.Record + "; wit=perma:AB12-CD34\n"),
		LookupProvider: func(string, string) (Answer, error) { return Answer{[]string{v.DNSTXT}, "insecure"}, nil },
		Witness:        WitnessOptions{Get: get, Threshold: new(int64), MinWitnesses: 2},
		FetchHTTPSKey:  func(string, string) ([]byte, error) { t.Fatal("unexpected publisher request"); return nil, nil }}
	report, err := Verify(mustHex(t, v.ContentHex), &opts)
	checkReport(t, report, err, []string{StatusVerifiedPublicRecord}, "")
	if *report.Records[0].OnRecordSince != f.Captures["old"].At || !report.Summary("").AllRecordsVerified {
		t.Fatal(report)
	}
	t.Run("Python public record interoperability", func(t *testing.T) {
		req := pyVerify(mustHex(t, v.ContentHex), opts.Sidecar, "", map[string]string{v.DNSOwner: v.DNSTXT}, "")
		req["witness_indexes"] = map[string]any{"ia": f.Indexes.IA, "arquivo": f.Indexes.Arquivo}
		req["witness_url"], req["witness_line"] = f.URL, v.DNSTXT
		var ref Report
		pyRef(t, req, &ref)
		sameReport(t, "two indexed witnesses and a Perma.cc link", report, &ref)
	})
}
