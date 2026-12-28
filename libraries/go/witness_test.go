package sdpp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWitnessNewestBoundedIndex(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	for _, id := range []string{"ia", "arquivo"} {
		for _, count := range []int{8, 9, 14} {
			t.Run(fmt.Sprintf("%s/%d", id, count), func(t *testing.T) {
				var rows, replays []string
				for i := 1; i <= count; i++ {
					day, original, status := i, v.HTTPSURL, "200"
					switch i {
					case 9:
						day = 8 // hit the server limit even if only eight are unique
					case 12:
						original += "?other"
					case 13:
						status = "404"
					}
					stamp := fmt.Sprintf("202401%02d000000", day)
					if id == "ia" {
						rows = append(rows, fmt.Sprintf(`[%q,%q,%q,"-"]`, stamp, original, status))
					} else {
						rows = append(rows, fmt.Sprintf(`{"timestamp":%q,"url":%q,"status":%s}`, stamp, original, status))
					}
				}
				index := strings.Join(rows, "\n")
				if id == "ia" {
					index = `[["timestamp","original","statuscode","digest"],` + strings.Join(rows, ",") + `]`
				}
				opts := WitnessOptions{IDs: []string{id}, Get: func(_ context.Context, addr string, limit int, at int64) ([]byte, error) {
					if at < 0 {
						u, err := url.Parse(addr)
						if err != nil || limit != 65536 || u.Query().Get("url") != v.HTTPSURL ||
							(id == "ia" && u.Query().Get("limit") != "-9") ||
							(id == "arquivo" && (u.Query().Get("limit") != "9" || u.Query().Get("sort") != "reverse")) {
							t.Error("bad CDX request", addr, limit)
						}
						return []byte(index), nil
					}
					replays = append(replays, time.Unix(at, 0).UTC().Format("02"))
					return []byte(v.HTTPSBody), nil
				}}
				report, err := CheckWitnesses(t.Context(), v.Domain, v.Selector, v.DNSTXT, nil, opts)
				if err != nil || strings.Contains(report.Witnesses[0].Note, "truncated") != (count >= 9) {
					t.Fatal(report, err)
				}
				want := "08 07 06 05 04 03 02 01"
				if count == 14 {
					want = "14 11 10 08 07 06 05 04"
				}
				if strings.Join(replays, " ") != want {
					t.Errorf("replays %v, want %s", replays, want)
				}
			})
		}
	}
}

func TestWitnessOversizeIndex(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	opts := WitnessOptions{IDs: []string{"ia"}, Get: func(context.Context, string, int, int64) ([]byte, error) {
		return []byte("[]" + strings.Repeat(" ", 65535)), nil
	}}
	report, err := CheckWitnesses(t.Context(), v.Domain, v.Selector, v.DNSTXT, nil, opts)
	if err != nil || !strings.Contains(report.Witnesses[0].Note, "size limit") || !strings.Contains(report.Witnesses[0].Note, "truncated") {
		t.Fatal(report, err)
	}
}

func TestUnavailableTrustedPrimary(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	for _, c := range []struct {
		name, state, line string
	}{
		{"matching secure", "secure", v.DNSTXT},
		{"record disagreement", "secure", v.DNSTXT + "; na=1"},
		{"state disagreement", "insecure", v.DNSTXT},
		{"revoked", "secure", "v=SDPP1; a=mldsa87; ph="},
	} {
		t.Run(c.name, func(t *testing.T) {
			lookup := func(_, id string) (Answer, error) {
				switch id {
				case "quad9":
					return Answer{}, ErrResolverUnavailable
				case "dnssb":
					return Answer{TXT: []string{c.line}, State: c.state}, nil
				}
				return Answer{TXT: []string{v.DNSTXT}, State: "secure"}, nil
			}
			a, _, err := agreement(v.DNSOwner, "quad9", lookup)
			switch c.name {
			case "matching secure":
				if !errors.Is(err, ErrResolverUnavailable) || !strings.Contains(err.Error(), "trusted primary") || a.State != "" {
					t.Fatal(a, err)
				}
			case "revoked":
				if err != nil || !slices.Equal(a.TXT, []string{c.line}) {
					t.Fatal(a, err)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), "disagree") {
					t.Fatal(a, err)
				}
			}
		})
	}
}

func TestWitnessPublisherIdentity(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	for _, c := range []struct {
		name, body string
		conflict   bool
	}{
		{"other domain", strings.Replace(v.HTTPSBody, v.Domain, "sub.example.org", 1), true},
		{"other selector", strings.Replace(v.HTTPSBody, "s=key1", "s=key2", 1), true},
		{"unknown algorithm", strings.Replace(v.HTTPSBody, "a=mldsa87", "a=mldsa99", 1), true},
		{"unknown algorithm tombstone", "v=SDPP1; d=example.org; s=key1; a=mldsa99; ph=\n", true},
		{"malformed algorithm", "v=SDPP1; d=example.org; s=key1; a=99; ph=\n", false},
		{"retired", strings.TrimSuffix(v.HTTPSBody, "\n") + "; na=1", true},
		{"tombstone", strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, "", 1), true},
		{"unlabeled", v.DNSTXT, false},
		{"CRLF", strings.TrimSuffix(v.HTTPSBody, "\n") + "\r\n", false},
		{"CRLF tombstone", strings.Replace(v.HTTPSBody, v.KeyFingerprintBase64, "\r", 1), false},
		{"extra tag", v.HTTPSBody + "; d=example.org", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := WitnessOptions{IDs: []string{"ia"}, Get: func(_ context.Context, url string, limit int, at int64) ([]byte, error) {
				if at < 0 {
					return []byte(`[["timestamp","original","statuscode","digest"],["20260101000000","` + v.HTTPSURL + `","200","-"]]`), nil
				}
				if !strings.HasSuffix(url, "id_/"+v.HTTPSURL) || limit != MaxHTTPSKeyFile {
					t.Error("unexpected replay", url, limit)
				}
				return []byte(c.body), nil
			}}
			report, err := CheckWitnesses(t.Context(), v.Domain, v.Selector, v.DNSTXT, nil, opts)
			if err != nil || report.OnRecordSince != nil || (report.Conflict != nil) != c.conflict {
				t.Fatal(report, err)
			}
		})
	}
}

func TestWitnessCases(t *testing.T) {
	var f struct {
		URL, Record    string
		HTTPSRecord    string `json:"https_record"`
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
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "sdpp-witness-cases-02.json"))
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
				if _, err := InspectKeyFile([]byte(r.Body)); err != nil || r.Status != 200 || r.URL != f.URL {
					continue
				}
				rows = append(rows, Witness{ID: r.ID, Observations: []Observation{{At: r.At, Match: line == f.HTTPSRecord}}})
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
		updated, err := AddWitnesses([]byte(v.Record+"\n"), "test.sdpp", func(d, s, ph string) ([]string, error) {
			if d != v.Domain || s != v.Selector || ph != v.KeyFingerprintBase64 {
				t.Fatal("wrong pointer identity")
			}
			return p.Values, nil
		})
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
	f.Indexes.IA = json.RawMessage(strings.ReplaceAll(string(f.Indexes.IA), f.URL, v.HTTPSURL))
	f.Indexes.Arquivo = strings.ReplaceAll(f.Indexes.Arquivo, f.URL, v.HTTPSURL)
	get := func(_ context.Context, addr string, limit int, at int64) ([]byte, error) {
		if strings.Contains(addr, "cdx?") {
			if strings.HasPrefix(addr, "https://arquivo.pt/") {
				return []byte(f.Indexes.Arquivo), nil
			}
			return f.Indexes.IA, nil
		}
		if !strings.HasSuffix(addr, "id_/"+v.HTTPSURL) {
			t.Errorf("unexpected URL: %s", addr)
		}
		return []byte(v.HTTPSBody), nil
	}
	opts := VerifyOptions{Sidecar: []byte(v.Record + "; wit=perma:AB12-CD34\n"),
		LookupProvider: func(string, string) (Answer, error) { return Answer{[]string{v.DNSTXT}, "insecure"}, nil },
		Witness:        WitnessOptions{Get: get, Threshold: new(int64), MinWitnesses: 2},
		FetchHTTPSKey:  func(string, string, string) ([]byte, error) { t.Fatal("unexpected publisher request"); return nil, nil }}
	report, err := Verify(mustHex(t, v.ContentHex), &opts)
	checkReport(t, report, err, []string{StatusVerifiedPublicRecord}, "")
	if *report.Records[0].OnRecordSince != f.Captures["old"].At || !report.Summary("").AllRecordsVerified {
		t.Fatal(report)
	}
	t.Run("Python public record interoperability", func(t *testing.T) {
		req := pyVerify(mustHex(t, v.ContentHex), opts.Sidecar, "", map[string]string{v.DNSOwner: v.DNSTXT}, "")
		req["witness_indexes"] = map[string]any{"ia": f.Indexes.IA, "arquivo": f.Indexes.Arquivo}
		req["witness_url"], req["witness_line"] = v.HTTPSURL, strings.TrimSuffix(v.HTTPSBody, "\n")
		var ref Report
		pyRef(t, req, &ref)
		sameReport(t, "two indexed witnesses and a Perma.cc link", report, &ref)
	})
}
