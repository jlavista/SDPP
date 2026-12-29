package sdpp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

func TestRawWitnessReplay(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	zip := func(plain string, extra int) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if extra > 0 {
			w.Extra = make([]byte, extra)
		}
		if _, err := io.WriteString(w, plain); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	compressed := zip(v.HTTPSBody, 0)
	padding := 8192 - len(compressed) - 2 // gzip extra-field length
	maxBody := strings.Repeat("a", 4096)
	old := dohClient
	t.Cleanup(func() { dohClient = old })
	for _, c := range []struct {
		name, coding string
		wire         []byte
		decoded      bool
		want         string
	}{
		{"identity", "", []byte(v.HTTPSBody), false, v.HTTPSBody},
		{"gzip", "gzip", compressed, false, v.HTTPSBody},
		{"decoded", "gzip", []byte(v.HTTPSBody), true, v.HTTPSBody},
		{"decoded limit", "gzip", zip(maxBody, 0), false, maxBody},
		{"decoded too large", "gzip", zip(maxBody+"a", 0), false, ""},
		{"transparent too large", "", []byte(maxBody + "a"), true, ""},
		{"wire limit", "GZip", zip(v.HTTPSBody, padding), false, v.HTTPSBody},
		{"wire too large", "gzip", zip(v.HTTPSBody, padding+1), false, ""},
		{"truncated", "gzip", compressed[:len(compressed)-1], false, ""},
		{"stacked", "gzip, gzip", compressed, false, ""},
		{"unknown", "br", []byte(v.HTTPSBody), false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dohClient = &http.Client{CheckRedirect: noRedirect, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Accept-Encoding") != "identity" {
					t.Fatal("did not request an identity replay")
				}
				h := http.Header{}
				if c.coding != "" {
					h.Set("Content-Encoding", c.coding)
				}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(c.wire)), Uncompressed: c.decoded}, nil
			})}
			got, err := getWitness(t.Context(), "https://web.archive.org/web/20260101000000id_/"+v.HTTPSURL, MaxHTTPSKeyFile, 1767225600)
			if (err == nil) != (c.want != "") || string(got) != c.want {
				t.Fatalf("got %d bytes, %v; want %d bytes", len(got), err, len(c.want))
			}
		})
	}
}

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
	tombstone := `{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}` + "\n"
	unknown := `{"v":"SDPP1","d":"example.org","s":"key1","a":"other","p":"YWJj","ph":"` + abcPH + `"}` + "\n"
	for _, c := range []struct {
		name, body string
		conflict   bool
	}{
		{"other domain", strings.Replace(v.HTTPSBody, v.Domain, "sub.example.org", 1), true},
		{"other selector", strings.Replace(v.HTTPSBody, v.Selector, "key2", 1), true},
		{"unknown algorithm", unknown, true},
		{"unknown algorithm bad digest", strings.Replace(unknown, "YWJj", "YWJk", 1), false},
		{"unknown algorithm empty key", strings.Replace(unknown, "YWJj", "", 1), false},
		{"unknown algorithm tombstone", strings.Replace(tombstone, "mldsa87", "mldsa99", 1), true},
		{"malformed algorithm", strings.Replace(tombstone, "mldsa87", "99", 1), false},
		{"retired", strings.Replace(v.HTTPSBody, `}`, `,"na":1}`, 1), true},
		{"tombstone", tombstone, true},
		{"no LF", strings.TrimSuffix(v.HTTPSBody, "\n"), false},
		{"unlabeled", v.DNSTXT, false},
		{"CRLF", strings.TrimSuffix(v.HTTPSBody, "\n") + "\r\n", false},
		{"CRLF tombstone", strings.Replace(tombstone, "\n", "\r\n", 1), false},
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
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "sdpp-witness-cases-03.json"))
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
				if _, err := parsePublicFile([]byte(r.Body), true); err != nil || r.Status != 200 || r.URL != f.URL {
					continue
				}
				rows = append(rows, Witness{ID: r.ID, Observations: []Observation{{At: r.At, Match: r.Body == f.HTTPSRecord+"\n"}}})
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
				a.TXT = []string{v.DNSTXT + "; na=1"}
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
	if f.URL != v.HTTPSURL || f.Record != v.DNSTXT || f.HTTPSRecord+"\n" != v.HTTPSBody {
		t.Fatal("witness fixture does not describe the signed vector")
	}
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
