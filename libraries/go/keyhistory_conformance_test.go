package sdpp

// Conformance (libraries/API.md "Conformance", item 6): fixtures/sdpp-keyhistory-vectors-00.json, consumed
// as python/tests/test_conformance_keyhistory.py does. The fixture's "sections" object defines each check.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// khFinding is a finding as the fixture compares it: (index or selector, level, code), never text.
type khFinding struct {
	Index    *int    `json:"index"`
	Selector *string `json:"selector,omitempty"`
	Level    string  `json:"level"`
	Code     string  `json:"code"`
}

type khEntry struct {
	Event         string  `json:"event"`
	Selector      string  `json:"selector"`
	Algorithm     string  `json:"algorithm"`
	Time          int64   `json:"time"`
	NotAfter      *int64  `json:"not_after"`
	Root          bool    `json:"root"`
	Endorser      *string `json:"endorser"`
	DigestBase64  string  `json:"digest_base64"`
	LogMessageHex string  `json:"log_message_hex"`
}

type khKey struct {
	Selector             string  `json:"selector"`
	Algorithm            string  `json:"algorithm"`
	KeyFingerprintBase64 string  `json:"key_fingerprint_base64"`
	Root                 bool    `json:"root"`
	Added                int     `json:"added"`
	EndorsedBy           *string `json:"endorsed_by"`
	Anchor               int     `json:"anchor"`
	NotAfter             *int64  `json:"not_after"`
	Revoked              *int    `json:"revoked"`
}

// khReport is the Python test's report_json.
type khReport struct {
	Valid    bool        `json:"valid"`
	Entries  []khEntry   `json:"entries"`
	Keys     []khKey     `json:"keys"`
	Findings []khFinding `json:"findings"`
}

type khDNS struct {
	Name string `json:"name"`
	TXT  string `json:"txt"`
}

type khSlice struct {
	History string `json:"history"`
	Count   int    `json:"count"`
}

type khVectors struct {
	fixtureHeader
	Domain   string            `json:"domain"`
	Sections map[string]string `json:"sections"`
	Keys     []struct {
		ID                   string `json:"id"`
		Algorithm            string `json:"algorithm"`
		SeedHex              string `json:"seed_hex"`
		PrivateKeyPEM        string `json:"private_key_pem"`
		PublicKeyBase64      string `json:"public_key_base64"`
		KeyFingerprintBase64 string `json:"key_fingerprint_base64"`
		DNSTXT               string `json:"dns_txt"`
	} `json:"keys"`
	Histories []struct {
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Domain      string   `json:"domain"`
		Lines       []string `json:"lines"`
		Expect      struct {
			khReport
			Pointer string `json:"pointer"`
		} `json:"expect"`
	} `json:"histories"`
	Invalid []struct {
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Domain      string   `json:"domain"`
		History     *string  `json:"history"`
		Count       int      `json:"count"`
		Append      []string `json:"append"`
		Expect      struct {
			Valid    bool        `json:"valid"`
			Index    *int        `json:"index"`
			Code     string      `json:"code"`
			Entries  int         `json:"entries"`
			Findings []khFinding `json:"findings"`
		} `json:"expect"`
		ExpectSummary string `json:"expect_summary"`
	} `json:"invalid"`
	Framing []struct {
		ID          string  `json:"id"`
		Description string  `json:"description"`
		DataBase64  *string `json:"data_base64"`
		History     *string `json:"history"`
		Generate    *struct {
			LineLength int `json:"line_length"`
			Lines      int `json:"lines"`
		} `json:"generate"`
		ExpectLines    *int        `json:"expect_lines"`
		ExpectFindings []khFinding `json:"expect_findings"`
		ExpectSummary  string      `json:"expect_summary"`
	} `json:"framing"`
	Summaries []struct {
		History  string `json:"history"`
		Selector string `json:"selector"`
		Key      string `json:"key"`
		Expect   string `json:"expect"`
	} `json:"summaries"`
	DNS []struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		History     string `json:"history"`
		DNS         []struct {
			Selector string  `json:"selector"`
			TXT      *string `json:"txt"`
		} `json:"dns"`
		Expect []khFinding `json:"expect"`
	} `json:"dns"`
	Pointers struct {
		ContentHex string  `json:"content_hex"`
		RecordTime int64   `json:"record_time"`
		DNS        []khDNS `json:"dns"`
		Cases      []struct {
			ID           string      `json:"id"`
			Description  string      `json:"description"`
			History      string      `json:"history"`
			Record       string      `json:"record"`
			Expect       []khFinding `json:"expect"`
			ExpectStatus string      `json:"expect_status"`
		} `json:"cases"`
	} `json:"pointers"`
	Divergence []struct {
		ID          string  `json:"id"`
		Description string  `json:"description"`
		Pinned      khSlice `json:"pinned"`
		Current     khSlice `json:"current"`
		Expect      *int    `json:"expect"`
	} `json:"divergence"`
	Forks []struct {
		ID          string     `json:"id"`
		Description string     `json:"description"`
		Lines       []string   `json:"lines"`
		Expect      [][]string `json:"expect"`
	} `json:"forks"`
	Builders []struct {
		ID             string      `json:"id"`
		Description    string      `json:"description"`
		History        string      `json:"history"`
		Count          int         `json:"count"`
		Operation      string      `json:"operation"`
		Selector       string      `json:"selector"`
		Key            *string     `json:"key"`
		Time           int64       `json:"time"`
		Root           bool        `json:"root"`
		NotAfter       *int64      `json:"not_after"`
		Endorser       *string     `json:"endorser"`
		ExpectError    *string     `json:"expect_error"`
		ExpectUnsigned *string     `json:"expect_unsigned"`
		ExpectFindings []khFinding `json:"expect_findings"`
	} `json:"builders"`
	URLs struct {
		Domain       string `json:"domain"`
		HistoryURL   string `json:"history_url"`
		SubmitterURL string `json:"submitter_url"`
		Proofs       []struct {
			Index int    `json:"index"`
			URL   string `json:"url"`
		} `json:"proofs"`
		InvalidProofIndexes []int `json:"invalid_proof_indexes"`
	} `json:"urls"`
	SigningInputs struct {
		History  string `json:"history"`
		Index    int    `json:"index"`
		Unsigned string `json:"unsigned"`
		Inputs   []struct {
			Role string `json:"role"`
			Hex  string `json:"hex"`
		} `json:"inputs"`
	} `json:"signing_inputs"`
	LogMessageRejects      []string `json:"log_message_rejects"`
	LogMessageRejectLength int      `json:"log_message_reject_length"`
	EvidenceTail           struct {
		BaseRecord string  `json:"base_record"`
		ContentHex string  `json:"content_hex"`
		DNS        []khDNS `json:"dns"`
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

func khFindings(found []HistoryFinding) []khFinding {
	out := []khFinding{}
	for _, f := range found {
		g := khFinding{Level: f.Level, Code: f.Code}
		if f.Selector != "" {
			selector := f.Selector
			g.Selector = &selector
		} else {
			g.Index = f.Index
		}
		out = append(out, g)
	}
	return out
}

func khOptional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func khReportOf(t *testing.T, r *HistoryReport) khReport {
	t.Helper()
	out := khReport{Valid: r.Valid(), Entries: []khEntry{}, Keys: []khKey{}, Findings: khFindings(r.Findings)}
	for _, e := range r.Entries {
		message, err := HistoryLogMessage(e.Line)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512([]byte(e.Line))
		if !bytes.Equal(e.Digest(), digest[:]) {
			t.Fatalf("Digest of entry %q", e.Line)
		}
		out.Entries = append(out.Entries, khEntry{Event: e.Event, Selector: e.Selector, Algorithm: e.Algorithm,
			Time: e.Time, NotAfter: e.NotAfter, Root: e.Root, Endorser: khOptional(e.Endorser),
			DigestBase64: base64.StdEncoding.EncodeToString(digest[:]), LogMessageHex: hex.EncodeToString(message)})
	}
	for _, k := range r.Keys {
		out.Keys = append(out.Keys, khKey{Selector: k.Selector, Algorithm: k.Algorithm,
			KeyFingerprintBase64: base64.StdEncoding.EncodeToString(k.KeyFingerprint), Root: k.Root, Added: k.Added,
			EndorsedBy: khOptional(k.EndorsedBy), Anchor: k.Anchor, NotAfter: k.NotAfter, Revoked: k.Revoked})
	}
	return out
}

// sameJSON compares got and want through their JSON encodings.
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

func khFrame(lines []string) []byte {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
	return []byte(b.String())
}

// khHead is Python's lines[:count] as a new slice.
func khHead(lines []string, count int) []string {
	return append([]string{}, lines[:min(max(count, 0), len(lines))]...)
}

// khVerify verifies one detached record over content with DNSSEC-secure answers from dns; the HTTPS key
// fetch must never be called.
func khVerify(t *testing.T, line string, dns []khDNS, contentHex string, tsaRoots []byte) Result {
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

func TestFixtureKeyHistory(t *testing.T) {
	var v khVectors
	readFixture(t, "sdpp-keyhistory-vectors-00.json", &v)
	if len(v.Sections) != 15 || len(v.Histories) == 0 || len(v.Invalid) == 0 || len(v.Builders) == 0 {
		t.Fatalf("unexpected key history vectors: %d sections", len(v.Sections))
	}

	private := map[string]*PrivateKey{}
	publicKeys := map[string][]byte{}
	for _, item := range v.Keys {
		key, err := NewPrivateKey(item.Algorithm, mustHex(t, item.SeedHex))
		if err != nil {
			t.Fatal(err)
		}
		private[item.ID] = key
		publicKeys[item.ID] = mustB64(t, item.PublicKeyBase64)
	}
	public := func(t *testing.T, name string) []byte {
		t.Helper()
		if p, ok := publicKeys[name]; ok {
			return p
		}
		t.Fatalf("no key %q", name)
		return nil
	}
	histories := map[string]int{}
	for i, h := range v.Histories {
		histories[h.ID] = i
	}
	invalid := map[string]int{}
	for i, c := range v.Invalid {
		invalid[c.ID] = i
	}
	// linesOf is the Python test's lines_of: a valid history's lines, or an invalid case's base history
	// cut to count with its lines appended ("" is no history).
	var linesOf func(t *testing.T, name string) []string
	linesOf = func(t *testing.T, name string) []string {
		t.Helper()
		if name == "" {
			return []string{}
		}
		if i, ok := histories[name]; ok {
			return append([]string{}, v.Histories[i].Lines...)
		}
		i, ok := invalid[name]
		if !ok {
			t.Fatalf("no history %q", name)
		}
		c := v.Invalid[i]
		base := ""
		if c.History != nil {
			base = *c.History
		}
		return append(khHead(linesOf(t, base), c.Count), c.Append...)
	}
	domainOf := func(t *testing.T, name string) string {
		if i, ok := histories[name]; ok {
			return v.Histories[i].Domain
		}
		if i, ok := invalid[name]; ok {
			return v.Invalid[i].Domain
		}
		t.Fatalf("no history %q", name)
		return ""
	}
	reportOf := func(t *testing.T, name string) *HistoryReport {
		t.Helper()
		report, err := VerifyHistory(linesOf(t, name), domainOf(t, name))
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	summaryOf := func(t *testing.T, report *HistoryReport, selector, key string) string {
		t.Helper()
		return HistoryKeySummary(report, selector, public(t, key))
	}

	for _, item := range v.Keys {
		t.Run("keys/"+item.ID, func(t *testing.T) {
			key := private[item.ID]
			loaded, err := LoadPrivateKey([]byte(item.PrivateKeyPEM), nil)
			if err != nil {
				t.Fatal(err)
			}
			pub := public(t, item.ID)
			if !bytes.Equal(key.PublicKey(), pub) || !bytes.Equal(PublicKey(loaded), pub) {
				t.Fatal("public key differs")
			}
			if key.Algorithm() != item.Algorithm || loaded.Algorithm() != item.Algorithm {
				t.Fatalf("algorithm %s", key.Algorithm())
			}
			if pem, err := ExportPrivateKey(key, nil); err != nil || pem != item.PrivateKeyPEM {
				t.Fatalf("ExportPrivateKey: %v", err)
			}
			if fp, err := KeyFingerprint(pub); err != nil || fp != item.KeyFingerprintBase64 {
				t.Fatalf("KeyFingerprint %q, %v", fp, err)
			}
			if txt, err := DNSTXTRecord(pub); err != nil || txt != item.DNSTXT {
				t.Fatalf("DNSTXTRecord %q, %v", txt, err)
			}
		})
	}

	for _, h := range v.Histories {
		t.Run("histories/"+h.ID, func(t *testing.T) {
			report, err := VerifyHistory(h.Lines, h.Domain)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, "VerifyHistory", khReportOf(t, report), h.Expect.khReport)
			read, err := ReadHistory(khFrame(h.Lines), h.Domain)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, "ReadHistory", khReportOf(t, read), h.Expect.khReport)
			if pointer, err := HistoryPointer(h.Lines); err != nil || pointer != h.Expect.Pointer {
				t.Fatalf("HistoryPointer %q, %v", pointer, err)
			}
			if lines, err := SplitHistory(khFrame(h.Lines)); err != nil || !slices.Equal(lines, h.Lines) {
				t.Fatalf("SplitHistory: %v", err)
			}
		})
	}

	for _, c := range v.Invalid {
		t.Run("invalid/"+c.ID, func(t *testing.T) {
			lines := linesOf(t, c.ID)
			report, err := VerifyHistory(lines, c.Domain)
			if err != nil {
				t.Fatal(err)
			}
			e := report.Error()
			if report.Valid() != c.Expect.Valid || e == nil || e.Code != c.Expect.Code {
				t.Fatalf("error %+v, want %s", e, c.Expect.Code)
			}
			sameJSON(t, "error index", e.Index, c.Expect.Index)
			if len(report.Entries) != c.Expect.Entries {
				t.Fatalf("%d entries, want %d", len(report.Entries), c.Expect.Entries)
			}
			sameJSON(t, "findings", khFindings(report.Findings), c.Expect.Findings)
			if got := summaryOf(t, report, "key1", "key1"); got != c.ExpectSummary {
				t.Fatalf("summary %q, want %q", got, c.ExpectSummary)
			}
			if len(lines) > 0 {
				read, err := ReadHistory(khFrame(lines), c.Domain)
				if err != nil {
					t.Fatal(err)
				}
				sameJSON(t, "ReadHistory", khReportOf(t, read), khReportOf(t, report))
			}
		})
	}

	for _, c := range v.Framing {
		t.Run("framing/"+c.ID, func(t *testing.T) {
			var data []byte
			switch {
			case c.DataBase64 != nil:
				data = mustB64(t, *c.DataBase64)
			case c.History != nil:
				data = khFrame(linesOf(t, *c.History))
			default:
				line := append(bytes.Repeat([]byte("x"), c.Generate.LineLength), '\n')
				data = bytes.Repeat(line, c.Generate.Lines)
			}
			lines, err := SplitHistory(data)
			if c.ExpectLines == nil {
				var he *HistoryError
				if !errors.As(err, &he) || !errors.Is(err, ErrHistory) || he.Code != "malformed" || he.Index != nil {
					t.Fatalf("SplitHistory: %v", err)
				}
			} else if err != nil || len(lines) != *c.ExpectLines {
				t.Fatalf("SplitHistory: %d lines, %v", len(lines), err)
			}
			report, err := ReadHistory(data, v.Domain)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, "findings", khFindings(report.Findings), c.ExpectFindings)
			if got := summaryOf(t, report, "key1", "key1"); got != c.ExpectSummary {
				t.Fatalf("summary %q, want %q", got, c.ExpectSummary)
			}
		})
	}

	for _, c := range v.Summaries {
		t.Run(fmt.Sprintf("summaries/%s-%s-%s", c.History, c.Selector, c.Key), func(t *testing.T) {
			if got := summaryOf(t, reportOf(t, c.History), c.Selector, c.Key); got != c.Expect {
				t.Fatalf("summary %q, want %q", got, c.Expect)
			}
		})
	}

	for _, c := range v.DNS {
		t.Run("dns/"+c.ID, func(t *testing.T) {
			dns := map[string]*string{}
			for _, item := range c.DNS {
				dns[item.Selector] = item.TXT
			}
			sameJSON(t, "CompareHistoryDNS", khFindings(CompareHistoryDNS(reportOf(t, c.History), dns)), c.Expect)
		})
	}

	for _, c := range v.Pointers.Cases {
		t.Run("pointers/"+c.ID, func(t *testing.T) {
			section := v.Pointers
			record, err := ParseRecord(c.Record)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, "CheckHistoryPointer", khFindings(CheckHistoryPointer(reportOf(t, c.History), record)), c.Expect)
			digest := sha512.Sum512(mustHex(t, section.ContentHex))
			if record.Time != section.RecordTime || !bytes.Equal(record.Digest, digest[:]) {
				t.Fatal("record time or digest")
			}
			if r := khVerify(t, c.Record, section.DNS, section.ContentHex, nil); r.Status != c.ExpectStatus {
				t.Fatalf("status %q (%s), want %q", r.Status, r.Reason, c.ExpectStatus)
			}
		})
	}

	t.Run("signing-with-a-pointer", func(t *testing.T) {
		pointer, err := HistoryPointer(linesOf(t, "rotation"))
		if err != nil {
			t.Fatal(err)
		}
		line, err := SignDetached(mustHex(t, v.Pointers.ContentHex), "example.org", "key3", private["key3"],
			&SignOptions{HistoryPointer: pointer})
		if err != nil {
			t.Fatal(err)
		}
		want := "; kh=" + v.Histories[histories["rotation"]].Expect.Pointer + "\n"
		if !strings.HasSuffix(string(line), want) {
			t.Fatalf("record %q does not end in %q", line, want)
		}
		if _, err := SignDetached([]byte("x"), "example.org", "key3", private["key3"], &SignOptions{HistoryPointer: "AAAA"}); err == nil {
			t.Fatal("accepted the history pointer AAAA")
		}
	})

	for _, c := range v.Divergence {
		t.Run("divergence/"+c.ID, func(t *testing.T) {
			pinned := khHead(linesOf(t, c.Pinned.History), c.Pinned.Count)
			current := khHead(linesOf(t, c.Current.History), c.Current.Count)
			index, ok := HistoryDivergence(pinned, current)
			switch {
			case c.Expect == nil && ok:
				t.Fatalf("divergence at %d, want none", index)
			case c.Expect != nil && (!ok || index != *c.Expect):
				t.Fatalf("divergence %d, %v, want %d", index, ok, *c.Expect)
			}
		})
	}

	resolve := func(t *testing.T, ref string) string {
		t.Helper()
		i := strings.LastIndex(ref, ":")
		lines := linesOf(t, ref[:i])
		index, err := strconv.Atoi(ref[i+1:])
		if err != nil {
			t.Fatal(err)
		}
		if index < 0 {
			index += len(lines)
		}
		return lines[index]
	}
	for _, c := range v.Forks {
		t.Run("forks/"+c.ID, func(t *testing.T) {
			var lines []string
			for _, ref := range c.Lines {
				lines = append(lines, resolve(t, ref))
			}
			found, err := FindHistoryForks(lines)
			if err != nil {
				t.Fatal(err)
			}
			want := [][]string{}
			for _, group := range c.Expect {
				var resolved []string
				for _, ref := range group {
					resolved = append(resolved, resolve(t, ref))
				}
				want = append(want, resolved)
			}
			sameJSON(t, "FindHistoryForks", found, want)
		})
	}

	for _, c := range v.Builders {
		t.Run("builders/"+c.ID, func(t *testing.T) {
			lines := khHead(linesOf(t, c.History), c.Count)
			var by *HistoryEndorser
			if c.Endorser != nil {
				by = &HistoryEndorser{Selector: *c.Endorser, Key: private[*c.Endorser]}
			}
			when := c.Time
			run := func() (string, error) {
				switch c.Operation {
				case HistoryEventAdd:
					return HistoryAdd(lines, v.Domain, c.Selector, private[*c.Key],
						&HistoryOptions{Time: &when, Endorser: by, Root: c.Root, NotAfter: c.NotAfter})
				case HistoryEventRetire:
					return HistoryRetire(lines, v.Domain, c.Selector, *c.NotAfter, &HistoryOptions{Time: &when, Endorser: by})
				}
				return HistoryRevoke(lines, v.Domain, c.Selector, &HistoryOptions{Time: &when, Endorser: by})
			}
			line, err := run()
			if c.ExpectError != nil {
				var he *HistoryError
				if !errors.As(err, &he) || he.Code != *c.ExpectError {
					t.Fatalf("error %v, want code %s", err, *c.ExpectError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			u := *c.ExpectUnsigned
			switch {
			case c.Operation == HistoryEventAdd:
				if !strings.HasPrefix(line, u+"; pb=") || strings.Contains(line, "; ob=") != (by != nil) {
					t.Fatalf("entry %q", line)
				}
			case by != nil:
				if !strings.HasPrefix(line, u+"; ob=") {
					t.Fatalf("entry %q", line)
				}
			case line != u:
				t.Fatalf("entry %q, want %q", line, u)
			}
			entry, err := ParseHistoryEntry(line)
			if err != nil || entry.Unsigned != u {
				t.Fatalf("ParseHistoryEntry: %v", err)
			}
			report, err := VerifyHistory(append(lines, line), v.Domain)
			if err != nil || !report.Valid() {
				t.Fatalf("appended history invalid: %+v, %v", report.Error(), err)
			}
			sameJSON(t, "findings", khFindings(report.Findings), c.ExpectFindings)
		})
	}

	t.Run("urls", func(t *testing.T) {
		u := v.URLs
		if got, err := HistoryURL(u.Domain); err != nil || got != u.HistoryURL {
			t.Fatalf("HistoryURL %q, %v", got, err)
		}
		if got, err := HistorySubmitterURL(u.Domain); err != nil || got != u.SubmitterURL {
			t.Fatalf("HistorySubmitterURL %q, %v", got, err)
		}
		for _, p := range u.Proofs {
			if got, err := HistoryProofURL(u.Domain, p.Index); err != nil || got != p.URL {
				t.Fatalf("HistoryProofURL(%d) %q, %v", p.Index, got, err)
			}
		}
		for _, index := range u.InvalidProofIndexes {
			if _, err := HistoryProofURL(u.Domain, index); err == nil {
				t.Fatalf("HistoryProofURL accepted %d", index)
			}
		}
	})

	t.Run("signing-inputs", func(t *testing.T) {
		s := v.SigningInputs
		line := linesOf(t, s.History)[s.Index]
		entry, err := ParseHistoryEntry(line)
		if err != nil || entry.Unsigned != s.Unsigned {
			t.Fatalf("ParseHistoryEntry: %v", err)
		}
		pb, _, _ := strings.Cut(strings.SplitN(line, "; pb=", 2)[1], "; ob=")
		signatures := map[string][]byte{HistoryRolePOP: mustB64(t, pb), HistoryRoleEndorse: entry.Endorsement}
		signers := map[string]string{HistoryRolePOP: entry.Selector, HistoryRoleEndorse: entry.Endorser}
		if len(s.Inputs) != 2 {
			t.Fatalf("%d inputs", len(s.Inputs))
		}
		for _, item := range s.Inputs {
			data := mustHex(t, item.Hex)
			if got, err := HistorySigningInput(item.Role, s.Unsigned); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("HistorySigningInput(%s): %v", item.Role, err)
			}
			key := private[signers[item.Role]]
			if err := mldsa.Verify(key.sk.PublicKey(), data, signatures[item.Role], nil); err != nil {
				t.Fatalf("%s signature: %v", item.Role, err)
			}
		}
		if _, err := HistorySigningInput("other", s.Unsigned); err == nil {
			t.Fatal("HistorySigningInput accepted the role other")
		}
	})

	t.Run("log-message-rejects", func(t *testing.T) {
		for _, value := range append(v.LogMessageRejects, strings.Repeat("x", v.LogMessageRejectLength)) {
			if _, err := HistoryLogMessage(value); err == nil {
				t.Fatalf("HistoryLogMessage accepted %.20q", value)
			}
		}
	})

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
			if r := khVerify(t, line, section.DNS, section.ContentHex, nil); r.Status != c.ExpectStatus {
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
			r := khVerify(t, record, []khDNS{{Name: section.DNSOwner, TXT: c.DNSTXT}}, section.ContentHex, roots)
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
