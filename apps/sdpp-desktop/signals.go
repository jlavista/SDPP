package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// marshalPlain is json.Marshal without HTML escaping, like printJSON.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// signedRecords returns the record behind each of count verification results, or nil where it
// cannot be read.
func signedRecords(data, sidecar []byte, name string, results []sdpp.Result) []*sdpp.Record {
	count := len(results)
	records := make([]*sdpp.Record, count)
	payload := sidecar
	if payload == nil {
		found, err := sdpp.ExtractEmbedded(data, name)
		if err != nil || found == nil {
			return records
		}
		payload = found.Payload
	}
	if payload == nil {
		return records
	}
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil || len(lines) != count {
		return records
	}
	for i, line := range lines {
		if !sdpp.VerifiedStatus(results[i].Status) && results[i].Status != sdpp.StatusRevoked {
			continue
		}
		if r, err := sdpp.ParseRecord(line); err == nil {
			records[i] = r
		}
	}
	return records
}

func reasonText(err error) string {
	if msg := errorMessage(err); msg != "" {
		return msg
	}
	return "error"
}

type registrationRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Level string `json:"level,omitempty"`
}

func plainRows(rows []registrationRow) [][2]string {
	out := make([][2]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, [2]string{r.Label, r.Value})
	}
	return out
}

// A nil fetch uses the network.
type signalFetch struct {
	url func(url string, limit int, accept string) ([]byte, error)
}

// rdap is the fetch of checkRegistration: IANA's bootstrap registry is asked for as JSON and RDAP responses as
// RDAP, and each URL is fetched once (a failure too).
func (f signalFetch) rdap() func(url string, limit int) ([]byte, error) {
	get := f.url
	if get == nil {
		get = fetchURL
	}
	type fetched struct {
		body []byte
		err  error
	}
	cache := map[string]fetched{}
	return func(u string, limit int) ([]byte, error) {
		got, ok := cache[u]
		if !ok {
			accept := "application/rdap+json"
			if u == rdapBootstrapURL {
				accept = "application/json"
			}
			got.body, got.err = get(u, limit, accept)
			cache[u] = got
		}
		return got.body, got.err
	}
}

func signalNote(age bool, above string) string {
	if age {
		return "Domain age is informational: it never changes " + above + "."
	}
	return ""
}

// signalRows labels the first of texts; texts that start with "WARNING: " have the warning level.
func signalRows(label string, texts []string) []registrationRow {
	rows := make([]registrationRow, 0, len(texts))
	for i, text := range texts {
		row := registrationRow{Value: text}
		if i == 0 {
			row.Label = label
		}
		if strings.HasPrefix(text, "WARNING: ") {
			row.Level = "warning"
		}
		rows = append(rows, row)
	}
	return rows
}

// ago is ", <age>" for a time before now, else "".
func ago(now, t int64) string {
	if age := ageText(now - t); age != "" {
		return ", " + age
	}
	return ""
}

func dayText(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02") }

// orderedJSON writes a JSON object with its keys in order (json.Marshal sorts map keys).
func orderedJSON(keys []string, value func(string) any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, key := range keys {
		k, err := marshalPlain(key)
		if err != nil {
			return nil, err
		}
		v, err := marshalPlain(value(key))
		if err != nil {
			return nil, err
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func registrationTexts(r *registrationCheck, now int64) []string {
	switch {
	case r.status == "not-applicable":
		return []string{"not applicable: " + r.reason}
	case r.status == "unavailable" || r.registered == nil:
		return []string{"unavailable (" + r.reason + ")"}
	}
	texts := []string{fmt.Sprintf("%s registered %s%s (RDAP: %s)", r.registrable, dayText(*r.registered),
		ago(now, *r.registered), pyHostname(r.source))}
	for _, f := range registrationFindings(r, now) {
		texts = append(texts, "WARNING: "+f)
	}
	return texts
}

// registrationJSON is a registration in the JSON output (with what its rows need).
type registrationJSON struct {
	Domain      string   `json:"domain"`
	Registrable *string  `json:"registrable"`
	Status      string   `json:"status"`
	Registered  *int64   `json:"registered"`
	Source      *string  `json:"source"`
	Reason      *string  `json:"reason"`
	Findings    []string `json:"findings"`

	check *registrationCheck
	now   int64
}

func newRegistrationJSON(r *registrationCheck, now int64) *registrationJSON {
	return &registrationJSON{Domain: r.domain, Registrable: strPtr(r.registrable), Status: r.status,
		Registered: r.registered, Source: strPtr(r.source), Reason: strPtr(r.reason),
		Findings: registrationFindings(r, now), check: r, now: now}
}

// rows are the domain age rows (none for nil).
func (r *registrationJSON) rows() []registrationRow {
	if r == nil {
		return nil
	}
	return signalRows("Domain age", registrationTexts(r.check, r.now))
}

// domainRegistrations holds the registration of each signing domain, in the order the domains were met
// (verify --registration).
type domainRegistrations struct {
	domains []string
	checks  map[string]*registrationCheck
	now     int64
}

// fetchRegistrations looks up when the registrable domain of each signing domain of records was registered;
// IANA's bootstrap registry is fetched once.
func fetchRegistrations(records []*sdpp.Record, fetch signalFetch, now int64) *domainRegistrations {
	get := fetch.rdap()
	d := &domainRegistrations{checks: map[string]*registrationCheck{}, now: now}
	for _, r := range records {
		if r == nil || d.checks[r.Domain] != nil {
			continue
		}
		d.domains = append(d.domains, r.Domain)
		d.checks[r.Domain] = checkRegistration(r.Domain, get, now, nil)
	}
	return d
}

func (d *domainRegistrations) registration(domain string) *registrationJSON {
	return newRegistrationJSON(d.checks[domain], d.now)
}

// rows are the domain age rows of a verified record (none when its domain was not looked up).
func (d *domainRegistrations) rows(r *sdpp.Record) []registrationRow {
	if d == nil || r == nil || d.checks[r.Domain] == nil {
		return nil
	}
	return d.registration(r.Domain).rows()
}

// MarshalJSON writes the "registrations" object of verify --registration --json, with the domains in order.
func (d *domainRegistrations) MarshalJSON() ([]byte, error) {
	return orderedJSON(d.domains, func(domain string) any { return d.registration(domain) })
}

type verifySignals struct {
	records       []*sdpp.Record
	registrations *domainRegistrations
}

func lookupSignals(records []*sdpp.Record, fetch signalFetch) *verifySignals {
	return &verifySignals{records, fetchRegistrations(records, fetch, signalClock().Unix())}
}

func (s *verifySignals) view(i int) []registrationRow {
	if s == nil {
		return nil
	}
	return s.registrations.rows(s.records[i])
}

func (s *verifySignals) note() string {
	return signalNote(s != nil && len(s.registrations.domains) > 0, "the results above")
}
