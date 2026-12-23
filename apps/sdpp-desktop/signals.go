package main

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Key history and domain age are informational. A nil fetch uses the corresponding network hook.
type signalFetch struct {
	history func(domain string) ([]byte, error)
	url     func(url string, limit int, accept string) ([]byte, error)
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

// signalNote is the note under results with informational rows (above is "the results above" or "the verdict
// above"), or "" without any.
func signalNote(history, age bool, above string) string {
	switch {
	case history && age:
		return "Key history and domain age are informational: they never change " + above + "."
	case history:
		return "Key history is informational: it never changes " + above + "."
	case age:
		return "Domain age is informational: it never changes " + above + "."
	}
	return ""
}

// signalRows labels the first of texts; texts that start with "WARNING: " have the warning level.
func signalRows(label string, texts []string) []historyRow {
	rows := make([]historyRow, 0, len(texts))
	for i, text := range texts {
		row := historyRow{Value: text}
		if i == 0 {
			row.Label = label
		}
		if strings.HasPrefix(text, "WARNING: ") {
			row.Level = sdpp.HistoryLevelWarning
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
func (r *registrationJSON) rows() []historyRow {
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
func (d *domainRegistrations) rows(r *sdpp.Record) []historyRow {
	if d == nil || r == nil || d.checks[r.Domain] == nil {
		return nil
	}
	return d.registration(r.Domain).rows()
}

// MarshalJSON writes the "registrations" object of verify --registration --json, with the domains in order.
func (d *domainRegistrations) MarshalJSON() ([]byte, error) {
	return orderedJSON(d.domains, func(domain string) any { return d.registration(domain) })
}

// --- verify --history --registration ------------------------------------------------------------

// verifySignals are the informational lookups of a verification for the records that signed (nil where one
// cannot be read): key histories and domain registrations, each nil when not requested.
type verifySignals struct {
	records       []*sdpp.Record
	histories     *domainHistories
	registrations *domainRegistrations
}

func lookupSignals(records []*sdpp.Record, history, registration bool, fetch signalFetch) *verifySignals {
	s := &verifySignals{records: records}
	if history {
		s.histories = fetchHistories(records, fetch.history)
	}
	if registration {
		s.registrations = fetchRegistrations(records, fetch, signalClock().Unix())
	}
	return s
}

// view returns the informational rows of the i-th result.
func (s *verifySignals) view(i int) []historyRow {
	if s == nil {
		return nil
	}
	r := s.records[i]
	var rows []historyRow
	if s.histories != nil {
		rows = append(rows, s.histories.view(r)...)
	}
	return append(rows, s.registrations.rows(r)...)
}

// note ends the results when a signing domain was looked up ("" otherwise).
func (s *verifySignals) note() string {
	if s == nil {
		return ""
	}
	return signalNote(s.histories != nil && len(s.histories.domains) > 0,
		s.registrations != nil && len(s.registrations.domains) > 0, "the results above")
}
