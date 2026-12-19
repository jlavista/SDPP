package main

import (
	"bytes"
	"crypto/sha512"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// The public log and the domain age: informational signals beside the key history that never change a verdict
// or an exit code. The public log is the Sigsum proofs served beside the key history (sigsum.go): since when its
// entries have been on public record. The domain age is when the signing domain's registrable domain was
// registered (rdap.go): a lookalike domain is usually young. The wording follows the Python sdpp
// (python/sdpp/cli.py).

// signalFetch holds the fetches of the informational lookups; a nil field uses its hook (fetchHistory,
// fetchHistoryFile or fetchURL).
type signalFetch struct {
	history func(domain string) ([]byte, error)
	file    func(domain, name string) ([]byte, error)
	url     func(url string, limit int, accept string) ([]byte, error)
}

// historyFile fetches the files of domain's key history folder (submitter.pub, N.proof).
func (f signalFetch) historyFile(domain string) func(string) ([]byte, error) {
	file := f.file
	if file == nil {
		file = fetchHistoryFile
	}
	return func(name string) ([]byte, error) { return file(domain, name) }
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

// --- The public log -----------------------------------------------------------------------------

// signingKey is the history's key for the record's selector, when it is the key that signed the record.
func signingKey(report *sdpp.HistoryReport, r *sdpp.Record) *sdpp.HistoryKey {
	k := report.Key(r.Selector)
	if k == nil {
		return nil
	}
	if sum := sha512.Sum512(r.PublicKey); !bytes.Equal(k.KeyFingerprint, sum[:]) {
		return nil
	}
	return k
}

// historyLog checks the Sigsum proofs of the report's entries at indexes; fetch returns the files of the
// history folder.
func historyLog(report *sdpp.HistoryReport, indexes []int, fetch func(string) ([]byte, error)) *logCheck {
	messages := map[int][]byte{}
	for _, i := range indexes {
		if m, err := sdpp.HistoryLogMessage(report.Entries[i].Line); err == nil {
			messages[i] = m
		}
	}
	return checkLog(messages, fetch, sigsumPolicies)
}

// checkLogs checks, for each signing domain of records with a valid key history, the Sigsum proofs of its
// first entry and of the entries that added the keys that signed.
func (h *domainHistories) checkLogs(records []*sdpp.Record, fetch signalFetch) {
	h.logs = map[string]*logCheck{}
	wanted := map[string][]int{}
	var domains []string
	for _, r := range records {
		if r == nil || h.reports[r.Domain] == nil || !h.reports[r.Domain].Valid() {
			continue
		}
		if wanted[r.Domain] == nil {
			domains = append(domains, r.Domain)
			wanted[r.Domain] = []int{0}
		}
		if k := signingKey(h.reports[r.Domain], r); k != nil {
			wanted[r.Domain] = append(wanted[r.Domain], k.Added)
		}
	}
	for _, domain := range domains {
		h.logs[domain] = historyLog(h.reports[domain], wanted[domain], fetch.historyFile(domain))
	}
}

// logged is how a verified entry is on public record.
func logged(e *logEntry, policy string, now int64) string {
	if e.time == nil {
		return "logged without a time: the Sigsum policy " + policy + " requires no witnesses"
	}
	return "on public record since " + formatTime(*e.time) + ago(now, *e.time)
}

// logTexts are the public log rows of a key used under selector: the proof of the history's first entry, then
// that of the entry that added key (the history's key for the selector, or nil), unless that is the first.
func logTexts(c *logCheck, selector string, key *sdpp.HistoryKey, now int64) []string {
	switch c.status {
	case "unavailable":
		return []string{"not checked: submitter.pub is unavailable: " + c.reason}
	case "invalid":
		return []string{"WARNING: submitter.pub is invalid: " + c.reason}
	case "unknown-policy":
		return []string{"not checked: " + c.reason}
	}
	entries := []*logEntry{c.entries[0]}
	if key != nil && key.Added != 0 {
		entries = append(entries, c.entries[key.Added])
	}
	var texts []string
	for _, e := range entries {
		if e == nil {
			continue
		}
		switch i := e.index; {
		case e.status == "missing" && i == 0:
			texts = append(texts, "public record unknown: no Sigsum proof for entry #0: "+e.reason)
		case e.status == "missing":
			texts = append(texts, fmt.Sprintf("no Sigsum proof for entry #%d, which added %s: %s", i, selector, e.reason))
		case e.status == "invalid":
			texts = append(texts, fmt.Sprintf("WARNING: the Sigsum proof for entry #%d does not verify: %s", i, e.reason))
		case i == 0:
			text := "key history " + logged(e, c.policy, now)
			if e.time != nil {
				text += " (Sigsum policy " + c.policy + ")"
			}
			texts = append(texts, text)
		default:
			texts = append(texts, fmt.Sprintf("%s %s (entry #%d)", selector, logged(e, c.policy, now), i))
		}
	}
	return texts
}

// logRows are the public log rows of a verified record (none when its domain's log was not checked).
func (h *domainHistories) logRows(r *sdpp.Record, now int64) []historyRow {
	if r == nil || h.logs[r.Domain] == nil {
		return nil
	}
	return signalRows("Public log", logTexts(h.logs[r.Domain], r.Selector, signingKey(h.reports[r.Domain], r), now))
}

// logStart is since when a key history has been on public record: the time of its first entry's proof, if
// that verified.
func logStart(c *logCheck) *int64 {
	if c == nil {
		return nil
	}
	if e := c.entries[0]; e != nil && e.status == "verified" {
		return e.time
	}
	return nil
}

type witnessJSON struct {
	Name string `json:"name"`
	Time int64  `json:"time"`
}

type logEntryJSON struct {
	Index     int           `json:"index"`
	Selector  string        `json:"selector"`
	Status    string        `json:"status"`
	Time      *int64        `json:"time"`
	Witnesses []witnessJSON `json:"witnesses"`
	Reason    *string       `json:"reason"`
}

// logCheckJSON is the "log" of a key history in the JSON output: its public log check.
type logCheckJSON struct {
	Status  string         `json:"status"`
	Policy  *string        `json:"policy"`
	Entries []logEntryJSON `json:"entries"`
	Reason  *string        `json:"reason"`
}

// newLogCheckJSON is c for the JSON output (nil for nil).
func newLogCheckJSON(c *logCheck, report *sdpp.HistoryReport) *logCheckJSON {
	if c == nil {
		return nil
	}
	out := &logCheckJSON{Status: c.status, Policy: strPtr(c.policy), Entries: []logEntryJSON{}, Reason: strPtr(c.reason)}
	for _, i := range c.indexes {
		e := c.entries[i]
		witnesses := []witnessJSON{}
		for _, w := range e.witnesses {
			witnesses = append(witnesses, witnessJSON{Name: w.Name, Time: w.Time})
		}
		out.Entries = append(out.Entries, logEntryJSON{Index: i, Selector: report.Entries[i].Selector,
			Status: e.status, Time: e.time, Witnesses: witnesses, Reason: strPtr(e.reason)})
	}
	return out
}

// localLogFile reads a file of the key history folder next to a local history file (history-verify --log).
func localLogFile(folder, name string) ([]byte, error) {
	path := filepath.Join(folder, name)
	if !isRegularFile(path) {
		return nil, fmt.Errorf("%s does not exist", path)
	}
	return readLimited(path, maxSigsumFile)
}

// logFindings is what needs attention in a log check, as warnings (history-verify --log).
func logFindings(c *logCheck) []sdpp.HistoryFinding {
	warning := func(index *int, code, text string) sdpp.HistoryFinding {
		return sdpp.HistoryFinding{Index: index, Level: sdpp.HistoryLevelWarning, Code: code, Text: text}
	}
	switch c.status {
	case "unavailable":
		return []sdpp.HistoryFinding{warning(nil, "log-unavailable",
			"The log submitter key file submitter.pub is unavailable, so no Sigsum proof was checked: "+c.reason)}
	case "invalid":
		return []sdpp.HistoryFinding{warning(nil, "log-submitter-invalid",
			"The log submitter key file submitter.pub is invalid: "+c.reason)}
	case "unknown-policy":
		return []sdpp.HistoryFinding{warning(nil, "log-unknown-policy", "No Sigsum proof was checked: "+c.reason)}
	}
	var found []sdpp.HistoryFinding
	for _, i := range c.indexes {
		index, e := i, c.entries[i]
		switch e.status {
		case "missing":
			found = append(found, warning(&index, "log-missing", fmt.Sprintf("Entry #%d has no Sigsum proof: %s", i, e.reason)))
		case "invalid":
			found = append(found, warning(&index, "log-invalid",
				fmt.Sprintf("The Sigsum proof of entry #%d does not verify: %s", i, e.reason)))
		}
	}
	return found
}

// logStatusRows are the policy and each entry's status (the warnings give the reasons), for history-verify --log.
func logStatusRows(c *logCheck, now int64) [][2]string {
	if c.status != "checked" {
		return [][2]string{{"Public log", "not checked"}}
	}
	rows := [][2]string{{"Public log", "Sigsum policy " + c.policy}}
	for _, i := range c.indexes {
		e := c.entries[i]
		text := "the proof does not verify"
		switch e.status {
		case "verified":
			text = logged(e, c.policy, now)
			if len(e.witnesses) > 0 {
				names := make([]string, len(e.witnesses))
				for j, w := range e.witnesses {
					names[j] = w.Name
				}
				text += ", cosigned by " + strings.Join(names, ", ")
			}
		case "missing":
			text = "no proof"
		}
		rows = append(rows, [2]string{"", fmt.Sprintf("#%d  %s", i, text)})
	}
	return rows
}

// --- The domain age -----------------------------------------------------------------------------

// registrationTexts are the domain age rows of a registration; logged is since when the domain's key history
// has been on public record (nil when unknown).
func registrationTexts(r *registrationCheck, logged *int64, now int64) []string {
	switch {
	case r.status == "not-applicable":
		return []string{"not applicable: " + r.reason}
	case r.status == "unavailable" || r.registered == nil:
		return []string{"unavailable (" + r.reason + ")"}
	}
	texts := []string{fmt.Sprintf("%s registered %s%s (RDAP: %s)", r.registrable, dayText(*r.registered),
		ago(now, *r.registered), pyHostname(r.source))}
	for _, f := range registrationFindings(r, now, logged) {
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

	check  *registrationCheck
	logged *int64
	now    int64
}

func newRegistrationJSON(r *registrationCheck, logged *int64, now int64) *registrationJSON {
	return &registrationJSON{Domain: r.domain, Registrable: strPtr(r.registrable), Status: r.status,
		Registered: r.registered, Source: strPtr(r.source), Reason: strPtr(r.reason),
		Findings: registrationFindings(r, now, logged), check: r, logged: logged, now: now}
}

// rows are the domain age rows (none for nil).
func (r *registrationJSON) rows() []historyRow {
	if r == nil {
		return nil
	}
	return signalRows("Domain age", registrationTexts(r.check, r.logged, r.now))
}

// domainRegistrations holds the registration of each signing domain, in the order the domains were met
// (verify --registration); logs are the public log checks of the run, now its time.
type domainRegistrations struct {
	domains []string
	checks  map[string]*registrationCheck
	logs    map[string]*logCheck
	now     int64
}

// fetchRegistrations looks up when the registrable domain of each signing domain of records was registered;
// IANA's bootstrap registry is fetched once.
func fetchRegistrations(records []*sdpp.Record, fetch signalFetch, logs map[string]*logCheck, now int64) *domainRegistrations {
	get := fetch.rdap()
	d := &domainRegistrations{checks: map[string]*registrationCheck{}, logs: logs, now: now}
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
	return newRegistrationJSON(d.checks[domain], logStart(d.logs[domain]), d.now)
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
// cannot be read): the key histories with their public logs (verify --history) and the registrations
// (verify --registration), each nil when not asked for; now is the time of the run.
type verifySignals struct {
	records       []*sdpp.Record
	histories     *domainHistories
	registrations *domainRegistrations
	now           int64
}

func lookupSignals(records []*sdpp.Record, history, registration bool, fetch signalFetch) *verifySignals {
	s := &verifySignals{records: records, now: signalClock().Unix()}
	var logs map[string]*logCheck
	if history {
		s.histories = fetchHistories(records, fetch.history)
		s.histories.checkLogs(records, fetch)
		logs = s.histories.logs
	}
	if registration {
		s.registrations = fetchRegistrations(records, fetch, logs, s.now)
	}
	return s
}

// view is the informational rows of the i-th result, with levels: the key history, the public log and the
// domain age.
func (s *verifySignals) view(i int) []historyRow {
	if s == nil {
		return nil
	}
	r := s.records[i]
	var rows []historyRow
	if s.histories != nil {
		rows = append(rows, s.histories.view(r)...)
		rows = append(rows, s.histories.logRows(r, s.now)...)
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
