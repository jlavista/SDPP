package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Key history (API.md section 6): the history-* commands, sign --history, verify --history and the
// rows check-domain adds. The wording follows the Python sdpp (python/sdpp/cli.py).

// sigsumPolicy is the default Sigsum policy of history-log.
const sigsumPolicy = "sigsum-generic-2025-1"

// fetchHistory fetches a domain's served key history, and historyClock is the time of new entries and of
// the retirement check of sign --history; tests replace them.
var (
	fetchHistory = sdpp.FetchHistory
	historyClock = time.Now
)

// listOpt is a repeatable string option.
type listOpt []string

func (o *listOpt) String() string {
	if o == nil {
		return ""
	}
	return strings.Join(*o, ",")
}

func (o *listOpt) Set(v string) error {
	*o = append(*o, v)
	return nil
}

func atEntry(index *int) string {
	if index == nil {
		return ""
	}
	return fmt.Sprintf(" at entry #%d", *index)
}

func entriesText(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}

// unixOption reads a --time or --not-after value: decimal Unix seconds from 0 to maxUnix (nil when
// the option is not given).
func unixOption(o *strOpt, option string) (*int64, error) {
	if !o.set {
		return nil, nil
	}
	bad := usageError{fmt.Sprintf("%s takes a Unix time in seconds, from 0 to %d", option, int64(maxUnix))}
	if o.v == "" {
		return nil, bad
	}
	for i := 0; i < len(o.v); i++ {
		if o.v[i] < '0' || o.v[i] > '9' {
			return nil, bad
		}
	}
	v, err := strconv.ParseInt(o.v, 10, 64)
	if err != nil || v > maxUnix {
		return nil, bad
	}
	return &v, nil
}

func splitHistory(data []byte, name string) ([]string, error) {
	lines, err := sdpp.SplitHistory(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", name, errorMessage(err))
	}
	return lines, nil
}

// readHistoryFile reads and splits a key history file of at most MaxHistorySize bytes.
func readHistoryFile(path string) ([]string, error) {
	data, err := readLimited(path, int64(sdpp.MaxHistorySize))
	if err != nil {
		return nil, err
	}
	return splitHistory(data, path)
}

// checkValid fails when report is an invalid history.
func checkValid(name string, report *sdpp.HistoryReport, suffix string) error {
	if e := report.Error(); e != nil {
		return fmt.Errorf("%s: the key history is invalid%s (%s): %s%s", name, atEntry(e.Index), e.Code, e.Text, suffix)
	}
	return nil
}

// signingHistory is the key history given to sign, sign-folder or the app's Sign: name is the file
// named in messages.
type signingHistory struct {
	name   string
	lines  []string
	report *sdpp.HistoryReport
}

// signingHistoryError is a key history that signing cannot use. Error is the message of the command
// line; app is the message of the desktop app, which capitalizes its messages and so words them
// without a file or key name first.
type signingHistoryError struct{ msg, app string }

func (e *signingHistoryError) Error() string { return e.msg }

// loadSigningHistory checks a key history for signing as selector: it must be a valid history for
// domain and must not make selector a root key.
func loadSigningHistory(data []byte, name, domain, selector string) (*signingHistory, error) {
	lines, err := sdpp.SplitHistory(data)
	if err != nil {
		msg := errorMessage(err)
		return nil, &signingHistoryError{fmt.Sprintf("%s: %s", name, msg), fmt.Sprintf("The key history %s cannot be read: %s", name, msg)}
	}
	report, err := sdpp.VerifyHistory(lines, domain)
	if err != nil {
		return nil, err
	}
	if e := report.Error(); e != nil {
		return nil, &signingHistoryError{checkValid(name, report, "").Error(),
			fmt.Sprintf("The key history %s is invalid%s (%s): %s", name, atEntry(e.Index), e.Code, e.Text)}
	}
	if k := report.Key(selector); k != nil && k.Root {
		return nil, &signingHistoryError{
			fmt.Sprintf("%s is a root key in the key history %s: root keys must not sign content", selector, name),
			fmt.Sprintf("Key %q is a root key in the key history %s: root keys must not sign content", selector, name)}
	}
	return &signingHistory{name: name, lines: lines, report: report}, nil
}

// signingHistoryFile reads the --history file of sign and sign-folder (nil when not given).
func signingHistoryFile(path *strOpt, domain, selector string) (*signingHistory, error) {
	if !path.set {
		return nil, nil
	}
	data, err := readLimited(path.v, int64(sdpp.MaxHistorySize))
	if err != nil {
		return nil, err
	}
	return loadSigningHistory(data, path.v, domain, selector)
}

// pointer returns the kh value for signatures by key as selector ("" without a history), warning
// where the history disagrees with the signing key.
func (h *signingHistory) pointer(selector string, key *sdpp.PrivateKey, warn func(string)) (string, error) {
	if h == nil {
		return "", nil
	}
	fingerprint := sha512.Sum512(sdpp.PublicKey(key))
	switch k := h.report.Key(selector); {
	case k == nil:
		warn(fmt.Sprintf("%s is not in the key history %s; add it (sdpp history-add) before publishing its key record",
			selector, h.name))
	case k.Algorithm != key.Algorithm() || !bytes.Equal(k.KeyFingerprint, fingerprint[:]):
		warn(fmt.Sprintf("the key history %s records a different key for %s than the one signing", h.name, selector))
	case k.Revoked != nil:
		warn(fmt.Sprintf("%s is revoked in the key history %s (entry #%d); a revoked key must not sign", selector, h.name,
			*k.Revoked))
	case k.NotAfter != nil && historyClock().Unix() > *k.NotAfter:
		warn(fmt.Sprintf("the key history %s retires %s from %s; signatures made after that do not verify", h.name,
			selector, when(k.NotAfter)))
	}
	return sdpp.HistoryPointer(h.lines)
}

// pointerText describes the kh pointer of new signatures (the "Key history" row of sign).
func (h *signingHistory) pointerText() string {
	return fmt.Sprintf("points to entry #%d of %s (kh)", len(h.lines)-1, h.name)
}

func entryText(index int, e *sdpp.HistoryEntry) string {
	what := e.Event + " " + e.Selector
	switch e.Event {
	case sdpp.HistoryEventAdd:
		if e.Root {
			what += " (root key)"
		}
		if e.NotAfter != nil {
			what += ", retired from " + when(e.NotAfter)
		}
	case sdpp.HistoryEventRetire:
		what += " from " + when(e.NotAfter)
	}
	how := "UNENDORSED"
	switch {
	case e.Endorser != "":
		how = "endorsed by " + e.Endorser
	case index == 0:
		how = "first key, trusted on first use"
	}
	return fmt.Sprintf("#%d  %s  %s, %s", index, formatTime(e.Time), what, how)
}

func keyText(k *sdpp.HistoryKey) string {
	name := k.Selector + ": " + algorithmName(k.Algorithm)
	if k.Root {
		name += " root key"
	}
	parts := []string{fmt.Sprintf("%s, added #%d", name, k.Added)}
	switch {
	case k.EndorsedBy != "":
		parts = append(parts, "endorsed by "+k.EndorsedBy)
	case k.Added == 0:
		parts = append(parts, "first key")
	default:
		parts = append(parts, "UNENDORSED")
	}
	if k.Anchor != 0 && k.Anchor != k.Added {
		parts = append(parts, fmt.Sprintf("endorsements trace back to the unendorsed entry #%d", k.Anchor))
	}
	if k.NotAfter != nil {
		parts = append(parts, "retired from "+when(k.NotAfter))
	}
	if k.Revoked == nil {
		parts = append(parts, "active")
	} else {
		parts = append(parts, fmt.Sprintf("revoked #%d", *k.Revoked))
	}
	return strings.Join(parts, ", ")
}

// findingText is a finding as a history-verify Warning row: "<text> (<code>[, entry #i])".
func findingText(f sdpp.HistoryFinding) string {
	where := ""
	if f.Index != nil {
		where = fmt.Sprintf(", entry #%d", *f.Index)
	}
	return fmt.Sprintf("%s (%s%s)", f.Text, f.Code, where)
}

// findingLine is a finding as a row under "Key history": warnings start with "WARNING: ".
func findingLine(level, text string) string {
	if level == sdpp.HistoryLevelWarning {
		return "WARNING: " + text
	}
	return text
}

func expectedRecord(algorithm string, fingerprint []byte, notAfter *int64, revoked bool) string {
	line := "v=SDPP1; a=" + algorithm + "; ph="
	if !revoked {
		line += base64.StdEncoding.EncodeToString(fingerprint)
		if notAfter != nil {
			line += "; na=" + strconv.FormatInt(*notAfter, 10)
		}
	}
	return line
}

// shellQuote writes a path or value for a printed command line, in double quotes unless it is plain.
func shellQuote(s string) string {
	plain := s != ""
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune(`-_./\:=@+,`, r) {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// sdppCandidates returns the TXT strings that are SDPP key record candidates (v=SDPP1).
func sdppCandidates(txt []string) []string {
	var found []string
	for _, t := range txt {
		if t == "v=SDPP1" || strings.HasPrefix(t, "v=SDPP1;") {
			found = append(found, t)
		}
	}
	return found
}

// dnsValue is a DNS answer as history-verify --dns compares it: its v=SDPP1 string, several joined
// with " | ", or nil for none.
func dnsValue(txt []string) *string {
	found := sdppCandidates(txt)
	if len(found) == 0 {
		return nil
	}
	v := strings.Join(found, " | ")
	return &v
}

// --- JSON ---------------------------------------------------------------------------------------

type findingJSON struct {
	Index    *int    `json:"index"`
	Level    string  `json:"level"`
	Code     string  `json:"code"`
	Text     string  `json:"text"`
	Selector *string `json:"selector"`
}

func findingsJSON(found []sdpp.HistoryFinding) []findingJSON {
	out := []findingJSON{}
	for _, f := range found {
		out = append(out, findingJSON{Index: f.Index, Level: f.Level, Code: f.Code, Text: f.Text, Selector: strPtr(f.Selector)})
	}
	return out
}

type historyErrorJSON struct {
	Index *int   `json:"index"`
	Code  string `json:"code"`
	Text  string `json:"text"`
}

func historyError(report *sdpp.HistoryReport) *historyErrorJSON {
	if e := report.Error(); e != nil {
		return &historyErrorJSON{Index: e.Index, Code: e.Code, Text: e.Text}
	}
	return nil
}

func historyStatus(report *sdpp.HistoryReport) string {
	if report.Valid() {
		return "valid"
	}
	return "invalid"
}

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

// --- verify --history ---------------------------------------------------------------------------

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

// domainHistories holds each signing domain's key history, or why it is unavailable, in the order the
// domains were met, and the public log check of each valid one (checkLogs).
type domainHistories struct {
	domains []string
	reports map[string]*sdpp.HistoryReport
	reasons map[string]string
	logs    map[string]*logCheck
}

func reasonText(err error) string {
	if msg := errorMessage(err); msg != "" {
		return msg
	}
	return "error"
}

// fetchHistories fetches the key history of each signing domain of records once (fetch nil means the
// fetchHistory hook).
func fetchHistories(records []*sdpp.Record, fetch func(string) ([]byte, error)) *domainHistories {
	if fetch == nil {
		fetch = fetchHistory
	}
	h := &domainHistories{reports: map[string]*sdpp.HistoryReport{}, reasons: map[string]string{}}
	for _, r := range records {
		if r == nil || h.reports[r.Domain] != nil || h.reasons[r.Domain] != "" {
			continue
		}
		h.domains = append(h.domains, r.Domain)
		data, err := fetch(r.Domain)
		var report *sdpp.HistoryReport
		if err == nil {
			report, err = sdpp.ReadHistory(data, r.Domain)
		}
		if err != nil {
			h.reasons[r.Domain] = reasonText(err)
			continue
		}
		h.reports[r.Domain] = report
	}
	return h
}

// historyRow is one row of a key history block, with the level of the finding it shows ("" for the
// summary row). The desktop app shows the rows the command line prints.
type historyRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Level string `json:"level,omitempty"`
}

func plainRows(rows []historyRow) [][2]string {
	out := make([][2]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, [2]string{r.Label, r.Value})
	}
	return out
}

// view is the key history rows verify --history adds after a record's rows, with the level of each
// finding (nil for an unreadable record).
func (h *domainHistories) view(r *sdpp.Record) []historyRow {
	if r == nil {
		return nil
	}
	report := h.reports[r.Domain]
	if report == nil {
		return []historyRow{{Label: "Key history", Value: "unavailable (" + h.reasons[r.Domain] + ")"}}
	}
	summary := sdpp.HistoryKeySummary(report, r.Selector, r.PublicKey)
	rows := []historyRow{{Label: "Key history", Value: strings.TrimPrefix(summary, "Key history: ")}}
	for _, f := range sdpp.CheckHistoryPointer(report, r) {
		rows = append(rows, historyRow{Value: findingLine(f.Level, f.Text), Level: f.Level})
	}
	return rows
}

type recordHistoryJSON struct {
	Summary  string        `json:"summary"`
	Findings []findingJSON `json:"findings"`
}

// recordJSON is the "history" of a record in verify --history --json (nil for null).
func (h *domainHistories) recordJSON(r *sdpp.Record) *recordHistoryJSON {
	if r == nil || h.reports[r.Domain] == nil {
		return nil
	}
	report := h.reports[r.Domain]
	return &recordHistoryJSON{Summary: sdpp.HistoryKeySummary(report, r.Selector, r.PublicKey),
		Findings: findingsJSON(sdpp.CheckHistoryPointer(report, r))}
}

type historyStatusJSON struct {
	URL     string            `json:"url"`
	Status  string            `json:"status"`
	Entries *int              `json:"entries"`
	Error   *historyErrorJSON `json:"error"`
	Reason  *string           `json:"reason"`
	Log     *logCheckJSON     `json:"log"`
}

// MarshalJSON writes the "histories" object of verify --history --json, with the domains in order.
func (h *domainHistories) MarshalJSON() ([]byte, error) {
	return orderedJSON(h.domains, func(domain string) any {
		u, _ := sdpp.HistoryURL(domain)
		v := historyStatusJSON{URL: u}
		if report := h.reports[domain]; report != nil {
			n := len(report.Entries)
			v.Status, v.Entries, v.Error = historyStatus(report), &n, historyError(report)
			v.Log = newLogCheckJSON(h.logs[domain], report)
		} else {
			reason := h.reasons[domain]
			v.Status, v.Reason = "unavailable", &reason
		}
		return v
	})
}

// --- check-domain -------------------------------------------------------------------------------

// domainHistoryJSON is the "history" of check-domain, with the public log check of a valid one:
// informational, it never changes the verdict.
type domainHistoryJSON struct {
	URL      string            `json:"url"`
	Status   string            `json:"status"`
	Entries  *int              `json:"entries"`
	Summary  *string           `json:"summary"`
	Findings []findingJSON     `json:"findings"`
	Error    *historyErrorJSON `json:"error"`
	Reason   *string           `json:"reason"`
	Log      *logCheckJSON     `json:"log"`

	// The public log rows: the check, the history's key for the selector and the time of the run.
	log      *logCheck
	selector string
	key      *sdpp.HistoryKey
	now      int64
}

// checkDomainHistory fetches domain's key history for check-domain and summarizes what it records for
// selector. With compare, the history is compared with txt, the TXT strings of the key record lookup;
// the comparison is skipped when txt holds several v=SDPP1 strings. The public log of a valid history is
// checked for its first entry and for the entry that added the selector's key.
func checkDomainHistory(domain, selector string, fetch signalFetch, now int64, compare bool, txt []string) *domainHistoryJSON {
	get := fetch.history
	if get == nil {
		get = fetchHistory
	}
	u, _ := sdpp.HistoryURL(domain)
	h := &domainHistoryJSON{URL: u, Findings: []findingJSON{}, selector: selector, now: now}
	data, err := get(domain)
	var report *sdpp.HistoryReport
	if err == nil {
		report, err = sdpp.ReadHistory(data, domain)
	}
	if err != nil {
		reason := reasonText(err)
		h.Status, h.Reason = "unavailable", &reason
		return h
	}
	n := len(report.Entries)
	h.Status, h.Entries, h.Error = historyStatus(report), &n, historyError(report)
	var public []byte
	if k := report.Key(selector); k != nil {
		public = k.PublicKey
	}
	summary := sdpp.HistoryKeySummary(report, selector, public)
	h.Summary = &summary
	if candidates := sdppCandidates(txt); compare && len(candidates) <= 1 {
		var value *string
		if len(candidates) == 1 {
			value = &candidates[0]
		}
		var found []sdpp.HistoryFinding
		for _, f := range sdpp.CompareHistoryDNS(report, map[string]*string{selector: value}) {
			if f.Selector == selector {
				found = append(found, f)
			}
		}
		h.Findings = findingsJSON(found)
	}
	if report.Valid() {
		h.key = report.Key(selector)
		indexes := []int{0}
		if h.key != nil {
			indexes = append(indexes, h.key.Added)
		}
		h.log = historyLog(report, indexes, fetch.historyFile(domain))
		h.Log = newLogCheckJSON(h.log, report)
	}
	return h
}

// view is the check-domain rows of the key history and its public log, with the level of each finding.
func (h *domainHistoryJSON) view() []historyRow {
	if h == nil {
		return nil
	}
	if h.Summary == nil {
		return []historyRow{{Label: "Key history", Value: "unavailable (" + deref(h.Reason) + ")"}}
	}
	rows := []historyRow{{Label: "Key history", Value: strings.TrimPrefix(*h.Summary, "Key history: ")}}
	for _, f := range h.Findings {
		rows = append(rows, historyRow{Value: findingLine(f.Level, f.Text), Level: f.Level})
	}
	if h.log != nil {
		rows = append(rows, signalRows("Public log", logTexts(h.log, h.selector, h.key, h.now))...)
	}
	return rows
}

// --- keygen --root ------------------------------------------------------------------------------

type rootKeyJSON struct {
	Algorithm  string `json:"algorithm"`
	Domain     string `json:"domain"`
	Selector   string `json:"selector"`
	PrivateKey string `json:"private_key"`
	Encrypted  bool   `json:"encrypted"`
	Root       bool   `json:"root"`
}

// keygenRoot reports a root key made by keygen --root: it endorses key history changes only.
func (c *cli) keygenRoot(k *createdKey, keyPath string, asJSON bool) (int, error) {
	if asJSON {
		return 0, c.printJSON(rootKeyJSON{Algorithm: k.Algorithm, Domain: k.Domain, Selector: k.Selector,
			PrivateKey: keyPath, Encrypted: k.Encrypted, Root: true})
	}
	state := "encrypted"
	if !k.Encrypted {
		state = "NOT encrypted"
	}
	out := c.stdout
	fmt.Fprintf(out, "Created an %s root key (post-quantum signature) for the key history of %s, selector %s:\n",
		algorithmName(k.Algorithm), k.Domain, k.Selector)
	fmt.Fprintf(out, "  %s  private key (%s): keep it offline and backed up, never publish it\n", keyPath, state)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "A root key endorses the domain's key changes. It never signs files and has no key record to publish.")
	fmt.Fprintln(out, "Start the key history with it:")
	fmt.Fprintf(out, "  sdpp history-add --history entries.txt --domain %s --selector %s --key %s --root\n", k.Domain,
		k.Selector, shellQuote(keyPath))
	return 0, nil
}

// --- history-add / history-retire / history-revoke ----------------------------------------------

type historyChangeJSON struct {
	History    string  `json:"history"`
	Domain     string  `json:"domain"`
	Index      int     `json:"index"`
	Event      string  `json:"event"`
	Selector   string  `json:"selector"`
	Algorithm  string  `json:"algorithm"`
	Root       bool    `json:"root"`
	Time       int64   `json:"time"`
	NotAfter   *int64  `json:"not_after"`
	Endorser   *string `json:"endorser"`
	Unendorsed bool    `json:"unendorsed"`
	Entry      string  `json:"entry"`
	Entries    int     `json:"entries"`
	URL        string  `json:"url"`
	KeyRecord  *string `json:"key_record"`
}

// historyChange appends one add, retire or revoke entry to a key history file.
func (c *cli) historyChange(event string, args []string) (int, error) {
	fs := c.flags("history-" + event)
	var history, domain, selector, key, notAfter, passEnv, endorser, endorserKey, at, endorserPassEnv strOpt
	fs.Var(&history, "history", "")
	fs.Var(&domain, "domain", "")
	fs.Var(&selector, "selector", "")
	required := []string{"history", "domain", "selector"}
	root := false
	switch event {
	case sdpp.HistoryEventAdd:
		fs.Var(&key, "key", "")
		fs.BoolVar(&root, "root", false, "")
		fs.Var(&notAfter, "not-after", "")
		fs.Var(&passEnv, "passphrase-env", "")
		required = append(required, "key")
	case sdpp.HistoryEventRetire:
		fs.Var(&notAfter, "not-after", "")
		required = append(required, "not-after")
	}
	fs.Var(&endorser, "endorser", "")
	fs.Var(&endorserKey, "endorser-key", "")
	unendorsed := fs.Bool("unendorsed", false, "")
	fs.Var(&at, "time", "")
	fs.Var(&endorserPassEnv, "endorser-passphrase-env", "")
	asJSON := fs.Bool("json", false, "")
	if _, err := c.parse(fs, args, nil, required...); err != nil {
		return 2, err
	}
	owner, err := sdpp.DNSName(domain.v, selector.v)
	if err != nil {
		return 2, err
	}
	if endorser.set != endorserKey.set {
		return 2, usageError{"--endorser and --endorser-key go together"}
	}
	if *unendorsed && endorser.set {
		return 2, usageError{"--unendorsed cannot be combined with --endorser"}
	}
	if endorser.set {
		if _, err := sdpp.DNSName(domain.v, endorser.v); err != nil {
			return 2, err
		}
	}
	t, err := unixOption(&at, "--time")
	if err != nil {
		return 2, err
	}
	cutoff, err := unixOption(&notAfter, "--not-after")
	if err != nil {
		return 2, err
	}
	path := history.v
	exists := fileExists(path)
	var data []byte
	if exists {
		if data, err = readLimited(path, int64(sdpp.MaxHistorySize)); err != nil {
			return 2, err
		}
	}
	lines, err := splitHistory(data, path)
	if err != nil {
		return 2, err
	}
	var report *sdpp.HistoryReport
	if len(lines) > 0 {
		if report, err = sdpp.VerifyHistory(lines, domain.v); err != nil {
			return 2, err
		}
		if err := checkValid(path, report, ""); err != nil {
			return 2, err
		}
		if !endorser.set && !*unendorsed {
			return 2, usageError{"the key history already has entries: give --endorser NAME --endorser-key KEY (normally " +
				"the root key), or --unendorsed when no key able to endorse is left"}
		}
	} else if endorser.set {
		return 2, usageError{"the first entry of a key history has no endorser"}
	}
	var signer *sdpp.PrivateKey
	if event == sdpp.HistoryEventAdd {
		if signer, err = c.loadKey(key.v, passEnv.v); err != nil {
			return 2, err
		}
	}
	opts := &sdpp.HistoryOptions{}
	if endorser.set {
		k, err := c.loadKeyPrompt(endorserKey.v, endorserPassEnv.v, "Endorser key passphrase: ")
		if err != nil {
			return 2, err
		}
		opts.Endorser = &sdpp.HistoryEndorser{Selector: endorser.v, Key: k}
	}
	if t == nil {
		now := historyClock().Unix()
		t = &now
	}
	opts.Time = t
	var line string
	switch event {
	case sdpp.HistoryEventAdd:
		opts.Root, opts.NotAfter = root, cutoff
		line, err = sdpp.HistoryAdd(lines, domain.v, selector.v, signer, opts)
	case sdpp.HistoryEventRetire:
		line, err = sdpp.HistoryRetire(lines, domain.v, selector.v, *cutoff, opts)
	default:
		line, err = sdpp.HistoryRevoke(lines, domain.v, selector.v, opts)
	}
	if err != nil {
		return 2, err
	}
	output := append(append(append([]byte{}, data...), line...), '\n')
	if exists {
		err = replaceFile(path, output)
	} else if err = os.MkdirAll(filepath.Dir(path), 0o777); err == nil {
		err = writeNew(path, output, 0o666)
	}
	if err != nil {
		return 2, err
	}
	entry, err := sdpp.ParseHistoryEntry(line)
	if err != nil {
		return 2, err
	}
	index := len(lines)
	if event != sdpp.HistoryEventAdd {
		k := report.Key(selector.v)
		root = k != nil && k.Root
	}
	var record *string
	if !root {
		record = strPtr(expectedRecord(entry.Algorithm, entry.KeyFingerprint, entry.NotAfter, entry.Event == sdpp.HistoryEventRevoke))
	}
	u, _ := sdpp.HistoryURL(domain.v)
	unendorsedChange := index > 0 && opts.Endorser == nil
	if unendorsedChange {
		c.warn(fmt.Sprintf("entry #%d is an unendorsed change: verifiers and monitors flag it", index))
	}
	if *asJSON {
		return 0, c.printJSON(historyChangeJSON{History: path, Domain: domain.v, Index: index, Event: event,
			Selector: selector.v, Algorithm: entry.Algorithm, Root: root, Time: entry.Time, NotAfter: entry.NotAfter,
			Endorser: strPtr(entry.Endorser), Unendorsed: unendorsedChange, Entry: line, Entries: index + 1, URL: u,
			KeyRecord: record})
	}
	fmt.Fprintln(c.stdout, path)
	c.row("Entry", entryText(index, entry))
	c.row("Entries", strconv.Itoa(index+1))
	fmt.Fprintln(c.stdout)
	var steps []string
	if event == sdpp.HistoryEventRevoke && record != nil {
		steps = append(steps, fmt.Sprintf("If not done yet, revoke the key record now (and its HTTPS copy, if served):\n"+
			"     %s TXT \"%s\"", owner, *record))
	}
	steps = append(steps, fmt.Sprintf("Publish %s, unchanged, at %s", filepath.Base(path), u),
		fmt.Sprintf("Log the new entry in the Sigsum transparency log: sdpp history-log %s --out log-messages", shellQuote(path)))
	switch {
	case event == sdpp.HistoryEventAdd && root:
		steps = append(steps, fmt.Sprintf("Keep %s offline: a root key has no key record and never signs files", key.v))
	case event == sdpp.HistoryEventAdd:
		steps = append(steps, fmt.Sprintf("Then publish the key record of %s (and its HTTPS copy for witnesses):\n     %s TXT \"%s\"", selector.v, owner, *record))
	case event == sdpp.HistoryEventRetire && record != nil:
		steps = append(steps, fmt.Sprintf("Give the key record the same cutoff (and its HTTPS copy, if served):\n"+
			"     %s TXT \"%s\"", owner, *record))
	}
	if record != nil && !root {
		steps = append(steps, fmt.Sprintf("Once live, run: sdpp witness save --domain %s --selector %s", domain.v, selector.v))
	}
	fmt.Fprintln(c.stdout, "Next:")
	for i, step := range steps {
		fmt.Fprintf(c.stdout, "%d. %s\n", i+1, step)
	}
	return 0, nil
}

// --- history-verify -----------------------------------------------------------------------------

type historyEntryJSON struct {
	Index     int     `json:"index"`
	Event     string  `json:"event"`
	Selector  string  `json:"selector"`
	Algorithm string  `json:"algorithm"`
	Time      int64   `json:"time"`
	NotAfter  *int64  `json:"not_after"`
	Root      bool    `json:"root"`
	Endorser  *string `json:"endorser"`
	Digest    string  `json:"digest"`
}

type historyKeyJSON struct {
	Selector    string  `json:"selector"`
	Algorithm   string  `json:"algorithm"`
	Fingerprint string  `json:"fingerprint"`
	Root        bool    `json:"root"`
	Added       int     `json:"added"`
	EndorsedBy  *string `json:"endorsed_by"`
	Anchor      int     `json:"anchor"`
	NotAfter    *int64  `json:"not_after"`
	Revoked     *int    `json:"revoked"`
}

type historyVerifyJSON struct {
	Domain   string             `json:"domain"`
	Source   string             `json:"source"`
	Valid    bool               `json:"valid"`
	Entries  []historyEntryJSON `json:"entries"`
	Keys     []historyKeyJSON   `json:"keys"`
	Findings []findingJSON      `json:"findings"`
	DNS      map[string]*string `json:"dns"`
	Log      *logCheckJSON      `json:"log"`
}

// historyVerify checks a key history file, or the served one, and optionally compares it with DNS and
// checks its public log.
func (c *cli) historyVerify(args []string) (int, error) {
	fs := c.flags("history-verify")
	var domain, pinned strOpt
	var selectors listOpt
	resolver := strOpt{v: sdpp.ResolverNames[0]}
	fs.Var(&domain, "domain", "")
	withDNS := fs.Bool("dns", false, "")
	fs.Var(&selectors, "selector", "")
	fs.Var(&resolver, "resolver", "")
	fs.Var(&pinned, "pinned", "")
	withLog := fs.Bool("log", false, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE?"}, "domain")
	if err != nil {
		return 2, err
	}
	if err := choice("resolver", resolver.v, sdpp.ResolverNames); err != nil {
		return 2, err
	}
	u, err := sdpp.HistoryURL(domain.v)
	if err != nil {
		return 2, err
	}
	if len(selectors) > 0 && !*withDNS {
		return 2, usageError{"--selector is used with --dns"}
	}
	for _, s := range selectors {
		if _, err := sdpp.DNSName(domain.v, s); err != nil {
			return 2, err
		}
	}
	var pinnedLines []string
	havePinned := pinned.v != ""
	if havePinned {
		if pinnedLines, err = readHistoryFile(pinned.v); err != nil {
			return 2, err
		}
	}
	var data []byte
	source := u
	if len(pos) > 0 && pos[0] != "" {
		source = pos[0]
		data, err = readLimited(source, int64(sdpp.MaxHistorySize))
	} else {
		data, err = fetchHistory(domain.v)
	}
	if err != nil {
		return 2, err
	}
	report, err := sdpp.ReadHistory(data, domain.v)
	if err != nil {
		return 2, err
	}
	findings := append([]sdpp.HistoryFinding{}, report.Findings...)
	if havePinned {
		if current, err := sdpp.SplitHistory(data); err == nil {
			if i, diverged := sdpp.HistoryDivergence(pinnedLines, current); diverged {
				findings = append(findings, sdpp.HistoryFinding{Index: &i, Level: sdpp.HistoryLevelWarning, Code: "rewritten",
					Text: fmt.Sprintf("The key history no longer extends the copy in %s: entry #%d was rewritten or removed",
						pinned.v, i)})
			}
		}
	}
	var dns map[string]*string
	var names []string
	if *withDNS && report.Valid() {
		dns = map[string]*string{}
		for _, k := range report.Keys {
			names = append(names, k.Selector)
		}
		names = append(names, selectors...)
		sort.Strings(names)
		names = slices.Compact(names)
		for _, s := range names {
			answer, err := checkLookup(domain.v, s, resolver.v)
			if err != nil {
				return 2, err
			}
			dns[s] = dnsValue(answer.TXT)
		}
		findings = append(findings, sdpp.CompareHistoryDNS(report, dns)...)
	}
	var log *logCheck
	if *withLog && report.Valid() {
		fetch := signalFetch{}.historyFile(domain.v)
		if len(pos) > 0 && pos[0] != "" {
			folder := filepath.Dir(pos[0])
			fetch = func(name string) ([]byte, error) { return localLogFile(folder, name) }
		}
		indexes := make([]int, len(report.Entries))
		for i := range indexes {
			indexes[i] = i
		}
		log = historyLog(report, indexes, fetch)
		findings = append(findings, logFindings(log)...)
	}
	var warnings []sdpp.HistoryFinding
	for _, f := range findings {
		if f.Level == sdpp.HistoryLevelWarning {
			warnings = append(warnings, f)
		}
	}
	code := 1
	if report.Valid() && len(warnings) == 0 {
		code = 0
	}
	if *asJSON {
		doc := historyVerifyJSON{Domain: domain.v, Source: source, Valid: report.Valid(), Entries: []historyEntryJSON{},
			Keys: []historyKeyJSON{}, Findings: findingsJSON(findings), DNS: dns, Log: newLogCheckJSON(log, report)}
		for i, e := range report.Entries {
			doc.Entries = append(doc.Entries, historyEntryJSON{Index: i, Event: e.Event, Selector: e.Selector,
				Algorithm: e.Algorithm, Time: e.Time, NotAfter: e.NotAfter, Root: e.Root, Endorser: strPtr(e.Endorser),
				Digest: base64.StdEncoding.EncodeToString(e.Digest())})
		}
		for _, k := range report.Keys {
			doc.Keys = append(doc.Keys, historyKeyJSON{Selector: k.Selector, Algorithm: k.Algorithm,
				Fingerprint: base64.StdEncoding.EncodeToString(k.KeyFingerprint), Root: k.Root, Added: k.Added,
				EndorsedBy: strPtr(k.EndorsedBy), Anchor: k.Anchor, NotAfter: k.NotAfter, Revoked: k.Revoked})
		}
		return code, c.printJSON(doc)
	}
	var result string
	if e := report.Error(); e != nil {
		result = fmt.Sprintf("INVALID%s (%s): %s", atEntry(e.Index), e.Code, e.Text)
	} else {
		unendorsedCount := 0
		for _, f := range findings {
			if f.Code == "unendorsed" {
				unendorsedCount++
			}
		}
		result = "Valid: " + entriesText(len(report.Entries))
		if unendorsedCount > 0 {
			result += fmt.Sprintf(", %d unendorsed", unendorsedCount)
		}
	}
	rows := [][2]string{{"Result", result}}
	label := func(name string, i int) string {
		if i == 0 {
			return name
		}
		return ""
	}
	for i, e := range report.Entries {
		rows = append(rows, [2]string{label("Entries", i), entryText(i, e)})
	}
	for i, k := range report.Keys {
		rows = append(rows, [2]string{label("Keys", i), keyText(k)})
	}
	switch {
	case dns != nil:
		for i, s := range names {
			value := "no key record"
			if dns[s] != nil {
				value = *dns[s]
			}
			rows = append(rows, [2]string{label("DNS", i), s + ": " + value})
		}
	case *withDNS:
		rows = append(rows, [2]string{"DNS", "not compared: the key history is invalid"})
	}
	switch {
	case log != nil:
		rows = append(rows, logStatusRows(log, signalClock().Unix())...)
	case *withLog:
		rows = append(rows, [2]string{"Public log", "not checked: the key history is invalid"})
	}
	for _, f := range warnings {
		rows = append(rows, [2]string{"Warning", findingText(f)})
	}
	fmt.Fprintf(c.stdout, "%s: key history of %s\n", source, domain.v)
	for _, r := range rows {
		c.row(r[0], r[1])
	}
	return code, nil
}

// --- history-log --------------------------------------------------------------------------------

type logMessageJSON struct {
	Index  int     `json:"index"`
	Path   string  `json:"path"`
	SHA256 string  `json:"sha256"`
	Proof  *string `json:"proof"`
}

type historyLogJSON struct {
	History       string           `json:"history"`
	Domain        string           `json:"domain"`
	Entries       int              `json:"entries"`
	Policy        string           `json:"policy"`
	Messages      []logMessageJSON `json:"messages"`
	MissingProofs []int            `json:"missing_proofs"`
	Submit        *string          `json:"submit"`
	Verify        string           `json:"verify"`
}

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func indexList(indexes []int) string {
	parts := make([]string, len(indexes))
	for i, n := range indexes {
		parts[i] = strconv.Itoa(n)
	}
	return "#" + strings.Join(parts, ", #")
}

// historyLog prepares the Sigsum log messages of a key history; it never contacts a log.
func (c *cli) historyLog(args []string) (int, error) {
	fs := c.flags("history-log")
	var out, submitterKey strOpt
	policy := strOpt{v: sigsumPolicy}
	fs.Var(&out, "out", "")
	fs.Var(&policy, "policy", "")
	fs.Var(&submitterKey, "submitter-key", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"}, "out")
	if err != nil {
		return 2, err
	}
	if policy.v == "" {
		return 2, usageError{"--policy needs a Sigsum policy name"}
	}
	path := pos[0]
	lines, err := readHistoryFile(path)
	if err != nil {
		return 2, err
	}
	if len(lines) == 0 {
		return 2, fmt.Errorf("%s: the key history has no entries", path)
	}
	first, err := sdpp.ParseHistoryEntry(lines[0])
	if err != nil {
		code := "malformed"
		var he *sdpp.HistoryError
		if errors.As(err, &he) {
			code = he.Code
		}
		return 2, fmt.Errorf("%s: the key history is invalid at entry #0 (%s): %s; nothing was prepared", path, code,
			errorMessage(err))
	}
	domain := first.Domain
	report, err := sdpp.VerifyHistory(lines, domain)
	if err != nil {
		return 2, err
	}
	if err := checkValid(path, report, "; nothing was prepared"); err != nil {
		return 2, err
	}
	folder := filepath.Dir(path)
	if err := os.MkdirAll(out.v, 0o777); err != nil {
		return 2, err
	}
	type message struct {
		index  int
		target string
		digest []byte
		proof  string
	}
	var messages []message
	added := 0
	for i, line := range lines {
		digest, err := sdpp.HistoryLogMessage(line)
		if err != nil {
			return 2, err
		}
		target := filepath.Join(out.v, strconv.Itoa(i))
		if fileExists(target) {
			same := isRegularFile(target)
			if same {
				head, err := readHead(target, int64(len(digest))+1)
				if err != nil {
					return 2, err
				}
				same = bytes.Equal(head, digest)
			}
			if !same {
				return 2, fmt.Errorf("%s already exists with other content; refusing to overwrite it", target)
			}
		} else {
			if err := writeNew(target, digest, 0o666); err != nil {
				return 2, err
			}
			added++
		}
		proof := filepath.Join(folder, strconv.Itoa(i)+".proof")
		if !isRegularFile(proof) {
			proof = ""
		}
		messages = append(messages, message{i, target, digest, proof})
	}
	missing, have := []int{}, []int{}
	for _, m := range messages {
		if m.proof == "" {
			missing = append(missing, m.index)
		} else {
			have = append(have, m.index)
		}
	}
	var submit *string
	if len(missing) > 0 {
		k := submitterKey.v
		if k == "" {
			k = "SUBMITTER_KEY"
		}
		parts := []string{"sigsum-submit --raw-hash -k", shellQuote(k), "-P", shellQuote(policy.v), "-O", shellQuote(folder)}
		for _, i := range missing {
			parts = append(parts, shellQuote(filepath.Join(out.v, strconv.Itoa(i))))
		}
		s := strings.Join(parts, " ")
		submit = &s
	}
	check := len(lines) - 1
	if len(missing) > 0 {
		check = missing[0]
	}
	verify := fmt.Sprintf("sigsum-verify --raw-hash -k %s -P %s %s < %s", shellQuote(filepath.Join(folder, "submitter.pub")),
		shellQuote(policy.v), shellQuote(filepath.Join(folder, strconv.Itoa(check)+".proof")),
		shellQuote(filepath.Join(out.v, strconv.Itoa(check))))
	if *asJSON {
		doc := historyLogJSON{History: path, Domain: domain, Entries: len(lines), Policy: policy.v, Messages: []logMessageJSON{},
			MissingProofs: missing, Submit: submit, Verify: verify}
		for _, m := range messages {
			doc.Messages = append(doc.Messages, logMessageJSON{Index: m.index, Path: m.target, SHA256: hex.EncodeToString(m.digest),
				Proof: strPtr(m.proof)})
		}
		return 0, c.printJSON(doc)
	}
	var proofs []string
	if len(have) > 0 {
		proofs = append(proofs, "present for "+indexList(have))
	}
	if len(missing) > 0 {
		proofs = append(proofs, "missing for "+indexList(missing))
	}
	name := filepath.Base(path)
	w := c.stdout
	fmt.Fprintf(w, "%s: %s in the key history of %s\n", path, entriesText(len(lines)), domain)
	c.row("Messages", fmt.Sprintf("%s: SHA-256 of each entry, 32 octets per file (%d new)", out.v, added))
	c.row("Proofs", strings.Join(proofs, ", "))
	fmt.Fprintln(w)
	if submit != nil {
		fmt.Fprintf(w, "Log the entries without a proof with Sigsum's tool, which writes N.proof next to %s:\n", name)
		fmt.Fprintf(w, "  %s\n", *submit)
		if submitterKey.v == "" {
			fmt.Fprintln(w, "  SUBMITTER_KEY is the Sigsum submitter's private key (made with sigsum-key), never an SDPP key.")
		}
		fmt.Fprintln(w, "  Add -a TOKEN_KEY -d DOMAIN if the log asks for rate-limit tokens.")
		fmt.Fprintln(w)
	}
	proofURL, _ := sdpp.HistoryProofURL(domain, check)
	submitterURL, _ := sdpp.HistorySubmitterURL(domain)
	fmt.Fprintln(w, "Check a proof:")
	fmt.Fprintf(w, "  %s\n", verify)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Publish each N.proof next to %s, at %s and so on, and the submitter's public key at %s. Nothing was sent to a log.\n",
		name, proofURL, submitterURL)
	return 0, nil
}
