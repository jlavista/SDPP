package sdpp

// Key history (draft-lavista-sdpp-00, "Optional Key History"; libraries/API.md section 6): an
// append-only record of a domain's key changes. Each entry adds, retires or revokes one selector's key.
// It is signed with ML-DSA (the added key proves possession, pb; an active key of the domain endorses
// the change, ob) and linked to the previous entry by SHA-512. Domains serve the entries at
// https://<domain>/.well-known/sdpp/history/entries.txt and record SHA-256 of each entry in a public
// transparency log, so monitors can detect unexpected key changes and verifiers can show when a key
// was added and which key endorsed it. The history is informational: nothing here changes an SDPP
// verification result, and only FetchHistory uses the network.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Key history limits and locations.
const (
	// HistoryVersion is the v= value of every key history entry.
	HistoryVersion = "SDPPKH1"
	// MaxHistoryEntries is the most entries a key history may have.
	MaxHistoryEntries = 2048
	// MaxHistorySize is the largest entries.txt in octets.
	MaxHistorySize = 16777216
	// HistoryDirectory is the path of a domain's key history files.
	HistoryDirectory = "/.well-known/sdpp/history/"
	// HistoryRolePOP is the signing role of pb, the added key's proof of possession.
	HistoryRolePOP = "pop"
	// HistoryRoleEndorse is the signing role of ob, the endorsement by the key named in es.
	HistoryRoleEndorse = "endorse"

	historyEntriesPath = HistoryDirectory + "entries.txt"
	historyKIPrefix    = "SDPP1-KH\x00"
)

// Key history events (HistoryEntry.Event) and finding levels (HistoryFinding.Level).
const (
	HistoryEventAdd     = "add"
	HistoryEventRetire  = "retire"
	HistoryEventRevoke  = "revoke"
	HistoryLevelError   = "error"
	HistoryLevelWarning = "warning"
	HistoryLevelNote    = "note"
)

const (
	historyHash = `[A-Za-z0-9+/]{86}==`
	historyB64  = `[A-Za-z0-9+/]+={0,2}`
	historyTime = `0|[1-9][0-9]{0,11}`
	historyLDH  = `[a-z0-9-]+`
)

var historyEntryRe = regexp.MustCompile(`^v=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=(` + historyLDH +
	`); a=([a-z][a-z0-9-]{0,31}); ph=(` + historyHash + `); t=(` + historyTime + `)` +
	`(?:; na=(` + historyTime + `))?(?:; r=(root))?(?:; prev=(` + historyHash + `))?(?:; es=(` + historyLDH + `))?` +
	`(?:; p=(` + historyB64 + `))?(?:; pb=(` + historyB64 + `))?(?:; ob=(` + historyB64 + `))?$`)

// HistoryError is a malformed key history entry or history, or a broken chain rule. It matches
// ErrHistory and ErrFormat with errors.Is; use errors.As for the code and index.
type HistoryError struct {
	Msg string
	// Code names the rule: "malformed", "empty", "wrong-domain", "bad-genesis", "broken-chain", ...
	Code string
	// Index is the 0-based entry index, or nil.
	Index *int
}

func (e *HistoryError) Error() string { return e.Msg }

// Is reports whether target is ErrHistory or ErrFormat.
func (e *HistoryError) Is(target error) bool { return target == ErrHistory || target == ErrFormat }

func historyErr(msg, code string) *HistoryError { return &HistoryError{Msg: msg, Code: code} }

func malformedEntry(msg string) *HistoryError { return historyErr(msg, "malformed") }

// HistoryEntry is one parsed key history entry.
type HistoryEntry struct {
	// Line is the entry without LF.
	Line string
	// Unsigned is U: Line up to (not including) "; pb=", else up to "; ob=", else the whole line.
	Unsigned string
	// Event is "add", "retire" or "revoke".
	Event     string
	Domain    string
	Selector  string
	Algorithm string
	// KeyFingerprint is the decoded ph: SHA-512 of the key's public key.
	KeyFingerprint []byte
	Time           int64
	// NotAfter is the na retirement cutoff, or nil.
	NotAfter *int64
	// Root is true for r=root.
	Root bool
	// Prev is the decoded prev (SHA-512 of the previous entry's line), or nil.
	Prev []byte
	// Endorser is the es selector, or "".
	Endorser string
	// PublicKey is the decoded p of an add entry, or nil.
	PublicKey []byte
	// Endorsement is the decoded ob, or nil.
	Endorsement []byte
}

// Digest returns SHA-512 of Line: what the next entry's prev and a record's kh commit to.
func (e *HistoryEntry) Digest() []byte { return sha512Of([]byte(e.Line)) }

// HistoryKey is a selector's key as a history records it.
type HistoryKey struct {
	Selector       string
	Algorithm      string
	KeyFingerprint []byte
	PublicKey      []byte
	Root           bool
	// Added is the index of the entry that added the key.
	Added int
	// EndorsedBy is the endorser of its add entry, or "".
	EndorsedBy string
	// Anchor is the index of the unendorsed entry its endorsements trace back to: Added when it was
	// added without endorsement, otherwise the endorser's anchor (0 unless continuity broke).
	Anchor int
	// NotAfter is the retirement cutoff from its add or retire entry, or nil.
	NotAfter *int64
	// Revoked is the index of the entry that revoked it, or nil.
	Revoked *int
}

// HistoryFinding is a chain error, warning or note about an entry (Index) or the whole history (nil
// Index), or a CompareHistoryDNS warning about a selector (Selector set). The Text wording is free.
type HistoryFinding struct {
	Index *int
	// Level is "error", "warning" or "note".
	Level string
	Code  string
	Text  string
	// Selector is set only by CompareHistoryDNS.
	Selector string
}

// HistoryReport is the result of VerifyHistory: the entries accepted before any error, the keys they
// define in order of addition, and every finding in order.
type HistoryReport struct {
	Domain   string
	Entries  []*HistoryEntry
	Keys     []*HistoryKey
	Findings []HistoryFinding
}

// Valid reports whether no finding is an error.
func (r *HistoryReport) Valid() bool { return r.Error() == nil }

// Error returns the first error finding (the history's only error), or nil.
func (r *HistoryReport) Error() *HistoryFinding {
	for i := range r.Findings {
		if r.Findings[i].Level == HistoryLevelError {
			return &r.Findings[i]
		}
	}
	return nil
}

// Key returns the key the history records for selector, or nil.
func (r *HistoryReport) Key(selector string) *HistoryKey {
	for _, k := range r.Keys {
		if k.Selector == selector {
			return k
		}
	}
	return nil
}

// HistoryEndorser is the active key that endorses a new entry: its selector and private key.
type HistoryEndorser struct {
	Selector string
	Key      *PrivateKey
}

// HistoryOptions are the options of HistoryAdd, HistoryRetire and HistoryRevoke.
type HistoryOptions struct {
	// Time is the entry's t (Unix seconds); nil means now.
	Time *int64
	// Endorser endorses the entry (ob); nil makes any entry after the first an unendorsed change.
	Endorser *HistoryEndorser
	// Root marks the added key as a root key (HistoryAdd only).
	Root bool
	// NotAfter sets the added key's retirement cutoff na (HistoryAdd only; HistoryRetire takes it as an
	// argument).
	NotAfter *int64
}

func intPtr(i int) *int { return &i }

// --- Locations ---

func checkHistoryDomain(domain string) error {
	_, err := owner(domain, "a")
	return err
}

// HistoryURL returns https://<domain>/.well-known/sdpp/history/entries.txt.
func HistoryURL(domain string) (string, error) {
	if err := checkHistoryDomain(domain); err != nil {
		return "", err
	}
	return "https://" + domain + historyEntriesPath, nil
}

// HistorySubmitterURL returns https://<domain>/.well-known/sdpp/history/submitter.pub: the
// transparency log submitter's public key.
func HistorySubmitterURL(domain string) (string, error) {
	if err := checkHistoryDomain(domain); err != nil {
		return "", err
	}
	return "https://" + domain + HistoryDirectory + "submitter.pub", nil
}

// HistoryProofURL returns https://<domain>/.well-known/sdpp/history/<index>.proof: the transparency log
// proof of entry index, from 0 to MaxHistoryEntries-1.
func HistoryProofURL(domain string, index int) (string, error) {
	if err := checkHistoryDomain(domain); err != nil {
		return "", err
	}
	if index < 0 || index >= MaxHistoryEntries {
		return "", fmt.Errorf("Entry index must be an integer from 0 to %d", MaxHistoryEntries-1)
	}
	return "https://" + domain + HistoryDirectory + strconv.Itoa(index) + ".proof", nil
}

// --- Entries ---

// HistorySigningInput returns KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U, for role "pop" (pb)
// or "endorse" (ob).
func HistorySigningInput(role, unsigned string) ([]byte, error) {
	if role != HistoryRolePOP && role != HistoryRoleEndorse {
		return nil, errors.New("The role is pop or endorse")
	}
	return []byte(historyKIPrefix + role + "\x00" + unsigned), nil
}

func historyVerifies(alg string, public, signature, message []byte) bool {
	a := lookupAlgorithm(alg)
	if a == nil || len(public) != a.params.PublicKeySize() || len(signature) != a.params.SignatureSize() {
		return false
	}
	pk, err := mldsa.NewPublicKey(a.params, public)
	return err == nil && mldsa.Verify(pk, message, signature, nil) == nil
}

// ParseHistoryEntry parses one entry on its own: the grammar, the entry rules and the proof of
// possession pb. Every failure is a *HistoryError with code "malformed".
func ParseHistoryEntry(line string) (*HistoryEntry, error) {
	e, err := parseHistoryEntry(line)
	if err != nil {
		var he *HistoryError
		if errors.As(err, &he) {
			return nil, he
		}
		return nil, malformedEntry(err.Error())
	}
	return e, nil
}

func parseHistoryEntry(line string) (*HistoryEntry, error) {
	if len(line) > MaxRecordLine {
		return nil, malformedEntry("Entry missing or longer than 131072 octets")
	}
	m := historyEntryRe.FindStringSubmatchIndex(line)
	if m == nil {
		return nil, malformedEntry("Malformed key history entry")
	}
	group := func(i int) (string, bool) {
		if m[2*i] < 0 {
			return "", false
		}
		return line[m[2*i]:m[2*i+1]], true
	}
	event, _ := group(1)
	domain, _ := group(2)
	selector, _ := group(3)
	alg, _ := group(4)
	ph, _ := group(5)
	t, _ := group(6)
	na, hasNA := group(7)
	_, root := group(8)
	prev, hasPrev := group(9)
	es, hasES := group(10)
	p, hasP := group(11)
	pb, hasPB := group(12)
	ob, hasOB := group(13)
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	if hasES {
		if _, err := owner(domain, es); err != nil {
			return nil, err
		}
	}
	a := lookupAlgorithm(alg)
	if a == nil {
		return nil, malformedEntry("Unsupported algorithm " + alg)
	}
	when, _ := strconv.ParseInt(t, 10, 64)
	var cutoff *int64
	if hasNA {
		c, _ := strconv.ParseInt(na, 10, 64)
		cutoff = &c
	}
	if when > maxTimestamp || (cutoff != nil && *cutoff > maxTimestamp) {
		return nil, malformedEntry("Time out of range")
	}
	if hasES != hasOB {
		return nil, malformedEntry("es and ob must appear together")
	}
	unsigned := line
	if hasPB {
		unsigned = line[:m[24]-len("; pb=")]
	} else if hasOB {
		unsigned = line[:m[26]-len("; ob=")]
	}
	keyFingerprint, err := decode64(ph, sha512.Size)
	if err != nil {
		return nil, err
	}
	var public []byte
	if event == HistoryEventAdd {
		if !hasP || !hasPB {
			return nil, malformedEntry("An add entry needs p and pb")
		}
		if es == selector {
			return nil, malformedEntry("A key cannot endorse its own addition")
		}
		if public, err = decode64(p, a.params.PublicKeySize()); err != nil {
			return nil, err
		}
		if !bytes.Equal(sha512Of(public), keyFingerprint) {
			return nil, malformedEntry("ph is not the SHA-512 of p")
		}
		proof, err := decode64(pb, a.params.SignatureSize())
		if err != nil {
			return nil, err
		}
		input, _ := HistorySigningInput(HistoryRolePOP, unsigned)
		if !historyVerifies(alg, public, proof, input) {
			return nil, malformedEntry("The proof of possession (pb) does not verify")
		}
	} else if root || hasP || hasPB {
		return nil, malformedEntry("A " + event + " entry has no r, p or pb")
	} else if (event == HistoryEventRetire) != hasNA {
		return nil, malformedEntry("A retire entry needs na, and a revoke entry has none")
	}
	entry := &HistoryEntry{Line: line, Unsigned: unsigned, Event: event, Domain: domain, Selector: selector,
		Algorithm: alg, KeyFingerprint: keyFingerprint, Time: when, NotAfter: cutoff, Root: root, Endorser: es,
		PublicKey: public}
	if hasPrev {
		if entry.Prev, err = decode64(prev, sha512.Size); err != nil {
			return nil, err
		}
	}
	if hasOB {
		if entry.Endorsement, err = decode64(ob, -1); err != nil {
			return nil, err
		}
	}
	return entry, nil
}

// SplitHistory splits entries.txt into its entries: printable ASCII lines of at most 131072 octets,
// each ending in LF, no empty lines, at most MaxHistoryEntries entries and MaxHistorySize octets.
// Empty input has no entries. An error is a *HistoryError with code "malformed" and no index.
func SplitHistory(data []byte) ([]string, error) {
	if len(data) == 0 {
		return []string{}, nil
	}
	if len(data) > MaxHistorySize {
		return nil, malformedEntry(fmt.Sprintf("The key history exceeds %d octets", MaxHistorySize))
	}
	if data[len(data)-1] != '\n' {
		return nil, malformedEntry("Every key history entry must end in LF")
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if len(lines) > MaxHistoryEntries {
		return nil, malformedEntry(fmt.Sprintf("The key history has more than %d entries", MaxHistoryEntries))
	}
	for _, line := range lines {
		if len(line) > MaxRecordLine || !printable([]byte(line)) {
			return nil, malformedEntry("Empty line, line over 131072 octets, or octet outside printable ASCII")
		}
	}
	return lines, nil
}

// --- Verification ---

// VerifyHistory checks a domain's whole history in order (the chain rules of API.md section 6).
// Checking stops at the first error, whose index and code are reported and after which nothing is
// accepted. Unendorsed changes after the first entry are "unendorsed" warnings. Only an invalid domain
// is returned as an error.
func VerifyHistory(lines []string, domain string) (*HistoryReport, error) {
	if err := checkHistoryDomain(domain); err != nil {
		return nil, err
	}
	report := &HistoryReport{Domain: domain, Entries: []*HistoryEntry{}, Keys: []*HistoryKey{}, Findings: []HistoryFinding{}}
	if len(lines) > MaxHistoryEntries {
		report.Findings = append(report.Findings, HistoryFinding{Index: intPtr(MaxHistoryEntries), Level: HistoryLevelError,
			Code: "malformed", Text: fmt.Sprintf("The key history has more than %d entries", MaxHistoryEntries)})
		return report, nil
	}
	if len(lines) == 0 {
		report.Findings = append(report.Findings, HistoryFinding{Level: HistoryLevelError, Code: "empty",
			Text: "The key history has no entries"})
		return report, nil
	}
	var previous *HistoryEntry
	for i, line := range lines {
		entry, err := ParseHistoryEntry(line)
		if err == nil {
			err = report.apply(i, entry, previous)
		}
		if err != nil {
			he := err.(*HistoryError)
			report.Findings = append(report.Findings, HistoryFinding{Index: intPtr(i), Level: HistoryLevelError,
				Code: he.Code, Text: he.Msg})
			return report, nil
		}
		report.Entries = append(report.Entries, entry)
		previous = entry
	}
	return report, nil
}

// ReadHistory is SplitHistory then VerifyHistory; a framing error becomes a report with no entries and
// one "malformed" error without index.
func ReadHistory(data []byte, domain string) (*HistoryReport, error) {
	lines, err := SplitHistory(data)
	if err != nil {
		if derr := checkHistoryDomain(domain); derr != nil {
			return nil, derr
		}
		return &HistoryReport{Domain: domain, Entries: []*HistoryEntry{}, Keys: []*HistoryKey{},
			Findings: []HistoryFinding{{Level: HistoryLevelError, Code: "malformed", Text: err.Error()}}}, nil
	}
	return VerifyHistory(lines, domain)
}

// apply checks entry i against the chain rules and records its effect; an error is a *HistoryError.
func (r *HistoryReport) apply(i int, entry, previous *HistoryEntry) error {
	if entry.Domain != r.Domain {
		return historyErr(fmt.Sprintf("The entry is for %s, not %s", entry.Domain, r.Domain), "wrong-domain")
	}
	if previous == nil {
		if entry.Event != HistoryEventAdd || entry.Prev != nil || entry.Endorser != "" {
			return historyErr("The first entry must add a key, without prev or an endorsement", "bad-genesis")
		}
		r.Findings = append(r.Findings, HistoryFinding{Index: intPtr(i), Level: HistoryLevelNote, Code: "genesis",
			Text: entry.Selector + " is the first key, trusted on first use"})
	} else if !bytes.Equal(entry.Prev, previous.Digest()) {
		return historyErr("prev is not the SHA-512 of the previous entry", "broken-chain")
	} else if entry.Time < previous.Time {
		return historyErr("t is earlier than the previous entry's t", "time-reversal")
	}
	active := func(selector string) *HistoryKey {
		if k := r.Key(selector); k != nil && k.Revoked == nil {
			return k
		}
		return nil
	}
	if entry.Endorser != "" {
		endorser := active(entry.Endorser)
		if endorser == nil {
			return historyErr("The endorser "+entry.Endorser+" is not an active key", "bad-endorser")
		}
		var roots []string
		for _, k := range r.Keys {
			if k.Revoked == nil && k.Root {
				roots = append(roots, k.Selector)
			}
		}
		ownChange := entry.Event != HistoryEventAdd && entry.Endorser == entry.Selector
		if len(roots) > 0 && !endorser.Root && !ownChange {
			return historyErr("While a root key is active, only a root key ("+strings.Join(roots, ", ")+") endorses", "needs-root")
		}
		input, _ := HistorySigningInput(HistoryRoleEndorse, entry.Unsigned)
		if !historyVerifies(endorser.Algorithm, endorser.PublicKey, entry.Endorsement, input) {
			return historyErr("The endorsement by "+entry.Endorser+" does not verify", "bad-endorsement")
		}
	} else if previous != nil {
		r.Findings = append(r.Findings, HistoryFinding{Index: intPtr(i), Level: HistoryLevelWarning, Code: "unendorsed",
			Text: "Unendorsed " + entry.Event + " of " + entry.Selector + ": no active key approved it"})
	}
	key := r.Key(entry.Selector)
	if entry.Event == HistoryEventAdd {
		if key != nil {
			return historyErr("The selector "+entry.Selector+" was already added; selectors are never reused", "reused-selector")
		}
		anchor := i
		if entry.Endorser != "" {
			anchor = active(entry.Endorser).Anchor
		}
		r.Keys = append(r.Keys, &HistoryKey{Selector: entry.Selector, Algorithm: entry.Algorithm,
			KeyFingerprint: entry.KeyFingerprint, PublicKey: entry.PublicKey, Root: entry.Root, Added: i,
			EndorsedBy: entry.Endorser, Anchor: anchor, NotAfter: entry.NotAfter})
		return nil
	}
	if key == nil || key.Revoked != nil {
		return historyErr(entry.Selector+" is not an active key", "not-active")
	}
	if key.Algorithm != entry.Algorithm || !bytes.Equal(key.KeyFingerprint, entry.KeyFingerprint) {
		return historyErr("a or ph differs from the key added for "+entry.Selector, "wrong-key")
	}
	if entry.Event == HistoryEventRetire {
		if key.NotAfter != nil {
			return historyErr(entry.Selector+" already has a retirement cutoff", "already-retired")
		}
		key.NotAfter = entry.NotAfter
	} else {
		key.Revoked = intPtr(i)
	}
	return nil
}

func historyDate(when int64) string { return time.Unix(when, 0).UTC().Format("2006-01-02") }

func entryCount(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}

// HistoryKeySummary returns the one-line summary a verifier shows beside, never instead of, the SDPP
// result of a record signed by selector with publicKey (API.md section 6, "Summary").
func HistoryKeySummary(report *HistoryReport, selector string, publicKey []byte) string {
	if e := report.Error(); e != nil {
		where := ""
		if e.Index != nil {
			where = fmt.Sprintf(" at entry #%d", *e.Index)
		}
		return fmt.Sprintf("Key history: INVALID%s (%s)", where, e.Code)
	}
	key := report.Key(selector)
	if key == nil {
		return fmt.Sprintf("Key history: WARNING, %s is not in the key history of %s", selector, report.Domain)
	}
	if !bytes.Equal(key.KeyFingerprint, sha512Of(publicKey)) {
		return "Key history: WARNING, this is not the key the history records for " + selector
	}
	var how string
	switch {
	case key.Added == 0:
		how = "first key, trusted on first use"
	case key.Anchor == key.Added:
		how = "WARNING: unendorsed change"
	case key.Anchor != 0:
		how = fmt.Sprintf("endorsed by %s, but WARNING: that traces back to the unendorsed entry #%d", key.EndorsedBy, key.Anchor)
	default:
		how = "endorsed by " + key.EndorsedBy
	}
	parts := []string{fmt.Sprintf("Key history: %s added %s, %s", selector, historyDate(report.Entries[key.Added].Time), how)}
	if key.Root {
		parts = append(parts, "WARNING: this is a root key, which must not sign content")
	}
	if key.NotAfter != nil {
		parts = append(parts, "retired from "+historyDate(*key.NotAfter))
	}
	if key.Revoked != nil {
		revoke := report.Entries[*key.Revoked]
		text := "revoked " + historyDate(revoke.Time)
		if revoke.Endorser == "" {
			text += " (WARNING: unendorsed)"
		}
		parts = append(parts, text)
	}
	unendorsed := 0
	for _, f := range report.Findings {
		if f.Code == "unendorsed" {
			unendorsed++
		}
	}
	count := entryCount(len(report.Entries))
	if unendorsed > 0 {
		count += fmt.Sprintf(", %d unendorsed", unendorsed)
	}
	return strings.Join(append(parts, count), "; ")
}

// --- Monitoring ---

// CompareHistoryDNS returns the warnings from comparing a valid history with live key records: dns maps
// each selector to its single SDPP key record TXT string, or nil when there is none. Pass every
// selector in the history and any seen in signed content; active non-root history keys missing from dns
// count as absent. The warnings have Selector set and no index, sorted by selector; none for an invalid
// history.
func CompareHistoryDNS(report *HistoryReport, dns map[string]*string) []HistoryFinding {
	found := []HistoryFinding{}
	if !report.Valid() {
		return found
	}
	warn := func(selector, code, text string) {
		found = append(found, HistoryFinding{Level: HistoryLevelWarning, Code: code, Text: text, Selector: selector})
	}
	seen := map[string]bool{}
	var selectors []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			selectors = append(selectors, s)
		}
	}
	for s := range dns {
		add(s)
	}
	for _, k := range report.Keys {
		if k.Revoked == nil && !k.Root {
			add(k.Selector)
		}
	}
	sort.Strings(selectors)
	for _, selector := range selectors {
		txt, key := dns[selector], report.Key(selector)
		if txt == nil {
			if key != nil && key.Revoked == nil && !key.Root {
				warn(selector, "missing-from-dns", selector+" is active in the history but has no key record")
			}
			continue
		}
		m := keyRecordRe.FindStringSubmatch(*txt)
		var ph []byte
		var cutoff *int64
		ok := m != nil
		if ok && m[2] != "" {
			var err error
			ph, err = decode64(m[2], sha512.Size)
			ok = err == nil
		}
		if ok && m[3] != "" {
			c, _ := strconv.ParseInt(m[3], 10, 64)
			cutoff, ok = &c, c <= maxTimestamp
		}
		switch {
		case !ok:
			warn(selector, "malformed-dns", "The key record of "+selector+" is malformed")
		case key == nil:
			if ph != nil {
				warn(selector, "not-in-history", "DNS publishes a key for "+selector+", which the history lacks")
			}
		case ph == nil:
			if key.Revoked == nil {
				warn(selector, "revocation-not-logged", selector+" is revoked in DNS but not in the history")
			}
		case key.Revoked != nil:
			warn(selector, "revoked-key-in-dns", selector+" is revoked in the history but still published")
		case m[1] != key.Algorithm || !bytes.Equal(ph, key.KeyFingerprint):
			warn(selector, "dns-key-changed", "DNS publishes a different key for "+selector+" than the history")
		case key.Root:
			warn(selector, "root-key-in-dns", "The root key "+selector+" is published in DNS; keep it offline")
		case !sameCutoff(cutoff, key.NotAfter):
			warn(selector, "na-mismatch", "DNS and the history disagree on the retirement cutoff of "+selector)
		}
	}
	return found
}

func sameCutoff(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// FindHistoryForks parses each line (a *HistoryError otherwise) and returns the groups of different
// entries for the same domain with the same prev (rival first entries have none): the groups with more
// than one distinct line, in order of first occurrence, each sorted in ASCII order without duplicates.
// An honest publisher never produces one.
func FindHistoryForks(lines []string) ([][]string, error) {
	type fork struct{ domain, prev string }
	var order []fork
	groups := map[fork]map[string]bool{}
	for _, line := range lines {
		entry, err := ParseHistoryEntry(line)
		if err != nil {
			return nil, err
		}
		k := fork{entry.Domain, string(entry.Prev)}
		if groups[k] == nil {
			groups[k] = map[string]bool{}
			order = append(order, k)
		}
		groups[k][line] = true
	}
	found := [][]string{}
	for _, k := range order {
		if len(groups[k]) > 1 {
			group := make([]string, 0, len(groups[k]))
			for line := range groups[k] {
				group = append(group, line)
			}
			sort.Strings(group)
			found = append(found, group)
		}
	}
	return found, nil
}

// HistoryDivergence compares a previously seen copy pinned with current: ok is false when current keeps
// every pinned entry (it may append); otherwise index is the first entry rewritten or removed.
func HistoryDivergence(pinned, current []string) (index int, ok bool) {
	for i, line := range pinned {
		if i >= len(current) || current[i] != line {
			return i, true
		}
	}
	return 0, false
}

// HistoryLogMessage returns the 32 octets recorded in a transparency log for an entry: SHA-256 of the
// line without its LF. The line must be 1 to 131072 printable ASCII octets; it is not otherwise parsed.
func HistoryLogMessage(line string) ([]byte, error) {
	if len(line) > MaxRecordLine || !printable([]byte(line)) {
		return nil, errors.New("Expected a key history entry line")
	}
	sum := sha256.Sum256([]byte(line))
	return sum[:], nil
}

// --- The kh evidence field ---

// HistoryPointer returns the kh value for records signed now: canonical Base64 SHA-512 of the newest
// entry (SignOptions.HistoryPointer).
func HistoryPointer(lines []string) (string, error) {
	if len(lines) == 0 {
		return "", errors.New("An empty key history has no newest entry")
	}
	return b64(sha512Of([]byte(lines[len(lines)-1]))), nil
}

// CheckHistoryPointer reports where a record's kh pointer places its signing in a valid history of its
// domain: a "pointer-found" note at entry j, with "pointer-before-added" or "pointer-after-revoked"
// warnings when the signing selector was added after j or revoked at or before j; otherwise one
// "pointer-ambiguous", "pointer-malformed" or "pointer-not-found" warning. Empty when the record has no
// kh, the history is invalid, or the domains differ.
func CheckHistoryPointer(report *HistoryReport, record *Record) []HistoryFinding {
	var values []string
	for _, f := range record.Evidence {
		if f.Name == "kh" {
			values = append(values, f.Value)
		}
	}
	if len(values) == 0 || !report.Valid() || record.Domain != report.Domain {
		return []HistoryFinding{}
	}
	warning := func(code, text string) []HistoryFinding {
		return []HistoryFinding{{Level: HistoryLevelWarning, Code: code, Text: text}}
	}
	if len(values) > 1 {
		return warning("pointer-ambiguous", "The record has more than one kh pointer; all are ignored")
	}
	digest, err := decode64(values[0], sha512.Size)
	if err != nil {
		return warning("pointer-malformed", "The kh pointer is not a SHA-512 entry hash")
	}
	j := -1
	for i, e := range report.Entries {
		if bytes.Equal(e.Digest(), digest) {
			j = i
			break
		}
	}
	if j < 0 {
		return warning("pointer-not-found", "The kh pointer matches no entry: the history was rewritten or the pointer altered")
	}
	found := []HistoryFinding{{Index: intPtr(j), Level: HistoryLevelNote, Code: "pointer-found",
		Text: "The record claims to have been signed when the history had " + entryCount(j+1)}}
	key := report.Key(record.Selector)
	if key != nil && key.Added > j {
		found = append(found, HistoryFinding{Index: intPtr(j), Level: HistoryLevelWarning, Code: "pointer-before-added",
			Text: fmt.Sprintf("%s was added after entry #%d", record.Selector, j)})
	}
	if key != nil && key.Revoked != nil && *key.Revoked <= j {
		found = append(found, HistoryFinding{Index: intPtr(j), Level: HistoryLevelWarning, Code: "pointer-after-revoked",
			Text: fmt.Sprintf("%s was revoked at or before entry #%d", record.Selector, j)})
	}
	return found
}

// --- Publishing ---

func historyWhen(value *int64) (int64, error) {
	when := time.Now().Unix()
	if value != nil {
		when = *value
	}
	if when < 0 || when > maxTimestamp {
		return 0, errors.New("Times are integers from 0 to 253402300799")
	}
	return when, nil
}

// historyExisting checks the history a builder appends to: nil for an empty one.
func historyExisting(lines []string, domain string) (*HistoryReport, error) {
	if len(lines) == 0 {
		return nil, checkHistoryDomain(domain)
	}
	report, err := VerifyHistory(lines, domain)
	if err != nil {
		return nil, err
	}
	if e := report.Error(); e != nil {
		where := "?"
		if e.Index != nil {
			where = strconv.Itoa(*e.Index)
		}
		return nil, &HistoryError{Msg: fmt.Sprintf("The existing key history is invalid at entry #%s (%s): %s",
			where, e.Code, e.Text), Code: e.Code, Index: e.Index}
	}
	return report, nil
}

// historyFinish signs the unsigned entry (pb with key, ob with the endorser) and checks that the
// history stays valid.
func historyFinish(lines []string, domain, unsigned string, key *PrivateKey, endorser *HistoryEndorser) (string, error) {
	line := unsigned
	sign := func(k *PrivateKey, role, field string) error {
		input, _ := HistorySigningInput(role, unsigned)
		sig, err := k.sk.Sign(nil, input, nil)
		if err != nil {
			return err
		}
		line += "; " + field + "=" + b64(sig)
		return nil
	}
	if key != nil {
		if err := sign(key, HistoryRolePOP, "pb"); err != nil {
			return "", err
		}
	}
	if endorser != nil {
		if err := sign(endorser.Key, HistoryRoleEndorse, "ob"); err != nil {
			return "", err
		}
	}
	report, err := VerifyHistory(append(append([]string{}, lines...), line), domain)
	if err != nil {
		return "", err
	}
	if e := report.Error(); e != nil {
		return "", &HistoryError{Msg: fmt.Sprintf("The new entry would break the key history (%s): %s", e.Code, e.Text),
			Code: e.Code, Index: e.Index}
	}
	return line, nil
}

func historyFields(event, domain, selector, alg string, keyFingerprint []byte, when int64, notAfter *int64, root bool,
	lines []string, endorser *HistoryEndorser) ([]string, error) {
	fields := []string{"v=" + HistoryVersion, "e=" + event, "d=" + domain, "s=" + selector, "a=" + alg,
		"ph=" + b64(keyFingerprint), "t=" + strconv.FormatInt(when, 10)}
	if notAfter != nil {
		na, err := historyWhen(notAfter)
		if err != nil {
			return nil, err
		}
		fields = append(fields, "na="+strconv.FormatInt(na, 10))
	}
	if root {
		fields = append(fields, "r=root")
	}
	if len(lines) > 0 {
		prev, _ := HistoryPointer(lines)
		fields = append(fields, "prev="+prev)
	}
	if endorser != nil {
		if !endorser.Key.valid() {
			return nil, formatErr("Expected an ML-DSA private key")
		}
		if _, err := owner(domain, endorser.Selector); err != nil {
			return nil, err
		}
		fields = append(fields, "es="+endorser.Selector)
	}
	return fields, nil
}

// HistoryAdd returns the add entry (without LF) that appends key under selector to the valid history
// lines (empty to start one). Without opts.Endorser (the selector and private key of an active key),
// any entry after the first is an unendorsed change, which verifiers and monitors flag. It returns a
// *HistoryError rather than an entry that breaks a chain rule. Signatures are hedged.
func HistoryAdd(lines []string, domain, selector string, key *PrivateKey, opts *HistoryOptions) (string, error) {
	var o HistoryOptions
	if opts != nil {
		o = *opts
	}
	if _, err := historyExisting(lines, domain); err != nil {
		return "", err
	}
	if _, err := owner(domain, selector); err != nil {
		return "", err
	}
	if !key.valid() {
		return "", formatErr("Expected an ML-DSA private key")
	}
	when, err := historyWhen(o.Time)
	if err != nil {
		return "", err
	}
	public := key.PublicKey()
	fields, err := historyFields(HistoryEventAdd, domain, selector, key.alg.name, sha512Of(public), when, o.NotAfter,
		o.Root, lines, o.Endorser)
	if err != nil {
		return "", err
	}
	fields = append(fields, "p="+b64(public))
	return historyFinish(lines, domain, strings.Join(fields, "; "), key, o.Endorser)
}

func historyChange(event string, lines []string, domain, selector string, notAfter *int64, opts *HistoryOptions) (string, error) {
	var o HistoryOptions
	if opts != nil {
		o = *opts
	}
	if o.Root || o.NotAfter != nil {
		return "", errors.New("Root and NotAfter are options of HistoryAdd only")
	}
	report, err := historyExisting(lines, domain)
	if err != nil {
		return "", err
	}
	var key *HistoryKey
	if report != nil {
		key = report.Key(selector)
	}
	if key == nil || key.Revoked != nil {
		return "", &HistoryError{Msg: selector + " is not an active key in the history", Code: "not-active",
			Index: intPtr(len(lines))}
	}
	when, err := historyWhen(o.Time)
	if err != nil {
		return "", err
	}
	fields, err := historyFields(event, domain, selector, key.Algorithm, key.KeyFingerprint, when, notAfter, false,
		lines, o.Endorser)
	if err != nil {
		return "", err
	}
	return historyFinish(lines, domain, strings.Join(fields, "; "), nil, o.Endorser)
}

// HistoryRetire returns the retire entry setting the retirement cutoff notAfter (the key record's na)
// of an active key; a and ph come from the history. The key may endorse its own retirement.
func HistoryRetire(lines []string, domain, selector string, notAfter int64, opts *HistoryOptions) (string, error) {
	return historyChange(HistoryEventRetire, lines, domain, selector, &notAfter, opts)
}

// HistoryRevoke returns the revoke entry for an active key. The key may endorse its own revocation;
// revoke its DNS key record first.
func HistoryRevoke(lines []string, domain, selector string, opts *HistoryOptions) (string, error) {
	return historyChange(HistoryEventRevoke, lines, domain, selector, nil, opts)
}
