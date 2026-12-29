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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const WitnessPolicyVersion = "2026-12-25"

// WitnessThreshold is the default age, in seconds, below which a public record is Recent.
const WitnessThreshold = 30 * 86400
const captureDate = "20060102150405"
const maxReplays = 8
const maxIndexBytes = 65536

var (
	errWitnessLimit = errors.New("witness response exceeds size limit")
	witPattern      = regexp.MustCompile(`^([a-z0-9-]{1,16}):([a-zA-Z0-9_.-]{1,128})$`)
	permaPattern    = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
)

// CheckWitnessPointer validates the unsigned value, not a URL or an assertion of publication.
func CheckWitnessPointer(value string) error {
	m := witPattern.FindStringSubmatch(value)
	if m == nil {
		return formatErr("Malformed witness pointer")
	}
	switch m[1] {
	case "ia", "arquivo":
		if date, err := time.Parse(captureDate, m[2]); err != nil || date.Year() == 0 {
			return formatErr("Invalid UTC witness timestamp")
		}
	case "perma":
		if !permaPattern.MatchString(m[2]) {
			return formatErr("Invalid Perma.cc identifier")
		}
	}
	return nil
}

func appendWitnesses(line string, pointers []string) (string, error) {
	for _, p := range pointers {
		if err := CheckWitnessPointer(p); err != nil {
			return "", err
		}
		line += "; wit=" + p
	}
	return line, nil
}

// AddWitnesses appends missing pointers without re-signing. Pass the sidecar itself for detached files.
func AddWitnesses(data []byte, filename string, pointers func(domain, selector, ph string) ([]string, error)) ([]byte, error) {
	payload := data
	var found *Extracted
	if !strings.HasSuffix(strings.ToLower(filename), ".sdpp") {
		var err error
		found, err = extract(data, filename)
		if err != nil {
			return nil, err
		}
		if found == nil || found.Payload == nil {
			return nil, formatErr("No embedded signature found")
		}
		payload = found.Payload
	}
	lines, err := ParseSidecar(payload)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, line := range lines {
		r, err := ParseRecord(line)
		if err != nil {
			return nil, err
		}
		ph, err := KeyFingerprint(r.PublicKey)
		if err != nil {
			return nil, err
		}
		values, err := pointers(r.Domain, r.Selector, ph)
		if err != nil {
			return nil, err
		}
		seen := make(map[string]bool)
		for _, f := range r.Evidence {
			if f.Name == "wit" {
				seen[f.Value] = true
			}
		}
		var add []string
		for _, p := range values {
			if !seen[p] {
				add = append(add, p)
				seen[p] = true
			}
		}
		line, err = appendWitnesses(line, add)
		if err != nil {
			return nil, err
		}
		if _, err = ParseRecord(line); err != nil {
			return nil, err
		}
		out.WriteString(line + "\n")
	}
	if bytes.Equal(bytes.TrimSuffix(out.Bytes(), []byte("\n")), bytes.TrimSuffix(payload, []byte("\n"))) {
		return nil, errors.New("no new witness pointers for these records")
	}
	if _, err := ParseSidecar(out.Bytes()); err != nil {
		return nil, err
	}
	if found != nil {
		return rewriteEmbedded(data, filename, found, out.Bytes())
	}
	return out.Bytes(), nil
}

type Observation struct {
	At    int64  `json:"at"`
	Match bool   `json:"match"`
	URL   string `json:"url"`
}
type Witness struct {
	ID           string        `json:"id"`
	Observations []Observation `json:"observations"`
	Links        []string      `json:"links,omitempty"`
	Note         string        `json:"note,omitempty"`
}
type WitnessReport struct {
	Witnesses     []Witness `json:"witnesses"`
	FirstSeen     *int64    `json:"first_seen"`
	OnRecordSince *int64    `json:"on_record_since"`
	// Recent reports that OnRecordSince is less than Threshold seconds old. Show a new-key warning with the result.
	Recent       bool   `json:"recent"`
	Conflict     *int64 `json:"conflict,omitempty"`
	Threshold    int64  `json:"threshold"`
	MinWitnesses int    `json:"min_witnesses"`
}

type WitnessOptions struct {
	// Nil selects all registered profiles; an empty slice disables all queries.
	IDs          []string
	MinWitnesses int
	// Threshold sets Recent (nil: WitnessThreshold). It never changes the status.
	Threshold *int64
	// Refresh bypasses cached observations when a publisher rechecks a new capture.
	Refresh bool
	// Get replaces the bounded HTTP 200 transport. Return decoded bytes, without following redirects.
	Get func(ctx context.Context, address string, limit int, at int64) ([]byte, error)
}

func (p WitnessOptions) policy() (WitnessOptions, error) {
	if p.IDs == nil {
		p.IDs = []string{"ia", "arquivo", "perma"}
	}
	if p.MinWitnesses == 0 {
		p.MinWitnesses = 1
	}
	if p.Threshold == nil {
		t := int64(WitnessThreshold)
		p.Threshold = &t
	}
	if p.MinWitnesses < 1 || p.MinWitnesses > 2 || *p.Threshold < 0 {
		return p, errors.New("expected a witness minimum of 1 or 2 and a nonnegative age")
	}
	for i, id := range p.IDs {
		if (id != "ia" && id != "arquivo" && id != "perma") || slices.Contains(p.IDs[:i], id) {
			return p, fmt.Errorf("invalid or duplicate witness %q; expected ia, arquivo or perma", id)
		}
	}
	return p, nil
}

func assessWitnesses(rows []Witness, now, threshold int64, minimum int) *WitnessReport {
	report := &WitnessReport{Witnesses: rows, Threshold: threshold, MinWitnesses: minimum}
	boundary := int64(-1)
	for _, w := range rows {
		if w.ID != "ia" && w.ID != "arquivo" {
			continue
		}
		for _, o := range w.Observations {
			if !o.Match && o.At <= now {
				boundary = max(boundary, o.At)
			}
		}
	}
	matching := make(map[string]bool)
	for _, w := range rows {
		if w.ID != "ia" && w.ID != "arquivo" {
			continue
		}
		for _, o := range w.Observations {
			if o.At <= boundary || o.At > now {
				continue
			}
			if report.FirstSeen == nil || o.At < *report.FirstSeen {
				report.FirstSeen = &o.At
			}
			matching[w.ID] = true
		}
	}
	if report.FirstSeen == nil && boundary >= 0 {
		report.Conflict = &boundary
	}
	if len(matching) >= minimum {
		report.OnRecordSince = report.FirstSeen
		report.Recent = *report.FirstSeen > now-threshold
	}
	return report
}

type capture struct {
	at                          int64
	domain, selector, line, url string
}
type witnessEntry struct {
	rows    []capture
	note    string
	expires time.Time
}

var witnessCache = struct {
	sync.Mutex
	entries map[string]witnessEntry
	backoff map[string]time.Time
}{entries: make(map[string]witnessEntry), backoff: make(map[string]time.Time)}

func getWitness(ctx context.Context, address string, limit int, at int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "SDPP key record verifier")
	witnessCache.Lock()
	until := witnessCache.backoff[req.URL.Host]
	witnessCache.Unlock()
	if time.Now().Before(until) {
		return nil, errors.New("witness rate limited")
	}
	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		retry := resp.Header.Get("Retry-After")
		seconds, err := strconv.ParseInt(retry, 10, 32)
		if err != nil {
			seconds = 300
			if t, err := http.ParseTime(retry); err == nil {
				seconds = int64(time.Until(t).Seconds()) + 1
			}
		}
		witnessCache.Lock()
		witnessCache.backoff[req.URL.Host] = time.Now().Add(time.Duration(max(seconds, 60)) * time.Second)
		witnessCache.Unlock()
	}
	if at >= 0 {
		return ReadWitnessReplay(resp, at)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("witness HTTP %d", resp.StatusCode)
	}
	if coding := strings.Join(resp.Header.Values("Content-Encoding"), ","); coding != "" && !strings.EqualFold(coding, "identity") {
		return nil, errors.New("unexpected witness content encoding")
	}
	return boundedWitnessBody(resp.Body, limit)
}

// ReadWitnessReplay reads an untrusted raw archive replay at a UTC Unix time.
// The caller must check the exact original URL and status, disable redirects,
// close resp.Body and validate the returned record. Some archives send gzip
// even when asked for identity. Limit both the wire and decoded representations.
func ReadWitnessReplay(resp *http.Response, at int64) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("witness HTTP %d", resp.StatusCode)
	}
	if date := resp.Header.Get("Memento-Datetime"); date != "" {
		if t, err := http.ParseTime(date); err != nil || t.Unix() != at {
			return nil, errors.New("wrong replay time")
		}
	}
	var body io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))) {
	case "", "identity":
	case "gzip":
		if !resp.Uncompressed {
			compressed, err := boundedWitnessBody(body, 8192)
			if err != nil {
				return nil, err
			}
			reader, err := gzip.NewReader(bytes.NewReader(compressed))
			if err != nil {
				return nil, err
			}
			defer reader.Close()
			body = reader
		}
	default:
		return nil, errors.New("unexpected witness content encoding")
	}
	return boundedWitnessBody(body, MaxHTTPSKeyFile)
}

func boundedWitnessBody(body io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if len(data) > limit {
		return nil, errWitnessLimit
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

func captureDates(id, target string, index []byte, now int64) ([]string, bool, error) {
	var stamps []string
	count := 0
	keep := func(stamp, original, status string) {
		t, err := time.Parse(captureDate, stamp)
		if err == nil && original == target && status == "200" && t.Unix() >= 0 && t.Unix() <= now {
			stamps = append(stamps, stamp)
		}
	}
	if id == "ia" {
		var rows [][]string
		if err := json.Unmarshal(index, &rows); err != nil {
			return nil, false, err
		}
		if len(rows) == 0 {
			return nil, false, nil
		}
		if !slices.Equal(rows[0], []string{"timestamp", "original", "statuscode", "digest"}) {
			return nil, false, errors.New("unexpected CDX header")
		}
		count = len(rows) - 1
		for _, row := range rows[1:] {
			if len(row) == 4 {
				keep(row[0], row[1], row[2])
			}
		}
	} else {
		for line := range bytes.Lines(index) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			count++
			var row struct {
				Timestamp, URL string
				Status         json.Number
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return nil, count > maxReplays, err
			}
			keep(row.Timestamp, row.URL, row.Status.String())
		}
	}
	slices.Sort(stamps)
	stamps = slices.Compact(stamps)
	slices.Reverse(stamps)
	return stamps[:min(len(stamps), maxReplays)], count > maxReplays, nil
}

func readWitness(ctx context.Context, id, target string, now int64, opts WitnessOptions) (rows []capture, truncated bool, err error) {
	get := opts.Get
	if get == nil {
		get = getWitness
	}
	index, replay := "https://web.archive.org/cdx/search/cdx", "https://web.archive.org/web/"
	params := url.Values{"url": {target}, "output": {"json"}}
	// One extra row signals that older captures might be missing, even after filtering.
	limit := strconv.Itoa(maxReplays + 1)
	if id == "ia" {
		params.Set("fl", "timestamp,original,statuscode,digest")
		params.Set("filter", "statuscode:200")
		params.Set("limit", "-"+limit)
	} else {
		index, replay = "https://arquivo.pt/wayback/cdx", "https://arquivo.pt/noFrame/replay/"
		params.Set("fields", "timestamp,url,status,digest")
		params.Set("filter", "=status:200")
		params.Set("sort", "reverse")
		params.Set("limit", limit)
	}
	data, err := get(ctx, index+"?"+params.Encode(), maxIndexBytes, -1)
	if len(data) > maxIndexBytes || errors.Is(err, errWitnessLimit) {
		return nil, true, errors.New("witness index exceeds size limit")
	}
	if err != nil {
		return nil, false, err
	}
	stamps, truncated, err := captureDates(id, target, data, now)
	if err != nil {
		return nil, truncated, err
	}
	for _, stamp := range stamps {
		date, _ := time.Parse(captureDate, stamp)
		link := replay + stamp + "id_/" + target
		body, err := get(ctx, link, MaxHTTPSKeyFile, date.Unix())
		if err != nil {
			return rows, truncated, err
		}
		// A different well-formed record at this exact URL is a conflict, not an unavailable capture.
		if f, err := parsePublicFile(body, true); err == nil {
			rows = append(rows, capture{date.Unix(), f.Domain, f.Selector, f.dnsLine(), link})
		}
	}
	return rows, truncated, nil
}

func cachedWitness(ctx context.Context, id, target, expected string, now int64, opts WitnessOptions) witnessEntry {
	key := id + ":" + target + ":" + expected
	if opts.Get == nil && !opts.Refresh {
		witnessCache.Lock()
		hit, ok := witnessCache.entries[key]
		witnessCache.Unlock()
		if ok && hit.expires.After(time.Now()) {
			hit.note = strings.TrimSpace(hit.note + " (cached)")
			return hit
		}
	}
	rows, truncated, err := readWitness(ctx, id, target, now, opts)
	entry := witnessEntry{rows: rows, expires: time.Now().Add(24 * time.Hour)}
	if err != nil {
		entry.note = "Capture unavailable: " + err.Error()
		entry.expires = time.Now().Add(5 * time.Minute)
	} else if len(rows) == 0 {
		entry.note = "No usable capture"
	}
	if truncated {
		entry.note = strings.TrimSpace(entry.note + " Capture history may be truncated; older captures may be missing.")
	}
	if opts.Get == nil {
		witnessCache.Lock()
		if len(witnessCache.entries) >= 256 {
			for k := range witnessCache.entries {
				delete(witnessCache.entries, k)
				break
			}
		}
		witnessCache.entries[key] = entry
		witnessCache.Unlock()
	}
	return entry
}

// CheckWitnesses compares public captures to a supplied DNS key record. It does not authorize a key.
func CheckWitnesses(ctx context.Context, domain, selector, line string, pointers []string, options WitnessOptions) (*WitnessReport, error) {
	key, err := keyRecordFromTXT([]string{line})
	if err != nil {
		return nil, err
	}
	if key.ph == nil {
		return nil, revokedErr("The selector is revoked; a tombstone has no lookup fingerprint")
	}
	return CheckWitnessesAt(ctx, domain, selector, b64(key.ph), line, pointers, options)
}

// CheckWitnessesAt compares captures at the URL of ph to a DNS key record. For a
// revoked selector, supply the saved original fingerprint and the DNS tombstone.
// A matching capture is not authorization and never overrides DNS revocation.
func CheckWitnessesAt(ctx context.Context, domain, selector, ph, line string, pointers []string, options WitnessOptions) (*WitnessReport, error) {
	target, err := HTTPSKeyURL(domain, selector, ph)
	if err != nil {
		return nil, err
	}
	if _, err := publicationRecord(ph, line); err != nil {
		return nil, err
	}
	opts, err := options.policy()
	if err != nil {
		return nil, err
	}
	for _, p := range pointers {
		if err := CheckWitnessPointer(p); err != nil {
			return nil, err
		}
	}
	now := time.Now().Unix()
	rows := make([]Witness, len(opts.IDs))
	var wg sync.WaitGroup
	for i, id := range opts.IDs {
		wg.Go(func() {
			w := Witness{ID: id, Observations: []Observation{}}
			if id == "perma" {
				w.Note = "Link only; no anonymous raw replay"
				for _, p := range pointers {
					if locator, ok := strings.CutPrefix(p, "perma:"); ok {
						w.Links = append(w.Links, "https://perma.cc/"+locator)
					}
				}
			} else {
				timeout := 8 * time.Second
				if id == "ia" {
					// Wayback's index and raw replays share one deadline, not one per capture.
					timeout = 16 * time.Second
				}
				lookup, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				entry := cachedWitness(lookup, id, target, selector+":"+line, now, opts)
				w.Note = entry.note
				for _, c := range entry.rows {
					match := c.domain == domain && c.selector == selector && c.line == line
					w.Observations = append(w.Observations, Observation{c.at, match, c.url})
				}
			}
			rows[i] = w
		})
	}
	wg.Wait()
	return assessWitnesses(rows, now, *opts.Threshold, opts.MinWitnesses), nil
}
