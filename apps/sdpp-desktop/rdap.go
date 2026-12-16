package main

// When the signing domain was registered, from RDAP (draft-lavista-sdpp-00, "Lookalike Domains"): a port of
// python/sdpp/rdap.py.
//
// A lookalike of a well-known domain is usually registered shortly before it is used. A verifier can show when
// the registrable domain of the signer (its public suffix in the ICANN section of the Public Suffix List, plus one
// label) was registered, as the domain's registry reports it over RDAP (RFC 9083), found through IANA's RDAP
// bootstrap registry (RFC 9224). Under a shared suffix such as github.io the registration belongs to the suffix's
// operator and says nothing about the signer, so none is shown. Like the key history, the date is informational:
// it never changes a verification result.
//
// public_suffix_list.dat is a copy of https://publicsuffix.org/list/public_suffix_list.dat (MPL-2.0, see its
// header).

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"
	maxRDAPBootstrap = 1 << 20
	maxRDAPResponse  = 1 << 20
	// rdapEarliest is 1985-01-01T00:00:00Z; the first .com names were registered in March 1985.
	rdapEarliest    = 473385600
	rdapFutureSlack = 86400
	recentDays      = 30
)

var (
	recentFinding  = fmt.Sprintf("registered less than %d days ago; make sure this is the domain you expect", recentDays)
	earlierFinding = "the key history was on public record before this registration; it may belong to an earlier " +
		"holder of the domain or have been prepared in advance"

	rfc3339Re = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?` +
		`(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))$`)
	suffixMarkerRe = regexp.MustCompile(`^// ===(BEGIN|END) (ICANN|PRIVATE) DOMAINS===$`)
)

// suffixRules are the normal, wildcard (*.x, kept as x) and exception (!x, kept as x) rules, as A-labels.
type suffixRules struct{ normal, wildcard, exception map[string]bool }

// suffixList is the Public Suffix List: the rules of its ICANN section and of both sections.
type suffixList struct {
	icann, all suffixRules
	version    *string
}

// registrationCheck is the registration of domain's registrable domain: found (registered at registered, from
// the RDAP URL source), not-applicable (the domain is a public suffix or under a shared one) or unavailable, with
// the reason for the last two.
type registrationCheck struct {
	domain      string
	status      string
	registrable string
	registered  *int64
	source      string
	reason      string
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// pySpace is Python's str.isspace.
func pySpace(r rune) bool {
	return unicode.IsSpace(r) || 0x1c <= r && r <= 0x1f
}

// pySplitLines is Python's str.splitlines.
func pySplitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		case '\r':
			if strings.HasPrefix(s[i+size:], "\n") {
				size++
			}
		default:
			i += size
			continue
		}
		lines = append(lines, s[start:i])
		i += size
		start = i
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// punycode is the RFC 3492 encoding of label, as Python's punycode codec gives it.
func punycode(label string) string {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	const digits = "abcdefghijklmnopqrstuvwxyz0123456789"
	runes := []rune(label)
	var out []byte
	for _, r := range runes {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	if b > 0 {
		out = append(out, '-')
	}
	adapt := func(delta, points int64, first bool) int64 {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / points
		k := int64(0)
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	n, delta, bias, h := int64(0x80), int64(0), int64(72), b
	for h < len(runes) {
		m := int64(math.MaxInt64)
		for _, r := range runes {
			if c := int64(r); c >= n && c < m {
				m = c
			}
		}
		delta += (m - n) * int64(h+1)
		n = m
		for _, r := range runes {
			c := int64(r)
			if c < n {
				delta++
			}
			if c != n {
				continue
			}
			q := delta
			for k := int64(base); ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digits[t+(q-t)%(base-t)])
				q = (q - t) / (base - t)
			}
			out = append(out, digits[q])
			bias = adapt(delta, int64(h+1), h == b)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return string(out)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// domainLabels are the labels of domain, A-Z lowercased and without a trailing dot, with each non-ASCII label as
// an A-label.
func domainLabels(domain string) []string {
	labels := strings.Split(strings.TrimSuffix(asciiLower(domain), "."), ".")
	for i, label := range labels {
		if !isASCII(label) {
			labels[i] = "xn--" + punycode(label)
		}
	}
	return labels
}

// parseSuffixList parses the Public Suffix List: each line is read up to its first whitespace, lines starting
// with // are comments, and the ===BEGIN/END ICANN|PRIVATE DOMAINS=== comments delimit the two sections.
func parseSuffixList(data []byte) (*suffixList, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("The Public Suffix List is not UTF-8")
	}
	rules := func() suffixRules { return suffixRules{map[string]bool{}, map[string]bool{}, map[string]bool{}} }
	sections := map[string]suffixRules{"ICANN": rules(), "PRIVATE": rules()}
	section := ""
	var version *string
	for _, line := range pySplitLines(string(data)) {
		if strings.HasPrefix(line, "//") {
			if m := suffixMarkerRe.FindStringSubmatch(strings.TrimRightFunc(line, pySpace)); m != nil {
				section = ""
				if m[1] == "BEGIN" {
					section = m[2]
				}
			} else if rest, ok := strings.CutPrefix(line, "// VERSION: "); ok && version == nil {
				v := strings.TrimFunc(rest, pySpace)
				version = &v
			}
			continue
		}
		rule := line
		if i := strings.IndexFunc(line, pySpace); i >= 0 {
			rule = line[:i]
		}
		if rule == "" || section == "" {
			continue
		}
		target := sections[section].normal
		if r, ok := strings.CutPrefix(rule, "!"); ok {
			target, rule = sections[section].exception, r
		} else if r, ok := strings.CutPrefix(rule, "*."); ok {
			target, rule = sections[section].wildcard, r
		}
		target[strings.Join(domainLabels(rule), ".")] = true
	}
	icann, private := sections["ICANN"], sections["PRIVATE"]
	union := func(a, b map[string]bool) map[string]bool {
		u := make(map[string]bool, len(a)+len(b))
		for _, m := range []map[string]bool{a, b} {
			for k := range m {
				u[k] = true
			}
		}
		return u
	}
	all := suffixRules{union(icann.normal, private.normal), union(icann.wildcard, private.wildcard),
		union(icann.exception, private.exception)}
	return &suffixList{icann, all, version}, nil
}

//go:embed public_suffix_list.dat
var publicSuffixData []byte

// publicSuffixList is the bundled copy of the Public Suffix List.
var publicSuffixList = sync.OnceValue(func() *suffixList {
	list, err := parseSuffixList(publicSuffixData)
	if err != nil {
		panic(err)
	}
	return list
})

// publicSuffix is the number of labels of the public suffix of labels under rules, and whether a wildcard rule
// gave it.
func publicSuffix(labels []string, rules suffixRules) (int, bool) {
	n := len(labels)
	for i := range n {
		if rules.exception[strings.Join(labels[i:], ".")] {
			return n - i - 1, false
		}
	}
	for i := range n {
		if rules.normal[strings.Join(labels[i:], ".")] {
			return n - i, false
		}
		if i+1 < n && rules.wildcard[strings.Join(labels[i+1:], ".")] {
			return n - i, true
		}
	}
	return 1, false
}

// registrableDomain is the registrable domain of domain (its ICANN public suffix plus one label), or the reason
// there is none: the domain is itself a public suffix, or it is under a shared suffix of the list's private section
// (where the suffix's own name, such as github.io, still has the registration of its ICANN registrable domain).
// list nil is the bundled list.
func registrableDomain(domain string, list *suffixList) (registrable, reason string) {
	if list == nil {
		list = publicSuffixList()
	}
	labels := domainLabels(domain)
	n := len(labels)
	icann, _ := publicSuffix(labels, list.icann)
	if icann >= n {
		return "", domain + " is a public suffix"
	}
	shared, wildcard := publicSuffix(labels, list.all)
	if shared > icann && (n > shared || wildcard) {
		suffix := labels[1:]
		if n > shared {
			suffix = labels[n-shared:]
		}
		return "", fmt.Sprintf("%s is under the shared suffix %s", domain, strings.Join(suffix, "."))
	}
	return strings.Join(labels[n-icann-1:], "."), ""
}

// rdapJSON parses a JSON document as Python's json.loads does (UTF-8 without a byte order mark).
func rdapJSON(data []byte, what string) (any, error) {
	bad := fmt.Errorf("The %s is not JSON", what)
	if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\uFEFF")) {
		return nil, bad
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	return v, nil
}

// rdapBase is the RDAP base URL for domain in IANA's DNS bootstrap registry (RFC 9224): the first HTTPS URL of
// the service with the longest entry that domain ends with, with a trailing slash.
func rdapBase(bootstrap []byte, domain string) (string, error) {
	data, err := rdapJSON(bootstrap, "RDAP bootstrap registry")
	if err != nil {
		return "", err
	}
	obj, _ := data.(map[string]any)
	services, ok := obj["services"].([]any)
	if !ok {
		return "", errors.New("The RDAP bootstrap registry has no services")
	}
	labels := domainLabels(domain)
	best, base := 0, ""
	for _, s := range services {
		service, _ := s.([]any)
		if len(service) < 2 {
			continue
		}
		entries, ok := service[0].([]any)
		if !ok {
			continue
		}
		list, ok := service[1].([]any)
		if !ok {
			continue
		}
		var urls []string
		for _, u := range list {
			if u, ok := u.(string); ok && len(u) >= 8 && asciiLower(u[:8]) == "https://" {
				urls = append(urls, u)
			}
		}
		if len(urls) == 0 {
			continue
		}
		for _, e := range entries {
			entry, _ := e.(string)
			if entry == "" {
				continue
			}
			el := domainLabels(entry)
			if best < len(el) && len(el) <= len(labels) && slices.Equal(labels[len(labels)-len(el):], el) {
				best, base = len(el), urls[0]
			}
		}
	}
	if base == "" {
		return "", fmt.Errorf("No RDAP service for .%s", labels[len(labels)-1])
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base, nil
}

func daysFromCivil(year, month, day int64) int64 {
	if month <= 2 {
		year--
	}
	era := year / 400
	if year%400 < 0 {
		era--
	}
	yoe := year - era*400
	shift := int64(9)
	if month > 2 {
		shift = -3
	}
	doy := (153*(month+shift)+2)/5 + day - 1
	return era*146097 + yoe*365 + yoe/4 - yoe/100 + doy - 719468
}

// parseRFC3339 is an RFC 3339 date-time as seconds since 1970 (fractions truncated, a leap second counted as
// :59), or nil.
func parseRFC3339(value any) *int64 {
	s, _ := value.(string)
	m := rfc3339Re.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	num := func(i int) int64 {
		v, _ := strconv.ParseInt(m[i], 10, 64)
		return v
	}
	year, month, day, hour, minute, second := num(1), num(2), num(3), num(4), num(5), num(6)
	monthDays := [12]int64{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
		monthDays[1] = 29
	}
	if month < 1 || month > 12 || day < 1 || day > monthDays[month-1] || hour > 23 || minute > 59 || second > 60 {
		return nil
	}
	offset := int64(0)
	if m[7] != "" {
		offsetHour, offsetMinute := num(8), num(9)
		if offsetHour > 23 || offsetMinute > 59 {
			return nil
		}
		offset = offsetHour*3600 + offsetMinute*60
		if m[7] == "-" {
			offset = -offset
		}
	}
	t := daysFromCivil(year, month, day)*86400 + hour*3600 + minute*60 + min(second, 59) - offset
	return &t
}

// registrationTime is the registration time of domain in an RDAP domain object (RFC 9083): its first event with
// eventAction "registration". The object must be for domain and the date between 1985 and a day from now.
func registrationTime(response []byte, domain string, now int64) (int64, error) {
	data, err := rdapJSON(response, "RDAP response")
	if err != nil {
		return 0, err
	}
	obj, ok := data.(map[string]any)
	if !ok || obj["objectClassName"] != "domain" {
		return 0, errors.New("The RDAP response is not a domain object")
	}
	if name, ok := obj["ldhName"].(string); !ok || strings.TrimSuffix(asciiLower(name), ".") != domain {
		return 0, errors.New("The RDAP response is for another domain")
	}
	var event map[string]any
	events, _ := obj["events"].([]any)
	for _, e := range events {
		if e, ok := e.(map[string]any); ok && e["eventAction"] == "registration" {
			event = e
			break
		}
	}
	if event == nil {
		return 0, errors.New("The RDAP response has no registration date")
	}
	when := parseRFC3339(event["eventDate"])
	if when == nil {
		return 0, errors.New("The RDAP registration date is not an RFC 3339 date-time")
	}
	if *when < rdapEarliest || *when > now+rdapFutureSlack {
		return 0, errors.New("The RDAP registration date is implausible")
	}
	return *when, nil
}

// checkRegistration looks up when domain's registrable domain was registered. fetch(url, limit) returns the body
// of an HTTPS GET of at most limit octets, or fails; it is called for rdapBootstrapURL and then for the RDAP
// domain URL. list nil is the bundled Public Suffix List.
func checkRegistration(domain string, fetch func(url string, limit int) ([]byte, error), now int64,
	list *suffixList) *registrationCheck {
	registrable, reason := registrableDomain(domain, list)
	if reason != "" {
		return &registrationCheck{domain: domain, status: "not-applicable", reason: reason}
	}
	r := &registrationCheck{domain: domain, status: "unavailable", registrable: registrable}
	body, err := fetch(rdapBootstrapURL, maxRDAPBootstrap)
	base := ""
	if err == nil {
		base, err = rdapBase(body, registrable)
	}
	if err == nil {
		r.source = base + "domain/" + registrable
		body, err = fetch(r.source, maxRDAPResponse)
	}
	var when int64
	if err == nil {
		when, err = registrationTime(body, registrable, now)
	}
	if err != nil {
		r.reason = reasonText(err)
		return r
	}
	r.status, r.registered = "found", &when
	return r
}

// ageText is how long ago, in words, for an age in seconds: days up to two years, then whole years; "" if
// negative.
func ageText(seconds int64) string {
	if seconds < 0 {
		return ""
	}
	switch days := seconds / 86400; {
	case days == 0:
		return "less than a day ago"
	case days == 1:
		return "1 day ago"
	case days <= 730:
		return fmt.Sprintf("%d days ago", days)
	default:
		return fmt.Sprintf("%d years ago", days*4/1461)
	}
}

// registrationFindings are warnings about a found registration: it is recent, or the key history's first entry
// was on public record (at logged) before it.
func registrationFindings(r *registrationCheck, now int64, logged *int64) []string {
	out := []string{}
	if r.status != "found" || r.registered == nil {
		return out
	}
	if now-*r.registered < recentDays*86400 {
		out = append(out, recentFinding)
	}
	if logged != nil && *logged < *r.registered {
		out = append(out, earlierFinding)
	}
	return out
}

// pyHostname is Python's urlsplit(source).hostname, with "None" for none.
func pyHostname(source string) string {
	s := strings.TrimLeftFunc(source, func(r rune) bool { return r <= ' ' })
	s = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(s)
	if i := strings.IndexByte(s, ':'); i > 0 && s[0] < 0x80 && unicode.IsLetter(rune(s[0])) {
		scheme := true
		for _, c := range s[:i] {
			if !(c < 0x80 && (unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("+-.", c))) {
				scheme = false
				break
			}
		}
		if scheme {
			s = s[i+1:]
		}
	}
	rest, ok := strings.CutPrefix(s, "//")
	if !ok {
		return "None"
	}
	netloc := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		netloc = rest[:i]
	}
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		netloc = netloc[i+1:]
	}
	host := netloc
	if _, bracketed, ok := strings.Cut(netloc, "["); ok {
		host, _, _ = strings.Cut(bracketed, "]")
	} else {
		host, _, _ = strings.Cut(netloc, ":")
	}
	if host == "" {
		return "None"
	}
	name, zone, percent := strings.Cut(host, "%")
	if percent {
		return strings.ToLower(name) + "%" + zone
	}
	return strings.ToLower(name)
}
