package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// When the signing domain was registered (rdap.go): the Public Suffix List, IANA's RDAP bootstrap registry
// (RFC 9224), RDAP domain objects (RFC 9083) and the warnings a verifier shows, as python/tests/test_rdap.py checks
// them. registrationTimeNow is the TIME of the Python tests.

const day = 86400

var testSuffixes = func() *suffixList {
	list, err := parseSuffixList([]byte(`// VERSION: 2026-01-01_00-00-00_UTC
// ===BEGIN ICANN DOMAINS===
com
io
uk
co.uk  this rule ends at the first whitespace
*.ck
!www.ck
рф
// ===END ICANN DOMAINS===
example.org
// ===BEGIN PRIVATE DOMAINS===
github.io
*.cloud.example.com
// ===END PRIVATE DOMAINS===
`))
	if err != nil {
		panic(err)
	}
	return list
}()

func utc(year int, month time.Month, d, hour, minute, second int) int64 {
	return time.Date(year, month, d, hour, minute, second, 0, time.UTC).Unix()
}

func TestRegistrableDomain(t *testing.T) {
	for _, c := range []struct{ domain, registrable, reason string }{
		{"example.com", "example.com", ""},
		{"WWW.Example.COM.", "example.com", ""},
		{"a.b.example.co.uk", "example.co.uk", ""},
		{"co.uk", "", "co.uk is a public suffix"},
		{"x.ck", "", "x.ck is a public suffix"},
		{"a.x.ck", "a.x.ck", ""},
		{"www.ck", "www.ck", ""},
		{"user.github.io", "", "user.github.io is under the shared suffix github.io"},
		{"github.io", "github.io", ""},
		{"a.cloud.example.com", "", "a.cloud.example.com is under the shared suffix cloud.example.com"},
		{"b.a.cloud.example.com", "", "b.a.cloud.example.com is under the shared suffix a.cloud.example.com"},
		{"cloud.example.com", "example.com", ""},
		{"пример.рф", "xn--e1afmkfd.xn--p1ai", ""},
		{"example.org", "example.org", ""}, // the rule example.org is outside both sections, so it is no rule
		{"localhost", "", "localhost is a public suffix"},
	} {
		if registrable, reason := registrableDomain(c.domain, testSuffixes); registrable != c.registrable || reason != c.reason {
			t.Errorf("registrableDomain(%q) = %q, %q", c.domain, registrable, reason)
		}
	}
}

func TestBundledPublicSuffixList(t *testing.T) {
	if !slices.Equal(publicSuffixData, mustRead(t, filepath.Join("..", "..", "python", "sdpp", "public_suffix_list.dat"))) {
		t.Error("the bundled Public Suffix List differs from the Python copy")
	}
	if v := publicSuffixList().version; v == nil || *v == "" {
		t.Error("the bundled list has no version")
	}
	if empty, err := parseSuffixList(nil); err != nil || empty.version != nil {
		t.Errorf("an empty list: %v, %v", empty, err)
	}
	if _, err := parseSuffixList([]byte("com\n\xff\n")); err == nil {
		t.Error("a list that is not UTF-8 parsed")
	}
	for _, c := range []struct{ domain, registrable, reason string }{
		{"verysimpleprovenance.org", "verysimpleprovenance.org", ""},
		{"a.b.example.co.uk", "example.co.uk", ""},
		{"bücher.de", "xn--bcher-kva.de", ""},
		{"jlavista.github.io", "", "jlavista.github.io is under the shared suffix github.io"},
		{"city.kawasaki.jp", "city.kawasaki.jp", ""},
		{"org", "", "org is a public suffix"},
	} {
		if registrable, reason := registrableDomain(c.domain, nil); registrable != c.registrable || reason != c.reason {
			t.Errorf("registrableDomain(%q) = %q, %q", c.domain, registrable, reason)
		}
	}
}

func jsonBytes(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testBootstrap(t *testing.T) []byte {
	return jsonBytes(t, map[string]any{"version": "1.0", "services": []any{
		[]any{[]string{"org", "net"}, []string{"https://rdap.example.org/rdap/"}},
		[]any{[]string{"uk"}, []string{"http://insecure.example/", "https://rdap.example.uk/uk"}},
		[]any{[]string{"co.uk"}, []string{"https://rdap.example.co.uk/"}},
		[]any{[]string{"com"}, []string{"http://insecure.example/"}},
		"not a service", []any{[]string{"xn--p1ai"}},
	}})
}

func TestRDAPBase(t *testing.T) {
	bootstrap := testBootstrap(t)
	for domain, want := range map[string]string{"example.org": "https://rdap.example.org/rdap/",
		"example.uk": "https://rdap.example.uk/uk/", "example.co.uk": "https://rdap.example.co.uk/"} {
		if base, err := rdapBase(bootstrap, domain); base != want || err != nil {
			t.Errorf("rdapBase(%q) = %q, %v", domain, base, err)
		}
	}
	for _, c := range []struct {
		data          []byte
		domain, error string
	}{
		{bootstrap, "example.com", "No RDAP service for .com"},
		{bootstrap, "xn--e1afmkfd.xn--p1ai", "No RDAP service for .xn--p1ai"},
		{[]byte(`{"services": NaN}`), "example.org", "not JSON"},
		{[]byte("\xff"), "example.org", "not JSON"},
		{[]byte("\uFEFF{}"), "example.org", "not JSON"},
		{[]byte("{} {}"), "example.org", "not JSON"},
		{[]byte("[]"), "example.org", "has no services"},
	} {
		if base, err := rdapBase(c.data, c.domain); err == nil || !strings.Contains(err.Error(), c.error) {
			t.Errorf("rdapBase(%q, %q) = %q, %v", c.data, c.domain, base, err)
		}
	}
}

func TestRFC3339(t *testing.T) {
	at := func(v int64) *int64 { return &v }
	for _, c := range []struct {
		value any
		want  *int64
	}{
		{"1995-08-14T04:00:00Z", at(utc(1995, 8, 14, 4, 0, 0))},
		{"1995-08-14t04:00:00.999z", at(utc(1995, 8, 14, 4, 0, 0))},
		{"1995-08-14T06:30:00+02:30", at(utc(1995, 8, 14, 4, 0, 0))},
		{"1995-08-13T23:00:00-05:00", at(utc(1995, 8, 14, 4, 0, 0))},
		{"2016-12-31T23:59:60Z", at(utc(2016, 12, 31, 23, 59, 59))},
		{"2024-02-29T00:00:00Z", at(utc(2024, 2, 29, 0, 0, 0))},
		{"2023-02-29T00:00:00Z", nil}, {"2100-02-29T00:00:00Z", nil}, {"1995-13-01T00:00:00Z", nil},
		{"1995-08-14T24:00:00Z", nil}, {"1995-08-14T04:00:00+24:00", nil}, {"1995-08-14T04:00:00", nil},
		{"1995-08-14", nil}, {" 1995-08-14T04:00:00Z", nil}, {809409600, nil}, {nil, nil},
	} {
		if got := parseRFC3339(c.value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseRFC3339(%v) = %v", c.value, shown(got))
		}
	}
}

// domainObject is an RDAP domain object of example.org registered on 1995-08-14, with fields replaced.
func domainObject(t *testing.T, fields map[string]any) []byte {
	data := map[string]any{"objectClassName": "domain", "ldhName": "EXAMPLE.org", "events": []any{
		map[string]any{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
		map[string]any{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
		map[string]any{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}}}
	for k, v := range fields {
		data[k] = v
	}
	return jsonBytes(t, data)
}

func registrationEvent(date string) []any {
	return []any{map[string]any{"eventAction": "registration", "eventDate": date}}
}

func TestRegistrationTime(t *testing.T) {
	if when, err := registrationTime(domainObject(t, nil), "example.org", registrationTimeNow); when != utc(1995, 8, 14, 4, 0, 0) || err != nil {
		t.Errorf("registration %d, %v", when, err)
	}
	soon := registrationEvent("2026-11-22T17:00:00Z") // within a day of registrationTimeNow
	if when, err := registrationTime(domainObject(t, map[string]any{"events": soon}), "example.org", registrationTimeNow); when != registrationTimeNow+23*3600 || err != nil {
		t.Errorf("registration %d, %v", when, err)
	}
	for _, c := range []struct {
		response []byte
		error    string
	}{
		{domainObject(t, map[string]any{"objectClassName": "entity"}), "not a domain object"},
		{[]byte("[]"), "not a domain object"},
		{domainObject(t, map[string]any{"ldhName": "example.net"}), "for another domain"},
		{domainObject(t, map[string]any{"events": []any{map[string]any{"eventAction": "expiration",
			"eventDate": "2030-01-01T00:00:00Z"}}}), "no registration date"},
		{domainObject(t, map[string]any{"events": map[string]any{}}), "no registration date"},
		{domainObject(t, map[string]any{"events": registrationEvent("14 Aug 1995")}), "not an RFC 3339"},
		{domainObject(t, map[string]any{"events": registrationEvent("1984-12-31T23:59:59Z")}), "implausible"},
		{domainObject(t, map[string]any{"events": registrationEvent("2026-11-22T18:00:01Z")}), "implausible"},
	} {
		if when, err := registrationTime(c.response, "example.org", registrationTimeNow); err == nil || !strings.Contains(err.Error(), c.error) {
			t.Errorf("%s: %d, %v", c.response, when, err)
		}
	}
}

// fakeRDAP serves responses by URL (a response that is an error fails); calls records the URL and limit of each
// request.
func fakeRDAP(responses map[string]any) (func(string, int) ([]byte, error), *[]string) {
	calls := &[]string{}
	return func(url string, limit int) ([]byte, error) {
		*calls = append(*calls, fmt.Sprintf("%s %d", url, limit))
		switch r := responses[url].(type) {
		case []byte:
			return r, nil
		case error:
			return nil, r
		}
		return nil, errors.New("no response for " + url)
	}, calls
}

func TestCheckRegistration(t *testing.T) {
	url := "https://rdap.example.org/rdap/domain/example.org"
	registered := utc(1995, 8, 14, 4, 0, 0)
	fetch, calls := fakeRDAP(map[string]any{rdapBootstrapURL: testBootstrap(t), url: domainObject(t, nil)})
	if got := checkRegistration("www.Example.org", fetch, registrationTimeNow, nil); !reflect.DeepEqual(got, &registrationCheck{
		domain: "www.Example.org", status: "found", registrable: "example.org", registered: &registered, source: url}) {
		t.Errorf("found: %+v", got)
	}
	if want := []string{fmt.Sprintf("%s %d", rdapBootstrapURL, maxRDAPBootstrap), fmt.Sprintf("%s %d", url, maxRDAPResponse)}; !slices.Equal(*calls, want) {
		t.Errorf("calls %v", *calls)
	}

	fetch, calls = fakeRDAP(nil)
	if got := checkRegistration("user.github.io", fetch, registrationTimeNow, nil); !reflect.DeepEqual(got, &registrationCheck{
		domain: "user.github.io", status: "not-applicable",
		reason: "user.github.io is under the shared suffix github.io"}) || len(*calls) != 0 {
		t.Errorf("shared suffix: %+v, calls %v", got, *calls)
	}
	fetch, _ = fakeRDAP(map[string]any{rdapBootstrapURL: errors.New("timed out")})
	if got := checkRegistration("example.org", fetch, registrationTimeNow, nil); !reflect.DeepEqual(got, &registrationCheck{
		domain: "example.org", status: "unavailable", registrable: "example.org", reason: "timed out"}) {
		t.Errorf("bootstrap unavailable: %+v", got)
	}
	fetch, _ = fakeRDAP(map[string]any{rdapBootstrapURL: testBootstrap(t), url: domainObject(t, map[string]any{"ldhName": "example.net"})})
	if got := checkRegistration("example.org", fetch, registrationTimeNow, nil); !reflect.DeepEqual(got, &registrationCheck{
		domain: "example.org", status: "unavailable", registrable: "example.org", source: url,
		reason: "The RDAP response is for another domain"}) {
		t.Errorf("another domain: %+v", got)
	}
	fetch, _ = fakeRDAP(map[string]any{rdapBootstrapURL: testBootstrap(t)})
	if got := checkRegistration("example.com", fetch, registrationTimeNow, nil); got.reason != "No RDAP service for .com" {
		t.Errorf("no service: %+v", got)
	}
}

func TestAgeText(t *testing.T) {
	for seconds, text := range map[int64]string{-1: "", 0: "less than a day ago", day - 1: "less than a day ago",
		day: "1 day ago", 2 * day: "2 days ago", 730 * day: "730 days ago", 731 * day: "2 years ago",
		3653 * day: "10 years ago"} {
		if got := ageText(seconds); got != text {
			t.Errorf("ageText(%d) = %q", seconds, got)
		}
	}
}

// shown is *p, or nil when p is nil.
func shown[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

func freezeSignalClock(t *testing.T, now int64) {
	t.Helper()
	old := signalClock
	t.Cleanup(func() { signalClock = old })
	signalClock = func() time.Time { return time.Unix(now, 0) }
}

func TestRegistrationFindings(t *testing.T) {
	found := func(registered int64) *registrationCheck {
		return &registrationCheck{domain: "example.org", status: "found", registrable: "example.org",
			registered: &registered, source: "https://rdap.example/"}
	}
	for _, c := range []struct {
		r    *registrationCheck
		want []string
	}{
		{found(registrationTimeNow - 30*day), []string{}},
		{found(registrationTimeNow - 30*day + 1), []string{recentFinding}},
		{&registrationCheck{domain: "example.org", status: "unavailable", reason: "timed out"}, []string{}},
	} {
		if got := registrationFindings(c.r, registrationTimeNow); !slices.Equal(got, c.want) || got == nil {
			t.Errorf("%+v: %q", c.r, got)
		}
	}
}
