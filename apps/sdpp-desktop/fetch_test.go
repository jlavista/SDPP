package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// The HTTPS requests of the public log and domain age checks (fetch.go), as python/tests/test_doh.py checks them:
// each host is connected only at its checked public addresses, with Host and TLS for the host name.

type route struct {
	status  int
	headers map[string]string
	body    []byte
}

type httpsRequest struct{ host, target, accept string }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// serveRoutes serves routes[{host, path and query}] at public addresses of each host (or those in addresses) until
// the test ends; it returns each request served.
func serveRoutes(t *testing.T, routes map[[2]string]route, addresses map[string][]string) *[]httpsRequest {
	t.Helper()
	var hosts []string
	for k := range routes {
		if !slices.Contains(hosts, k[0]) {
			hosts = append(hosts, k[0])
		}
	}
	slices.Sort(hosts)
	ips := map[string][]netip.Addr{}
	for n, host := range hosts {
		ips[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("9.9.8.%d", n+1))}
	}
	for host, list := range addresses {
		ips[host] = nil
		for _, a := range list {
			ips[host] = append(ips[host], netip.MustParseAddr(a))
		}
	}
	seen := &[]httpsRequest{}
	oldLookup, oldTransport := signalLookupIP, signalTransport
	t.Cleanup(func() { signalLookupIP, signalTransport = oldLookup, oldTransport })
	signalLookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := ips[host]; ok {
			return a, nil
		}
		return nil, fmt.Errorf("no such host %s", host)
	}
	signalTransport = func(ip netip.Addr, host string, _ time.Duration) http.RoundTripper {
		return roundTrip(func(req *http.Request) (*http.Response, error) {
			if !slices.Contains(ips[host], ip) || req.Host != host || req.URL.Host != host {
				t.Errorf("%s requested at %s with TLS for %s", req.URL, ip, host)
			}
			if req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" ||
				!strings.HasPrefix(req.Header.Get("User-Agent"), "sdpp/") {
				t.Errorf("request headers %v", req.Header)
			}
			target := req.URL.RequestURI()
			*seen = append(*seen, httpsRequest{host, target, req.Header.Get("Accept")})
			r, ok := routes[[2]string{host, target}]
			if !ok {
				t.Errorf("no route for %s %s", host, target)
				r = route{status: 404}
			}
			res := &http.Response{StatusCode: r.status, Header: http.Header{}, Request: req,
				Body: io.NopCloser(bytes.NewReader(r.body))}
			for k, v := range r.headers {
				res.Header.Set(k, v)
			}
			return res, nil
		})
	}
	return seen
}

func wantError(t *testing.T, what string, err error, message string) {
	t.Helper()
	if err == nil || err.Error() != message {
		t.Errorf("%s: %v, want %q", what, err, message)
	}
}

func TestHistoryFileFetch(t *testing.T) {
	folder := "/.well-known/sdpp/history/"
	proof := append(bytes.Repeat([]byte("version=2\n"), 6553), "proof\n"...)
	if len(proof) != maxSigsumFile {
		t.Fatalf("%d octets", len(proof))
	}
	seen := serveRoutes(t, map[[2]string]route{{"example.org", folder + "12.proof"}: {200,
		map[string]string{"Content-Type": "application/octet-stream"}, proof}}, nil)
	if body, err := httpsHistoryFile("example.org", "12.proof"); !bytes.Equal(body, proof) || err != nil ||
		!slices.Equal(*seen, []httpsRequest{{"example.org", folder + "12.proof", "*/*"}}) {
		t.Errorf("12.proof: %d octets, %v, served %v", len(body), err, *seen)
	}

	serveRoutes(t, map[[2]string]route{
		{"example.org", folder + "submitter.pub"}: {301, map[string]string{"Location": "https://www.example.org" + folder +
			"submitter.pub"}, nil},
		{"www.example.org", folder + "submitter.pub"}: {200, nil, []byte("keys\n")}}, nil)
	if body, err := httpsHistoryFile("example.org", "submitter.pub"); string(body) != "keys\n" || err != nil {
		t.Errorf("submitter.pub: %q, %v", body, err)
	}
	serveRoutes(t, map[[2]string]route{{"example.org", folder + "submitter.pub"}: {301,
		map[string]string{"Location": "https://example.net" + folder + "submitter.pub"}, nil}}, nil)
	_, err := httpsHistoryFile("example.org", "submitter.pub")
	wantError(t, "redirect", err, "Publisher HTTPS redirect is not allowed (HTTP 301)")

	for _, c := range []struct {
		status  int
		body    []byte
		message string
	}{{200, slices.Concat(proof, []byte("x")), "Response exceeds size or time limit"},
		{404, nil, "Unexpected response (HTTP 404)"}} {
		serveRoutes(t, map[[2]string]route{{"example.org", folder + "0.proof"}: {c.status, nil, c.body}}, nil)
		_, err := httpsHistoryFile("example.org", "0.proof")
		wantError(t, c.message, err, c.message)
	}
	seen = serveRoutes(t, nil, nil)
	for _, name := range []string{"entries.txt", "01.proof", "2048.proof", "-1.proof", "../key1.txt", "0.PROOF",
		"submitter.pub.txt"} {
		_, err := httpsHistoryFile("example.org", name)
		wantError(t, name, err, "Not a key history log file: "+pyRepr(name))
	}
	_, err = httpsHistoryFile("example.org", "0.proof")
	wantError(t, "lookup", err, "0.proof unavailable: no such host example.org")
	if len(*seen) != 0 {
		t.Errorf("served %v", *seen)
	}
}

func TestURLFetch(t *testing.T) {
	rdapJSON := map[string]string{"Content-Type": "application/rdap+json"}
	body := []byte(`{"objectClassName": "domain"}`)
	url := "https://rdap.example.net/domain/example.org"
	routes := map[[2]string]route{{"rdap.example.net", "/domain/example.org"}: {200, rdapJSON, body}}
	seen := serveRoutes(t, routes, nil)
	if got, err := httpsURL(url, len(body), "application/rdap+json"); !bytes.Equal(got, body) || err != nil ||
		!slices.Equal(*seen, []httpsRequest{{"rdap.example.net", "/domain/example.org", "application/rdap+json"}}) {
		t.Errorf("%q, %v, served %v", got, err, *seen)
	}
	seen = serveRoutes(t, routes, nil)
	if _, err := httpsURL("https://RDAP.example.net:443/domain/example.org", 99, ""); err != nil ||
		!slices.Equal(*seen, []httpsRequest{{"rdap.example.net", "/domain/example.org", "*/*"}}) {
		t.Errorf("%v, served %v", err, *seen)
	}
	serveRoutes(t, routes, nil)
	_, err := httpsURL(url, len(body)-1, "")
	wantError(t, "limit", err, "Response exceeds size or time limit")

	hops := map[[2]string]route{
		{"a.example.net", "/x"}:                     {302, map[string]string{"Location": "https://b.example.net/y?q=1"}, nil},
		{"b.example.net", "/y?q=1"}:                 {303, map[string]string{"Location": "/z"}, nil},
		{"b.example.net", "/z"}:                     {307, map[string]string{"Location": url}, nil},
		{"rdap.example.net", "/domain/example.org"}: routes[[2]string{"rdap.example.net", "/domain/example.org"}]}
	seen = serveRoutes(t, hops, nil)
	if got, err := httpsURL("https://a.example.net/x", 99, ""); !bytes.Equal(got, body) || err != nil || !slices.Equal(*seen,
		[]httpsRequest{{"a.example.net", "/x", "*/*"}, {"b.example.net", "/y?q=1", "*/*"}, {"b.example.net", "/z", "*/*"},
			{"rdap.example.net", "/domain/example.org", "*/*"}}) {
		t.Errorf("redirects: %q, %v, served %v", got, err, *seen)
	}
	hops[[2]string{"rdap.example.net", "/domain/example.org"}] = route{308,
		map[string]string{"Location": "https://a.example.net/x"}, nil}
	serveRoutes(t, hops, nil)
	_, err = httpsURL("https://a.example.net/x", 99, "")
	wantError(t, "four redirects", err, "Redirected more than three times")

	for _, c := range []struct {
		status  int
		headers map[string]string
		message string
	}{
		{301, nil, "HTTP 301 without a Location"},
		{302, map[string]string{"Location": "http://rdap.example.net/"}, "Not an HTTPS URL to a DNS name on the default port"},
		{404, rdapJSON, "Unexpected response (HTTP 404)"},
		{200, map[string]string{"Content-Type": "application/rdap+json", "Content-Encoding": "gzip"},
			"Unexpected response (HTTP 200)"},
	} {
		serveRoutes(t, map[[2]string]route{{"rdap.example.net", "/domain/example.org"}: {c.status, c.headers, body}}, nil)
		_, err := httpsURL(url, 99, "")
		wantError(t, c.message, err, c.message)
	}

	seen = serveRoutes(t, nil, nil)
	for _, bad := range []string{"http://rdap.example.net/", "ftp://rdap.example.net/", "https://user@rdap.example.net/",
		"https://rdap.example.net:8443/", "https://192.0.2.1/", "https://[2001:db8::1]/", "https://localhost/",
		"https://rdap.example.net/#top", "https://rdap.example.net/a b", "/domain/example.org"} {
		_, err := httpsURL(bad, 99, "")
		wantError(t, bad, err, "Not an HTTPS URL to a DNS name on the default port")
	}
	_, err = httpsURL("https://printer.local/x", 99, "")
	wantError(t, "local", err, "HTTPS requires a public DNS hostname")
	_, err = httpsURL(url, 99, "")
	wantError(t, "lookup", err, "HTTPS request failed: no such host rdap.example.net")
	if len(*seen) != 0 {
		t.Errorf("served %v", *seen)
	}
	for _, addresses := range [][]string{{"10.0.0.1"}, {"9.9.8.1", "127.0.0.1"}, {}} {
		serveRoutes(t, routes, map[string][]string{"rdap.example.net": addresses})
		_, err := httpsURL(url, 99, "")
		wantError(t, fmt.Sprint(addresses), err, "The HTTPS destination rdap.example.net is not a public address")
	}

	// A connection failure moves on to the next address; the last one's is the error.
	for _, down := range [][]string{{"9.9.8.7"}, {"9.9.8.7", "9.9.8.8"}} {
		seen = serveRoutes(t, routes, map[string][]string{"rdap.example.net": {"9.9.8.7", "9.9.8.8"}})
		serve := signalTransport
		signalTransport = func(ip netip.Addr, host string, stage time.Duration) http.RoundTripper {
			if slices.Contains(down, ip.String()) {
				return roundTrip(func(*http.Request) (*http.Response, error) {
					return nil, &connectError{errors.New("connection refused")}
				})
			}
			return serve(ip, host, stage)
		}
		got, err := httpsURL(url, 99, "")
		if len(down) == 1 && (!bytes.Equal(got, body) || err != nil || len(*seen) != 1) {
			t.Errorf("one address down: %q, %v, served %v", got, err, *seen)
		}
		if len(down) == 2 {
			wantError(t, "both down", err, "HTTPS request failed: connection refused")
		}
	}
}
