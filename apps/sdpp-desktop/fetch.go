package main

// The HTTPS requests of the public log check (the key history's Sigsum files) and of the domain age (RDAP), made
// as python/sdpp/doh.py makes them: TCP only to the host's checked public addresses while TLS and Host use the
// host name, without a proxy, credentials or cookies, and within a deadline.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// fetchError is a failure with its own text, which the fetch functions do not wrap.
type fetchError struct{ msg string }

func (e *fetchError) Error() string { return e.msg }

func fetchFailed(format string, args ...any) error {
	return &fetchError{fmt.Sprintf(format, args...)}
}

// Only a definite 404 is evidence that a publisher has not served a proof yet.
var errHTTPNotFound = fetchFailed("Unexpected response (HTTP 404)")

// connectError is a TCP connect or TLS handshake failure, after which the next address is tried.
type connectError struct{ err error }

func (e *connectError) Error() string { return e.err.Error() }
func (e *connectError) Unwrap() error { return e.err }

var (
	historyFileRe = regexp.MustCompile(`^(?:submitter\.pub|(?:0|[1-9][0-9]{0,3})\.proof)$`)
	// publicHostRe is a DNS name of at least two labels whose last label starts with a letter; its length (4 to
	// 253 octets) is checked separately.
	publicHostRe  = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])$`)
	localSuffixes = []string{".localhost", ".local", ".internal", ".home.arpa"}
)

// Hooks replaced by tests.
var (
	fetchHistoryFile = httpsHistoryFile
	fetchURL         = httpsURL
	signalClock      = time.Now
	signalLookupIP   = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	}
	signalTransport = pinnedTransport
)

// pinnedTransport connects only to ip on port 443, with TLS for host; stage bounds the connection, the handshake
// and the wait for the response header.
func pinnedTransport(ip netip.Addr, host string, stage time.Duration) http.RoundTripper {
	return &http.Transport{
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{Timeout: stage}).DialContext(ctx, "tcp", netip.AddrPortFrom(ip, 443).String())
			if err != nil {
				return nil, &connectError{err}
			}
			tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"}})
			handshake, cancel := context.WithTimeout(ctx, stage)
			defer cancel()
			if err := tlsConn.HandshakeContext(handshake); err != nil {
				conn.Close()
				return nil, &connectError{err}
			}
			return tlsConn, nil
		},
		DisableCompression:    true,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: stage,
	}
}

// publicAddresses are the addresses of host, which must all be public. what names the request in errors (""
// for the publisher HTTPS rules).
func publicAddresses(ctx context.Context, host, what string) ([]netip.Addr, error) {
	local := host == "home.arpa"
	for _, s := range localSuffixes {
		local = local || strings.HasSuffix(host, s)
	}
	if local {
		if what != "" {
			return nil, fetchFailed("%s requires a public DNS hostname", what)
		}
		return nil, fetchFailed("The publisher HTTPS line requires a public DNS hostname")
	}
	addrs, err := signalLookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	public := len(addrs) > 0
	var unique []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		public = public && publicIP(a)
		if !seen[a] {
			seen[a] = true
			unique = append(unique, a)
		}
	}
	if !public {
		if what != "" {
			return nil, fetchFailed("The %s destination %s is not a public address", what, host)
		}
		return nil, fetchFailed("The publisher HTTPS destination is not a public address")
	}
	return unique, nil
}

// pinnedGet GETs https://<host><path> from the public addresses of host in turn, until one connects. For a status
// that redirects reports, it returns the status and Location with a nil body; otherwise the body of an HTTP 200
// response without content coding, of at most limit octets before deadline. accept "" is */*; what names the
// request in errors ("" for the publisher HTTPS rules); attempt bounds each connection attempt.
func pinnedGet(host, path string, limit int, deadline time.Time, accept, what string, redirects func(int) bool,
	attempt time.Duration) (int, string, []byte, error) {
	label := what
	if label == "" {
		label = "Publisher HTTPS"
	}
	if accept == "" {
		accept = "*/*"
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	addrs, err := publicAddresses(ctx, host, what)
	if err != nil {
		return 0, "", nil, err
	}
	for i, ip := range addrs {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, "", nil, fetchFailed("%s deadline exceeded", label)
		}
		client := &http.Client{Transport: signalTransport(ip, host, min(remaining, attempt)), Timeout: remaining,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "sdpp/"+version)
		res, err := client.Do(req)
		if err != nil {
			var failed *connectError
			if errors.As(err, &failed) && i < len(addrs)-1 {
				continue
			}
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return 0, "", nil, err
		}
		if redirects(res.StatusCode) {
			res.Body.Close()
			return res.StatusCode, res.Header.Get("Location"), nil, nil
		}
		body, err := readBody(res, limit, deadline)
		res.Body.Close()
		return res.StatusCode, "", body, err
	}
	return 0, "", nil, fetchFailed("%s could not connect", label)
}

// readBody is the body of an HTTP 200 response without content coding, of at most limit octets before deadline.
func readBody(res *http.Response, limit int, deadline time.Time) ([]byte, error) {
	if res.StatusCode == http.StatusNotFound {
		return nil, errHTTPNotFound
	}
	coding := "identity"
	if values := res.Header.Values("Content-Encoding"); values != nil {
		coding = strings.Join(values, ", ")
	}
	if res.StatusCode != http.StatusOK || coding != "identity" {
		return nil, fetchFailed("Unexpected response (HTTP %d)", res.StatusCode)
	}
	body := []byte{}
	chunk := make([]byte, 4096)
	for {
		n, err := res.Body.Read(chunk)
		if n > 0 {
			if len(body)+n > limit || time.Now().After(deadline) {
				return nil, fetchFailed("Response exceeds size or time limit")
			}
			body = append(body, chunk[:n]...)
		}
		switch {
		case err == io.EOF:
			return body, nil
		case err != nil && !time.Now().Before(deadline):
			return nil, fetchFailed("Response exceeds size or time limit")
		case err != nil:
			return nil, err
		}
	}
}

// httpsHistoryFile GETs a transparency-log file of the key history, https://<domain>/.well-known/sdpp/history/
// <name> for submitter.pub or <n>.proof, under the rules of the key history fetch but with at most 65536 octets
// of any media type (servers label these files variously), within 15 seconds.
func httpsHistoryFile(domain, name string) ([]byte, error) {
	if _, err := sdpp.DNSName(domain, "a"); err != nil {
		return nil, err
	}
	if !historyFileRe.MatchString(name) {
		return nil, fmt.Errorf("Not a key history log file: %s", pyRepr(name))
	}
	if n, ok := strings.CutSuffix(name, ".proof"); ok {
		if i, _ := strconv.Atoi(n); i >= sdpp.MaxHistoryEntries {
			return nil, fmt.Errorf("Not a key history log file: %s", pyRepr(name))
		}
	}
	path := "/.well-known/sdpp/history/" + name
	deadline := time.Now().Add(15 * time.Second)
	body, err := func() ([]byte, error) {
		status, location, body, err := pinnedGet(domain, path, maxSigsumFile, deadline, "", "", isRedirect, 3*time.Second)
		if err != nil || body != nil {
			return body, err
		}
		alt := alternateHost(domain)
		if _, ok := redirectTarget(domain, "", path, status, location); alt == "" || len(alt) > 253 || !ok {
			return nil, fetchFailed("Publisher HTTPS redirect is not allowed (HTTP %d)", status)
		}
		_, _, body, err = pinnedGet(alt, path, maxSigsumFile, deadline, "", "", isRedirect, 3*time.Second)
		if err == nil && body == nil {
			return nil, fetchFailed("Publisher HTTPS redirected more than once")
		}
		return body, err
	}()
	var own *fetchError
	if err != nil && !errors.As(err, &own) {
		return nil, fmt.Errorf("%s unavailable: %w", name, err)
	}
	return body, err
}

func urlRedirect(status int) bool {
	return status == 303 || isRedirect(status)
}

// httpsTarget is the host and the path with any query of an absolute https: URL to a DNS name on the default
// port, without userinfo or fragment.
func httpsTarget(raw string) (host, path string, err error) {
	bad := fetchFailed("Not an HTTPS URL to a DNS name on the default port")
	if len(raw) > 2048 {
		return "", "", bad
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '!' || raw[i] > '~' {
			return "", "", bad
		}
	}
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, "https") {
		return "", "", bad
	}
	rest, ok = strings.CutPrefix(rest, "//")
	if !ok {
		return "", "", bad
	}
	netloc := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		netloc = rest[:i]
	}
	if strings.ContainsAny(netloc, "[]@") {
		return "", "", bad
	}
	target, fragment, _ := strings.Cut(rest[len(netloc):], "#")
	if fragment != "" {
		return "", "", bad
	}
	path, query, _ := strings.Cut(target, "?")
	hostPart, port, _ := strings.Cut(netloc, ":")
	if port != "" && (strings.Trim(port, "0123456789") != "" || strings.TrimLeft(port, "0") != "443") {
		return "", "", bad
	}
	host = strings.TrimSuffix(asciiLower(hostPart), ".")
	if len(host) < 4 || len(host) > 253 || !publicHostRe.MatchString(host) {
		return "", "", bad
	}
	if path == "" {
		path = "/"
	}
	if query != "" {
		path += "?" + query
	}
	return host, path, nil
}

// joinURL resolves a Location against base as a URL to fetch, or is "" for one that cannot be fetched.
func joinURL(base, location string) string {
	location = strings.TrimLeftFunc(location, func(r rune) bool { return r <= ' ' })
	location = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(location)
	for i := 0; i < len(location); i++ {
		if location[i] < '!' || location[i] > '~' {
			return ""
		}
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return b.ResolveReference(ref).String()
}

// httpsURL GETs a public HTTPS url, such as an RDAP service or IANA's RDAP bootstrap registry: a DNS name on the
// default port, connected only at its public addresses, following at most three redirects to such URLs, within
// 20 seconds. It returns the HTTP 200 body of at most limit octets; accept "" is */*.
func httpsURL(target string, limit int, accept string) ([]byte, error) {
	deadline := time.Now().Add(20 * time.Second)
	body, err := func() ([]byte, error) {
		for range 4 {
			host, path, err := httpsTarget(target)
			if err != nil {
				return nil, err
			}
			status, location, body, err := pinnedGet(host, path, limit, deadline, accept, "HTTPS", urlRedirect,
				10*time.Second)
			if err != nil || body != nil {
				return body, err
			}
			if location == "" {
				return nil, fetchFailed("HTTP %d without a Location", status)
			}
			target = joinURL(target, location)
		}
		return nil, fetchFailed("Redirected more than three times")
	}()
	var own *fetchError
	if err != nil && !errors.As(err, &own) {
		return nil, fmt.Errorf("HTTPS request failed: %w", err)
	}
	return body, err
}
