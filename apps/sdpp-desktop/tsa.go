package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// RFC 3161 transport and the timestamp client of the command line and the app: the default
// authorities with fallback, retries with backoff, HTTP 429 / Retry-After and Sectigo pacing.
// Only the request (a SHA-512 hash of the signature and a nonce) is sent.

const (
	tsaConnectTimeout = 5 * time.Second
	tsaTimeout        = 30 * time.Second
	tsaAttempts       = 3
	tsaBackoff        = 2 * time.Second
	tsaMaxWait        = 120 * time.Second
)

// Hooks replaced by tests.
var (
	// defaultTSAURLs are tried in order: DigiCert, then Sectigo.
	defaultTSAURLs = append([]string(nil), sdpp.DefaultTSAURLs...)
	// pqTSAURL is the experimental post-quantum authority of --tsa pq (BeatQuantum, CNSA 2.0 profile,
	// ML-DSA-87 tokens). Its root is not built in, so --tsa-ca is required.
	pqTSAURL = "https://tsa.beatquantum.com/cnsa"
	// tsaPacing is the minimum time between two requests to the same host (Sectigo asks scripts to
	// wait at least 15 s).
	tsaPacing = map[string]time.Duration{"timestamp.sectigo.com": 15 * time.Second}
	tsaSend   = tsaPost
	tsaSleep  = time.Sleep
	tsaClock  = time.Now
	// Tests can replace the public selector with a private fixture PEM.
	builtinTSARoots = sdpp.PublicRoots
)

// tsaError is a failed exchange with an authority. retry: trying it again may help; retryAfter: the
// wait it asked for (HTTP 429/503); unreachable: no connection could be made.
type tsaError struct {
	msg         string
	retry       bool
	retryAfter  *time.Duration
	unreachable bool
}

func (e *tsaError) Error() string { return e.msg }

func checkTSAURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !(strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://")) || u.Hostname() == "" {
		return errors.New("Expected an HTTP(S) TSA URL")
	}
	return nil
}

// parseRetryAfter reads a Retry-After header: delta-seconds or an HTTP-date.
func parseRetryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if strings.Trim(value, "0123456789") == "" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n > int64(24*time.Hour/time.Second) {
			n = int64(24 * time.Hour / time.Second)
		}
		return time.Duration(n) * time.Second, true
	}
	t, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	return max(0, time.Until(t)), true
}

// tsaPost sends one DER TimeStampReq (application/timestamp-query, no redirects) and returns the
// TimeStampResp (HTTP 200, at most 131072 octets).
func tsaPost(rawURL string, request []byte) ([]byte, error) {
	if err := checkTSAURL(rawURL); err != nil {
		return nil, &tsaError{msg: err.Error()}
	}
	client := &http.Client{
		Timeout: tsaTimeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: tsaConnectTimeout}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(request))
	if err != nil {
		return nil, &tsaError{msg: "request failed: " + err.Error()}
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	req.Header.Set("User-Agent", "sdpp/"+version)
	res, err := client.Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		transient := res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500
		e := &tsaError{msg: fmt.Sprintf("TSA returned HTTP %d", res.StatusCode), retry: transient}
		if transient {
			if d, ok := parseRetryAfter(res.Header.Get("Retry-After")); ok {
				e.retryAfter = &d
			}
		}
		return nil, e
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, sdpp.MaxRecordLine+1))
	if err != nil {
		return nil, transportError(err)
	}
	if len(body) > sdpp.MaxRecordLine {
		return nil, &tsaError{msg: fmt.Sprintf("TSA response exceeds %d octets", sdpp.MaxRecordLine)}
	}
	return body, nil
}

// transportError classifies a failed request: DNS and connection failures make the authority
// unreachable (not retried); other failures may be retried.
func transportError(err error) error {
	inner := err
	var ue *url.Error
	if errors.As(err, &ue) {
		inner = ue.Err
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	if errors.As(inner, &dnsErr) || (errors.As(inner, &opErr) && opErr.Op == "dial") {
		return &tsaError{msg: "cannot connect: " + inner.Error(), retry: true, unreachable: true}
	}
	return &tsaError{msg: "request failed: " + inner.Error(), retry: true}
}

// tsaClient sends a request to each authority in order until one response is accepted: one request
// at a time, up to three tries per authority with exponential backoff, HTTP 429 / Retry-After
// honored, at least 15 s between two Sectigo requests. An authority that cannot be reached at all is
// not retried: the next one is tried at once, and it is skipped for the rest of the run.
type tsaClient struct {
	urls        []string
	log         func(string)
	last        map[string]time.Time
	unreachable map[string]bool
}

func newTSAClient(urls []string, log func(string)) *tsaClient {
	return &tsaClient{urls: urls, log: log, last: map[string]time.Time{}, unreachable: map[string]bool{}}
}

func (c *tsaClient) logf(format string, args ...any) {
	if c.log != nil {
		c.log(fmt.Sprintf(format, args...))
	}
}

func (c *tsaClient) pace(host string) {
	interval, ok := tsaPacing[host]
	if !ok {
		return
	}
	if last, ok := c.last[host]; ok {
		if wait := last.Add(interval).Sub(tsaClock()); wait > 0 {
			c.logf("waiting %.0f s before the next request to %s", wait.Seconds(), host)
			tsaSleep(wait)
		}
	}
	c.last[host] = tsaClock()
}

func (c *tsaClient) exchange(rawURL string, request []byte) ([]byte, error) {
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = u.Hostname()
	}
	for attempt := 1; ; attempt++ {
		c.pace(host)
		response, err := tsaSend(rawURL, request)
		if err == nil {
			return response, nil
		}
		var te *tsaError
		if !errors.As(err, &te) {
			return nil, err
		}
		if te.unreachable {
			c.unreachable[rawURL] = true
			return nil, te
		}
		if !te.retry || attempt >= tsaAttempts {
			return nil, te
		}
		wait := tsaBackoff << (attempt - 1)
		if te.retryAfter != nil {
			wait = *te.retryAfter
		}
		if wait > tsaMaxWait {
			return nil, &tsaError{msg: fmt.Sprintf("%s; asked to wait %.0f s", te.msg, wait.Seconds())}
		}
		c.logf("%s: %s; retrying in %.0f s", rawURL, te.msg, wait.Seconds())
		tsaSleep(wait)
	}
}

// fetch returns the URL of the first authority whose response accept takes; the error lists every
// failure.
func (c *tsaClient) fetch(request []byte, accept func(response []byte) error) (string, error) {
	var failures []string
	for _, u := range c.urls {
		if c.unreachable[u] {
			failures = append(failures, u+": unreachable earlier in this run")
			continue
		}
		response, err := c.exchange(u, request)
		if err == nil {
			if err = accept(response); err == nil {
				return u, nil
			}
		}
		failures = append(failures, u+": "+err.Error())
	}
	return "", &tsaError{msg: "no timestamp authority answered (" + strings.Join(failures, "; ") + ")"}
}

// stampResult is an attached timestamp: the authority URL and the validated token.
type stampResult struct {
	URL   string
	Proof *sdpp.TimestampProof
}

type stampJSON struct {
	sdpp.TimestampTrust
	Time      int64  `json:"time"`
	Authority string `json:"authority"`
	NotAfter  int64  `json:"not_after"`
	URL       string `json:"url"`
}

func (s *stampResult) json() *stampJSON {
	if s == nil {
		return nil
	}
	return &stampJSON{s.Proof.TimestampTrust, s.Proof.Time, s.Proof.Authority, s.Proof.NotAfter, s.URL}
}

func trustText(t sdpp.TimestampTrust) string {
	source := t.TrustSource
	if t.TrustVersion != nil {
		source += " " + *t.TrustVersion
	}
	return source + ", anchor SHA-256 " + t.AnchorSHA256
}

func (s *stampResult) text() string {
	return fmt.Sprintf("%s by %s (%s); %s", formatTime(s.Proof.Time), s.Proof.Authority, s.URL, trustText(s.Proof.TimestampTrust))
}

func stampFailed(path string, err error) string {
	return fmt.Sprintf("%s: no timestamp was added (%s). The signature is valid without one; add a trusted time "+
		"later with: sdpp timestamp %s --in-place", path, err, path)
}

// stamp requests, fetches (with fallback), validates and attaches one token to the selected record
// of target (a .sdpp file when name ends in .sdpp, else a file with an embedded signature).
func stamp(target []byte, name string, client *tsaClient, roots *stampRoots, record string, renew bool) ([]byte, *stampResult, error) {
	opts := &sdpp.TimestampOptions{Record: record, Filename: name, Renew: renew}
	request, err := sdpp.TimestampRequest(target, opts)
	if err != nil {
		return nil, nil, err
	}
	var out []byte
	var proof *sdpp.TimestampProof
	u, err := client.fetch(request, func(response []byte) error {
		o, err := sdpp.TimestampAttach(target, request, response, roots.certs, opts)
		if err != nil {
			return err
		}
		p, err := timestampProof(o, name, record, renew, roots)
		if err != nil {
			return err
		}
		out, proof = o, p
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, &stampResult{u, proof}, nil
}

// tsaURLs checks the timestamp options and returns the authorities to ask: the --tsa URL (or the
// post-quantum authority for "pq"), else the defaults.
func tsaURLs(noTimestamp bool, tsa, tsaCA *strOpt) ([]string, error) {
	if noTimestamp && (tsa.set || tsaCA.set) {
		return nil, usageError{"--no-timestamp cannot be combined with --tsa or --tsa-ca"}
	}
	if !tsa.set {
		return append([]string(nil), defaultTSAURLs...), nil
	}
	if tsa.v == "pq" {
		if !tsaCA.set {
			return nil, usageError{"--tsa pq (the experimental post-quantum timestamp authority) requires --tsa-ca PATH: " +
				"its root is not in the built-in list"}
		}
		return []string{pqTSAURL}, nil
	}
	if checkTSAURL(tsa.v) != nil {
		return nil, usageError{"--tsa must be an http:// or https:// URL"}
	}
	return []string{tsa.v}, nil
}

type stampRoots struct {
	certs  []*x509.Certificate
	public bool
}

// tsaRoots loads the trusted TSA roots: the built-in public roots, or the PEM bundle at path.
func tsaRoots(path *strOpt) (*stampRoots, error) {
	if path == nil || !path.set {
		pem := builtinTSARoots
		if pem == sdpp.PublicRoots {
			pem = sdpp.PublicTSARootsPEM
		}
		certs, err := sdpp.LoadTSARoots([]byte(pem))
		return &stampRoots{certs, builtinTSARoots == sdpp.PublicRoots}, err
	}
	data, err := readLimited(path.v, maxRootsFile)
	if err != nil {
		return nil, err
	}
	roots, err := sdpp.LoadTSARoots(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", path.v, err)
	}
	return &stampRoots{roots, false}, nil
}
