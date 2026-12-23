package sdpp

// Offline tests of the network layer: the DoH client, DNSSEC state classification, the publisher HTTPS
// fetch and its redirect rule. The transports are replaced; nothing leaves the process unless
// SDPP_LIVE=1 is set for TestLiveSDPPNet.

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlavista/SDPP/libraries/go/internal/testtsa"
	"github.com/miekg/dns"
)

func TestSigningDNSSECEvidence(t *testing.T) {
	var f struct {
		fixtureHeader
		Now          int64
		RootDigest   string `json:"root_digest"`
		RootTag      uint16 `json:"root_tag"`
		Replies      map[string]string
		DNS          string
		JointImprint string `json:"joint_imprint"`
	}
	readFixture(t, "sdpp-dnssec-evidence-00.json", &f)
	v, key := vectorKey(t, "mldsa87-detached")
	sidecar := []byte(v.Record + "\n")
	at := time.Unix(f.Now, 0)
	capture := func(reply string, anchor rootAnchor) *DNSSECEvidence {
		t.Helper()
		query := func(name string, typ uint16) (*dns.Msg, error) {
			packet := new(dns.Msg)
			return packet, packet.Unpack(mustB64(t, f.Replies[name+" "+dns.TypeToString[typ]]))
		}
		txt := new(dns.Msg)
		if err := txt.Unpack(mustB64(t, f.Replies[reply])); err != nil {
			t.Fatal(err)
		}
		proof := &DNSSECEvidence{name: v.DNSOwner}
		answer, err := validateLive(v.DNSOwner, txt, query, []rootAnchor{anchor}, at, proof)
		if err != nil || answer.State != answerSecure {
			t.Fatalf("capture: %v, %v", answer, err)
		}
		if proof.key, err = keyRecordFromTXT(answer.TXT); err != nil {
			t.Fatal(err)
		}
		return proof
	}
	root := rootAnchor{digest: f.RootDigest}
	proof := capture(v.DNSOwner+". TXT", root)
	opts := &TimestampOptions{DNSEvidence: proof}
	query, err := TimestampRequest(sidecar, opts)
	if err != nil || b64(proof.wire) != f.DNS || !bytes.Equal(parseTSQ(t, query).MessageImprint.HashedMessage, mustHex(t, f.JointImprint)) {
		t.Fatalf("joint wire or imprint mismatch: %v", err)
	}
	tsa, pem := newTestTSA(t, testtsa.RSA, "archive")
	stamped := stampAt(t, tsa, pem, sidecar, f.Now, opts)
	if !bytes.HasPrefix(stamped, []byte(v.Record+"; dns="+f.DNS+"; tst=")) {
		t.Fatal("signature or evidence was not preserved")
	}
	renewed := stampAt(t, tsa, pem, stamped, f.Now+600, &TimestampOptions{Renew: true})
	if !bytes.HasPrefix(renewed, stamped[:len(stamped)-1]) {
		t.Fatal("renewal changed the original evidence")
	}
	if _, err := TimestampRequest(stamped, opts); err == nil {
		t.Fatal("added a second dns")
	}
	second, pem2 := newTestTSA(t, testtsa.RSA, "independent")
	exchange := func(authority *testtsa.TSA, offset int64) TimestampExchange {
		t.Helper()
		request, err := TimestampRequest(sidecar, opts)
		if err != nil {
			t.Fatal(err)
		}
		response, err := authority.Respond(request, time.Unix(f.Now+offset, 0))
		if err != nil {
			t.Fatal(err)
		}
		return TimestampExchange{request, response}
	}
	first := exchange(tsa, 0)
	paired, proofs, err := TimestampAttachResponses(sidecar, rootsOf(t, pem, pem2), opts, first, exchange(second, 2))
	if err != nil || len(proofs) != 2 || bytes.Count(paired, []byte("; dns=")) != 1 || bytes.Count(paired, []byte("; tst=")) != 2 {
		t.Fatalf("paired timestamps: %v", err)
	}
	for _, bad := range []TimestampExchange{exchange(tsa, 1), exchange(second, 60), {first.Request, first.Response[:3]}} {
		if out, _, err := TimestampAttachResponses(sidecar, rootsOf(t, pem, pem2), opts, first, bad); err == nil || out != nil {
			t.Fatal("attached a duplicate, expired or invalid second timestamp")
		}
	}
	if _, err := TimestampRequest(sidecar, &TimestampOptions{DNSEvidence: capture("revoked", root)}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked capture: %v", err)
	}
	for _, tc := range []struct {
		name    string
		proof   *DNSSECEvidence
		seconds int64
	}{
		{"cutoff", capture("cutoff", root), 0},
		{"inception", proof, -60},
		{"expiration", proof, 60},
		{"anchor rollover", capture(v.DNSOwner+". TXT", rootAnchor{digest: f.RootDigest, until: at}), 0},
	} {
		opts := &TimestampOptions{DNSEvidence: tc.proof}
		request, err := TimestampRequest(sidecar, opts)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := tsa.Respond(request, time.Unix(f.Now+tc.seconds, 0))
		if err != nil {
			t.Fatal(err)
		}
		out, err := TimestampAttach(sidecar, request, reply, rootsOf(t, pem), opts)
		if out != nil || !errors.Is(err, ErrEvidence) {
			t.Fatalf("%s: accepted an out-of-window proof: %v", tc.name, err)
		}
	}
	for _, binding := range SupportedFormats {
		t.Run(binding, func(t *testing.T) {
			data, name := embeddedInput(t, binding)
			signed, err := SignEmbedded(data, v.Domain, v.Selector, key, &SignOptions{Filename: name})
			if err != nil {
				t.Fatal(err)
			}
			updated := stampAt(t, tsa, pem, signed, f.Now, &TimestampOptions{Filename: name, DNSEvidence: proof})
			report, err := Verify(updated, secureNet(t, map[string]string{v.DNSOwner: v.DNSTXT}).options(VerifyOptions{Filename: name, TSARoots: pem}))
			checkReport(t, report, err, []string{StatusVerifiedDNSSEC}, "")
			if ev := report.Records[0].TimeEvidence; ev.Status != evidenceTrusted || *ev.TrustedTime != f.Now {
				t.Fatalf("joint evidence: %+v", ev)
			}
		})
	}
}

func TestLocalDNSSEC(t *testing.T) {
	var f struct {
		fixtureHeader
		Now         int64
		RootDigest  string `json:"root_digest"`
		RootTag     uint16 `json:"root_tag"`
		Replies     map[string]string
		UnsignedTXT string `json:"unsigned_txt"`
		Denials     map[string]string
		Invalid     map[string]string `json:"invalid_denials"`
	}
	readFixture(t, "sdpp-live-dnssec-00.json", &f)
	const owner = "key1._sdpp.example.org."
	run := func(t *testing.T, denial string, offset int64, want string) {
		t.Helper()
		query := func(name string, kind uint16) (*dns.Msg, error) {
			body := f.Replies[name+" "+dns.TypeToString[kind]]
			if denial != "" && name == "example.org." && kind == dns.TypeDS {
				body = denial
			}
			if denial != "" && kind == dns.TypeTXT {
				body = f.UnsignedTXT
			}
			m := new(dns.Msg)
			if err := m.Unpack(mustB64(t, body)); err != nil {
				t.Fatal(name, kind, err)
			}
			return m, nil
		}
		packet, _ := query(owner, dns.TypeTXT)
		packet.AuthenticatedData = want == "error"
		got, err := validateLive(owner, packet, query, []rootAnchor{{digest: f.RootDigest}}, time.Unix(f.Now+offset, 0), nil)
		if want == "error" {
			if !errors.Is(err, ErrDiscovery) {
				t.Fatalf("expected discovery failure, got %+v %v", got, err)
			}
		} else if err != nil || got.State != want || !slices.Equal(got.TXT, []string{"verified locally"}) {
			t.Fatalf("wanted %s, got %+v %v", want, got, err)
		}
	}
	run(t, "", 0, "secure")
	run(t, "", -61, "error")
	run(t, "", 61, "error")
	for name, packet := range f.Denials {
		t.Run(name, func(t *testing.T) { run(t, packet, 0, "insecure") })
	}
	for name, packet := range f.Invalid {
		t.Run(name, func(t *testing.T) { run(t, packet, 0, "error") })
	}
}

func TestWireAssurance(t *testing.T) {
	var f dnsFixture
	readFixture(t, "sdpp-dns-assurance-cases-00.json", &f)
	if len(f.WireCases) == 0 {
		t.Fatal("no DNS wire cases")
	}
	q := new(dns.Msg).SetQuestion(dns.Fqdn(f.DNSOwner), dns.TypeTXT)
	q.Id = 0
	for _, c := range f.WireCases {
		t.Run(c.ID, func(t *testing.T) {
			m, err := readResponse(q, c.Wire)
			if c.Expect == "error" {
				if err == nil {
					t.Fatal("accepted unusable answer")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			answer, err := readTXT(dns.Fqdn(f.DNSOwner), m)
			if err != nil || answer.State != c.Expect || len(answer.TXT) != 1 {
				t.Fatalf("got %+v, %v", answer, err)
			}
		})
	}
}

// --- publisher HTTPS key ---

type publisherReply struct {
	status   int
	location string
	body     string
	err      error
}

// stubPublisher replaces the single-request HTTPS primitive and returns the requested host+path list.
func stubPublisher(t *testing.T, replies map[string]publisherReply) *[]string {
	t.Helper()
	return stubGet(t, &getPublisher, 0, 8*time.Second, replies)
}

// stubGet replaces the single-request HTTPS primitive *get (getPublisher or getHistory) and returns the
// requested host+path list; every deadline must be more than least and at most most away.
func stubGet(t *testing.T, get *func(host, path string, deadline time.Time) (int, string, []byte, error), least, most time.Duration, replies map[string]publisherReply) *[]string {
	t.Helper()
	calls := &[]string{}
	saved := *get
	*get = func(host, path string, deadline time.Time) (int, string, []byte, error) {
		*calls = append(*calls, host+path)
		if left := time.Until(deadline); left <= least || left > most {
			t.Errorf("deadline %v away", left)
		}
		r, ok := replies[host]
		if !ok {
			t.Errorf("unexpected HTTPS request to %s%s", host, path)
			return 0, "", nil, discoveryErr("no route to " + host)
		}
		if r.err != nil {
			return 0, "", nil, r.err
		}
		if r.status == 0 {
			r.status = 200
		}
		return r.status, r.location, []byte(r.body), nil
	}
	t.Cleanup(func() { *get = saved })
	return calls
}

func TestFetchHTTPSKeyRedirects(t *testing.T) {
	const path = "/.well-known/sdpp/key1.txt"
	const body = "v=SDPP1; a=mldsa87; ph=AAAA\n"
	www := "https://www.example.org" + path
	type replies = map[string]publisherReply
	for _, c := range []struct {
		name    string
		domain  string
		replies replies
		calls   []string
		err     string
	}{
		{"direct", "example.org", replies{"example.org": {body: body}}, []string{"example.org" + path}, ""},
		{"to www", "example.org", replies{"example.org": {status: 301, location: www}, "www.example.org": {body: body}},
			[]string{"example.org" + path, "www.example.org" + path}, ""},
		{"to apex on :443", "www.example.org",
			replies{"www.example.org": {status: 308, location: "https://example.org:443" + path}, "example.org": {body: body}},
			[]string{"www.example.org" + path, "example.org" + path}, ""},
		{"foreign host", "example.org", replies{"example.org": {status: 302, location: "https://cdn.example.net" + path}},
			[]string{"example.org" + path}, "redirect (HTTP 302) is not allowed"},
		{"relative same host", "example.org", replies{"example.org": {status: 307, location: path}},
			[]string{"example.org" + path}, "redirect (HTTP 307) is not allowed"},
		{"twice", "example.org",
			replies{"example.org": {status: 301, location: www}, "www.example.org": {status: 301, location: "https://example.org" + path}},
			[]string{"example.org" + path, "www.example.org" + path}, "redirected more than once"},
		{"error", "example.org", replies{"example.org": {err: discoveryErr("Publisher HTTPS key unavailable or invalid: refused")}},
			[]string{"example.org" + path}, "refused"},
		{"error after redirect", "example.org",
			replies{"example.org": {status: 301, location: www}, "www.example.org": {err: discoveryErr("Publisher HTTPS destination is not public")}},
			[]string{"example.org" + path, "www.example.org" + path}, "not public"},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := stubPublisher(t, c.replies)
			got, err := FetchHTTPSKey(c.domain, "key1")
			if c.err == "" {
				if err != nil || string(got) != body {
					t.Fatalf("got %q, %v", got, err)
				}
			} else if err == nil || !errors.Is(err, ErrDiscovery) || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("error %v, want %q", err, c.err)
			}
			if !slices.Equal(*calls, c.calls) {
				t.Fatalf("requests %q, want %q", *calls, c.calls)
			}
		})
	}
	calls := stubPublisher(t, nil)
	for _, bad := range [][2]string{{"Example.org", "key1"}, {"example.org", "Key1"}, {"localhost", "key1"}, {"example.org", "a/b"}, {"192.0.2.1", "key1"}} {
		if _, err := FetchHTTPSKey(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("invalid names contacted the network: %q", *calls)
	}
}

// FetchHistory follows the publisher HTTPS rules of FetchHTTPSKey for the fixed history path, with its
// own primitive and a 60-second budget.
func TestFetchHistory(t *testing.T) {
	const path = "/.well-known/sdpp/history/entries.txt"
	const body = "an entry\nanother entry\n"
	www := "https://www.example.org" + path
	type replies = map[string]publisherReply
	for _, c := range []struct {
		name    string
		domain  string
		replies replies
		calls   []string
		err     string
	}{
		{"direct", "example.org", replies{"example.org": {body: body}}, []string{"example.org" + path}, ""},
		{"to www", "example.org", replies{"example.org": {status: 301, location: www}, "www.example.org": {body: body}},
			[]string{"example.org" + path, "www.example.org" + path}, ""},
		{"to apex on :443", "www.example.org",
			replies{"www.example.org": {status: 308, location: "https://example.org:443" + path}, "example.org": {body: body}},
			[]string{"www.example.org" + path, "example.org" + path}, ""},
		{"foreign host", "example.org", replies{"example.org": {status: 302, location: "https://cdn.example.net" + path}},
			[]string{"example.org" + path}, "redirect (HTTP 302) is not allowed"},
		{"other path", "example.org", replies{"example.org": {status: 301, location: "https://www.example.org/.well-known/sdpp/key1.txt"}},
			[]string{"example.org" + path}, "redirect (HTTP 301) is not allowed"},
		{"relative same host", "example.org", replies{"example.org": {status: 307, location: path}},
			[]string{"example.org" + path}, "redirect (HTTP 307) is not allowed"},
		{"twice", "example.org",
			replies{"example.org": {status: 301, location: www}, "www.example.org": {status: 301, location: "https://example.org" + path}},
			[]string{"example.org" + path, "www.example.org" + path}, "redirected more than once"},
		{"error", "example.org", replies{"example.org": {err: discoveryErr("Key history unavailable: refused")}},
			[]string{"example.org" + path}, "refused"},
		{"error after redirect", "example.org",
			replies{"example.org": {status: 301, location: www}, "www.example.org": {err: discoveryErr("Publisher HTTPS destination is not public")}},
			[]string{"example.org" + path, "www.example.org" + path}, "not public"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubPublisher(t, nil)
			calls := stubGet(t, &getHistory, 30*time.Second, 60*time.Second, c.replies)
			got, err := FetchHistory(c.domain)
			if c.err == "" {
				if err != nil || string(got) != body {
					t.Fatalf("got %q, %v", got, err)
				}
			} else if err == nil || !errors.Is(err, ErrDiscovery) || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("error %v, want %q", err, c.err)
			}
			if !slices.Equal(*calls, c.calls) {
				t.Fatalf("requests %q, want %q", *calls, c.calls)
			}
		})
	}
	calls := stubGet(t, &getHistory, 0, time.Minute, nil)
	for _, bad := range []string{"Example.org", "localhost", "192.0.2.1", "example..org", ""} {
		if _, err := FetchHistory(bad); err == nil || !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("invalid names contacted the network: %q", *calls)
	}
	if url, err := HistoryURL("example.org"); err != nil || url != "https://example.org"+path {
		t.Fatalf("HistoryURL: %q, %v", url, err)
	}
}

func TestResponseBytes(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	resp := func(status int, ct, enc string, n int) *http.Response {
		h := http.Header{}
		if ct != "" {
			h.Set("Content-Type", ct)
		}
		if enc != "" {
			h.Set("Content-Encoding", enc)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("k"), n)))}
	}
	for _, c := range []struct {
		status  int
		ct, enc string
		n       int
		ok      bool
	}{
		{200, "text/plain", "", MaxHTTPSKeyFile, true},
		{200, "text/plain; charset=utf-8", "", 10, true},
		{200, "Text/Plain", "identity", 10, true},
		{200, "text/plain", "", 0, true},
		{200, "text/plain", "", MaxHTTPSKeyFile + 1, false},
		{200, "text/html", "", 10, false},
		{200, "", "", 10, false},
		{200, "text/plain", "gzip", 10, false},
		{404, "text/plain", "", 10, false},
		{204, "text/plain", "", 0, false},
	} {
		body, err := responseBytes(resp(c.status, c.ct, c.enc, c.n), "text/plain", MaxHTTPSKeyFile, deadline)
		if c.ok != (err == nil) || (c.ok && len(body) != c.n) {
			t.Errorf("%+v: %d octets, %v", c, len(body), err)
		}
		if err != nil && !errors.Is(err, ErrDiscovery) {
			t.Errorf("%+v: %v is not a discovery error", c, err)
		}
	}
	if _, err := responseBytes(resp(200, "text/plain", "", 10), "text/plain", MaxHTTPSKeyFile, time.Now().Add(-time.Second)); err == nil {
		t.Error("expired deadline accepted")
	}
	multiEnc := resp(200, "text/plain", "identity", 10)
	multiEnc.Header.Add("Content-Encoding", "gzip")
	if _, err := responseBytes(multiEnc, "text/plain", MaxHTTPSKeyFile, deadline); err == nil {
		t.Error("multiple Content-Encoding headers accepted")
	}
	line := "v=SDPP1; a=mldsa87; ph=AAAA"
	if !httpsLineMatches([]byte(line), line) || !httpsLineMatches([]byte(line+"\n"), line) || !httpsLineMatches([]byte(line+"\r\n"), line) {
		t.Error("valid HTTPS key-file line rejected")
	}
	if httpsLineMatches([]byte(line+"\r"), line) {
		t.Error("HTTPS key-file with bare CR accepted")
	}
	if alt := alternateHost("www.com"); alt != "" {
		t.Errorf("alternateHost(www.com) = %q, want empty", alt)
	}
	if RedirectAllowed("www.com", "key1", 301, "https://www.www.com/.well-known/sdpp/key1.txt") {
		t.Error("RedirectAllowed accepted www.com -> www.www.com")
	}
}

func TestPublicHostAndRedirectStatus(t *testing.T) {
	for host, ok := range map[string]bool{"example.org": true, "www.example.org": true, "printer.local": false,
		"x.localhost": false, "corp.internal": false, "nas.home.arpa": false, "home.arpa": false} {
		if (publicHost(host) == nil) != ok {
			t.Errorf("publicHost(%q) != %v", host, ok)
		}
	}
	loc := "https://www.example.org/.well-known/sdpp/key1.txt"
	for status, ok := range map[int]bool{200: false, 300: false, 301: true, 302: true, 303: false, 304: false, 307: true, 308: true} {
		if RedirectAllowed("example.org", "key1", status, loc) != ok {
			t.Errorf("status %d: want %v", status, ok)
		}
	}
	for _, c := range [][3]string{
		{"Example.org", "key1", loc},
		{"example.org", "key2", loc},
		{"example.org", "key1", loc + "?"},
		{"example.org", "key1", loc + "#"},
		{"example.org", "key1", "//www.example.org:80/.well-known/sdpp/key1.txt"},
		{"example.org", "key1", "https://www.example.org:/.well-known/sdpp/key1.txt"},
		{"example.org", "key1", "https://www.example.org:0443/.well-known/sdpp/key1.txt"},
		{"example.org", "key1", "https://www.example.org/.well-known/sdpp/key1%2etxt"},
	} {
		if RedirectAllowed(c[0], c[1], 301, c[2]) {
			t.Errorf("%q allowed", c)
		}
	}
	// Reference resolution (RFC 3986 section 5.2) applies, including dot-segment removal.
	for _, l := range []string{"//www.example.org/.well-known/sdpp/key1.txt", "https://www.example.org/.well-known/sdpp/./key1.txt",
		"https://www.example.org/.well-known/x/../sdpp/key1.txt"} {
		if !RedirectAllowed("example.org", "key1", 301, l) {
			t.Errorf("%q rejected", l)
		}
	}
}

// --- DNS wire handling ---

func TestUnescapeTXT(t *testing.T) {
	for in, want := range map[string]string{`a\"b\\c\009`: "a\"b\\c\t", "plain": "plain", `\255\000`: "\xff\x00", `x\;y`: "x;y", `end\`: `end\`} {
		if got := string(unescapeTXT(in)); got != want {
			t.Errorf("unescapeTXT(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadResponseAliasChunkedTXTAndEDE(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	name := v.DNSOwner + "."
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeTXT)
	query.Id = 0
	query.SetEdns0(1232, true)
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.AuthenticatedData, reply.RecursionAvailable = true, true
	txt := v.DNSTXT
	reply.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.example.org."},
		&dns.TXT{Hdr: dns.RR_Header{Name: "alias.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{txt[:6], txt[6:]}},
	}
	wire := func(m *dns.Msg) []byte {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	msg, err := readResponse(query, wire(reply))
	if err != nil {
		t.Fatal(err)
	}
	a, err := readTXT(name, msg)
	if err != nil || len(a.TXT) != 1 || a.TXT[0] != txt || a.State != "secure" {
		t.Fatal(a, err)
	}
	unsigned := reply.Copy()
	unsigned.AuthenticatedData = false
	if _, err := readTXT(name, unsigned); err == nil {
		t.Fatal("alias chain without DNSSEC status accepted")
	}
	loop := reply.Copy()
	loop.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.example.org."},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "alias.example.org.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: name},
	}
	if _, err := readTXT(name, loop); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("alias loop: %v", err)
	}
	wrong := new(dns.Msg)
	wrong.SetQuestion("wrong.example.org.", dns.TypeTXT)
	wrong.Id = 0
	if _, err := readResponse(wrong, wire(reply)); err == nil {
		t.Fatal("mismatched question accepted")
	}
	withEDE := func(code uint16, text string) *dns.Msg {
		m := reply.Copy()
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
		m.Extra = []dns.RR{opt}
		return m
	}
	for _, code := range []uint16{dns.ExtendedErrorCodeDNSBogus, dns.ExtendedErrorCodeStaleAnswer} {
		if _, err := readResponse(query, wire(withEDE(code, ""))); err == nil {
			t.Errorf("EDE %d accepted", code)
		}
	}
	if _, err := readResponse(query, wire(withEDE(dns.ExtendedErrorCodeSynthesized, "Result from negative cache"))); err != nil {
		t.Error("synthesized EDE rejected", err)
	}
}

func TestUnsignedDelegationRequiresZoneCut(t *testing.T) {
	name := "key1._sdpp.example.org."
	zone := "example.org."
	soa := func(owner string) dns.RR {
		rr, _ := dns.NewRR(owner + " 60 IN SOA ns.example. hostmaster.example. 1 1 1 1 1")
		return rr
	}
	resolver := func(proven, zoneCut bool) dnsQuery {
		return func(qname string, qtype uint16) (*dns.Msg, error) {
			m := new(dns.Msg)
			m.SetQuestion(qname, qtype)
			m.Response = true
			switch {
			case qtype == dns.TypeSOA && qname == name:
				m.Ns = append(m.Ns, soa(zone))
			case qtype == dns.TypeDS && qname == zone:
				m.Ns = append(m.Ns, soa("org."))
				m.AuthenticatedData = proven
			case qtype == dns.TypeSOA && qname == zone && zoneCut:
				m.Answer = append(m.Answer, soa(zone))
			}
			return m, nil
		}
	}
	for _, c := range []struct{ proven, cut, want bool }{{true, true, true}, {false, true, false}, {true, false, false}} {
		if got, err := unsignedDelegation(name, resolver(c.proven, c.cut)); err != nil || got != c.want {
			t.Errorf("%+v: %v %v", c, got, err)
		}
	}
}

func TestPublicAddressFilter(t *testing.T) {
	for addr, want := range map[string]bool{"9.9.9.9": true, "127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false,
		"169.254.1.1": false, "100.64.0.1": false, "::1": false, "fe80::1": false, "2606:4700::1111": true, "224.0.0.1": false,
		"192.0.0.9": true, "::ffff:10.0.0.1": false, "2001:db8::1": false, "fc00::1": false, "240.0.0.1": false} {
		if got := publicAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// --- NSEC3 opt-out proof ---

// optOut is an org. zone key with a signed NSEC3 opt-out record whose span covers every hash.
type optOut struct {
	key    *dns.DNSKEY
	signer crypto.Signer
	nsec3  *dns.NSEC3
	sig    *dns.RRSIG
}

func newOptOut(t *testing.T, alg uint8) *optOut {
	t.Helper()
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "org.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: alg}
	bits := map[uint8]int{dns.RSASHA256: 2048, dns.ECDSAP256SHA256: 256, dns.ED25519: 256}[alg]
	priv, err := key.Generate(bits)
	if err != nil {
		t.Fatal(err)
	}
	now := uint32(time.Now().Unix())
	o := &optOut{key: key, signer: priv.(crypto.Signer),
		nsec3: &dns.NSEC3{Hdr: dns.RR_Header{Name: strings.Repeat("0", 32) + ".org.", Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 3600},
			Hash: dns.SHA1, Flags: 1, HashLength: 20, NextDomain: strings.Repeat("V", 32), TypeBitMap: []uint16{dns.TypeNS}},
		sig: &dns.RRSIG{Hdr: dns.RR_Header{Ttl: 3600}, Algorithm: alg, OrigTtl: 3600, Inception: now - 3600,
			Expiration: now + 86400, KeyTag: key.KeyTag(), SignerName: "org."},
	}
	return o
}

// messages signs the NSEC3 record and returns the DS denial for example.org. and the AD-flagged DNSKEY response.
func (o *optOut) messages(t *testing.T) (*dns.Msg, *dns.Msg) {
	t.Helper()
	if err := o.sig.Sign(o.signer, []dns.RR{o.nsec3}); err != nil {
		t.Fatal(err)
	}
	soa, _ := dns.NewRR("org. 900 IN SOA ns.example. hostmaster.example. 1 1800 900 604800 86400")
	denial := new(dns.Msg)
	denial.SetQuestion("example.org.", dns.TypeDS)
	denial.Response, denial.RecursionAvailable = true, true
	denial.Ns = []dns.RR{soa, dns.Copy(o.nsec3), dns.Copy(o.sig)}
	keys := new(dns.Msg)
	keys.SetQuestion("org.", dns.TypeDNSKEY)
	keys.Response, keys.RecursionAvailable, keys.AuthenticatedData = true, true, true
	keys.Answer = []dns.RR{dns.Copy(o.key)}
	return denial, keys
}

func TestAuthenticatedOptOut(t *testing.T) {
	// DNSSEC algorithms 8, 13 and 15 (RSA/SHA-256, ECDSA P-256, Ed25519) are verified by miekg/dns.
	for _, alg := range []uint8{dns.RSASHA256, dns.ECDSAP256SHA256, dns.ED25519} {
		check := func(name string, want bool, change func(o *optOut)) {
			t.Helper()
			o := newOptOut(t, alg)
			if change != nil {
				change(o)
			}
			denial, keys := o.messages(t)
			if got := authenticatedOptOut(denial, "example.org.", "org.", keys); got != want {
				t.Errorf("alg %d, %s: got %v", alg, name, got)
			}
		}
		check("valid", true, nil)
		check("not opt-out", false, func(o *optOut) { o.nsec3.Flags = 0 })
		check("51 iterations", false, func(o *optOut) { o.nsec3.Iterations = 51 })
		check("50 iterations", true, func(o *optOut) { o.nsec3.Iterations = 50 })
		check("unknown hash", false, func(o *optOut) { o.nsec3.Hash = 2 })
		check("span not covering", false, func(o *optOut) { o.nsec3.NextDomain = strings.Repeat("0", 31) + "1" })
		check("owner below a child", false, func(o *optOut) { o.nsec3.Hdr.Name = strings.Repeat("0", 32) + ".sub.org." })
		check("expired", false, func(o *optOut) { o.sig.Inception, o.sig.Expiration = 1, 2 })
		check("other signer", false, func(o *optOut) { o.sig.SignerName = "com." })
		check("other key tag", false, func(o *optOut) { o.sig.KeyTag++ })

		o := newOptOut(t, alg)
		denial, keys := o.messages(t)
		if authenticatedOptOut(denial, "example.org.", "com.", keys) || authenticatedOptOut(denial, "a.example.org.", "org.", keys) {
			t.Errorf("alg %d: proof accepted for another zone cut", alg)
		}
		keys.AuthenticatedData = false
		if authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Errorf("alg %d: unauthenticated parent key accepted", alg)
		}
		keys.AuthenticatedData = true
		other := newOptOut(t, alg)
		keys.Answer = []dns.RR{other.key}
		if authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Errorf("alg %d: proof accepted with another key", alg)
		}
		_, keys = o.messages(t)
		sig := denial.Ns[2].(*dns.RRSIG)
		raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
		sig.Signature = base64.StdEncoding.EncodeToString(make([]byte, len(raw)))
		if authenticatedOptOut(denial, "example.org.", "org.", keys) {
			t.Errorf("alg %d: forged proof accepted", alg)
		}
	}
}

// --- DNS over HTTPS ---

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type dohReply struct {
	ad     bool
	answer []dns.RR
	ns     []dns.RR
}

// fakeDoH answers RFC 8484 GET requests from a table keyed by "<fqdn> <TYPE>" (SERVFAIL otherwise) and
// checks every query the client sends.
type fakeDoH struct {
	mu      sync.Mutex
	t       *testing.T
	zone    map[string]dohReply
	queries []string
	hosts   []string
	status  int
	ctype   string
	tamper  func(*dns.Msg)
}

func installDoH(t *testing.T, zone map[string]dohReply) *fakeDoH {
	t.Helper()
	f := &fakeDoH{t: t, zone: zone}
	saved := dohClient
	dohClient = &http.Client{CheckRedirect: noRedirect, Transport: roundTripFunc(f.serve)}
	t.Cleanup(func() { dohClient = saved })
	return f
}

func (f *fakeDoH) serve(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.t
	f.hosts = append(f.hosts, r.URL.Host)
	params := r.URL.Query()
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Path != "/dns-query" || len(params) != 1 ||
		r.Header.Get("Accept") != "application/dns-message" || r.Header.Get("Accept-Encoding") != "identity" {
		t.Errorf("unexpected DoH request %s %s %v", r.Method, r.URL, r.Header)
	}
	wire, err := base64.RawURLEncoding.DecodeString(params.Get("dns"))
	q := new(dns.Msg)
	if err != nil || q.Unpack(wire) != nil || len(q.Question) != 1 {
		t.Errorf("undecodable DoH query %q", params.Get("dns"))
		return nil, errors.New("bad query")
	}
	opt := q.IsEdns0()
	if !bytes.HasSuffix(wire, []byte{0, 8, 0, 4, 0, 1, 0, 0}) {
		t.Error("DoH must request zero-prefix ECS without address bytes")
	}
	if q.Id != 0 || !q.RecursionDesired || !q.AuthenticatedData || q.CheckingDisabled || opt == nil || opt.UDPSize() != 1232 || !opt.Do() {
		t.Errorf("unexpected DNS query header: %v", q)
	}
	key := q.Question[0].Name + " " + dns.TypeToString[q.Question[0].Qtype]
	f.queries = append(f.queries, key)
	res := new(dns.Msg)
	res.SetReply(q)
	res.RecursionAvailable = true
	res.SetEdns0(1232, true)
	if reply, ok := f.zone[key]; ok {
		res.AuthenticatedData, res.Answer, res.Ns = reply.ad, reply.answer, reply.ns
	} else {
		res.Rcode = dns.RcodeServerFailure
	}
	if f.tamper != nil {
		f.tamper(res)
	}
	out, err := res.Pack()
	if err != nil {
		t.Errorf("pack: %v", err)
		return nil, err
	}
	status, ctype := f.status, f.ctype
	if status == 0 {
		status = 200
	}
	if ctype == "" {
		ctype = "application/dns-message"
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {ctype}}, Request: r,
		Body: io.NopCloser(bytes.NewReader(out))}, nil
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func txtRR(name, value string) dns.RR {
	var chunks []string
	for len(value) > 255 {
		chunks, value = append(chunks, value[:255]), value[255:]
	}
	return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: append(chunks, value)}
}

// dohZones builds the responses for key1._sdpp.example.org. in each DNSSEC situation.
func dohZones(t *testing.T, line string) map[string]map[string]dohReply {
	const owner = "key1._sdpp.example.org."
	soaChild := mustRR(t, "example.org. 300 IN SOA ns1.example.org. hostmaster.example.org. 1 7200 3600 1209600 300")
	soaParent := mustRR(t, "org. 900 IN SOA ns.example. hostmaster.example. 1 1800 900 604800 86400")
	ds := mustRR(t, "example.org. 3600 IN DS 12345 13 2 "+strings.Repeat("ab", 32))
	plain := map[string]dohReply{
		owner + " TXT":     {answer: []dns.RR{txtRR(owner, line)}},
		owner + " SOA":     {ns: []dns.RR{soaChild}},
		"example.org. SOA": {answer: []dns.RR{soaChild}},
	}
	with := func(extra map[string]dohReply) map[string]dohReply {
		out := map[string]dohReply{}
		for k, v := range plain {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	o := newOptOut(t, dns.ECDSAP256SHA256)
	denial, keys := o.messages(t)
	forged := dns.Copy(denial.Ns[2]).(*dns.RRSIG)
	forged.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
	return map[string]map[string]dohReply{
		"secure":        {owner + " TXT": {ad: true, answer: []dns.RR{txtRR(owner, line)}}},
		"secure nodata": {owner + " TXT": {ad: true, ns: []dns.RR{soaChild}}},
		"insecure":      with(map[string]dohReply{"example.org. DS": {ad: true, ns: []dns.RR{soaParent}}}),
		"opt-out": with(map[string]dohReply{"example.org. DS": {ns: denial.Ns},
			"org. DNSKEY": {ad: true, answer: keys.Answer}}),
		"forged opt-out": with(map[string]dohReply{"example.org. DS": {ns: []dns.RR{denial.Ns[0], denial.Ns[1], forged}},
			"org. DNSKEY": {ad: true, answer: keys.Answer}}),
		"signed delegation": with(map[string]dohReply{"example.org. DS": {answer: []dns.RR{ds}}}),
		"unrelated":         {owner + " TXT": {answer: []dns.RR{txtRR(owner, "google-site-verification=abc")}}},
	}
}

func TestDoHLookup(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	const owner = "key1._sdpp.example.org."
	zones := dohZones(t, v.DNSTXT)
	for _, c := range []struct {
		zone    string
		state   string
		txt     []string
		queries []string
	}{
		{"secure", "secure", []string{v.DNSTXT}, []string{owner + " TXT"}},
		{"secure nodata", "secure", []string{}, []string{owner + " TXT"}},
		{"insecure", "insecure", []string{v.DNSTXT}, []string{owner + " TXT", owner + " SOA", "example.org. DS", "example.org. SOA"}},
		{"opt-out", "insecure", []string{v.DNSTXT},
			[]string{owner + " TXT", owner + " SOA", "example.org. DS", "example.org. SOA", "org. DNSKEY"}},
		{"forged opt-out", "indeterminate", []string{v.DNSTXT},
			[]string{owner + " TXT", owner + " SOA", "example.org. DS", "example.org. SOA", "org. DNSKEY"}},
		{"signed delegation", "indeterminate", []string{v.DNSTXT}, []string{owner + " TXT", owner + " SOA", "example.org. DS"}},
		{"unrelated", "indeterminate", []string{"google-site-verification=abc"}, []string{owner + " TXT"}},
	} {
		t.Run(c.zone, func(t *testing.T) {
			f := installDoH(t, zones[c.zone])
			a, err := LookupKey("example.org", "key1", "")
			if err != nil || a.State != c.state || !slices.Equal(a.TXT, c.txt) {
				t.Fatalf("got %+v, %v", a, err)
			}
			if !slices.Equal(f.queries, c.queries) {
				t.Fatalf("queries %q, want %q", f.queries, c.queries)
			}
			for _, h := range f.hosts {
				if h != "cloudflare-dns.com" {
					t.Fatalf("default resolver contacted %s", h)
				}
			}
		})
	}
	for name, host := range map[string]string{"cloudflare": "cloudflare-dns.com", "google": "dns.google", "quad9": "dns.quad9.net"} {
		f := installDoH(t, zones["secure"])
		if a, err := LookupKey("example.org", "key1", name); err != nil || a.State != "secure" || !slices.Equal(f.hosts, []string{host}) {
			t.Errorf("%s: %+v %v %q", name, a, err, f.hosts)
		}
	}
	f := installDoH(t, zones["secure"])
	if _, err := LookupKey("example.org", "key1", "opendns"); err == nil || len(f.queries) != 0 {
		t.Errorf("unknown resolver: %v, %d queries", err, len(f.queries))
	}
	if _, err := LookupKey("example.org.", "key1", ""); err == nil || len(f.queries) != 0 {
		t.Errorf("invalid domain: %v, %d queries", err, len(f.queries))
	}
	for name, setup := range map[string]func(f *fakeDoH){
		"HTTP 500":          func(f *fakeDoH) { f.status = 500 },
		"media type":        func(f *fakeDoH) { f.ctype = "application/json" },
		"other question":    func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.Question[0].Name = "other.example.org." } },
		"other id":          func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.Id = 7 } },
		"truncated":         func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.Truncated = true } },
		"no recursion":      func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.RecursionAvailable = false } },
		"servfail":          func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure } },
		"nxdomain":          func(f *fakeDoH) { f.tamper = func(m *dns.Msg) { m.Rcode = dns.RcodeNameError } },
		"walk fails midway": func(f *fakeDoH) { f.zone = map[string]dohReply{owner + " TXT": zones["insecure"][owner+" TXT"]} },
	} {
		f := installDoH(t, zones["secure"])
		setup(f)
		if a, err := LookupKey("example.org", "key1", ""); err == nil || !errors.Is(err, ErrDiscovery) {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
}

// TestVerifyDefaultNetwork checks publisher consent over the fake DoH resolver and HTTPS transport.
func TestVerifyDefaultNetwork(t *testing.T) {
	v := vectorByID(t, "mldsa87-detached")
	content, sidecar := mustHex(t, v.ContentHex), []byte(v.Record+"\n")
	zones := dohZones(t, v.DNSTXT)
	for _, c := range []struct {
		zone, body string
		status     string
		lookups    int
		https      int
	}{
		{"secure", "", StatusVerifiedDNSSEC, 1, 0},
		{"insecure", v.HTTPSBody, StatusVerifiedDNSHTTPS, 1, 1},
		{"opt-out", v.HTTPSBody, StatusVerifiedDNSHTTPS, 1, 1},
		{"insecure", v.HTTPSBody + "\n", StatusUnableToVerify, 1, 1},
		{"signed delegation", "", StatusUnableToVerify, 1, 0},
		{"unrelated", "", StatusUnableToVerify, 1, 0},
	} {
		installDoH(t, zones[c.zone])
		replies := map[string]publisherReply{}
		if c.body != "" {
			replies["example.org"] = publisherReply{body: c.body}
		}
		calls := stubPublisher(t, replies)
		if c.https != 0 {
			report, err := Verify(content, &VerifyOptions{Sidecar: sidecar, Witness: WitnessOptions{IDs: []string{}}})
			checkReport(t, report, err, []string{StatusVerifiedDNS}, "")
			if report.HTTPSLookups != 0 || len(*calls) != 0 {
				t.Fatal("publisher was contacted before opt-in")
			}
		}
		report, err := Verify(content, &VerifyOptions{Sidecar: sidecar, FetchHTTPSKey: FetchHTTPSKey, Witness: WitnessOptions{IDs: []string{}}})
		checkReport(t, report, err, []string{c.status}, "")
		if report.KeyLookups != c.lookups || report.HTTPSLookups != c.https || len(*calls) != c.https {
			t.Errorf("%s: %d key lookups, %d HTTPS lookups, requests %q", c.zone, report.KeyLookups, report.HTTPSLookups, *calls)
		}
	}
}

// --- live check (opt-in) ---

func TestLiveSDPPNet(t *testing.T) {
	if os.Getenv("SDPP_LIVE") != "1" {
		t.Skip("set SDPP_LIVE=1 to run the live DNS/HTTPS check")
	}
	get := func(url string) []byte {
		c := &http.Client{Timeout: 20 * time.Second}
		res, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("%s: HTTP %d", url, res.StatusCode)
		}
		return b
	}
	content := get("https://sdpp.net/examples/dispatch.txt")
	sidecar := get("https://sdpp.net/examples/dispatch.txt.sdpp")
	lines, err := ParseSidecar(sidecar)
	if err != nil {
		t.Skipf("sdpp.net does not serve a %s sidecar yet: %v", Version, err)
	}
	record, err := ParseRecord(lines[0])
	if err != nil {
		t.Skipf("sdpp.net does not serve a %s record yet: %v", Version, err)
	}
	report, err := Verify(content, &VerifyOptions{Sidecar: sidecar})
	if err != nil {
		t.Fatal(err)
	}
	// libraries/API.md "Conformance" item 8.
	if len(report.Records) == 0 || report.Records[0].Status != StatusVerifiedDNSSEC ||
		report.Records[0].Domain != "sdpp.net" || report.Records[0].Selector != "pq1" || !IsVerified(report) {
		t.Fatalf("%+v", report.Records)
	}
	t.Logf("live: %s (%s) - %s", report.Records[0].Status, report.Records[0].Algorithm, report.Records[0].Reason)
	for _, r := range ResolverNames {
		if a, err := LookupKey(record.Domain, record.Selector, r); err != nil || a.State != "secure" {
			t.Errorf("%s: %+v %v", r, a, err)
		}
	}
	want, _ := HTTPSKeyFile(record.PublicKey)
	if body, err := FetchHTTPSKey(record.Domain, record.Selector); err != nil || strings.TrimRight(string(body), "\r\n") != strings.TrimRight(want, "\n") {
		t.Fatalf("%q %v", body, err)
	}
}
