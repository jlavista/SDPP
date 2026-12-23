package sdpp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Resolvers maps the supported DNS-over-HTTPS resolver names to their endpoints.
var Resolvers = map[string]string{
	"cloudflare": "https://cloudflare-dns.com/dns-query",
	"google":     "https://dns.google/dns-query",
	"quad9":      "https://dns.quad9.net/dns-query",
	"dnssb":      "https://doh.dns.sb/dns-query",
}

// ResolverNames lists the keys of Resolvers in documented order.
var ResolverNames = []string{"cloudflare", "google", "quad9", "dnssb"}

// ErrResolverUnavailable permits a reserve operator only for a missing transport response.
var ErrResolverUnavailable = errors.New("resolver unavailable")

const edeSynthesized = 29

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func responseBytes(res *http.Response, mediaType string, limit int, deadline time.Time) ([]byte, error) {
	ct := res.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	enc := "identity"
	if v, ok := res.Header["Content-Encoding"]; ok && len(v) > 0 {
		enc = strings.ToLower(strings.TrimSpace(strings.Join(v, ",")))
	}
	if res.StatusCode != 200 || strings.ToLower(strings.TrimSpace(ct)) != mediaType || enc != "identity" {
		return nil, discoveryErr(fmt.Sprintf("Unexpected response (HTTP %d; expected %s)", res.StatusCode, mediaType))
	}
	var body bytes.Buffer
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		if n > 0 {
			if body.Len()+n > limit || time.Now().After(deadline) {
				return nil, discoveryErr("Response exceeds size or time limit")
			}
			body.Write(buf[:n])
		}
		if err == io.EOF {
			return body.Bytes(), nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func canon(name string) string { return dns.CanonicalName(name) }

func nameParent(name string) string {
	name = canon(name)
	if name == "." {
		return "."
	}
	off, end := dns.NextLabel(name, 0)
	if end || off >= len(name) {
		return "."
	}
	return name[off:]
}

func isSubdomain(name, zone string) bool {
	name, zone = canon(name), canon(zone)
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

func readResponse(query *dns.Msg, wire []byte) (*dns.Msg, error) {
	res := new(dns.Msg)
	if err := res.Unpack(wire); err != nil {
		return nil, fmt.Errorf("DoH lookup failed: %v", err)
	}
	sameQ := len(res.Question) == len(query.Question)
	for i := 0; sameQ && i < len(res.Question); i++ {
		a, b := res.Question[i], query.Question[i]
		sameQ = canon(a.Name) == canon(b.Name) && a.Qtype == b.Qtype && a.Qclass == b.Qclass
	}
	if !res.Response || res.Id != query.Id || res.Opcode != query.Opcode || !sameQ || !res.RecursionAvailable ||
		res.Truncated || res.CheckingDisabled || res.Rcode != dns.RcodeSuccess {
		text, ok := dns.RcodeToString[res.Rcode]
		if !ok {
			text = fmt.Sprint(res.Rcode)
		}
		return nil, discoveryErr("Unusable DNS response (" + text + ")")
	}
	if opt := res.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_EDE); ok && e.InfoCode != edeSynthesized {
				return nil, discoveryErr("Resolver reported an extended DNS error")
			}
		}
	}
	return res, nil
}

// unescapeTXT reverses miekg/dns presentation escaping of one TXT character-string.
func unescapeTXT(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
				out = append(out, byte(int(s[i+1]-'0')*100+int(s[i+2]-'0')*10+int(s[i+3]-'0')))
				i += 3
				continue
			}
			out = append(out, s[i+1])
			i++
			continue
		}
		out = append(out, c)
	}
	return out
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func readTXT(name string, res *dns.Msg) (Answer, error) {
	seen := map[string]bool{}
	name = canon(name)
	for k := 0; k < 9; k++ {
		if seen[name] {
			return Answer{}, discoveryErr("DNS alias loop")
		}
		seen[name] = true
		var aliases []string
		txt := []string{}
		for _, rr := range res.Answer {
			h := rr.Header()
			if canon(h.Name) != name || h.Class != dns.ClassINET {
				continue
			}
			switch v := rr.(type) {
			case *dns.CNAME:
				aliases = append(aliases, v.Target)
			case *dns.TXT:
				var joined []byte
				for _, s := range v.Txt {
					joined = append(joined, unescapeTXT(s)...)
				}
				txt = append(txt, latin1(joined))
			}
		}
		if len(aliases) == 0 {
			state := "indeterminate"
			if res.AuthenticatedData {
				state = "secure"
			}
			return Answer{txt, state}, nil
		}
		if !res.AuthenticatedData {
			return Answer{}, discoveryErr("Cannot establish DNSSEC status of the alias chain")
		}
		if len(aliases) != 1 || len(txt) > 0 {
			return Answer{}, discoveryErr("Ambiguous DNS alias")
		}
		name = canon(aliases[0])
	}
	return Answer{}, discoveryErr("DNS alias limit reached")
}

func soaName(section []dns.RR) string {
	names := map[string]bool{}
	var first string
	for _, rr := range section {
		h := rr.Header()
		if h.Rrtype == dns.TypeSOA && h.Class == dns.ClassINET {
			n := canon(h.Name)
			if !names[n] {
				names[n] = true
				first = n
			}
		}
	}
	if len(names) == 1 {
		return first
	}
	return ""
}

var b32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

func authenticatedOptOut(res *dns.Msg, zone, parent string, keyRes *dns.Msg) bool {
	if !keyRes.AuthenticatedData || nameParent(zone) != parent {
		return false
	}
	var keys []*dns.DNSKEY
	for _, rr := range keyRes.Answer {
		if k, ok := rr.(*dns.DNSKEY); ok && canon(k.Hdr.Name) == parent && k.Hdr.Class == dns.ClassINET {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return false
	}
	sets := map[string][]*dns.NSEC3{}
	var order []string
	for _, rr := range res.Ns {
		if n, ok := rr.(*dns.NSEC3); ok && n.Hdr.Class == dns.ClassINET {
			key := canon(n.Hdr.Name)
			dup := false
			for _, o := range sets[key] {
				dup = dup || dns.IsDuplicate(o, n)
			}
			if !dup {
				if _, ok := sets[key]; !ok {
					order = append(order, key)
				}
				sets[key] = append(sets[key], n)
			}
		}
	}
	for _, owner := range order {
		set := sets[owner]
		if nameParent(owner) != parent || len(set) != 1 {
			continue
		}
		start := strings.ToUpper(dns.SplitDomainName(owner)[0])
		if len(start) != 32 || strings.Trim(start, "0123456789ABCDEFGHIJKLMNOPQRSTUV") != "" {
			continue
		}
		r := set[0]
		next, err := b32hex.DecodeString(strings.ToUpper(r.NextDomain))
		if r.Flags != 1 || r.Hash != 1 || r.Iterations > 50 || err != nil || len(next) != 20 {
			continue
		}
		target := strings.ToUpper(dns.HashName(zone, r.Hash, r.Iterations, r.Salt))
		end := b32hex.EncodeToString(next)
		var covered bool
		if start < end {
			covered = start < target && target < end
		} else {
			covered = target > start || target < end
		}
		if !covered {
			continue
		}
		for _, rr := range res.Ns {
			sig, ok := rr.(*dns.RRSIG)
			if !ok || canon(sig.Hdr.Name) != owner || sig.Hdr.Class != r.Hdr.Class || sig.TypeCovered != dns.TypeNSEC3 {
				continue
			}
			if canon(sig.SignerName) != parent || int(sig.Labels) != dns.CountLabel(owner) {
				continue
			}
			for _, k := range keys {
				if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag {
					continue
				}
				if sig.Verify(k, []dns.RR{r}) == nil && sig.ValidityPeriod(time.Now()) {
					return true
				}
			}
		}
	}
	return false
}

type dnsQuery func(name string, qtype uint16) (*dns.Msg, error)

func unsignedDelegation(name string, query dnsQuery) (bool, error) {
	enclosing, err := query(name, dns.TypeSOA)
	if err != nil {
		return false, err
	}
	if enclosing.AuthenticatedData {
		return false, nil
	}
	for _, rr := range enclosing.Answer {
		if t := rr.Header().Rrtype; t != dns.TypeSOA && t != dns.TypeRRSIG {
			return false, nil
		}
	}
	zone := soaName(enclosing.Answer)
	if zone == "" {
		zone = soaName(enclosing.Ns)
	}
	if zone == "" || !isSubdomain(name, zone) {
		return false, nil
	}
	for k := 0; k < 8; k++ {
		if zone == "." {
			break
		}
		denial, err := query(zone, dns.TypeDS)
		if err != nil {
			return false, err
		}
		parent := soaName(denial.Ns)
		if len(denial.Answer) > 0 || parent == "" || parent == zone || !isSubdomain(zone, parent) {
			break
		}
		hasNSEC3 := false
		for _, rr := range denial.Ns {
			hasNSEC3 = hasNSEC3 || rr.Header().Rrtype == dns.TypeNSEC3
		}
		if denial.AuthenticatedData || hasNSEC3 {
			cut, err := query(zone, dns.TypeSOA)
			if err != nil {
				return false, err
			}
			if cut.AuthenticatedData || soaName(cut.Answer) != zone {
				return false, nil
			}
			if denial.AuthenticatedData {
				return true, nil
			}
			keyRes, err := query(parent, dns.TypeDNSKEY)
			if err != nil {
				return false, err
			}
			return authenticatedOptOut(denial, zone, parent, keyRes), nil
		}
		zone = parent
	}
	return false, nil
}

var dohClient = &http.Client{
	CheckRedirect: noRedirect,
	Transport: func() http.RoundTripper {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ForceAttemptHTTP2 = true
		t.DisableCompression = true
		return t
	}(),
}

func dohLookup(name, resolver string) (Answer, error) {
	return lookupMode(name, resolver, false)
}

func lookupMode(name, resolver string, local bool) (Answer, error) {
	return lookupTXT(name, resolver, local, nil)
}

func lookupTXT(name, resolver string, local bool, capture *DNSSECEvidence) (Answer, error) {
	endpoint, ok := Resolvers[resolver]
	if !ok {
		return Answer{}, fmt.Errorf("Unknown resolver '%s'; expected one of cloudflare, google, quad9", resolver)
	}
	deadline := time.Now().Add(10 * time.Second)
	query := func(qname string, qtype uint16) (*dns.Msg, error) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("%w: %w", ErrResolverUnavailable, discoveryErr("DNS lookup deadline exceeded"))
		}
		if remaining > 5*time.Second {
			remaining = 5 * time.Second
		}
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(qname), qtype)
		q.Id = 0
		q.RecursionDesired = true
		q.AuthenticatedData = true
		q.SetEdns0(1232, true)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, Address: net.IPv4zero}}
		wire, err := q.Pack()
		if err != nil {
			return nil, fmt.Errorf("DoH lookup failed: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), remaining)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?dns="+base64.RawURLEncoding.EncodeToString(wire), nil)
		if err != nil {
			return nil, fmt.Errorf("DoH lookup failed: %v", err)
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Accept-Encoding", "identity")
		res, err := dohClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrResolverUnavailable, discoveryErr("DoH lookup failed: "+err.Error()))
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%w: %w", ErrResolverUnavailable, discoveryErr(fmt.Sprintf("DoH HTTP %d", res.StatusCode)))
		}
		body, err := responseBytes(res, "application/dns-message", 65535, deadline)
		if err != nil {
			if errors.Is(err, ErrDiscovery) {
				return nil, err
			}
			return nil, discoveryErr("DoH lookup failed: " + err.Error())
		}
		msg, err := readResponse(q, body)
		if err != nil && !errors.Is(err, ErrDiscovery) {
			return nil, discoveryErr(err.Error())
		}
		return msg, err
	}
	qname := dns.Fqdn(name)
	res, err := query(qname, dns.TypeTXT)
	if err != nil {
		return Answer{}, err
	}
	if local {
		return validateLive(qname, res, query, rootDS, time.Now(), capture)
	}
	answer, err := readTXT(qname, res)
	if err != nil {
		return Answer{}, err
	}
	if answer.State != "secure" {
		hasKey := false
		for _, v := range answer.TXT {
			hasKey = hasKey || keyCandidate(v)
		}
		if hasKey {
			ok, err := unsignedDelegation(qname, query)
			if err != nil {
				return Answer{}, err
			}
			if ok {
				return Answer{answer.TXT, "insecure"}, nil
			}
		}
	}
	return answer, nil
}

type ProviderLookup func(name, provider string) (Answer, error)

func agreement(name, primary string, ask ProviderLookup) (Answer, []string, error) {
	pool := []string{primary}
	for _, id := range []string{"google", "cloudflare", "quad9", "dnssb"} {
		if !slices.Contains(pool, id) {
			pool = append(pool, id)
		}
	}
	var answers [4]Answer
	var problems [4]error
	query := func(i int) { answers[i], problems[i] = ask(name, pool[i]) }
	unavailable := func(i int) bool {
		return errors.Is(problems[i], ErrResolverUnavailable) || errors.Is(problems[i], context.DeadlineExceeded)
	}
	query(0)
	if !unavailable(0) && (problems[0] != nil || answers[0].State != answerInsecure) {
		return answers[0], pool[:1], problems[0]
	}
	var wg sync.WaitGroup
	wg.Go(func() { query(1) })
	wg.Go(func() { query(2) })
	wg.Wait()
	n, missing := 3, 0
	for i := range n {
		if unavailable(i) {
			missing++
		}
	}
	if missing == 1 {
		query(3)
		n++
	}
	var providers []string
	var problem error
	var line string
	var revoked *Answer
	for i := range n {
		if unavailable(i) {
			continue
		}
		providers = append(providers, pool[i])
		if problems[i] != nil {
			problem = problems[i]
			continue
		}
		a := answers[i]
		if a.State != answerInsecure && a.State != answerSecure {
			problem = discoveryErr("DNSSEC status indeterminate")
			continue
		}
		key, err := keyRecordFromTXT(a.TXT)
		if err != nil {
			problem = err
			continue
		}
		if key.ph == nil {
			revoked = &a
			continue
		}
		if a.State != answerInsecure || (line != "" && key.line != line) {
			problem = discoveryErr("Resolvers disagree on the key record or DNSSEC status")
		}
		line = key.line
	}
	if revoked != nil {
		return *revoked, providers, nil
	}
	if problem != nil {
		return Answer{}, providers, problem
	}
	if len(providers) < 3 {
		return Answer{}, providers, discoveryErr("Fewer than three resolver answers")
	}
	return Answer{[]string{line}, answerInsecure}, providers, nil
}

// LookupAgreement returns the DNS answer and operators used by a publisher status check.
// A nil lookup uses the built-in providers.
func LookupAgreement(domain, selector, resolver string, lookup func(string, string, string) (Answer, error)) (Answer, []string, error) {
	name, err := owner(domain, selector)
	if err != nil {
		return Answer{}, nil, err
	}
	primary, err := checkResolver(resolver)
	if err != nil {
		return Answer{}, nil, err
	}
	if lookup == nil {
		return agreement(name, primary, dohLookup)
	}
	return agreement(name, primary, func(_ string, id string) (Answer, error) {
		return lookup(domain, selector, id)
	})
}

// --- publisher HTTPS key ---

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

var (
	v4Private = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32")
	v4PrivateExc = mustPrefixes("192.0.0.9/32", "192.0.0.10/32")
	v4Shared     = netip.MustParsePrefix("100.64.0.0/10")
	v4Multicast  = netip.MustParsePrefix("224.0.0.0/4")
	v4Reserved   = netip.MustParsePrefix("240.0.0.0/4")
	v6Private    = mustPrefixes("::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
		"2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10")
	v6PrivateExc = mustPrefixes("2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28")
	v6Multicast  = netip.MustParsePrefix("ff00::/8")
	v6Reserved   = mustPrefixes("::/8", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "4000::/3", "6000::/3",
		"8000::/3", "a000::/3", "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9")
)

func inAny(ip netip.Addr, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// publicAddress mirrors Python's ip.is_global and not is_multicast and not is_reserved.
func publicAddress(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		private := inAny(ip, v4Private) && !inAny(ip, v4PrivateExc)
		global := !v4Shared.Contains(ip) && !private
		return global && !v4Multicast.Contains(ip) && !v4Reserved.Contains(ip)
	}
	private := inAny(ip, v6Private) && !inAny(ip, v6PrivateExc)
	return !private && !v6Multicast.Contains(ip) && !inAny(ip, v6Reserved)
}

// alternateHost returns the one host a publisher HTTPS redirect may target: www.<domain>, or <domain>
// without its leading "www." label when the remainder still has at least two labels ("" when none).
func alternateHost(domain string) string {
	if rest, ok := strings.CutPrefix(domain, "www."); ok {
		if strings.Contains(rest, ".") {
			return rest
		}
		return ""
	}
	return "www." + domain
}

// RedirectAllowed reports whether a publisher HTTPS key redirect may be followed: status 301, 302, 307
// or 308 to https://<alternate>/.well-known/sdpp/<selector>.txt on the default port (absent or :443),
// without userinfo, query or fragment, where the alternate is www.<domain>, or <domain> without its
// leading "www." label when the remainder still has at least two labels. A relative Location is
// resolved against the request URL first.
func RedirectAllowed(domain, selector string, status int, location string) bool {
	if _, err := owner(domain, selector); err != nil {
		return false
	}
	return redirectOK(domain, "/.well-known/sdpp/"+selector+".txt", status, location)
}

// redirectOK is RedirectAllowed for any absolute path on a validated domain: the same path on the
// alternate host.
func redirectOK(domain, path string, status int, location string) bool {
	if !redirectStatus(status) {
		return false
	}
	alt := alternateHost(domain)
	if alt == "" || strings.ContainsAny(location, "?#\\") {
		return false
	}
	for i := 0; i < len(location); i++ {
		if location[i] < '!' || location[i] > '~' {
			return false
		}
	}
	base, err := url.Parse("https://" + domain + path)
	if err != nil {
		return false
	}
	ref, err := url.Parse(location)
	if err != nil {
		return false
	}
	u := base.ResolveReference(ref)
	host := strings.ToLower(u.Host)
	return u.Scheme == "https" && u.User == nil && (host == alt || host == alt+":443") &&
		u.EscapedPath() == path && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func publicHost(host string) error {
	for _, s := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if strings.HasSuffix(host, s) {
			return discoveryErr("Publisher key requires a public DNS hostname")
		}
	}
	if host == "home.arpa" {
		return discoveryErr("Publisher key requires a public DNS hostname")
	}
	return nil
}

// publisherGet performs one GET of https://<host><path> from a public address of host, without
// following redirects. For a 301, 302, 307 or 308 response it returns the status and Location;
// otherwise it requires HTTP 200 text/plain of at most MaxHTTPSKeyFile octets and returns the body.
func publisherGet(host, path string, deadline time.Time) (int, string, []byte, error) {
	return publisherRequest(host, path, deadline, MaxHTTPSKeyFile, 3*time.Second, "Publisher HTTPS key unavailable or invalid")
}

// historyGet is publisherGet for the key history: at most MaxHistorySize octets, and each attempt may
// last until the deadline once connected.
func historyGet(host, path string, deadline time.Time) (int, string, []byte, error) {
	return publisherRequest(host, path, deadline, MaxHistorySize, 0, "Key history unavailable")
}

// publisherRequest is the GET of publisherGet with a body limit of limit octets. A positive attempt
// caps each connection attempt in total; 0 lets an attempt last until the deadline, with 3-second
// connect, TLS handshake and response header timeouts. what begins the text of wrapped errors.
func publisherRequest(host, path string, deadline time.Time, limit int, attempt time.Duration, what string) (int, string, []byte, error) {
	if err := publicHost(host); err != nil {
		return 0, "", nil, err
	}
	wrap := func(err error) error {
		return discoveryErr(what + ": " + err.Error())
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return 0, "", nil, wrap(err)
	}
	if len(addrs) == 0 {
		return 0, "", nil, discoveryErr("Publisher HTTPS destination is not public")
	}
	for _, a := range addrs {
		if !publicAddress(a) {
			return 0, "", nil, discoveryErr("Publisher HTTPS destination is not public")
		}
	}
	var unique []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		if !seen[a] {
			seen[a] = true
			unique = append(unique, a)
		}
	}
	for i, ip := range unique {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, "", nil, discoveryErr("Publisher HTTPS deadline exceeded")
		}
		timeout, stage := remaining, time.Duration(0)
		if attempt > 0 && timeout > attempt {
			timeout = attempt
		}
		if attempt == 0 {
			stage = min(remaining, 3*time.Second)
		}
		dialFailed := false
		target := netip.AddrPortFrom(ip, 443).String()
		transport := &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				c, err := (&net.Dialer{Timeout: stage}).DialContext(ctx, network, target)
				if err != nil {
					dialFailed = true
				}
				return c, err
			},
			TLSClientConfig:       &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   stage,
			ResponseHeaderTimeout: stage,
			DisableCompression:    true,
			DisableKeepAlives:     true,
		}
		client := &http.Client{Transport: transport, CheckRedirect: noRedirect, Timeout: timeout}
		req, err := http.NewRequest("GET", "https://"+host+path, nil)
		if err != nil {
			return 0, "", nil, wrap(err)
		}
		req.Header.Set("Accept", "text/plain")
		req.Header.Set("Accept-Encoding", "identity")
		res, err := client.Do(req)
		if err != nil {
			if dialFailed && i < len(unique)-1 {
				continue
			}
			return 0, "", nil, wrap(err)
		}
		if redirectStatus(res.StatusCode) {
			res.Body.Close()
			return res.StatusCode, res.Header.Get("Location"), nil, nil
		}
		body, err := responseBytes(res, "text/plain", limit, deadline)
		res.Body.Close()
		if err != nil {
			if errors.Is(err, ErrDiscovery) {
				return 0, "", nil, err
			}
			return 0, "", nil, wrap(err)
		}
		return res.StatusCode, "", body, nil
	}
	return 0, "", nil, discoveryErr("Publisher HTTPS could not connect")
}

func redirectStatus(status int) bool {
	switch status {
	case 301, 302, 307, 308:
		return true
	}
	return false
}

// getPublisher is the single-request primitive used by fetchHTTPSKey, and getHistory the one used by
// FetchHistory; tests replace them to exercise the redirect rules offline.
var (
	getPublisher = publisherGet
	getHistory   = historyGet
)

// fetchHTTPSKey GETs https://<domain>/.well-known/sdpp/<selector>.txt, follows at most one redirect
// allowed by RedirectAllowed, and returns the body.
func fetchHTTPSKey(domain, selector string) ([]byte, error) {
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	return fetchPublisher(getPublisher, domain, "/.well-known/sdpp/"+selector+".txt", time.Now().Add(8*time.Second))
}

// FetchHistory GETs the key history https://<domain>/.well-known/sdpp/history/entries.txt (HistoryURL)
// under the rules of FetchHTTPSKey: HTTPS from a public address only, no credentials, query or
// referrer, HTTP 200 and text/plain, at most one redirect, to the same path on the alternate host
// RedirectAllowed accepts, and at most MaxHistorySize octets within 60 seconds. It returns the body; a
// failure matches ErrDiscovery. It contacts the publisher even when DNSSEC alone verifies a record, so
// file verifiers call it only after the user opts in.
func FetchHistory(domain string) ([]byte, error) {
	if _, err := owner(domain, "a"); err != nil {
		return nil, err
	}
	return fetchPublisher(getHistory, domain, historyEntriesPath, time.Now().Add(60*time.Second))
}

// fetchPublisher GETs https://<domain><path> with get, follows at most one redirect to the same path on
// the alternate host, and returns the body.
func fetchPublisher(get func(host, path string, deadline time.Time) (int, string, []byte, error), domain, path string, deadline time.Time) ([]byte, error) {
	status, location, body, err := get(domain, path, deadline)
	if err != nil {
		return nil, err
	}
	if !redirectStatus(status) {
		return body, nil
	}
	if !redirectOK(domain, path, status, location) {
		return nil, discoveryErr(fmt.Sprintf("Publisher HTTPS redirect (HTTP %d) is not allowed", status))
	}
	status, _, body, err = get(alternateHost(domain), path, deadline)
	if err != nil {
		return nil, err
	}
	if redirectStatus(status) {
		return nil, discoveryErr("Publisher HTTPS redirected more than once")
	}
	return body, nil
}
