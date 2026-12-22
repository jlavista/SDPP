package net.sdpp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.ClientSubnetOption;
import org.xbill.DNS.EDNSOption;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSEC3Record;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Opcode;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.RRset;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

/** DNS-over-HTTPS discovery and publisher HTTPS key fetch (port of sdpp/doh.py). */
final class Doh {
    static final Map<String, String> RESOLVERS;

    static {
        Map<String, String> r = new LinkedHashMap<>();
        r.put("cloudflare", "https://cloudflare-dns.com/dns-query");
        r.put("google", "https://dns.google/dns-query");
        r.put("quad9", "https://dns.quad9.net/dns-query");
        r.put("dnssb", "https://doh.dns.sb/dns-query");
        RESOLVERS = java.util.Collections.unmodifiableMap(r);
    }

    private static final int EDE_SYNTHESIZED = 29;
    private static final String USER_AGENT = "sdpp-java/" + Sdpp.VERSION;

    private Doh() {
    }

    /** A dnspython-style RRset: records grouped by (name, class, type, covers). */
    static final class RSet {
        final Name name;
        final int dclass;
        final int type;
        final int covers;
        final List<Record> rdatas = new ArrayList<>();

        RSet(Name name, int dclass, int type, int covers) {
            this.name = name;
            this.dclass = dclass;
            this.type = type;
            this.covers = covers;
        }
    }

    static List<RSet> section(Message m, int section) {
        List<RSet> sets = new ArrayList<>();
        for (Record r : m.getSection(section)) {
            int covers = r instanceof RRSIGRecord sig ? sig.getTypeCovered() : 0;
            RSet found = null;
            for (RSet s : sets) {
                if (s.name.equals(r.getName()) && s.dclass == r.getDClass() && s.type == r.getType() && s.covers == covers) {
                    found = s;
                    break;
                }
            }
            if (found == null) {
                found = new RSet(r.getName(), r.getDClass(), r.getType(), covers);
                sets.add(found);
            }
            found.rdatas.add(r);
        }
        return sets;
    }

    static Message buildQuery(Name qname, int qtype) throws IOException {
        Message q = Message.newQuery(Record.newRecord(qname, qtype, DClass.IN));
        q.getHeader().setID(0);
        q.getHeader().setFlag(Flags.AD);
        q.addRecord(new OPTRecord(1232, 0, 0, ExtendedFlags.DO,
                List.of(new ClientSubnetOption(0, InetAddress.getByAddress(new byte[4])))), Section.ADDITIONAL);
        return q;
    }

    /** Sends DoH queries for one lookup. */
    private static final class Client {
        final HttpClient http;
        final String url;
        final long deadline;

        Client(String url, long deadline) {
            this.url = url;
            this.deadline = deadline;
            this.http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2)
                    .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(5)).build();
        }

        Message query(Name qname, int qtype) throws IOException {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                throw new Unavailable("DNS lookup deadline exceeded");
            }
            Message q = buildQuery(qname, qtype);
            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(q.toWire());
            HttpRequest req = HttpRequest.newBuilder(URI.create(url + "?dns=" + encoded))
                    .timeout(Duration.ofNanos(Math.min(remaining, Duration.ofSeconds(5).toNanos())))
                    .header("Accept", "application/dns-message").header("Accept-Encoding", "identity")
                    .header("User-Agent", USER_AGENT).GET().build();
            HttpResponse<InputStream> res;
            try {
                res = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
            } catch (IOException e) {
                throw new Unavailable("DoH transport unavailable: " + e.getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
            String type = res.headers().firstValue("content-type").orElse("");
            String encoding = res.headers().firstValue("content-encoding").orElse("identity");
            byte[] body;
            try (InputStream in = res.body()) {
                if (res.statusCode() != 200) throw new Unavailable("DoH HTTP " + res.statusCode());
                checkResponse(res.statusCode(), type, encoding, "application/dns-message");
                body = readLimited(in, 65535, deadline);
            }
            return readResponse(q, body);
        }
    }

    static void checkResponse(int status, String contentType, String encoding, String mediaType) {
        String media = contentType.split(";", -1)[0].strip().toLowerCase(Locale.ROOT);
        if (status != 200 || !media.equals(mediaType) || !encoding.equals("identity")) {
            throw new SdppDiscoveryException("Unexpected response (HTTP " + status + "; expected " + mediaType + ")");
        }
    }

    static byte[] readLimited(InputStream in, int limit, long deadline) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            if (out.size() + n > limit || System.nanoTime() > deadline) {
                throw new SdppDiscoveryException("Response exceeds size or time limit");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    static Message readResponse(Message query, byte[] wire) throws IOException {
        Message response = new Message(wire);
        boolean usable = response.getHeader().getFlag(Flags.QR) && response.getHeader().getID() == query.getHeader().getID()
                && response.getHeader().getOpcode() == Opcode.QUERY && sameQuestion(query, response)
                && response.getHeader().getFlag(Flags.RA) && !response.getHeader().getFlag(Flags.TC)
                && !response.getHeader().getFlag(Flags.CD) && response.getRcode() == Rcode.NOERROR;
        if (!usable) {
            throw new SdppDiscoveryException("Unusable DNS response (" + Rcode.string(response.getRcode()) + ")");
        }
        OPTRecord opt = response.getOPT();
        if (opt != null) {
            for (EDNSOption option : opt.getOptions()) {
                if (option.getCode() == EDNSOption.Code.EDNS_EXTENDED_ERROR) {
                    int code = option instanceof ExtendedErrorCodeOption e ? e.getErrorCode() : -1;
                    if (code != EDE_SYNTHESIZED) {
                        throw new SdppDiscoveryException("Resolver reported an extended DNS error");
                    }
                }
            }
        }
        return response;
    }

    private static boolean sameQuestion(Message q, Message r) {
        List<Record> a = q.getSection(Section.QUESTION);
        List<Record> b = r.getSection(Section.QUESTION);
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            Record x = a.get(i);
            Record y = b.get(i);
            if (!x.getName().equals(y.getName()) || x.getType() != y.getType() || x.getDClass() != y.getDClass()) {
                return false;
            }
        }
        return true;
    }

    static Answer readTxt(Name name, Message response) {
        List<Name> seen = new ArrayList<>();
        boolean ad = response.getHeader().getFlag(Flags.AD);
        List<RSet> answer = section(response, Section.ANSWER);
        for (int i = 0; i < 9; i++) {
            if (seen.contains(name)) {
                throw new SdppDiscoveryException("DNS alias loop");
            }
            seen.add(name);
            List<Name> aliases = new ArrayList<>();
            List<String> txt = new ArrayList<>();
            for (RSet rr : answer) {
                if (!rr.name.equals(name) || rr.dclass != DClass.IN) {
                    continue;
                }
                if (rr.type == Type.CNAME) {
                    for (Record r : rr.rdatas) {
                        aliases.add(((CNAMERecord) r).getTarget());
                    }
                }
                if (rr.type == Type.TXT) {
                    for (Record r : rr.rdatas) {
                        ByteArrayOutputStream joined = new ByteArrayOutputStream();
                        for (byte[] s : ((TXTRecord) r).getStringsAsByteArrays()) {
                            joined.writeBytes(s);
                        }
                        txt.add(new String(joined.toByteArray(), StandardCharsets.ISO_8859_1));
                    }
                }
            }
            if (aliases.isEmpty()) {
                return new Answer(txt, ad ? "secure" : "indeterminate");
            }
            if (!ad) {
                throw new SdppDiscoveryException("Cannot establish DNSSEC status of the alias chain");
            }
            if (aliases.size() != 1 || !txt.isEmpty()) {
                throw new SdppDiscoveryException("Ambiguous DNS alias");
            }
            name = aliases.get(0);
        }
        throw new SdppDiscoveryException("DNS alias limit reached");
    }

    static Name soa(List<RSet> section) {
        List<Name> rows = new ArrayList<>();
        for (RSet rr : section) {
            if (rr.type == Type.SOA && rr.dclass == DClass.IN) {
                rows.add(rr.name);
            }
        }
        return rows.size() == 1 ? rows.get(0) : null;
    }

    private static Name parentOf(Name name) {
        return new Name(name, 1);
    }

    private static final String B32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    static String base32hex(byte[] data) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                out.append(B32HEX.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            out.append(B32HEX.charAt((buffer << (5 - bits)) & 31));
        }
        while (out.length() % 8 != 0) {
            out.append('=');
        }
        return out.toString();
    }

    static String nsec3Hash(Name domain, byte[] salt, int iterations) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] s = salt == null ? new byte[0] : salt;
            sha1.update(domain.toWireCanonical());
            sha1.update(s);
            byte[] digest = sha1.digest();
            for (int i = 0; i < iterations; i++) {
                sha1.update(digest);
                sha1.update(s);
                digest = sha1.digest();
            }
            return base32hex(digest);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean authenticatedOptOut(Message response, Name zone, Name parent, Message keyResponse) {
        if (!keyResponse.getHeader().getFlag(Flags.AD) || !parentOf(zone).equals(parent)) {
            return false;
        }
        List<RSet> keys = new ArrayList<>();
        for (RSet rr : section(keyResponse, Section.ANSWER)) {
            if (rr.name.equals(parent) && rr.dclass == DClass.IN && rr.type == Type.DNSKEY) {
                keys.add(rr);
            }
        }
        if (keys.size() != 1) {
            return false;
        }
        List<RSet> authority = section(response, Section.AUTHORITY);
        for (RSet rr : authority) {
            if (rr.type != Type.NSEC3 || rr.dclass != DClass.IN || rr.name.labels() < 2
                    || !parentOf(rr.name).equals(parent) || rr.rdatas.size() != 1) {
                continue;
            }
            String start = rr.name.getLabelString(0).toUpperCase(Locale.ROOT);
            if (start.length() != 32 || !start.chars().allMatch(c -> B32HEX.indexOf(c) >= 0)) {
                continue;
            }
            NSEC3Record r = (NSEC3Record) rr.rdatas.get(0);
            if (r.getFlags() != 1 || r.getHashAlgorithm() != 1 || r.getIterations() > 50 || r.getNext().length != 20) {
                continue;
            }
            String target = nsec3Hash(zone, r.getSalt(), r.getIterations());
            String end = base32hex(r.getNext());
            boolean covered = start.compareTo(end) < 0
                    ? start.compareTo(target) < 0 && target.compareTo(end) < 0
                    : target.compareTo(start) > 0 || target.compareTo(end) < 0;
            if (!covered) {
                continue;
            }
            for (RSet sigset : authority) {
                if (!sigset.name.equals(rr.name) || sigset.dclass != rr.dclass || sigset.covers != rr.type
                        || sigset.type != Type.RRSIG) {
                    continue;
                }
                for (Record rec : sigset.rdatas) {
                    RRSIGRecord sig = (RRSIGRecord) rec;
                    if (!sig.getSigner().equals(parent) || sig.getLabels() != rr.name.labels() - 1) {
                        continue;
                    }
                    RRset set = new RRset(rr.rdatas.get(0));
                    for (Record keyRec : keys.get(0).rdatas) {
                        DNSKEYRecord key = (DNSKEYRecord) keyRec;
                        if (key.getFootprint() != sig.getFootprint() || key.getAlgorithm() != sig.getAlgorithm()) {
                            continue;
                        }
                        try {
                            DNSSEC.verify(set, sig, key, Instant.now());
                            return true;
                        } catch (Exception e) {
                            // try the next key or signature
                        }
                    }
                }
            }
        }
        return false;
    }

    static boolean unsignedDelegation(Name name, Client client) throws IOException {
        Message enclosing = client.query(name, Type.SOA);
        if (enclosing.getHeader().getFlag(Flags.AD)) {
            return false;
        }
        for (RSet rr : section(enclosing, Section.ANSWER)) {
            if (rr.type != Type.SOA && rr.type != Type.RRSIG) {
                return false;
            }
        }
        Name zone = soa(section(enclosing, Section.ANSWER));
        if (zone == null) {
            zone = soa(section(enclosing, Section.AUTHORITY));
        }
        if (zone == null || !name.subdomain(zone)) {
            return false;
        }
        for (int i = 0; i < 8; i++) {
            if (zone.equals(Name.root)) {
                break;
            }
            Message denial = client.query(zone, Type.DS);
            List<RSet> denialAuthority = section(denial, Section.AUTHORITY);
            Name parent = soa(denialAuthority);
            if (!denial.getSection(Section.ANSWER).isEmpty() || parent == null || parent.equals(zone)
                    || !zone.subdomain(parent)) {
                break;
            }
            boolean nsec3 = denialAuthority.stream().anyMatch(rr -> rr.type == Type.NSEC3);
            if (denial.getHeader().getFlag(Flags.AD) || nsec3) {
                Message cut = client.query(zone, Type.SOA);
                if (cut.getHeader().getFlag(Flags.AD) || !Objects.equals(soa(section(cut, Section.ANSWER)), zone)) {
                    return false;
                }
                return denial.getHeader().getFlag(Flags.AD)
                        || authenticatedOptOut(denial, zone, parent, client.query(parent, Type.DNSKEY));
            }
            zone = parent;
        }
        return false;
    }

    private static final class Unavailable extends SdppDiscoveryException {
        private static final long serialVersionUID = 1L;
        Unavailable(String message) { super(message); }
    }

    record Agreement(Answer answer, java.util.List<String> resolvers) {}

    static Agreement agreement(String name, String primary, VerifyOptions options) {
        if (options.lookupTxt() != null) return new Agreement(options.lookupTxt().apply(name), java.util.List.of());
        var pool = java.util.stream.Stream.of(primary, "google", "cloudflare", "quad9", "dnssb").distinct().toList();
        Answer[] answers = new Answer[pool.size()];
        java.util.function.IntConsumer ask = i -> {
            try {
                answers[i] = options.lookupProvider() == null ? lookup(name, pool.get(i))
                        : options.lookupProvider().apply(name, pool.get(i));
            } catch (Unavailable e) {
                answers[i] = null;
            } catch (SdppDiscoveryException e) {
                answers[i] = new Answer(java.util.List.of(), "indeterminate");
            }
        };
        ask.accept(0);
        if (answers[0] != null && !answers[0].state().equals("insecure")) {
            return new Agreement(answers[0], java.util.List.of(primary));
        }
        java.util.stream.IntStream.range(1, 3).parallel().forEach(ask);
        if (java.util.stream.IntStream.range(0, 3).filter(i -> answers[i] == null).count() == 1) ask.accept(3);
        var ids = java.util.stream.IntStream.range(0, pool.size()).filter(i -> answers[i] != null).mapToObj(pool::get).toList();
        String line = null;
        boolean conflict = false;
        for (var answer : answers) {
            if (answer == null) continue;
            if (answer.state().equals("indeterminate")) { conflict = true; continue; }
            try {
                var key = Core.keyRecord(answer.txt());
                if (key.ph() == null) return new Agreement(answer, ids);
                if (!answer.state().equals("insecure") || (line != null && !line.equals(key.line()))) conflict = true;
                line = key.line();
            } catch (SdppDiscoveryException e) {
                conflict = true;
            }
        }
        if (conflict || ids.size() < 3) return new Agreement(null, ids);
        return new Agreement(new Answer(java.util.List.of(line), "insecure"), ids);
    }

    static Answer lookup(String name, String resolver) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        try {
            Client client = new Client(RESOLVERS.get(resolver), deadline);
            Name qname = Name.fromString(name, Name.root);
            Answer answer = readTxt(qname, client.query(qname, Type.TXT));
            boolean candidate = answer.txt().stream().anyMatch(v -> v.equals("v=SDPP1") || v.startsWith("v=SDPP1;"));
            if (!answer.state().equals("secure") && candidate && unsignedDelegation(qname, client)) {
                return new Answer(answer.txt(), "insecure");
            }
            return answer;
        } catch (IOException | RuntimeException e) {
            if (e instanceof SdppDiscoveryException d) {
                throw d;
            }
            throw new SdppDiscoveryException("DoH lookup failed: " + e.getMessage(), e);
        }
    }

    // ---- publisher HTTPS key ----

    static boolean isGlobal(InetAddress ip) {
        byte[] a = ip.getAddress();
        if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress() || ip.isSiteLocalAddress()
                || ip.isMulticastAddress()) {
            return false;
        }
        if (ip instanceof Inet4Address) {
            int b0 = a[0] & 0xff;
            int b1 = a[1] & 0xff;
            int b2 = a[2] & 0xff;
            int b3 = a[3] & 0xff;
            return !(b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224
                    || (b0 == 100 && (b1 & 0xc0) == 64)
                    || (b0 == 169 && b1 == 254)
                    || (b0 == 172 && (b1 & 0xf0) == 16)
                    || (b0 == 192 && b1 == 0 && b2 == 0 && b3 != 9 && b3 != 10)
                    || (b0 == 192 && b1 == 0 && b2 == 2)
                    || (b0 == 192 && b1 == 168)
                    || (b0 == 198 && (b1 & 0xfe) == 18)
                    || (b0 == 198 && b1 == 51 && b2 == 100)
                    || (b0 == 203 && b1 == 0 && b2 == 113));
        }
        if (ip instanceof Inet6Address) {
            int w0 = ((a[0] & 0xff) << 8) | (a[1] & 0xff);
            int w1 = ((a[2] & 0xff) << 8) | (a[3] & 0xff);
            int w2 = ((a[4] & 0xff) << 8) | (a[5] & 0xff);
            int w3 = ((a[6] & 0xff) << 8) | (a[7] & 0xff);
            int w4 = ((a[8] & 0xff) << 8) | (a[9] & 0xff);
            int w5 = ((a[10] & 0xff) << 8) | (a[11] & 0xff);
            int w6 = ((a[12] & 0xff) << 8) | (a[13] & 0xff);
            int w7 = ((a[14] & 0xff) << 8) | (a[15] & 0xff);
            // Require IPv6 global unicast (2000::/3); excludes ::/128, ::1, ::ffff:0:0/96,
            // 64:ff9b::/96, 100::/64, 4000::/3..e000::/3, fc00::/7, fe80::/10, fec0::/10, ff00::/8, etc.
            if ((w0 & 0xe000) != 0x2000) {
                return false;
            }
            // Exclude 2001:db8::/32 (documentation), 3fff::/20 (RFC 9637 documentation), and 2002::/16 (6to4).
            if ((w0 == 0x2001 && w1 == 0x0db8)
                    || (w0 == 0x3fff && (w1 & 0xf000) == 0x0000)
                    || w0 == 0x2002) {
                return false;
            }
            // Exclude 2001::/23 (Teredo, benchmarking, ORCHID, etc.) except IANA globally-reachable exceptions.
            if (w0 == 0x2001 && w1 < 0x0200) {
                boolean pcpOrTurn = w1 == 0x0001 && w2 == 0 && w3 == 0 && w4 == 0 && w5 == 0 && w6 == 0
                        && (w7 == 1 || w7 == 2);
                boolean amt = w1 == 0x0003;
                boolean as112 = w1 == 0x0004 && w2 == 0x0112;
                boolean orchidV2OrDrone = (w1 & 0xfff0) == 0x0020 || (w1 & 0xfff0) == 0x0030;
                return pcpOrTurn || amt || as112 || orchidV2OrDrone;
            }
            return true;
        }
        return false;
    }

    private static final class ConnectFailure extends IOException {
        ConnectFailure(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * The one host a publisher HTTPS redirect may target: {@code www.<domain>}, or {@code <domain>} without its
     * leading {@code www.} label when the rest still has at least two labels (null when there is none).
     */
    static String alternateHost(String domain) {
        if (domain.startsWith("www.")) {
            String rest = domain.substring(4);
            return rest.contains(".") ? rest : null;
        }
        return "www." + domain;
    }

    /** See {@link Sdpp#redirectAllowed(String, String, int, String)}. */
    static boolean redirectAllowed(String domain, String selector, int status, String location) {
        try {
            Core.owner(domain, selector);
        } catch (RuntimeException e) {
            return false;
        }
        return redirectOk(domain, "/.well-known/sdpp/" + selector + ".txt", status, location);
    }

    /**
     * {@link #redirectAllowed} for any absolute {@code path} on a validated {@code domain}: status 301, 302, 307 or
     * 308 to the same path on {@link #alternateHost}, on the default port, without userinfo, query or fragment.
     */
    static boolean redirectOk(String domain, String path, int status, String location) {
        if (status != 301 && status != 302 && status != 307 && status != 308) {
            return false;
        }
        String alt = alternateHost(domain);
        if (alt == null || location == null || location.isEmpty() || location.contains("?") || location.contains("#")
                || location.contains("\\")) {
            return false;
        }
        for (int i = 0; i < location.length(); i++) {
            char c = location.charAt(i);
            if (c < '!' || c > '~') {
                return false;
            }
        }
        try {
            URI u = new URI("https://" + domain + path).resolve(new URI(location)).normalize();
            String authority = asciiLower(u.getRawAuthority());
            return "https".equals(asciiLower(u.getScheme())) && (alt.equals(authority) || (alt + ":443").equals(authority))
                    && path.equals(u.getRawPath()) && u.getRawQuery() == null && u.getRawFragment() == null;
        } catch (URISyntaxException | RuntimeException e) {
            return false;
        }
    }

    private static String asciiLower(String s) {
        if (s == null) {
            return null;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c > 0x7f) {
                return null;
            }
            out.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
        }
        return out.toString();
    }

    /**
     * GETs {@code https://<domain>/.well-known/sdpp/<selector>.txt} (8-second budget, at most 256 octets) and returns
     * the body, following at most one redirect allowed by {@link #redirectAllowed}.
     */
    static byte[] fetchHttpsKey(String domain, String selector) {
        Core.owner(domain, selector);
        return publisherFetch(domain, "/.well-known/sdpp/" + selector + ".txt", Core.MAX_HTTPS_KEY_FILE, 8,
                "Publisher HTTPS key unavailable or invalid", Doh::publisherGet);
    }

    /** The path of a domain's key history, {@code entries.txt}. */
    static final String HISTORY_PATH = KeyHistory.DIRECTORY + "entries.txt";

    /**
     * GETs the key history {@code https://<domain>/.well-known/sdpp/history/entries.txt} under the rules of
     * {@link #fetchHttpsKey} (60-second budget, at most 16,777,216 octets) and returns the body.
     */
    static byte[] fetchHistory(String domain) {
        return fetchHistory(domain, Doh::publisherGet);
    }

    /** {@link #fetchHistory(String)} with {@code getter} in place of the network; a test seam. */
    static byte[] fetchHistory(String domain, Getter getter) {
        if (domain == null) {
            throw new SdppFormatException("Invalid domain or selector");
        }
        Core.owner(domain, "a");
        return publisherFetch(domain, HISTORY_PATH, KeyHistory.MAX_HISTORY, 60, "Key history unavailable", getter);
    }

    /**
     * One GET of a publisher path from a host, without following redirects; a test seam for {@link #publisherFetch}.
     */
    @FunctionalInterface
    interface Getter {
        Got get(String host, String path, int limit, long deadline) throws IOException;
    }

    /**
     * GETs {@code https://<domain><path>} under the publisher HTTPS rules with a {@code seconds} budget, following at
     * most one redirect: to the same path on {@link #alternateHost} ({@link #redirectOk}). A transport failure is a
     * discovery error whose message starts with {@code failure}.
     */
    static byte[] publisherFetch(String domain, String path, int limit, long seconds, String failure, Getter getter) {
        long deadline = System.nanoTime() + Duration.ofSeconds(seconds).toNanos();
        // SO_TIMEOUT limits individual reads, not the lifetime of a TLS handshake.
        // Interrupting a virtual thread closes its blocking java.net socket.
        var task = new FutureTask<byte[]>(() -> {
            Got got = getter.get(domain, path, limit, deadline);
            if (got.body() != null) {
                return got.body();
            }
            String alternate = alternateHost(domain);
            if (alternate == null || !redirectOk(domain, path, got.status(), got.location())) {
                throw new SdppDiscoveryException("Publisher HTTPS redirect (HTTP " + got.status() + ") is not allowed");
            }
            got = getter.get(alternate, path, limit, deadline);
            if (got.body() == null) {
                throw new SdppDiscoveryException("Publisher HTTPS redirected more than once");
            }
            return got.body();
        });
        Thread.startVirtualThread(task);
        try {
            return task.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            throw new SdppDiscoveryException(failure + ": publisher HTTPS deadline exceeded", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SdppDiscoveryException(failure + ": interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException ex) throw ex;
            if (cause instanceof Error error) throw error;
            throw new SdppDiscoveryException(failure + ": " + cause.getMessage(), cause);
        } finally {
            task.cancel(true);
        }
    }

    /** One publisher response: a redirect (status and Location, null body) or an accepted body. */
    record Got(int status, String location, byte[] body) {
    }

    /**
     * One GET of {@code https://<host><path>} from a public address of host, without following redirects: a 301, 302,
     * 307 or 308 response yields its status and Location; anything else must be HTTP 200 {@code text/plain} of at
     * most {@code limit} octets.
     */
    private static Got publisherGet(String host, String path, int limit, long deadline) throws IOException {
        if (host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")
                || host.endsWith(".home.arpa") || host.equals("home.arpa")) {
            throw new SdppDiscoveryException("Publisher key requires a public DNS hostname");
        }
        InetAddress[] resolved = InetAddress.getAllByName(host + ".");
        if (resolved.length == 0) {
            throw new SdppDiscoveryException("Publisher HTTPS destination is not public");
        }
        for (InetAddress ip : resolved) {
            if (!isGlobal(ip)) {
                throw new SdppDiscoveryException("Publisher HTTPS destination is not public");
            }
        }
        List<InetAddress> addresses = new ArrayList<>(new LinkedHashSet<>(List.of(resolved)));
        for (int i = 0; i < addresses.size(); i++) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                throw new SdppDiscoveryException("Publisher HTTPS deadline exceeded");
            }
            int timeoutMs = (int) Math.max(1, Math.min(remaining / 1_000_000L, 3000));
            try {
                return httpsGet(addresses.get(i), host, path, limit, timeoutMs, deadline);
            } catch (ConnectFailure e) {
                if (i == addresses.size() - 1) {
                    throw e;
                }
            }
        }
        throw new SdppDiscoveryException("Publisher HTTPS could not connect");
    }

    private static Got httpsGet(InetAddress ip, String host, String path, int limit, int timeoutMs, long deadline)
            throws IOException {
        Socket raw = new Socket();
        SSLSocket tls;
        try {
            raw.connect(new InetSocketAddress(ip, 443), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            SSLContext ctx = SSLContext.getDefault();
            tls = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, 443, true);
            SSLParameters params = tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(List.of(new SNIHostName(host)));
            params.setApplicationProtocols(new String[]{"http/1.1"});
            tls.setSSLParameters(params);
            tls.startHandshake();
        } catch (SSLException | java.net.ConnectException | java.net.SocketTimeoutException
                 | java.net.NoRouteToHostException e) {
            raw.close();
            throw new ConnectFailure(e.getMessage(), e);
        } catch (java.security.NoSuchAlgorithmException e) {
            raw.close();
            throw new IOException(e);
        } catch (IOException e) {
            raw.close();
            throw e;
        }
        try (SSLSocket s = tls) {
            OutputStream out = s.getOutputStream();
            String request = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAccept: text/plain\r\n"
                    + "Accept-Encoding: identity\r\nUser-Agent: " + USER_AGENT + "\r\nConnection: close\r\n\r\n";
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = new java.io.FilterInputStream(s.getInputStream()) {
                private void checkDeadline() throws IOException {
                    if (System.nanoTime() - deadline >= 0) {
                        throw new java.net.SocketTimeoutException("Publisher HTTPS deadline exceeded");
                    }
                }

                @Override
                public int read() throws IOException {
                    checkDeadline();
                    return super.read();
                }

                @Override
                public int read(byte[] bytes, int offset, int length) throws IOException {
                    checkDeadline();
                    return super.read(bytes, offset, length);
                }
            };
            int status;
            int interim = 0;
            Map<String, String> headers;
            while (true) {
                String statusLine = readLine(in);
                String[] parts = statusLine.split(" ", 3);
                if (parts.length < 2 || !parts[0].startsWith("HTTP/1.")) {
                    throw new IOException("Malformed HTTP response");
                }
                status = Integer.parseInt(parts[1]);
                headers = new LinkedHashMap<>();
                String line;
                int count = 0;
                while (!(line = readLine(in)).isEmpty()) {
                    if (++count > 100) {
                        throw new IOException("Too many HTTP headers");
                    }
                    int colon = line.indexOf(':');
                    if (colon <= 0) {
                        throw new IOException("Malformed HTTP header");
                    }
                    String k = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
                    String v = line.substring(colon + 1).strip();
                    headers.merge(k, v, (x, y) -> x + ", " + y);
                }
                if (status >= 100 && status < 200 && status != 101) {
                    if (++interim > 8) {
                        throw new IOException("Too many interim HTTP responses");
                    }
                    continue;
                }
                break;
            }
            if (status == 301 || status == 302 || status == 307 || status == 308) {
                return new Got(status, headers.getOrDefault("location", ""), null);
            }
            checkResponse(status, headers.getOrDefault("content-type", ""),
                    headers.getOrDefault("content-encoding", "identity"), "text/plain");
            String te = headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT);
            InputStream body;
            if (te.contains("chunked")) {
                body = new ChunkedInput(in);
            } else if (headers.containsKey("content-length")) {
                body = new LimitedInput(in, Long.parseLong(headers.get("content-length").split(",")[0].strip()));
            } else {
                body = in;
            }
            return new Got(status, null, readLimited(body, limit, deadline));
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') {
                break;
            }
            if (line.size() > 8192) {
                throw new IOException("HTTP header line too long");
            }
            line.write(c);
        }
        if (c == -1 && line.size() == 0) {
            throw new IOException("Server closed the connection without a response");
        }
        String s = line.toString(StandardCharsets.ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    private static final class LimitedInput extends InputStream {
        private final InputStream in;
        private long left;

        LimitedInput(InputStream in, long length) {
            this.in = in;
            this.left = length;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) <= 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (left <= 0) {
                return -1;
            }
            int n = in.read(b, off, (int) Math.min(len, left));
            if (n > 0) {
                left -= n;
            }
            return n;
        }
    }

    private static final class ChunkedInput extends InputStream {
        private final InputStream in;
        private long left;
        private boolean done;

        ChunkedInput(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) <= 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (done) {
                return -1;
            }
            if (left == 0) {
                String size = readLine(in);
                int semi = size.indexOf(';');
                left = Long.parseLong((semi >= 0 ? size.substring(0, semi) : size).strip(), 16);
                if (left == 0) {
                    done = true;
                    return -1;
                }
            }
            int n = in.read(b, off, (int) Math.min(len, left));
            if (n > 0) {
                left -= n;
                if (left == 0) {
                    readLine(in);
                }
            }
            return n;
        }
    }
}
