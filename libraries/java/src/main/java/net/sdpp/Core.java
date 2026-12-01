package net.sdpp;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Port of sdpp/core.py. */
final class Core {
    static final int MAX_RECORD = 32768;
    static final int MAX_SIDECAR = 32 * (MAX_RECORD + 1);
    static final int MAX_LOOKUPS = 8;
    static final long MAX_TIME = 253402300799L;
    static final String KEY_PREFIX = "v=SDPP1; k=ed25519; p=";
    static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    static final Pattern RECORD = Pattern.compile(
            "v=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); "
            + "p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)");
    private static final Pattern VERSION = Pattern.compile("v=([1-9][0-9]{0,3})(?:; [ -~]+)?");
    private static final Pattern TOKEN = Pattern.compile("[!-:<-~]+");
    private static final Pattern NUMERIC = Pattern.compile("[0-9]+|0x[0-9a-f]*");
    private static final Pattern BINDING = Pattern.compile("[a-z][a-z0-9-]{0,31}");
    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/]*={0,2}");
    private static final Pattern PRINTABLE = Pattern.compile("[ -~]+");

    private Core() {
    }

    /** Internal parsed record (core.Record). */
    record Parsed(String domain, String selector, byte[] publicKey, long timestamp, byte[] digest, byte[] signature,
                  String unsigned, List<String> tokens, String source) {
    }

    @FunctionalInterface
    interface Validator {
        TimestampProof validate(byte[] token, byte[] signature);
    }

    static String b64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    static byte[] decode64(String value, int size) {
        if (!B64.matcher(value).matches() || value.length() % 4 != 0) {
            throw new SdppFormatException("Invalid Base64");
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new SdppFormatException("Invalid Base64", e);
        }
        if ((size >= 0 && raw.length != size) || !b64(raw).equals(value)) {
            throw new SdppFormatException("Wrong length or noncanonical Base64");
        }
        return raw;
    }

    static byte[] decode64(String value) {
        return decode64(value, -1);
    }

    static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String owner(String domain, String selector) {
        String[] labels = domain.split("\\.", -1);
        String name = selector + "._sdpp." + domain;
        boolean ok = labels.length >= 2 && LABEL.matcher(selector).matches() && name.length() <= 253;
        for (String l : labels) {
            ok = ok && LABEL.matcher(l).matches();
        }
        if (!ok) {
            throw new SdppFormatException("Invalid domain or selector");
        }
        if (NUMERIC.matcher(labels[labels.length - 1]).matches()) {
            throw new SdppFormatException("Signing domain cannot be a numeric host");
        }
        boolean idn = false;
        for (String l : labels) {
            idn |= l.startsWith("xn--");
        }
        if (idn) {
            String round;
            try {
                round = Idna.roundTrip(domain);
            } catch (Idna.IdnaException e) {
                throw new SdppFormatException("Invalid IDNA domain", e);
            }
            if (!round.equals(domain)) {
                throw new SdppFormatException("Noncanonical IDNA domain");
            }
        }
        return name;
    }

    // ---- source URI checks (urllib.parse.urlsplit + rfc3986_validator) ----

    private static final String IPV4_PART = "(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)";
    private static final String IPV4_RE = "(?:" + IPV4_PART + "\\.){3}" + IPV4_PART;
    private static final String H = "[0-9A-Fa-f]{1,4}";
    private static final String LS32 = "(?:" + H + ":" + H + "|" + IPV4_RE + ")";
    private static final String IPV6_RE = "(?:"
            + "(?:" + H + ":){6}" + LS32
            + "|::(?:" + H + ":){5}" + LS32
            + "|(?:" + H + ")?::(?:" + H + ":){4}" + LS32
            + "|(?:(?:" + H + ":)?" + H + ")?::(?:" + H + ":){3}" + LS32
            + "|(?:(?:" + H + ":){0,2}" + H + ")?::(?:" + H + ":){2}" + LS32
            + "|(?:(?:" + H + ":){0,3}" + H + ")?::(?:" + H + ":)" + LS32
            + "|(?:(?:" + H + ":){0,4}" + H + ")?::" + LS32
            + "|(?:(?:" + H + ":){0,5}" + H + ")?::" + H
            + "|(?:(?:" + H + ":){0,6}" + H + ")?::)";
    private static final String AUTHORITY_RE = "(?:(?:[a-zA-Z0-9_.~\\-!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*@)?"
            + "(?:\\[(?:" + IPV6_RE + "|v[0-9A-Fa-f]+\\.[a-zA-Z0-9_.~\\-!$&'()*+,;=:]+)\\]"
            + "|" + IPV4_RE
            + "|(?:[a-zA-Z0-9_.~\\-!$&'()*+,;=]|%[0-9A-Fa-f]{2})*)"
            + "(?::[0-9]*)?";
    private static final String PCHAR = "(?:[a-zA-Z0-9_.~\\-!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})";
    private static final String QUERY = "(?:[a-zA-Z0-9_.~\\-!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*";
    private static final Pattern URI = Pattern.compile("[a-zA-Z][a-zA-Z0-9+.-]*:"
            + "(?://" + AUTHORITY_RE + "(?:/" + PCHAR + "*)*"
            + "|/(?:" + PCHAR + "+(?:/" + PCHAR + "*)*)?"
            + "|" + PCHAR + "+(?:/" + PCHAR + "*)*"
            + "|)"
            + "(?:\\?" + QUERY + ")?"
            + "(?:#" + QUERY + ")?");
    private static final Pattern IPV_FUTURE = Pattern.compile("v[a-fA-F0-9]+\\..+");

    private static boolean pyIpv4(String s) {
        if (s.isEmpty()) {
            return false;
        }
        String[] octets = s.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (String o : octets) {
            if (o.isEmpty() || o.length() > 3 || !o.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return false;
            }
            if (!o.equals("0") && o.charAt(0) == '0') {
                return false;
            }
            if (Integer.parseInt(o) > 255) {
                return false;
            }
        }
        return true;
    }

    private static boolean hextet(String h) {
        return !h.isEmpty() && h.length() <= 4 && h.chars().allMatch(c -> Character.digit(c, 16) >= 0 && c < 0x80);
    }

    private static boolean pyIpv6(String s) {
        if (s.contains("/")) {
            return false;
        }
        int pct = s.indexOf('%');
        if (pct >= 0) {
            String scope = s.substring(pct + 1);
            if (scope.isEmpty() || scope.contains("%")) {
                return false;
            }
            s = s.substring(0, pct);
        }
        if (s.isEmpty()) {
            return false;
        }
        List<String> parts = new ArrayList<>(Arrays.asList(s.split(":", -1)));
        if (parts.size() < 3) {
            return false;
        }
        if (parts.get(parts.size() - 1).contains(".")) {
            if (!pyIpv4(parts.remove(parts.size() - 1))) {
                return false;
            }
            parts.add("0");
            parts.add("0");
        }
        if (parts.size() > 9) {
            return false;
        }
        int skip = -1;
        for (int i = 1; i < parts.size() - 1; i++) {
            if (parts.get(i).isEmpty()) {
                if (skip >= 0) {
                    return false;
                }
                skip = i;
            }
        }
        int hi;
        int lo;
        if (skip >= 0) {
            hi = skip;
            lo = parts.size() - skip - 1;
            if (parts.get(0).isEmpty()) {
                hi -= 1;
                if (hi != 0) {
                    return false;
                }
            }
            if (parts.get(parts.size() - 1).isEmpty()) {
                lo -= 1;
                if (lo != 0) {
                    return false;
                }
            }
            if (8 - (hi + lo) < 1) {
                return false;
            }
        } else {
            if (parts.size() != 8 || parts.get(0).isEmpty() || parts.get(parts.size() - 1).isEmpty()) {
                return false;
            }
            hi = parts.size();
            lo = 0;
        }
        for (int i = 0; i < hi; i++) {
            if (!hextet(parts.get(i))) {
                return false;
            }
        }
        for (int i = parts.size() - lo; i < parts.size(); i++) {
            if (!hextet(parts.get(i))) {
                return false;
            }
        }
        return true;
    }

    /** Emulates urllib.parse.urlsplit; returns the netloc or throws IllegalArgumentException (Python ValueError). */
    private static String[] urlsplit(String url) {
        int start = 0;
        while (start < url.length() && url.charAt(start) <= ' ') {
            start++;
        }
        url = url.substring(start).replace("\t", "").replace("\r", "").replace("\n", "");
        String scheme = "";
        int i = url.indexOf(':');
        if (i > 0 && url.charAt(0) < 0x80 && Character.isLetter(url.charAt(0))) {
            boolean ok = true;
            for (int j = 0; j < i; j++) {
                char c = url.charAt(j);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                        || c == '+' || c == '-' || c == '.')) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                scheme = url.substring(0, i).toLowerCase(java.util.Locale.ROOT);
                url = url.substring(i + 1);
            }
        }
        String netloc = "";
        if (url.startsWith("//")) {
            int delim = url.length();
            for (char c : new char[]{'/', '?', '#'}) {
                int w = url.indexOf(c, 2);
                if (w >= 0) {
                    delim = Math.min(delim, w);
                }
            }
            netloc = url.substring(2, delim);
            boolean open = netloc.contains("[");
            boolean close = netloc.contains("]");
            if (open != close) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
            if (open) {
                String rest = netloc.substring(netloc.indexOf('[') + 1);
                int e = rest.indexOf(']');
                String host = e >= 0 ? rest.substring(0, e) : rest;
                if (host.startsWith("v")) {
                    if (!IPV_FUTURE.matcher(host).matches()) {
                        throw new IllegalArgumentException("IPvFuture address is invalid");
                    }
                } else if (pyIpv4(host) || !pyIpv6(host)) {
                    throw new IllegalArgumentException("Invalid IP address");
                }
            }
        }
        boolean ascii = netloc.chars().allMatch(c -> c < 0x80);
        if (!ascii) {
            String n = netloc.replace("@", "").replace(":", "").replace("#", "").replace("?", "");
            String nf = Normalizer.normalize(n, Normalizer.Form.NFKC);
            if (!n.equals(nf)) {
                for (char c : "/?#@:".toCharArray()) {
                    if (nf.indexOf(c) >= 0) {
                        throw new IllegalArgumentException("netloc contains invalid characters under NFKC normalization");
                    }
                }
            }
        }
        return new String[]{scheme, netloc};
    }

    static void checkSource(String uri) {
        String[] parts;
        try {
            parts = urlsplit(uri);
        } catch (IllegalArgumentException e) {
            throw new SdppFormatException("Invalid source URI", e);
        }
        boolean valid = uri.chars().allMatch(c -> c >= '!' && c <= '~') && URI.matcher(uri).matches()
                && (parts[0].equals("http") || parts[0].equals("https"));
        if (valid) {
            String netloc = parts[1];
            String hostport = netloc.substring(netloc.lastIndexOf('@') + 1);
            String host;
            if (hostport.startsWith("[")) {
                String rest = hostport.substring(1);
                int e = rest.indexOf(']');
                host = e >= 0 ? rest.substring(0, e) : rest;
            } else {
                int c = hostport.indexOf(':');
                host = c >= 0 ? hostport.substring(0, c) : hostport;
            }
            valid = !host.isEmpty() && !netloc.contains("@");
        }
        if (!valid) {
            throw new SdppFormatException("Expected an absolute HTTP(S) source URI without userinfo");
        }
    }

    static Parsed parse(String line) {
        if (line.length() > MAX_RECORD) {
            throw new SdppFormatException("Record exceeds 32768 octets");
        }
        Matcher version = VERSION.matcher(line);
        if (!version.matches()) {
            throw new SdppFormatException("Malformed version envelope");
        }
        if (!version.group(1).equals("1")) {
            throw new SdppUnsupportedException("Unsupported SDPP version");
        }
        String[] pieces = line.split("; tst=", -1);
        String signed = pieces[0];
        List<String> tokens = List.of(Arrays.copyOfRange(pieces, 1, pieces.length));
        Matcher m = RECORD.matcher(signed);
        boolean ok = m.matches();
        for (String t : tokens) {
            ok = ok && TOKEN.matcher(t).matches();
        }
        if (!ok) {
            throw new SdppFormatException("Malformed SDPP record");
        }
        String domain = m.group(1);
        String selector = m.group(2);
        String p = m.group(3);
        String ts = m.group(4);
        String url = m.group(5);
        String bh = m.group(6);
        String sig = m.group(7);
        owner(domain, selector);
        long timestamp = Long.parseLong(ts);
        if (timestamp > MAX_TIME) {
            throw new SdppFormatException("Timestamp out of range");
        }
        String source = null;
        if (url != null) {
            source = decodeSource(url);
            checkSource(source);
        }
        byte[] publicKey = decode64(p, 32);
        byte[] digest = decode64(bh, 32);
        byte[] signature = decode64(sig, 64);
        return new Parsed(domain, selector, publicKey, timestamp, digest, signature,
                signed.substring(0, signed.length() - sig.length()), tokens, source);
    }

    private static String decodeSource(String url) {
        if (url.length() % 4 == 1) {
            throw new SdppFormatException("Invalid source URI encoding");
        }
        byte[] raw = Base64.getUrlDecoder().decode(url);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(url)) {
            throw new SdppFormatException("Noncanonical source URI encoding");
        }
        for (byte b : raw) {
            if (b < 0) {
                throw new SdppFormatException("Invalid source URI encoding");
            }
        }
        return new String(raw, StandardCharsets.US_ASCII);
    }

    static byte[] message(String unsigned, String binding) {
        if (binding == null || !BINDING.matcher(binding).matches()) {
            throw new IllegalArgumentException("Invalid binding identifier");
        }
        return sha256("SDPP1\0".getBytes(StandardCharsets.US_ASCII), binding.getBytes(StandardCharsets.US_ASCII),
                new byte[]{0}, unsigned.getBytes(StandardCharsets.US_ASCII));
    }

    /** One canonical record line (without LF). */
    static byte[] signLine(byte[] digest, SigningKey key, String domain, String selector, long timestamp,
                           String source, String binding) {
        owner(domain, selector);
        String url = "";
        if (source != null) {
            checkSource(source);
            url = "; u=" + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(source.getBytes(StandardCharsets.US_ASCII));
        }
        String unsigned = "v=1; a=ed25519-sha256; d=" + domain + "; s=" + selector + "; p=" + b64(key.publicKey())
                + "; t=" + timestamp + url + "; bh=" + b64(digest) + "; b=";
        String line = unsigned + b64(key.sign(message(unsigned, binding)));
        parse(line);
        return line.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] sign(byte[] digest, SigningKey key, String domain, String selector, long timestamp, String source) {
        return Bytes.concat(signLine(digest, key, domain, selector, timestamp, source, "detached"), new byte[]{'\n'});
    }

    static boolean strictVerify(byte[] key, byte[] signature, byte[] msg) {
        return Ed25519Strict.verify(key, signature, msg);
    }

    static boolean validKey(byte[] key) {
        return Ed25519Strict.validKey(key);
    }

    static byte[] keyFromTxt(List<String> records) {
        List<String> candidates = new ArrayList<>();
        for (String s : records) {
            if (s.startsWith("v=SDPP1;") || s.equals("v=SDPP1") || s.equals("v=SDPP1\n")) {
                candidates.add(s);
            }
        }
        if (candidates.size() != 1) {
            throw new SdppDiscoveryException("Expected exactly one SDPP key record");
        }
        String text = candidates.get(0);
        if (!text.startsWith(KEY_PREFIX)) {
            throw new SdppDiscoveryException("Malformed DNS key record");
        }
        if (text.equals(KEY_PREFIX)) {
            throw new SdppRevokedException("DNS explicitly revokes this selector (empty p=)");
        }
        byte[] key;
        try {
            key = decode64(text.substring(KEY_PREFIX.length()), 32);
        } catch (SdppFormatException e) {
            throw new SdppDiscoveryException("Malformed DNS public key", e);
        }
        if (!validKey(key)) {
            throw new SdppDiscoveryException("Invalid DNS public key");
        }
        return key;
    }

    static byte[] keyFromHttps(byte[] body) {
        byte[] text = body;
        if (Bytes.endsWith(body, new byte[]{'\r', '\n'})) {
            text = Arrays.copyOf(body, body.length - 2);
        } else if (Bytes.endsWith(body, new byte[]{'\n'})) {
            text = Arrays.copyOf(body, body.length - 1);
        }
        for (byte b : text) {
            if (b < 0) {
                throw new SdppDiscoveryException("Invalid publisher HTTPS public key");
            }
        }
        try {
            return decode64(new String(text, StandardCharsets.US_ASCII), 32);
        } catch (SdppFormatException e) {
            throw new SdppDiscoveryException("Invalid publisher HTTPS public key", e);
        }
    }

    static TimeEvidence checkTime(Parsed record, Validator validate) {
        if (record.tokens().isEmpty()) {
            return new TimeEvidence("absent", 0, null, null);
        }
        int n = record.tokens().size();
        if (validate == null) {
            return new TimeEvidence("not checked", n, null, null);
        }
        TimestampProof best = null;
        for (String token : new LinkedHashSet<>(record.tokens())) {
            TimestampProof proof;
            try {
                proof = validate.validate(decode64(token), record.signature());
            } catch (SdppFormatException | SdppEvidenceException e) {
                continue;
            }
            if (best == null || proof.time() < best.time()) {
                best = proof;
            }
        }
        return best != null ? new TimeEvidence("trusted", n, best.time(), best.authority())
                : new TimeEvidence("untrusted", n, null, null);
    }

    static List<byte[]> splitSidecar(byte[] sidecar) {
        if (sidecar.length == 0 || sidecar.length > MAX_SIDECAR || sidecar[sidecar.length - 1] != '\n') {
            throw new SdppFormatException("Invalid detached framing");
        }
        List<byte[]> lines = Bytes.split(Arrays.copyOf(sidecar, sidecar.length - 1), (byte) '\n');
        if (lines.size() > 32) {
            throw new SdppFormatException("Invalid detached framing");
        }
        for (byte[] line : lines) {
            if (line.length > MAX_RECORD || line.length == 0
                    || !PRINTABLE.matcher(new String(line, StandardCharsets.ISO_8859_1)).matches()) {
                throw new SdppFormatException("Invalid detached framing");
            }
        }
        return lines;
    }

    private static Result result(String status, String reason, Parsed r, TimeEvidence ev) {
        return new Result(status, reason, r == null ? null : r.domain(), r == null ? null : r.selector(),
                r == null ? null : r.timestamp(), ev);
    }

    static Report verify(byte[] digest, byte[] sidecar, Function<String, Answer> resolve,
                         BiFunction<String, String, byte[]> confirm, Validator validate, String binding) {
        if (sidecar == null) {
            return new Report(binding, List.of(new Result("Unsigned", binding.equals("detached")
                    ? "No detached signature supplied" : "No embedded signature found", null, null, null, null)), 0, 0);
        }
        List<byte[]> lines;
        try {
            lines = splitSidecar(sidecar);
        } catch (SdppFormatException e) {
            return new Report(binding, List.of(new Result("Invalid", e.getMessage(), null, null, null, null)), 0, 0);
        }
        List<Result> records = new ArrayList<>();
        int keyLookups = 0;
        int httpsLookups = 0;
        Map<String, Object> answers = new HashMap<>();
        Map<String, Object> confirmations = new HashMap<>();
        for (byte[] line : lines) {
            Parsed record;
            try {
                record = parse(new String(line, StandardCharsets.US_ASCII));
            } catch (SdppFormatException | SdppUnsupportedException e) {
                records.add(new Result(e instanceof SdppUnsupportedException ? "Unable to verify" : "Invalid",
                        e.getMessage(), null, null, null, null));
                continue;
            }
            if (!Arrays.equals(digest, record.digest())) {
                records.add(result("Invalid", "Content digest mismatch", record, null));
                continue;
            }
            if (!strictVerify(record.publicKey(), record.signature(), message(record.unsigned(), binding))) {
                records.add(result("Invalid", "Signature does not match the enclosed key", record, null));
                continue;
            }
            TimeEvidence evidence = checkTime(record, validate);
            String name = owner(record.domain(), record.selector());
            try {
                if (!answers.containsKey(name)) {
                    if (keyLookups >= MAX_LOOKUPS) {
                        throw new SdppDiscoveryException("Lookup limit reached");
                    }
                    keyLookups++;
                    try {
                        answers.put(name, resolve.apply(name));
                    } catch (SdppDiscoveryException e) {
                        answers.put(name, e);
                    }
                }
                Object answerObj = answers.get(name);
                if (answerObj instanceof SdppDiscoveryException e) {
                    throw e;
                }
                Answer answer = (Answer) answerObj;
                if (!answer.state().equals("secure") && !answer.state().equals("insecure")) {
                    throw new SdppDiscoveryException("DNSSEC state is indeterminate; no publisher lookup");
                }
                byte[] key = keyFromTxt(answer.txt());
                if (!Arrays.equals(key, record.publicKey())) {
                    throw new SdppDiscoveryException("DNS key disagrees with the enclosed key");
                }
                if (answer.state().equals("secure")) {
                    records.add(result("Verified (DNSSEC)", "Enclosed key matches DNSSEC-authenticated TXT", record, evidence));
                } else {
                    if (!confirmations.containsKey(name)) {
                        httpsLookups++;
                        try {
                            confirmations.put(name, confirm.apply(record.domain(), record.selector()));
                        } catch (SdppDiscoveryException e) {
                            confirmations.put(name, e);
                        }
                    }
                    Object pub = confirmations.get(name);
                    if (pub instanceof SdppDiscoveryException e) {
                        throw e;
                    }
                    if (!Arrays.equals((byte[]) pub, key)) {
                        throw new SdppDiscoveryException("Publisher HTTPS key disagrees with DNS and the enclosed key");
                    }
                    records.add(result("Verified (DNS + HTTPS)", "Enclosed key matches DNS TXT and publisher HTTPS", record, evidence));
                }
            } catch (SdppDiscoveryException e) {
                records.add(result(e instanceof SdppRevokedException ? "Revoked" : "Unable to verify", e.getMessage(),
                        record, evidence));
            }
        }
        return new Report(binding, records, keyLookups, httpsLookups);
    }
}
