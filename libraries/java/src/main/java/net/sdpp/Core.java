package net.sdpp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** SDPP version 1 records, the signing input, key records and the verification procedure (draft-lavista-sdpp-00). */
final class Core {
    /** Maximum octets of a record's signed part, from {@code v=} through the end of the {@code b} value. */
    static final int MAX_SIGNED = 65536;
    /** Maximum octets of one record line, including every {@code tst} field. */
    static final int MAX_LINE = 131072;
    static final int MAX_TST = 4;
    static final int MAX_RECORDS = 16;
    /** Maximum octets of SDPP data per file: record lines, line ends and binding framing. */
    static final int MAX_DATA = 1048576;
    static final int MAX_SOURCE = 2048;
    static final int MAX_LOOKUPS = 16;
    static final int MAX_HTTPS_KEY_FILE = 256;
    static final long MAX_TIME = 253402300799L;
    static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    // Base64 fields are matched loosely here and then checked against the strict ABNF without backtracking.
    private static final Pattern RECORD = Pattern.compile(
            "v=1; a=([a-z][a-z0-9-]{0,31}); d=([a-z0-9.-]+); s=([a-z0-9-]+); p=([A-Za-z0-9+/=]+); "
            + "t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)");
    static final Pattern KEY_RECORD = Pattern.compile(
            "v=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?");
    private static final Pattern VERSION = Pattern.compile("v=([1-9][0-9]{0,3})(?:; [ -~]+)?");
    /** Maximum unsigned evidence fields after {@code b}: at most 4 {@code tst}, 1 {@code dns}, any others. */
    static final int MAX_EVIDENCE = 8;
    private static final Pattern EVIDENCE_FIELD = Pattern.compile("([a-z][a-z0-9-]{0,15})=([!-:<-~]+)");
    private static final Set<String> SIGNED_NAMES = Set.of("v", "a", "d", "s", "p", "t", "u", "bh", "b");
    private static final Pattern NUMERIC = Pattern.compile("[0-9]+|0x[0-9a-f]*");
    private static final Pattern BINDING = Pattern.compile("[a-z][a-z0-9-]{0,31}");
    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/]*={0,2}");
    private static final Pattern PRINTABLE = Pattern.compile("[ -~]+");

    private Core() {
    }

    /** A validated RFC 3161 token retaining full sub-second {@code genTime} precision for renewal comparisons. */
    record ValidatedTimestamp(TimestampProof proof, Instant genTime, Double accuracyMs) {
    }

    /** Validates one RFC 3161 token whose imprint must be SHA-512 of {@code target}. */
    @FunctionalInterface
    interface Validator {
        ValidatedTimestamp validate(byte[] token, byte[] target);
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

    static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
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
            if (l.startsWith("--", 2) && !l.startsWith("xn--")) {
                throw new SdppFormatException("Invalid IDNA domain");
            }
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
    // URI is matched after each pct-encoded triplet has been replaced by PCT, a character that cannot occur in a
    // source, so that every repetition below is a character-class loop (java.util.regex recurses once per
    // iteration of a group loop, which overflows the stack on a 2,048-octet URI).
    private static final char PCT = '\u0001';
    private static final Pattern PCT_ENCODED = Pattern.compile("%[0-9A-Fa-f]{2}");
    private static final String SUB = "a-zA-Z0-9_.~\\-!$&'()*+,;=";
    private static final String AUTHORITY_RE = "(?:[" + SUB + ":" + PCT + "]*@)?"
            + "(?:\\[(?:" + IPV6_RE + "|v[0-9A-Fa-f]+\\.[" + SUB + ":]+)\\]"
            + "|" + IPV4_RE
            + "|[" + SUB + PCT + "]*)"
            + "(?::[0-9]*)?";
    private static final String PCHAR = "[" + SUB + ":@" + PCT + "]";
    private static final String PATH_CHAR = "[" + SUB + ":@/" + PCT + "]";
    private static final String QUERY = "[" + SUB + ":@/?" + PCT + "]*";
    private static final Pattern URI = Pattern.compile("[a-zA-Z][a-zA-Z0-9+.-]*:"
            + "(?://" + AUTHORITY_RE + "(?:/" + PATH_CHAR + "*)?"
            + "|/(?:" + PCHAR + PATH_CHAR + "*)?"
            + "|" + PCHAR + PATH_CHAR + "*"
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
        boolean valid = uri.chars().allMatch(c -> c >= '!' && c <= '~')
                && URI.matcher(PCT_ENCODED.matcher(uri).replaceAll(String.valueOf(PCT))).matches()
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

    private static boolean b64Char(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
    }

    /** ABNF {@code b64text}: padded Base64 of at least one octet. */
    private static boolean b64Text(String s) {
        int n = s.length();
        if (n == 0 || n % 4 != 0) {
            return false;
        }
        int pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
        for (int i = 0; i < n - pad; i++) {
            if (!b64Char(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /** ABNF {@code hash512}: 86 Base64 characters and {@code ==}. */
    private static boolean hash512(String s) {
        return s.length() == 88 && s.endsWith("==") && b64Text(s);
    }

    /**
     * Parses one record line with the strict version 1 grammar and limits. A well-framed future version, or a
     * well-formed record whose algorithm is not implemented, throws {@link SdppUnsupportedException} (the latter
     * carrying the parsed record); every other problem throws {@link SdppFormatException}.
     */
    static Record parse(String line) {
        if (line.length() > MAX_LINE) {
            throw new SdppFormatException("Record line exceeds 131072 octets");
        }
        Matcher version = VERSION.matcher(line);
        if (!version.matches()) {
            throw new SdppFormatException("Malformed version envelope");
        }
        if (!version.group(1).equals("1")) {
            throw new SdppUnsupportedException("Unsupported SDPP version " + version.group(1));
        }
        int marker = line.indexOf("; b=");
        int tail = marker < 0 ? -1 : line.indexOf("; ", marker + 4);
        String signed = tail < 0 ? line : line.substring(0, tail);
        Matcher m = RECORD.matcher(signed);
        if (!m.matches() || !b64Text(m.group(4)) || !hash512(m.group(7)) || !b64Text(m.group(8))) {
            throw new SdppFormatException("Malformed SDPP record");
        }
        if (signed.length() > MAX_SIGNED) {
            throw new SdppFormatException("Signed part exceeds 65536 octets");
        }
        List<Map.Entry<String, String>> evidence = evidenceTail(tail < 0 ? null : line.substring(tail + 2));
        List<String> tokens = evidence.stream().filter(e -> e.getKey().equals("tst")).map(Map.Entry::getValue)
                .toList();
        String alg = m.group(1);
        String domain = m.group(2);
        String selector = m.group(3);
        String sig = m.group(8);
        owner(domain, selector);
        long timestamp = Long.parseLong(m.group(5));
        if (timestamp > MAX_TIME) {
            throw new SdppFormatException("Timestamp out of range");
        }
        String source = m.group(6) == null ? null : decodeSource(m.group(6));
        byte[] digest = decode64(m.group(7), 64);
        byte[] publicKey = decode64(m.group(4));
        byte[] signature = decode64(sig);
        Record r = new Record(alg, domain, selector, publicKey, timestamp, digest, signature, source, tokens,
                signed.substring(0, signed.length() - sig.length()), evidence);
        MlDsa.Alg a = MlDsa.byName(alg);
        if (a == null) {
            throw new SdppUnsupportedException("Unsupported signature algorithm " + alg, r);
        }
        if (publicKey.length != a.publicKeyLength()) {
            throw new SdppFormatException("Public key length does not match " + alg);
        }
        if (signature.length != a.signatureLength()) {
            throw new SdppFormatException("Signature length does not match " + alg);
        }
        return r;
    }

    /**
     * The evidence fields of the tail after {@code b} (without its leading {@code "; "}; null for none): up to eight
     * {@code name=value} fields with at most four each of {@code tst} and {@code wit}, and one {@code dns}; other names, including {@code kh},
     * are kept but not interpreted here.
     */
    private static List<Map.Entry<String, String>> evidenceTail(String tail) {
        if (tail == null) {
            return List.of();
        }
        String[] fields = tail.split("; ", -1);
        if (fields.length > MAX_EVIDENCE) {
            throw new SdppFormatException("More than " + MAX_EVIDENCE + " evidence fields");
        }
        List<Map.Entry<String, String>> evidence = new ArrayList<>(fields.length);
        int tst = 0;
        int dns = 0;
        int wit = 0;
        for (String field : fields) {
            Matcher f = EVIDENCE_FIELD.matcher(field);
            if (!f.matches() || SIGNED_NAMES.contains(f.group(1))) {
                throw new SdppFormatException("Malformed evidence field");
            }
            tst += f.group(1).equals("tst") ? 1 : 0;
            dns += f.group(1).equals("dns") ? 1 : 0;
            if (f.group(1).equals("wit")) {
                if (++wit > 4) throw new SdppFormatException("More than four wit fields");
                Witness.pointer(f.group(2));
            }
            evidence.add(Map.entry(f.group(1), f.group(2)));
        }
        if (tst > MAX_TST) {
            throw new SdppFormatException("More than " + MAX_TST + " tst fields");
        }
        if (dns > 1) {
            throw new SdppFormatException("More than one dns field");
        }
        return evidence;
    }

    private static String decodeSource(String url) {
        if (url.length() % 4 == 1) {
            throw new SdppFormatException("Invalid source URI encoding");
        }
        byte[] raw = Base64.getUrlDecoder().decode(url);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(url)) {
            throw new SdppFormatException("Noncanonical source URI encoding");
        }
        if (raw.length > MAX_SOURCE) {
            throw new SdppFormatException("Source URI exceeds 2048 octets");
        }
        for (byte b : raw) {
            if (b < 0) {
                throw new SdppFormatException("Invalid source URI encoding");
            }
        }
        String source = new String(raw, StandardCharsets.US_ASCII);
        checkSource(source);
        return source;
    }

    /** The signing input {@code I = "SDPP1" || 0x00 || binding || 0x00 || R}. */
    static byte[] message(String unsigned, String binding) {
        if (binding == null || !BINDING.matcher(binding).matches()) {
            throw new IllegalArgumentException("Invalid binding identifier");
        }
        return ("SDPP1\0" + binding + "\0" + unsigned).getBytes(StandardCharsets.US_ASCII);
    }

    /** Pure ML-DSA verification (empty context) of a parsed record for a binding. */
    static boolean signatureValid(Record r, String binding) {
        return MlDsa.verify(MlDsa.byName(r.algorithm()), r.publicKey(), message(r.unsigned(), binding), r.signature());
    }

    /**
     * One canonical record line (without LF), followed by the unsigned evidence field {@code ; kh=<historyPointer>}
     * when a key history pointer is given.
     */
    static byte[] signLine(byte[] digest, SigningKey key, String domain, String selector, long timestamp,
                           String source, String binding, boolean deterministic, String historyPointer,
                           List<String> witnessPointers) {
        checkHistoryPointer(historyPointer);
        if (witnessPointers.size() > 4) throw new SdppFormatException("More than four wit fields");
        if (key == null) {
            throw new IllegalArgumentException("Expected an ML-DSA private key");
        }
        owner(domain, selector);
        if (timestamp < 0 || timestamp > MAX_TIME) {
            throw new SdppFormatException("Timestamp out of range");
        }
        String url = "";
        if (source != null) {
            if (source.length() > MAX_SOURCE) {
                throw new SdppFormatException("Source URI exceeds 2048 octets");
            }
            checkSource(source);
            url = "; u=" + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(source.getBytes(StandardCharsets.US_ASCII));
        }
        String unsigned = "v=1; a=" + key.algorithm() + "; d=" + domain + "; s=" + selector + "; p="
                + b64(key.publicKey()) + "; t=" + timestamp + url + "; bh=" + b64(digest) + "; b=";
        String line = unsigned + b64(key.sign(message(unsigned, binding), deterministic))
                + (historyPointer == null ? "" : "; kh=" + historyPointer);
        for (String value : witnessPointers) line += "; wit=" + Witness.pointer(value);
        if (!signatureValid(parse(line), binding)) {
            throw new IllegalStateException("The new signature does not verify");
        }
        return line.getBytes(StandardCharsets.US_ASCII);
    }

    /** Checks a non-null {@code kh} value: canonical padded Base64 of a 64-octet SHA-512 entry hash. */
    static void checkHistoryPointer(String historyPointer) {
        if (historyPointer == null) {
            return;
        }
        try {
            decode64(historyPointer, 64);
        } catch (SdppFormatException e) {
            throw new IllegalArgumentException("A key history pointer is the canonical Base64 SHA-512 of a history "
                    + "entry", e);
        }
    }

    /** A detached record line + LF. */
    static byte[] sign(byte[] digest, SigningKey key, String domain, String selector, long timestamp, String source,
                       boolean deterministic, String historyPointer, List<String> witnessPointers) {
        return Bytes.concat(signLine(digest, key, domain, selector, timestamp, source, "detached", deterministic,
                historyPointer, witnessPointers), new byte[]{'\n'});
    }

    // ---- key records ----

    /**
     * A parsed DNS key record {@code v=SDPP1; a=<alg>; ph=<fingerprint>[; na=<cutoff>]}.
     *
     * @param ph the fingerprint, or null for a revocation (empty {@code ph=})
     * @param notAfter the retirement cutoff {@code na} in Unix seconds, or null
     */
    record KeyRecord(String line, String algorithm, byte[] ph, Long notAfter) {
    }

    /** The single candidate key record of a TXT answer (a value beginning {@code v=SDPP1} then {@code ;} or end). */
    static KeyRecord keyRecord(List<String> txt) {
        List<String> candidates = new ArrayList<>();
        for (String s : txt) {
            if (s.equals("v=SDPP1") || s.startsWith("v=SDPP1;")) {
                candidates.add(s);
            }
        }
        if (candidates.isEmpty()) {
            throw new SdppDiscoveryException("No SDPP key record");
        }
        if (candidates.size() > 1) {
            throw new SdppDiscoveryException("Expected exactly one SDPP key record; found " + candidates.size());
        }
        Matcher m = KEY_RECORD.matcher(candidates.get(0));
        boolean matched = m.matches();
        Long notAfter = matched && m.group(3) != null ? Long.valueOf(m.group(3)) : null;
        if (!matched || (notAfter != null && notAfter > MAX_TIME)) {
            throw new SdppDiscoveryException("Malformed SDPP key record");
        }
        byte[] ph = null;
        if (m.group(2) != null) {
            try {
                ph = decode64(m.group(2), 64);
            } catch (SdppFormatException e) {
                throw new SdppDiscoveryException("Malformed SDPP key record fingerprint", e);
            }
        }
        return new KeyRecord(candidates.get(0), m.group(1), ph, notAfter);
    }

    /** Whether a publisher HTTPS body is exactly the DNS key record line plus at most one LF or CRLF. */
    static boolean httpsLineMatches(byte[] body, String line) {
        if (body == null || body.length > MAX_HTTPS_KEY_FILE) {
            return false;
        }
        byte[] l = line.getBytes(StandardCharsets.US_ASCII);
        return Arrays.equals(body, l) || Arrays.equals(body, Bytes.concat(l, new byte[]{'\n'}))
                || Arrays.equals(body, Bytes.concat(l, new byte[]{'\r', '\n'}));
    }

    static String keyRecordLine(byte[] publicKey) {
        return keyRecordLine(publicKey, null);
    }

    /** {@code v=SDPP1; a=<alg>; ph=<Base64 SHA-512(publicKey)>}, then {@code ; na=<notAfter>} when it is set. */
    static String keyRecordLine(byte[] publicKey, Long notAfter) {
        MlDsa.Alg a = publicKeyAlg(publicKey);
        String line = "v=SDPP1; a=" + a.name() + "; ph=" + b64(sha512(publicKey));
        if (notAfter == null) {
            return line;
        }
        if (notAfter < 0 || notAfter > MAX_TIME) {
            throw new IllegalArgumentException("na is a Unix time from 0 to " + MAX_TIME);
        }
        return line + "; na=" + notAfter;
    }

    static MlDsa.Alg publicKeyAlg(byte[] publicKey) {
        MlDsa.Alg a = publicKey == null ? null : MlDsa.byPublicKeyLength(publicKey.length);
        if (a == null) {
            throw new IllegalArgumentException(
                    "Expected a raw ML-DSA-65 (1952-octet) or ML-DSA-87 (2592-octet) public key");
        }
        return a;
    }

    // ---- detached framing ----

    /** Strict detached framing: 1 to 16 printable lines, each at most 131072 octets and ending in LF, at most 1 MiB. */
    static List<byte[]> splitSidecar(byte[] sidecar) {
        if (sidecar.length > MAX_DATA) {
            throw new SdppFormatException("SDPP data exceeds 1048576 octets");
        }
        if (sidecar.length == 0 || sidecar[sidecar.length - 1] != '\n') {
            throw new SdppFormatException("Invalid detached framing");
        }
        List<byte[]> lines = Bytes.split(Arrays.copyOf(sidecar, sidecar.length - 1), (byte) '\n');
        if (lines.size() > MAX_RECORDS) {
            throw new SdppFormatException("More than 16 records");
        }
        for (byte[] line : lines) {
            if (line.length > MAX_LINE) {
                throw new SdppFormatException("Record line exceeds 131072 octets");
            }
            if (line.length == 0 || !PRINTABLE.matcher(new String(line, StandardCharsets.ISO_8859_1)).matches()) {
                throw new SdppFormatException("Invalid detached framing");
            }
        }
        return lines;
    }

    // ---- timestamps ----

    private static byte[] directTarget(Record record, String binding, byte[] imprint) {
        byte[] signatureHash = sha512(record.signature());
        if (MessageDigest.isEqual(imprint, signatureHash)) {
            return record.signature();
        }
        for (var field : record.evidence()) {
            if (!field.getKey().equals("dns")) {
                continue;
            }
            byte[] dns;
            try {
                dns = decode64(field.getValue());
            } catch (SdppFormatException e) {
                return null;
            }
            if (dns.length > 16384) {
                return null;
            }
            byte[] joint = Bytes.concat("SDPP-DNSSEC1\0".getBytes(StandardCharsets.US_ASCII),
                    sha512(message(record.unsigned(), binding)), signatureHash, sha512(dns));
            return MessageDigest.isEqual(imprint, sha512(joint)) ? joint : null;
        }
        return null;
    }

    /** The time evidence of a record whose signature verified (draft section "Verification of timestamps"). */
    static TimeEvidence checkTime(Record record, String binding, Validator validate) {
        int n = record.timestampTokens().size();
        List<String> warnings = new ArrayList<>();
        if (n == 0) {
            return new TimeEvidence("absent", 0, null, null, null, null, null, warnings);
        }
        if (validate == null) {
            return new TimeEvidence("not checked", n, null, null, null, null, null, warnings);
        }
        byte[][] raws = new byte[n][];
        ValidatedTimestamp[] proofs = new ValidatedTimestamp[n];
        List<TimeEvidence.Proof> accepted = new ArrayList<>();
        List<String> chains = new ArrayList<>();
        ValidatedTimestamp trusted = null;
        ValidatedTimestamp renewed = null;
        ValidatedTimestamp latest = null;
        for (int i = 0; i < n; i++) {
            byte[] raw;
            byte[] imprint;
            try {
                raw = decode64(record.timestampTokens().get(i));
            } catch (SdppFormatException e) {
                continue;
            }
            raws[i] = raw;
            try {
                imprint = Timestamps.imprint(raw);
            } catch (RuntimeException e) {
                continue;
            }
            byte[] target = directTarget(record, binding, imprint);
            boolean renewal = false;
            if (target == null) {
                if (i == 0 || raws[i - 1] == null || !MessageDigest.isEqual(imprint, sha512(raws[i - 1]))) {
                    continue;
                }
                target = raws[i - 1];
                renewal = true;
                if (proofs[i - 1] == null) {
                    continue;
                }
            }
            ValidatedTimestamp validated;
            try {
                validated = validate.validate(raw, target);
            } catch (SdppEvidenceException e) {
                if (Timestamps.UNSUPPORTED_TOKEN_ALGORITHM.equals(e.getMessage())) {
                    warnings.add("Timestamp " + (i + 1) + " ignored: " + Timestamps.UNSUPPORTED_TOKEN_ALGORITHM);
                }
                continue;
            } catch (SdppFormatException | IllegalArgumentException e) {
                continue;
            }
            if (renewal && validated.genTime().isBefore(proofs[i - 1].genTime())) {
                warnings.add("Timestamp " + (i + 1) + " renews timestamp " + i + " but has an earlier time; ignored");
                continue;
            }
            proofs[i] = validated;
            TimestampProof p = validated.proof();
            accepted.add(new TimeEvidence.Proof(i + 1, renewal, p.time(), p.authority(), p.anchorSha256(),
                    p.trustSource(), p.trustVersion()));
            if (renewal) {
                chains.set(chains.size() - 1, chains.getLast() + " -> " + (i + 1));
            } else {
                chains.add(Integer.toString(i + 1));
            }
            if (renewal) {
                if (renewed == null || validated.genTime().isAfter(renewed.genTime())) {
                    renewed = validated;
                }
            } else if (trusted == null || validated.genTime().isBefore(trusted.genTime())) {
                trusted = validated;
            }
            if (latest == null || !validated.genTime().isBefore(latest.genTime())) {
                latest = validated;
            }
        }
        if (chains.size() > 1) {
            warnings.add("Independent timestamp chains (token numbers): " + String.join("; ", chains));
        }
        return new TimeEvidence(trusted != null ? "trusted" : "untrusted", n,
                trusted == null ? null : trusted.proof().time(), trusted == null ? null : trusted.proof().authority(),
                renewed == null ? null : renewed.proof().time(), renewed == null ? null : renewed.proof().authority(),
                latest == null ? null : latest.proof().notAfter(), warnings, trusted == null ? null : trusted.accuracyMs(),
                accepted);
    }

    // ---- verification ----

    /** Cached DNS answer and publisher HTTPS body of one owner name. */
    private static final class Lookup {
        Answer answer;
        List<String> resolvers = List.of();
        Witness.Assessment publicRecord;
        String error;
        boolean fetched;
        byte[] body;
        String fetchError;
    }

    private static final class Counters {
        int keyLookups;
        int httpsLookups;
    }

    private static String describe(RuntimeException e) {
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    private static Result result(String status, String reason, Record r, TimeEvidence ev) {
        return new Result(status, reason, r.domain(), r.selector(), r.algorithm(), r.time(), ev);
    }

    /**
     * The verification procedure over content with the given SHA-512 digest; {@code payload} null means unsigned.
     *
     * @param allowed accepted algorithm names (local policy), or null for every supported algorithm
     */
    static Report verify(byte[] digest, byte[] payload, VerifyOptions options, Validator validate, String binding,
                         Set<String> allowed) {
        if (payload == null) {
            return new Report(binding, List.of(new Result("Unsigned", binding.equals("detached")
                    ? "No detached signature supplied" : "No embedded signature found", null, null, null, null, null)),
                    0, 0);
        }
        List<byte[]> lines;
        try {
            lines = splitSidecar(payload);
        } catch (SdppFormatException e) {
            return new Report(binding, List.of(new Result("Invalid", e.getMessage(), null, null, null, null, null)), 0, 0);
        }
        List<Result> records = new ArrayList<>();
        Map<String, Lookup> lookups = new HashMap<>();
        Counters counters = new Counters();
        for (byte[] line : lines) {
            records.add(verifyRecord(new String(line, StandardCharsets.US_ASCII), digest, binding, options,
                    validate, allowed, lookups, counters));
        }
        return new Report(binding, records, counters.keyLookups, counters.httpsLookups);
    }

    private static Result verifyRecord(String line, byte[] digest, String binding, VerifyOptions options, Validator validate,
                                       Set<String> allowed, Map<String, Lookup> lookups, Counters counters) {
        Record record;
        try {
            record = parse(line);
        } catch (SdppUnsupportedException e) {
            Record r = e.record();
            return r == null ? new Result("Unable to verify", e.getMessage(), null, null, null, null, null)
                    : result("Unable to verify", e.getMessage(), r, null);
        } catch (SdppFormatException e) {
            return new Result("Invalid", e.getMessage(), null, null, null, null, null);
        }
        if (allowed != null && !allowed.contains(record.algorithm())) {
            return result("Unable to verify", "Algorithm " + record.algorithm() + " is refused by local policy", record,
                    null);
        }
        if (!MessageDigest.isEqual(digest, record.digest())) {
            return result("Invalid", "Content digest mismatch", record, null);
        }
        if (!signatureValid(record, binding)) {
            return result("Invalid", "Signature does not match the enclosed key", record, null);
        }
        TimeEvidence evidence = checkTime(record, binding, validate);
        String name = owner(record.domain(), record.selector());
        Lookup lk = lookups.get(name);
        if (lk == null) {
            if (lookups.size() >= MAX_LOOKUPS) {
                return result("Unable to verify", "Lookup limit reached (16 owner names per file)", record, evidence);
            }
            lk = new Lookup();
            lookups.put(name, lk);
            counters.keyLookups++;
            try {
                var agreement = Doh.agreement(name, options.resolver(), options);
                lk.answer = agreement.answer();
                lk.resolvers = agreement.resolvers();
                if (lk.answer == null) {
                    lk.error = lk.resolvers.isEmpty() ? "no answer" : "Fewer than three agreeing unsigned DNS answers";
                }
            } catch (RuntimeException e) {
                lk.error = describe(e);
            }
        }
        lk.publicRecord = null;
        String[] outcome = authorize(record, binding, lk, options, validate, counters);
        return new Result(outcome[0], outcome[1], record.domain(), record.selector(), record.algorithm(), record.time(),
                evidence, lk.resolvers, lk.publicRecord);
    }

    static final String NO_TIMESTAMP_BEFORE_CUTOFF = "verification requires a trusted RFC 3161 timestamp before cutoff";
    private static final DateTimeFormatter ISO_SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'");

    /**
     * Null when a direct RFC 3161 token over the signature passes and establishes {@code T_high <= notAfter}, the key
     * record's {@code na} retirement cutoff (draft "Key records"); otherwise why not. Renewal tokens, and tokens that
     * omit accuracy, never qualify. Without TSA roots ({@code validate} null) no token can qualify.
     */
    static String cutoffProblem(Record record, String binding, Validator validate, long notAfter) {
        if (validate == null) {
            return NO_TIMESTAMP_BEFORE_CUTOFF;
        }
        long cutoff = notAfter * 1_000_000L;
        boolean passed = false;
        boolean exceeded = false;
        for (String token : record.timestampTokens()) {
            Long upper;
            try {
                byte[] raw = decode64(token);
                byte[] target = directTarget(record, binding, Timestamps.imprint(raw));
                if (target == null) {
                    continue;
                }
                validate.validate(raw, target);
                upper = Timestamps.upperBoundMicros(raw);
            } catch (RuntimeException e) {
                continue;
            }
            passed = true;
            if (upper != null && upper <= cutoff) {
                return null;
            }
            exceeded |= upper != null;
        }
        if (!passed) {
            return NO_TIMESTAMP_BEFORE_CUTOFF;
        }
        return exceeded ? "trusted timestamp exceeds retirement cutoff"
                : "the RFC 3161 timestamp omits accuracy (unknown uncertainty)";
    }

    /** Why a key record with a retirement cutoff does not authorize the record, or null when it does. */
    private static String retired(Record record, String binding, KeyRecord key, Validator validate) {
        if (key.notAfter() == null) {
            return null;
        }
        String problem = cutoffProblem(record, binding, validate, key.notAfter());
        return problem == null ? null : "Key record retired at "
                + ISO_SECONDS.format(LocalDateTime.ofEpochSecond(key.notAfter(), 0, ZoneOffset.UTC)) + " (na="
                + key.notAfter() + "); " + problem;
    }

    /** The key-record outcomes of the draft's "Discovery failures and fallback" table. */
    private static String[] authorize(Record record, String binding, Lookup lk, VerifyOptions options,
                                      Validator validate, Counters counters) {
        var confirm = options.fetchHttpsKey();
        if (lk.error != null) {
            return new String[]{"Unable to verify", "DNS lookup failed: " + lk.error};
        }
        boolean secure = lk.answer.state().equals("secure");
        if (!secure && !lk.answer.state().equals("insecure")) {
            return new String[]{"Unable to verify", "DNSSEC state is indeterminate; no publisher lookup"};
        }
        KeyRecord key;
        try {
            key = keyRecord(lk.answer.txt());
        } catch (SdppDiscoveryException e) {
            return new String[]{"Unable to verify", e.getMessage()};
        }
        if (key.ph() == null) {
            if (secure) {
                return new String[]{"Revoked", "DNSSEC-authenticated key record revokes this selector (empty ph=)"};
            }
            return new String[]{Sdpp.REVOKED, "DNS revokes this selector (empty ph=)"};
        }
        if (!key.algorithm().equals(record.algorithm())) {
            return new String[]{"Unable to verify", "DNS key record algorithm " + key.algorithm()
                    + " differs from the record's " + record.algorithm()};
        }
        if (!MessageDigest.isEqual(key.ph(), sha512(record.publicKey()))) {
            return new String[]{"Unable to verify", "DNS key fingerprint does not match the enclosed key"};
        }
        if (!secure && lk.resolvers.size() < 3) {
            return new String[]{Sdpp.UNABLE_TO_VERIFY, "Fewer than three independent DNS answers; no publisher lookup"};
        }
        String retired = retired(record, binding, key, validate);
        if (retired != null) return new String[]{Sdpp.UNABLE_TO_VERIFY, retired};
        if (secure) return new String[]{Sdpp.VERIFIED_DNSSEC, "Enclosed key matches the DNSSEC-authenticated key record"};
        if (!options.witness().ids().isEmpty()) {
            var result = lk.publicRecord = Witness.check(record, key.line(), options.witness());
            if (result.conflict() != null) return new String[]{Sdpp.UNABLE_TO_VERIFY,
                    "Newest public record differs from DNS at " + java.time.Instant.ofEpochSecond(result.conflict())};
            if (result.onRecordSince() != null) return new String[]{Sdpp.VERIFIED_PUBLIC_RECORD,
                    "Three resolvers agree and dated captures corroborate the key"};
        }
        if (confirm == null) return new String[]{Sdpp.VERIFIED_DNS, "Three independent resolvers agree on the key record"};
        if (!fetch(record, lk, confirm, counters)) {
            return new String[]{"Unable to verify", "Publisher HTTPS key file unavailable: " + lk.fetchError};
        }
        if (!httpsLineMatches(lk.body, key.line())) {
            return new String[]{"Unable to verify", "Publisher HTTPS line differs from the DNS key record"};
        }
        return new String[]{"Verified (DNS + HTTPS)",
            "Enclosed key matches the DNS key record and the identical publisher HTTPS line"};
    }

    /** Fetches the publisher HTTPS key file once per owner name; false when it is unavailable. */
    private static boolean fetch(Record record, Lookup lk, BiFunction<String, String, byte[]> confirm,
                                 Counters counters) {
        if (!lk.fetched) {
            lk.fetched = true;
            counters.httpsLookups++;
            try {
                lk.body = confirm.apply(record.domain(), record.selector());
                if (lk.body == null) {
                    lk.fetchError = "no body";
                }
            } catch (RuntimeException e) {
                lk.fetchError = describe(e);
            }
        }
        return lk.fetchError == null;
    }

    /** Offline digest and signature checks of every record (no key discovery). */
    static List<OfflineResult> offline(byte[] digest, byte[] payload, String binding) {
        List<OfflineResult> results = new ArrayList<>();
        for (byte[] line : splitSidecar(payload)) {
            Record r;
            try {
                r = parse(new String(line, StandardCharsets.US_ASCII));
            } catch (SdppUnsupportedException e) {
                Record u = e.record();
                results.add(u == null ? new OfflineResult(null, null, null, null, false, e.getMessage())
                        : new OfflineResult(u.domain(), u.selector(), u.time(), u.algorithm(), false, e.getMessage()));
                continue;
            } catch (SdppFormatException e) {
                results.add(new OfflineResult(null, null, null, null, false, e.getMessage()));
                continue;
            }
            String reason;
            boolean valid = false;
            if (!MessageDigest.isEqual(r.digest(), digest)) {
                reason = "Content digest mismatch";
            } else if (!signatureValid(r, binding)) {
                reason = "Signature does not match the enclosed key";
            } else {
                valid = true;
                reason = "Signature verifies with the enclosed " + r.algorithm() + " key";
            }
            results.add(new OfflineResult(r.domain(), r.selector(), r.time(), r.algorithm(), valid, reason));
        }
        return results;
    }
}

