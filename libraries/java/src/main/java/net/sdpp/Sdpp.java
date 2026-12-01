package net.sdpp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The SDPP (Simple Domain Provenance Protocol) library API, version 0.1.0.
 *
 * <p>Every method mirrors the function of the same name in {@code libraries/API.md} and behaves like the Python
 * reference ({@code sdpp.api}). Signing never touches the network; {@link #verify}, {@link #lookupKey},
 * {@link #fetchHttpsKey} and {@link #fetchTimestamp} do.
 */
public final class Sdpp {
    /** Library version. */
    public static final String VERSION = "0.1.0";

    /** Embedded binding identifiers, in routing order. */
    public static final List<String> SUPPORTED_FORMATS;

    /** DNS-over-HTTPS resolvers by name. */
    public static final Map<String, String> RESOLVERS = Doh.RESOLVERS;

    /** The built-in public RFC 3161 TSA roots (PEM). */
    public static final String PUBLIC_TSA_ROOTS_PEM = Timestamps.PUBLIC_PEM;

    public static final String VERIFIED_DNSSEC = "Verified (DNSSEC)";
    public static final String VERIFIED_DNS_HTTPS = "Verified (DNS + HTTPS)";
    public static final String INVALID = "Invalid";
    public static final String REVOKED = "Revoked";
    public static final String UNABLE_TO_VERIFY = "Unable to verify";
    public static final String UNSIGNED = "Unsigned";

    /** All status strings, in order. */
    public static final List<String> STATUSES = List.of(VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, INVALID, REVOKED,
            UNABLE_TO_VERIFY, UNSIGNED);

    /** PBKDF2 iteration count used by {@link #exportPrivateKey(SigningKey, String)}. */
    public static final int PBKDF2_ITERATIONS = Keys.PBKDF2_ITERATIONS;

    static {
        List<String> names = new ArrayList<>();
        for (Embed.Binding b : Embed.BINDINGS) {
            names.add(b.name());
        }
        SUPPORTED_FORMATS = Collections.unmodifiableList(names);
    }

    private static final Pattern SOURCE = Pattern.compile("; u=([A-Za-z0-9_-]+); bh=");

    private Sdpp() {
    }

    // ---- 1. Keys ----

    /** A new random Ed25519 private key. */
    public static SigningKey generateKey() {
        return Keys.generate();
    }

    /** Loads a raw 32-byte seed or an unencrypted PKCS#8 PEM. */
    public static SigningKey loadPrivateKey(byte[] data) {
        return Keys.load(data, null);
    }

    /** Loads a raw seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM (UTF-8 passphrase). */
    public static SigningKey loadPrivateKey(byte[] data, String passphrase) {
        return Keys.load(data, passphrase == null ? null : passphrase.getBytes(StandardCharsets.UTF_8));
    }

    /** Loads a raw seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM. */
    public static SigningKey loadPrivateKey(byte[] data, byte[] passphrase) {
        return Keys.load(data, passphrase == null ? null : passphrase.clone());
    }

    /** Loads PEM text (see {@link #loadPrivateKey(byte[], String)}). */
    public static SigningKey loadPrivateKey(String pem, String passphrase) {
        return loadPrivateKey(ascii(pem), passphrase);
    }

    /** Unencrypted PKCS#8 PEM text. */
    public static String exportPrivateKey(SigningKey key) {
        return Keys.export(key, null);
    }

    /** PKCS#8 PEM; PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC when a passphrase is given. */
    public static String exportPrivateKey(SigningKey key, String passphrase) {
        return Keys.export(key, passphrase == null ? null : passphrase.getBytes(StandardCharsets.UTF_8));
    }

    /** Like {@link #exportPrivateKey(SigningKey, String)} with a byte passphrase. */
    public static String exportPrivateKey(SigningKey key, byte[] passphrase) {
        return Keys.export(key, passphrase == null ? null : passphrase.clone());
    }

    /** The raw 32-byte Ed25519 public key. */
    public static byte[] publicKey(SigningKey key) {
        return key.publicKey();
    }

    /** {@code <selector>._sdpp.<domain>}, validated like {@code core.owner}. */
    public static String dnsName(String domain, String selector) {
        return Core.owner(domain, selector);
    }

    /** {@code v=SDPP1; k=ed25519; p=<Base64>}. */
    public static String dnsTxtRecord(byte[] publicKey) {
        return Core.KEY_PREFIX + Core.b64(keyBytes(publicKey));
    }

    /** {@code v=SDPP1; k=ed25519; p=} (full revocation of a selector). */
    public static String revocationTxtRecord() {
        return Core.KEY_PREFIX;
    }

    /** {@code https://<domain>/.well-known/sdpp/<selector>.txt}. */
    public static String httpsKeyUrl(String domain, String selector) {
        Core.owner(domain, selector);
        return "https://" + domain + "/.well-known/sdpp/" + selector + ".txt";
    }

    /** The body to serve at {@link #httpsKeyUrl}: Base64 key + LF. */
    public static String httpsKeyFile(byte[] publicKey) {
        return Core.b64(keyBytes(publicKey)) + "\n";
    }

    private static byte[] keyBytes(byte[] publicKey) {
        if (publicKey == null || publicKey.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte Ed25519 public key");
        }
        return publicKey.clone();
    }

    // ---- 2. Signing ----

    /** A detached sidecar (record + LF) with default options. */
    public static byte[] signDetached(byte[] content, String domain, String selector, SigningKey key) {
        return signDetached(content, domain, selector, key, SignOptions.defaults());
    }

    /**
     * A detached sidecar (record + LF) over SHA-256 of {@code content}; option {@code existingSidecar} lines are kept
     * and the new record appended. Uses options {@code source}, {@code time} and {@code existingSidecar}.
     */
    public static byte[] signDetached(byte[] content, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        byte[] existing = options.existingSidecar();
        List<byte[]> lines = existing != null ? Core.splitSidecar(existing) : List.of();
        byte[] record = Core.sign(Core.sha256(content), key, domain, selector, options.timeOrNow(), options.source());
        Bytes.Builder out = new Bytes.Builder();
        for (byte[] line : lines) {
            out.add(line).add('\n');
        }
        byte[] sidecar = out.add(record).toByteArray();
        Core.splitSidecar(sidecar);
        return sidecar;
    }

    /** The file with the record embedded, with default options. */
    public static byte[] signEmbedded(byte[] data, String domain, String selector, SigningKey key) {
        return signEmbedded(data, domain, selector, key, SignOptions.defaults());
    }

    /**
     * The file with the record embedded (appended to any existing embedded payload). Uses options {@code source},
     * {@code time} and {@code filename}.
     */
    public static byte[] signEmbedded(byte[] data, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        return Embed.signEmbedded(data, key, domain, selector, options.timeOrNow(), options.source(),
                options.filename());
    }

    /** Embeds when possible, otherwise produces a detached sidecar (default options). */
    public static SignResult signFile(byte[] data, String domain, String selector, SigningKey key) {
        return signFile(data, domain, selector, key, SignOptions.defaults());
    }

    /** Embeds when possible (option {@code embed}, default true), otherwise produces a detached sidecar. */
    public static SignResult signFile(byte[] data, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        long when = options.timeOrNow();
        if (options.embed()) {
            try {
                byte[] signed = Embed.signEmbedded(data, key, domain, selector, when, options.source(),
                        options.filename());
                return new SignResult("embedded", detectFormat(data, options.filename()), signed, null);
            } catch (SdppFormatException e) {
                // fall back to a detached sidecar
            }
        }
        byte[] sidecar = signDetached(data, domain, selector, key,
                SignOptions.builder().source(options.source()).time(when).build());
        return new SignResult("detached", null, data.clone(), sidecar);
    }

    /** Signs every file in a folder that lacks a current signature, embedding when possible. */
    public static List<Path> signFolder(Path folder, String domain, String selector, SigningKey key) {
        return signFolder(folder, domain, selector, key, true);
    }

    /**
     * Signs every file in {@code folder} (recursively) that lacks a current signature from domain/selector, like
     * {@code sdpp sign-folder}. Returns the written files (embedded files and sidecars).
     */
    public static List<Path> signFolder(Path folder, String domain, String selector, SigningKey key, boolean embed) {
        try {
            return FolderSigner.sign(folder, key, domain, selector, embed);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ---- 3. Inspecting ----

    /** The embedded binding identifier for a file, or null. */
    public static String detectFormat(byte[] data) {
        return detectFormat(data, null);
    }

    /** The embedded binding identifier for a file (filename routes text formats), or null. */
    public static String detectFormat(byte[] data, String filename) {
        Embed.Binding binding = Embed.detect(data, filename);
        return binding == null ? null : binding.name();
    }

    /** {@code C} and the embedded payload, or null if the file is not a supported container. */
    public static Extracted extractEmbedded(byte[] data) {
        return extractEmbedded(data, null);
    }

    /** {@code C} and the embedded payload, or null if the file is not a supported container. */
    public static Extracted extractEmbedded(byte[] data, String filename) {
        Embed.Found found = Embed.extract(data, filename);
        return found == null ? null : new Extracted(found.binding(), found.content(), found.payload());
    }

    /** The exact signed bytes {@code C} (the file without its SDPP block). */
    public static byte[] stripEmbedded(byte[] data) {
        return stripEmbedded(data, null);
    }

    /** The exact signed bytes {@code C} (the file without its SDPP block). */
    public static byte[] stripEmbedded(byte[] data, String filename) {
        Embed.Found found = Embed.extract(data, filename);
        if (found == null || found.payload() == null) {
            throw new SdppFormatException("No embedded SDPP signature found");
        }
        return found.content();
    }

    /** Parses one record line with the strict SDPP grammar. */
    public static Record parseRecord(String line) {
        Core.Parsed r = Core.parse(line);
        Matcher m = SOURCE.matcher(r.unsigned());
        String source = null;
        if (m.find()) {
            source = new String(Base64.getUrlDecoder().decode(m.group(1)), StandardCharsets.US_ASCII);
        }
        return new Record(r.domain(), r.selector(), r.publicKey(), r.timestamp(), r.digest(), r.signature(), source,
                List.copyOf(r.tokens()), r.unsigned());
    }

    /** Parses one ASCII record line with the strict SDPP grammar. */
    public static Record parseRecord(byte[] line) {
        return parseRecord(asciiText(line));
    }

    /** The record lines of a detached sidecar (strict framing). */
    public static List<String> parseSidecar(byte[] data) {
        List<String> out = new ArrayList<>();
        for (byte[] line : Core.splitSidecar(data)) {
            out.add(new String(line, StandardCharsets.US_ASCII));
        }
        return Collections.unmodifiableList(out);
    }

    // ---- 4. Verifying ----

    private record Target(String binding, byte[] content, byte[] payload) {
    }

    private static Target signedTarget(byte[] data, byte[] sidecar, String filename) {
        if (sidecar != null) {
            return new Target("detached", data, sidecar);
        }
        Embed.Found found = Embed.extract(data, filename);
        if (found != null && found.payload() != null) {
            return new Target(found.binding(), found.content(), found.payload());
        }
        return new Target("detached", data, null);
    }

    /** Offline digest and strict signature checks of the embedded signature (no domain authorization). */
    public static List<OfflineResult> verifyOffline(byte[] data) {
        return verifyOffline(data, VerifyOptions.defaults());
    }

    /**
     * Checks digests and strict Ed25519 signatures without any network access; says nothing about domain
     * authorization. Uses options {@code sidecar} and {@code filename}.
     */
    public static List<OfflineResult> verifyOffline(byte[] data, VerifyOptions options) {
        Target t = signedTarget(data, options.sidecar(), options.filename());
        if (t.payload() == null) {
            return List.of();
        }
        byte[] digest = Core.sha256(t.content());
        List<OfflineResult> results = new ArrayList<>();
        for (byte[] line : Core.splitSidecar(t.payload())) {
            Core.Parsed r;
            try {
                r = Core.parse(new String(line, StandardCharsets.US_ASCII));
            } catch (SdppFormatException | SdppUnsupportedException e) {
                results.add(new OfflineResult(null, null, null, false, e.getMessage()));
                continue;
            }
            String reason;
            boolean valid = false;
            if (!Arrays.equals(r.digest(), digest)) {
                reason = "Content digest mismatch";
            } else if (!Core.strictVerify(r.publicKey(), r.signature(), Core.message(r.unsigned(), t.binding()))) {
                reason = "Signature does not match the enclosed key";
            } else {
                valid = true;
                reason = "Signature verifies with the enclosed key";
            }
            results.add(new OfflineResult(r.domain(), r.selector(), r.timestamp(), valid, reason));
        }
        return Collections.unmodifiableList(results);
    }

    /** Full verification of the embedded signature with default options. */
    public static Report verify(byte[] data) {
        return verify(data, VerifyOptions.defaults());
    }

    /**
     * The full SDPP verification procedure, like {@code sdpp verify}: the {@code sidecar} if given, otherwise the
     * embedded signature, otherwise {@code Unsigned}.
     */
    public static Report verify(byte[] data, VerifyOptions options) {
        String resolver = resolverName(options.resolver());
        Core.Validator validate = options.tsaRoots() == null ? null : Timestamps.validator(options.tsaRoots());
        Function<String, Answer> resolve = options.lookupTxt() != null ? options.lookupTxt()
                : name -> Doh.lookup(name, resolver);
        BiFunction<String, String, byte[]> confirm = options.fetchHttpsKey() != null ? options.fetchHttpsKey()
                : Doh::publisherKey;
        Target t;
        try {
            t = signedTarget(data, options.sidecar(), options.filename());
        } catch (SdppFormatException e) {
            String status = e instanceof SdppProfileException ? UNABLE_TO_VERIFY : INVALID;
            return new Report("detached", List.of(new Result(status, e.getMessage(), null, null, null, null)), 0, 0);
        }
        return Core.verify(Core.sha256(t.content()), t.payload(), resolve, confirm, validate, t.binding());
    }

    /** DNS-over-HTTPS TXT lookup at {@link #dnsName} with DNSSEC state, using the Cloudflare resolver. */
    public static Answer lookupKey(String domain, String selector) {
        return lookupKey(domain, selector, "cloudflare");
    }

    /** DNS-over-HTTPS TXT lookup at {@link #dnsName} with DNSSEC state, using a resolver from {@link #RESOLVERS}. */
    public static Answer lookupKey(String domain, String selector, String resolver) {
        String name = Core.owner(domain, selector);
        return Doh.lookup(name, resolverName(resolver));
    }

    /** The 32-byte key served at {@link #httpsKeyUrl} (no redirects, size-bounded). */
    public static byte[] fetchHttpsKey(String domain, String selector) {
        return Doh.publisherKey(domain, selector);
    }

    /** True when the report has at least one record and every record is a Verified status. */
    public static boolean isVerified(Report report) {
        return !report.records().isEmpty() && report.records().stream()
                .allMatch(r -> r.status().equals(VERIFIED_DNSSEC) || r.status().equals(VERIFIED_DNS_HTTPS));
    }

    /** SDPP's strict Ed25519 check of a raw message (extension). */
    public static boolean strictVerify(byte[] publicKey, byte[] signature, byte[] message) {
        return Core.strictVerify(publicKey.clone(), signature.clone(), message.clone());
    }

    private static String resolverName(String name) {
        if (name == null || !RESOLVERS.containsKey(name)) {
            throw new IllegalArgumentException("Unknown resolver " + pyRepr(name) + "; expected one of "
                    + String.join(", ", RESOLVERS.keySet()));
        }
        return name;
    }

    private static String pyRepr(String s) {
        if (s == null) {
            return "None";
        }
        String quote = s.contains("'") && !s.contains("\"") ? "\"" : "'";
        StringBuilder out = new StringBuilder(quote);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || String.valueOf(c).equals(quote)) {
                out.append('\\').append(c);
            } else if (c == '\n') {
                out.append("\\n");
            } else if (c == '\r') {
                out.append("\\r");
            } else if (c == '\t') {
                out.append("\\t");
            } else if (c < 0x20 || c == 0x7f) {
                out.append(String.format("\\x%02x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append(quote).toString();
    }

    // ---- 5. RFC 3161 timestamps ----

    private record StampTarget(List<byte[]> lines, int index, Core.Parsed parsed, Embed.Found embedded) {
    }

    private static StampTarget timestampTarget(byte[] target, String record, String filename) {
        Embed.Found embedded = null;
        String binding = "detached";
        List<byte[]> lines;
        boolean sidecarName = filename != null && filename.toLowerCase(Locale.ROOT).endsWith(".sdpp");
        if (!sidecarName && Embed.detect(target, filename) != null) {
            Embed.Found found = Embed.extract(target, filename);
            if (found == null || found.payload() == null) {
                throw new IllegalArgumentException("No embedded SDPP signature found");
            }
            lines = Core.splitSidecar(found.payload());
            binding = found.binding();
            embedded = found;
        } else {
            lines = Core.splitSidecar(target);
        }
        int i = selectRecord(record, lines.size());
        Core.Parsed parsed = Core.parse(new String(lines.get(i), StandardCharsets.US_ASCII));
        if (embedded != null && !Arrays.equals(parsed.digest(), Core.sha256(embedded.content()))) {
            throw new IllegalArgumentException("Selected record digest does not match embedded file content");
        }
        if (!Core.strictVerify(parsed.publicKey(), parsed.signature(), Core.message(parsed.unsigned(), binding))) {
            throw new IllegalArgumentException("Selected record has an invalid signature");
        }
        return new StampTarget(lines, i, parsed, embedded);
    }

    static int selectRecord(String spec, int count) {
        if (spec.equals("last")) {
            return count - 1;
        }
        Long n = pyInt(spec);
        if (n == null) {
            throw new IllegalArgumentException("--record must be a positive integer or 'last'");
        }
        if (n < 1 || n > count) {
            throw new IllegalArgumentException("--record must identify a line in the supplied signature (starting at 1)");
        }
        return (int) (n - 1);
    }

    /** Python {@code int(str)} for base 10, or null when it would raise ValueError. */
    private static Long pyInt(String spec) {
        String s = spec.strip();
        int i = 0;
        boolean negative = false;
        if (!s.isEmpty() && (s.charAt(0) == '+' || s.charAt(0) == '-')) {
            negative = s.charAt(0) == '-';
            i = 1;
        }
        if (i >= s.length()) {
            return null;
        }
        java.math.BigInteger value = java.math.BigInteger.ZERO;
        boolean lastUnderscore = true;
        for (int k = i; k < s.length(); ) {
            int cp = s.codePointAt(k);
            k += Character.charCount(cp);
            if (cp == '_') {
                if (lastUnderscore) {
                    return null;
                }
                lastUnderscore = true;
                continue;
            }
            int d = Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER ? Character.digit(cp, 10) : -1;
            if (d < 0) {
                return null;
            }
            value = value.multiply(java.math.BigInteger.TEN).add(java.math.BigInteger.valueOf(d));
            lastUnderscore = false;
        }
        if (lastUnderscore) {
            return null;
        }
        if (negative) {
            value = value.negate();
        }
        if (value.compareTo(java.math.BigInteger.valueOf(Long.MAX_VALUE)) > 0) {
            return Long.MAX_VALUE;
        }
        if (value.compareTo(java.math.BigInteger.valueOf(Long.MIN_VALUE)) < 0) {
            return Long.MIN_VALUE;
        }
        return value.longValue();
    }

    /** A DER RFC 3161 TimeStampReq over the first record's 64 signature bytes. */
    public static byte[] timestampRequest(byte[] target) {
        return timestampRequest(target, TimestampOptions.defaults());
    }

    /** A DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes (options {@code record}, {@code filename}). */
    public static byte[] timestampRequest(byte[] target, TimestampOptions options) {
        StampTarget t = timestampTarget(target, options.record(), options.filename());
        return Timestamps.request(t.parsed().signature());
    }

    /** POSTs a TimeStampReq to a TSA (30-second timeout, no redirects) and returns its TimeStampResp bytes. */
    public static byte[] fetchTimestamp(String url, byte[] request) {
        return fetchTimestamp(url, request, Duration.ofSeconds(30));
    }

    /** POSTs a TimeStampReq to a TSA (no redirects) and returns its TimeStampResp bytes. */
    public static byte[] fetchTimestamp(String url, byte[] request, Duration timeout) {
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            throw new IllegalArgumentException("Expected an HTTP(S) TSA URL");
        }
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout)
                .build();
        HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(timeout)
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .POST(HttpRequest.BodyPublishers.ofByteArray(request)).build();
        HttpResponse<byte[]> res;
        try {
            res = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UncheckedIOException(new IOException("interrupted", e));
        }
        if (res.statusCode() != 200) {
            throw new SdppEvidenceException("TSA returned HTTP " + res.statusCode());
        }
        if (res.body().length > Core.MAX_RECORD) {
            throw new SdppEvidenceException("TSA response exceeds 32768 bytes");
        }
        return res.body();
    }

    /** Like {@link #timestampAttach(byte[], byte[], byte[], List, TimestampOptions)} for the first record. */
    public static byte[] timestampAttach(byte[] target, byte[] request, byte[] response, List<X509Certificate> tsaRoots) {
        return timestampAttach(target, request, response, tsaRoots, TimestampOptions.defaults());
    }

    /** Like {@link #timestampAttach(byte[], byte[], byte[], List, TimestampOptions)} with PEM text or {@code public}. */
    public static byte[] timestampAttach(byte[] target, byte[] request, byte[] response, String tsaRoots,
                                         TimestampOptions options) {
        return timestampAttach(target, request, response, roots(tsaRoots), options);
    }

    /**
     * Validates a TSA response against the request and TSA roots, appends {@code ; tst=<token>} to the selected
     * record and returns the new sidecar or embedded file bytes.
     */
    public static byte[] timestampAttach(byte[] target, byte[] request, byte[] response, List<X509Certificate> tsaRoots,
                                         TimestampOptions options) {
        StampTarget t = timestampTarget(target, options.record(), options.filename());
        byte[] token = Timestamps.responseToken(response, request, t.parsed().signature());
        Timestamps.validator(roots(tsaRoots)).validate(token, t.parsed().signature());
        List<byte[]> lines = new ArrayList<>(t.lines());
        byte[] line = Bytes.concat(lines.get(t.index()), ascii("; tst=" + Core.b64(token)));
        if (line.length > Core.MAX_RECORD) {
            throw new IllegalArgumentException("Timestamp would exceed the 32768-byte record limit");
        }
        Core.parse(new String(line, StandardCharsets.US_ASCII));
        lines.set(t.index(), line);
        Bytes.Builder out = new Bytes.Builder();
        for (byte[] l : lines) {
            out.add(l).add('\n');
        }
        byte[] payload = out.toByteArray();
        if (t.embedded() == null) {
            return payload;
        }
        Embed.Binding binding = Embed.detect(target, options.filename());
        byte[] data = binding.insert().insert(t.embedded().content(), payload);
        Embed.Found check = Embed.extract(data, options.filename());
        if (check == null || !Arrays.equals(check.content(), t.embedded().content())
                || !Arrays.equals(check.payload(), payload)) {
            throw new IllegalArgumentException("Timestamped embedded signature did not round-trip");
        }
        return data;
    }

    /** Validates one RFC 3161 token for one 64-byte SDPP signature against TSA roots. */
    public static TimestampProof verifyTimestamp(byte[] token, byte[] signature, List<X509Certificate> tsaRoots) {
        return Timestamps.validator(roots(tsaRoots)).validate(token, signature);
    }

    /** Like {@link #verifyTimestamp(byte[], byte[], List)} with PEM text or the string {@code public}. */
    public static TimestampProof verifyTimestamp(byte[] token, byte[] signature, String tsaRoots) {
        return verifyTimestamp(token, signature, roots(tsaRoots));
    }

    /** Parses a PEM bundle of TSA root certificates (error if empty). */
    public static List<X509Certificate> loadTsaRoots(byte[] pem) {
        return Timestamps.loadRoots(pem);
    }

    /** Parses a PEM bundle of TSA root certificates (error if empty). */
    public static List<X509Certificate> loadTsaRoots(String pem) {
        return Timestamps.loadRoots(ascii(pem));
    }

    private static List<X509Certificate> roots(String pemOrPublic) {
        if (pemOrPublic == null) {
            throw new IllegalArgumentException("No TSA trust anchor supplied");
        }
        return pemOrPublic.equals("public") ? Timestamps.publicRoots() : loadTsaRoots(pemOrPublic);
    }

    private static List<X509Certificate> roots(List<X509Certificate> roots) {
        if (roots == null || roots.isEmpty()) {
            throw new IllegalArgumentException("No TSA trust anchor supplied");
        }
        return List.copyOf(roots);
    }

    private static byte[] ascii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) {
                throw new IllegalArgumentException("Expected ASCII text");
            }
        }
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static String asciiText(byte[] b) {
        for (byte x : b) {
            if (x < 0) {
                throw new IllegalArgumentException("Expected ASCII text");
            }
        }
        return new String(b, StandardCharsets.US_ASCII);
    }

    /** Port of {@code cli.sign_folder}. */
    private static final class FolderSigner {
        private FolderSigner() {
        }

        static List<Path> sign(Path folder, SigningKey key, String domain, String selector, boolean embedFiles)
                throws IOException {
            if (!Files.isDirectory(folder)) {
                throw new IllegalArgumentException(folder + " is not a folder");
            }
            byte[] mine = ascii("; d=" + domain + "; s=" + selector + "; ");
            long now = System.currentTimeMillis() / 1000;
            List<Path> written = new ArrayList<>();
            List<Path> files;
            try (Stream<Path> walk = Files.walk(folder)) {
                files = new ArrayList<>(walk.filter(Files::isRegularFile).toList());
            }
            files.sort(FolderSigner::compare);
            for (Path path : files) {
                String name = path.getFileName().toString();
                if (name.endsWith(".sdpp") || dotted(folder.relativize(path))) {
                    continue;
                }
                byte[] data = Files.readAllBytes(path);
                Embed.Found found = null;
                if (embedFiles) {
                    try {
                        found = Embed.extract(data, name);
                    } catch (SdppFormatException e) {
                        warn(path + ": " + e.getMessage() + "; using a .sdpp sidecar instead");
                    }
                }
                Path sidecar = path.resolveSibling(name + ".sdpp");
                if (found != null) {
                    byte[] contentDigest = Core.sha256(found.content());
                    List<byte[]> lines = orEmpty(currentRecords(found.payload(), contentDigest));
                    if (lines.stream().anyMatch(l -> Bytes.contains(l, mine))) {
                        continue;
                    }
                    Bytes.Builder payload = new Bytes.Builder();
                    for (byte[] l : lines) {
                        payload.add(l).add('\n');
                    }
                    byte[] line = Core.signLine(contentDigest, key, domain, selector, now, null, found.binding());
                    byte[] signed = null;
                    Embed.Found check = null;
                    try {
                        Embed.Binding binding = Embed.detect(data, name);
                        signed = binding.insert().insert(found.content(), payload.add(line).add('\n').toByteArray());
                        check = Embed.extract(signed, name);
                    } catch (SdppFormatException e) {
                        warn(path + ": " + e.getMessage() + "; using a .sdpp sidecar instead");
                        signed = null;
                    }
                    if (signed != null) {
                        if (check == null || !Arrays.equals(check.content(), found.content())) {
                            throw new IllegalArgumentException(path + ": embedded signature did not round-trip");
                        }
                        Files.write(path, signed);
                        if (Files.exists(sidecar)) {
                            List<byte[]> prior = currentRecords(Files.readAllBytes(sidecar), contentDigest);
                            if (prior == null || prior.stream().allMatch(l -> Bytes.contains(l, mine))) {
                                Files.delete(sidecar);
                            } else {
                                warn(sidecar + " has other domains' signatures; keeping it alongside embedded " + path);
                            }
                        }
                        written.add(path);
                        continue;
                    }
                }
                byte[] contentDigest = Core.sha256(data);
                byte[] existing = Files.exists(sidecar) ? Files.readAllBytes(sidecar) : null;
                List<byte[]> lines = orEmpty(currentRecords(existing, contentDigest));
                if (lines.stream().anyMatch(l -> Bytes.contains(l, mine))) {
                    continue;
                }
                byte[] record = Core.sign(contentDigest, key, domain, selector, now, null);
                Bytes.Builder out = new Bytes.Builder();
                for (byte[] l : lines) {
                    out.add(l).add('\n');
                }
                Files.write(sidecar, out.add(record).toByteArray());
                written.add(sidecar);
            }
            return written;
        }

        private static List<byte[]> orEmpty(List<byte[]> lines) {
            return lines == null || lines.isEmpty() ? List.of() : lines;
        }

        /** Port of {@code cli._current_records}: null unless every record parses and matches the digest. */
        static List<byte[]> currentRecords(byte[] payload, byte[] digest) {
            if (payload == null) {
                return null;
            }
            try {
                List<byte[]> lines = Core.splitSidecar(payload);
                for (byte[] line : lines) {
                    if (!Arrays.equals(Core.parse(new String(line, StandardCharsets.US_ASCII)).digest(), digest)) {
                        return null;
                    }
                }
                return lines;
            } catch (SdppFormatException | SdppUnsupportedException e) {
                return null;
            }
        }

        private static boolean dotted(Path relative) {
            for (Path part : relative) {
                if (part.toString().startsWith(".")) {
                    return true;
                }
            }
            return false;
        }

        private static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase(Locale.ROOT)
                .startsWith("windows");

        /** Python pathlib ordering: compare parts (case-insensitively on Windows). */
        private static int compare(Path a, Path b) {
            int n = Math.min(a.getNameCount(), b.getNameCount());
            for (int i = 0; i < n; i++) {
                String x = a.getName(i).toString();
                String y = b.getName(i).toString();
                if (WINDOWS) {
                    x = x.toLowerCase(Locale.ROOT);
                    y = y.toLowerCase(Locale.ROOT);
                }
                int c = x.compareTo(y);
                if (c != 0) {
                    return c;
                }
            }
            return Integer.compare(a.getNameCount(), b.getNameCount());
        }

        private static void warn(String message) {
            System.err.println("warning: " + message);
        }
    }
}
