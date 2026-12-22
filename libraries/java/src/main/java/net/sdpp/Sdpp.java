package net.sdpp;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The SDPP (Simple Domain Provenance Protocol) library API, version 0.3.0 (post-quantum: pure ML-DSA, SHA-512).
 *
 * <p>Every method mirrors the function of the same name in {@code libraries/API.md}. Signing never touches the
 * network; {@link #verify}, {@link #lookupKey}, {@link #fetchHttpsKey}, {@link #fetchTimestamp} and
 * {@link #fetchHistory} do. Requires Java 25+ (JDK ML-DSA, JEP 497).
 */
public final class Sdpp {
    /** Library version. */
    public static final String VERSION = "0.3.0";

    /** Registry names of the supported signature algorithms, default first. */
    public static final List<String> ALGORITHMS = List.of("mldsa87", "mldsa65");

    /** The algorithm of {@link #generateKey()}. */
    public static final String DEFAULT_ALGORITHM = "mldsa87";

    /** Embedded binding identifiers, in routing order. */
    public static final List<String> SUPPORTED_FORMATS;

    /** DNS-over-HTTPS resolvers by name. */
    public static final Map<String, String> RESOLVERS = Doh.RESOLVERS;

    /** The tools' default RFC 3161 TSAs, in order (the protocol names no TSA). */
    public static final List<String> DEFAULT_TSA_URLS = List.of("http://timestamp.digicert.com",
            "https://timestamp.sectigo.com");

    /** The built-in public RFC 3161 TSA roots (PEM). */
    public static final String PUBLIC_TSA_ROOTS_PEM = Timestamps.PUBLIC_PEM;
    /** Version of the built-in timestamp trust anchors. */
    public static final String PUBLIC_TSA_ROOTS_VERSION = "2026-12-19";

    public static final String VERIFIED_DNSSEC = "Verified (DNSSEC)";
    public static final String VERIFIED_DNS = "Verified (DNS, 3 resolvers)";
    public static final String VERIFIED_PUBLIC_RECORD = "Verified (DNS + public record)";
    public static final String VERIFIED_DNS_HTTPS = "Verified (DNS + HTTPS)";
    public static final String INVALID = "Invalid";
    public static final String REVOKED = "Revoked";
    public static final String UNABLE_TO_VERIFY = "Unable to verify";
    public static final String UNSIGNED = "Unsigned";

    /** All status strings, in order. */
    public static final List<String> STATUSES = List.of(VERIFIED_DNSSEC, VERIFIED_PUBLIC_RECORD, VERIFIED_DNS,
            VERIFIED_DNS_HTTPS, INVALID, REVOKED,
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

    private Sdpp() {
    }

    // ---- 1. Keys ----

    /** A new random {@code mldsa87} private key. */
    public static SigningKey generateKey() {
        return Keys.generate(DEFAULT_ALGORITHM);
    }

    /** A new random private key for {@code mldsa87} or {@code mldsa65}; any other name is an error. */
    public static SigningKey generateKey(String algorithm) {
        if (algorithm == null) {
            throw new IllegalArgumentException("Unknown algorithm None; expected one of mldsa87, mldsa65");
        }
        return Keys.generate(algorithm);
    }

    /** Loads an unencrypted PKCS#8 PEM ({@code seed} or {@code both} form, RFC 9881). */
    public static SigningKey loadPrivateKey(byte[] data) {
        return Keys.load(data, null);
    }

    /** Loads an unencrypted or encrypted (PBES2) PKCS#8 PEM; the passphrase is UTF-8 encoded. */
    public static SigningKey loadPrivateKey(byte[] data, String passphrase) {
        return Keys.load(data, passphrase == null ? null : passphrase.getBytes(StandardCharsets.UTF_8));
    }

    /** Loads an unencrypted or encrypted (PBES2) PKCS#8 PEM. */
    public static SigningKey loadPrivateKey(byte[] data, byte[] passphrase) {
        return Keys.load(data, passphrase == null ? null : passphrase.clone());
    }

    /** Loads PEM text (see {@link #loadPrivateKey(byte[], String)}). */
    public static SigningKey loadPrivateKey(String pem, String passphrase) {
        return loadPrivateKey(ascii(pem), passphrase);
    }

    /** Unencrypted seed-only PKCS#8 PEM text. */
    public static String exportPrivateKey(SigningKey key) {
        return Keys.export(key, null);
    }

    /**
     * Seed-only PKCS#8 PEM; with a passphrase {@code ENCRYPTED PRIVATE KEY}, PBES2 / PBKDF2-HMAC-SHA256 (600,000
     * iterations, 16-byte random salt) / AES-256-CBC.
     */
    public static String exportPrivateKey(SigningKey key, String passphrase) {
        return Keys.export(key, passphrase == null ? null : passphrase.getBytes(StandardCharsets.UTF_8));
    }

    /** Like {@link #exportPrivateKey(SigningKey, String)} with a byte passphrase. */
    public static String exportPrivateKey(SigningKey key, byte[] passphrase) {
        return Keys.export(key, passphrase == null ? null : passphrase.clone());
    }

    /** {@code mldsa87} or {@code mldsa65}. */
    public static String keyAlgorithm(SigningKey key) {
        return key.algorithm();
    }

    /** {@code mldsa65} or {@code mldsa87}, from the length of a raw public key (1952 or 2592 octets). */
    public static String keyAlgorithm(byte[] publicKey) {
        return Core.publicKeyAlg(publicKey).name();
    }

    /** The raw ML-DSA public key (1952 or 2592 octets). */
    public static byte[] publicKey(SigningKey key) {
        return key.publicKey();
    }

    /** {@code Base64(SHA-512(publicKey))}, the {@code ph} value of the DNS key record (88 characters). */
    public static String keyFingerprint(byte[] publicKey) {
        Core.publicKeyAlg(publicKey);
        return Core.b64(Core.sha512(publicKey));
    }

    /** {@code <selector>._sdpp.<domain>}, with strict label validation. */
    public static String dnsName(String domain, String selector) {
        return Core.owner(domain, selector);
    }

    /** {@code v=SDPP1; a=<algorithm>; ph=<keyFingerprint>}. */
    public static String dnsTxtRecord(byte[] publicKey) {
        return Core.keyRecordLine(publicKey);
    }

    /**
     * {@code v=SDPP1; a=<algorithm>; ph=<keyFingerprint>}, then {@code ; na=<notAfter>} when {@code notAfter} is not
     * null: the key's retirement cutoff in Unix seconds, from 0 to 253402300799 ({@link IllegalArgumentException}
     * otherwise). A record signed by a key whose record has {@code na} verifies only with a trusted RFC 3161 timestamp
     * whose upper bound (genTime plus accuracy) is at or before the cutoff.
     */
    public static String dnsTxtRecord(byte[] publicKey, Long notAfter) {
        return Core.keyRecordLine(publicKey, notAfter);
    }

    /** {@code v=SDPP1; a=mldsa87; ph=} (revocation of a selector). */
    public static String revocationTxtRecord() {
        return revocationTxtRecord(DEFAULT_ALGORITHM);
    }

    /** {@code v=SDPP1; a=<algorithm>; ph=} (revocation of a selector). */
    public static String revocationTxtRecord(String algorithm) {
        return "v=SDPP1; a=" + Keys.algorithm(algorithm == null ? DEFAULT_ALGORITHM : algorithm).name() + "; ph=";
    }

    /** {@code https://<domain>/.well-known/sdpp/<selector>.txt}. */
    public static String httpsKeyUrl(String domain, String selector) {
        Core.owner(domain, selector);
        return "https://" + domain + "/.well-known/sdpp/" + selector + ".txt";
    }

    /** The body to serve at {@link #httpsKeyUrl}: {@link #dnsTxtRecord} + LF, byte-identical to the DNS line. */
    public static String httpsKeyFile(byte[] publicKey) {
        return dnsTxtRecord(publicKey) + "\n";
    }

    /** {@link #dnsTxtRecord(byte[], Long)} + LF: the HTTPS key file of a key record with an optional {@code na}. */
    public static String httpsKeyFile(byte[] publicKey, Long notAfter) {
        return dnsTxtRecord(publicKey, notAfter) + "\n";
    }

    /** {@code https://<domain>/.well-known/sdpp/<selector>.pub}. */
    public static String publicKeyUrl(String domain, String selector) {
        Core.owner(domain, selector);
        return "https://" + domain + "/.well-known/sdpp/" + selector + ".pub";
    }

    /** {@code Base64(publicKey)} + LF: the optional discovery file at {@link #publicKeyUrl}; verifiers never use it. */
    public static String publicKeyFile(byte[] publicKey) {
        Core.publicKeyAlg(publicKey);
        return Core.b64(publicKey) + "\n";
    }

    // ---- 2. Signing ----

    /** A detached sidecar (record + LF) with default options. */
    public static byte[] signDetached(byte[] content, String domain, String selector, SigningKey key) {
        return signDetached(content, domain, selector, key, SignOptions.defaults());
    }

    /**
     * A detached sidecar (record + LF) over SHA-512 of {@code content}, binding {@code detached}. Option
     * {@code existingSidecar} keeps its lines and appends the new record (co-signature); an error if the result would
     * exceed 16 records or 1,048,576 octets. Uses options {@code source}, {@code time}, {@code deterministic},
     * {@code existingSidecar} and {@code historyPointer}.
     */
    public static byte[] signDetached(byte[] content, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        byte[] existing = options.existingSidecar();
        List<byte[]> lines = existing != null ? Core.splitSidecar(existing) : List.of();
        byte[] record = Core.sign(Core.sha512(content), key, domain, selector, options.timeOrNow(), options.source(),
                options.deterministic(), options.historyPointer(), options.witnessPointers());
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
     * The file with the record embedded (appended to any existing embedded payload); the input is never modified.
     * Uses options {@code source}, {@code time}, {@code deterministic}, {@code filename} and {@code historyPointer}.
     */
    public static byte[] signEmbedded(byte[] data, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        return Embed.signEmbedded(data, key, domain, selector, options.timeOrNow(), options.source(),
                options.filename(), options.deterministic(), options.historyPointer(), options.witnessPointers());
    }

    /** Embeds when possible, otherwise produces a detached sidecar (default options). */
    public static SignResult signFile(byte[] data, String domain, String selector, SigningKey key) {
        return signFile(data, domain, selector, key, SignOptions.defaults());
    }

    /**
     * Embeds when possible (option {@code embed}, default true); if the file is not a supported format, is outside a
     * profile, or the payload does not fit, produces a detached sidecar instead.
     */
    public static SignResult signFile(byte[] data, String domain, String selector, SigningKey key,
                                      SignOptions options) {
        long when = options.timeOrNow();
        String binding = options.embed() ? detectFormat(data, options.filename()) : null;
        if (binding != null && options.embedFor(binding)) {
            try {
                byte[] signed = Embed.signEmbedded(data, key, domain, selector, when, options.source(),
                        options.filename(), options.deterministic(), options.historyPointer(), options.witnessPointers());
                return new SignResult("embedded", binding, signed, null);
            } catch (SdppContainerException | SdppProfileException e) {
                // fall back to a detached sidecar
            }
        }
        byte[] sidecar = signDetached(data, domain, selector, key, SignOptions.builder().source(options.source())
                .time(when).deterministic(options.deterministic()).historyPointer(options.historyPointer())
                .witnessPointers(options.witnessPointers()).build());
        return new SignResult("detached", null, data.clone(), sidecar);
    }

    /** Signs every file in a folder that lacks a current signature, embedding when possible. */
    public static List<Path> signFolder(Path folder, String domain, String selector, SigningKey key) {
        return signFolder(folder, domain, selector, key, SignOptions.defaults());
    }

    /** Like {@link #signFolder(Path, String, String, SigningKey, SignOptions)} with only option {@code embed}. */
    public static List<Path> signFolder(Path folder, String domain, String selector, SigningKey key, boolean embed) {
        return signFolder(folder, domain, selector, key, SignOptions.builder().embed(embed).build());
    }

    /**
     * Signs every file in {@code folder} (recursively) that lacks a current record from domain/selector, like
     * {@code sdpp sign-folder}, and returns the written paths (the signed file when embedded in place, otherwise its
     * {@code .sdpp} sidecar), in path order (case-insensitive on Windows).
     *
     * <p>Names starting with {@code .} (files and folders) and {@code .sdpp} files are skipped, and so is a file whose
     * embedded signature already holds a current record from this signer. The records of a sidecar, and those of an
     * embedded block, are checked independently; other signers' current records are kept. With option {@code embed}
     * (default true) a supported file whose block is well formed and inside the profile, and whose sidecar holds no
     * other signer's record, is signed in place and its now-redundant sidecar deleted. Otherwise (embed false, an
     * unsupported format, a malformed or out-of-profile block, another signer's record in the sidecar, which embedding
     * would invalidate by changing the file, or a payload that does not fit) the record goes to the sidecar unless it
     * already holds one from this signer. With {@code embed}, each sidecar written for a supported file comes with a
     * warning saying why (option {@code warn}; default standard error), so a second run is silent. Uses options
     * {@code embed}, {@code time}, {@code deterministic}, {@code warn} and {@code historyPointer}.
     */
    public static List<Path> signFolder(Path folder, String domain, String selector, SigningKey key,
                                        SignOptions options) {
        try {
            return FolderSigner.sign(folder, key, domain, selector, options, options.timeOrNow(),
                    options.deterministic(), options.warn(), options.historyPointer());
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

    /**
     * Parses one record line with the strict version 1 grammar and limits. A well-framed future version or an
     * algorithm this library does not implement raises {@link SdppUnsupportedException}; anything else malformed
     * raises {@link SdppFormatException}.
     */
    public static Record parseRecord(String line) {
        return Core.parse(line);
    }

    /** Parses one ASCII record line (see {@link #parseRecord(String)}). */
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

    /** The binding, C and payload that verify selects; an unsigned file of a known format keeps its format. */
    private static Target signedTarget(byte[] data, byte[] sidecar, String filename) {
        if (sidecar != null) {
            return new Target("detached", data, sidecar);
        }
        Embed.Found found = Embed.extract(data, filename);
        if (found != null) {
            return new Target(found.binding(), found.content(), found.payload());
        }
        return new Target("detached", data, null);
    }

    /** Offline digest and signature checks of the embedded signature (no domain authorization). */
    public static List<OfflineResult> verifyOffline(byte[] data) {
        return verifyOffline(data, VerifyOptions.defaults());
    }

    /**
     * Checks digests and ML-DSA signatures with the enclosed keys without any network access; says nothing about
     * domain authorization. An unsigned file yields an empty list; malformed framing throws
     * {@link SdppFormatException}. Uses options {@code sidecar} and {@code filename}.
     */
    public static List<OfflineResult> verifyOffline(byte[] data, VerifyOptions options) {
        Target t = signedTarget(data, options.sidecar(), options.filename());
        if (t.payload() == null) {
            return List.of();
        }
        return Collections.unmodifiableList(Core.offline(Core.sha512(t.content()), t.payload(), t.binding()));
    }

    /** Full verification of the embedded signature with default options. */
    public static Report verify(byte[] data) {
        return verify(data, VerifyOptions.defaults());
    }

    /**
     * The full SDPP verification procedure, like {@code sdpp verify}: the {@code sidecar} if given, otherwise the
     * embedded signature, otherwise {@code Unsigned} (reason "No embedded signature found" for a file of a supported
     * format, else "No detached signature supplied"). Throws only for invalid options (unknown resolver or
     * algorithm); verification failures are statuses. The report's binding is {@code detached} when a sidecar is
     * given or the file is not a supported format, otherwise the detected format, also for an unsigned file or a
     * file-level failure (one {@code Invalid} result for a malformed block, {@code Unable to verify} for a signed file
     * outside its profile).
     */
    public static Report verify(byte[] data, VerifyOptions options) {
        String resolver = resolverName(options.resolver());
        Set<String> allowed = policy(options.algorithms());
        Core.Validator validate = options.tsaRoots() == null ? null : Timestamps.validator(options.tsaRoots(), options.publicTsaRoots);
        Target t;
        try {
            t = signedTarget(data, options.sidecar(), options.filename());
        } catch (SdppFormatException e) {
            String status = e instanceof SdppProfileException ? UNABLE_TO_VERIFY : INVALID;
            return new Report(failureBinding(data, options), List.of(new Result(status, e.getMessage(), null, null,
                    null, null, null)), 0, 0);
        }
        Report report = Core.verify(Core.sha512(t.content()), t.payload(), options, validate, t.binding(), allowed);
        if (report.keyLookups() == 0) return report;
        boolean builtin = options.lookupTxt() == null && options.lookupProvider() == null;
        return new Report(report.binding(), report.records(), report.keyLookups(), report.httpsLookups(),
                builtin ? "resolver" : "caller", builtin ? resolver : null);
    }

    /** The binding of a file whose signature block cannot be read: its detected format, else {@code detached}. */
    private static String failureBinding(byte[] data, VerifyOptions options) {
        if (options.sidecar() != null) {
            return "detached";
        }
        try {
            String format = detectFormat(data, options.filename());
            return format != null ? format : "detached";
        } catch (SdppFormatException e) {
            return "detached";
        }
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

    /**
     * GETs {@link #httpsKeyUrl} and returns the body: HTTPS only, no credentials, query or referrer, at most 256
     * octets, HTTP 200 and {@code text/plain}, following at most one redirect allowed by {@link #redirectAllowed}.
     */
    public static byte[] fetchHttpsKey(String domain, String selector) {
        return Doh.fetchHttpsKey(domain, selector);
    }

    /**
     * Whether the publisher HTTPS fetch may follow a redirect: status 301, 302, 307 or 308 to
     * {@code https://<alternate>/.well-known/sdpp/<selector>.txt} on the default port, where the alternate is
     * {@code www.<domain>} or {@code <domain>} without its leading {@code www.} label (at least two labels remaining);
     * no userinfo, query or fragment. A relative {@code location} is resolved against the request URL.
     */
    public static boolean redirectAllowed(String domain, String selector, int status, String location) {
        return Doh.redirectAllowed(domain, selector, status, location);
    }

    /** True when the report has at least one record and every record is a Verified status. */
    public static boolean isVerified(Report report) {
        return report != null && !report.records().isEmpty() && report.records().stream()
                .allMatch(r -> r.path() != null);
    }

    private static String resolverName(String name) {
        if (name == null || !RESOLVERS.containsKey(name)) {
            throw new IllegalArgumentException("Unknown resolver " + pyRepr(name) + "; expected one of "
                    + String.join(", ", RESOLVERS.keySet()));
        }
        return name;
    }

    /** The accepted algorithms, or null (every supported algorithm) when the policy is null or empty. */
    private static Set<String> policy(Collection<String> names) {
        if (names == null || names.isEmpty()) {
            return null;
        }
        Set<String> allowed = new HashSet<>();
        for (String n : names) {
            if (n == null || !ALGORITHMS.contains(n)) {
                throw new IllegalArgumentException("Unknown algorithm " + pyRepr(n) + "; expected one of "
                        + String.join(", ", ALGORITHMS));
            }
            allowed.add(n);
        }
        return allowed;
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

    /**
     * The record selected for timestamping.
     *
     * @param covered the decoded signature (direct token) or, with {@code renew}, the decoded last {@code tst}
     */
    private record StampTarget(List<byte[]> lines, int index, Record record, Embed.Found embedded,
                               Embed.Binding binding, byte[] covered) {
    }

    private static StampTarget timestampTarget(byte[] target, TimestampOptions options) {
        String filename = options.filename();
        Embed.Found embedded = null;
        Embed.Binding binding = null;
        String bindingName = "detached";
        List<byte[]> lines;
        boolean sidecarName = filename != null && filename.toLowerCase(Locale.ROOT).endsWith(".sdpp");
        Embed.Binding detected = Embed.detect(target, filename);
        if (!sidecarName && detected != null) {
            Embed.Found found = Embed.extract(target, filename);
            if (found == null || found.payload() == null) {
                throw new IllegalArgumentException("No embedded SDPP signature found");
            }
            lines = Core.splitSidecar(found.payload());
            bindingName = found.binding();
            embedded = found;
            binding = detected;
        } else {
            lines = Core.splitSidecar(target);
        }
        int i = selectRecord(options.record(), lines.size());
        Record record = Core.parse(new String(lines.get(i), StandardCharsets.US_ASCII));
        if (embedded != null && !Arrays.equals(record.digest(), Core.sha512(embedded.content()))) {
            throw new IllegalArgumentException("Selected record digest does not match embedded file content");
        }
        if (!Core.signatureValid(record, bindingName)) {
            throw new IllegalArgumentException("Selected record has an invalid signature");
        }
        int n = record.timestampTokens().size();
        if (n >= Core.MAX_TST) {
            throw new IllegalArgumentException("Selected record already has four timestamps");
        }
        byte[] covered = record.signature();
        if (options.renew()) {
            if (n == 0) {
                throw new IllegalArgumentException("Selected record has no timestamp to renew");
            }
            try {
                covered = Core.decode64(record.timestampTokens().get(n - 1));
            } catch (SdppFormatException e) {
                throw new IllegalArgumentException("Selected record's last timestamp is not canonical Base64", e);
            }
        }
        return new StampTarget(lines, i, record, embedded, binding, covered);
    }

    static int selectRecord(String spec, int count) {
        if (spec == null) {
            spec = "1";
        }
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

    /** A DER RFC 3161 TimeStampReq for the first record's signature. */
    public static byte[] timestampRequest(byte[] target) {
        return timestampRequest(target, TimestampOptions.defaults());
    }

    /**
     * A DER RFC 3161 TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce, certReq true) for the selected record of
     * a sidecar or embedded-signature file, after checking that record's digest (embedded) and signature. The imprint
     * covers the decoded signature or, with option {@code renew}, the record's last decoded {@code tst}. An error if
     * the record already has four {@code tst} fields. Options {@code record}, {@code filename}, {@code renew}.
     */
    public static byte[] timestampRequest(byte[] target, TimestampOptions options) {
        return Timestamps.request(timestampTarget(target, options).covered());
    }

    /** POSTs a TimeStampReq to a TSA (30-second timeout, no redirects) and returns its TimeStampResp bytes. */
    public static byte[] fetchTimestamp(String url, byte[] request) {
        return fetchTimestamp(url, request, Duration.ofSeconds(30));
    }

    /** POSTs a TimeStampReq to an HTTP(S) TSA (no redirects) and returns at most 131,072 octets of TimeStampResp. */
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
        try {
            HttpResponse<InputStream> res = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = res.body()) {
                if (res.statusCode() != 200) {
                    throw new SdppEvidenceException("TSA returned HTTP " + res.statusCode());
                }
                byte[] body = in.readNBytes(Core.MAX_LINE + 1);
                if (body.length > Core.MAX_LINE) {
                    throw new SdppEvidenceException("TSA response exceeds 131072 bytes");
                }
                return body;
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UncheckedIOException(new IOException("interrupted", e));
        } finally {
            client.close();
        }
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
     * Checks a TSA response against the request (status, nonce, imprint, policy), validates the token against the TSA
     * roots, appends {@code ; tst=<token>} to the selected record and returns the new sidecar or embedded file bytes.
     * Use the same options as for {@link #timestampRequest(byte[], TimestampOptions)}. On any error, including a broken
     * limit or a payload that no longer fits the container, the input is unchanged.
     */
    public static byte[] timestampAttach(byte[] target, byte[] request, byte[] response, List<X509Certificate> tsaRoots,
                                         TimestampOptions options) {
        StampTarget t = timestampTarget(target, options);
        byte[] token = Timestamps.responseToken(response, request, t.covered());
        Timestamps.validator(roots(tsaRoots)).validate(token, t.covered());
        List<byte[]> lines = new ArrayList<>(t.lines());
        byte[] line = Bytes.concat(lines.get(t.index()), ascii("; tst=" + Core.b64(token)));
        if (line.length > Core.MAX_LINE) {
            throw new SdppFormatException("Timestamp would exceed the 131072-octet record line limit");
        }
        Core.parse(new String(line, StandardCharsets.US_ASCII));
        lines.set(t.index(), line);
        Bytes.Builder out = new Bytes.Builder();
        for (byte[] l : lines) {
            out.add(l).add('\n');
        }
        byte[] payload = out.toByteArray();
        Core.splitSidecar(payload);
        if (t.embedded() == null) {
            return payload;
        }
        byte[] data = t.binding().insert().insert(t.embedded().content(), payload);
        Embed.Found check = Embed.extract(data, options.filename());
        if (check == null || !Arrays.equals(check.content(), t.embedded().content())
                || !Arrays.equals(check.payload(), payload)) {
            throw new IllegalArgumentException("Timestamped embedded signature did not round-trip");
        }
        return data;
    }

    /**
     * Validates one RFC 3161 token whose imprint must be SHA-512 of {@code target} (the decoded signature for a direct
     * token, the decoded preceding token for a renewal) against TSA roots. Tokens signed with ML-DSA are not supported
     * yet ({@link SdppEvidenceException}: unsupported token algorithm).
     */
    public static TimestampProof verifyTimestamp(byte[] token, byte[] target, List<X509Certificate> tsaRoots) {
        return Timestamps.validator(roots(tsaRoots)).validate(token, target).proof();
    }

    /** Like {@link #verifyTimestamp(byte[], byte[], List)} with PEM text or the string {@code public}. */
    public static TimestampProof verifyTimestamp(byte[] token, byte[] target, String tsaRoots) {
        return Timestamps.validator(roots(tsaRoots), "public".equals(tsaRoots)).validate(token, target).proof();
    }

    /** Parses a PEM bundle of TSA root certificates (error if empty). */
    public static List<X509Certificate> loadTsaRoots(byte[] pem) {
        return Timestamps.loadRoots(pem);
    }

    /** Parses a PEM bundle of TSA root certificates (error if empty). */
    public static List<X509Certificate> loadTsaRoots(String pem) {
        return Timestamps.loadRoots(ascii(pem));
    }

    // ---- 6. Key history (optional; informational) ----

    /** {@code https://<domain>/.well-known/sdpp/history/entries.txt} (the domain validates like {@link #dnsName}). */
    public static String historyUrl(String domain) {
        return KeyHistory.url(domain);
    }

    /**
     * {@code https://<domain>/.well-known/sdpp/history/submitter.pub}: the transparency log submitter's public key,
     * one OpenSSH {@code ssh-ed25519} line, optionally preceded by {@code sigsum-policy="<name>"}.
     */
    public static String historySubmitterUrl(String domain) {
        return KeyHistory.submitterUrl(domain);
    }

    /**
     * {@code https://<domain>/.well-known/sdpp/history/<index>.proof}, the log proof of entry {@code index};
     * {@link IllegalArgumentException} unless the index is from 0 to 2047.
     */
    public static String historyProofUrl(String domain, int index) {
        return KeyHistory.proofUrl(domain, index);
    }

    /**
     * GETs {@link #historyUrl} under the rules of {@link #fetchHttpsKey} (HTTPS only; no credentials, query or
     * referrer; HTTP 200 and {@code text/plain}; at most one redirect, to the same path on the alternate host that
     * {@link #redirectAllowed} accepts), at most 16,777,216 octets, and returns the body. A failure is a
     * {@link SdppDiscoveryException}. It contacts the publisher even on the DNSSEC path, so file verifiers call it
     * only after the user opts in.
     */
    public static byte[] fetchHistory(String domain) {
        return Doh.fetchHistory(domain);
    }

    /**
     * The entries of {@code entries.txt}: empty input has no entries; otherwise at most 16,777,216 octets ending in
     * LF, at most 2,048 lines, each non-empty printable ASCII of at most 131,072 octets (so CRLF is refused). An error
     * is a {@link SdppHistoryException} {@code malformed} with null index.
     */
    public static List<String> splitHistory(byte[] data) {
        return KeyHistory.split(data);
    }

    /** {@link #splitHistory(byte[])} of text, which must be ASCII. */
    public static List<String> splitHistory(String text) {
        return KeyHistory.split(text);
    }

    /**
     * One entry on its own: grammar, the entry rules and the proof of possession {@code pb}. Every failure is a
     * {@link SdppHistoryException} {@code malformed}.
     */
    public static HistoryEntry parseHistoryEntry(String line) {
        return KeyHistory.parseEntry(line);
    }

    /**
     * Checks a domain's whole history in order (the chain rules of API.md section 6). The first failure is the
     * history's only error; nothing after it is accepted. An invalid {@code domain} is a {@link SdppFormatException},
     * not a finding.
     */
    public static HistoryReport verifyHistory(List<String> lines, String domain) {
        return KeyHistory.verify(lines, domain);
    }

    /**
     * {@link #splitHistory(byte[])} then {@link #verifyHistory}; a framing error becomes a report with no entries and
     * one {@code malformed} error with null index.
     */
    public static HistoryReport readHistory(byte[] data, String domain) {
        return KeyHistory.read(data, domain);
    }

    /**
     * The one line shown beside, never instead of, the result of a record signed by {@code selector} with
     * {@code publicKey}, for example {@code Key history: key2 added 2026-03-01, endorsed by key1; 3 entries}.
     */
    public static String historyKeySummary(HistoryReport report, String selector, byte[] publicKey) {
        return KeyHistory.keySummary(report, selector, publicKey);
    }

    /**
     * For monitors: warnings ({@code selector} set, null index, sorted by selector) from comparing a valid history
     * with live key records; {@code dns} maps each selector to its key record TXT string, or null when there is none.
     * Empty for an invalid history.
     */
    public static List<HistoryFinding> compareHistoryDns(HistoryReport report, Map<String, String> dns) {
        return KeyHistory.compareDns(report, dns);
    }

    /**
     * Groups of different entries for the same domain with the same {@code prev} (rival first entries have none), in
     * order of first occurrence, each sorted in ASCII order without duplicates. Each line must parse
     * ({@link SdppHistoryException} {@code malformed} otherwise). An honest publisher never produces one.
     */
    public static List<List<String>> findHistoryForks(List<String> lines) {
        return KeyHistory.findForks(lines);
    }

    /**
     * Null when {@code current} keeps every entry of a previously seen copy {@code pinned} (it may append); otherwise
     * the first index that was rewritten or removed.
     */
    public static Integer historyDivergence(List<String> pinned, List<String> current) {
        return KeyHistory.divergence(pinned, current);
    }

    /**
     * SHA-256 of an entry line without its LF: the 32 octets logged in Sigsum. {@link IllegalArgumentException} for an
     * empty line, a line over 131,072 octets or a character outside printable ASCII; the entry is not otherwise parsed.
     */
    public static byte[] historyLogMessage(String line) {
        return KeyHistory.logMessage(line);
    }

    /**
     * {@code KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U}, the message of {@code pb} (role {@code pop}) or
     * {@code ob} (role {@code endorse}), for external signers such as an offline root key; another role is an
     * {@link IllegalArgumentException}.
     */
    public static byte[] historySigningInput(String role, String unsigned) {
        return KeyHistory.signingInput(role, unsigned);
    }

    /**
     * The {@code kh} value for records signed now ({@link SignOptions.Builder#historyPointer}): canonical Base64
     * SHA-512 of the last line. {@link IllegalArgumentException} for an empty history.
     */
    public static String historyPointer(List<String> lines) {
        return KeyHistory.pointer(lines);
    }

    /**
     * Where the record's {@code kh} places its signing in a valid history of the record's domain: a
     * {@code pointer-found} note at the matching entry, then {@code pointer-before-added} or
     * {@code pointer-after-revoked} warnings; otherwise one {@code pointer-ambiguous}, {@code pointer-malformed} or
     * {@code pointer-not-found} warning. Empty when the record has no {@code kh}, the history is invalid or the
     * domains differ.
     */
    public static List<HistoryFinding> checkHistoryPointer(HistoryReport report, Record record) {
        return KeyHistory.checkPointer(report, record);
    }

    /** {@link #historyAdd(List, String, String, SigningKey, HistoryOptions)} with default options. */
    public static String historyAdd(List<String> lines, String domain, String selector, SigningKey key) {
        return historyAdd(lines, domain, selector, key, HistoryOptions.defaults());
    }

    /**
     * The {@code add} entry (without LF) that appends {@code key} under {@code selector} to the valid history
     * {@code lines} (empty to start one), with {@code prev} = {@link #historyPointer} when {@code lines} is not empty,
     * a hedged proof of possession {@code pb} and, with an endorser, its endorsement {@code ob}. Uses options
     * {@code time}, {@code endorser}, {@code root} and {@code notAfter}. Raises {@link SdppHistoryException} rather
     * than return an entry that breaks a rule (an invalid {@code lines} raises that history's error code and index).
     */
    public static String historyAdd(List<String> lines, String domain, String selector, SigningKey key,
                                    HistoryOptions options) {
        return KeyHistory.add(lines, domain, selector, key, options);
    }

    /** {@link #historyRetire(List, String, String, long, HistoryOptions)} with default options. */
    public static String historyRetire(List<String> lines, String domain, String selector, long notAfter) {
        return historyRetire(lines, domain, selector, notAfter, HistoryOptions.defaults());
    }

    /**
     * The {@code retire} entry that sets the retirement cutoff {@code notAfter} (the key record's {@code na}) of an
     * active key; {@code a} and {@code ph} come from the history. Uses options {@code time} and {@code endorser}; a
     * key may endorse its own retirement. Unendorsed, the entry is exactly {@code U}. A selector that is not active
     * raises {@link SdppHistoryException} {@code not-active} with index {@code lines.size()}.
     */
    public static String historyRetire(List<String> lines, String domain, String selector, long notAfter,
                                       HistoryOptions options) {
        return KeyHistory.retire(lines, domain, selector, notAfter, options);
    }

    /** {@link #historyRevoke(List, String, String, HistoryOptions)} with default options. */
    public static String historyRevoke(List<String> lines, String domain, String selector) {
        return historyRevoke(lines, domain, selector, HistoryOptions.defaults());
    }

    /**
     * The {@code revoke} entry for an active key. Uses options {@code time} and {@code endorser}; a key may endorse
     * its own revocation. Revoke its DNS key record first. A selector that is not active raises
     * {@link SdppHistoryException} {@code not-active} with index {@code lines.size()}.
     */
    public static String historyRevoke(List<String> lines, String domain, String selector, HistoryOptions options) {
        return KeyHistory.revoke(lines, domain, selector, options);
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

    /** The folder signer of {@code sdpp sign-folder} (API.md {@code signFolder}). */
    private static final class FolderSigner {
        private FolderSigner() {
        }

        private record ParsedLine(byte[] line, Record record) {
        }

        static List<Path> sign(Path folder, SigningKey key, String domain, String selector, SignOptions options, long now,
                               boolean deterministic, Consumer<String> warn, String historyPointer)
                throws IOException {
            if (!Files.isDirectory(folder)) {
                throw new IllegalArgumentException(folder + " is not a folder");
            }
            Core.owner(domain, selector);
            Core.checkHistoryPointer(historyPointer);
            if (key == null) {
                throw new IllegalArgumentException("Expected an ML-DSA private key");
            }
            byte[] myPub = key.publicKey();
            Consumer<String> sink = warn != null ? warn : message -> System.err.println("warning: " + message);
            List<Path> targets = files(folder);
            for (Path path : targets) {
                Path sidecar = path.resolveSibling(path.getFileName().toString() + ".sdpp");
                if (Files.isSymbolicLink(sidecar)) {
                    throw new IllegalArgumentException("Refusing to follow symlinked sidecar " + sidecar);
                }
            }
            List<Path> written = new ArrayList<>();
            for (Path path : targets) {
                if (Files.isSymbolicLink(path)) {
                    continue;
                }
                String name = path.getFileName().toString();
                byte[] data = Files.readAllBytes(path);
                Path sidecar = path.resolveSibling(name + ".sdpp");
                if (Files.isSymbolicLink(sidecar)) {
                    throw new IllegalArgumentException("Refusing to follow symlinked sidecar " + sidecar);
                }
                byte[] existing = readOptional(sidecar);
                byte[] whole = Core.sha512(data);
                String fallback = null; // why a file that could carry an embedded signature gets a sidecar instead
                Embed.Found found;
                try {
                    found = Embed.extract(data, name);
                } catch (SdppFormatException e) {
                    found = null;
                    fallback = e.getMessage();
                }
                byte[] digest = found == null ? null : Core.sha512(found.content());
                List<ParsedLine> detached;
                List<ParsedLine> embedded;
                try {
                    detached = currentRecords(existing, whole, "detached");
                    embedded = found == null ? List.of() : currentRecords(found.payload(), digest, found.binding());
                } catch (SdppUnsupportedException e) {
                    sink.accept(path + ": unsupported record; leaving file and sidecar unchanged: " + e.getMessage());
                    continue;
                }
                if (holdsMine(embedded, domain, selector, myPub)) {
                    continue;
                }
                boolean embed = options.embedFor(found == null ? null : found.binding());
                if (embed && found != null
                        && detached.stream().anyMatch(p -> !isMine(p.record(), domain, selector, myPub))) {
                    found = null;
                    fallback = sidecar.getFileName() + " holds other signers' signatures, which embedding would "
                            + "invalidate by changing the file";
                }
                if (embed && found != null) {
                    byte[] line = Core.signLine(digest, key, domain, selector, now, null, found.binding(),
                            deterministic, historyPointer, options.witnessPointers());
                    byte[] signed = null;
                    try {
                        signed = Embed.rewrite(data, name, found, lines(embedded, line));
                    } catch (SdppFormatException e) {
                        fallback = e.getMessage();
                    }
                    if (signed != null) {
                        if (Files.isSymbolicLink(path)) {
                            continue;
                        }
                        replaceFile(path, signed);
                        if (existing != null && !Files.isSymbolicLink(sidecar)) {
                            Files.deleteIfExists(sidecar);
                        }
                        written.add(path);
                        continue;
                    }
                }
                if (holdsMine(detached, domain, selector, myPub)) {
                    continue;
                }
                if (embed && fallback != null) {
                    sink.accept(path + ": " + fallback + "; signing in " + sidecar.getFileName() + " instead");
                }
                byte[] out = lines(detached, Core.signLine(whole, key, domain, selector, now, null, "detached",
                        deterministic, historyPointer, options.witnessPointers()));
                try {
                    Core.splitSidecar(out);
                } catch (SdppFormatException e) {
                    throw new SdppFormatException(sidecar + ": " + e.getMessage(), e);
                }
                if (Files.isSymbolicLink(sidecar)) {
                    throw new IllegalArgumentException("Refusing to follow symlinked sidecar " + sidecar);
                }
                replaceFile(sidecar, out);
                written.add(sidecar);
            }
            return written;
        }

        /** The regular files to sign, in path order: no dot-names, no {@code .sdpp} files, and no symlinks. */
        private static List<Path> files(Path folder) throws IOException {
            List<Path> found = new ArrayList<>();
            Files.walkFileTree(folder, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (!dir.equals(folder) && (attrs.isSymbolicLink() || attrs.isOther()
                            || Files.isSymbolicLink(dir) || dir.getFileName().toString().startsWith("."))) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    String name = file.getFileName().toString();
                    if (!name.startsWith(".") && !name.endsWith(".sdpp") && !attrs.isSymbolicLink()
                            && attrs.isRegularFile() && !Files.isSymbolicLink(file)
                            && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                        found.add(file);
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
            found.sort((a, b) -> compare(folder.relativize(a), folder.relativize(b)));
            return found;
        }

        /** The first {@code MAX_DATA + 1} octets of a sidecar (enough to detect an oversized one), or null. */
        private static byte[] readOptional(Path path) throws IOException {
            if (Files.isSymbolicLink(path)) {
                throw new IllegalArgumentException("Refusing to follow symlinked sidecar " + path);
            }
            try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
                return in.readNBytes(Core.MAX_DATA + 1);
            } catch (NoSuchFileException e) {
                return null;
            }
        }

        private static boolean isMine(Record r, String domain, String selector, byte[] pub) {
            return r.domain().equals(domain) && r.selector().equals(selector) && Arrays.equals(r.publicKey(), pub);
        }

        private static boolean holdsMine(List<ParsedLine> parsed, String domain, String selector, byte[] pub) {
            return parsed.stream().anyMatch(p -> isMine(p.record(), domain, selector, pub));
        }

        private static byte[] lines(List<ParsedLine> parsed, byte[] line) {
            Bytes.Builder out = new Bytes.Builder();
            for (ParsedLine p : parsed) {
                out.add(p.line()).add('\n');
            }
            return out.add(line).add('\n').toByteArray();
        }

        private static void replaceFile(Path path, byte[] data) throws IOException {
            Path dir = path.toAbsolutePath().getParent();
            boolean posix = Files.getFileStore(dir).supportsFileAttributeView("posix");
            Path tmp = posix && Files.notExists(path)
                    ? Files.createTempFile(dir, ".sdpp-", ".tmp",
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-rw-rw-")))
                    : Files.createTempFile(dir, ".sdpp-", ".tmp");
            try {
                Files.write(tmp, data);
                if (posix && Files.exists(path)) {
                    Files.setPosixFilePermissions(tmp, Files.getPosixFilePermissions(path));
                }
                Files.move(tmp, path, java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(tmp);
            }
        }

        static List<ParsedLine> currentRecords(byte[] payload, byte[] digest, String binding) {
            if (payload == null) {
                return List.of();
            }
            try {
                List<byte[]> lines = Core.splitSidecar(payload);
                List<ParsedLine> out = new ArrayList<>(lines.size());
                for (byte[] line : lines) {
                    Record r;
                    try {
                        r = Core.parse(new String(line, StandardCharsets.US_ASCII));
                    } catch (SdppFormatException e) {
                        continue;
                    }
                    if (Arrays.equals(r.digest(), digest) && Core.signatureValid(r, binding)) {
                        out.add(new ParsedLine(line, r));
                    }
                }
                return out;
            } catch (SdppFormatException e) {
                return List.of();
            }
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
    }
}
