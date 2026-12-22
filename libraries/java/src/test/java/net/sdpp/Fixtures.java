package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Shared fixture data and verification hooks for the tests (libraries/API.md, Conformance). */
final class Fixtures {
    static final String PROTOCOL = "draft-lavista-sdpp-00";
    static final Path DIR = locate();
    static final JsonNode V = read("sdpp-test-vectors-00.json");
    /** The reference vector {@code mldsa87-detached} (example.org, selector key1). */
    static final JsonNode REF = vector("mldsa87-detached");
    static final String ALG = REF.get("algorithm").asText();
    static final String DOMAIN = REF.get("domain").asText();
    static final String SELECTOR = REF.get("selector").asText();
    static final long T = REF.get("time").asLong();
    static final byte[] CONTENT = hex(REF.get("content_hex").asText());
    static final String RECORD = REF.get("record").asText();
    static final byte[] SIDECAR = ascii(RECORD + "\n");
    static final SigningKey KEY = SigningKey.fromSeed(ALG, hex(REF.get("seed_hex").asText()));
    static final String DNS_OWNER = REF.get("dns_owner").asText();
    static final String DNS_TXT = REF.get("dns_txt").asText();

    private Fixtures() {
    }

    private static Path locate() {
        String prop = System.getProperty("sdpp.fixtures");
        if (prop != null && !prop.isBlank() && !prop.startsWith("${")) {
            return Path.of(prop).toAbsolutePath();
        }
        for (Path p = Path.of("").toAbsolutePath(); p != null; p = p.getParent()) {
            if (Files.isRegularFile(p.resolve("fixtures").resolve("sdpp-test-vectors-00.json"))) {
                return p.resolve("fixtures");
            }
        }
        throw new IllegalStateException("fixtures directory not found; set -Dsdpp.fixtures=<path>");
    }

    /** Reads a fixture and checks its header (protocol, description, TEST caveat). */
    static JsonNode read(String name) {
        JsonNode node;
        try {
            node = new ObjectMapper().readTree(Files.readAllBytes(DIR.resolve(name)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        assertEquals(name.equals("sdpp-witness-cases-00.json") ? "draft-lavista-sdpp-witness-00" : PROTOCOL,
                node.path("protocol").asText(), name + ": protocol");
        assertFalse(node.path("description").asText().isEmpty(), name + ": description");
        assertTrue(node.path("caveat").asText().contains("TEST"), name + ": caveat");
        return node;
    }

    static JsonNode vector(String id) {
        for (JsonNode v : V.get("vectors")) {
            if (v.get("id").asText().equals(id)) {
                return v;
            }
        }
        throw new IllegalArgumentException("vector " + id + " not found");
    }

    static SigningKey key(JsonNode vector) {
        return SigningKey.fromSeed(vector.get("algorithm").asText(), hex(vector.get("seed_hex").asText()));
    }

    /** The text of a field, or null when it is absent or JSON null. */
    static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    static List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        if (array != null && !array.isNull()) {
            for (JsonNode s : array) {
                out.add(s.asText());
            }
        }
        return out;
    }

    static byte[] hex(String s) {
        return HexFormat.of().parseHex(s);
    }

    static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    /** Strict Base64 decoding (RFC 4648, padded, no line breaks). */
    static byte[] b64(String s) {
        byte[] out = Base64.getDecoder().decode(s);
        assertEquals(s, Base64.getEncoder().encodeToString(out), "non-canonical Base64 in a fixture");
        return out;
    }

    static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String ascii(byte[] b) {
        return new String(b, StandardCharsets.US_ASCII);
    }

    static List<String> statuses(Report report) {
        return report.records().stream().map(Result::status).toList();
    }

    /** Fails if verification hooks are called. */
    static VerifyOptions.Builder offlineHooks(VerifyOptions.Builder b) {
        return b.lookupTxt(Fixtures::noNetwork).fetchHttpsKey(Fixtures::noNetwork);
    }

    static Answer noNetwork(String name) {
        throw new AssertionError("Unexpected DNS lookup of " + name);
    }

    static byte[] noNetwork(String domain, String selector) {
        throw new AssertionError("Unexpected HTTPS fetch for " + domain + "/" + selector);
    }

    /** A failure of a verification hook (the library must treat it as an unavailable channel). */
    static RuntimeException unavailable() {
        return new IllegalStateException("unavailable (test hook)");
    }

    /**
     * The {@code lookupTxt} and {@code fetchHttpsKey} hooks of {@link Sdpp#verify(byte[], VerifyOptions)}, counting
     * their calls and checking that owner names have no trailing dot.
     */
    static final class Net {
        private final Function<String, Answer> dns;
        private final BiFunction<String, String, byte[]> https;
        int keyCalls;
        int httpsCalls;

        Net(Function<String, Answer> dns, BiFunction<String, String, byte[]> https) {
            this.dns = dns;
            this.https = https;
        }

        VerifyOptions.Builder hooks(VerifyOptions.Builder b) {
            return b.witness(new Witness.Policy(List.of(), 1, 2592000, null)).lookupProvider((name, provider) -> {
                if (provider.equals("cloudflare")) keyCalls++;
                if (name.endsWith(".")) {
                    throw new AssertionError("lookup name " + name + " has a trailing dot");
                }
                return dns.apply(name);
            }).fetchHttpsKey((domain, selector) -> {
                httpsCalls++;
                return https.apply(domain, selector);
            });
        }

        VerifyOptions options(VerifyOptions.Builder b) {
            return hooks(b).build();
        }
    }

    /** Every owner answers DNSSEC-secure with its line from {@code lines} (or no TXT); HTTPS must not be used. */
    static Net secure(Map<String, String> lines) {
        return new Net(name -> new Answer(lines.containsKey(name) ? List.of(lines.get(name)) : List.of(), "secure"),
                Fixtures::noNetwork);
    }

    /** {@link #secure(Map)} with the reference vector's key line. */
    static Net secure() {
        return secure(Map.of(DNS_OWNER, DNS_TXT));
    }

    /** Verifies with a DNSSEC-secure answer for the reference key. */
    static Report verifySecure(byte[] data, VerifyOptions.Builder b) {
        return Sdpp.verify(data, secure().options(b));
    }

    /** A per-test scratch directory under target/ (never the system temp directory). */
    static Path work(String name) {
        try {
            Path dir = Path.of("target", "test-work", name).toAbsolutePath();
            if (Files.exists(dir)) {
                try (var walk = Files.walk(dir)) {
                    for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                        Files.delete(p);
                    }
                }
            }
            Files.createDirectories(dir);
            return dir;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The unsigned sample of a binding from the embedded vectors. */
    static byte[] unsigned(String binding) {
        for (JsonNode c : embedded().get("cases")) {
            if (c.get("id").asText().equals(binding)) {
                return b64(c.get("unsigned_base64").asText());
            }
        }
        throw new IllegalArgumentException(binding);
    }

    /** The filename of a binding's embedded vector. */
    static String filename(String binding) {
        for (JsonNode c : embedded().get("cases")) {
            if (c.get("id").asText().equals(binding)) {
                return c.get("filename").asText();
            }
        }
        throw new IllegalArgumentException(binding);
    }

    private static JsonNode embeddedCache;

    static synchronized JsonNode embedded() {
        if (embeddedCache == null) {
            embeddedCache = read("sdpp-embedded-vectors-00.json");
        }
        return embeddedCache;
    }
}
