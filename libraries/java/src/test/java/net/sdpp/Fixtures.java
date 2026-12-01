package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Shared fixture data for the conformance tests. */
final class Fixtures {
    static final Path DIR = locate();
    static final JsonNode V = read("sdpp-test-vectors-00.json");
    static final JsonNode P = V.get("positive");
    static final byte[] CONTENT = HexFormat.of().parseHex(P.get("content_hex").asText());
    static final byte[] SIDECAR = (P.get("record").asText() + "\n").getBytes();
    static final SigningKey KEY = Sdpp.loadPrivateKey(HexFormat.of().parseHex(P.get("seed_hex").asText()));
    static final long T = 1795284000L;
    static final Answer SECURE = new Answer(List.of(P.get("dns_txt").asText()), "secure");
    static final JsonNode EMBEDDED = read("sdpp-embedded-vectors-00.json").get("cases");
    static final JsonNode STAMP = read("sdpp-timestamp-example-00.json");
    static final Map<String, String> NAMES = Map.of("html", "page.html", "js", "app.js", "css", "site.css",
            "json", "data.json");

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

    static JsonNode read(String name) {
        try {
            return new ObjectMapper().readTree(Files.readAllBytes(DIR.resolve(name)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static byte[] b64(String s) {
        return Base64.getDecoder().decode(s);
    }

    static JsonNode embedded(String binding) {
        for (JsonNode c : EMBEDDED) {
            if (c.get("binding").asText().equals(binding)) {
                return c;
            }
        }
        throw new IllegalArgumentException(binding);
    }

    static Answer secure(String name) {
        return SECURE;
    }

    static Answer noNetwork(String name) {
        throw new AssertionError("Unexpected network access");
    }

    static byte[] noNetwork(String domain, String selector) {
        throw new AssertionError("Unexpected network access");
    }

    /** A per-test scratch directory under target/ (never the system temp directory). */
    static Path work(String name) {
        try {
            Path dir = Path.of("target", "test-work", name).toAbsolutePath();
            if (Files.exists(dir)) {
                try (var walk = Files.walk(dir)) {
                    for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) {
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
}
