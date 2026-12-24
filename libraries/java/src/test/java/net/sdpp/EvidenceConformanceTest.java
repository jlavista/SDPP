package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.ThrowingConsumer;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Stream;

import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.b64;
import static net.sdpp.Fixtures.hex;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.strings;
import static net.sdpp.Fixtures.text;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

class EvidenceConformanceTest {
    private static final JsonNode KV = Fixtures.read("sdpp-evidence-vectors-00.json");

    private static List<JsonNode> list(JsonNode array) {
        assertNotNull(array, "a fixture section is missing");
        assertTrue(array.isArray() && !array.isEmpty(), "a fixture section is empty");
        List<JsonNode> out = new ArrayList<>();
        array.forEach(out::add);
        return out;
    }

    private static Stream<DynamicTest> cases(JsonNode array, Function<JsonNode, String> name,
                                             ThrowingConsumer<JsonNode> check) {
        return list(array).stream().map(c -> dynamicTest(name.apply(c), () -> check.accept(c)));
    }

    private static Stream<DynamicTest> cases(JsonNode array, ThrowingConsumer<JsonNode> check) {
        return cases(array, c -> c.get("id").asText(), check);
    }

    private static Map<String, String> txtOf(JsonNode dns) {
        Map<String, String> out = new HashMap<>();
        for (JsonNode item : list(dns)) {
            out.put(item.get("name").asText(), item.get("txt").asText());
        }
        return out;
    }

    /** Verifies one detached record with DNSSEC-secure key records {@code txt}; HTTPS must never be fetched. */
    private static Result verifyStatus(String line, Map<String, String> txt, String contentHex,
                                       List<X509Certificate> roots) {
        Fixtures.Net net = secure(txt);
        VerifyOptions.Builder b = VerifyOptions.builder().sidecar(ascii(line + "\n"));
        if (roots != null) {
            b.tsaRoots(roots);
        }
        Report report = Sdpp.verify(hex(contentHex), net.options(b));
        assertEquals(0, net.httpsCalls, "no HTTPS fetch");
        assertEquals(1, report.records().size());
        return report.records().get(0);
    }

    @TestFactory
    Stream<DynamicTest> evidenceTail() {
        JsonNode section = KV.get("evidence_tail");
        String content = section.get("content_hex").asText();
        return cases(section.get("cases"), c -> {
            String line = section.get("base_record").asText() + c.get("tail").asText();
            if (c.get("expect").asText().equals("parse")) {
                List<List<String>> expect = new ArrayList<>();
                for (JsonNode pair : c.get("evidence")) {
                    expect.add(strings(pair));
                }
                assertEquals(expect, Sdpp.parseRecord(line).evidence().stream()
                        .map(e -> List.of(e.getKey(), e.getValue())).toList());
            } else {
                assertEquals("malformed", c.get("expect").asText());
                assertThrows(SdppFormatException.class, () -> Sdpp.parseRecord(line));
            }
            assertEquals(c.get("expect_status").asText(),
                    verifyStatus(line, txtOf(section.get("dns")), content, null).status());
        });
    }

    @TestFactory
    Stream<DynamicTest> keyRecordCutoff() {
        JsonNode section = KV.get("key_record_cutoff");
        List<X509Certificate> roots = Sdpp.loadTsaRoots(section.get("tsa_root_pem").asText());
        return cases(section.get("cases"), c -> {
            String record = section.get(c.get("tokens").asBoolean() ? "record_with_tokens" : "record_without_tokens")
                    .asText();
            Result result = verifyStatus(record, Map.of(section.get("dns_owner").asText(), c.get("dns_txt").asText()),
                    section.get("content_hex").asText(), c.get("tsa_roots").asBoolean() ? roots : null);
            assertEquals(c.get("expect").asText(), result.status(), result.reason());
            String contains = text(c, "expect_reason_contains");
            if (contains != null && !contains.isEmpty()) {
                assertTrue(result.reason().contains(contains), result.reason());
            }
        });
    }

    /** The direct token of {@code record_with_tokens} has upper bound trusted_time + accuracy_seconds. */
    @Test
    void keyRecordCutoffTokenUpperBound() {
        JsonNode section = KV.get("key_record_cutoff");
        Record record = Sdpp.parseRecord(section.get("record_with_tokens").asText());
        assertFalse(record.timestampTokens().isEmpty());
        long upper = section.get("trusted_time").asLong() + section.get("accuracy_seconds").asLong();
        assertEquals((Long) (upper * 1_000_000L), Timestamps.upperBoundMicros(b64(record.timestampTokens().get(0))));
        assertTrue(Sdpp.parseRecord(section.get("record_without_tokens").asText()).timestampTokens().isEmpty());
    }
}
