package net.sdpp;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.ThrowingConsumer;

import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.b64;
import static net.sdpp.Fixtures.hex;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.strings;
import static net.sdpp.Fixtures.text;
import static net.sdpp.Fixtures.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/**
 * {@code fixtures/sdpp-keyhistory-vectors-00.json} (libraries/API.md "Conformance", item 6), consumed section by
 * section as {@code python/tests/test_conformance_keyhistory.py} does; the fixture's {@code sections} object defines
 * each check. A missing fixture fails the class (see {@link Fixtures#read}).
 */
class KeyHistoryConformanceTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final JsonNode KV = Fixtures.read("sdpp-keyhistory-vectors-00.json");
    private static final String DOMAIN = KV.get("domain").asText();
    private static final Map<String, JsonNode> KEYS = byId(KV.get("keys"));
    private static final Map<String, SigningKey> PRIVATE = privateKeys();
    private static final Map<String, JsonNode> HISTORIES = byId(KV.get("histories"));
    private static final Map<String, JsonNode> INVALID = byId(KV.get("invalid"));

    // ---- helpers (mirroring the Python test) ----

    private static Map<String, JsonNode> byId(JsonNode array) {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        for (JsonNode item : list(array)) {
            assertNull(out.put(item.get("id").asText(), item), "duplicate id " + item.get("id"));
        }
        return out;
    }

    private static Map<String, SigningKey> privateKeys() {
        Map<String, SigningKey> out = new HashMap<>();
        KEYS.forEach((id, item) -> out.put(id,
                SigningKey.fromSeed(item.get("algorithm").asText(), hex(item.get("seed_hex").asText()))));
        return out;
    }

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

    /**
     * A valid history's lines, or an invalid case's: the first count lines of its history (none if null), then append.
     */
    private static List<String> linesOf(String name) {
        if (name == null) {
            return new ArrayList<>();
        }
        if (HISTORIES.containsKey(name)) {
            return strings(HISTORIES.get(name).get("lines"));
        }
        JsonNode c = INVALID.get(name);
        assertNotNull(c, "no history " + name);
        List<String> lines = head(linesOf(text(c, "history")), c.get("count").asInt());
        lines.addAll(strings(c.get("append")));
        return lines;
    }

    private static List<String> head(List<String> lines, int count) {
        return new ArrayList<>(lines.subList(0, Math.min(count, lines.size())));
    }

    private static String domainOf(String name) {
        return (HISTORIES.containsKey(name) ? HISTORIES.get(name) : INVALID.get(name)).get("domain").asText();
    }

    private static HistoryReport reportOf(String name) {
        return Sdpp.verifyHistory(linesOf(name), domainOf(name));
    }

    private static byte[] publicOf(String id) {
        return b64(KEYS.get(id).get("public_key_base64").asText());
    }

    private static Integer intOrNull(JsonNode node) {
        return node == null || node.isNull() ? null : node.asInt();
    }

    /** The lines, each followed by LF, as ASCII. */
    private static byte[] frame(List<String> lines) {
        StringBuilder out = new StringBuilder();
        lines.forEach(line -> out.append(line).append('\n'));
        assertTrue(StandardCharsets.US_ASCII.newEncoder().canEncode(out), "history lines are ASCII");
        return ascii(out.toString());
    }

    private static ObjectNode finding(HistoryFinding f) {
        ObjectNode n = MAPPER.createObjectNode();
        if (f.selector() != null) {
            n.put("selector", f.selector());
        } else {
            n.put("index", f.index());
        }
        n.put("level", f.level());
        n.put("code", f.code());
        return n;
    }

    private static ArrayNode findings(List<HistoryFinding> found) {
        ArrayNode out = MAPPER.createArrayNode();
        found.forEach(f -> out.add(finding(f)));
        return out;
    }

    /** The fixture's report shape (without {@code pointer}). */
    private static ObjectNode reportJson(HistoryReport report) {
        ObjectNode out = MAPPER.createObjectNode();
        out.put("valid", report.valid());
        ArrayNode entries = out.putArray("entries");
        for (HistoryEntry e : report.entries()) {
            ObjectNode n = entries.addObject();
            n.put("event", e.event());
            n.put("selector", e.selector());
            n.put("algorithm", e.algorithm());
            n.put("time", e.time());
            n.put("not_after", e.notAfter());
            n.put("root", e.root());
            n.put("endorser", e.endorser());
            n.put("digest_base64", b64(e.digest()));
            n.put("log_message_hex", hex(Sdpp.historyLogMessage(e.line())));
        }
        ArrayNode keys = out.putArray("keys");
        for (HistoryKey k : report.keys().values()) {
            ObjectNode n = keys.addObject();
            n.put("selector", k.selector());
            n.put("algorithm", k.algorithm());
            n.put("key_fingerprint_base64", b64(k.keyFingerprint()));
            n.put("root", k.root());
            n.put("added", k.added());
            n.put("endorsed_by", k.endorsedBy());
            n.put("anchor", k.anchor());
            n.put("not_after", k.notAfter());
            n.put("revoked", k.revoked());
        }
        out.set("findings", findings(report.findings()));
        return out;
    }

    /** JSON as the fixture parser reads it, so numbers compare by value. */
    private static JsonNode normalized(JsonNode node) {
        try {
            return MAPPER.readTree(MAPPER.writeValueAsString(node));
        } catch (JsonProcessingException e) {
            throw new AssertionError(e);
        }
    }

    private static void assertJson(JsonNode expect, JsonNode actual) {
        assertEquals(normalized(expect), normalized(actual));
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

    // ---- the sections ----

    @Test
    void everySectionIsConsumed() {
        Set<String> names = new TreeSet<>();
        KV.get("sections").fieldNames().forEachRemaining(names::add);
        assertEquals(new TreeSet<>(List.of("keys", "histories", "invalid", "framing", "summaries", "dns", "pointers",
                "divergence", "forks", "builders", "urls", "signing_inputs", "log_message_rejects", "evidence_tail",
                "key_record_cutoff")), names);
    }

    @TestFactory
    Stream<DynamicTest> keys() {
        return cases(KV.get("keys"), item -> {
            String id = item.get("id").asText();
            String pem = item.get("private_key_pem").asText();
            SigningKey key = PRIVATE.get(id);
            SigningKey loaded = Sdpp.loadPrivateKey(utf8(pem));
            assertArrayEquals(publicOf(id), Sdpp.publicKey(key));
            assertArrayEquals(publicOf(id), Sdpp.publicKey(loaded));
            assertEquals(item.get("algorithm").asText(), Sdpp.keyAlgorithm(key));
            assertEquals(pem, Sdpp.exportPrivateKey(key));
            assertEquals(item.get("key_fingerprint_base64").asText(), Sdpp.keyFingerprint(publicOf(id)));
            assertEquals(item.get("dns_txt").asText(), Sdpp.dnsTxtRecord(publicOf(id)));
        });
    }

    @TestFactory
    Stream<DynamicTest> histories() {
        return cases(KV.get("histories"), c -> {
            List<String> lines = strings(c.get("lines"));
            String domain = c.get("domain").asText();
            ObjectNode expect = c.get("expect").deepCopy();
            String pointer = expect.remove("pointer").asText();
            assertJson(expect, reportJson(Sdpp.verifyHistory(lines, domain)));
            assertJson(expect, reportJson(Sdpp.readHistory(frame(lines), domain)));
            assertEquals(pointer, Sdpp.historyPointer(lines));
            assertEquals(lines, Sdpp.splitHistory(frame(lines)));
        });
    }

    @TestFactory
    Stream<DynamicTest> invalidHistories() {
        return cases(KV.get("invalid"), c -> {
            List<String> lines = linesOf(c.get("id").asText());
            String domain = c.get("domain").asText();
            HistoryReport report = Sdpp.verifyHistory(lines, domain);
            JsonNode expect = c.get("expect");
            assertFalse(report.valid());
            assertEquals(intOrNull(expect.get("index")), report.error().index());
            assertEquals(expect.get("code").asText(), report.error().code());
            assertEquals(expect.get("entries").asInt(), report.entries().size());
            assertJson(expect.get("findings"), findings(report.findings()));
            assertEquals(c.get("expect_summary").asText(), Sdpp.historyKeySummary(report, "key1", publicOf("key1")));
            if (!lines.isEmpty()) {
                assertJson(reportJson(report), reportJson(Sdpp.readHistory(frame(lines), domain)));
            }
        });
    }

    private static byte[] framingData(JsonNode c) {
        if (text(c, "data_base64") != null) {
            return b64(c.get("data_base64").asText());
        }
        if (text(c, "history") != null) {
            return frame(linesOf(c.get("history").asText()));
        }
        JsonNode recipe = c.get("generate");
        return ascii(("x".repeat(recipe.get("line_length").asInt()) + "\n").repeat(recipe.get("lines").asInt()));
    }

    @TestFactory
    Stream<DynamicTest> framing() {
        return cases(KV.get("framing"), c -> {
            byte[] data = framingData(c);
            if (c.get("expect_lines").isNull()) {
                SdppHistoryException e = assertThrows(SdppHistoryException.class, () -> Sdpp.splitHistory(data));
                assertEquals("malformed", e.code());
                assertNull(e.index());
            } else {
                assertEquals(c.get("expect_lines").asInt(), Sdpp.splitHistory(data).size());
            }
            HistoryReport report = Sdpp.readHistory(data, DOMAIN);
            assertJson(c.get("expect_findings"), findings(report.findings()));
            assertEquals(c.get("expect_summary").asText(), Sdpp.historyKeySummary(report, "key1", publicOf("key1")));
        });
    }

    @TestFactory
    Stream<DynamicTest> summaries() {
        return cases(KV.get("summaries"),
                c -> c.get("history").asText() + "-" + c.get("selector").asText() + "-" + c.get("key").asText(),
                c -> assertEquals(c.get("expect").asText(), Sdpp.historyKeySummary(reportOf(c.get("history").asText()),
                        c.get("selector").asText(), publicOf(c.get("key").asText()))));
    }

    @TestFactory
    Stream<DynamicTest> dnsComparison() {
        return cases(KV.get("dns"), c -> {
            Map<String, String> dns = new HashMap<>();
            for (JsonNode item : list(c.get("dns"))) {
                dns.put(item.get("selector").asText(), text(item, "txt"));
            }
            assertJson(c.get("expect"), findings(Sdpp.compareHistoryDns(reportOf(c.get("history").asText()), dns)));
        });
    }

    @TestFactory
    Stream<DynamicTest> pointers() {
        JsonNode section = KV.get("pointers");
        String content = section.get("content_hex").asText();
        return cases(section.get("cases"), c -> {
            String line = c.get("record").asText();
            Record record = Sdpp.parseRecord(line);
            assertJson(c.get("expect"),
                    findings(Sdpp.checkHistoryPointer(reportOf(c.get("history").asText()), record)));
            assertEquals(section.get("record_time").asLong(), record.time());
            assertArrayEquals(Core.sha512(hex(content)), record.digest());
            assertEquals(c.get("expect_status").asText(),
                    verifyStatus(line, txtOf(section.get("dns")), content, null).status());
        });
    }

    @Test
    void signingWithAPointer() {
        String pointer = Sdpp.historyPointer(linesOf("rotation"));
        byte[] sidecar = Sdpp.signDetached(hex(KV.get("pointers").get("content_hex").asText()), DOMAIN, "key3",
                PRIVATE.get("key3"), SignOptions.builder().historyPointer(pointer).build());
        String expect = HISTORIES.get("rotation").get("expect").get("pointer").asText();
        assertTrue(ascii(sidecar).endsWith("; kh=" + expect + "\n"), ascii(sidecar));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.signDetached(ascii("x"), DOMAIN, "key3",
                PRIVATE.get("key3"), SignOptions.builder().historyPointer("AAAA").build()));
    }

    @TestFactory
    Stream<DynamicTest> divergence() {
        return cases(KV.get("divergence"), c -> {
            JsonNode pinned = c.get("pinned");
            JsonNode current = c.get("current");
            assertEquals(intOrNull(c.get("expect")), Sdpp.historyDivergence(
                    head(linesOf(pinned.get("history").asText()), pinned.get("count").asInt()),
                    head(linesOf(current.get("history").asText()), current.get("count").asInt())));
        });
    }

    /** The entry {@code history:index}. */
    private static String resolve(String ref) {
        String[] parts = ref.split(":", -1);
        assertEquals(2, parts.length, ref);
        return linesOf(parts[0]).get(Integer.parseInt(parts[1]));
    }

    @TestFactory
    Stream<DynamicTest> forks() {
        return cases(KV.get("forks"), c -> {
            List<String> lines = strings(c.get("lines")).stream().map(KeyHistoryConformanceTest::resolve).toList();
            List<List<String>> expect = new ArrayList<>();
            for (JsonNode group : c.get("expect")) {
                expect.add(strings(group).stream().map(KeyHistoryConformanceTest::resolve).toList());
            }
            assertEquals(expect, Sdpp.findHistoryForks(lines));
        });
    }

    @TestFactory
    Stream<DynamicTest> builders() {
        return cases(KV.get("builders"), c -> {
            List<String> lines = head(linesOf(c.get("history").asText()), c.get("count").asInt());
            String operation = c.get("operation").asText();
            String selector = c.get("selector").asText();
            String endorser = text(c, "endorser");
            HistoryOptions.Builder b = HistoryOptions.builder();
            if (text(c, "time") != null) {
                b.time(c.get("time").asLong());
            }
            if (endorser != null) {
                b.endorser(endorser, PRIVATE.get(endorser));
            }
            if (operation.equals("add")) {
                b.root(c.get("root").asBoolean());
                if (text(c, "not_after") != null) {
                    b.notAfter(c.get("not_after").asLong());
                }
            }
            HistoryOptions options = b.build();
            Supplier<String> run = switch (operation) {
                case "add" -> () -> Sdpp.historyAdd(lines, DOMAIN, selector, PRIVATE.get(c.get("key").asText()),
                        options);
                case "retire" -> () -> Sdpp.historyRetire(lines, DOMAIN, selector, c.get("not_after").asLong(),
                        options);
                case "revoke" -> () -> Sdpp.historyRevoke(lines, DOMAIN, selector, options);
                default -> throw new AssertionError("unknown operation " + operation);
            };
            String error = text(c, "expect_error");
            if (error != null) {
                SdppHistoryException e = assertThrows(SdppHistoryException.class, run::get);
                assertEquals(error, e.code(), e.getMessage());
                return;
            }
            String line = run.get();
            String u = c.get("expect_unsigned").asText();
            if (operation.equals("add")) {
                assertTrue(line.startsWith(u + "; pb="), line);
                assertEquals(endorser != null, line.contains("; ob="), line);
            } else if (endorser != null) {
                assertTrue(line.startsWith(u + "; ob="), line);
            } else {
                assertEquals(u, line);
            }
            assertEquals(u, Sdpp.parseHistoryEntry(line).unsigned());
            List<String> all = new ArrayList<>(lines);
            all.add(line);
            HistoryReport report = Sdpp.verifyHistory(all, DOMAIN);
            assertTrue(report.valid(), () -> String.valueOf(report.error()));
            assertJson(c.get("expect_findings"), findings(report.findings()));
        });
    }

    @Test
    void urls() {
        JsonNode urls = KV.get("urls");
        String domain = urls.get("domain").asText();
        assertEquals(urls.get("history_url").asText(), Sdpp.historyUrl(domain));
        assertEquals(urls.get("submitter_url").asText(), Sdpp.historySubmitterUrl(domain));
        for (JsonNode proof : list(urls.get("proofs"))) {
            assertEquals(proof.get("url").asText(), Sdpp.historyProofUrl(domain, proof.get("index").asInt()));
        }
        for (JsonNode index : list(urls.get("invalid_proof_indexes"))) {
            assertThrows(IllegalArgumentException.class, () -> Sdpp.historyProofUrl(domain, index.asInt()));
        }
    }

    @Test
    void signingInputs() {
        JsonNode section = KV.get("signing_inputs");
        String line = linesOf(section.get("history").asText()).get(section.get("index").asInt());
        String unsigned = section.get("unsigned").asText();
        HistoryEntry entry = Sdpp.parseHistoryEntry(line);
        assertEquals(unsigned, entry.unsigned());
        Map<String, byte[]> signatures = Map.of("pop", b64(line.split("; pb=")[1].split("; ob=")[0]),
                "endorse", entry.endorsement());
        Map<String, String> signers = Map.of("pop", entry.selector(), "endorse", entry.endorser());
        for (JsonNode item : list(section.get("inputs"))) {
            String role = item.get("role").asText();
            byte[] data = hex(item.get("hex").asText());
            assertArrayEquals(data, Sdpp.historySigningInput(role, unsigned), role);
            SigningKey signer = PRIVATE.get(signers.get(role));
            assertTrue(MlDsa.verify(MlDsa.byName(signer.algorithm()), signer.publicKey(), data, signatures.get(role)),
                    role);
        }
    }

    @Test
    void logMessageRejects() {
        List<String> rejects = strings(KV.get("log_message_rejects"));
        assertFalse(rejects.isEmpty());
        rejects.add("x".repeat(KV.get("log_message_reject_length").asInt()));
        for (String value : rejects) {
            assertThrows(IllegalArgumentException.class, () -> Sdpp.historyLogMessage(value),
                    () -> "accepted a " + value.length() + "-character message");
        }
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
