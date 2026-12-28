package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static net.sdpp.Fixtures.ALG;
import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DNS_OWNER;
import static net.sdpp.Fixtures.DNS_TXT;
import static net.sdpp.Fixtures.DOMAIN;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.Net;
import static net.sdpp.Fixtures.RECORD;
import static net.sdpp.Fixtures.REF;
import static net.sdpp.Fixtures.SELECTOR;
import static net.sdpp.Fixtures.SIDECAR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.V;
import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.b64;
import static net.sdpp.Fixtures.hex;
import static net.sdpp.Fixtures.read;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.statuses;
import static net.sdpp.Fixtures.strings;
import static net.sdpp.Fixtures.text;
import static net.sdpp.Fixtures.unavailable;
import static net.sdpp.Fixtures.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/** The shared fixtures, run as libraries/API.md "Conformance" describes. */
class ConformanceTest {
    @Test
    void keyRecordWitnesses() {
        var f = read("sdpp-witness-cases-01.json");
        var expected = Sdpp.inspectKeyFile(ascii(text(f, "https_record")));
        assertEquals(text(f, "url"), expected.url());
        for (var test : f.get("cases")) {
            var rows = new ArrayList<Witness>();
            for (var name : strings(test.get("captures"))) {
                var c = f.get("captures").get(name);
                if (!c.get("url").equals(f.get("url")) || c.get("status").asInt() != 200) continue;
                PublishedKey file;
                try { file = PublishedKey.parse(utf8(text(c, "body")), PublishedKey.Source.ARCHIVE); }
                catch (SdppFormatException e) { continue; }
                var obs = new Witness.Observation(c.get("at").asLong(), file.equals(expected), text(c, "url"));
                rows.add(new Witness(text(c, "id"), List.of(obs), List.of(), ""));
            }
            var policy = new Witness.Policy(List.of("ia", "arquivo"), test.get("minWitnesses").asInt(),
                    f.get("threshold").asLong(), null);
            var result = Witness.assess(rows, f.get("now").asLong(), policy);
            assertEquals(test.get("onRecordSince").isNull() ? null : test.get("onRecordSince").longValue(),
                    result.onRecordSince(), text(test, "id"));
            assertEquals(test.get("recent").asBoolean(), result.recent(), text(test, "id"));
            assertEquals(text(test, "expected").equals(Sdpp.UNABLE_TO_VERIFY), result.conflict() != null);
            if (test.has("firstSeen")) assertEquals(test.get("firstSeen").asLong(), result.firstSeen());
        }
        for (var test : f.get("pointers")) {
            var tail = "; wit=" + String.join("; wit=", strings(test.get("values")));
            if (test.get("valid").asBoolean()) assertEquals(4, Sdpp.parseRecord(RECORD + tail).evidence().size());
            else assertThrows(SdppFormatException.class, () -> Sdpp.parseRecord(RECORD + tail));
        }
        for (var test : f.get("dns")) {
            var called = new java.util.concurrent.atomic.AtomicBoolean();
            var options = VerifyOptions.builder().sidecar(SIDECAR).lookupProvider((owner, id) -> {
                var state = test.get("answers").get(List.copyOf(Sdpp.RESOLVERS.keySet()).indexOf(id)).asText();
                return switch (state) {
                    case "timeout" -> null;
                    case "revoked" -> new Answer(List.of("v=SDPP1; a=mldsa87; ph="), "insecure");
                    case "changed" -> new Answer(List.of(text(f, "record")), "insecure");
                    case "secure", "indeterminate" -> new Answer(List.of(DNS_TXT), state);
                    default -> new Answer(List.of(DNS_TXT), "insecure");
                };
            }).witness(new Witness.Policy(List.of("ia"), 1, 0, (url, limit, at) -> {
                called.set(true);
                throw new java.io.IOException("offline");
            })).build();
            var report = Sdpp.verify(CONTENT, options);
            assertStatuses(List.of(text(test, "expected")), report, null);
            assertEquals(test.get("witness").asBoolean(), called.get());
            assertEquals(0, report.httpsLookups());
        }
        var sidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY, SignOptions.builder()
                .witnessPointers(List.of("perma:AB12-CD34")).build());
        var policy = new Witness.Policy(Witness.Policy.defaults().ids(), 2, 0, (url, limit, at) -> {
            if (at != null) {
                assertTrue(url.endsWith("id_/" + text(REF, "https_url")));
                assertEquals(512, limit);
                return ascii(text(REF, "https_body"));
            }
            var indexes = f.get("indexes");
            String index = url.startsWith("https://arquivo.pt/") ? text(indexes, "arquivo") : indexes.get("ia").toString();
            return utf8(index.replace("2026", "2016").replace(text(f, "url"), text(REF, "https_url")));
        });
        var report = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(sidecar).witness(policy)
                .lookupProvider((owner, id) -> new Answer(List.of(DNS_TXT), "insecure")).fetchHttpsKey(Fixtures::noNetwork).build());
        assertStatuses(List.of(Sdpp.VERIFIED_PUBLIC_RECORD), report, null);
        assertTrue(Sdpp.isVerified(report));
        assertEquals(List.of("https://perma.cc/AB12-CD34"), report.records().getFirst().witnesses().getLast().links());
    }

    private static List<JsonNode> list(JsonNode array) {
        List<JsonNode> out = new ArrayList<>();
        array.forEach(out::add);
        return out;
    }

    private static void assertStatuses(List<String> expect, Report report, String reasonContains) {
        assertEquals(expect, statuses(report),
                () -> "first reason: " + (report.records().isEmpty() ? "-" : report.records().get(0).reason()));
        if (reasonContains != null && !reasonContains.isEmpty()) {
            String reason = report.records().get(0).reason();
            assertTrue(reason != null && reason.contains(reasonContains),
                    () -> "reason " + reason + " does not contain " + reasonContains);
        }
    }

    // ---- 1. sdpp-test-vectors-00.json ----

    @TestFactory
    Stream<DynamicTest> referenceVectors() {
        List<JsonNode> vectors = list(V.get("vectors"));
        assertTrue(vectors.size() >= 2);
        assertEquals("mldsa87-detached", vectors.get(0).get("id").asText());
        Set<String> algorithms = new HashSet<>();
        vectors.forEach(v -> algorithms.add(v.get("algorithm").asText()));
        assertEquals(Set.copyOf(Sdpp.ALGORITHMS), algorithms, "one vector per algorithm at least");
        return vectors.stream().map(v -> dynamicTest(v.get("id").asText(), () -> checkVector(v)));
    }

    private static void checkVector(JsonNode v) {
        String alg = v.get("algorithm").asText();
        String domain = v.get("domain").asText();
        String selector = v.get("selector").asText();
        String source = text(v, "source");
        String record = v.get("record").asText();
        SigningKey key = Fixtures.key(v);
        byte[] pk = key.publicKey();
        assertEquals(v.get("public_key_base64").asText(), b64(pk), "public key from the seed");

        String pem = v.get("private_key_pem").asText();
        SigningKey loaded = Sdpp.loadPrivateKey(utf8(pem));
        assertEquals(alg, loaded.algorithm());
        assertArrayEquals(key.seed(), loaded.seed());
        assertArrayEquals(pk, Sdpp.publicKey(loaded), "public key from private_key_pem");
        assertEquals(key, loaded);
        assertEquals("SDPP-Domain: " + domain + "\nSDPP-Selector: " + selector + "\n\n" + pem,
                Sdpp.exportPrivateKey(key, domain, selector), "seed-only PKCS#8 export");
        assertEquals(alg, Sdpp.keyAlgorithm(key));
        assertEquals(alg, Sdpp.keyAlgorithm(pk));

        Map<String, String> got = new HashMap<>();
        got.put("key_fingerprint_base64", Sdpp.keyFingerprint(pk));
        got.put("dns_owner", Sdpp.dnsName(domain, selector));
        got.put("dns_txt", Sdpp.dnsTxtRecord(pk));
        String ph = Sdpp.keyFingerprint(pk);
        got.put("https_url", Sdpp.httpsKeyUrl(domain, selector, ph));
        got.put("https_body", Sdpp.httpsKeyFile(pk, domain, selector));
        got.put("pub_url", Sdpp.publicKeyUrl(domain, selector, ph));
        got.put("pub_body", Sdpp.publicKeyFile(pk, domain, selector));
        for (String type : List.of("https", "pub")) {
            String url = text(v, type + "_url");
            var file = Sdpp.validateKeyFile(utf8(text(v, type + "_body")), domain, selector, alg, ph,
                    url.substring(url.lastIndexOf('/') + 1));
            assertEquals(url, file.url());
        }
        byte[] content = hex(v.get("content_hex").asText());
        byte[] digest = Core.sha512(content);
        got.put("content_hash_base64", b64(digest));
        for (Map.Entry<String, String> e : got.entrySet()) {
            assertEquals(v.get(e.getKey()).asText(), e.getValue(), e.getKey());
        }

        Record r = Sdpp.parseRecord(record);
        byte[] input = Bytes.concat(ascii("SDPP1"), new byte[]{0}, ascii(v.get("binding").asText()), new byte[]{0},
                ascii(r.unsigned()));
        assertEquals(v.get("signing_input_hex").asText(), hex(input), "signing input");
        assertEquals(record, r.unsigned() + v.get("signature_base64").asText(), "record up to b=");
        assertEquals(alg, r.algorithm());
        assertEquals(domain, r.domain());
        assertEquals(selector, r.selector());
        assertEquals(v.get("time").asLong(), r.time());
        assertEquals(source, r.source());
        assertArrayEquals(pk, r.publicKey());
        assertArrayEquals(digest, r.digest());
        assertArrayEquals(b64(v.get("signature_base64").asText()), r.signature());
        assertTrue(r.timestampTokens().isEmpty());
        assertTrue(MlDsa.verify(MlDsa.byName(alg), pk, input, r.signature()), "signature");

        SignOptions.Builder opts = SignOptions.builder().time(v.get("time").asLong()).source(source);
        byte[] sidecar = Sdpp.signDetached(content, domain, selector, key, opts.deterministic(true).build());
        assertEquals(record + "\n", ascii(sidecar), "deterministic record");
        byte[] hedged = Sdpp.signDetached(content, domain, selector, key, opts.deterministic(false).build());
        assertFalse(Arrays.equals(sidecar, hedged), "hedged signing must be randomized");
        assertEquals(sidecar.length, hedged.length);
        assertTrue(ascii(hedged).startsWith(r.unsigned()));
        for (byte[] sc : List.of(sidecar, hedged)) {
            List<OfflineResult> offline = Sdpp.verifyOffline(content, VerifyOptions.builder().sidecar(sc).build());
            assertEquals(1, offline.size());
            assertTrue(offline.get(0).valid(), offline.get(0).reason());
            assertEquals(alg, offline.get(0).algorithm());
            Net net = secure(Map.of(v.get("dns_owner").asText(), v.get("dns_txt").asText()));
            Report report = Sdpp.verify(content, net.options(VerifyOptions.builder().sidecar(sc)));
            assertStatuses(List.of(Sdpp.VERIFIED_DNSSEC), report, null);
            Result res = report.records().get(0);
            assertEquals(alg, res.algorithm());
            assertEquals(domain, res.domain());
            assertEquals(selector, res.selector());
            assertEquals(v.get("time").asLong(), res.time());
            assertEquals("absent", res.timeEvidence().status());
            assertEquals(1, report.keyLookups());
            assertEquals(1, net.keyCalls);
            assertEquals(0, net.httpsCalls);
            assertTrue(Sdpp.isVerified(report));
        }
    }

    @TestFactory
    Stream<DynamicTest> keyFiles() {
        List<JsonNode> files = list(V.get("key_files"));
        assertTrue(files.stream().anyMatch(k -> k.get("expect").asText().equals("load")));
        assertTrue(files.stream().anyMatch(k -> k.get("expect").asText().equals("reject")));
        return files.stream().map(k -> dynamicTest("key-" + k.get("id").asText(), () -> {
            byte[] pem = utf8(k.get("pem").asText());
            String passphrase = text(k, "passphrase");
            switch (k.get("expect").asText()) {
                case "load" -> {
                    SigningKey key = Sdpp.loadPrivateKey(pem, passphrase);
                    assertEquals(k.get("algorithm").asText(), key.algorithm());
                    assertEquals(k.get("seed_hex").asText(), hex(key.seed()));
                    if (passphrase != null) {
                        assertArrayEquals(key.seed(), Sdpp.loadPrivateKey(pem, utf8(passphrase)).seed());
                    }
                }
                case "reject" -> assertThrows(IllegalArgumentException.class,
                        () -> Sdpp.loadPrivateKey(pem, passphrase));
                default -> throw new AssertionError("expect " + k.get("expect").asText());
            }
        }));
    }

    // ---- sdpp-keyfile-vectors-00.json ----

    @TestFactory
    Stream<DynamicTest> labeledKeyFiles() {
        List<JsonNode> cases = list(read("sdpp-keyfile-vectors-00.json").get("cases"));
        assertTrue(cases.stream().anyMatch(c -> c.get("expect").asText().equals("load")));
        assertTrue(cases.stream().anyMatch(c -> c.get("expect").asText().equals("reject")));
        return cases.stream().map(c -> dynamicTest("keyfile-" + c.get("id").asText(), () -> {
            String content = c.get("file").asText();
            byte[] data = utf8(content);
            String passphrase = text(c, "passphrase");
            switch (c.get("expect").asText()) {
                case "load" -> {
                    KeyLabel label = new KeyLabel(c.get("domain").asText(), c.get("selector").asText(),
                            c.get("encrypted").asBoolean());
                    assertEquals(label, Sdpp.keyFileLabel(data));
                    assertEquals(label, Sdpp.keyFileLabel(content));
                    List<KeyFile> files = List.of(Sdpp.loadKeyFile(data, passphrase), Sdpp.loadKeyFile(content, passphrase));
                    for (KeyFile file : files) {
                        assertEquals(List.of(label.domain(), label.selector(), c.get("algorithm").asText(),
                                c.get("seed_hex").asText()), List.of(file.domain(), file.selector(),
                                file.key().algorithm(), hex(file.key().seed())));
                    }
                }
                case "reject" -> {
                    List<Executable> reads = List.of(() -> Sdpp.keyFileLabel(data),
                            () -> Sdpp.loadKeyFile(data, passphrase), () -> Sdpp.keyFileLabel(content),
                            () -> Sdpp.loadKeyFile(content, passphrase));
                    for (Executable read : reads) {
                        String message = assertThrows(IllegalArgumentException.class, read).getMessage();
                        assertTrue(message.contains(c.get("error_contains").asText()), message);
                    }
                }
                default -> throw new AssertionError("expect " + c.get("expect").asText());
            }
        }));
    }

    @TestFactory
    Stream<DynamicTest> versionEnvelopes() {
        byte[] hello = ascii("Hello, SDPP!\n");
        return list(V.get("version_envelopes")).stream().map(e -> dynamicTest(e.get("record").asText(), () -> {
            Report report = Sdpp.verify(hello, Fixtures.offlineHooks(VerifyOptions.builder()
                    .sidecar(ascii(e.get("record").asText() + "\n"))).build());
            assertStatuses(List.of(e.get("expect").asText()), report, null);
            assertEquals(0, report.keyLookups());
        }));
    }

    // ---- 2. sdpp-negative-vectors-00.json ----

    @TestFactory
    Stream<DynamicTest> negativeVectors() {
        JsonNode f = read("sdpp-negative-vectors-00.json");
        List<JsonNode> cases = list(f.get("cases"));
        Set<String> ids = new HashSet<>();
        for (JsonNode c : cases) {
            assertTrue(ids.add(c.get("id").asText()), "duplicate id " + c.get("id").asText());
        }
        return cases.stream().map(c -> dynamicTest(c.get("id").asText(), () -> negativeCase(c)));
    }

    private static void negativeCase(JsonNode c) {
        byte[] sidecar = null;
        JsonNode gen = c.get("generate");
        if (gen != null && !gen.isNull()) {
            assertTrue(!c.has("sidecar_base64") || c.get("sidecar_base64").isNull(), "generate and sidecar_base64");
            String line = gen.get("base_record").asText();
            int fill = gen.path("tst_fill").asInt(0);
            if (fill > 0) {
                line += "; tst=" + "A".repeat(fill);
            }
            sidecar = ascii((line + "\n").repeat(gen.get("lines").asInt()));
        } else if (c.has("sidecar_base64") && !c.get("sidecar_base64").isNull()) {
            sidecar = b64(c.get("sidecar_base64").asText());
        }
        JsonNode dns = c.path("dns");
        JsonNode https = c.path("https");
        Net net = new Net(name -> {
            JsonNode a = dns.get(name);
            if (a == null) {
                return new Answer(List.of(), "secure");
            }
            if (a.get("state").asText().equals("error")) {
                throw unavailable();
            }
            return new Answer(strings(a.get("txt")), a.get("state").asText());
        }, (domain, selector, ph) -> {
            JsonNode body = https.get(domain + "/" + selector);
            if (body == null || body.isNull()) {
                throw unavailable();
            }
            return utf8(body.asText());
        });
        VerifyOptions.Builder b = VerifyOptions.builder().sidecar(sidecar).filename(text(c, "filename"));
        JsonNode algorithms = c.get("algorithms");
        if (algorithms != null && !algorithms.isNull()) {
            b.algorithms(strings(algorithms));
        }
        Report report = Sdpp.verify(b64(c.get("content_base64").asText()), net.options(b));
        assertStatuses(strings(c.get("expect")), report, text(c, "expect_reason_contains"));
        int lookups = c.path("expect_key_lookups").asInt(0);
        assertEquals(lookups, report.keyLookups(), "keyLookups");
        assertEquals(lookups, net.keyCalls, "lookupTxt calls");
    }

    // ---- 3. sdpp-dns-assurance-cases-00.json ----

    @Test
    void publisherDeadlineCancelsStalledTransport() {
        var stopped = new java.util.concurrent.CountDownLatch(1);
        assertThrows(SdppDiscoveryException.class, () ->
            Doh.publisherFetch("example.org", "/", 256, 1, "timeout", (host, path, limit, deadline) -> {
                try {
                    Thread.sleep(10000);
                    throw new AssertionError("transport not cancelled");
                } catch (InterruptedException e) {
                    stopped.countDown();
                    throw new java.io.IOException(e);
                }
            }));
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(java.time.Duration.ofSeconds(2), () -> stopped.await());
    }

    @Test
    void dnsWireCases() throws Exception {
        JsonNode f = read("sdpp-dns-assurance-cases-00.json");
        var owner = org.xbill.DNS.Name.fromString(DNS_OWNER + ".");
        var query = Doh.buildQuery(owner, org.xbill.DNS.Type.TXT);
        byte[] bytes = query.toWire();
        assertArrayEquals(new byte[]{0, 8, 0, 4, 0, 1, 0, 0}, java.util.Arrays.copyOfRange(bytes, bytes.length - 8, bytes.length));
        var cases = list(f.get("wire_cases"));
        assertFalse(cases.isEmpty());
        for (var c : cases) {
            byte[] wire = c.get("wire_base64").binaryValue();
            String expected = c.get("expect").asText();
            if (expected.equals("error")) {
                assertThrows(SdppDiscoveryException.class, () -> Doh.readResponse(query, wire), c.get("id").asText());
            } else {
                Answer answer = Doh.readTxt(owner, Doh.readResponse(query, wire));
                assertEquals(new Answer(List.of(DNS_TXT), expected), answer, c.get("id").asText());
            }
        }
    }

    @TestFactory
    Stream<DynamicTest> dnsAssurance() {
        JsonNode f = read("sdpp-dns-assurance-cases-00.json");
        assertEquals(REF.get("id").asText(), f.get("vector").asText());
        assertEquals(DNS_OWNER, f.get("dns_owner").asText());
        return list(f.get("cases")).stream().map(c -> dynamicTest(c.get("id").asText(), () -> dnsCase(c)));
    }

    private static void dnsCase(JsonNode c) {
        byte[] content = c.hasNonNull("content_hex") ? hex(c.get("content_hex").asText()) : CONTENT;
        String state = c.get("dns_state").asText();
        String body = text(c, "https_body");
        Net net = new Net(name -> {
            assertEquals(DNS_OWNER, name, "lookup name");
            if (state.equals("error")) {
                throw unavailable();
            }
            return new Answer(strings(c.get("dns_txt")), state);
        }, (domain, selector, ph) -> {
            assertEquals(DOMAIN + "/" + SELECTOR, domain + "/" + selector, "HTTPS fetch");
            assertEquals(text(REF, "key_fingerprint_base64"), ph);
            if (body == null) {
                throw unavailable();
            }
            return utf8(body);
        });
        Report report = Sdpp.verify(content, net.options(VerifyOptions.builder().sidecar(SIDECAR)));
        assertStatuses(List.of(c.get("expect").asText()), report, text(c, "expect_reason_contains"));
        int keys = c.path("expect_key_lookups").asInt(0);
        int fetches = c.path("expect_https_lookups").asInt(0);
        assertEquals(keys, report.keyLookups(), "keyLookups");
        assertEquals(fetches, report.httpsLookups(), "httpsLookups");
        assertEquals(keys, net.keyCalls, "lookupTxt calls");
        assertEquals(fetches, net.httpsCalls, "fetchHttpsKey calls");
    }

    @TestFactory
    Stream<DynamicTest> redirectCases() {
        JsonNode f = read("sdpp-dns-assurance-cases-00.json");
        List<JsonNode> cases = list(f.get("redirect_cases"));
        assertFalse(cases.isEmpty());
        return cases.stream().map(c -> dynamicTest(c.get("status").asInt() + " " + c.get("domain").asText() + " -> "
                + c.get("location").asText(), () -> assertEquals(c.get("expect").asText().equals("follow"),
                Sdpp.redirectAllowed(c.get("domain").asText(), c.get("selector").asText(), text(c, "ph"), c.get("status").asInt(),
                        c.get("location").asText()))));
    }

    // ---- 4. sdpp-timestamp-example-00.json ----

    private static JsonNode timestampFixture() {
        JsonNode f = read("sdpp-timestamp-example-00.json");
        org.junit.jupiter.api.Assertions.assertTrue(f.has("direct_token_base64"), "sdpp-timestamp-example-00.json has not been regenerated yet");
        return f;
    }

    private static Long longOrNull(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v == null || v.isNull() ? null : v.asLong();
    }

    private static void assertEvidence(JsonNode expect, TimeEvidence got, boolean exactWarnings) {
        assertEquals(expect.get("status").asText(), got.status(), "status");
        assertEquals(expect.get("tokens").asInt(), got.tokens(), "tokens");
        assertEquals(longOrNull(expect, "trusted_time"), got.trustedTime(), "trusted_time");
        assertEquals(expect.get("accuracy_ms").asDouble(), got.accuracyMs(), "accuracy_ms");
        assertEquals(text(expect, "authority"), got.authority(), "authority");
        assertEquals(longOrNull(expect, "renewed_time"), got.renewedTime(), "renewed_time");
        assertEquals(text(expect, "renewed_authority"), got.renewedAuthority(), "renewed_authority");
        assertEquals(longOrNull(expect, "renew_before"), got.renewBefore(), "renew_before");
        assertEquals(expect.get("proofs").size(), got.proofs().size());
        for (int i = 0; i < got.proofs().size(); i++) {
            JsonNode p = expect.get("proofs").get(i);
            assertEquals(new TimeEvidence.Proof(p.get("token").asInt(), p.get("renewal").asBoolean(),
                    p.get("time").asLong(), text(p, "authority"), text(p, "anchor_sha256"),
                    text(p, "trust_source"), text(p, "trust_version")), got.proofs().get(i));
        }
        if (exactWarnings) {
            assertEquals(strings(expect.get("warnings")), got.warnings(), "warnings");
        } else {
            assertEquals(expect.get("warnings").size(), got.warnings().size(), () -> "warnings " + got.warnings());
        }
    }

    private static Report verifyWithRoots(String record, List<X509Certificate> roots) {
        VerifyOptions.Builder b = VerifyOptions.builder().sidecar(ascii(record + "\n"));
        if (roots != null) {
            b.tsaRoots(roots);
        }
        Net net = secure();
        Report report = Sdpp.verify(CONTENT, net.options(b));
        assertEquals(0, net.httpsCalls);
        return report;
    }

    @Test
    void timestampTrust() {
        JsonNode f = read("sdpp-timestamp-trust-00.json");
        Record record = Sdpp.parseRecord(f.get("record").asText());
        byte[] token = b64(record.timestampTokens().getFirst());
        for (String roots : List.of("public", Sdpp.PUBLIC_TSA_ROOTS_PEM)) {
            JsonNode expect = f.get(roots.equals("public") ? "expected_public" : "expected_custom");
            TimestampProof p = Sdpp.verifyTimestamp(token, record.signature(), roots);
            assertEquals(text(expect, "authority"), p.authority());
            assertEquals(text(expect, "anchor_sha256"), p.anchorSha256());
            assertEquals(text(expect, "trust_source"), p.trustSource());
            assertEquals(text(expect, "trust_version"), p.trustVersion());
        }
        assertThrows(IllegalArgumentException.class, () -> Sdpp.verifyTimestamp(token, record.signature(), List.of()));
    }

    @Test
    void timestampExample() {
        JsonNode f = timestampFixture();
        List<X509Certificate> roots = Sdpp.loadTsaRoots(f.get("tsa_root_pem").asText());
        byte[] signature = Sdpp.parseRecord(RECORD).signature();
        byte[] direct = b64(f.get("direct_token_base64").asText());
        byte[] renewal = b64(f.get("renewal_token_base64").asText());
        byte[] backdated = b64(f.get("backdated_renewal_token_base64").asText());
        JsonNode expect = f.get("expected_time_evidence");

        TimestampProof p = Sdpp.verifyTimestamp(direct, signature, roots);
        assertEquals(f.get("direct_time").asLong(), p.time());
        assertEquals(text(expect, "authority"), p.authority());
        assertTrue(p.notAfter() > p.time());
        p = Sdpp.verifyTimestamp(renewal, direct, roots);
        assertEquals(f.get("renewal_time").asLong(), p.time());
        assertEquals(text(expect, "renewed_authority"), p.authority());
        p = Sdpp.verifyTimestamp(backdated, direct, roots);
        assertEquals(f.get("backdated_renewal_time").asLong(), p.time());
        assertTrue(p.time() < f.get("direct_time").asLong());
        assertThrows(SdppEvidenceException.class, () -> Sdpp.verifyTimestamp(direct, signature, "public"));
        assertThrows(SdppEvidenceException.class, () -> Sdpp.verifyTimestamp(renewal, signature, roots));
        assertThrows(SdppEvidenceException.class, () -> Sdpp.verifyTimestamp(direct, direct, roots));

        String withTokens = f.get("record_with_tokens").asText();
        assertEquals("trusted", verifyWithRoots(f.get("record_with_joint_token").asText(), roots).records().get(0).timeEvidence().status());
        assertEquals("untrusted", verifyWithRoots(f.get("record_with_tampered_token").asText(), roots).records().get(0).timeEvidence().status());
        assertEquals(List.of(b64(direct), b64(renewal)), Sdpp.parseRecord(withTokens).timestampTokens());
        Report report = verifyWithRoots(withTokens, roots);
        assertStatuses(List.of(Sdpp.VERIFIED_DNSSEC), report, null);
        assertEvidence(expect, report.records().get(0).timeEvidence(), true);
        TimeEvidence unchecked = verifyWithRoots(withTokens, null).records().get(0).timeEvidence();
        assertEquals("not checked", unchecked.status());
        assertEquals(2, unchecked.tokens());
        TimeEvidence untrusted = verifyWithRoots(withTokens, Sdpp.loadTsaRoots(Sdpp.PUBLIC_TSA_ROOTS_PEM))
                .records().get(0).timeEvidence();
        assertEquals("untrusted", untrusted.status());
        assertNull(untrusted.trustedTime());

        report = verifyWithRoots(f.get("record_with_backdated_renewal").asText(), roots);
        assertStatuses(List.of(Sdpp.VERIFIED_DNSSEC), report, null);
        assertEvidence(f.get("expected_backdated_time_evidence"), report.records().get(0).timeEvidence(), false);
    }

    @Test
    void timestampExamplePostQuantumToken() {
        JsonNode pq = timestampFixture().get("pq");
        assertNotEquals(null, pq);
        List<X509Certificate> roots = Sdpp.loadTsaRoots(pq.get("tsa_root_pem").asText());
        byte[] token = b64(pq.get("token_base64").asText());
        byte[] signature = Sdpp.parseRecord(RECORD).signature();
        SdppEvidenceException e = assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(token, signature, roots));
        assertTrue(e.getMessage().contains("unsupported token algorithm"), e.getMessage());
        Report report = verifyWithRoots(pq.get("record_with_token").asText(), roots);
        assertStatuses(List.of(Sdpp.VERIFIED_DNSSEC), report, null);
        TimeEvidence ev = report.records().get(0).timeEvidence();
        assertEquals("untrusted", ev.status());
        assertEquals(1, ev.tokens());
        assertNull(ev.trustedTime());
        assertNull(ev.renewBefore());
        assertEquals(List.of("Timestamp 1 ignored: unsupported token algorithm"), ev.warnings());
    }

    // ---- 5. sdpp-embedded-vectors-00.json ----

    /** A byte of C (outside the SDPP payload and the container fields that frame it) per binding. */
    private static int flipOffset(String binding, byte[] unsigned, byte[] signed) {
        return switch (binding) {
            case "png" -> 40;
            case "jpeg", "mp3" -> signed.length - 40;
            case "webp", "gif" -> 24;
            case "pdf" -> 200;
            case "mov", "mp4" -> unsigned.length - 40;
            case "webm" -> 80;
            case "docx", "xlsx", "pptx" -> 100;
            case "html" -> signed.length - 40;
            case "js" -> 20;
            case "css" -> 15;
            case "json" -> 12;
            default -> throw new IllegalArgumentException(binding);
        };
    }

    @TestFactory
    Stream<DynamicTest> embeddedVectors() {
        JsonNode f = Fixtures.embedded();
        assertEquals(REF.get("id").asText(), f.get("vector").asText());
        assertEquals(DNS_OWNER, f.get("dns_owner").asText());
        assertEquals(DNS_TXT, f.get("dns_txt").asText());
        List<JsonNode> cases = list(f.get("cases"));
        List<String> bindings = new ArrayList<>();
        for (JsonNode c : cases) {
            if (!c.has("expect") && c.get("id").asText().equals(c.get("binding").asText())) {
                bindings.add(c.get("binding").asText());
            }
        }
        assertEquals(Sdpp.SUPPORTED_FORMATS, bindings, "one case per binding, in routing order");
        assertTrue(cases.stream().anyMatch(c -> c.get("id").asText().equals("jpeg-multisegment")));
        assertTrue(cases.stream().anyMatch(c -> c.has("expect")));
        List<JsonNode> profiles = list(f.get("profiles"));
        assertFalse(profiles.isEmpty());
        return Stream.concat(cases.stream().map(c -> dynamicTest(c.get("id").asText(), () -> embeddedCase(c))),
                profiles.stream().map(c -> dynamicTest(c.get("id").asText(), () -> {
                    String filename = c.get("filename").asText();
                    byte[] input = b64(c.get("input_base64").asText());
                    String detected = Sdpp.detectFormat(input, filename);
                    assertEquals(c.get("detect").asText(), detected == null ? "" : detected);
                    SignResult r = Sdpp.signFile(input, DOMAIN, SELECTOR, KEY, SignOptions.builder().filename(filename).build());
                    assertEquals(c.get("mode").asText(), r.mode());
                    assertArrayEquals(input, r.sidecar() == null ? Sdpp.stripEmbedded(r.file(), filename) : r.file());
                })));
    }

    private static void embeddedCase(JsonNode c) {
        String binding = c.get("binding").asText();
        String filename = c.get("filename").asText();
        byte[] signed = b64(c.get("signed_base64").asText());
        Net net = secure();
        Report report = Sdpp.verify(signed, net.options(VerifyOptions.builder().filename(filename)));
        if (c.has("expect")) {
            assertStatuses(List.of(c.get("expect").asText()), report, null);
            assertEquals(binding, report.binding(), "a file-level failure keeps the detected format");
            assertEquals(0, net.keyCalls);
            assertThrows(SdppFormatException.class, () -> Sdpp.extractEmbedded(signed, filename));
            assertThrows(SdppFormatException.class,
                    () -> Sdpp.verifyOffline(signed, VerifyOptions.builder().filename(filename).build()));
            return;
        }
        List<String> records = strings(c.get("records"));
        byte[] unsigned = b64(c.get("unsigned_base64").asText());
        String payload = String.join("\n", records) + "\n";
        assertStatuses(Collections.nCopies(records.size(), Sdpp.VERIFIED_DNSSEC), report, null);
        assertEquals(binding, report.binding());
        assertEquals(1, report.keyLookups(), "one owner name, looked up once");
        assertEquals(1, net.keyCalls);
        assertEquals(c.get("content_sha512_base64").asText(), b64(Core.sha512(unsigned)));

        Extracted found = Sdpp.extractEmbedded(signed, filename);
        assertEquals(binding, found.format());
        assertArrayEquals(unsigned, found.content());
        assertEquals(payload, ascii(found.payload()));
        assertEquals(records, Sdpp.parseSidecar(found.payload()));
        assertEquals(binding, Sdpp.detectFormat(signed, filename));
        assertEquals(binding, Sdpp.detectFormat(unsigned, filename));
        assertArrayEquals(unsigned, Sdpp.stripEmbedded(signed, filename));
        assertThrows(SdppFormatException.class, () -> Sdpp.stripEmbedded(unsigned, filename));
        Extracted bare = Sdpp.extractEmbedded(unsigned, filename);
        assertNull(bare.payload());
        assertArrayEquals(unsigned, bare.content());

        List<OfflineResult> offline = Sdpp.verifyOffline(signed, VerifyOptions.builder().filename(filename).build());
        assertEquals(records.size(), offline.size());
        for (OfflineResult r : offline) {
            assertTrue(r.valid(), r.reason());
            assertEquals(ALG, r.algorithm());
        }

        byte[] again = unsigned;
        for (int i = 0; i < records.size(); i++) {
            SignOptions opts = SignOptions.builder().time(T + i).deterministic(true).filename(filename).embed(true).build();
            if (i == 0) {
                SignResult res = Sdpp.signFile(again, DOMAIN, SELECTOR, KEY, opts);
                assertEquals("embedded", res.mode());
                assertEquals(binding, res.format());
                assertNull(res.sidecar());
            }
            byte[] before = again.clone();
            byte[] next = Sdpp.signEmbedded(again, DOMAIN, SELECTOR, KEY, opts);
            assertArrayEquals(before, again, "the input is never modified");
            again = next;
        }
        assertArrayEquals(signed, again, "deterministic re-signing reproduces signed_base64");

        byte[] flipped = signed.clone();
        flipped[flipOffset(binding, unsigned, signed)] ^= 1;
        try {
            Extracted x = Sdpp.extractEmbedded(flipped, filename);
            assertTrue(x != null && !Arrays.equals(unsigned, x.content()) && payload.equals(ascii(x.payload())),
                    "the flipped byte is in C");
        } catch (SdppFormatException expected) {
            // the container no longer parses: also Invalid
        }
        Report bad = Sdpp.verify(flipped, secure(Map.of()).options(VerifyOptions.builder().filename(filename)));
        assertFalse(bad.records().isEmpty());
        assertEquals(Sdpp.INVALID, bad.records().get(0).status());
    }

    /**
     * The ZIP comment of an Office file holds at most 65,535 octets: six mldsa87 records fit, a seventh does not, and
     * signFile then falls back to a sidecar without touching the file.
     */
    @Test
    void officeCapacity() {
        for (String id : List.of("docx", "xlsx", "pptx")) {
            JsonNode c = list(Fixtures.embedded().get("cases")).stream()
                    .filter(x -> x.get("id").asText().equals(id)).findFirst().orElseThrow();
            byte[] file = b64(c.get("signed_base64").asText());
            for (int i = 1; i < 6; i++) {
                file = Sdpp.signEmbedded(file, DOMAIN, SELECTOR, KEY, SignOptions.builder().time(T + i).build());
            }
            byte[] before = file.clone();
            byte[] full = file;
            SdppFormatException e = assertThrows(SdppFormatException.class,
                    () -> Sdpp.signEmbedded(full, DOMAIN, SELECTOR, KEY, SignOptions.builder().time(T + 6).build()));
            assertTrue(e.getMessage().contains("65535") || e.getMessage().contains("65,535"), e.getMessage());
            assertArrayEquals(before, file);
            SignResult res = Sdpp.signFile(file, DOMAIN, SELECTOR, KEY, SignOptions.builder().time(T + 6).build());
            assertEquals("detached", res.mode());
            assertNull(res.format());
            assertArrayEquals(before, res.file());
            assertArrayEquals(before, file);
            assertStatuses(List.of(Sdpp.VERIFIED_DNSSEC),
                    Fixtures.verifySecure(file, VerifyOptions.builder().sidecar(res.sidecar())), null);
            assertStatuses(Collections.nCopies(6, Sdpp.VERIFIED_DNSSEC),
                    Fixtures.verifySecure(file, VerifyOptions.builder()), null);
        }
    }
}
