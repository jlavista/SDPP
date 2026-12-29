package net.sdpp;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class PublishedKeyTest {
    private static final String PH = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==";
    private static final String STEM = "gh7q-lenc-mzts-7hep-z4d3";
    private static final String NAME = STEM + ".json";
    private static final String URL = "https://example.org/.well-known/sdpp/" + NAME;
    private static final String JSON = text(REF, "https_body");
    private static final String MARKER = "{\"v\":\"SDPP1\",\"d\":\"example.org\",\"s\":\"key1\",\"a\":\"mldsa87\",\"ph\":\"\"}\n";

    @Test
    void exactlyOneHundredBitsLocateButNeverAuthorize() {
        String abc = b64(Core.keyDigest(ascii("abc")));
        assertEquals("3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==", abc);
        assertEquals("3wxt-limt-mf5l-vtcb-one2", Sdpp.keyFileStem(abc));
        String other = Sdpp.httpsKeyFile(new byte[2592], DOMAIN, SELECTOR);
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(ascii(JSON), ascii(other))));
        Sdpp.checkKeyFiles(List.of(ascii(JSON), ascii(other.replace("key1", "key2"))));
        for (String bad : List.of(abc.substring(0, 86), abc.substring(0, 85) + "x==", b64(new byte[63]),
                b64(new byte[65]), abc.replace('+', '-'))) {
            assertThrows(SdppFormatException.class, () -> Sdpp.keyFileStem(bad));
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(JSON.replace(PH, bad))));
        }
        byte[] digest = b64(PH);
        digest[12] ^= 0x08;
        String collision = b64(digest);
        assertEquals(STEM, Sdpp.keyFileStem(collision));
        var bad = ascii(JSON.replace(PH, collision));
        assertThrows(SdppFormatException.class, () -> Sdpp.checkKeyFiles(List.of(ascii(JSON), bad)));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.validateKeyFile(ascii(JSON), DOMAIN, SELECTOR, ALG, collision, NAME));
        var net = new Net(name -> new Answer(List.of(DNS_TXT), "insecure"), (d, s, ph) -> bad);
        var result = Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(SIDECAR))).records().getFirst();
        assertEquals(Sdpp.UNABLE_TO_VERIFY, result.status());
        digest[12] ^= 0x18;
        assertNotEquals(STEM, Sdpp.keyFileStem(b64(digest)));
    }

    @Test
    void revocationIsInspectableButHasNoLocationOrActiveBinding() {
        assertEquals(MARKER, Sdpp.revocationHttpsKeyFile(DOMAIN, SELECTOR, PH, ALG));
        assertThrows(SdppFormatException.class, () -> Sdpp.revocationHttpsKeyFile(DOMAIN, SELECTOR, "", ALG));
        byte[] body = ascii(MARKER);
        var file = Sdpp.inspectKeyFile(body);
        assertEquals(List.of(DOMAIN, SELECTOR, ALG, ""), List.of(file.domain(), file.selector(), file.algorithm(), file.ph()));
        assertTrue(file.revoked());
        assertNull(file.filename());
        assertNull(file.url());
        assertNull(file.publicKeyBase64());
        assertEquals(file, PublishedKey.parse(body, PublishedKey.Source.ARCHIVE));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.validateKeyFile(body, DOMAIN, SELECTOR, ALG, PH, NAME));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(body)));
        for (String bad : List.of(MARKER.stripTrailing(), MARKER.replace("}", ",\"na\":1}"), MARKER.replace("\n", "\r\n"),
                MARKER + "\n", JSON.replace(PH, "")))
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(bad)));
        var net = new Net(name -> new Answer(List.of(DNS_TXT), "insecure"), (d, s, ph) -> body);
        assertEquals(List.of(Sdpp.UNABLE_TO_VERIFY), statuses(Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(SIDECAR)))));
    }

    @Test
    void renamedExportsAreSelfDescribingButNotAuthorized() throws IOException {
        byte[] key = KEY.publicKey();
        assertEquals(JSON, Sdpp.httpsKeyFile(key, DOMAIN, SELECTOR));
        assertEquals(JSON, Sdpp.publicKeyFile(key, DOMAIN, SELECTOR));
        assertEquals(URL, Sdpp.publicKeyUrl(DOMAIN, SELECTOR, PH));
        var work = work("published-keys");
        var original = Files.write(work.resolve(NAME), ascii(JSON));
        var renamed = Files.move(original, work.resolve("download"));
        var file = Sdpp.inspectKeyFile(Files.readAllBytes(renamed));
        Files.delete(renamed);
        assertEquals(DOMAIN, file.domain());
        assertEquals(SELECTOR, file.selector());
        assertEquals(PH, file.ph());
        assertEquals(NAME, file.filename());
        assertEquals(URL, file.url());
        assertArrayEquals(key, b64(file.publicKeyBase64()));
        for (String field : List.of("\"v\":\"SDPP1\",", "\"d\":\"example.org\",", "\"s\":\"key1\",", "\"a\":\"mldsa87\",")) {
            for (String replacement : List.of("", field + field, field.substring(0, 5) + "\",")) {
                var broken = ascii(JSON.replace(field, replacement));
                assertThrows(SdppFormatException.class, () -> Sdpp.validateKeyFile(broken, DOMAIN, SELECTOR, ALG, PH, NAME));
            }
        }
        for (String bad : List.of(DNS_TXT, b64(key), JSON.replace(DOMAIN, "Example.org"), JSON.replace(DOMAIN, "example.org."),
                JSON.replace(SELECTOR, "-bad"), JSON.replace("}", ",\"na\":01}"), JSON.replace("}", ",\"na\":253402300800}"),
                JSON.replace("}", ",\"na\":\"1\"}"), JSON.replace(ALG, "mldsa65"), JSON.replace(ALG, "future"))) {
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(bad)));
        }
        assertFalse(Sdpp.isVerified(Sdpp.verify(CONTENT, offlineHooks(VerifyOptions.builder().sidecar(ascii(JSON))).build())));
    }

    @Test
    void publisherIdentityAndConflicts() {
        var txt = ascii(JSON);
        for (String[] change : List.of(new String[]{DOMAIN, "sub.example.org", "domain"},
                new String[]{SELECTOR, "key2", "selector"}, new String[]{ALG, "mldsa65", "algorithm"})) {
            var changed = ascii(change[0].equals(ALG) ? Sdpp.httpsKeyFile(new byte[1952], DOMAIN, SELECTOR)
                    : JSON.replace(change[0], change[1]));
            var error = assertThrows(SdppDiscoveryException.class, () ->
                    Sdpp.validateKeyFile(changed, DOMAIN, SELECTOR, ALG, PH, NAME));
            assertTrue(error.getMessage().contains(change[2] + " mismatch"));
        }
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.validateKeyFile(txt, DOMAIN, SELECTOR, ALG, PH, "key1.txt"));
        Sdpp.checkKeyFiles(List.of(txt, ascii(Sdpp.publicKeyFile(KEY.publicKey(), DOMAIN, SELECTOR)),
                ascii(Sdpp.httpsKeyFile(KEY.publicKey(), "sub.example.org", SELECTOR))));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(txt, ascii(JSON.replace("key1", "key2")))));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(txt,
                ascii(Sdpp.httpsKeyFile(KEY.publicKey(), DOMAIN, SELECTOR, 0L)))));
        var net = new Net(name -> new Answer(List.of(DNS_TXT), "insecure"), (d, s, ph) -> txt);
        var sidecar = Bytes.concat(SIDECAR, SIDECAR, Sdpp.signDetached(CONTENT, "sub.example.org", SELECTOR, KEY),
                Sdpp.signDetached(CONTENT, DOMAIN, "key2", KEY));
        var report = Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(sidecar)));
        assertEquals(List.of(Sdpp.VERIFIED_DNS_HTTPS, Sdpp.VERIFIED_DNS_HTTPS, Sdpp.UNABLE_TO_VERIFY, Sdpp.UNABLE_TO_VERIFY),
                statuses(report));
        assertEquals(3, report.httpsLookups());
    }

    @Test
    void originalKeyLocatesHistoryButCannotOverrideDns() {
        var record = Sdpp.parseRecord(RECORD);
        String original = Sdpp.keyFingerprint(record.publicKey());
        var next = SigningKey.fromSeed(ALG, new byte[32]);
        String rotated = Sdpp.keyFingerprint(next.publicKey());
        assertNotEquals(Sdpp.keyFileStem(original), Sdpp.keyFileStem(rotated));
        var net = new Net(name -> { throw unavailable(); }, Fixtures::noNetwork);
        assertFalse(Sdpp.isVerified(Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(SIDECAR)))));
        String oldUrl = Sdpp.httpsKeyUrl(record.domain(), record.selector(), original);
        assertEquals(URL, oldUrl);
        var history = Sdpp.validateKeyFile(ascii(JSON), DOMAIN, SELECTOR, record.algorithm(), original, NAME);
        assertEquals(oldUrl, history.url());
        var current = new Net(name -> new Answer(List.of(Sdpp.dnsTxtRecord(next.publicKey())), "insecure"),
                (domain, selector, ph) -> {
                    assertEquals(rotated, ph);
                    return ascii(Sdpp.httpsKeyFile(next.publicKey(), domain, selector));
                });
        byte[] both = Bytes.concat(Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, next), SIDECAR);
        var report = Sdpp.verify(CONTENT, current.options(VerifyOptions.builder().sidecar(both)));
        assertEquals(List.of(Sdpp.VERIFIED_DNS_HTTPS, Sdpp.UNABLE_TO_VERIFY), statuses(report));
        assertEquals(1, report.httpsLookups());
    }

    @Test
    void archiveWindowIsNewestFirstAndReportsTruncation() {
        var days = List.of(1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 10, 10, 11, 12, 33);
        record Window(int rows, int size) {}
        var windows = List.of(new Window(8, 65536), new Window(9, 0), new Window(days.size(), 0), new Window(8, 65537));
        for (String id : List.of("ia", "arquivo")) {
            boolean ia = id.equals("ia");
            for (var window : windows) {
                var rows = days.stream().limit(window.rows()).map(day -> {
                    String stamp = "201601" + (day < 10 ? "0" : "") + day + "000000";
                    String url = URL + (day == 11 ? "?other" : "");
                    String status = day == 12 ? "404" : "200";
                    return ia ? "[\"%s\",\"%s\",\"%s\",\"-\"]".formatted(stamp, url, status)
                            : "{\"timestamp\":\"%s\",\"url\":\"%s\",\"status\":\"%s\",\"digest\":\"-\"}".formatted(stamp, url, status);
                }).toList();
                String index = ia ? "[[\"timestamp\",\"original\",\"statuscode\",\"digest\"]," + String.join(",", rows) + "]"
                        : String.join("\n", rows);
                byte[] bytes = ascii(index + " ".repeat(Math.max(0, window.size() - index.length())));
                var policy = new Witness.Policy(List.of(id), 1, 0, (url, limit, at) -> {
                    if (at == null) {
                        assertEquals(65536, limit);
                        assertTrue(url.endsWith(ia ? "&limit=-9" : "&sort=reverse&limit=9"));
                        return bytes;
                    }
                    assertEquals(4096, limit);
                    assertTrue(bytes.length <= 65536);
                    return ascii(url.contains("20160110000000id_/") ? MARKER : JSON);
                });
                var result = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).witness(policy)
                        .lookupProvider((name, op) -> new Answer(List.of(DNS_TXT), "insecure")).build()).records().getFirst();
                var witness = result.witnesses().getFirst();
                assertEquals(window.rows() >= 9 || bytes.length > 65536, witness.note().contains("truncated"));
                if (bytes.length > 65536) {
                    assertTrue(witness.observations().isEmpty());
                    assertEquals(Sdpp.VERIFIED_DNS, result.status());
                    continue;
                }
                int newest = window.rows() == days.size() ? 10 : 8;
                assertEquals(8, witness.observations().size());
                for (int i = 0; i < 8; i++) {
                    String stamp = "201601" + (newest - i < 10 ? "0" : "") + (newest - i) + "000000";
                    assertTrue(witness.observations().get(i).url().endsWith(stamp + "id_/" + URL));
                }
                assertEquals(newest == 10 ? Sdpp.UNABLE_TO_VERIFY : Sdpp.VERIFIED_PUBLIC_RECORD, result.status());
            }
        }
    }

    @Test
    void secureSecondariesCannotReplaceAnUnavailablePrimary() {
        for (String reserve : List.of("same", "timeout", "changed", "insecure", "revoked")) {
            var options = VerifyOptions.builder().sidecar(SIDECAR).resolver("google").lookupProvider((owner, id) -> {
                if (id.equals("google")) return null;
                return switch (id.equals("dnssb") ? reserve : "same") {
                    case "timeout" -> null;
                    case "changed" -> new Answer(List.of(DNS_TXT + "; na=123"), "secure");
                    case "insecure" -> new Answer(List.of(DNS_TXT), "insecure");
                    case "revoked" -> new Answer(List.of("v=SDPP1; a=mldsa87; ph="), "secure");
                    default -> new Answer(List.of(DNS_TXT), "secure");
                };
            }).witness(new Witness.Policy(List.of("ia"), 1, 0, (url, limit, at) -> fail("witness lookup")))
                    .fetchHttpsKey(Fixtures::noNetwork).build();
            var report = Sdpp.verify(CONTENT, options);
            var record = report.records().getFirst();
            assertEquals(reserve.equals("revoked") ? Sdpp.REVOKED : Sdpp.UNABLE_TO_VERIFY, record.status());
            assertEquals(List.of("same", "timeout").contains(reserve), record.reason().contains("Primary resolver google unavailable"));
            assertEquals(reserve.equals("timeout") ? List.of("cloudflare", "quad9") : List.of("cloudflare", "quad9", "dnssb"),
                    record.resolvers());
            assertNull(record.publicRecord());
            assertEquals(0, report.httpsLookups());
        }
    }

    @Test
    void publisherResponseNeedsJson() {
        Doh.checkResponse(200, "Application/JSON; charset=utf-8", "identity", "application/json");
        for (String type : List.of("", "text/plain", "application/jsonp"))
            assertThrows(SdppDiscoveryException.class, () -> Doh.checkResponse(200, type, "identity", "application/json"));
    }

    private static byte[] gzip(byte[] body) throws IOException {
        var wire = new ByteArrayOutputStream();
        try (var gzip = new GZIPOutputStream(wire)) { gzip.write(body); }
        return wire.toByteArray();
    }

    @Test
    void gzipReplayPreservesBytesAndEnforcesBothLimits() throws IOException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        byte[] body = ascii(JSON), wire = gzip(body);
        assertArrayEquals(body, Witness.replayBytes(wire, "gzip", deadline));
        assertArrayEquals(wire, Witness.replayBytes(wire, "identity", deadline));
        assertEquals(4096, Witness.replayBytes(gzip(new byte[4096]), "gzip", deadline).length);
        assertThrows(IOException.class, () -> Witness.replayBytes(gzip(new byte[4097]), "gzip", deadline));
        assertThrows(IOException.class, () -> Witness.replayBytes(wire, "gzip, gzip", deadline));
        assertThrows(IOException.class, () -> Witness.replayBytes(wire, "gzip", System.nanoTime() - 1));
        assertThrows(IOException.class, () -> Witness.replayBytes(Arrays.copyOf(wire, wire.length - 1), "gzip", deadline));
        // A long optional filename pads a valid compressed stream without changing the decoded body.
        for (int size : List.of(8192, 8193)) {
            var padded = Arrays.copyOf(wire, size);
            padded[3] |= 8;
            int offset = size - wire.length + 10;
            Arrays.fill(padded, 10, offset - 1, (byte)'x');
            padded[offset - 1] = 0;
            System.arraycopy(wire, 10, padded, offset, wire.length - 10);
            if (size == 8192) assertArrayEquals(body, Witness.replayBytes(padded, "GZip", deadline));
            else assertThrows(IOException.class, () -> Witness.replayBytes(padded, "gzip", deadline));
        }
    }

    @Test
    void archiveChecksOriginalIdentityAtTheExactUrl() {
        var index = ascii("[[\"timestamp\",\"original\",\"statuscode\",\"digest\"],[\"20160101000000\",\""
                + URL + "\",\"200\",\"-\"]]");
        String future = JSON.replace(ALG, "future-1").replace(b64(KEY.publicKey()), "+/8=")
                .replace(PH, b64(Core.keyDigest(b64("+/8="))));
        var largeKey = new byte[2952];
        String full = JSON.replace(ALG, "future1").replace(b64(KEY.publicKey()), b64(largeKey))
                .replace(PH, b64(Core.keyDigest(largeKey)));
        assertEquals(4096, full.length());
        var conflicts = List.of(JSON.replace(DOMAIN, "sub.example.org"), JSON.replace(SELECTOR, "key2"),
                Sdpp.httpsKeyFile(new byte[1952], DOMAIN, SELECTOR), JSON.replace("}", ",\"na\":0}"),
                full, future, MARKER.replace(ALG, "future-1"));
        var malformed = List.of(DNS_TXT, JSON.replace("\n", "\r\n"), JSON.stripTrailing(), JSON.replace(ALG, "mldsa65"),
                full.replace(DOMAIN, "x" + DOMAIN), future.replace("+/8=", "+/9="), future.replace("+/8=", ""), future.replace("+/8=", "AAAA"));
        var captures = new java.util.ArrayList<>(conflicts);
        captures.addAll(malformed);
        for (String capture : captures) {
            var policy = new Witness.Policy(List.of("ia"), 1, 0, (url, limit, at) -> at == null ? index : ascii(capture));
            var result = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).witness(policy)
                    .lookupProvider((name, id) -> new Answer(List.of(DNS_TXT), "insecure")).build());
            assertEquals(malformed.contains(capture) ? Sdpp.VERIFIED_DNS : Sdpp.UNABLE_TO_VERIFY, result.records().getFirst().status());
        }
    }
}
