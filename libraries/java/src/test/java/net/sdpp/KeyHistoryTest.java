package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DNS_TXT;
import static net.sdpp.Fixtures.DOMAIN;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.RECORD;
import static net.sdpp.Fixtures.SELECTOR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.statuses;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the key history fixture does not reach: option {@code historyPointer} of every signing function, the
 * {@code notAfter} key record builders, the retirement cutoff on the DNS + HTTPS path, the {@code fetchHistory}
 * rules through the {@link Doh.Getter} seam (never the network), and the published example history.
 */
class KeyHistoryTest {
    private static final String POINTER = Fixtures.b64(Core.sha512(ascii("v=SDPPKH1; a history entry")));
    private static final String KH = "; kh=" + POINTER + "\n";

    private static SignOptions.Builder withPointer(String pointer) {
        return SignOptions.builder().time(T).historyPointer(pointer);
    }

    /** Values that are not canonical padded Base64 of 64 octets. */
    private static List<String> badPointers() {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        String trailingBits = POINTER.substring(0, 85) + alphabet.charAt(alphabet.indexOf(POINTER.charAt(85)) + 1)
                + "==";
        return List.of("", "AAAA", POINTER.substring(0, 86), trailingBits, POINTER + " ", POINTER + "; tst=AAAA",
                Fixtures.b64(Arrays.copyOf(Core.sha512(ascii("x")), 32)));
    }

    // ---- historyPointer ----

    @Test
    void signDetachedAppendsTheHistoryPointerAsUnsignedEvidence() {
        byte[] sidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                withPointer(POINTER).deterministic(true).build());
        assertEquals(RECORD + KH, ascii(sidecar), "kh follows b= and is not signed");
        assertEquals(List.of(Map.entry("kh", POINTER)), Sdpp.parseRecord(RECORD + "; kh=" + POINTER).evidence());
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(CONTENT,
                VerifyOptions.builder().sidecar(sidecar))));
        List<String> lines = Sdpp.parseSidecar(Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().existingSidecar(sidecar).build()));
        assertEquals(RECORD + "; kh=" + POINTER, lines.get(0));
        assertFalse(lines.get(1).contains("; kh="), "the option belongs to each new signature");
    }

    @Test
    void embeddingSignersAppendTheHistoryPointer() {
        byte[] png = Fixtures.unsigned("png");
        byte[] signed = Sdpp.signEmbedded(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).filename("a.png").build());
        assertTrue(ascii(Sdpp.extractEmbedded(signed, "a.png").payload()).endsWith(KH));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(signed,
                VerifyOptions.builder().filename("a.png"))));

        SignResult embedded = Sdpp.signFile(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).filename("a.png").build());
        assertEquals("embedded", embedded.mode());
        assertTrue(ascii(Sdpp.extractEmbedded(embedded.file(), "a.png").payload()).endsWith(KH));
        SignResult fallback = Sdpp.signFile(CONTENT, DOMAIN, SELECTOR, KEY,
                withPointer(POINTER).deterministic(true).build());
        assertEquals("detached", fallback.mode());
        assertEquals(RECORD + KH, ascii(fallback.sidecar()), "the detached fallback keeps the pointer");
        SignResult detached = Sdpp.signFile(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).embed(false).build());
        assertEquals("detached", detached.mode());
        assertTrue(ascii(detached.sidecar()).endsWith(KH));
    }

    @Test
    void signFolderAppendsTheHistoryPointerToEveryRecord() throws IOException {
        for (boolean embed : new boolean[]{true, false}) {
            Path dir = Fixtures.work("sign-folder-history-pointer-" + embed);
            Files.write(dir.resolve("a.txt"), CONTENT);
            Files.write(dir.resolve("b.png"), Fixtures.unsigned("png"));
            Path png = dir.resolve(embed ? "b.png" : "b.png.sdpp");
            assertEquals(List.of(dir.resolve("a.txt.sdpp"), png), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY,
                    withPointer(POINTER).embed(embed).build()));
            assertTrue(ascii(Files.readAllBytes(dir.resolve("a.txt.sdpp"))).endsWith(KH));
            byte[] records = embed ? Sdpp.extractEmbedded(Files.readAllBytes(png), "b.png").payload()
                    : Files.readAllBytes(png);
            assertTrue(ascii(records).endsWith(KH), png.toString());
        }
    }

    @Test
    void everySigningFunctionRefusesAMalformedHistoryPointer() throws IOException {
        Path dir = Fixtures.work("sign-folder-bad-history-pointer");
        byte[] png = Fixtures.unsigned("png");
        Files.write(dir.resolve("a.txt"), CONTENT);
        Files.write(dir.resolve("b.png"), png);
        for (String bad : badPointers()) {
            SignOptions options = withPointer(bad).filename("b.png").build();
            assertThrows(IllegalArgumentException.class,
                    () -> Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY, options), bad);
            assertThrows(IllegalArgumentException.class,
                    () -> Sdpp.signEmbedded(png, DOMAIN, SELECTOR, KEY, options), bad);
            assertThrows(IllegalArgumentException.class, () -> Sdpp.signFile(png, DOMAIN, SELECTOR, KEY, options), bad);
            assertThrows(IllegalArgumentException.class,
                    () -> Sdpp.signFile(CONTENT, DOMAIN, SELECTOR, KEY, options), bad);
            for (boolean embed : new boolean[]{true, false}) {
                SignOptions folder = withPointer(bad).embed(embed).build();
                assertThrows(IllegalArgumentException.class,
                        () -> Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folder), bad);
            }
        }
        try (var files = Files.list(dir)) {
            assertEquals(List.of(dir.resolve("a.txt"), dir.resolve("b.png")), files.sorted().toList(),
                    "nothing is written");
        }
        assertArrayEquals(png, Files.readAllBytes(dir.resolve("b.png")));
    }

    // ---- na ----

    @Test
    void keyRecordBuildersTakeAnOptionalRetirementCutoff() {
        byte[] pk = KEY.publicKey();
        assertEquals(DNS_TXT, Sdpp.dnsTxtRecord(pk, null));
        assertEquals(DNS_TXT + "\n", Sdpp.httpsKeyFile(pk, null));
        for (long na : new long[]{0, 1795284061L, 253402300799L}) {
            assertEquals(DNS_TXT + "; na=" + na, Sdpp.dnsTxtRecord(pk, na));
            assertEquals(DNS_TXT + "; na=" + na + "\n", Sdpp.httpsKeyFile(pk, na));
            assertEquals((Long) na, Core.keyRecord(List.of(Sdpp.dnsTxtRecord(pk, na))).notAfter());
        }
        for (long na : new long[]{-1, 253402300800L, Long.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> Sdpp.dnsTxtRecord(pk, na), String.valueOf(na));
            assertThrows(IllegalArgumentException.class, () -> Sdpp.httpsKeyFile(pk, na), String.valueOf(na));
        }
    }

    /** Check the cutoff before contacting the publisher, even when confirmation was requested. */
    @Test
    void retirementCutoffAppliesOnTheDnsAndHttpsPath() {
        JsonNode section = Fixtures.read("sdpp-keyhistory-vectors-00.json").get("key_record_cutoff");
        byte[] content = Fixtures.hex(section.get("content_hex").asText());
        List<X509Certificate> roots = Sdpp.loadTsaRoots(section.get("tsa_root_pem").asText());
        long upper = section.get("trusted_time").asLong() + section.get("accuracy_seconds").asLong();
        String tokens = section.get("record_with_tokens").asText();
        String noTokens = section.get("record_without_tokens").asText();
        byte[] pk = Sdpp.parseRecord(tokens).publicKey();
        String before = "verification requires a trusted RFC 3161 timestamp before cutoff";
        record Case(String record, long na, boolean roots, String status, String reason) {
        }
        for (Case c : List.of(
                new Case(tokens, upper, true, Sdpp.VERIFIED_DNS_HTTPS,
                        "Enclosed key matches the DNS key record and the identical publisher HTTPS line"),
                new Case(tokens, upper - 1, true, Sdpp.UNABLE_TO_VERIFY, "Key record retired at "
                        + "2026-11-21T18:01:00Z (na=1795284060); trusted timestamp exceeds retirement cutoff"),
                new Case(tokens, upper, false, Sdpp.UNABLE_TO_VERIFY,
                        "Key record retired at 2026-11-21T18:01:01Z (na=1795284061); " + before),
                new Case(noTokens, 253402300799L, true, Sdpp.UNABLE_TO_VERIFY,
                        "Key record retired at 9999-12-31T23:59:59Z (na=253402300799); " + before))) {
            String txt = Sdpp.dnsTxtRecord(pk, c.na());
            Fixtures.Net net = new Fixtures.Net(name -> new Answer(List.of(txt), "insecure"),
                    (domain, selector) -> ascii(Sdpp.httpsKeyFile(pk, c.na())));
            VerifyOptions.Builder b = VerifyOptions.builder().sidecar(ascii(c.record() + "\n"));
            if (c.roots()) {
                b.tsaRoots(roots);
            }
            Result result = Sdpp.verify(content, net.options(b)).records().get(0);
            assertEquals(List.of(c.status(), c.reason()), List.of(result.status(), result.reason()));
            assertEquals(c.status().equals(Sdpp.VERIFIED_DNS_HTTPS) ? 1 : 0, net.httpsCalls);
        }
    }

    // ---- fetchHistory ----

    /** One publisher response, as the HTTPS transport sees it. */
    private record Route(int status, String contentType, String encoding, String location, byte[] body) {
        static Route text(byte[] body) {
            return new Route(200, "text/plain; charset=utf-8", "identity", null, body);
        }

        static Route redirect(int status, String location) {
            return new Route(status, "", "identity", location, new byte[0]);
        }
    }

    /**
     * A {@link Doh.Getter} serving {@code routes} by host as the transport does (a 301, 302, 307 or 308 yields its
     * Location; anything else must pass {@link Doh#checkResponse} and {@link Doh#readLimited}), recording each host. A
     * host without a route is a connection failure.
     */
    private static Doh.Getter serve(Map<String, Route> routes, List<String> seen) {
        return (host, path, limit, deadline) -> {
            assertEquals(Doh.HISTORY_PATH, path);
            assertEquals(KeyHistory.MAX_HISTORY, limit);
            long left = deadline - System.nanoTime();
            assertTrue(left > Duration.ofSeconds(50).toNanos() && left <= Duration.ofSeconds(60).toNanos(),
                    "a 60-second budget");
            seen.add(host);
            Route r = routes.get(host);
            if (r == null) {
                throw new IOException("connection refused (test)");
            }
            if (List.of(301, 302, 307, 308).contains(r.status())) {
                return new Doh.Got(r.status(), r.location(), null);
            }
            Doh.checkResponse(r.status(), r.contentType(), r.encoding(), "text/plain");
            return new Doh.Got(r.status(), null, Doh.readLimited(new ByteArrayInputStream(r.body()), limit, deadline));
        };
    }

    private static byte[] fetch(Map<String, Route> routes, List<String> seen) {
        return Doh.fetchHistory("example.org", serve(routes, seen));
    }

    @Test
    void fetchHistoryFollowsAtMostOneAllowedRedirect() {
        assertEquals("https://example.org" + Doh.HISTORY_PATH, Sdpp.historyUrl("example.org"));
        byte[] body = ascii("v=SDPPKH1\n".repeat(1000));
        List<String> seen = new ArrayList<>();
        assertArrayEquals(body, fetch(Map.of("example.org", Route.text(body)), seen));
        assertEquals(List.of("example.org"), seen);

        seen.clear();
        Route moved = Route.redirect(308, "https://www.example.org" + Doh.HISTORY_PATH);
        assertArrayEquals(body, fetch(Map.of("example.org", moved, "www.example.org", Route.text(body)), seen));
        assertEquals(List.of("example.org", "www.example.org"), seen);

        for (String location : List.of("https://www.example.org/.well-known/sdpp/key1.txt",
                "https://example.net" + Doh.HISTORY_PATH, "https://www.example.org" + Doh.HISTORY_PATH + "?x",
                "http://www.example.org" + Doh.HISTORY_PATH)) {
            seen.clear();
            SdppDiscoveryException e = assertThrows(SdppDiscoveryException.class, () -> fetch(Map.of("example.org",
                    Route.redirect(301, location), "www.example.org", Route.text(body)), seen), location);
            assertTrue(e.getMessage().contains("not allowed"), e.getMessage());
            assertEquals(List.of("example.org"), seen, location);
        }

        seen.clear();
        Route back = Route.redirect(302, "https://example.org" + Doh.HISTORY_PATH);
        SdppDiscoveryException twice = assertThrows(SdppDiscoveryException.class,
                () -> fetch(Map.of("example.org", moved, "www.example.org", back), seen));
        assertTrue(twice.getMessage().contains("more than once"), twice.getMessage());
        assertEquals(List.of("example.org", "www.example.org"), seen);
    }

    @Test
    void fetchHistoryRefusesOversizedAndUnexpectedResponses() {
        List<String> seen = new ArrayList<>();
        byte[] full = new byte[KeyHistory.MAX_HISTORY];
        Arrays.fill(full, (byte) 'x');
        assertEquals(KeyHistory.MAX_HISTORY, fetch(Map.of("example.org", Route.text(full)), seen).length);
        byte[] over = Arrays.copyOf(full, KeyHistory.MAX_HISTORY + 1);
        over[KeyHistory.MAX_HISTORY] = 'x';
        SdppDiscoveryException e = assertThrows(SdppDiscoveryException.class,
                () -> fetch(Map.of("example.org", Route.text(over)), seen));
        assertTrue(e.getMessage().contains("size or time"), e.getMessage());

        byte[] body = ascii("v=SDPPKH1\n");
        for (Route r : List.of(new Route(200, "text/html", "identity", null, body),
                new Route(404, "text/plain", "identity", null, body),
                new Route(200, "text/plain", "gzip", null, body),
                new Route(303, "text/plain", "identity", "https://www.example.org" + Doh.HISTORY_PATH, body))) {
            assertThrows(SdppDiscoveryException.class, () -> fetch(Map.of("example.org", r), seen),
                    r.status() + " " + r.contentType() + " " + r.encoding());
        }
    }

    @Test
    void fetchHistoryFailuresAreDiscoveryOrFormatErrors() {
        SdppDiscoveryException e = assertThrows(SdppDiscoveryException.class,
                () -> fetch(Map.of(), new ArrayList<>()));
        assertTrue(e.getMessage().startsWith("Key history unavailable: "), e.getMessage());
        assertInstanceOf(IOException.class, e.getCause());
        for (String domain : Arrays.asList(null, "bad domain", "com", "example..org")) {
            assertThrows(SdppFormatException.class, () -> Doh.fetchHistory(domain, (host, path, limit, deadline) -> {
                throw new AssertionError("fetched " + host);
            }), domain);
        }
        assertThrows(SdppFormatException.class, () -> Sdpp.fetchHistory("bad domain"));
        SdppDiscoveryException local = assertThrows(SdppDiscoveryException.class,
                () -> Sdpp.fetchHistory("printer.local"), "refused before any resolution");
        assertTrue(local.getMessage().contains("public DNS hostname"), local.getMessage());
    }

    // ---- the example history ----

    private static List<HistoryFinding> pointerAt(HistoryReport report, List<String> lines, int j) {
        return Sdpp.checkHistoryPointer(report,
                Sdpp.parseRecord(RECORD + "; kh=" + Sdpp.historyPointer(lines.subList(0, j + 1))));
    }

    /** {@code examples/key-history/entries.txt} reads as its README documents; it is never regenerated or edited. */
    @Test
    void exampleHistoryReadsAsDocumented() throws IOException {
        byte[] data = Files.readAllBytes(Fixtures.DIR.resolveSibling("examples").resolve("key-history")
                .resolve("entries.txt"));
        HistoryReport report = Sdpp.readHistory(data, "example.org");
        assertTrue(report.valid(), String.valueOf(report.error()));
        assertEquals(List.of(new HistoryFinding(0, "note", "genesis", "root is the first key, trusted on first use")),
                report.findings());
        assertEquals(List.of("add root 1768230000 null null", "add key1 1768230600 null root",
                "add key2 1788271200 null root", "retire key1 1788271800 1790812800 root",
                "revoke key1 1793635200 null root"), report.entries().stream().map(e -> e.event() + " "
                + e.selector() + " " + e.time() + " " + e.notAfter() + " " + e.endorser()).toList());
        assertEquals(List.of("root true 0 null null null", "key1 false 1 root 1790812800 4",
                "key2 false 2 root null null"), report.keys().values().stream().map(k -> k.selector() + " "
                + k.root() + " " + k.added() + " " + k.endorsedBy() + " " + k.notAfter() + " " + k.revoked()).toList());
        List<String> lines = Sdpp.splitHistory(data);
        assertEquals(List.of("8237e30249b8f216f92f84296faffa629bc96e7a9541a3dc5383a1ea226f1df3",
                "65a86354d5f6d25e59746746bd1bcfb78c78a9faee0444da8b1abb8fb932bced",
                "6e2c452cf85e073abb8d5d8098722716872ff8e4de45259f2b499b04b1a543ef",
                "46fc8227997a052f84db8b2b0207fd2921261536ff42e8e05ee30a64cabd0768",
                "6e6635412e3a2efdc4db2b35119306c08901efdc00c0f2c2c2567d2f5491dc1a"),
                lines.stream().map(line -> Fixtures.hex(Sdpp.historyLogMessage(line))).toList());

        byte[] root = report.keys().get("root").publicKey();
        byte[] key1 = report.keys().get("key1").publicKey();
        byte[] key2 = report.keys().get("key2").publicKey();
        String txt2 = "v=SDPP1; a=mldsa87; "
                + "ph=pe7EzYfeO1lHALK0qsI/MNxRiAkkRgrp0cRXz+nswG2rWfaG/aV+4ODQk1y0vgz0uQl2jiyXpQXxYu/0Pgd65w==";
        assertEquals(txt2, Sdpp.dnsTxtRecord(key2, null));
        assertEquals(List.of(),
                Sdpp.compareHistoryDns(report, Map.of("key2", txt2, "key1", "v=SDPP1; a=mldsa87; ph=")));
        assertEquals(List.of(
                new HistoryFinding(null, "warning", "revoked-key-in-dns",
                        "key1 is revoked in the history but still published", "key1"),
                new HistoryFinding(null, "warning", "missing-from-dns",
                        "key2 is active in the history but has no key record", "key2"),
                new HistoryFinding(null, "warning", "root-key-in-dns",
                        "The root key root is published in DNS; keep it offline", "root")),
                Sdpp.compareHistoryDns(report, Map.of("root", Sdpp.dnsTxtRecord(root, null),
                        "key1", Sdpp.dnsTxtRecord(key1, 1790812800L))));

        assertEquals(List.of("Key history: root added 2026-01-12, first key, trusted on first use; "
                        + "WARNING: this is a root key, which must not sign content; 5 entries",
                "Key history: key1 added 2026-01-12, endorsed by root; retired from 2026-10-01; revoked 2026-11-02; "
                        + "5 entries",
                "Key history: key2 added 2026-09-01, endorsed by root; 5 entries",
                "Key history: WARNING, key3 is not in the key history of example.org",
                "Key history: WARNING, this is not the key the history records for key1"),
                List.of(Sdpp.historyKeySummary(report, "root", root), Sdpp.historyKeySummary(report, "key1", key1),
                        Sdpp.historyKeySummary(report, "key2", key2),
                        Sdpp.historyKeySummary(report, "key3", new byte[0]),
                        Sdpp.historyKeySummary(report, "key1", key2)));

        String found = "The record claims to have been signed when the history had ";
        assertEquals(List.of(new HistoryFinding(0, "note", "pointer-found", found + "1 entry"),
                new HistoryFinding(0, "warning", "pointer-before-added", "key1 was added after entry #0")),
                pointerAt(report, lines, 0));
        assertEquals(List.of(new HistoryFinding(3, "note", "pointer-found", found + "4 entries")),
                pointerAt(report, lines, 3));
        assertEquals(List.of(new HistoryFinding(4, "note", "pointer-found", found + "5 entries"),
                new HistoryFinding(4, "warning", "pointer-after-revoked", "key1 was revoked at or before entry #4")),
                pointerAt(report, lines, 4));
    }
}
