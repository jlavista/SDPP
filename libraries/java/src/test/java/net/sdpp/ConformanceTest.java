package net.sdpp;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

/** Conformance items 1-5 of libraries/API.md (port of python/tests/test_api.py). */
class ConformanceTest {
    private static final Map<String, BiFunction<byte[], byte[], Integer>> FLIP = Map.ofEntries(
            Map.entry("png", (u, s) -> 40), Map.entry("jpeg", (u, s) -> s.length - 40),
            Map.entry("webp", (u, s) -> 24), Map.entry("gif", (u, s) -> 24), Map.entry("pdf", (u, s) -> 200),
            Map.entry("mov", (u, s) -> u.length - 40), Map.entry("mp4", (u, s) -> u.length - 40),
            Map.entry("webm", (u, s) -> 80), Map.entry("mp3", (u, s) -> 600), Map.entry("docx", (u, s) -> 100),
            Map.entry("xlsx", (u, s) -> 100), Map.entry("pptx", (u, s) -> 100), Map.entry("html", (u, s) -> 60),
            Map.entry("js", (u, s) -> 20), Map.entry("css", (u, s) -> 15), Map.entry("json", (u, s) -> 12));

    private static VerifyOptions.Builder hooks(Function<String, Answer> resolve) {
        return VerifyOptions.builder().lookupTxt(resolve).fetchHttpsKey(Fixtures::noNetwork);
    }

    private static Result status(byte[] content, byte[] sidecar, Function<String, Answer> resolve) {
        return Sdpp.verify(content, hooks(resolve).sidecar(sidecar).build()).records().get(0);
    }

    private static byte[] replace(byte[] data, String from, String to) {
        return replace(data, from.getBytes(StandardCharsets.US_ASCII), to.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] replace(byte[] data, byte[] from, byte[] to) {
        int i = Bytes.find(data, from);
        assertTrue(i >= 0);
        return Bytes.concat(Bytes.slice(data, 0, i), to, Bytes.slice(data, i + from.length));
    }

    @Test
    void keyFormatsAndDnsHelpers() {
        assertEquals(P.get("public_key_base64").asText(), Base64.getEncoder().encodeToString(Sdpp.publicKey(KEY)));
        assertEquals(P.get("dns_owner").asText(), Sdpp.dnsName("example.org", "key1") + ".");
        assertEquals(P.get("dns_txt").asText(), Sdpp.dnsTxtRecord(Sdpp.publicKey(KEY)));
        assertEquals("v=SDPP1; k=ed25519; p=", Sdpp.revocationTxtRecord());
        assertEquals(P.get("https_url").asText(), Sdpp.httpsKeyUrl("example.org", "key1"));
        assertEquals(P.get("https_body").asText(), Sdpp.httpsKeyFile(Sdpp.publicKey(KEY)));
        for (String[] bad : new String[][]{{"example", "key1"}, {"Example.org", "key1"}, {"example.123", "k"},
                {"example.org", "_k"}}) {
            assertThrows(SdppFormatException.class, () -> Sdpp.dnsName(bad[0], bad[1]));
        }
        assertThrows(IllegalArgumentException.class, () -> Sdpp.dnsTxtRecord(new byte[31]));
        String plain = Sdpp.exportPrivateKey(KEY);
        assertTrue(plain.startsWith("-----BEGIN PRIVATE KEY-----\n"));
        assertArrayEquals(Sdpp.publicKey(KEY), Sdpp.publicKey(Sdpp.loadPrivateKey(plain, null)));
        String locked = Sdpp.exportPrivateKey(KEY, "correct horse");
        assertTrue(locked.startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        assertArrayEquals(Sdpp.publicKey(KEY), Sdpp.publicKey(Sdpp.loadPrivateKey(locked, "correct horse")));
        IllegalArgumentException missing = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.loadPrivateKey(locked, null));
        assertEquals("This private key is encrypted; a passphrase is required", missing.getMessage());
        IllegalArgumentException wrong = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.loadPrivateKey(locked, "wrong"));
        assertTrue(wrong.getMessage().startsWith("Cannot load private key (wrong passphrase or unsupported key file)"));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.loadPrivateKey(locked, ""));
        assertArrayEquals(Sdpp.publicKey(KEY), Sdpp.publicKey(Sdpp.loadPrivateKey(plain, "ignored")));
        assertEquals(32, Sdpp.publicKey(Sdpp.generateKey()).length);
    }

    @Test
    void positiveVectorAndStrictEd25519() {
        assertArrayEquals(SIDECAR, Sdpp.signDetached(CONTENT, "example.org", "key1", KEY,
                SignOptions.builder().time(T).build()));
        Record record = Sdpp.parseRecord(P.get("record").asText());
        assertEquals("example.org", record.domain());
        assertEquals("key1", record.selector());
        assertEquals(T, record.time());
        assertNull(record.source());
        assertEquals(List.of(), record.timestampTokens());
        assertEquals(P.get("signature_base64").asText(), Base64.getEncoder().encodeToString(record.signature()));
        String prefix = HexFormat.of().formatHex("SDPP1\0detached\0".getBytes(StandardCharsets.US_ASCII));
        assertEquals(P.get("signature_input_hex").asText().substring(prefix.length()),
                HexFormat.of().formatHex(record.unsigned().getBytes(StandardCharsets.US_ASCII)));
        assertTrue(Sdpp.verifyOffline(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).build()).get(0).valid());
        for (JsonNode t : V.get("strict_ed25519_negative_tests")) {
            assertFalse(Sdpp.strictVerify(b64(t.get("public_key_base64").asText()),
                    b64(t.get("signature_base64").asText()), HexFormat.of().parseHex(t.get("message_hex").asText())),
                    t.get("id").asText());
        }
        for (JsonNode t : Fixtures.read("ed25519-boundaries.json").get("tests")) {
            assertEquals(t.get("accept").asBoolean(), Sdpp.strictVerify(HexFormat.of().parseHex(t.get("key").asText()),
                    HexFormat.of().parseHex(t.get("sig").asText()),
                    t.get("msg").asText().getBytes(StandardCharsets.UTF_8)), t.get("name").asText());
        }
    }

    @Test
    void versionEnvelopes() {
        for (JsonNode c : V.get("version_envelopes")) {
            String line = c.get("record").asText();
            String expected = c.get("expected").asText();
            Class<? extends SdppException> error = expected.equals("Unable to verify")
                    ? SdppUnsupportedException.class : SdppFormatException.class;
            assertThrows(error, () -> Sdpp.parseRecord(line), line);
            Report report = Sdpp.verify(CONTENT, hooks(Fixtures::noNetwork)
                    .sidecar((line + "\n").getBytes(StandardCharsets.US_ASCII)).build());
            assertEquals(expected, report.records().get(0).status(), line);
        }
    }

    @Test
    void protocolNegativeCases() {
        assertEquals("Invalid", status(Bytes.concat(CONTENT, new byte[]{'x'}), SIDECAR, Fixtures::noNetwork).status());
        byte[] moved = replace(SIDECAR, "t=1795284000", "t=1795284001");
        assertEquals("Signature does not match the enclosed key", status(CONTENT, moved, Fixtures::noNetwork).reason());
        byte[] noncanonical = replace(SIDECAR, "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
                "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh=");
        assertEquals("Invalid", status(CONTENT, noncanonical, Fixtures::noNetwork).status());
        assertEquals("Unable to verify", status(CONTENT, SIDECAR, n -> new Answer(List.of(), "secure")).status());
        assertEquals("Revoked", status(CONTENT, SIDECAR,
                n -> new Answer(List.of(Sdpp.revocationTxtRecord()), "insecure")).status());
        byte[] stamped = (P.get("record").asText() + "; tst=" + STAMP.get("token_base64").asText() + "\n")
                .getBytes(StandardCharsets.US_ASCII);
        Result result = Sdpp.verify(CONTENT, hooks(Fixtures::secure).sidecar(stamped).tsaRoots("public").build())
                .records().get(0);
        assertEquals("Verified (DNSSEC)", result.status());
        assertEquals("untrusted", result.timeEvidence().status());
        assertEquals("Unsigned", Sdpp.verify(CONTENT).records().get(0).status());
        assertFalse(Sdpp.isVerified(Sdpp.verify(CONTENT)));
        JsonNode pdf = embedded("pdf");
        byte[] unsigned = b64(pdf.get("unsigned_base64").asText());
        byte[] signed = b64(pdf.get("signed_base64").asText());
        byte[] detached = Sdpp.signDetached(unsigned, "example.org", "key1", KEY, SignOptions.builder().time(T).build());
        byte[] forged = replace(signed, pdf.get("record").asText().getBytes(StandardCharsets.US_ASCII),
                Bytes.slice(detached, 0, detached.length - 1));
        assertEquals("Signature does not match the enclosed key", status(forged, null, Fixtures::noNetwork).reason());
        byte[] broken = Bytes.concat(b64(embedded("html").get("signed_base64").asText()),
                "<p>after</p>\n".getBytes(StandardCharsets.US_ASCII));
        assertEquals("Invalid", Sdpp.verify(broken, hooks(Fixtures::noNetwork).filename("page.html").build())
                .records().get(0).status());
        IllegalArgumentException bad = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.verify(CONTENT, VerifyOptions.builder().resolver("opendns").build()));
        assertEquals("Unknown resolver 'opendns'; expected one of cloudflare, google, quad9", bad.getMessage());
    }

    @Test
    void dnsAssuranceCases() {
        byte[] other = SigningKey.fromSeed(filled(32, (byte) 1)).publicKey();
        for (JsonNode c : Fixtures.read("sdpp-dns-assurance-cases-00.json").get("cases")) {
            String id = c.get("id").asText();
            String state = c.path("dnssec_status").asText(null);
            String keyRecord = c.path("key_record").asText(null);
            Function<String, Answer> resolve = name -> {
                if (c.path("resolver_trusted").isBoolean() && !c.get("resolver_trusted").asBoolean()
                        || "https-authentication-failed".equals(c.path("transport").asText(null))
                        || "bogus".equals(state) || "resolver-error".equals(state)) {
                    throw new SdppDiscoveryException("Simulated discovery failure");
                }
                List<String> txt = keyRecord == null ? SECURE.txt() : switch (keyRecord) {
                    case "different" -> List.of(Sdpp.dnsTxtRecord(other));
                    case "p=" -> List.of(Sdpp.revocationTxtRecord());
                    case "invalid-base64" -> List.of("v=SDPP1; k=ed25519; p=!");
                    case "missing" -> List.of();
                    case "two-sdpp-candidates" -> List.of(SECURE.txt().get(0), SECURE.txt().get(0));
                    default -> SECURE.txt();
                };
                return new Answer(txt, "secure".equals(state) || "insecure".equals(state) ? state : "indeterminate");
            };
            BiFunction<String, String, byte[]> confirm = (domain, selector) -> {
                assertTrue(c.has("https_key"), "Unexpected publisher contact in " + id);
                String https = c.get("https_key").asText();
                if (https.equals("unavailable")) {
                    throw new SdppDiscoveryException("Simulated HTTPS failure");
                }
                return https.equals("match") ? Sdpp.publicKey(KEY) : other;
            };
            boolean mismatch = "mismatch".equals(c.path("digest").asText(null));
            byte[] content = mismatch ? Bytes.concat(CONTENT, new byte[]{'!'}) : CONTENT;
            Report report = Sdpp.verify(content, VerifyOptions.builder().sidecar(SIDECAR).lookupTxt(resolve)
                    .fetchHttpsKey(confirm).build());
            assertEquals(c.get("expect").asText().split(";")[0], report.records().get(0).status(), id);
            if (mismatch) {
                assertEquals(0, report.keyLookups());
            }
        }
    }

    @Test
    void publishedTimestampExample() {
        byte[] token = b64(STAMP.get("token_base64").asText());
        byte[] signature = b64(P.get("signature_base64").asText());
        TimestampProof proof = Sdpp.verifyTimestamp(token, signature, STAMP.get("tsa_root_pem").asText());
        assertEquals(STAMP.get("trusted_time").asLong(), proof.time());
        assertTrue(proof.authority().contains("SDPP TEST ONLY"), proof.authority());
        assertThrows(SdppEvidenceException.class, () -> Sdpp.verifyTimestamp(token, signature, "public"));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.loadTsaRoots(new byte[0]));
        byte[] stamped = (P.get("record").asText() + "; tst=" + STAMP.get("token_base64").asText() + "\n")
                .getBytes(StandardCharsets.US_ASCII);
        Report report = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(stamped)
                .tsaRoots(STAMP.get("tsa_root_pem").asText().getBytes(StandardCharsets.US_ASCII))
                .lookupTxt(Fixtures::secure).build());
        TimeEvidence evidence = report.records().get(0).timeEvidence();
        assertEquals("trusted", evidence.status());
        assertEquals(STAMP.get("trusted_time").asLong(), evidence.trustedTime());
        assertEquals(List.of(STAMP.get("token_base64").asText()),
                Sdpp.parseRecord(Bytes.slice(stamped, 0, stamped.length - 1)).timestampTokens());
    }

    @Test
    void allEmbeddedVectors() {
        List<String> bindings = new ArrayList<>();
        EMBEDDED.forEach(c -> bindings.add(c.get("binding").asText()));
        assertEquals(bindings, Sdpp.SUPPORTED_FORMATS);
        VerifyOptions secure = VerifyOptions.builder().lookupTxt(Fixtures::secure).build();
        for (JsonNode c : EMBEDDED) {
            String binding = c.get("binding").asText();
            byte[] unsigned = b64(c.get("unsigned_base64").asText());
            byte[] signed = b64(c.get("signed_base64").asText());
            String name = NAMES.get(binding);
            Extracted found = Sdpp.extractEmbedded(signed);
            assertEquals(binding, found.format());
            assertArrayEquals(unsigned, found.content(), binding);
            assertArrayEquals((c.get("record").asText() + "\n").getBytes(StandardCharsets.US_ASCII), found.payload());
            assertEquals(binding, Sdpp.detectFormat(signed));
            assertArrayEquals(unsigned, Sdpp.stripEmbedded(signed));
            assertEquals("Verified (DNSSEC)", Sdpp.verify(signed, secure).records().get(0).status(), binding);
            assertTrue(Sdpp.verifyOffline(signed).get(0).valid());
            SignOptions opts = SignOptions.builder().time(T).filename(name).build();
            assertArrayEquals(signed, Sdpp.signEmbedded(unsigned, "example.org", "key1", KEY, opts), binding);
            SignResult result = Sdpp.signFile(unsigned, "example.org", "key1", KEY, opts);
            assertEquals("embedded", result.mode());
            assertEquals(binding, result.format());
            assertArrayEquals(signed, result.file());
            assertNull(result.sidecar());
            byte[] flipped = signed.clone();
            flipped[FLIP.get(binding).apply(unsigned, signed)] ^= 0x01;
            assertEquals("Invalid", Sdpp.verify(flipped, secure).records().get(0).status(), binding);
        }
    }

    @Test
    void signFileFallsBackAndExtractOfOtherFiles() {
        byte[] plain = "plain text".getBytes(StandardCharsets.US_ASCII);
        assertNull(Sdpp.extractEmbedded(plain));
        assertNull(Sdpp.detectFormat(plain, "notes.txt"));
        assertThrows(SdppFormatException.class, () -> Sdpp.stripEmbedded(plain));
        SignResult result = Sdpp.signFile(plain, "example.org", "key1", KEY, SignOptions.builder().time(T).build());
        assertEquals("detached", result.mode());
        assertNull(result.format());
        assertArrayEquals(plain, result.file());
        assertTrue(Sdpp.verifyOffline(result.file(), VerifyOptions.builder().sidecar(result.sidecar()).build())
                .get(0).valid());
        byte[] cosigned = Sdpp.signDetached(plain, "example.com", "k2", Sdpp.generateKey(), SignOptions.builder()
                .existingSidecar(result.sidecar()).source("https://example.com/notes.txt").build());
        List<String> lines = Sdpp.parseSidecar(cosigned);
        assertEquals(2, lines.size());
        assertEquals("https://example.com/notes.txt", Sdpp.parseRecord(lines.get(1)).source());
        byte[] png = b64(embedded("png").get("unsigned_base64").asText());
        assertEquals("detached", Sdpp.signFile(png, "example.org", "key1", KEY,
                SignOptions.builder().embed(false).time(T).build()).mode());
    }

    @Test
    void signFolder() throws Exception {
        byte[] png = b64(embedded("png").get("unsigned_base64").asText());
        Path root = Fixtures.work("sign-folder");
        Files.createDirectories(root.resolve("sub"));
        Files.write(root.resolve("sub").resolve("image.png"), png);
        Files.write(root.resolve("notes.txt"), "hello".getBytes(StandardCharsets.US_ASCII));
        Files.write(root.resolve(".hidden"), "skip".getBytes(StandardCharsets.US_ASCII));
        List<String> names = new ArrayList<>();
        Sdpp.signFolder(root, "example.org", "key1", KEY).forEach(p -> names.add(p.getFileName().toString()));
        names.sort(null);
        assertEquals(List.of("image.png", "notes.txt.sdpp"), names);
        assertEquals(List.of(), Sdpp.signFolder(root, "example.org", "key1", KEY));
        VerifyOptions secure = VerifyOptions.builder().lookupTxt(Fixtures::secure).build();
        assertTrue(Sdpp.isVerified(Sdpp.verify(Files.readAllBytes(root.resolve("sub").resolve("image.png")), secure)));
        assertTrue(Sdpp.isVerified(Sdpp.verify("hello".getBytes(StandardCharsets.US_ASCII), VerifyOptions.builder()
                .sidecar(Files.readAllBytes(root.resolve("notes.txt.sdpp"))).lookupTxt(Fixtures::secure).build())));
        // Changed content gets a fresh signature; another domain co-signs alongside.
        Files.write(root.resolve("notes.txt"), "hello again".getBytes(StandardCharsets.US_ASCII));
        assertEquals(List.of(root.resolve("notes.txt.sdpp")), Sdpp.signFolder(root, "example.org", "key1", KEY));
        assertEquals(List.of(root.resolve("sub").resolve("image.png"), root.resolve("notes.txt.sdpp")),
                sorted(Sdpp.signFolder(root, "example.com", "k2", Sdpp.generateKey(), true)));
        assertEquals(2, Sdpp.parseSidecar(Files.readAllBytes(root.resolve("notes.txt.sdpp"))).size());
        assertThrows(IllegalArgumentException.class,
                () -> Sdpp.signFolder(root.resolve("notes.txt"), "example.org", "key1", KEY));
        assertFalse(Files.exists(root.resolve(".hidden.sdpp")));
    }

    private static List<Path> sorted(List<Path> paths) {
        List<Path> out = new ArrayList<>(paths);
        out.sort((a, b) -> a.getFileName().toString().compareTo(b.getFileName().toString()));
        return out;
    }

    private static byte[] filled(int n, byte v) {
        byte[] b = new byte[n];
        java.util.Arrays.fill(b, v);
        return b;
    }
}
