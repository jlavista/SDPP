package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static net.sdpp.Fixtures.ALG;
import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DNS_OWNER;
import static net.sdpp.Fixtures.DNS_TXT;
import static net.sdpp.Fixtures.DOMAIN;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.RECORD;
import static net.sdpp.Fixtures.SELECTOR;
import static net.sdpp.Fixtures.SIDECAR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.offlineHooks;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.statuses;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Behavior the shared fixtures do not cover: key export, options, co-signing, folders and name edge cases. */
class EdgeCaseTest {
    private static final SignOptions AT_T = SignOptions.builder().time(T).build();

    private static byte[] pemBody(String pem, String label) {
        String begin = "-----BEGIN " + label + "-----\n";
        String end = "-----END " + label + "-----\n";
        assertTrue(pem.startsWith(begin) && pem.endsWith(end), pem);
        return Base64.getMimeDecoder().decode(pem.substring(begin.length(), pem.length() - end.length()));
    }

    @Test
    void generatedKeysExportSeedOnlyPkcs8() {
        assertEquals(Sdpp.DEFAULT_ALGORITHM, Sdpp.generateKey().algorithm());
        for (String alg : Sdpp.ALGORITHMS) {
            SigningKey key = Sdpp.generateKey(alg);
            byte[] pk = Sdpp.publicKey(key);
            assertEquals(alg.equals("mldsa87") ? 2592 : 1952, pk.length);
            assertEquals(alg, Sdpp.keyAlgorithm(pk));
            String label = "SDPP-Domain: example.com\nSDPP-Selector: k2\n\n";
            String file = Sdpp.exportPrivateKey(key, "example.com", "k2");
            assertTrue(file.startsWith(label), file);
            byte[] der = pemBody(file.substring(label.length()), "PRIVATE KEY");
            assertEquals(54, der.length, "RFC 9881 seed-only PrivateKeyInfo");
            assertArrayEquals(new byte[]{(byte) 0x80, 0x20}, Arrays.copyOfRange(der, 20, 22), "seed [0] choice");
            assertArrayEquals(key.seed(), Arrays.copyOfRange(der, 22, 54));
            KeyFile loaded = Sdpp.loadKeyFile(ascii(file));
            assertEquals(new KeyFile("example.com", "k2", key), loaded);
            assertArrayEquals(pk, loaded.key().publicKey());
            String seedHex = Fixtures.hex(key.seed());
            String seedB64 = Fixtures.b64(key.seed());
            assertFalse(key.toString().contains(seedHex) || key.toString().contains(seedB64), "toString leaks the seed");
            byte[] sidecar = Sdpp.signDetached(CONTENT, "example.com", "k2", key);
            Report report = Sdpp.verify(CONTENT, secure(Map.of("k2._sdpp.example.com", Sdpp.dnsTxtRecord(pk)))
                    .options(VerifyOptions.builder().sidecar(sidecar)));
            assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(report));
            assertEquals(alg, report.records().get(0).algorithm());
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Sdpp.generateKey("mldsa44"));
        assertEquals("Unknown algorithm 'mldsa44'; expected one of mldsa87, mldsa65", e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> Sdpp.generateKey(null));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.revocationTxtRecord("ed25519"));
        assertEquals("v=SDPP1; a=mldsa65; ph=", Sdpp.revocationTxtRecord("mldsa65"));
    }

    @Test
    void encryptedExportUsesPbes2Pbkdf2HmacSha256Aes256Cbc() {
        String label = "SDPP-Domain: " + DOMAIN + "\nSDPP-Selector: " + SELECTOR + "\n\n";
        String file = Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR, "correct horse");
        assertTrue(file.startsWith(label), file);
        assertEquals(new KeyLabel(DOMAIN, SELECTOR, true), Sdpp.keyFileLabel(file));
        String pem = file.substring(label.length());
        EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(pemBody(pem, "ENCRYPTED PRIVATE KEY"));
        assertEquals(PKCSObjectIdentifiers.id_PBES2, info.getEncryptionAlgorithm().getAlgorithm());
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(info.getEncryptionAlgorithm().getParameters());
        assertEquals(PKCSObjectIdentifiers.id_PBKDF2, pbes2.getKeyDerivationFunc().getAlgorithm());
        PBKDF2Params kdf = PBKDF2Params.getInstance(pbes2.getKeyDerivationFunc().getParameters());
        assertEquals(Sdpp.PBKDF2_ITERATIONS, kdf.getIterationCount().intValue());
        assertEquals(600_000, kdf.getIterationCount().intValue());
        assertEquals(16, kdf.getSalt().length);
        assertEquals(PKCSObjectIdentifiers.id_hmacWithSHA256, kdf.getPrf().getAlgorithm());
        assertEquals(NISTObjectIdentifiers.id_aes256_CBC, pbes2.getEncryptionScheme().getAlgorithm());
        assertEquals(16, ASN1OctetString.getInstance(pbes2.getEncryptionScheme().getParameters()).getOctets().length);
        assertNotEquals(file, Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR, "correct horse"), "salt and IV are random");
        assertEquals(new KeyFile(DOMAIN, SELECTOR, KEY), Sdpp.loadKeyFile(file, "correct horse"));
        assertEquals(KEY, Sdpp.loadKeyFile(ascii(file), "correct horse".getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .key());
        assertEquals("Passphrase must be nonempty", assertThrows(IllegalArgumentException.class,
                () -> Sdpp.loadKeyFile(ascii(file), "")).getMessage());
        assertEquals("Passphrase must be nonempty", assertThrows(IllegalArgumentException.class,
                () -> Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR, "")).getMessage());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> Sdpp.loadKeyFile(file, "wrong"))
                .getMessage().startsWith("Cannot load private key: "));
        assertEquals("This private key is encrypted; a passphrase is required",
                assertThrows(IllegalArgumentException.class, () -> Sdpp.loadKeyFile(ascii(file))).getMessage());
        String plain = Sdpp.exportPrivateKey(KEY, DOMAIN, SELECTOR);
        assertEquals(KEY, Sdpp.loadKeyFile(plain, "ignored for an unencrypted key").key());
        assertEquals("Expected one PEM PRIVATE KEY or ENCRYPTED PRIVATE KEY block", assertThrows(
                IllegalArgumentException.class, () -> Sdpp.loadPrivateKey(ascii(plain + plain))).getMessage());
        for (String[] name : new String[][]{{"", "key1"}, {"example.org", ""}, {"Example.org", "key1"},
                {"example.org\nX", "key1"}}) {
            assertThrows(SdppFormatException.class, () -> Sdpp.exportPrivateKey(KEY, name[0], name[1]), name[0]);
        }
    }

    /** Applications often register Bouncy Castle, which also implements ML-DSA, ahead of the JDK's providers. */
    @Test
    void mlDsaStaysOnTheJdkProviderWhenBouncyCastleIsRegisteredFirst() {
        assertEquals(1, Security.insertProviderAt(new BouncyCastleProvider(), 1));
        try {
            SigningKey key = SigningKey.fromSeed(ALG, KEY.seed());
            assertArrayEquals(KEY.publicKey(), key.publicKey());
            assertArrayEquals(SIDECAR, Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, key,
                    SignOptions.builder().time(T).deterministic(true).build()));
            assertTrue(Sdpp.verifyOffline(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).build()).get(0).valid());
            for (JsonNode file : Fixtures.V.get("key_files")) {
                if (file.get("id").asText().endsWith("-both")) {
                    assertArrayEquals(Fixtures.hex(file.get("seed_hex").asText()),
                            Sdpp.loadPrivateKey(file.get("pem").asText(), null).seed(), file.get("id").asText());
                }
            }
        } finally {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        }
    }

    @Test
    void invalidOptionsThrowInsteadOfReportingAStatus() {
        IllegalArgumentException policy = assertThrows(IllegalArgumentException.class, () -> Sdpp.verify(CONTENT,
                offlineHooks(VerifyOptions.builder().sidecar(SIDECAR).algorithms(List.of("mldsa87", "ed25519")))
                        .build()));
        assertEquals("Unknown algorithm 'ed25519'; expected one of mldsa87, mldsa65", policy.getMessage());
        IllegalArgumentException resolver = assertThrows(IllegalArgumentException.class, () -> Sdpp.verify(CONTENT,
                VerifyOptions.builder().sidecar(SIDECAR).resolver("nope").build()));
        assertTrue(resolver.getMessage().startsWith("Unknown resolver 'nope'; expected one of "));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.lookupKey(DOMAIN, SELECTOR, "nope"));
        assertThrows(IllegalArgumentException.class, () -> new Answer(List.of(), "bogus"));
        assertThrows(IllegalArgumentException.class, () -> VerifyOptions.builder().tsaRoots(List.of()));
        Report all = Fixtures.verifySecure(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).algorithms(List.of()));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(all), "an empty policy accepts every algorithm");
    }

    @Test
    void unsupportedAlgorithmCarriesTheParsedRecord() {
        String line = RECORD.replace("; a=mldsa87; ", "; a=slhdsa256s; ");
        SdppUnsupportedException e = assertThrows(SdppUnsupportedException.class, () -> Sdpp.parseRecord(line));
        assertEquals("slhdsa256s", e.record().algorithm());
        assertEquals(DOMAIN, e.record().domain());
        assertEquals(T, e.record().time());
        assertTrue(Sdpp.verifyOffline(CONTENT, VerifyOptions.builder().sidecar(ascii(line + "\n")).build()).stream()
                .noneMatch(OfflineResult::valid));
        SdppUnsupportedException v = assertThrows(SdppUnsupportedException.class,
                () -> Sdpp.parseRecord("v=2; a=mldsa87"));
        assertNull(v.record());
    }

    @Test
    void unsignedInputsAndIsVerified() {
        Report detached = Sdpp.verify(CONTENT, offlineHooks(VerifyOptions.builder()).build());
        assertEquals(List.of(Sdpp.UNSIGNED), statuses(detached));
        assertEquals("No detached signature supplied", detached.records().get(0).reason());
        assertEquals(0, detached.keyLookups());
        assertFalse(Sdpp.isVerified(detached));
        Report png = Sdpp.verify(Fixtures.unsigned("png"), offlineHooks(VerifyOptions.builder()).build());
        assertEquals(List.of(Sdpp.UNSIGNED), statuses(png));
        assertEquals("No embedded signature found", png.records().get(0).reason());
        assertEquals("png", png.binding());
        assertTrue(Sdpp.verifyOffline(Fixtures.unsigned("png")).isEmpty());
        assertFalse(Sdpp.isVerified(new Report("detached", List.of(), 0, 0)));
        assertTrue(Sdpp.isVerified(Fixtures.verifySecure(CONTENT, VerifyOptions.builder().sidecar(SIDECAR))));
    }

    @Test
    void signFileFallsBackToADetachedSidecar() {
        SignResult r = Sdpp.signFile(CONTENT, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().time(T).deterministic(true).build());
        assertEquals("detached", r.mode());
        assertNull(r.format());
        assertArrayEquals(CONTENT, r.file());
        assertArrayEquals(SIDECAR, r.sidecar(), "deterministic signing reproduces the reference sidecar");
        SignResult png = Sdpp.signFile(Fixtures.unsigned("png"), DOMAIN, SELECTOR, KEY,
                SignOptions.builder().time(T).embed(false).build());
        assertEquals("detached", png.mode());
        assertArrayEquals(Fixtures.unsigned("png"), png.file());
    }

    @Test
    void coSignaturesAppendUpToSixteenRecords() {
        SigningKey other = Sdpp.generateKey("mldsa65");
        byte[] two = Sdpp.signDetached(CONTENT, "example.com", "k2", other,
                SignOptions.builder().existingSidecar(SIDECAR).build());
        assertEquals(List.of(RECORD), Sdpp.parseSidecar(two).subList(0, 1));
        Fixtures.Net net = secure(Map.of(DNS_OWNER, DNS_TXT, "k2._sdpp.example.com",
                Sdpp.dnsTxtRecord(other.publicKey())));
        Report report = Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(two)));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC, Sdpp.VERIFIED_DNSSEC), statuses(report));
        assertEquals(List.of("mldsa87", "mldsa65"), report.records().stream().map(Result::algorithm).toList());
        assertEquals(2, report.keyLookups());
        byte[] sidecar = SIDECAR;
        for (int i = 1; i < 16; i++) {
            sidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                    SignOptions.builder().time(T + i).existingSidecar(sidecar).build());
        }
        assertEquals(16, Sdpp.parseSidecar(sidecar).size());
        byte[] full = sidecar;
        SdppFormatException e = assertThrows(SdppFormatException.class, () -> Sdpp.signDetached(CONTENT, DOMAIN,
                SELECTOR, KEY, SignOptions.builder().existingSidecar(full).build()));
        assertEquals("More than 16 records", e.getMessage());
        assertThrows(SdppFormatException.class, () -> Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().existingSidecar(ascii(RECORD)).build()), "existing sidecar framing is strict");
    }

    @Test
    void signFolderSignsOnlyWhatLacksACurrentSignature() throws IOException {
        Path dir = Fixtures.work("sign-folder");
        Files.write(dir.resolve("d.gif"), Fixtures.unsigned("gif"));
        assertEquals(List.of(dir.resolve("d.gif.sdpp")), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().time(T).embed(false).build()));
        Files.write(dir.resolve("a.txt"), CONTENT);
        Files.write(dir.resolve("b.png"), Fixtures.unsigned("png"));
        Files.write(dir.resolve(".hidden.txt"), CONTENT);
        Files.createDirectories(dir.resolve(".git"));
        Files.write(dir.resolve(".git").resolve("x.txt"), CONTENT);
        Files.createDirectories(dir.resolve("sub"));
        Files.write(dir.resolve("sub").resolve("c.json"), Fixtures.unsigned("json"));

        List<Path> written = Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, SignOptions.builder().time(T).embed(true).build());
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertEquals(Files.getPosixFilePermissions(dir.resolve("a.txt")),
                    Files.getPosixFilePermissions(dir.resolve("a.txt.sdpp")));
        }
        assertEquals(List.of(dir.resolve("a.txt.sdpp"), dir.resolve("b.png"), dir.resolve("d.gif"),
                dir.resolve("sub").resolve("c.json")), written);
        assertFalse(Files.exists(dir.resolve("d.gif.sdpp")), "a sidecar made redundant by embedding is removed");
        assertFalse(Files.exists(dir.resolve(".hidden.txt.sdpp")));
        assertFalse(Files.exists(dir.resolve(".git").resolve("x.txt.sdpp")));
        assertArrayEquals(CONTENT, Files.readAllBytes(dir.resolve("a.txt")));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(CONTENT,
                VerifyOptions.builder().sidecar(Files.readAllBytes(dir.resolve("a.txt.sdpp"))))));
        for (String name : List.of("b.png", "d.gif", "sub/c.json")) {
            Path p = dir.resolve(name);
            assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(Files.readAllBytes(p),
                    VerifyOptions.builder().filename(p.getFileName().toString()))), name);
        }
        assertEquals(List.of(), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T), "everything is current");

        SigningKey other = Sdpp.generateKey("mldsa65");
        assertEquals(List.of(dir.resolve("a.txt.sdpp"), dir.resolve("b.png.sdpp"), dir.resolve("d.gif.sdpp"),
                dir.resolve("sub").resolve("c.json.sdpp")), Sdpp.signFolder(dir, "example.com", "k2", other, false));
        assertEquals(2, Sdpp.parseSidecar(Files.readAllBytes(dir.resolve("a.txt.sdpp"))).size(), "co-signed");

        Files.write(dir.resolve("a.txt"), Fixtures.utf8("changed\n"));
        assertEquals(List.of(dir.resolve("a.txt.sdpp")), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T));
        List<String> lines = Sdpp.parseSidecar(Files.readAllBytes(dir.resolve("a.txt.sdpp")));
        assertEquals(1, lines.size(), "stale records are dropped");
        assertEquals(DOMAIN, Sdpp.parseRecord(lines.get(0)).domain());
        assertThrows(IllegalArgumentException.class,
                () -> Sdpp.signFolder(dir.resolve("a.txt"), DOMAIN, SELECTOR, KEY));
    }

    private static SignOptions folderOptions(boolean embed, List<String> warnings) {
        return SignOptions.builder().time(T).embed(embed).warn(warnings::add).build();
    }

    /** T1 and T2: another signer's current record in the sidecar is co-signed there, once and silently thereafter. */
    @Test
    void signFolderCoSignsASidecarThatHoldsAnotherSignersRecord() throws IOException {
        Path dir = Fixtures.work("sign-folder-cosigner");
        byte[] png = Fixtures.unsigned("png");
        Path file = dir.resolve("a.png");
        Path sidecar = dir.resolve("a.png.sdpp");
        Files.write(file, png);
        byte[] others = Sdpp.signDetached(png, "other.example", "k", KEY, AT_T);
        Files.write(sidecar, others);

        List<String> warnings = new ArrayList<>();
        assertEquals(List.of(sidecar), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(true, warnings)));
        assertArrayEquals(png, Files.readAllBytes(file), "embedding would have invalidated the other signer");
        List<String> lines = Sdpp.parseSidecar(Files.readAllBytes(sidecar));
        assertEquals(2, lines.size());
        assertEquals(ascii(others), lines.get(0) + "\n");
        Record ours = Sdpp.parseRecord(lines.get(1));
        assertEquals(List.of(DOMAIN, SELECTOR), List.of(ours.domain(), ours.selector()));
        assertEquals(List.of(file + ": a.png.sdpp holds other signers' signatures, which embedding would invalidate "
                + "by changing the file; signing in a.png.sdpp instead"), warnings);
        Fixtures.Net net = secure(Map.of(DNS_OWNER, DNS_TXT, "k._sdpp.other.example", DNS_TXT));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC, Sdpp.VERIFIED_DNSSEC), statuses(Sdpp.verify(png,
                net.options(VerifyOptions.builder().sidecar(Files.readAllBytes(sidecar))))));

        warnings.clear();
        byte[] before = Files.readAllBytes(sidecar);
        assertEquals(List.of(), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(true, warnings)));
        assertEquals(List.of(), warnings, "a second run is silent");
        assertArrayEquals(png, Files.readAllBytes(file));
        assertArrayEquals(before, Files.readAllBytes(sidecar));
    }

    /** T3: without embedding, a file whose embedded block holds this signer's current record gets no sidecar. */
    @Test
    void signFolderSkipsAFileAlreadySignedInPlace() throws IOException {
        Path dir = Fixtures.work("sign-folder-detached-skip");
        byte[] png = Sdpp.signEmbedded(Fixtures.unsigned("png"), DOMAIN, SELECTOR, KEY, AT_T);
        Files.write(dir.resolve("a.png"), png);
        List<String> warnings = new ArrayList<>();
        assertEquals(List.of(), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(false, warnings)));
        assertFalse(Files.exists(dir.resolve("a.png.sdpp")));
        assertArrayEquals(png, Files.readAllBytes(dir.resolve("a.png")));
        assertEquals(List.of(), warnings);
    }

    /** T4: a sidecar holding only this signer's current record is replaced by an embedded signature. */
    @Test
    void signFolderMovesThisSignersSidecarRecordIntoTheFile() throws IOException {
        Path dir = Fixtures.work("sign-folder-move");
        byte[] png = Fixtures.unsigned("png");
        Path file = dir.resolve("a.png");
        Path sidecar = dir.resolve("a.png.sdpp");
        Files.write(file, png);
        Files.write(sidecar, Sdpp.signDetached(png, DOMAIN, SELECTOR, KEY, AT_T));
        List<String> warnings = new ArrayList<>();
        assertEquals(List.of(file), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(true, warnings)));
        assertFalse(Files.exists(sidecar));
        assertEquals(List.of(), warnings);
        byte[] signed = Files.readAllBytes(file);
        assertArrayEquals(png, Sdpp.stripEmbedded(signed, "a.png"));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(signed,
                VerifyOptions.builder().filename("a.png"))));
    }

    /** A malformed block cannot be embedded into: the record goes to the sidecar, with one warning when embedding. */
    @Test
    void signFolderSignsAMalformedBlockInASidecar() throws IOException {
        byte[] jpeg = null;
        for (JsonNode c : Fixtures.embedded().get("cases")) {
            if (c.get("id").asText().equals("jpeg-segment-gap")) {
                jpeg = Fixtures.b64(c.get("signed_base64").asText());
            }
        }
        byte[] malformed = jpeg;
        String reason = assertThrows(SdppFormatException.class, () -> Sdpp.extractEmbedded(malformed, "a.jpg"))
                .getMessage();
        for (boolean embed : new boolean[]{true, false}) {
            Path dir = Fixtures.work("sign-folder-malformed-" + embed);
            Path file = dir.resolve("a.jpg");
            Files.write(file, malformed);
            List<String> warnings = new ArrayList<>();
            assertEquals(List.of(dir.resolve("a.jpg.sdpp")),
                    Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(embed, warnings)));
            assertEquals(embed ? List.of(file + ": " + reason + "; signing in a.jpg.sdpp instead") : List.of(),
                    warnings);
            assertArrayEquals(malformed, Files.readAllBytes(file));
            assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(malformed,
                    VerifyOptions.builder().sidecar(Files.readAllBytes(dir.resolve("a.jpg.sdpp"))))));
            warnings.clear();
            assertEquals(List.of(), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, folderOptions(embed, warnings)));
            assertEquals(List.of(), warnings, "a second run is silent");
        }
    }

    /** {@code Report.binding} is the detected format for file-level failures, and {@code detached} otherwise. */
    @Test
    void fileLevelFailuresReportTheDetectedFormat() {
        byte[] outside = Sdpp.signEmbedded(Fixtures.unsigned("pdf"), DOMAIN, SELECTOR, KEY, AT_T);
        System.arraycopy(ascii("/Encrypt"), 0, outside, 200, 8);
        Report report = Sdpp.verify(outside, offlineHooks(VerifyOptions.builder()).build());
        assertEquals(List.of(Sdpp.UNABLE_TO_VERIFY), statuses(report));
        assertEquals("Signed PDF content is outside the supported profile: Encrypted PDFs are not supported",
                report.records().get(0).reason());
        assertNull(report.records().get(0).algorithm());
        assertEquals("pdf", report.binding());
        assertThrows(SdppProfileException.class, () -> Sdpp.verifyOffline(outside));

        Report sidecar = Sdpp.verify(outside, offlineHooks(VerifyOptions.builder().sidecar(SIDECAR)).build());
        assertEquals(List.of(Sdpp.INVALID), statuses(sidecar));
        assertEquals("detached", sidecar.binding());
        Report malformed = Sdpp.verify(outside, offlineHooks(VerifyOptions.builder().sidecar(ascii(RECORD))).build());
        assertEquals(List.of(Sdpp.INVALID), statuses(malformed));
        assertEquals("detached", malformed.binding());
        assertEquals("detached", Sdpp.verify(CONTENT, offlineHooks(VerifyOptions.builder()).build()).binding());
    }

    // ---- source URIs and domain names ----

    private static void source(String uri) {
        Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY, SignOptions.builder().time(T).source(uri).build());
    }

    private static String sourceError(String uri) {
        return assertThrows(SdppException.class, () -> source(uri), uri).getMessage();
    }

    @Test
    void sourceUris() {
        for (String ok : new String[]{"http://[v1.x]/", "HTTP://a/", "http://[::1]/", "http://[::ffff:1.2.3.4]/",
                "http://a:99999/", "http://a:/", "http://a/b?c#d", "http://a/%2a", "https://xn--ls8h.la/",
                "http://1.2.3.4/", "http://[v1.x]"}) {
            assertDoesNotThrow(() -> source(ok), ok);
        }
        for (String bad : new String[]{"http://[1::2::3]/", "http://[V1.x]/"}) {
            assertEquals("Invalid source URI", sourceError(bad), bad);
        }
        for (String bad : new String[]{"http://:80/", "http://a/%zz", "http://a b/", "http:a", "http:///a",
                "http://a@b/", "http://[fe80::1%25eth0]/", "http://a/[", "ftp://a/"}) {
            assertEquals("Expected an absolute HTTP(S) source URI without userinfo", sourceError(bad), bad);
        }
        byte[] sidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().time(T).source("https://example.org/a?b=c").build());
        assertEquals("https://example.org/a?b=c", Sdpp.parseRecord(Sdpp.parseSidecar(sidecar).get(0)).source());
        assertEquals("Source URI exceeds 2048 octets", sourceError("https://example.org/" + "a".repeat(2029)));
    }

    @Test
    void nsec3HashMatchesRfc5155AndDnspython() throws Exception {
        byte[] salt = java.util.HexFormat.of().parseHex("aabbccdd");
        assertEquals("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
                Doh.nsec3Hash(org.xbill.DNS.Name.fromString("example."), salt, 12));
        assertEquals("35MTHGPGCU1QG68FAB165KLNSNK3DPVL",
                Doh.nsec3Hash(org.xbill.DNS.Name.fromString("a.example."), salt, 12));
    }

    @Test
    void idnaDomains() {
        for (String bad : new String[]{"xn--ls8h.la", "xn--abc.example", "xn--a-ecp.example", "ab--c.xn--bcher-kva.de"}) {
            assertEquals("Invalid IDNA domain",
                    assertThrows(SdppFormatException.class, () -> Sdpp.dnsName(bad, "key1")).getMessage(), bad);
        }
        assertEquals("key1._sdpp.xn--bcher-kva.example", Sdpp.dnsName("xn--bcher-kva.example", "key1"));
        for (String label : new String[]{"xn--cfa", "xn--58d", "xn--lce"}) {
            assertEquals("key1._sdpp." + label + ".example", Sdpp.dnsName(label + ".example", "key1"));
        }
        assertEquals("Invalid domain or selector",
                assertThrows(SdppFormatException.class, () -> Sdpp.dnsName("xn--Bcher-kva.de", "key1")).getMessage());
    }
}
