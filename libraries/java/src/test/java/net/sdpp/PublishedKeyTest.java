package net.sdpp;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.util.List;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class PublishedKeyTest {
    private static final String PH = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==";
    private static final String STEM = "gh7q-lenc-mzts-7hep-z4d3";
    private static final String URL = "https://example.org/.well-known/sdpp/" + STEM;
    private static final String TXT = "v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=" + PH + "\n";

    @Test
    void exactlyOneHundredBitsLocateButNeverAuthorize() {
        String abc = b64(Core.keyDigest(ascii("abc")));
        assertEquals("3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==", abc);
        assertEquals("3wxt-limt-mf5l-vtcb-one2.txt", Sdpp.inspectKeyFile(ascii(TXT.replace(PH, abc))).filename());
        String other = TXT.replace(PH, abc);
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(ascii(TXT), ascii(other))));
        Sdpp.checkKeyFiles(List.of(ascii(TXT), ascii(other.replace("key1", "key2"))));
        for (String bad : List.of(abc.substring(0, 86), abc.substring(0, 85) + "x==", b64(new byte[63]),
                b64(new byte[65]), abc.replace('+', '-'))) {
            assertThrows(SdppFormatException.class, () -> Sdpp.keyFileStem(bad));
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(TXT.replace(PH, bad))));
        }
        byte[] digest = b64(PH);
        digest[12] ^= 0x08;
        String collision = b64(digest);
        assertEquals(STEM, Sdpp.keyFileStem(collision));
        var bad = ascii(TXT.replace(PH, collision));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(ascii(TXT), bad)));
        var net = new Net(name -> new Answer(List.of(DNS_TXT), "insecure"), (d, s, ph) -> bad);
        var result = Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(SIDECAR))).records().getFirst();
        assertEquals(Sdpp.UNABLE_TO_VERIFY, result.status());
        assertEquals("Public key hash mismatch", result.reason());
        digest[12] ^= 0x10;
        var changed = Sdpp.inspectKeyFile(ascii(TXT.replace(PH, b64(digest))));
        assertNotEquals(STEM + ".txt", changed.filename());
        assertEquals("key1", changed.selector());
    }

    @Test
    void revocationIsInspectableButHasNoLocationOrActiveBinding() {
        String tombstone = TXT.replace(PH, "").stripTrailing();
        for (String ending : List.of("", "\n")) {
            byte[] body = ascii(tombstone + ending);
            var file = Sdpp.inspectKeyFile(body);
            assertEquals(List.of(DOMAIN, SELECTOR, ALG, ""), List.of(file.domain(), file.selector(), file.algorithm(), file.ph()));
            assertTrue(file.revoked());
            assertNull(file.filename());
            assertNull(file.url());
            assertEquals(file, PublishedKey.parse(body, PublishedKey.Source.ARCHIVE));
            assertThrows(SdppDiscoveryException.class, () -> Sdpp.validateKeyFile(body, DOMAIN, SELECTOR, ALG, PH, STEM + ".txt"));
            assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(body)));
        }
        assertThrows(SdppFormatException.class, () -> Sdpp.keyFileStem(""));
        for (String suffix : List.of("; na=1", "\r\n", "\n\n"))
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(tombstone + suffix)));
        var net = new Net(name -> new Answer(List.of(DNS_TXT), "insecure"), (d, s, ph) -> ascii(tombstone + "\r\n"));
        assertEquals(List.of(Sdpp.UNABLE_TO_VERIFY), statuses(Sdpp.verify(CONTENT, net.options(VerifyOptions.builder().sidecar(SIDECAR)))));
    }

    @Test
    void renamedExportsAreSelfDescribingButNotAuthorized() throws IOException {
        byte[] key = KEY.publicKey();
        assertEquals(TXT, Sdpp.httpsKeyFile(key, DOMAIN, SELECTOR));
        var work = work("published-keys");
        for (String ext : List.of(".txt", ".pub")) {
            String text = ext.equals(".txt") ? TXT : Sdpp.publicKeyFile(key, DOMAIN, SELECTOR);
            var original = Files.write(work.resolve(STEM + ext), ascii(text));
            var renamed = Files.move(original, work.resolve("download.txt"));
            var file = Sdpp.inspectKeyFile(Files.readAllBytes(renamed));
            Files.delete(renamed);
            assertEquals(DOMAIN, file.domain());
            assertEquals(SELECTOR, file.selector());
            assertEquals(PH, file.ph());
            assertEquals(STEM + ext, file.filename());
            assertEquals(URL + ext, file.url());
            assertEquals(file, Sdpp.inspectKeyFile(ascii(text.stripTrailing())));
            byte[] crlf = ascii(text.replace("\n", "\r\n"));
            assertThrows(SdppFormatException.class, () -> Sdpp.validateKeyFile(crlf, DOMAIN, SELECTOR, ALG, PH, STEM + ext));
            if (ext.equals(".pub")) {
                assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(crlf));
                assertThrows(SdppFormatException.class, () -> PublishedKey.parse(crlf, PublishedKey.Source.CONFIRMATION));
            }
            for (String field : List.of("v=SDPP1; ", "d=example.org; ", "s=key1; ", "a=mldsa87; ")) {
                assertEquals(1, text.split(java.util.regex.Pattern.quote(field), -1).length - 1);
                for (String replacement : List.of("", field + field, field.substring(0, 2) + "; ")) {
                    var broken = ascii(text.replace(field, replacement));
                    assertThrows(SdppFormatException.class, () -> Sdpp.validateKeyFile(broken, DOMAIN, SELECTOR, ALG, PH, STEM + ext));
                }
            }
        }
        for (String bad : List.of(DNS_TXT, b64(key), TXT.replace(DOMAIN, "Example.org"), TXT.replace(DOMAIN, "example.org."),
                TXT.replace(SELECTOR, "-bad"), TXT.replace("\n", "; na=01\n"), TXT.replace("\n", "; ph=" + PH),
                Sdpp.publicKeyFile(key, DOMAIN, SELECTOR).replace(ALG, "mldsa65"))) {
            assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(bad)));
        }
        assertFalse(Sdpp.isVerified(Sdpp.verify(CONTENT, offlineHooks(VerifyOptions.builder().sidecar(ascii(TXT))).build())));
    }

    @Test
    void publisherIdentityAndConflicts() {
        var txt = ascii(TXT);
        for (String[] change : List.of(new String[]{DOMAIN, "sub.example.org", "domain"},
                new String[]{SELECTOR, "key2", "selector"}, new String[]{ALG, "mldsa65", "algorithm"})) {
            var changed = ascii(TXT.replace(change[0], change[1]));
            var error = assertThrows(SdppDiscoveryException.class, () ->
                    Sdpp.validateKeyFile(changed, DOMAIN, SELECTOR, ALG, PH, STEM + ".txt"));
            assertTrue(error.getMessage().contains(change[2] + " mismatch"));
        }
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.validateKeyFile(txt, DOMAIN, SELECTOR, ALG, PH, "key1.txt"));
        Sdpp.checkKeyFiles(List.of(txt, ascii(Sdpp.publicKeyFile(KEY.publicKey(), DOMAIN, SELECTOR)),
                ascii(Sdpp.httpsKeyFile(KEY.publicKey(), "sub.example.org", SELECTOR))));
        assertThrows(SdppDiscoveryException.class, () -> Sdpp.checkKeyFiles(List.of(txt, ascii(TXT.replace("key1", "key2")))));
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
        assertEquals(URL + ".txt", oldUrl);
        var history = Sdpp.validateKeyFile(ascii(TXT), DOMAIN, SELECTOR, record.algorithm(), original, STEM + ".txt");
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
    void archiveChecksOriginalIdentityAtTheExactUrl() {
        var index = ascii("[[\"timestamp\",\"original\",\"statuscode\",\"digest\"],[\"20160101000000\",\""
                + URL + ".txt\",\"200\",\"-\"]]");
        for (String capture : List.of(TXT.replace(DOMAIN, "sub.example.org"), TXT.replace(SELECTOR, "key2"),
                TXT.replace(ALG, "mldsa65"), DNS_TXT, TXT.replace("\n", "\r\n"))) {
            var policy = new Witness.Policy(List.of("ia"), 1, 0, (url, limit, at) -> at == null ? index : ascii(capture));
            var result = Sdpp.verify(CONTENT, VerifyOptions.builder().sidecar(SIDECAR).witness(policy)
                    .lookupProvider((name, id) -> new Answer(List.of(DNS_TXT), "insecure")).build());
            boolean malformed = capture.equals(DNS_TXT) || capture.endsWith("\r\n");
            assertEquals(malformed ? Sdpp.VERIFIED_DNS : Sdpp.UNABLE_TO_VERIFY, result.records().getFirst().status());
        }
    }
}
