package net.sdpp;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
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
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EvidenceTest {
    private static final String POINTER = "ia:20261121120000";
    private static final String TAIL = "; wit=" + POINTER + "\n";

    private static SignOptions.Builder withPointer(String pointer) {
        return SignOptions.builder().time(T).witnessPointers(List.of(pointer));
    }

    @Test
    void signDetachedAppendsTheWitnessPointerAsUnsignedEvidence() {
        byte[] sidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                withPointer(POINTER).deterministic(true).build());
        assertEquals(RECORD + TAIL, ascii(sidecar), "wit follows b= and is not signed");
        assertEquals(List.of(Map.entry("wit", POINTER)), Sdpp.parseRecord(RECORD + "; wit=" + POINTER).evidence());
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(CONTENT,
                VerifyOptions.builder().sidecar(sidecar))));
        List<String> lines = Sdpp.parseSidecar(Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY,
                SignOptions.builder().existingSidecar(sidecar).build()));
        assertEquals(RECORD + "; wit=" + POINTER, lines.get(0));
        assertFalse(lines.get(1).contains("; wit="), "the option belongs to each new signature");
    }

    @Test
    void embeddingSignersAppendTheWitnessPointer() {
        byte[] png = Fixtures.unsigned("png");
        byte[] signed = Sdpp.signEmbedded(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).filename("a.png").build());
        assertTrue(ascii(Sdpp.extractEmbedded(signed, "a.png").payload()).endsWith(TAIL));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(Fixtures.verifySecure(signed,
                VerifyOptions.builder().filename("a.png"))));

        SignResult embedded = Sdpp.signFile(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).filename("a.png").build());
        assertEquals("embedded", embedded.mode());
        assertTrue(ascii(Sdpp.extractEmbedded(embedded.file(), "a.png").payload()).endsWith(TAIL));
        SignResult fallback = Sdpp.signFile(CONTENT, DOMAIN, SELECTOR, KEY,
                withPointer(POINTER).deterministic(true).build());
        assertEquals("detached", fallback.mode());
        assertEquals(RECORD + TAIL, ascii(fallback.sidecar()), "the detached fallback keeps the pointer");
        SignResult detached = Sdpp.signFile(png, DOMAIN, SELECTOR, KEY, withPointer(POINTER).embed(false).build());
        assertEquals("detached", detached.mode());
        assertTrue(ascii(detached.sidecar()).endsWith(TAIL));
    }

    @Test
    void signFolderAppendsTheWitnessPointerToEveryRecord() throws IOException {
        for (boolean embed : new boolean[]{true, false}) {
            Path dir = Fixtures.work("sign-folder-witness-pointer-" + embed);
            Files.write(dir.resolve("a.txt"), CONTENT);
            Files.write(dir.resolve("b.png"), Fixtures.unsigned("png"));
            Path png = dir.resolve(embed ? "b.png" : "b.png.sdpp");
            assertEquals(List.of(dir.resolve("a.txt.sdpp"), png), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY,
                    withPointer(POINTER).embed(embed).build()));
            assertTrue(ascii(Files.readAllBytes(dir.resolve("a.txt.sdpp"))).endsWith(TAIL));
            byte[] records = embed ? Sdpp.extractEmbedded(Files.readAllBytes(png), "b.png").payload()
                    : Files.readAllBytes(png);
            assertTrue(ascii(records).endsWith(TAIL), png.toString());
        }
    }

    @Test
    void keyRecordBuildersTakeAnOptionalRetirementCutoff() {
        byte[] pk = KEY.publicKey();
        assertEquals(DNS_TXT, Sdpp.dnsTxtRecord(pk, null));
        String https = Fixtures.REF.get("https_body").asText().stripTrailing();
        assertEquals(https + "\n", Sdpp.httpsKeyFile(pk, DOMAIN, SELECTOR, null));
        for (long na : new long[]{0, 1795284061L, 253402300799L}) {
            assertEquals(DNS_TXT + "; na=" + na, Sdpp.dnsTxtRecord(pk, na));
            assertEquals(https.replace("}", ",\"na\":" + na + "}\n"), Sdpp.httpsKeyFile(pk, DOMAIN, SELECTOR, na));
            assertEquals((Long) na, Core.keyRecord(List.of(Sdpp.dnsTxtRecord(pk, na))).notAfter());
        }
        for (long na : new long[]{-1, 253402300800L, Long.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> Sdpp.dnsTxtRecord(pk, na), String.valueOf(na));
            assertThrows(IllegalArgumentException.class, () -> Sdpp.httpsKeyFile(pk, DOMAIN, SELECTOR, na), String.valueOf(na));
        }
    }

    /** Check the cutoff before contacting the publisher, even when confirmation was requested. */
    @Test
    void retirementCutoffAppliesOnTheDnsAndHttpsPath() {
        JsonNode section = Fixtures.read("sdpp-evidence-vectors-00.json").get("key_record_cutoff");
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
                        "Enclosed key matches DNS and the labelled publisher HTTPS file"),
                new Case(tokens, upper - 1, true, Sdpp.UNABLE_TO_VERIFY, "Key record retired at "
                        + "2026-11-21T18:01:00Z (na=1795284060); trusted timestamp exceeds retirement cutoff"),
                new Case(tokens, upper, false, Sdpp.UNABLE_TO_VERIFY,
                        "Key record retired at 2026-11-21T18:01:01Z (na=1795284061); " + before),
                new Case(noTokens, 253402300799L, true, Sdpp.UNABLE_TO_VERIFY,
                        "Key record retired at 9999-12-31T23:59:59Z (na=253402300799); " + before))) {
            String txt = Sdpp.dnsTxtRecord(pk, c.na());
            Fixtures.Net net = new Fixtures.Net(name -> new Answer(List.of(txt), "insecure"),
                    (domain, selector, ph) -> ascii(Sdpp.httpsKeyFile(pk, domain, selector, c.na())));
            VerifyOptions.Builder b = VerifyOptions.builder().sidecar(ascii(c.record() + "\n"));
            if (c.roots()) {
                b.tsaRoots(roots);
            }
            Result result = Sdpp.verify(content, net.options(b)).records().get(0);
            assertEquals(List.of(c.status(), c.reason()), List.of(result.status(), result.reason()));
            assertEquals(c.status().equals(Sdpp.VERIFIED_DNS_HTTPS) ? 1 : 0, net.httpsCalls);
        }
    }
}
