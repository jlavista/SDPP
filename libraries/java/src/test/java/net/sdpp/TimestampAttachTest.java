package net.sdpp;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.junit.jupiter.api.Test;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DNS_OWNER;
import static net.sdpp.Fixtures.DNS_TXT;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.RECORD;
import static net.sdpp.Fixtures.SIDECAR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.statuses;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** timestampRequest, timestampAttach and time evidence against an in-process test TSA (SHA-512 imprints). */
class TimestampAttachTest {
    static final long GEN_TIME = T + 60;
    static final long CA_NOT_AFTER = 1798761600L;
    static final long LEAF_NOT_AFTER = 1797000000L;
    static final String SIGNER = "SDPP TEST ONLY timestamp signer";
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final TimestampOptions RENEW = TimestampOptions.builder().renew(true).build();

    @FunctionalInterface
    interface Responder {
        byte[] reply(byte[] request, long time) throws Exception;
    }

    /** A throwaway root -> issuer -> timestamp signer chain; never used outside tests. */
    record Tsa(String rootPem, X509Certificate root, Responder responder) {
        List<X509Certificate> roots() {
            return List.of(root);
        }

        byte[] reply(byte[] request) {
            return reply(request, GEN_TIME);
        }

        byte[] reply(byte[] request, long time) {
            try {
                return responder.reply(request, time);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** RSA chain; the timestamp signer uses RSA or, with {@code mlDsaSigner}, ML-DSA-87 (RFC 9882). */
    static Tsa issueChain(boolean mlDsaSigner) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rootKey = rsa.generateKeyPair();
        KeyPair issuerKey = rsa.generateKeyPair();
        KeyPair tsaKey = mlDsaSigner ? KeyPairGenerator.getInstance("ML-DSA-87", BC).generateKeyPair()
                : rsa.generateKeyPair();
        X509Certificate root = cert("root", true, rootKey, null, null, CA_NOT_AFTER);
        X509Certificate issuer = cert("issuer", true, issuerKey, rootKey, root, CA_NOT_AFTER);
        X509Certificate tsa = cert("timestamp signer", false, tsaKey, issuerKey, issuer, LEAF_NOT_AFTER);
        StringWriter pem = new StringWriter();
        try (JcaPEMWriter w = new JcaPEMWriter(pem)) {
            w.writeObject(root);
        }
        Responder responder = (request, time) -> {
            JcaSimpleSignerInfoGeneratorBuilder sib = new JcaSimpleSignerInfoGeneratorBuilder();
            if (mlDsaSigner) {
                sib.setProvider(BC);
            }
            // Sign at genTime, as a real TSA does. By default Bouncy Castle stamps the wall clock as signingTime,
            // which the signer certificate must cover, so these tests would stop passing after LEAF_NOT_AFTER.
            sib.setSignedAttributeGenerator(new AttributeTable(new Attribute(CMSAttributes.signingTime,
                    new DERSet(new Time(new Date(time * 1000))))));
            var signer = sib.build(mlDsaSigner ? "ML-DSA-87" : "SHA512withRSA", tsaKey.getPrivate(), tsa);
            var sha512 = new JcaDigestCalculatorProviderBuilder().build()
                    .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512));
            var gen = new TimeStampTokenGenerator(signer, sha512, new ASN1ObjectIdentifier("1.2.3.4.1"));
            gen.addCertificates(new JcaCertStore(List.of(tsa, issuer, root)));
            var tsp = new TimeStampResponseGenerator(gen, TSPAlgorithms.ALLOWED);
            return tsp.generate(new TimeStampRequest(request), BigInteger.valueOf(time), new Date(time * 1000))
                    .getEncoded();
        };
        return new Tsa(pem.toString(), root, responder);
    }

    private static X509Certificate cert(String label, boolean ca, KeyPair key, KeyPair issuerKey,
                                        X509Certificate issuerCert, long notAfter) throws Exception {
        X500Name name = new X500Name("CN=SDPP TEST ONLY " + label);
        X500Name issuerName = issuerCert == null ? name
                : X500Name.getInstance(issuerCert.getSubjectX500Principal().getEncoded());
        KeyPair signing = issuerKey == null ? key : issuerKey;
        var ext = new JcaX509ExtensionUtils();
        var b = new JcaX509v3CertificateBuilder(issuerName, new BigInteger(64, new SecureRandom()),
                new Date(1767225600000L), new Date(notAfter * 1000), name, key.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.getPublic()));
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(signing.getPublic()));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign
                : KeyUsage.digitalSignature));
        if (!ca) {
            b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        return new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(signing.getPrivate())));
    }

    private static Report verifySidecar(byte[] sidecar, List<X509Certificate> roots) {
        return Sdpp.verify(CONTENT, secure().options(VerifyOptions.builder().sidecar(sidecar).tsaRoots(roots)));
    }

    private static TimeEvidence evidence(byte[] sidecar, List<X509Certificate> roots) {
        Report report = verifySidecar(sidecar, roots);
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(report));
        return report.records().get(0).timeEvidence();
    }

    private static List<String> tokens(byte[] sidecar) {
        return Sdpp.parseRecord(Sdpp.parseSidecar(sidecar).get(0)).timestampTokens();
    }

    @Test
    void requestAndAttachForSidecarAndEmbedded() throws Exception {
        Tsa tsa = issueChain(false);
        byte[] signedPng = Sdpp.signEmbedded(Fixtures.unsigned("png"), Fixtures.DOMAIN, Fixtures.SELECTOR, KEY,
                SignOptions.builder().time(T).build());
        SigningKey other = Sdpp.generateKey("mldsa65");
        byte[] cosigned = Sdpp.signEmbedded(signedPng, "example.com", "k2", other,
                SignOptions.builder().time(T).build());
        Map<String, String> lines = Map.of(DNS_OWNER, DNS_TXT, "k2._sdpp.example.com",
                Sdpp.dnsTxtRecord(other.publicKey()));
        TimestampOptions last = TimestampOptions.builder().last().build();
        for (byte[] target : List.of(SIDECAR, signedPng, cosigned)) {
            byte[] before = target.clone();
            byte[] query = Sdpp.timestampRequest(target, last);
            byte[] out = Sdpp.timestampAttach(target, query, tsa.reply(query), tsa.rootPem(), last);
            assertArrayEquals(before, target, "the input is unchanged");
            boolean sidecar = target == SIDECAR;
            Report report = Sdpp.verify(sidecar ? CONTENT : out, secure(lines).options(VerifyOptions.builder()
                    .sidecar(sidecar ? out : null).tsaRoots(tsa.rootPem())));
            assertEquals(Collections.nCopies(report.records().size(), Sdpp.VERIFIED_DNSSEC), statuses(report));
            TimeEvidence ev = report.records().get(report.records().size() - 1).timeEvidence();
            assertEquals("trusted", ev.status());
            assertEquals(1, ev.tokens());
            assertEquals(GEN_TIME, ev.trustedTime());
            assertTrue(ev.authority().contains(SIGNER), ev.authority());
            assertNull(ev.renewedTime());
            assertEquals(LEAF_NOT_AFTER, ev.renewBefore());
            assertTrue(ev.warnings().isEmpty());
            if (report.records().size() > 1) {
                assertEquals("absent", report.records().get(0).timeEvidence().status());
            }
            if (!sidecar) {
                assertArrayEquals(Fixtures.unsigned("png"), Sdpp.stripEmbedded(out));
            }
        }
        byte[] tampered = ascii(ascii(SIDECAR).replace("; t=" + T + ";", "; t=" + (T + 1) + ";"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.timestampRequest(tampered));
        assertEquals("Selected record has an invalid signature", e.getMessage());
    }

    @Test
    void renewalChainAndLimits() throws Exception {
        Tsa tsa = issueChain(false);
        List<X509Certificate> roots = tsa.roots();
        byte[] q1 = Sdpp.timestampRequest(SIDECAR);
        byte[] s1 = Sdpp.timestampAttach(SIDECAR, q1, tsa.reply(q1), roots);
        byte[] direct = Base64.getDecoder().decode(tokens(s1).get(0));

        byte[] q2 = Sdpp.timestampRequest(s1, RENEW);
        TimeStampRequest req = new TimeStampRequest(q2);
        assertEquals(NISTObjectIdentifiers.id_sha512, req.getMessageImprintAlgOID());
        assertArrayEquals(Core.sha512(direct), req.getMessageImprintDigest(), "a renewal covers the decoded tst");
        byte[] renewalReply = tsa.reply(q2, GEN_TIME + 100);
        assertThrows(SdppEvidenceException.class, () -> Sdpp.timestampAttach(s1, q1, renewalReply, roots));
        byte[] s2 = Sdpp.timestampAttach(s1, q2, renewalReply, roots, RENEW);
        byte[] renewal = Base64.getDecoder().decode(tokens(s2).get(1));
        assertEquals(GEN_TIME + 100, Sdpp.verifyTimestamp(renewal, direct, roots).time());
        TimeEvidence ev = evidence(s2, roots);
        assertEquals("trusted", ev.status());
        assertEquals(2, ev.tokens());
        assertEquals(GEN_TIME, ev.trustedTime());
        assertEquals(GEN_TIME + 100, ev.renewedTime());
        assertTrue(ev.renewedAuthority().contains(SIGNER), ev.renewedAuthority());
        assertEquals(LEAF_NOT_AFTER, ev.renewBefore());
        assertTrue(ev.warnings().isEmpty());

        byte[] q3 = Sdpp.timestampRequest(s1, RENEW);
        byte[] s3 = Sdpp.timestampAttach(s1, q3, tsa.reply(q3, GEN_TIME - 100), roots, RENEW);
        ev = evidence(s3, roots);
        assertEquals("trusted", ev.status());
        assertEquals(GEN_TIME, ev.trustedTime());
        assertNull(ev.renewedTime());
        assertEquals(List.of("Timestamp 2 renews timestamp 1 but has an earlier time; ignored"), ev.warnings());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.timestampRequest(SIDECAR, RENEW));
        assertEquals("Selected record has no timestamp to renew", e.getMessage());
        byte[] s = s2;
        for (int i = 0; i < 2; i++) {
            byte[] q = Sdpp.timestampRequest(s, RENEW);
            s = Sdpp.timestampAttach(s, q, tsa.reply(q, GEN_TIME + 200 + i), roots, RENEW);
        }
        assertEquals(4, tokens(s).size());
        ev = evidence(s, roots);
        assertEquals(4, ev.tokens());
        assertEquals(GEN_TIME + 201, ev.renewedTime());
        byte[] full = s;
        for (TimestampOptions o : List.of(TimestampOptions.defaults(), RENEW)) {
            e = assertThrows(IllegalArgumentException.class, () -> Sdpp.timestampRequest(full, o));
            assertEquals("Selected record already has four timestamps", e.getMessage());
        }

        Report report = verifySidecar(s2, Sdpp.loadTsaRoots(Sdpp.PUBLIC_TSA_ROOTS_PEM));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(report), "untrusted time never makes a record Invalid");
        assertEquals("untrusted", report.records().get(0).timeEvidence().status());
        assertNull(report.records().get(0).timeEvidence().renewedTime());
    }

    @Test
    void requestShapeAndRecordSelection() throws Exception {
        byte[] query = Sdpp.timestampRequest(SIDECAR);
        TimeStampRequest req = new TimeStampRequest(query);
        assertTrue(req.getCertReq());
        assertEquals(NISTObjectIdentifiers.id_sha512, req.getMessageImprintAlgOID());
        assertArrayEquals(Core.sha512(Sdpp.parseRecord(RECORD).signature()), req.getMessageImprintDigest());
        assertNotNull(req.getNonce());
        assertTrue(req.getNonce().bitLength() <= 128);
        for (String spec : new String[]{"0", "2", "-1"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> Sdpp.timestampRequest(SIDECAR, TimestampOptions.builder().record(spec).build()));
            assertEquals("--record must identify a line in the supplied signature (starting at 1)", e.getMessage());
        }
        for (String spec : new String[]{"x", "", "1.0", "_1", "1__0"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> Sdpp.timestampRequest(SIDECAR, TimestampOptions.builder().record(spec).build()));
            assertEquals("--record must be a positive integer or 'last'", e.getMessage());
        }
        assertNotNull(Sdpp.timestampRequest(SIDECAR, TimestampOptions.builder().record(" +1 ").build()));
        IllegalArgumentException url = assertThrows(IllegalArgumentException.class,
                () -> Sdpp.fetchTimestamp("ftp://tsa.example/", query));
        assertEquals("Expected an HTTP(S) TSA URL", url.getMessage());
        assertThrows(IllegalArgumentException.class, () -> Sdpp.verifyTimestamp(new byte[0], new byte[64],
                List.<X509Certificate>of()));
        assertThrows(IllegalArgumentException.class, () -> Sdpp.loadTsaRoots(""));
    }

    @Test
    void mlDsaSignedTokensEstablishNoTrustedTime() throws Exception {
        Tsa tsa = issueChain(true);
        byte[] query = Sdpp.timestampRequest(SIDECAR);
        byte[] response = tsa.reply(query);
        byte[] token = new TimeStampResponse(response).getTimeStampToken().getEncoded();
        byte[] signature = Sdpp.parseRecord(RECORD).signature();
        SdppEvidenceException e = assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(token, signature, tsa.roots()));
        assertEquals("unsupported token algorithm", e.getMessage());
        byte[] before = SIDECAR.clone();
        assertThrows(SdppEvidenceException.class,
                () -> Sdpp.timestampAttach(SIDECAR, query, response, tsa.roots()));
        assertArrayEquals(before, SIDECAR);
        TimeEvidence ev = evidence(ascii(RECORD + "; tst=" + Base64.getEncoder().encodeToString(token) + "\n"),
                tsa.roots());
        assertEquals("untrusted", ev.status());
        assertEquals(1, ev.tokens());
        assertNull(ev.trustedTime());
        assertNull(ev.renewBefore());
        assertEquals(List.of("Timestamp 1 ignored: unsupported token algorithm"), ev.warnings());
    }
}
