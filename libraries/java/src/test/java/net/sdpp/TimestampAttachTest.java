package net.sdpp;

import static net.sdpp.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;
import java.util.function.UnaryOperator;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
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
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.junit.jupiter.api.Test;

/** timestampRequest / timestampAttach against an in-process test TSA (like python/tests/timestamp_fixture.py). */
class TimestampAttachTest {
    static final long GEN_TIME = 1795284060L;

    /** A throwaway root -> issuer -> timestamp signer chain; never used outside tests. */
    record Tsa(String rootPem, UnaryOperator<byte[]> reply) {
    }

    static Tsa issueChain() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rootKey = kpg.generateKeyPair();
        KeyPair issuerKey = kpg.generateKeyPair();
        KeyPair tsaKey = kpg.generateKeyPair();
        X509Certificate root = cert("root", true, rootKey, null, null);
        X509Certificate issuer = cert("issuer", true, issuerKey, rootKey, root);
        X509Certificate tsa = cert("timestamp signer", false, tsaKey, issuerKey, issuer);
        StringWriter pem = new StringWriter();
        try (JcaPEMWriter w = new JcaPEMWriter(pem)) {
            w.writeObject(root);
        }
        UnaryOperator<byte[]> reply = request -> {
            try {
                var signer = new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", tsaKey.getPrivate(), tsa);
                var sha256 = new JcaDigestCalculatorProviderBuilder().build()
                        .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
                var gen = new TimeStampTokenGenerator(signer, sha256, new ASN1ObjectIdentifier("1.2.3.4.1"));
                gen.addCertificates(new JcaCertStore(List.of(tsa, issuer, root)));
                var responder = new TimeStampResponseGenerator(gen, TSPAlgorithms.ALLOWED);
                return responder.generate(new TimeStampRequest(request), BigInteger.ONE, new Date(GEN_TIME * 1000))
                        .getEncoded();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        return new Tsa(pem.toString(), reply);
    }

    private static X509Certificate cert(String label, boolean ca, KeyPair key, KeyPair issuerKey,
                                        X509Certificate issuerCert) throws Exception {
        X500Name name = new X500Name("CN=SDPP TEST ONLY " + label);
        X500Name issuerName = issuerCert == null ? name : X500Name.getInstance(issuerCert.getSubjectX500Principal()
                .getEncoded());
        KeyPair signing = issuerKey == null ? key : issuerKey;
        var ext = new JcaX509ExtensionUtils();
        var b = new JcaX509v3CertificateBuilder(issuerName, new BigInteger(64, new java.security.SecureRandom()),
                new Date(1767225600000L), new Date(1798761600000L), name, key.getPublic());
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

    @Test
    void requestAndAttachForSidecarAndEmbedded() throws Exception {
        Tsa tsa = issueChain();
        byte[] signedPng = b64(embedded("png").get("signed_base64").asText());
        byte[] cosigned = Sdpp.signEmbedded(signedPng, "example.com", "k2", Sdpp.generateKey(),
                SignOptions.builder().time(T).build());
        TimestampOptions last = TimestampOptions.builder().last().build();
        for (byte[] target : List.of(SIDECAR, signedPng, cosigned)) {
            byte[] query = Sdpp.timestampRequest(target, last);
            byte[] out = Sdpp.timestampAttach(target, query, tsa.reply().apply(query), tsa.rootPem(), last);
            boolean sidecar = target == SIDECAR;
            Report report = Sdpp.verify(sidecar ? CONTENT : out, VerifyOptions.builder().sidecar(sidecar ? out : null)
                    .tsaRoots(tsa.rootPem()).lookupTxt(n -> n.endsWith("example.org") ? SECURE
                            : new Answer(List.of(), "secure")).build());
            Result r = report.records().get(report.records().size() - 1);
            assertEquals("trusted", r.timeEvidence().status());
            assertEquals(GEN_TIME, r.timeEvidence().trustedTime());
            assertTrue(r.timeEvidence().authority().contains("SDPP TEST ONLY timestamp signer"));
            if (!sidecar) {
                assertArrayEquals(b64(embedded("png").get("unsigned_base64").asText()), Sdpp.stripEmbedded(out));
            }
        }
        byte[] tampered = Bytes.concat(Bytes.slice(SIDECAR, 0, Bytes.find(SIDECAR, "t=1795284000".getBytes())),
                "t=1795284001".getBytes(), Bytes.slice(SIDECAR, Bytes.find(SIDECAR, "t=1795284000".getBytes()) + 12));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Sdpp.timestampRequest(tampered));
        assertEquals("Selected record has an invalid signature", e.getMessage());
    }

    @Test
    void requestShapeAndRecordSelection() {
        byte[] query = Sdpp.timestampRequest(SIDECAR);
        TimeStampRequest req;
        try {
            req = new TimeStampRequest(query);
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        assertTrue(req.getCertReq());
        assertEquals(NISTObjectIdentifiers.id_sha256, req.getMessageImprintAlgOID());
        assertArrayEquals(Core.sha256(b64(P.get("signature_base64").asText())), req.getMessageImprintDigest());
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
    }
}
