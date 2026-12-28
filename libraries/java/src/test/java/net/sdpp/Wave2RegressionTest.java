package net.sdpp;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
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
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.zip.Deflater;

import static net.sdpp.Fixtures.CONTENT;
import static net.sdpp.Fixtures.DOMAIN;
import static net.sdpp.Fixtures.KEY;
import static net.sdpp.Fixtures.RECORD;
import static net.sdpp.Fixtures.SELECTOR;
import static net.sdpp.Fixtures.SIDECAR;
import static net.sdpp.Fixtures.T;
import static net.sdpp.Fixtures.ascii;
import static net.sdpp.Fixtures.secure;
import static net.sdpp.Fixtures.statuses;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for Wave 2 security and conformance fixes across Timestamps, Idna, Doh, Pdf/Embed, and Sdpp. */
class Wave2RegressionTest {
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final long GEN_TIME = T + 60;
    private static final long CA_NOT_AFTER = 1798761600L;
    private static final long LEAF_NOT_AFTER = 1797000000L;
    private static final TimestampOptions RENEW = TimestampOptions.builder().renew(true).build();
    private static final SignOptions AT_T = SignOptions.builder().time(T).build();

    private record Chain(X509Certificate root, X509Certificate issuer, X509Certificate leaf, KeyPair leafKey) {
        List<X509Certificate> roots() {
            return List.of(root);
        }

        List<X509Certificate> certs() {
            return List.of(leaf, issuer, root);
        }
    }

    private static X509Certificate issueCert(String label, boolean ca, KeyPair key, KeyPair issuerKey,
                                             X509Certificate issuerCert, long notAfter) throws Exception {
        X500Name name = new X500Name("CN=SDPP TEST ONLY " + label);
        X500Name issuerName = issuerCert == null ? name
                : X500Name.getInstance(issuerCert.getSubjectX500Principal().getEncoded());
        KeyPair signing = issuerKey == null ? key : issuerKey;
        var ext = new JcaX509ExtensionUtils();
        var b = new JcaX509v3CertificateBuilder(issuerName, new BigInteger(64, new SecureRandom()),
                new Date(1767225600000L), new Date(notAfter * 1000L), name, key.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.getPublic()));
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(signing.getPublic()));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign
                : KeyUsage.digitalSignature));
        if (!ca) {
            b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(signing.getPrivate())));
    }

    private static Chain rsaChainWithLeaf(KeyPair leafKey) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rootKey = rsa.generateKeyPair();
        KeyPair issuerKey = rsa.generateKeyPair();
        X509Certificate root = issueCert("root", true, rootKey, null, null, CA_NOT_AFTER);
        X509Certificate issuer = issueCert("issuer", true, issuerKey, rootKey, root, CA_NOT_AFTER);
        X509Certificate leaf = issueCert("timestamp signer", false, leafKey, issuerKey, issuer, LEAF_NOT_AFTER);
        return new Chain(root, issuer, leaf, leafKey);
    }

    private static byte[] issueTspResponse(Chain chain, byte[] request, Date genTime, boolean millis,
                                           String sigAlg, ASN1ObjectIdentifier essHashOid) throws Exception {
        // Sign at genTime, as a real TSA does; Bouncy Castle would otherwise stamp the wall clock as signingTime,
        // which the signer certificate must cover (it expires at LEAF_NOT_AFTER).
        var signer = new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC)
                .setSignedAttributeGenerator(new AttributeTable(new Attribute(CMSAttributes.signingTime,
                        new DERSet(new Time(genTime)))))
                .build(sigAlg, chain.leafKey().getPrivate(), chain.leaf());
        DigestCalculator essCalc = new JcaDigestCalculatorProviderBuilder().setProvider(BC)
                .build().get(new AlgorithmIdentifier(essHashOid));
        var gen = new TimeStampTokenGenerator(signer, essCalc, new ASN1ObjectIdentifier("1.2.3.4.1"));
        if (millis) {
            gen.setResolution(TimeStampTokenGenerator.R_MILLISECONDS);
        }
        gen.addCertificates(new JcaCertStore(chain.certs()));
        var tsp = new TimeStampResponseGenerator(gen, TSPAlgorithms.ALLOWED);
        return tsp.generate(new TimeStampRequest(request), BigInteger.valueOf(genTime.getTime()), genTime)
                .getEncoded();
    }

    private static byte[] tokenOf(byte[] tspResponse) throws Exception {
        return new TimeStampResponse(tspResponse).getTimeStampToken().getEncoded();
    }

    private static byte[] replaceSignerEncAlg(byte[] token, AlgorithmIdentifier newEncAlg) throws Exception {
        ContentInfo ci = ContentInfo.getInstance(token);
        SignedData sd = SignedData.getInstance(ci.getContent());
        SignerInfo oldSi = SignerInfo.getInstance(sd.getSignerInfos().getObjectAt(0));
        SignerInfo newSi = new SignerInfo(oldSi.getSID(), oldSi.getDigestAlgorithm(), oldSi.getAuthenticatedAttributes(),
                newEncAlg, oldSi.getEncryptedDigest(), oldSi.getUnauthenticatedAttributes());
        SignedData newSd = new SignedData(sd.getDigestAlgorithms(), sd.getEncapContentInfo(),
                sd.getCertificates(), sd.getCRLs(), new org.bouncycastle.asn1.DERSet(newSi));
        return new ContentInfo(ci.getContentType(), newSd).getEncoded("DER");
    }

    // ---- 1. Timestamps: sub-second genTime, RSASSA-PSS, ESSCertIDv2 MD5, EC/RSA/DSA key policy ----

    @Test
    void subSecondGenTimeRenewalMonotonicity() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        Chain chain = rsaChainWithLeaf(rsa.generateKeyPair());

        byte[] q1 = Sdpp.timestampRequest(SIDECAR);
        byte[] r1 = issueTspResponse(chain, q1, new Date(GEN_TIME * 1000L + 500L), true,
                "SHA512withRSA", NISTObjectIdentifiers.id_sha512);
        byte[] s1 = Sdpp.timestampAttach(SIDECAR, q1, r1, chain.roots());

        // Same whole second GEN_TIME, but 300ms earlier (.200Z < .500Z) -> must be ignored with exact warning.
        byte[] qEarlier = Sdpp.timestampRequest(s1, RENEW);
        byte[] rEarlier = issueTspResponse(chain, qEarlier, new Date(GEN_TIME * 1000L + 200L), true,
                "SHA512withRSA", NISTObjectIdentifiers.id_sha512);
        byte[] sEarlier = Sdpp.timestampAttach(s1, qEarlier, rEarlier, chain.roots(), RENEW);
        Report repEarlier = Sdpp.verify(CONTENT, secure().options(VerifyOptions.builder()
                .sidecar(sEarlier).tsaRoots(chain.roots())));
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC), statuses(repEarlier));
        TimeEvidence evEarlier = repEarlier.records().get(0).timeEvidence();
        assertEquals("trusted", evEarlier.status());
        assertEquals(GEN_TIME, evEarlier.trustedTime());
        assertNull(evEarlier.renewedTime());
        assertEquals(List.of("Timestamp 2 renews timestamp 1 but has an earlier time; ignored"),
                evEarlier.warnings());

        // Same whole second GEN_TIME, 300ms later (.800Z > .500Z) -> must be accepted cleanly.
        byte[] qLater = Sdpp.timestampRequest(s1, RENEW);
        byte[] rLater = issueTspResponse(chain, qLater, new Date(GEN_TIME * 1000L + 800L), true,
                "SHA512withRSA", NISTObjectIdentifiers.id_sha512);
        byte[] sLater = Sdpp.timestampAttach(s1, qLater, rLater, chain.roots(), RENEW);
        Report repLater = Sdpp.verify(CONTENT, secure().options(VerifyOptions.builder()
                .sidecar(sLater).tsaRoots(chain.roots())));
        TimeEvidence evLater = repLater.records().get(0).timeEvidence();
        assertEquals("trusted", evLater.status());
        assertEquals(GEN_TIME, evLater.trustedTime());
        assertEquals(GEN_TIME, evLater.renewedTime());
        assertTrue(evLater.warnings().isEmpty(), evLater.warnings().toString());
    }

    @Test
    void rsaPssParameterEnforcement() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        Chain chain = rsaChainWithLeaf(rsa.generateKeyPair());
        byte[] sig = Sdpp.parseRecord(RECORD).signature();
        byte[] q = Sdpp.timestampRequest(SIDECAR);

        // Valid SHA-256 RSASSA-PSS token succeeds.
        byte[] goodToken = tokenOf(issueTspResponse(chain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withRSAandMGF1", NISTObjectIdentifiers.id_sha256));
        assertEquals(GEN_TIME, Sdpp.verifyTimestamp(goodToken, sig, chain.roots()).time());

        // SHA-1 RSASSA-PSS token (default/SHA-1 params) rejected.
        byte[] sha1PssToken = tokenOf(issueTspResponse(chain, q, new Date(GEN_TIME * 1000L), false,
                "SHA1withRSAandMGF1", NISTObjectIdentifiers.id_sha256));
        assertThrows(SdppEvidenceException.class, () -> Sdpp.verifyTimestamp(sha1PssToken, sig, chain.roots()));

        ASN1ObjectIdentifier pssOid = PKCSObjectIdentifiers.id_RSASSA_PSS;
        AlgorithmIdentifier sha256Alg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
        AlgorithmIdentifier sha384Alg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384, DERNull.INSTANCE);
        AlgorithmIdentifier mgf1Sha256 = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, sha256Alg);
        AlgorithmIdentifier mgf1Sha384 = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, sha384Alg);

        // Missing parameters (defaults to SHA-1) rejected.
        byte[] missingParams = replaceSignerEncAlg(goodToken, new AlgorithmIdentifier(pssOid));
        assertTrue(assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(missingParams, sig, chain.roots())).getMessage().contains("RSASSA-PSS"));

        // Empty SEQUENCE {} (all RFC 4055 defaults -> SHA-1) rejected.
        byte[] emptySeq = replaceSignerEncAlg(goodToken, new AlgorithmIdentifier(pssOid, new DERSequence()));
        assertTrue(assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(emptySeq, sig, chain.roots())).getMessage().contains("RSASSA-PSS"));

        // Mismatched MGF1 hash (SHA-256 hash + MGF1-SHA384) rejected.
        ASN1EncodableVector badMgfVec = new ASN1EncodableVector();
        badMgfVec.add(new DERTaggedObject(true, 0, sha256Alg));
        badMgfVec.add(new DERTaggedObject(true, 1, mgf1Sha384));
        badMgfVec.add(new DERTaggedObject(true, 2, new ASN1Integer(32)));
        byte[] badMgf = replaceSignerEncAlg(goodToken, new AlgorithmIdentifier(pssOid, new DERSequence(badMgfVec)));
        assertTrue(assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(badMgf, sig, chain.roots())).getMessage().contains("MGF1"));

        // Zero saltLength rejected.
        ASN1EncodableVector zeroSaltVec = new ASN1EncodableVector();
        zeroSaltVec.add(new DERTaggedObject(true, 0, sha256Alg));
        zeroSaltVec.add(new DERTaggedObject(true, 1, mgf1Sha256));
        zeroSaltVec.add(new DERTaggedObject(true, 2, new ASN1Integer(0)));
        byte[] zeroSalt = replaceSignerEncAlg(goodToken, new AlgorithmIdentifier(pssOid, new DERSequence(zeroSaltVec)));
        assertTrue(assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(zeroSalt, sig, chain.roots())).getMessage().contains("saltLength"));

        // Non-1 trailerField rejected.
        ASN1EncodableVector badTrailerVec = new ASN1EncodableVector();
        badTrailerVec.add(new DERTaggedObject(true, 0, sha256Alg));
        badTrailerVec.add(new DERTaggedObject(true, 1, mgf1Sha256));
        badTrailerVec.add(new DERTaggedObject(true, 2, new ASN1Integer(32)));
        badTrailerVec.add(new DERTaggedObject(true, 3, new ASN1Integer(2)));
        byte[] badTrailer = replaceSignerEncAlg(goodToken, new AlgorithmIdentifier(pssOid, new DERSequence(badTrailerVec)));
        assertTrue(assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(badTrailer, sig, chain.roots())).getMessage().contains("trailerField"));
    }

    @Test
    void essCertIdV2Md5Rejected() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        Chain chain = rsaChainWithLeaf(rsa.generateKeyPair());
        byte[] sig = Sdpp.parseRecord(RECORD).signature();
        byte[] q = Sdpp.timestampRequest(SIDECAR);

        byte[] md5EssToken = tokenOf(issueTspResponse(chain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withRSA", PKCSObjectIdentifiers.md5));
        SdppEvidenceException e = assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(md5EssToken, sig, chain.roots()));
        assertTrue(e.getMessage().contains("ESSCertIDv2"), e.getMessage());
    }

    @Test
    void tsaKeyPolicyAcceptsNistEcAndRejectsWeakEcRsaDsa() throws Exception {
        byte[] sig = Sdpp.parseRecord(RECORD).signature();
        byte[] q = Sdpp.timestampRequest(SIDECAR);

        // NIST P-256 accepted.
        KeyPairGenerator ecGood = KeyPairGenerator.getInstance("EC", BC);
        ecGood.initialize(new ECGenParameterSpec("secp256r1"));
        Chain p256Chain = rsaChainWithLeaf(ecGood.generateKeyPair());
        byte[] p256Token = tokenOf(issueTspResponse(p256Chain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withECDSA", NISTObjectIdentifiers.id_sha256));
        assertEquals(GEN_TIME, Sdpp.verifyTimestamp(p256Token, sig, p256Chain.roots()).time());

        // Non-NIST / weak EC curve (secp256k1) rejected.
        KeyPairGenerator ecWeak = KeyPairGenerator.getInstance("EC", BC);
        ecWeak.initialize(new ECGenParameterSpec("secp256k1"));
        Chain secp256k1Chain = rsaChainWithLeaf(ecWeak.generateKeyPair());
        byte[] secp256k1Token = tokenOf(issueTspResponse(secp256k1Chain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withECDSA", NISTObjectIdentifiers.id_sha256));
        assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(secp256k1Token, sig, secp256k1Chain.roots()));

        // RSA 1024-bit rejected.
        KeyPairGenerator rsa1024 = KeyPairGenerator.getInstance("RSA");
        rsa1024.initialize(1024);
        Chain weakRsaChain = rsaChainWithLeaf(rsa1024.generateKeyPair());
        byte[] weakRsaToken = tokenOf(issueTspResponse(weakRsaChain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withRSA", NISTObjectIdentifiers.id_sha256));
        SdppEvidenceException rsaErr = assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(weakRsaToken, sig, weakRsaChain.roots()));
        assertTrue(rsaErr.getMessage().contains("2048"), rsaErr.getMessage());

        // DSA 2048-bit rejected.
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA", BC);
        dsa.initialize(2048);
        Chain dsaChain = rsaChainWithLeaf(dsa.generateKeyPair());
        byte[] dsaToken = tokenOf(issueTspResponse(dsaChain, q, new Date(GEN_TIME * 1000L), false,
                "SHA256withDSA", NISTObjectIdentifiers.id_sha256));
        assertThrows(SdppEvidenceException.class,
                () -> Sdpp.verifyTimestamp(dsaToken, sig, dsaChain.roots()));
    }

    // ---- 2. IDNA2008 CONTEXTJ (ZWNJ / ZWJ) ----

    @Test
    void idnaContextJAllowsValidViramaAndArabicJoiningAndRejectsInvalid() throws Exception {
        // xn--11b2ezcw70k = U+0915 U+094D (Virama, CCC=9) U+200D (ZWJ) U+0937 (Devanagari).
        assertEquals("xn--11b2ezcw70k.example", Idna.roundTrip("xn--11b2ezcw70k.example"));
        assertEquals("xn--11b2ezcw70k.example", Idna.roundTrip("\u0915\u094d\u200d\u0937.example"));
        assertEquals("k1._sdpp.xn--11b2ezcw70k.example", Core.owner("xn--11b2ezcw70k.example", "k1"));

        // Valid Devanagari Virama + ZWNJ (RFC 5892 A.1 Rule 1).
        assertEquals("xn--11b2ezcs70k.example", Idna.roundTrip("\u0915\u094d\u200c\u0937.example"));
        assertEquals("xn--11b2ezcs70k.example", Idna.roundTrip("xn--11b2ezcs70k.example"));

        // Valid Arabic Joining_Type rule (RFC 5892 A.1 Rule 2): BEH (D) + ZWNJ + HEH (D), and with Transparent marks.
        assertNotNull(Idna.roundTrip("\u0628\u200c\u0647.example"));
        assertNotNull(Idna.roundTrip("\u0628\u064e\u200c\u0650\u0647.example"));

        // Invalid ZWNJ (bare, leading, or preceded by Right-joining ALEF U+0627 instead of L/D).
        assertThrows(Idna.IdnaException.class, () -> Idna.roundTrip("a\u200cb.example"));
        assertThrows(Idna.IdnaException.class, () -> Idna.roundTrip("\u200ca.example"));
        assertThrows(Idna.IdnaException.class, () -> Idna.roundTrip("\u0627\u200c\u0628.example"));

        // Invalid ZWJ (bare, or in Arabic joining context without preceding Virama).
        assertThrows(Idna.IdnaException.class, () -> Idna.roundTrip("a\u200db.example"));
        assertThrows(Idna.IdnaException.class, () -> Idna.roundTrip("\u0628\u200d\u0647.example"));
    }

    // ---- 3. DoH SSRF IPv6, alternateHost, HTTPS bare CR ----

    @Test
    void dohBlocksNonGlobalIpv6AndSpecialRanges() throws Exception {
        for (String blocked : List.of(
                "4000::1", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "ff02::1",
                "::1", "::", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "100::1", "64:ff9b::1", "64:ff9b:1::8.8.8.8",
                "2001:db8::1", "3fff::1", "3fff:fff::1",
                "2001::1", "2002::1", "2001:2::1", "2001:10::1",
                "127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.0.1", "192.0.2.1")) {
            assertFalse(Doh.isGlobal(InetAddress.getByName(blocked)), "must block " + blocked);
        }
        // Raw IPv4-mapped IPv6 Inet6Address (even for a public IPv4) is outside 2000::/3 and blocked.
        Inet6Address v4MappedV6 = Inet6Address.getByAddress("v4mapped",
                new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff, 8, 8, 8, 8}, -1);
        assertFalse(Doh.isGlobal(v4MappedV6), "must block raw Inet6Address ::ffff:8.8.8.8");
        for (String allowed : List.of(
                "2001:4860:4860::8888", "2606:4700:4700::1111",
                "2001:1::1", "2001:20::1", "8.8.8.8", "1.1.1.1", "192.0.0.9")) {
            assertTrue(Doh.isGlobal(InetAddress.getByName(allowed)), "must allow " + allowed);
        }
    }

    @Test
    void dohAlternateHostAndHttpsBareCr() {
        assertNull(Doh.alternateHost("www.com"));
        String ph = Sdpp.keyFingerprint(KEY.publicKey());
        String path = "/.well-known/sdpp/" + Sdpp.keyFileStem(ph) + ".txt";
        assertFalse(Doh.redirectAllowed("www.com", "k1", ph, 301, "https://com" + path));
        assertEquals("www.example.com", Doh.alternateHost("example.com"));
        assertTrue(Doh.redirectAllowed("example.com", "k1", ph, 301, "https://www.example.com" + path));
        assertFalse(Doh.redirectAllowed("example.com", "k1", ph, 301, "https://www.example.com" + path + "\\x"));
        assertFalse(Doh.redirectAllowed("example.com", "k1", ph, 301, "https://www.example.com" + path + "\r"));

        String txt = Sdpp.httpsKeyFile(KEY.publicKey(), "example.com", "k1").stripTrailing();
        for (String eol : List.of("", "\n", "\r\n"))
            assertEquals(ph, PublishedKey.parse(ascii(txt + eol), PublishedKey.Source.CONFIRMATION).ph());
        assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(txt + "\r")));
        assertThrows(SdppFormatException.class, () -> Sdpp.inspectKeyFile(ascii(txt + "\r\n")));
        assertThrows(SdppFormatException.class, () -> PublishedKey.parse(ascii(txt + "\r\n"), PublishedKey.Source.ARCHIVE));
    }

    // ---- 4. PDF duplicate dict key, /ObjStm inspection, duplicate %SDPP-BEGIN ----

    private static byte[] buildMinimalPdf(String catalogDict) {
        StringBuilder sb = new StringBuilder();
        sb.append("%PDF-1.4\n");
        int off1 = sb.length();
        sb.append("1 0 obj\n").append(catalogDict).append("\nendobj\n");
        int off2 = sb.length();
        sb.append("2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
        int xref = sb.length();
        sb.append("xref\n0 3\n");
        sb.append("0000000000 65535 f \n");
        sb.append(String.format("%010d 00000 n \n", off1));
        sb.append(String.format("%010d 00000 n \n", off2));
        sb.append("trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n").append(xref).append("\n%%EOF\n");
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] deflate(byte[] raw) {
        Deflater d = new Deflater();
        d.setInput(raw);
        d.finish();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        while (!d.finished()) {
            int n = d.deflate(buf);
            if (n > 0) {
                out.write(buf, 0, n);
            }
        }
        d.end();
        return out.toByteArray();
    }

    /** Builds a PDF 1.5 with an xref stream and an /ObjStm containing object 2 = {@code compressedObjBody}. */
    private static byte[] buildPdfWithObjStm(String compressedObjBody, String extraObjStmEntries) {
        String header = "2 0 ";
        byte[] objStmPlain = (header + compressedObjBody).getBytes(StandardCharsets.ISO_8859_1);
        byte[] objStmCompressed = deflate(objStmPlain);

        ByteArrayOutputStream pdf = new ByteArrayOutputStream();
        pdf.writeBytes("%PDF-1.5\n".getBytes(StandardCharsets.ISO_8859_1));
        int off1 = pdf.size();
        pdf.writeBytes("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".getBytes(StandardCharsets.ISO_8859_1));
        int off3 = pdf.size();
        String stmDict = "<< /Type /ObjStm /N 1 /First " + header.length() + " /Filter /FlateDecode /Length "
                + objStmCompressed.length + extraObjStmEntries + " >>\nstream\n";
        pdf.writeBytes(("3 0 obj\n" + stmDict).getBytes(StandardCharsets.ISO_8859_1));
        pdf.writeBytes(objStmCompressed);
        pdf.writeBytes("\nendstream\nendobj\n".getBytes(StandardCharsets.ISO_8859_1));

        int off4 = pdf.size();
        // XRef stream entries for objs 0..4 with /W [1 2 1]:
        // 0: free, 1: in-use at off1, 2: compressed in objStm 3 at index 0, 3: in-use at off3, 4: in-use at off4
        byte[] xrefData = new byte[] {
                0, 0, 0, (byte) 255,
                1, (byte) (off1 >> 8), (byte) off1, 0,
                2, 0, 3, 0,
                1, (byte) (off3 >> 8), (byte) off3, 0,
                1, (byte) (off4 >> 8), (byte) off4, 0,
        };
        String xrefHeader = "4 0 obj\n<< /Type /XRef /Size 5 /Root 1 0 R /W [1 2 1] /Length "
                + xrefData.length + " >>\nstream\n";
        pdf.writeBytes(xrefHeader.getBytes(StandardCharsets.ISO_8859_1));
        pdf.writeBytes(xrefData);
        pdf.writeBytes("\nendstream\nendobj\n".getBytes(StandardCharsets.ISO_8859_1));
        pdf.writeBytes(("startxref\n" + off4 + "\n%%EOF\n").getBytes(StandardCharsets.ISO_8859_1));
        return pdf.toByteArray();
    }

    @Test
    void pdfRejectsDuplicateDictKeysAndHiddenObjStmFeatures() {
        byte[] cleanPdf = buildMinimalPdf("<< /Type /Catalog /Pages 2 0 R >>");
        byte[] signedClean = Sdpp.signEmbedded(cleanPdf, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC),
                statuses(Fixtures.verifySecure(signedClean, VerifyOptions.builder())));

        byte[] dupKeyPdf = buildMinimalPdf("<< /Type /Catalog /Type /Catalog /Pages 2 0 R >>");
        assertTrue(assertThrows(SdppContainerException.class,
                () -> Sdpp.signEmbedded(dupKeyPdf, DOMAIN, SELECTOR, KEY, AT_T))
                .getMessage().contains("Duplicate"));

        // Clean /ObjStm passes and round-trips through signing and verification.
        byte[] cleanObjStm = buildPdfWithObjStm("<< /Type /Pages /Count 0 /Kids [] >>", "");
        byte[] signedObjStm = Sdpp.signEmbedded(cleanObjStm, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC),
                statuses(Fixtures.verifySecure(signedObjStm, VerifyOptions.builder())));

        // /ObjStm hiding /Encrypt -> rejected.
        byte[] hiddenEncrypt = buildPdfWithObjStm("<< /Type /Pages /Count 0 /Kids [] /Encrypt 9 0 R >>", "");
        assertThrows(SdppContainerException.class,
                () -> Sdpp.signEmbedded(hiddenEncrypt, DOMAIN, SELECTOR, KEY, AT_T));

        // /ObjStm hiding /ByteRange -> rejected.
        byte[] hiddenByteRange = buildPdfWithObjStm("<< /Type /Pages /ByteRange [0 1 2 3] >>", "");
        assertThrows(SdppContainerException.class,
                () -> Sdpp.signEmbedded(hiddenByteRange, DOMAIN, SELECTOR, KEY, AT_T));

        // /ObjStm hiding duplicate dict key -> rejected.
        byte[] dupInsideObjStm = buildPdfWithObjStm("<< /Type /Pages /Type /Pages /Count 0 /Kids [] >>", "");
        assertThrows(SdppContainerException.class,
                () -> Sdpp.signEmbedded(dupInsideObjStm, DOMAIN, SELECTOR, KEY, AT_T));

        // /ObjStm with /Extends -> rejected.
        byte[] extendsObjStm = buildPdfWithObjStm("<< /Type /Pages /Count 0 /Kids [] >>", " /Extends 9 0 R");
        assertThrows(SdppContainerException.class,
                () -> Sdpp.signEmbedded(extendsObjStm, DOMAIN, SELECTOR, KEY, AT_T));
    }

    @Test
    void pdfDuplicateSdppBeginIsInvalidAndPropagatesInSignFile() {
        byte[] signedPdf = Sdpp.signEmbedded(Fixtures.unsigned("pdf"), DOMAIN, SELECTOR, KEY, AT_T);
        String text = new String(signedPdf, StandardCharsets.ISO_8859_1);
        int beginIdx = text.indexOf("%SDPP-BEGIN\n");
        assertTrue(beginIdx > 0);
        // Inject a duplicate %SDPP-BEGIN\n earlier in the PDF before the real trailing SDPP block.
        String mutated = text.substring(0, 9) + "%SDPP-BEGIN\n" + text.substring(9);
        byte[] dupPdf = mutated.getBytes(StandardCharsets.ISO_8859_1);

        assertThrows(SdppEmbedException.class, () -> Embed.extract(dupPdf, "dup.pdf"));
        Report report = Fixtures.verifySecure(dupPdf, VerifyOptions.builder().filename("dup.pdf"));
        assertEquals(List.of(Sdpp.INVALID), statuses(report));

        // signFile MUST propagate SdppEmbedException rather than silently falling back to detached.
        assertThrows(SdppEmbedException.class,
                () -> Sdpp.signFile(dupPdf, DOMAIN, SELECTOR, KEY, AT_T));

        // signFile STILL falls back to detached for unsupported containers and unsupported PDF profiles.
        byte[] dupKeyPdf = buildMinimalPdf("<< /Type /Catalog /Type /Catalog /Pages 2 0 R >>");
        SignResult fallback = Sdpp.signFile(dupKeyPdf, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals("detached", fallback.mode());
        assertNotNull(fallback.sidecar());
    }

    // ---- 5. signFolder symlink safety & cryptographic hasMine ----

    @Test
    void signFolderDoesNotSkipForgedSameSelectorRecord() throws IOException {
        Path dir = Fixtures.work("sign-folder-forged");
        Path file = dir.resolve("doc.txt");
        Path sidecar = dir.resolve("doc.txt.sdpp");
        Files.write(file, CONTENT);

        // Forge a sidecar with the exact same domain & selector and digest, but a corrupted signature.
        byte[] validSidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, KEY, AT_T);
        String validLine = ascii(validSidecar).trim();
        int sigIdx = validLine.indexOf("; b=");
        assertTrue(sigIdx > 0);
        String sigVal = validLine.substring(sigIdx + 4);
        char flipped = sigVal.charAt(0) == 'A' ? 'B' : 'A';
        String forgedLine = validLine.substring(0, sigIdx + 4) + flipped + sigVal.substring(1);
        Files.write(sidecar, ascii(forgedLine + "\n"));

        List<Path> written = Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals(List.of(sidecar), written, "must re-sign file whose sidecar has a forged signature");
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC),
                statuses(Fixtures.verifySecure(CONTENT, VerifyOptions.builder().sidecar(Files.readAllBytes(sidecar)))));

        // Also test a valid signature under the same domain & selector, but made by a DIFFERENT keypair.
        SigningKey otherKey = Sdpp.generateKey();
        byte[] otherKeySidecar = Sdpp.signDetached(CONTENT, DOMAIN, SELECTOR, otherKey, AT_T);
        Files.write(sidecar, otherKeySidecar);
        List<Path> written2 = Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals(List.of(sidecar), written2, "must not skip record signed by a different keypair");
        // Both records are valid for their enclosed keys, so KEY's signature is co-signed alongside otherKey's.
        List<String> lines = Sdpp.parseSidecar(Files.readAllBytes(sidecar));
        assertEquals(2, lines.size());
        assertTrue(lines.stream().map(Sdpp::parseRecord)
                .anyMatch(r -> Arrays.equals(r.publicKey(), KEY.publicKey())));

        // Now that KEY's genuine signature is present, a subsequent signFolder run skips it.
        assertEquals(List.of(), Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T));

        // Also verify forged embedded PNG signature is NOT skipped and gets replaced cleanly.
        Path png = dir.resolve("pic.png");
        byte[] signedPng = Sdpp.signEmbedded(Fixtures.unsigned("png"), DOMAIN, SELECTOR, KEY, AT_T);
        Embed.Found found = Embed.extract(signedPng, "pic.png");
        String embLine = ascii(found.payload()).trim();
        int embSig = embLine.indexOf("; b=");
        assertTrue(embSig > 0);
        char embFlip = embLine.charAt(embSig + 4) == 'A' ? 'B' : 'A';
        byte[] forgedPayload = ascii(embLine.substring(0, embSig + 4) + embFlip + embLine.substring(embSig + 5) + "\n");
        Files.write(png, Embed.rewrite(signedPng, "pic.png", found, forgedPayload));

        List<Path> pngWritten = Sdpp.signFolder(dir, DOMAIN, SELECTOR, KEY, AT_T);
        assertEquals(List.of(png), pngWritten, "must re-sign PNG with forged embedded signature");
        assertEquals(List.of(Sdpp.VERIFIED_DNSSEC),
                statuses(Fixtures.verifySecure(Files.readAllBytes(png), VerifyOptions.builder())));
    }

    @Test
    void signFolderSkipsSymlinksAndJunctions() throws Exception {
        Path root = Fixtures.work("sign-folder-symlinks");
        Path outside = root.resolve("outside");
        Path folder = root.resolve("target");
        Files.createDirectories(outside);
        Files.createDirectories(folder);
        Files.write(outside.resolve("secret.txt"), CONTENT);
        Files.write(folder.resolve("real.txt"), CONTENT);

        boolean windows = System.getProperty("os.name", "").toLowerCase().contains("win");
        Path dirLink = folder.resolve("linked-dir");
        try {
            if (windows) {
                Process p = new ProcessBuilder("cmd", "/c", "mklink", "/J", dirLink.toString(), outside.toString())
                        .redirectErrorStream(true).start();
                assertEquals(0, p.waitFor(), "mklink /J failed: " + new String(p.getInputStream().readAllBytes()));
            } else {
                Files.createSymbolicLink(dirLink, outside);
            }

            // Optionally test file symlink and symlinked sidecar when the OS allows creating symlinks.
            boolean fileSymlinkCreated = false;
            Path fileLink = folder.resolve("linked.txt");
            try {
                Files.createSymbolicLink(fileLink, outside.resolve("secret.txt"));
                fileSymlinkCreated = true;
            } catch (FileSystemException | UnsupportedOperationException ignored) {
                // Unprivileged Windows without SeCreateSymbolicLinkPrivilege.
            }

            List<Path> written = Sdpp.signFolder(folder, DOMAIN, SELECTOR, KEY, AT_T);
            assertEquals(List.of(folder.resolve("real.txt.sdpp")), written);
            assertFalse(Files.exists(outside.resolve("secret.txt.sdpp")), "must never traverse linked directory");
            if (fileSymlinkCreated) {
                assertFalse(Files.exists(folder.resolve("linked.txt.sdpp")), "must never sign symlinked file");
                Path victim = outside.resolve("victim.txt");
                Files.write(victim, ascii("do-not-overwrite"));
                Path symSidecar = folder.resolve("real.txt.sdpp");
                Files.deleteIfExists(symSidecar);
                Files.createSymbolicLink(symSidecar, victim);
                assertThrows(IllegalArgumentException.class,
                        () -> Sdpp.signFolder(folder, DOMAIN, SELECTOR, KEY, AT_T));
                assertEquals("do-not-overwrite", Files.readString(victim));
            }
        } finally {
            Files.deleteIfExists(dirLink);
        }
    }
}
