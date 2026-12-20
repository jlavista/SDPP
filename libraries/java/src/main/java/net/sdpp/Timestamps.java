package net.sdpp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Null;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.ess.ESSCertID;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificate;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.tsp.Accuracy;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.asn1.tsp.TimeStampReq;
import org.bouncycastle.asn1.tsp.TimeStampResp;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** RFC 3161 operations. Only caller-supplied TSA roots confer trust; imprints are SHA-512. */
final class Timestamps {
    static final String OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
    static final String OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
    static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    static final String OID_SHA384 = "2.16.840.1.101.3.4.2.2";
    static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";
    static final String OID_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12";
    static final String OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47";
    static final String OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8";
    private static final String OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
    private static final String OID_MGF1 = "1.2.840.113549.1.1.8";
    private static final String OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
    private static final String OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
    /** The reason given for tokens signed with ML-DSA/SLH-DSA, which this library does not verify yet. */
    static final String UNSUPPORTED_TOKEN_ALGORITHM = "unsupported token algorithm";
    private static final Set<String> PQ_SIGNATURES = buildPqSignatureOids();
    private static final Pattern CERT = Pattern.compile(
            "-----BEGIN CERTIFICATE-----\\r?\\n([A-Za-z0-9+/=\\s]*?)-----END CERTIFICATE-----");
    private static final Pattern GEN_TIME = Pattern.compile(
            "^(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(?:\\.(\\d+))?(Z|[+-]\\d{4})$");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    static final String PUBLIC_PEM = loadResource();
    private static final String SHA1 = "1.3.14.3.2.26";
    private static final Map<String, String> ALLOWED_SHA2 = Map.of(
            OID_SHA256, "SHA-256",
            OID_SHA384, "SHA-384",
            OID_SHA512, "SHA-512");
    private static final Set<String> ALLOWED_EC_CURVES = Set.of(
            "1.2.840.10045.3.1.7", // NIST P-256 (secp256r1)
            "1.3.132.0.34",        // NIST P-384 (secp384r1)
            "1.3.132.0.35");       // NIST P-521 (secp521r1)
    private static final Map<String, String> RSA_SIGNATURES = Map.of(
            "1.2.840.113549.1.1.11", OID_SHA256,
            "1.2.840.113549.1.1.12", OID_SHA384,
            "1.2.840.113549.1.1.13", OID_SHA512);
    private static final Map<String, String> ECDSA_SIGNATURES = Map.of(
            "1.2.840.10045.4.3.2", OID_SHA256,
            "1.2.840.10045.4.3.3", OID_SHA384,
            "1.2.840.10045.4.3.4", OID_SHA512);
    private static final Set<String> ALLOWED_CERT_SIGNATURES = Set.of(
            "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13",
            "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4");

    private static Set<String> buildPqSignatureOids() {
        Set<String> out = new HashSet<>();
        for (int n = 17; n <= 46; n++) {
            out.add("2.16.840.1.101.3.4.3." + n);
        }
        return Set.copyOf(out);
    }

    private Timestamps() {
    }

    private static String loadResource() {
        try (InputStream in = Timestamps.class.getResourceAsStream("public-tsa-roots.pem")) {
            if (in == null) {
                throw new IllegalStateException("public-tsa-roots.pem resource missing");
            }
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static List<X509Certificate> loadRoots(byte[] pem) {
        List<X509Certificate> roots = new ArrayList<>();
        Matcher m = CERT.matcher(new String(pem, StandardCharsets.ISO_8859_1));
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            while (m.find()) {
                byte[] der = Base64.getMimeDecoder().decode(m.group(1));
                roots.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
            }
        } catch (Exception e) {
            throw new IllegalArgumentException("Unable to load PEM certificates: " + e.getMessage(), e);
        }
        if (roots.isEmpty()) {
            throw new IllegalArgumentException("Supply at least one independently trusted TSA CA certificate in PEM format");
        }
        return List.copyOf(roots);
    }

    static List<X509Certificate> publicRoots() {
        return loadRoots(PUBLIC_PEM.getBytes(StandardCharsets.US_ASCII));
    }

    /** A DER TimeStampReq v1 over SHA-512 of {@code target} with a 128-bit nonce and certReq true. */
    static byte[] request(byte[] target) {
        if (target == null || target.length == 0) {
            throw new IllegalArgumentException("Nothing to timestamp");
        }
        BigInteger nonce = new BigInteger(128, RANDOM);
        ASN1EncodableVector imprint = new ASN1EncodableVector();
        imprint.add(new DERSequence(new ASN1ObjectIdentifier(OID_SHA512)));
        imprint.add(new DEROctetString(Core.sha512(target)));
        ASN1EncodableVector req = new ASN1EncodableVector();
        req.add(new ASN1Integer(1));
        req.add(new DERSequence(imprint));
        req.add(new ASN1Integer(nonce));
        req.add(ASN1Boolean.TRUE);
        try {
            return new DERSequence(req).getEncoded("DER");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The hashedMessage of a token's SHA-512 message imprint. */
    static byte[] imprint(byte[] token) {
        try {
            return info(ContentInfo.getInstance(strict(token))).info().getMessageImprint().getHashedMessage();
        } catch (SdppEvidenceException e) {
            throw e;
        } catch (Exception | StackOverflowError e) {
            throw new SdppEvidenceException("Unusable RFC 3161 evidence: " + e.getMessage(), e);
        }
    }

    private static final Pattern GEN_TIME_FORM = Pattern.compile("([0-9]{14})(?:\\.([0-9]*[1-9]))?Z");
    /** 9999-12-31T23:59:59.999999Z in Unix microseconds. */
    private static final BigInteger MAX_UPPER_MICROS = BigInteger.valueOf(253402300799999999L);
    private static final BigInteger MILLION = BigInteger.valueOf(1_000_000L);

    /**
     * {@code T_high} of a token: its genTime plus its accuracy, in Unix microseconds at full precision (fractions finer
     * than a microsecond round up), or null when the token omits accuracy. Used against a key record's {@code na}
     * retirement cutoff; the token must be validated separately.
     */
    static Long upperBoundMicros(byte[] token) {
        TSTInfo info;
        try {
            info = info(ContentInfo.getInstance(strict(token))).info();
        } catch (SdppEvidenceException e) {
            throw e;
        } catch (Exception | StackOverflowError e) {
            throw new SdppEvidenceException("Unusable RFC 3161 evidence: " + e.getMessage(), e);
        }
        TimeBounds bounds = timeBounds(info);
        return bounds == null ? null : bounds.upperMicros();
    }

    private record TimeBounds(long upperMicros, double accuracyMs) {}

    private static TimeBounds timeBounds(TSTInfo info) {
        try {
            Accuracy accuracy = info.getAccuracy();
            if (accuracy == null) {
                return null;
            }
            BigInteger seconds = accuracy.getSeconds() == null ? BigInteger.ZERO : accuracy.getSeconds().getValue();
            BigInteger millis = accuracy.getMillis() == null ? BigInteger.ZERO : accuracy.getMillis().getValue();
            BigInteger micros = accuracy.getMicros() == null ? BigInteger.ZERO : accuracy.getMicros().getValue();
            if (seconds.signum() < 0 || (accuracy.getMillis() != null && !subSecond(millis))
                    || (accuracy.getMicros() != null && !subSecond(micros))) {
                throw new SdppEvidenceException("Invalid TSTInfo accuracy");
            }
            Matcher m = GEN_TIME_FORM.matcher(info.getGenTime().getTimeString());
            if (!m.matches()) {
                throw new SdppEvidenceException("genTime is not in the RFC 3161 form YYYYMMDDhhmmss[.f]Z");
            }
            String d = m.group(1);
            int year = Integer.parseInt(d.substring(0, 4));
            if (year < 1) {
                throw new SdppEvidenceException("Unusable genTime or accuracy: year 0");
            }
            LocalDateTime exact = LocalDateTime.of(year, Integer.parseInt(d.substring(4, 6)),
                    Integer.parseInt(d.substring(6, 8)), Integer.parseInt(d.substring(8, 10)),
                    Integer.parseInt(d.substring(10, 12)), Integer.parseInt(d.substring(12, 14)));
            String fraction = m.group(2) == null ? "" : m.group(2);
            long fractionMicros = Long.parseLong((fraction + "000000").substring(0, 6));
            boolean finer = fraction.length() > 6 && !fraction.substring(6).matches("0*");
            BigInteger upper = BigInteger.valueOf(exact.toEpochSecond(ZoneOffset.UTC)).multiply(MILLION)
                    .add(BigInteger.valueOf(fractionMicros + (finer ? 1 : 0)))
                    .add(seconds.multiply(MILLION)).add(millis.multiply(BigInteger.valueOf(1000))).add(micros);
            if (upper.compareTo(MAX_UPPER_MICROS) > 0) {
                throw new SdppEvidenceException("Unusable genTime or accuracy: after the year 9999");
            }
            return new TimeBounds(upper.longValueExact(),
                    seconds.doubleValue() * 1000 + millis.doubleValue() + micros.doubleValue() / 1000);
        } catch (SdppEvidenceException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new SdppEvidenceException("Unusable genTime or accuracy: " + e.getMessage(), e);
        }
    }

    private static boolean subSecond(BigInteger value) {
        return value.compareTo(BigInteger.ONE) >= 0 && value.compareTo(BigInteger.valueOf(999)) <= 0;
    }

    private static ASN1Primitive strict(byte[] raw) throws IOException {
        try (ASN1InputStream in = new ASN1InputStream(raw)) {
            ASN1Primitive obj = in.readObject();
            if (obj == null || in.read() != -1) {
                throw new IOException("Empty or trailing DER data");
            }
            return obj;
        }
    }

    private static Instant parseGenTime(ASN1GeneralizedTime gt) {
        if (gt == null) {
            throw new SdppEvidenceException("Missing genTime");
        }
        String ts = gt.getTimeString();
        Matcher m = GEN_TIME.matcher(ts);
        if (!m.matches()) {
            throw new SdppEvidenceException("Unsupported GeneralizedTime: " + ts);
        }
        int year = Integer.parseInt(m.group(1));
        int month = Integer.parseInt(m.group(2));
        int day = Integer.parseInt(m.group(3));
        int hour = Integer.parseInt(m.group(4));
        int minute = Integer.parseInt(m.group(5));
        int second = Integer.parseInt(m.group(6));
        int nanos = 0;
        String frac = m.group(7);
        if (frac != null) {
            for (int i = 0; i < 9; i++) {
                nanos *= 10;
                if (i < frac.length()) {
                    nanos += frac.charAt(i) - '0';
                }
            }
        }
        String tz = m.group(8);
        ZoneOffset offset;
        if ("Z".equals(tz)) {
            offset = ZoneOffset.UTC;
        } else {
            int sign = tz.charAt(0) == '-' ? -1 : 1;
            int oh = Integer.parseInt(tz.substring(1, 3));
            int om = Integer.parseInt(tz.substring(3, 5));
            offset = ZoneOffset.ofHoursMinutes(sign * oh, sign * om);
        }
        try {
            return OffsetDateTime.of(year, month, day, hour, minute, second, nanos, offset).toInstant();
        } catch (DateTimeException e) {
            throw new SdppEvidenceException("Invalid GeneralizedTime: " + ts, e);
        }
    }

    private static void checkNullOrAbsentParams(ASN1Encodable params) {
        if (params != null && !(params instanceof ASN1Null)) {
            throw new SdppEvidenceException("Unexpected algorithm parameters");
        }
    }

    /** Strictly validates DER RSASSA-PSS-params (RFC 4055) and returns the accepted SHA-2 hash OID. */
    private static String checkRsaPssParams(ASN1Encodable params) {
        if (params == null || params instanceof ASN1Null) {
            throw new SdppEvidenceException("RSASSA-PSS parameters missing (defaults to SHA-1)");
        }
        ASN1Sequence seq;
        try {
            seq = ASN1Sequence.getInstance(params);
        } catch (IllegalArgumentException e) {
            throw new SdppEvidenceException("Malformed RSASSA-PSS parameters", e);
        }
        String hashOid = SHA1;
        String mgfOid = OID_MGF1;
        String mgfHashOid = SHA1;
        BigInteger saltLength = BigInteger.valueOf(20);
        BigInteger trailerField = BigInteger.ONE;
        int lastTag = -1;
        for (int i = 0; i < seq.size(); i++) {
            ASN1Encodable elem = seq.getObjectAt(i);
            if (!(elem instanceof ASN1TaggedObject tag)
                    || tag.getTagClass() != BERTags.CONTEXT_SPECIFIC
                    || !tag.isExplicit()) {
                throw new SdppEvidenceException("Malformed RSASSA-PSS parameters");
            }
            int tagNo = tag.getTagNo();
            if (tagNo <= lastTag || tagNo > 3) {
                throw new SdppEvidenceException("Malformed RSASSA-PSS parameters");
            }
            lastTag = tagNo;
            ASN1Primitive inner = tag.getExplicitBaseObject().toASN1Primitive();
            switch (tagNo) {
                case 0 -> {
                    AlgorithmIdentifier alg = AlgorithmIdentifier.getInstance(inner);
                    hashOid = alg.getAlgorithm().getId();
                    checkNullOrAbsentParams(alg.getParameters());
                }
                case 1 -> {
                    AlgorithmIdentifier mgf = AlgorithmIdentifier.getInstance(inner);
                    mgfOid = mgf.getAlgorithm().getId();
                    if (!OID_MGF1.equals(mgfOid) || mgf.getParameters() == null) {
                        throw new SdppEvidenceException("Unsupported RSASSA-PSS mask generation function");
                    }
                    AlgorithmIdentifier mgfHash = AlgorithmIdentifier.getInstance(mgf.getParameters());
                    mgfHashOid = mgfHash.getAlgorithm().getId();
                    checkNullOrAbsentParams(mgfHash.getParameters());
                }
                case 2 -> saltLength = ASN1Integer.getInstance(inner).getValue();
                case 3 -> trailerField = ASN1Integer.getInstance(inner).getValue();
                default -> throw new SdppEvidenceException("Malformed RSASSA-PSS parameters");
            }
        }
        if (!ALLOWED_SHA2.containsKey(hashOid)) {
            throw new SdppEvidenceException("Unsupported RSASSA-PSS hash algorithm");
        }
        if (!OID_MGF1.equals(mgfOid) || !hashOid.equals(mgfHashOid)) {
            throw new SdppEvidenceException("RSASSA-PSS MGF1 hash must match hashAlgorithm");
        }
        if (saltLength.signum() <= 0) {
            throw new SdppEvidenceException("RSASSA-PSS saltLength must be positive");
        }
        if (!BigInteger.ONE.equals(trailerField)) {
            throw new SdppEvidenceException("RSASSA-PSS trailerField must be 1");
        }
        return hashOid;
    }

    /** Enforces RSA >= 2048 bits or NIST P-256 / P-384 / P-521 ECDSA; rejects DSA and weak/unknown keys. */
    private static void checkStrongKey(X509Certificate cert, String context) {
        PublicKey key = cert.getPublicKey();
        if (key instanceof RSAPublicKey rsa) {
            if (rsa.getModulus().bitLength() < 2048) {
                throw new SdppEvidenceException(context + " uses an RSA key under 2048 bits");
            }
            return;
        }
        if (key instanceof ECPublicKey) {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(key.getEncoded());
            ASN1Encodable curveParam = spki.getAlgorithm().getParameters();
            if (!(curveParam instanceof ASN1ObjectIdentifier oid) || !ALLOWED_EC_CURVES.contains(oid.getId())) {
                throw new SdppEvidenceException(context + " uses an unsupported or weak EC curve");
            }
            return;
        }
        throw new SdppEvidenceException(context + " uses an unsupported public key algorithm");
    }

    private static void checkSignerAlgorithms(SignerInformation si, X509Certificate leaf) {
        String digestOid = si.getDigestAlgOID();
        if (SHA1.equals(digestOid)) {
            throw new SdppEvidenceException("SHA-1 signer digest is not acceptable");
        }
        if (!ALLOWED_SHA2.containsKey(digestOid)) {
            throw new SdppEvidenceException("Unsupported signer digest algorithm");
        }
        AlgorithmIdentifier encAlg = si.toASN1Structure().getDigestEncryptionAlgorithm();
        String encOid = encAlg.getAlgorithm().getId();
        PublicKey key = leaf.getPublicKey();
        if (key instanceof RSAPublicKey) {
            if (OID_RSASSA_PSS.equals(encOid)) {
                String pssHash = checkRsaPssParams(encAlg.getParameters());
                if (!pssHash.equals(digestOid)) {
                    throw new SdppEvidenceException("RSASSA-PSS hashAlgorithm does not match SignerInfo digestAlgorithm");
                }
                return;
            }
            if (OID_RSA_ENCRYPTION.equals(encOid)) {
                return;
            }
            String implied = RSA_SIGNATURES.get(encOid);
            if (implied != null && implied.equals(digestOid)) {
                return;
            }
            throw new SdppEvidenceException("Unsupported RSA signer signature algorithm");
        }
        if (key instanceof ECPublicKey) {
            if (OID_EC_PUBLIC_KEY.equals(encOid)) {
                return;
            }
            String implied = ECDSA_SIGNATURES.get(encOid);
            if (implied != null && implied.equals(digestOid)) {
                return;
            }
            throw new SdppEvidenceException("Unsupported ECDSA signer signature algorithm");
        }
        throw new SdppEvidenceException("Unsupported TSA signer key algorithm");
    }

    private static void checkCertSignature(X509Certificate cert) throws IOException {
        String sigOid = cert.getSigAlgOID();
        if (OID_RSASSA_PSS.equals(sigOid)) {
            byte[] params = cert.getSigAlgParams();
            checkRsaPssParams(params == null ? null : strict(params));
            return;
        }
        if (!ALLOWED_CERT_SIGNATURES.contains(sigOid)) {
            throw new SdppEvidenceException("TSA certificate path uses an unsupported or weak signature algorithm");
        }
    }

    private record Info(SignedData signedData, TSTInfo info) {
    }

    private static Info info(ContentInfo token) {
        if (token == null || !token.getContentType().getId().equals(OID_SIGNED_DATA)) {
            throw new SdppEvidenceException("Expected a CMS SignedData timestamp token");
        }
        SignedData sd = SignedData.getInstance(token.getContent());
        ContentInfo enc = sd.getEncapContentInfo();
        ASN1Encodable content = enc.getContent();
        if (!enc.getContentType().getId().equals(OID_TST_INFO) || content == null
                || ASN1OctetString.getInstance(content).getOctets().length == 0) {
            throw new SdppEvidenceException("Token does not contain TSTInfo");
        }
        TSTInfo info;
        try {
            info = TSTInfo.getInstance(strict(ASN1OctetString.getInstance(content).getOctets()));
        } catch (IOException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
        if (!info.getVersion().getValue().equals(BigInteger.ONE)
                || !info.getMessageImprint().getHashAlgorithm().getAlgorithm().getId().equals(OID_SHA512)) {
            throw new SdppEvidenceException("Expected version 1 TSTInfo with a SHA-512 imprint");
        }
        Extensions exts = info.getExtensions();
        if (exts != null) {
            for (ASN1ObjectIdentifier oid : exts.getExtensionOIDs()) {
                if (exts.getExtension(oid).isCritical()) {
                    throw new SdppEvidenceException("Unsupported critical TSTInfo extension");
                }
            }
        }
        return new Info(sd, info);
    }

    private static byte[] digest(String alg, byte[] data) {
        try {
            return MessageDigest.getInstance(alg).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("Unsupported hash algorithm " + alg, e);
        }
    }

    private static boolean nameEquals(X500Name a, X500Name b) {
        return a.equals(b);
    }

    private static boolean checkEssCertId(X509Certificate cert, byte[] hash, String hashAlg, IssuerSerial issuerSerial)
            throws Exception {
        if (!java.util.Arrays.equals(digest(hashAlg, cert.getEncoded()), hash)) {
            return false;
        }
        if (issuerSerial == null) {
            return true;
        }
        if (!issuerSerial.getSerial().getValue().equals(cert.getSerialNumber())) {
            return false;
        }
        X500Name issuer = X500Name.getInstance(cert.getIssuerX500Principal().getEncoded());
        for (GeneralName gn : issuerSerial.getIssuer().getNames()) {
            if (gn.getTagNo() == GeneralName.directoryName && nameEquals(X500Name.getInstance(gn.getName()), issuer)) {
                return true;
            }
        }
        return false;
    }

    private record CertRef(byte[] hash, String alg, IssuerSerial issuerSerial) {
    }

    private static List<CertRef> essRefs(Attribute attr) {
        List<CertRef> refs = new ArrayList<>();
        ASN1Encodable value = attr.getAttrValues().getObjectAt(0);
        if (attr.getAttrType().getId().equals(OID_SIGNING_CERT)) {
            for (ESSCertID id : SigningCertificate.getInstance(value).getCerts()) {
                refs.add(new CertRef(id.getCertHash(), "SHA-1", id.getIssuerSerial()));
            }
        } else {
            for (ESSCertIDv2 id : SigningCertificateV2.getInstance(value).getCerts()) {
                AlgorithmIdentifier ha = id.getHashAlgorithm();
                String oid = ha == null ? OID_SHA256 : ha.getAlgorithm().getId();
                String alg = ALLOWED_SHA2.get(oid);
                if (alg == null) {
                    throw new SdppEvidenceException("Unsupported ESSCertIDv2 hash algorithm " + oid);
                }
                refs.add(new CertRef(id.getCertHash(), alg, id.getIssuerSerial()));
            }
        }
        return refs;
    }

    static Core.Validator validator(List<X509Certificate> roots) {
        return validator(roots, false);
    }

    static Core.Validator validator(List<X509Certificate> roots, boolean builtIn) {
        if (roots == null || roots.isEmpty()) {
            throw new IllegalArgumentException("No TSA trust anchor supplied");
        }
        List<X509Certificate> trusted = List.copyOf(roots);
        return (raw, target) -> {
            try {
                return validate(trusted, raw, target, builtIn);
            } catch (SdppEvidenceException e) {
                throw e;
            } catch (Exception | StackOverflowError e) {
                throw new SdppEvidenceException("Unusable RFC 3161 evidence: " + e.getMessage(), e);
            }
        };
    }

    private static Core.ValidatedTimestamp validate(List<X509Certificate> roots, byte[] raw, byte[] target, boolean builtIn)
            throws Exception {
        if (raw == null || raw.length == 0 || raw.length > Core.MAX_LINE || target == null || target.length == 0) {
            throw new SdppEvidenceException("Unexpected token or target size");
        }
        ContentInfo ci = ContentInfo.getInstance(strict(raw));
        Info parsed = info(ci);
        TSTInfo info = parsed.info();
        if (!java.util.Arrays.equals(info.getMessageImprint().getHashedMessage(), Core.sha512(target))) {
            throw new SdppEvidenceException("Timestamp imprint does not match the SDPP signature");
        }
        CMSSignedData cms = new CMSSignedData(ci);
        Collection<SignerInformation> signers = cms.getSignerInfos().getSigners();
        if (signers.size() != 1) {
            throw new IllegalArgumentException("signer_infos should contain exactly one entry");
        }
        SignerInformation si = signers.iterator().next();
        if (PQ_SIGNATURES.contains(si.getEncryptionAlgOID())) {
            throw new SdppEvidenceException(UNSUPPORTED_TOKEN_ALGORITHM);
        }
        if (SHA1.equals(si.getDigestAlgOID())) {
            throw new SdppEvidenceException("SHA-1 signer digest is not acceptable");
        }
        AttributeTable signedAttrs = si.getSignedAttributes();
        List<Attribute> ess = new ArrayList<>();
        Set<String> essTypes = new HashSet<>();
        if (signedAttrs != null) {
            for (Attribute attr : signedAttrs.toASN1Structure().getAttributes()) {
                String type = attr.getAttrType().getId();
                if (type.equals(OID_SIGNING_CERT) || type.equals(OID_SIGNING_CERT_V2)) {
                    ess.add(attr);
                    essTypes.add(type);
                }
            }
        }
        if (ess.isEmpty() || essTypes.size() != ess.size()) {
            throw new SdppEvidenceException("Missing or repeated signing-certificate attribute");
        }
        Instant moment = parseGenTime(info.getGenTime());

        JcaX509CertificateConverter conv = new JcaX509CertificateConverter();
        List<X509Certificate> certs = new ArrayList<>();
        for (Object holder : cms.getCertificates().getMatches(null)) {
            certs.add(conv.getCertificate((X509CertificateHolder) holder));
        }
        X509Certificate leaf = null;
        List<X509Certificate> candidates = new ArrayList<>(certs);
        candidates.addAll(roots);
        for (X509Certificate c : candidates) {
            if (si.getSID().match(new X509CertificateHolder(c.getEncoded()))) {
                leaf = c;
                break;
            }
        }
        String failure = "TSA signature or certification path did not validate";
        if (leaf == null) {
            throw new SdppEvidenceException(failure);
        }
        checkStrongKey(leaf, "TSA signer certificate");
        checkSignerAlgorithms(si, leaf);
        boolean ok;
        try {
            ok = si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(leaf));
        } catch (Exception e) {
            ok = false;
        }
        if (!ok) {
            throw new SdppEvidenceException(failure);
        }
        List<X509Certificate> path = certPath(leaf, certs, roots, Date.from(moment));
        if (path == null) {
            throw new SdppEvidenceException(failure);
        }

        Set<String> critical = leaf.getCriticalExtensionOIDs();
        List<String> eku = leaf.getExtendedKeyUsage();
        if (critical == null || !critical.contains(Extension.extendedKeyUsage.getId()) || eku == null
                || eku.size() != 1 || !eku.get(0).equals(OID_TIME_STAMPING)) {
            throw new SdppEvidenceException("TSA signer must have critical, exclusive timestamp-signing EKU");
        }
        boolean[] ku = leaf.getKeyUsage();
        if (ku != null && !((ku.length > 0 && ku[0]) || (ku.length > 1 && ku[1]))) {
            throw new SdppEvidenceException("TSA key usage does not permit signing");
        }
        GeneralName tsa = info.getTsa();
        if (tsa != null) {
            boolean match = false;
            X500Name subject = X500Name.getInstance(leaf.getSubjectX500Principal().getEncoded());
            if (tsa.getTagNo() == GeneralName.directoryName) {
                match = nameEquals(X500Name.getInstance(tsa.getName()), subject);
            }
            if (!match) {
                byte[] want = tsa.getEncoded("DER");
                byte[] sanExt = leaf.getExtensionValue(Extension.subjectAlternativeName.getId());
                if (sanExt != null) {
                    GeneralNames sans = GeneralNames.getInstance(
                            ASN1OctetString.getInstance(sanExt).getOctets());
                    for (GeneralName san : sans.getNames()) {
                        if (java.util.Arrays.equals(san.getEncoded("DER"), want)) {
                            match = true;
                            break;
                        }
                    }
                }
            }
            if (!match) {
                throw new SdppEvidenceException("TSA name does not identify signer");
            }
        }
        Instant notAfter = path.get(0).getNotAfter().toInstant();
        for (int i = 0; i < path.size(); i++) {
            X509Certificate c = path.get(i);
            Instant certNotBefore = c.getNotBefore().toInstant();
            Instant certNotAfter = c.getNotAfter().toInstant();
            if (moment.isBefore(certNotBefore) || moment.isAfter(certNotAfter)) {
                throw new SdppEvidenceException("TSA certificate path not valid at genTime");
            }
            checkStrongKey(c, "TSA certificate path");
            if (i < path.size() - 1) {
                checkCertSignature(c);
            }
            if (certNotAfter.isBefore(notAfter)) {
                notAfter = certNotAfter;
            }
        }
        for (Attribute attr : ess) {
            if (attr.getAttrValues().size() != 1) {
                throw new SdppEvidenceException("Invalid signing-certificate attribute");
            }
            List<CertRef> ids = essRefs(attr);
            boolean good = !ids.isEmpty() && checkEssCertId(leaf, ids.get(0).hash(), ids.get(0).alg(), ids.get(0).issuerSerial());
            for (int i = 1; good && i < ids.size(); i++) {
                boolean any = false;
                for (X509Certificate c : path) {
                    if (checkEssCertId(c, ids.get(i).hash(), ids.get(i).alg(), ids.get(i).issuerSerial())) {
                        any = true;
                        break;
                    }
                }
                good = any;
            }
            if (!good) {
                throw new SdppEvidenceException("Signing-certificate identifier does not match TSA path");
            }
        }
        TimestampProof proof = new TimestampProof(
                moment.getEpochSecond(),
                humanFriendly(X500Name.getInstance(leaf.getSubjectX500Principal().getEncoded())),
                notAfter.getEpochSecond(), java.util.HexFormat.of().formatHex(digest("SHA-256", path.getLast().getEncoded())),
                builtIn ? "built-in" : "user-supplied", builtIn ? Sdpp.PUBLIC_TSA_ROOTS_VERSION : null);
        TimeBounds bounds = timeBounds(info);
        return new Core.ValidatedTimestamp(proof, moment, bounds == null ? null : bounds.accuracyMs());
    }

    /** Leaf-to-root path including the trust anchor, or null. */
    private static List<X509Certificate> certPath(X509Certificate leaf, List<X509Certificate> certs,
                                                  List<X509Certificate> roots, Date moment) {
        for (X509Certificate root : roots) {
            if (root.equals(leaf)) {
                return List.of(leaf);
            }
        }
        try {
            Set<TrustAnchor> anchors = new HashSet<>();
            for (X509Certificate root : roots) {
                anchors.add(new TrustAnchor(root, null));
            }
            X509CertSelector selector = new X509CertSelector();
            selector.setCertificate(leaf);
            PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, selector);
            params.setRevocationEnabled(false);
            params.setDate(moment);
            List<X509Certificate> pool = new ArrayList<>(certs);
            pool.add(leaf);
            params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(pool)));
            PKIXCertPathBuilderResult result = (PKIXCertPathBuilderResult) CertPathBuilder.getInstance("PKIX").build(params);
            List<X509Certificate> path = new ArrayList<>();
            for (java.security.cert.Certificate c : result.getCertPath().getCertificates()) {
                path.add((X509Certificate) c);
            }
            path.add(result.getTrustAnchor().getTrustedCert());
            return path;
        } catch (Exception e) {
            return null;
        }
    }

    private static final Map<String, String> NAME_TYPES = new LinkedHashMap<>();

    static {
        String[][] types = {
            {"2.5.4.3", "Common Name"}, {"2.5.4.4", "Surname"}, {"2.5.4.5", "Serial Number"},
            {"2.5.4.6", "Country"}, {"2.5.4.7", "Locality"}, {"2.5.4.8", "State/Province"},
            {"2.5.4.9", "Street Address"}, {"2.5.4.10", "Organization"}, {"2.5.4.11", "Organizational Unit"},
            {"2.5.4.12", "Title"}, {"2.5.4.15", "Business Category"}, {"2.5.4.17", "Postal Code"},
            {"2.5.4.20", "Telephone Number"}, {"2.5.4.41", "Name"}, {"2.5.4.42", "Given Name"},
            {"2.5.4.43", "Initials"}, {"2.5.4.44", "Generation Qualifier"}, {"2.5.4.45", "Unique Identifier"},
            {"2.5.4.46", "DN Qualifier"}, {"2.5.4.65", "Pseudonym"}, {"2.5.4.97", "Organization Identifier"},
            {"1.2.840.113549.1.9.1", "Email Address"},
            {"1.3.6.1.4.1.311.60.2.1.1", "Incorporation Locality"},
            {"1.3.6.1.4.1.311.60.2.1.2", "Incorporation State/Province"},
            {"1.3.6.1.4.1.311.60.2.1.3", "Incorporation Country"},
            {"0.9.2342.19200300.100.1.25", "Domain Component"},
            {"0.2.262.1.10.7.20", "Name Distinguisher"},
            {"2.23.133.2.1", "TPM Manufacturer"}, {"2.23.133.2.2", "TPM Model"}, {"2.23.133.2.3", "TPM Version"},
            {"2.5.4.13", "Description"}, {"2.5.4.16", "Postal Address"}, {"2.5.4.18", "Post Office Box"},
        };
        for (String[] t : types) {
            NAME_TYPES.put(t[0], t[1]);
        }
    }

    private static String valueText(ASN1Encodable value) {
        if (value instanceof ASN1String s) {
            return s.getString();
        }
        ASN1Primitive p = value.toASN1Primitive();
        if (p instanceof ASN1String s) {
            return s.getString();
        }
        return p.toString();
    }

    /** asn1crypto's Name.human_friendly. */
    static String humanFriendly(X500Name name) {
        Map<String, Object> data = new LinkedHashMap<>();
        String last = null;
        for (RDN rdn : name.getRDNs()) {
            for (AttributeTypeAndValue tv : rdn.getTypesAndValues()) {
                String oid = tv.getType().getId();
                String field = NAME_TYPES.getOrDefault(oid, oid);
                last = field;
                String text = valueText(tv.getValue());
                Object prior = data.get(field);
                if (prior == null) {
                    data.put(field, text);
                } else if (prior instanceof List<?> list) {
                    @SuppressWarnings("unchecked")
                    List<Object> l = (List<Object>) list;
                    List<Object> nested = new ArrayList<>();
                    nested.add(l);
                    nested.add(text);
                    data.put(field, nested);
                } else {
                    List<Object> l = new ArrayList<>();
                    l.add(prior);
                    l.add(text);
                    data.put(field, l);
                }
            }
        }
        List<String> keys = new ArrayList<>(data.keySet());
        if ("Country".equals(last)) {
            java.util.Collections.reverse(keys);
        }
        List<String> toJoin = new ArrayList<>();
        for (String key : keys) {
            toJoin.add(key + ": " + humanize(data.get(key)));
        }
        boolean comma = toJoin.stream().anyMatch(s -> s.contains(","));
        java.util.Collections.reverse(toJoin);
        return String.join(comma ? "; " : ", ", toJoin);
    }

    private static String humanize(Object value) {
        if (value instanceof List<?> list) {
            List<String> parts = new ArrayList<>();
            for (Object o : list) {
                parts.add(humanize(o));
            }
            return String.join(", ", parts);
        }
        return (String) value;
    }

    /** Raw DER slice of the second element of a SEQUENCE (the timeStampToken), or null. */
    private static byte[] secondElement(byte[] der) {
        try {
            int[] outer = header(der, 0);
            int pos = outer[0];
            int[] first = header(der, pos);
            pos = first[0] + first[1];
            if (pos >= outer[0] + outer[1]) {
                return null;
            }
            int[] second = header(der, pos);
            return java.util.Arrays.copyOfRange(der, pos, second[0] + second[1]);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** {contentStart, contentLength} of a definite-length TLV at pos. */
    private static int[] header(byte[] d, int pos) {
        int p = pos + 1;
        if ((d[pos] & 0x1f) == 0x1f) {
            while ((d[p] & 0x80) != 0) {
                p++;
            }
            p++;
        }
        int len = d[p++] & 0xff;
        if (len >= 0x80) {
            int n = len & 0x7f;
            if (n == 0 || n > 4) {
                throw new IllegalArgumentException("unsupported length");
            }
            len = 0;
            for (int i = 0; i < n; i++) {
                len = (len << 8) | (d[p++] & 0xff);
            }
        }
        if (len < 0 || p + len > d.length) {
            throw new IllegalArgumentException("truncated");
        }
        return new int[]{p, len};
    }

    static byte[] responseToken(byte[] response, byte[] query, byte[] target) {
        try {
            TimeStampReq req = TimeStampReq.getInstance(strict(query));
            TimeStampResp reply = TimeStampResp.getInstance(strict(response));
            int status = reply.getStatus().getStatus().intValue();
            if (status != 0 && status != 1) {
                throw new SdppEvidenceException("The authority did not grant the timestamp request");
            }
            ContentInfo token = reply.getTimeStampToken();
            if (token == null) {
                throw new IllegalArgumentException("the response has no time_stamp_token");
            }
            TSTInfo info = info(token).info();
            ASN1Integer nonce = req.getNonce();
            boolean bad = !req.getVersion().getValue().equals(BigInteger.ONE)
                    || req.getCertReq() == null || !req.getCertReq().isTrue()
                    || nonce == null || info.getNonce() == null || !nonce.getValue().equals(info.getNonce().getValue())
                    || !req.getMessageImprint().getHashAlgorithm().getAlgorithm().getId().equals(OID_SHA512)
                    || !java.util.Arrays.equals(req.getMessageImprint().getHashedMessage(), Core.sha512(target))
                    || (req.getReqPolicy() != null && !req.getReqPolicy().equals(info.getPolicy()));
            if (bad) {
                throw new SdppEvidenceException(
                        "Timestamp request, response nonce, policy or selected signature does not match");
            }
            byte[] rawToken = secondElement(response);
            return rawToken != null ? rawToken : token.getEncoded("DER");
        } catch (SdppEvidenceException e) {
            throw e;
        } catch (Exception | StackOverflowError e) {
            throw new SdppEvidenceException("Invalid timestamp exchange: " + e.getMessage(), e);
        }
    }
}
