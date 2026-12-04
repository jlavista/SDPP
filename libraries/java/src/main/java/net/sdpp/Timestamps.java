package net.sdpp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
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

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1Boolean;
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
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.asn1.tsp.TimeStampReq;
import org.bouncycastle.asn1.tsp.TimeStampResp;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuerSerial;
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
    static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";
    static final String OID_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12";
    static final String OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47";
    static final String OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8";
    /** The reason given for tokens signed with ML-DSA (RFC 9882), which this library does not verify yet. */
    static final String UNSUPPORTED_TOKEN_ALGORITHM = "unsupported token algorithm";
    private static final Set<String> ML_DSA_SIGNATURES = Set.of(
            "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19");
    private static final Pattern CERT = Pattern.compile(
            "-----BEGIN CERTIFICATE-----\\r?\\n([A-Za-z0-9+/=\\s]*?)-----END CERTIFICATE-----");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    static final String PUBLIC_PEM = loadResource();
    private static final String SHA1 = "1.3.14.3.2.26";
    private static final Set<String> WEAK_DIGESTS = Set.of("1.2.840.113549.2.5", "1.2.840.113549.2.2");
    private static final Set<String> WEAK_SIGNATURES = Set.of(
            "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.2", "1.2.840.10045.4.1",
            "1.2.840.10040.4.3", "1.3.14.3.2.29");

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

    private static ASN1Primitive strict(byte[] raw) throws IOException {
        return ASN1Primitive.fromByteArray(raw);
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

    private static String javaDigestName(String oid) {
        switch (oid) {
            case "1.3.14.3.2.26": return "SHA-1";
            case "2.16.840.1.101.3.4.2.1": return "SHA-256";
            case "2.16.840.1.101.3.4.2.2": return "SHA-384";
            case "2.16.840.1.101.3.4.2.3": return "SHA-512";
            case "2.16.840.1.101.3.4.2.4": return "SHA-224";
            case "2.16.840.1.101.3.4.2.8": return "SHA3-256";
            case "2.16.840.1.101.3.4.2.9": return "SHA3-384";
            case "2.16.840.1.101.3.4.2.10": return "SHA3-512";
            case "1.2.840.113549.2.5": return "MD5";
            default: throw new IllegalArgumentException("Unsupported ESS hash algorithm " + oid);
        }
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
                refs.add(new CertRef(id.getCertHash(), javaDigestName(id.getHashAlgorithm().getAlgorithm().getId()),
                        id.getIssuerSerial()));
            }
        }
        return refs;
    }

    static Core.Validator validator(List<X509Certificate> roots) {
        if (roots == null || roots.isEmpty()) {
            throw new IllegalArgumentException("No TSA trust anchor supplied");
        }
        List<X509Certificate> trusted = List.copyOf(roots);
        return (raw, target) -> {
            try {
                return validate(trusted, raw, target);
            } catch (SdppEvidenceException e) {
                throw e;
            } catch (Exception | StackOverflowError e) {
                throw new SdppEvidenceException("Unusable RFC 3161 evidence: " + e.getMessage(), e);
            }
        };
    }

    private static TimestampProof validate(List<X509Certificate> roots, byte[] raw, byte[] target) throws Exception {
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
        if (ML_DSA_SIGNATURES.contains(si.getEncryptionAlgOID())) {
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
        Date moment = info.getGenTime().getDate();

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
        if (WEAK_DIGESTS.contains(si.getDigestAlgOID())) {
            throw new SdppEvidenceException(failure);
        }
        if (leaf.getPublicKey() instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
            throw new SdppEvidenceException(failure);
        }
        boolean ok;
        try {
            ok = si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(leaf));
        } catch (Exception e) {
            ok = false;
        }
        if (!ok) {
            throw new SdppEvidenceException(failure);
        }
        List<X509Certificate> path = certPath(leaf, certs, roots, moment);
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
        long notAfter = path.get(0).getNotAfter().getTime();
        for (int i = 0; i < path.size(); i++) {
            X509Certificate c = path.get(i);
            if (moment.before(c.getNotBefore()) || moment.after(c.getNotAfter())) {
                throw new SdppEvidenceException("TSA certificate path not valid at genTime");
            }
            if (c.getPublicKey() instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
                throw new SdppEvidenceException("TSA certificate path uses an RSA key under 2048 bits");
            }
            if (i < path.size() - 1 && WEAK_SIGNATURES.contains(c.getSigAlgOID())) {
                throw new SdppEvidenceException("TSA certificate path uses an MD5 or SHA-1 signature");
            }
            notAfter = Math.min(notAfter, c.getNotAfter().getTime());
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
        long seconds = Math.floorDiv(moment.getTime(), 1000L);
        return new TimestampProof(seconds, humanFriendly(X500Name.getInstance(leaf.getSubjectX500Principal().getEncoded())),
                Math.floorDiv(notAfter, 1000L));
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
