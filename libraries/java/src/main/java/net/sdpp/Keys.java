package net.sdpp;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/** ML-DSA private key files: RFC 9881 PKCS#8 (seed and both forms), optionally PBES2-encrypted, and their labels. */
final class Keys {
    static final int MAX_KEY_FILE = 16384;
    static final int PBKDF2_ITERATIONS = 600_000;
    private static final int MAX_PBKDF2_ITERATIONS = 10_000_000;
    private static final String OID_MLDSA_PREFIX = "2.16.840.1.101.3.4.3.";
    private static final String PBES2 = "1.2.840.113549.1.5.13";
    private static final String PBKDF2 = "1.2.840.113549.1.5.12";
    private static final String HMAC_SHA1 = "1.2.840.113549.2.7";
    private static final String HMAC_SHA256 = "1.2.840.113549.2.9";
    private static final String AES256_CBC = "2.16.840.1.101.3.4.1.42";
    private static final Map<String, Integer> AES_CBC = Map.of(
            "2.16.840.1.101.3.4.1.2", 16, "2.16.840.1.101.3.4.1.22", 24, AES256_CBC, 32);
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----\\r?\\n([A-Za-z0-9+/=\\r\\n]+?)\\r?\\n?-----END \\1-----");
    private static final Pattern KEY_LABEL = Pattern.compile(
            "SDPP-Domain: ([^\\n]*+)\\nSDPP-Selector: ([^\\n]*+)\\n\\n");
    // Possessive quantifiers match the same text without backtracking or a recursion per line.
    private static final Pattern KEY_BLOCK = Pattern.compile(
            "-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\\n(?:[A-Za-z0-9+/=]++\\n)++-----END \\1-----\\n*+");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Keys() {
    }

    /** A malformed or unusable key file. */
    private static final class KeyError extends Exception {
        private static final long serialVersionUID = 1L;

        KeyError(String message) {
            super(message);
        }
    }

    static MlDsa.Alg algorithm(String name) {
        if (name == null) {
            return MlDsa.MLDSA87;
        }
        MlDsa.Alg a = MlDsa.byName(name);
        if (a == null) {
            throw new IllegalArgumentException("Unknown algorithm '" + name + "'; expected one of mldsa87, mldsa65");
        }
        return a;
    }

    static SigningKey generate(String algorithm) {
        MlDsa.Alg alg = algorithm(algorithm);
        byte[] seed = new byte[MlDsa.SEED_LENGTH];
        RANDOM.nextBytes(seed);
        try {
            return new SigningKey(alg, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    // ---- labeled key files ----

    /** The label of a key file and its PEM block (with LF line ends), before the block is decoded. */
    private record Labeled(KeyLabel label, String pem) {
    }

    private static Labeled parseFile(byte[] data) {
        if (data.length > MAX_KEY_FILE) {
            throw new IllegalArgumentException("The key file is larger than " + MAX_KEY_FILE + " octets");
        }
        // One character per octet, so that a byte order mark or other text never disappears.
        String text = new String(data, StandardCharsets.ISO_8859_1).replace("\r\n", "\n");
        Matcher label = KEY_LABEL.matcher(text);
        if (!label.lookingAt()) {
            throw new IllegalArgumentException("The key file must begin with the lines \"SDPP-Domain: <domain>\" and "
                    + "\"SDPP-Selector: <selector>\", then an empty line. They say what the key signs for");
        }
        String domain = label.group(1);
        String selector = label.group(2);
        try {
            Core.owner(domain, selector);
        } catch (SdppFormatException e) {
            throw new IllegalArgumentException("The key file names an invalid domain or selector: " + e.getMessage(), e);
        }
        String pem = text.substring(label.end());
        Matcher block = KEY_BLOCK.matcher(pem);
        if (!block.matches()) {
            throw new IllegalArgumentException("After its SDPP-Domain and SDPP-Selector lines, the key file must contain "
                    + "one PEM private key and nothing else");
        }
        return new Labeled(new KeyLabel(domain, selector, !block.group(1).equals("PRIVATE KEY")), pem);
    }

    static KeyLabel label(byte[] data) {
        return parseFile(data).label();
    }

    /** The label first, so that a label error comes before a missing passphrase. */
    static KeyFile loadFile(byte[] data, byte[] passphrase) {
        Labeled file = parseFile(data);
        return new KeyFile(file.label().domain(), file.label().selector(),
                load(file.pem().getBytes(StandardCharsets.US_ASCII), passphrase));
    }

    /** The label, an empty line and the PEM of {@link #export}. */
    static String exportFile(SigningKey key, String domain, String selector, byte[] passphrase) {
        Core.owner(domain, selector);
        return "SDPP-Domain: " + domain + "\nSDPP-Selector: " + selector + "\n\n" + export(key, passphrase);
    }

    // ---- loading ----

    static SigningKey load(byte[] data, byte[] passphrase) {
        List<String[]> blocks = new ArrayList<>();
        Matcher m = PEM.matcher(new String(data, StandardCharsets.ISO_8859_1));
        while (m.find()) {
            if (m.group(1).equals("PRIVATE KEY") || m.group(1).equals("ENCRYPTED PRIVATE KEY")) {
                blocks.add(new String[]{m.group(1), m.group(2)});
            }
        }
        if (blocks.size() != 1) {
            throw new IllegalArgumentException("Expected one PEM PRIVATE KEY or ENCRYPTED PRIVATE KEY block");
        }
        boolean encrypted = blocks.get(0)[0].equals("ENCRYPTED PRIVATE KEY");
        if (encrypted && passphrase == null) {
            throw new IllegalArgumentException("This private key is encrypted; a passphrase is required");
        }
        if (encrypted && passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must be nonempty");
        }
        try {
            String body = blocks.get(0)[1].replace("\r", "").replace("\n", "");
            byte[] der;
            if (body.length() % 4 != 0) {
                throw new KeyError("Malformed PEM Base64");
            }
            try {
                der = Base64.getDecoder().decode(body);
            } catch (IllegalArgumentException e) {
                throw new KeyError("Malformed PEM Base64");
            }
            if (encrypted) {
                der = decrypt(der, passphrase);
            }
            return privateKeyInfo(der);
        } catch (KeyError e) {
            throw new IllegalArgumentException("Cannot load private key: " + e.getMessage());
        }
    }

    private static SigningKey privateKeyInfo(byte[] der) throws KeyError {
        List<Tlv> parts = children(one(der, 0x30));
        if (parts.size() < 3 || parts.get(0).tag() != 0x02 || parts.get(1).tag() != 0x30 || parts.get(2).tag() != 0x04) {
            throw new KeyError("Malformed PKCS#8 PrivateKeyInfo");
        }
        BigInteger version = integer(parts.get(0).value());
        List<Tlv> algId = children(parts.get(1).value());
        String oid = algorithmOid(algId);
        if (algId.size() != 1) {
            throw new KeyError("ML-DSA AlgorithmIdentifier parameters must be absent");
        }
        MlDsa.Alg alg = null;
        if (oid.startsWith(OID_MLDSA_PREFIX)) {
            String last = oid.substring(OID_MLDSA_PREFIX.length());
            alg = last.equals("18") ? MlDsa.MLDSA65 : last.equals("19") ? MlDsa.MLDSA87 : null;
        }
        if (alg == null) {
            throw new KeyError("Unsupported private key algorithm " + oid + "; expected ML-DSA-65 or ML-DSA-87");
        }
        List<Tlv> rest = new ArrayList<>(parts.subList(3, parts.size()));
        if (!rest.isEmpty() && rest.get(0).tag() == 0xA0) {
            rest.remove(0);
        }
        byte[] declaredPublic = null;
        if (!rest.isEmpty() && (rest.get(0).tag() == 0x81 || rest.get(0).tag() == 0xA1)) {
            if (!version.equals(BigInteger.ONE)) {
                throw new KeyError("A PKCS#8 public key requires version 2");
            }
            byte[] value = rest.get(0).value();
            if (rest.get(0).tag() == 0xA1) {
                value = one(value, 0x03);
            }
            if (value.length == 0 || value[0] != 0) {
                throw new KeyError("Malformed PKCS#8 public key");
            }
            declaredPublic = Arrays.copyOfRange(value, 1, value.length);
            rest.remove(0);
        }
        if (!rest.isEmpty() || !(version.equals(BigInteger.ZERO) || version.equals(BigInteger.ONE))) {
            throw new KeyError("Malformed PKCS#8 PrivateKeyInfo");
        }
        byte[] choice = parts.get(2).value();
        Tlv inner = read(choice, 0);
        if (inner.end() != choice.length) {
            throw new KeyError("Malformed ML-DSA private key");
        }
        byte[] seed;
        byte[] expanded = null;
        switch (inner.tag()) {
            case 0x80 -> seed = inner.value();
            case 0x30 -> {
                List<Tlv> both = children(inner.value());
                if (both.size() != 2 || both.get(0).tag() != 0x04 || both.get(1).tag() != 0x04) {
                    throw new KeyError("Malformed ML-DSA private key (both form)");
                }
                seed = both.get(0).value();
                expanded = both.get(1).value();
            }
            case 0x04 -> throw new KeyError(
                    "ML-DSA expanded-only private keys are refused; export the key with its seed");
            default -> throw new KeyError("Malformed ML-DSA private key");
        }
        if (seed.length != MlDsa.SEED_LENGTH) {
            throw new KeyError("An ML-DSA seed is 32 octets");
        }
        SigningKey key = new SigningKey(alg, seed);
        byte[] derived = key.publicKey();
        if (expanded != null && (expanded.length != alg.expandedLength()
                || !MessageDigest.isEqual(Arrays.copyOf(expanded, 128), MlDsa.expandedPrefix(alg, seed, derived))
                || !expandedKeyMatches(key, choice, expanded))) {
            throw new KeyError("The expanded ML-DSA private key does not match its seed");
        }
        if (declaredPublic != null && !MessageDigest.isEqual(declaredPublic, derived)) {
            throw new KeyError("The PKCS#8 public key does not match the private key");
        }
        return key;
    }

    /**
     * Compares the whole expanded key with the one the seed expands to: directly when the JDK's own encoding of the key
     * carries its expanded key (JDKs without RFC 9881 private-key encodings, before 25.0.4, always encode it),
     * otherwise through the JDK's RFC 9881 parser, which expands the seed of a {@code both} encoding and compares.
     */
    private static boolean expandedKeyMatches(SigningKey key, byte[] choice, byte[] expanded) {
        byte[] own = encodedExpandedKey(key.jdkEncoding());
        return own != null ? MessageDigest.isEqual(own, expanded) : jdkAcceptsBoth(key.alg(), choice);
    }

    /** The expanded key of an RFC 9881 PKCS#8 encoding in the {@code expandedKey} or {@code both} form, or null. */
    private static byte[] encodedExpandedKey(byte[] der) {
        if (der == null) {
            return null;
        }
        try {
            List<Tlv> parts = children(one(der, 0x30));
            if (parts.size() < 3 || parts.get(2).tag() != 0x04) {
                return null;
            }
            byte[] choice = parts.get(2).value();
            Tlv inner = read(choice, 0);
            if (inner.end() != choice.length) {
                return null;
            }
            if (inner.tag() == 0x04) {
                return inner.value();
            }
            if (inner.tag() == 0x30) {
                List<Tlv> both = children(inner.value());
                return both.size() == 2 && both.get(1).tag() == 0x04 ? both.get(1).value() : null;
            }
            return null;
        } catch (KeyError e) {
            return null;
        }
    }

    /** The JDK provider expands the seed and compares the whole expanded key of a {@code both} encoding. */
    private static boolean jdkAcceptsBoth(MlDsa.Alg alg, byte[] choice) {
        byte[] der = tlv(0x30, Bytes.concat(Bytes.hex("020100"), algorithmIdentifier(alg), tlv(0x04, choice)));
        try {
            MlDsa.keyFactory("ML-DSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    private static Digest prf(String oid) {
        return oid.equals(HMAC_SHA256) ? new SHA256Digest() : new SHA1Digest();
    }

    private static byte[] decrypt(byte[] der, byte[] passphrase) throws KeyError {
        List<Tlv> parts = children(one(der, 0x30));
        if (parts.size() != 2 || parts.get(0).tag() != 0x30 || parts.get(1).tag() != 0x04) {
            throw new KeyError("Malformed EncryptedPrivateKeyInfo");
        }
        List<Tlv> alg = children(parts.get(0).value());
        if (!algorithmOid(alg).equals(PBES2) || alg.size() != 2 || alg.get(1).tag() != 0x30) {
            throw new KeyError("Unsupported key encryption; expected PKCS#5 PBES2");
        }
        List<Tlv> scheme = children(alg.get(1).value());
        if (scheme.size() != 2 || scheme.get(0).tag() != 0x30 || scheme.get(1).tag() != 0x30) {
            throw new KeyError("Malformed PBES2 parameters");
        }
        List<Tlv> kdf = children(scheme.get(0).value());
        if (!algorithmOid(kdf).equals(PBKDF2) || kdf.size() != 2 || kdf.get(1).tag() != 0x30) {
            throw new KeyError("Unsupported key derivation; expected PBKDF2");
        }
        List<Tlv> fields = children(kdf.get(1).value());
        if (fields.size() < 2 || fields.get(0).tag() != 0x04 || fields.get(1).tag() != 0x02) {
            throw new KeyError("Malformed PBKDF2 parameters");
        }
        byte[] salt = fields.get(0).value();
        BigInteger iterations = integer(fields.get(1).value());
        List<Tlv> rest = new ArrayList<>(fields.subList(2, fields.size()));
        BigInteger keyLength = null;
        if (!rest.isEmpty() && rest.get(0).tag() == 0x02) {
            keyLength = integer(rest.remove(0).value());
        }
        String prf = HMAC_SHA1;
        if (!rest.isEmpty() && rest.get(0).tag() == 0x30) {
            List<Tlv> prfId = children(rest.remove(0).value());
            prf = algorithmOid(prfId);
            boolean nullParams = prfId.size() == 1
                    || (prfId.size() == 2 && prfId.get(1).tag() == 0x05 && prfId.get(1).value().length == 0);
            if (!(prf.equals(HMAC_SHA1) || prf.equals(HMAC_SHA256)) || !nullParams) {
                throw new KeyError("Unsupported PBKDF2 PRF; expected HMAC-SHA256 or HMAC-SHA1");
            }
        }
        if (!rest.isEmpty() || iterations.compareTo(BigInteger.ONE) < 0
                || iterations.compareTo(BigInteger.valueOf(MAX_PBKDF2_ITERATIONS)) > 0) {
            throw new KeyError("Malformed or unsupported PBKDF2 parameters");
        }
        List<Tlv> cipher = children(scheme.get(1).value());
        String cipherOid = algorithmOid(cipher);
        if (!AES_CBC.containsKey(cipherOid) || cipher.size() != 2 || cipher.get(1).tag() != 0x04) {
            throw new KeyError("Unsupported key encryption cipher; expected AES-CBC");
        }
        int size = AES_CBC.get(cipherOid);
        byte[] iv = cipher.get(1).value();
        if (iv.length != 16 || (keyLength != null && !keyLength.equals(BigInteger.valueOf(size)))) {
            throw new KeyError("Malformed AES-CBC parameters");
        }
        byte[] ciphertext = parts.get(1).value();
        if (ciphertext.length == 0 || ciphertext.length % 16 != 0) {
            throw new KeyError("Malformed encrypted private key");
        }
        byte[] secret = pbkdf2(prf(prf), passphrase, salt, iterations.intValueExact(), size);
        try {
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(secret, "AES"), new IvParameterSpec(iv));
            return c.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new KeyError("Wrong passphrase or corrupt encrypted private key");
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    private static byte[] pbkdf2(Digest digest, byte[] passphrase, byte[] salt, int iterations, int size) {
        PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(digest);
        gen.init(passphrase, salt, iterations);
        return ((KeyParameter) gen.generateDerivedParameters(size * 8)).getKey();
    }

    // ---- export ----

    private static byte[] algorithmIdentifier(MlDsa.Alg alg) {
        return Bytes.concat(Bytes.hex("300b06096086480165030403"), new byte[]{(byte) alg.oidLast()});
    }

    /** Seed-only RFC 9881 PKCS#8 DER. */
    static byte[] seedPkcs8(SigningKey key) {
        return Bytes.concat(Bytes.hex("3034020100"), algorithmIdentifier(key.alg()), Bytes.hex("04228020"), key.seed());
    }

    static String export(SigningKey key, byte[] passphrase) {
        byte[] der = seedPkcs8(key);
        if (passphrase == null) {
            return pem("PRIVATE KEY", der);
        }
        if (passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must be nonempty");
        }
        byte[] salt = new byte[16];
        byte[] iv = new byte[16];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);
        byte[] secret = pbkdf2(new SHA256Digest(), passphrase, salt, PBKDF2_ITERATIONS, 32);
        byte[] ciphertext;
        try {
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(secret, "AES"), new IvParameterSpec(iv));
            ciphertext = c.doFinal(der);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(der, (byte) 0);
        }
        byte[] kdf = tlv(0x30, Bytes.concat(oid(PBKDF2), tlv(0x30, Bytes.concat(tlv(0x04, salt),
                tlv(0x02, BigInteger.valueOf(PBKDF2_ITERATIONS).toByteArray()),
                tlv(0x30, Bytes.concat(oid(HMAC_SHA256), Bytes.hex("0500")))))));
        byte[] aes = tlv(0x30, Bytes.concat(oid(AES256_CBC), tlv(0x04, iv)));
        byte[] pbes2 = tlv(0x30, Bytes.concat(oid(PBES2), tlv(0x30, Bytes.concat(kdf, aes))));
        return pem("ENCRYPTED PRIVATE KEY", tlv(0x30, Bytes.concat(pbes2, tlv(0x04, ciphertext))));
    }

    private static String pem(String label, byte[] der) {
        String body = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < body.length(); i += 64) {
            sb.append(body, i, Math.min(body.length(), i + 64)).append('\n');
        }
        return sb.append("-----END ").append(label).append("-----\n").toString();
    }

    // ---- strict DER ----

    private record Tlv(int tag, byte[] value, int end) {
    }

    /** One TLV at {@code pos}; rejects high tag numbers, indefinite and non-minimal lengths. */
    private static Tlv read(byte[] data, int pos) throws KeyError {
        if (pos + 2 > data.length) {
            throw new KeyError("Truncated DER");
        }
        int tag = data[pos] & 0xff;
        int first = data[pos + 1] & 0xff;
        if ((tag & 0x1f) == 0x1f) {
            throw new KeyError("Unsupported DER tag");
        }
        pos += 2;
        int length;
        if (first < 0x80) {
            length = first;
        } else {
            int width = first & 0x7f;
            if (width == 0 || width > 3 || pos + width > data.length) {
                throw new KeyError("Unsupported DER length");
            }
            length = 0;
            for (int i = 0; i < width; i++) {
                length = (length << 8) | (data[pos + i] & 0xff);
            }
            if (length < 0x80 || data[pos] == 0) {
                throw new KeyError("Non-minimal DER length");
            }
            pos += width;
        }
        if (length > data.length - pos) {
            throw new KeyError("Truncated DER");
        }
        return new Tlv(tag, Arrays.copyOfRange(data, pos, pos + length), pos + length);
    }

    private static byte[] one(byte[] data, int tag) throws KeyError {
        Tlv t = read(data, 0);
        if (t.tag() != tag || t.end() != data.length) {
            throw new KeyError("Unexpected DER structure");
        }
        return t.value();
    }

    private static List<Tlv> children(byte[] value) throws KeyError {
        List<Tlv> out = new ArrayList<>();
        int pos = 0;
        while (pos < value.length) {
            Tlv t = read(value, pos);
            out.add(t);
            pos = t.end();
        }
        return out;
    }

    /** The OID of an AlgorithmIdentifier's children (at most one parameter element). */
    private static String algorithmOid(List<Tlv> algId) throws KeyError {
        if (algId.isEmpty() || algId.get(0).tag() != 0x06 || algId.size() > 2) {
            throw new KeyError("Malformed AlgorithmIdentifier");
        }
        byte[] value = algId.get(0).value();
        if (value.length == 0 || (value[value.length - 1] & 0x80) != 0) {
            throw new KeyError("Malformed OID");
        }
        List<BigInteger> arcs = new ArrayList<>();
        BigInteger n = BigInteger.ZERO;
        boolean fresh = true;
        for (byte b : value) {
            if (fresh && (b & 0xff) == 0x80) {
                throw new KeyError("Non-minimal OID");
            }
            n = n.shiftLeft(7).or(BigInteger.valueOf(b & 0x7f));
            fresh = (b & 0x80) == 0;
            if (fresh) {
                arcs.add(n);
                n = BigInteger.ZERO;
            }
        }
        BigInteger forty = BigInteger.valueOf(40);
        BigInteger first = arcs.get(0).divide(forty).min(BigInteger.TWO);
        StringBuilder sb = new StringBuilder().append(first).append('.').append(arcs.get(0).subtract(first.multiply(forty)));
        for (int i = 1; i < arcs.size(); i++) {
            sb.append('.').append(arcs.get(i));
        }
        return sb.toString();
    }

    private static BigInteger integer(byte[] value) throws KeyError {
        if (value.length == 0 || (value.length > 1 && ((value[0] == 0 && (value[1] & 0x80) == 0)
                || (value[0] == (byte) 0xff && (value[1] & 0x80) != 0)))) {
            throw new KeyError("Malformed DER INTEGER");
        }
        return new BigInteger(value);
    }

    private static byte[] tlv(int tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(value.length + 6);
        out.write(tag);
        int n = value.length;
        if (n < 0x80) {
            out.write(n);
        } else {
            byte[] raw = BigInteger.valueOf(n).toByteArray();
            int skip = raw[0] == 0 ? 1 : 0;
            out.write(0x80 | (raw.length - skip));
            out.write(raw, skip, raw.length - skip);
        }
        out.writeBytes(value);
        return out.toByteArray();
    }

    private static byte[] oid(String dotted) {
        String[] parts = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        long[] arcs = new long[parts.length - 1];
        arcs[0] = 40L * Long.parseLong(parts[0]) + Long.parseLong(parts[1]);
        for (int i = 2; i < parts.length; i++) {
            arcs[i - 1] = Long.parseLong(parts[i]);
        }
        for (long arc : arcs) {
            byte[] chunk = new byte[10];
            int k = chunk.length;
            chunk[--k] = (byte) (arc & 0x7f);
            arc >>>= 7;
            while (arc != 0) {
                chunk[--k] = (byte) (0x80 | (arc & 0x7f));
                arc >>>= 7;
            }
            out.write(chunk, k, chunk.length - k);
        }
        return tlv(0x06, out.toByteArray());
    }
}
