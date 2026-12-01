package net.sdpp;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/** PKCS#8 (optionally PBES2-encrypted) Ed25519 key files. */
final class Keys {
    static final int PBKDF2_ITERATIONS = 600_000;
    private static final String PBES2 = "1.2.840.113549.1.5.13";
    private static final String PBKDF2 = "1.2.840.113549.1.5.12";
    private static final String HMAC_SHA1 = "1.2.840.113549.2.7";
    private static final String HMAC_SHA256 = "1.2.840.113549.2.9";
    private static final String HMAC_SHA384 = "1.2.840.113549.2.10";
    private static final String HMAC_SHA512 = "1.2.840.113549.2.11";
    private static final String AES128_CBC = "2.16.840.1.101.3.4.1.2";
    private static final String AES192_CBC = "2.16.840.1.101.3.4.1.22";
    private static final String AES256_CBC = "2.16.840.1.101.3.4.1.42";
    private static final String ED25519 = "1.3.101.112";
    private static final byte[] ENCRYPTED_MARK = "-----BEGIN ENCRYPTED PRIVATE KEY-----".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----\\r?\\n([A-Za-z0-9+/=\\s]*?)-----END \\1-----");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Keys() {
    }

    static SigningKey generate() {
        byte[] seed = new byte[32];
        RANDOM.nextBytes(seed);
        return new SigningKey(seed);
    }

    private static final class LoadError extends Exception {
        LoadError(String message) {
            super(message);
        }
    }

    static SigningKey load(byte[] raw, byte[] passphrase) {
        if (raw.length == 32 && !Bytes.startsWith(raw, "-----".getBytes(StandardCharsets.US_ASCII))) {
            return new SigningKey(raw);
        }
        boolean encrypted = Bytes.contains(raw, ENCRYPTED_MARK);
        if (encrypted && passphrase == null) {
            throw new IllegalArgumentException("This private key is encrypted; a passphrase is required");
        }
        byte[] info;
        try {
            if (encrypted && passphrase.length == 0) {
                throw new LoadError("Passphrase must be nonempty");
            }
            info = pkcs8(raw, encrypted ? passphrase : null, encrypted);
        } catch (LoadError e) {
            throw new IllegalArgumentException("Cannot load private key (wrong passphrase or unsupported key file): "
                    + e.getMessage());
        }
        PrivateKeyInfo pki;
        try {
            pki = PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(info));
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("Cannot load private key (wrong passphrase or unsupported key file): "
                    + "Could not deserialize key data.");
        }
        if (!pki.getPrivateKeyAlgorithm().getAlgorithm().getId().equals(ED25519)) {
            throw new IllegalArgumentException("Expected an Ed25519 private key");
        }
        try {
            byte[] seed = ASN1OctetString.getInstance(pki.parsePrivateKey()).getOctets();
            return new SigningKey(seed);
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot load private key (wrong passphrase or unsupported key file): "
                    + "Could not deserialize key data.");
        }
    }

    private static byte[] pkcs8(byte[] raw, byte[] passphrase, boolean passphraseGiven) throws LoadError {
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        Matcher m = PEM.matcher(text);
        while (m.find()) {
            String label = m.group(1);
            if (!label.equals("PRIVATE KEY") && !label.equals("ENCRYPTED PRIVATE KEY")) {
                if (label.endsWith("PRIVATE KEY")) {
                    throw new LoadError("Could not deserialize key data. The data may be in an incorrect format "
                            + "or it may be encrypted with an unsupported algorithm.");
                }
                continue;
            }
            byte[] der;
            try {
                der = Base64.getMimeDecoder().decode(m.group(2));
                ASN1Primitive.fromByteArray(der);
            } catch (Exception e) {
                throw new LoadError("Could not deserialize key data. The data may be in an incorrect format.");
            }
            if (label.equals("PRIVATE KEY")) {
                if (passphraseGiven) {
                    throw new LoadError("Password was given but private key is not encrypted.");
                }
                checkPrivateKeyInfo(der);
                return der;
            }
            byte[] plain = decrypt(der, passphrase);
            checkPrivateKeyInfo(plain);
            return plain;
        }
        throw new LoadError("Could not deserialize key data. The data may be in an incorrect format, it may be "
                + "encrypted with an unsupported algorithm, or it may be an unsupported key type.");
    }

    private static void checkPrivateKeyInfo(byte[] der) throws LoadError {
        try {
            PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(der));
        } catch (Exception e) {
            throw new LoadError("Could not deserialize key data. The data may be in an incorrect format.");
        }
    }

    private static Digest prf(String oid) throws LoadError {
        switch (oid) {
            case HMAC_SHA1: return new SHA1Digest();
            case HMAC_SHA256: return new SHA256Digest();
            case HMAC_SHA384: return new SHA384Digest();
            case HMAC_SHA512: return new SHA512Digest();
            default: throw new LoadError("Unsupported PBKDF2 pseudorandom function");
        }
    }

    private static byte[] decrypt(byte[] der, byte[] passphrase) throws LoadError {
        byte[] salt;
        int iterations;
        Digest digest;
        int keyLen;
        byte[] iv;
        byte[] ciphertext;
        Integer declaredKeyLen = null;
        try {
            ASN1Sequence epki = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der));
            ASN1Sequence alg = ASN1Sequence.getInstance(epki.getObjectAt(0));
            ciphertext = ASN1OctetString.getInstance(epki.getObjectAt(1)).getOctets();
            if (!ASN1ObjectIdentifier.getInstance(alg.getObjectAt(0)).getId().equals(PBES2)) {
                throw new LoadError("Unsupported key encryption scheme (only PBES2 is supported)");
            }
            ASN1Sequence params = ASN1Sequence.getInstance(alg.getObjectAt(1));
            ASN1Sequence kdf = ASN1Sequence.getInstance(params.getObjectAt(0));
            ASN1Sequence enc = ASN1Sequence.getInstance(params.getObjectAt(1));
            if (!ASN1ObjectIdentifier.getInstance(kdf.getObjectAt(0)).getId().equals(PBKDF2)) {
                throw new LoadError("Unsupported key derivation function (only PBKDF2 is supported)");
            }
            ASN1Sequence kp = ASN1Sequence.getInstance(kdf.getObjectAt(1));
            salt = ASN1OctetString.getInstance(kp.getObjectAt(0)).getOctets();
            iterations = ASN1Integer.getInstance(kp.getObjectAt(1)).intValueExact();
            String prfOid = HMAC_SHA1;
            for (int i = 2; i < kp.size(); i++) {
                Object item = kp.getObjectAt(i);
                if (item instanceof ASN1Integer n) {
                    declaredKeyLen = n.intValueExact();
                } else {
                    prfOid = ASN1ObjectIdentifier.getInstance(ASN1Sequence.getInstance(item).getObjectAt(0)).getId();
                }
            }
            digest = prf(prfOid);
            String cipherOid = ASN1ObjectIdentifier.getInstance(enc.getObjectAt(0)).getId();
            switch (cipherOid) {
                case AES128_CBC: keyLen = 16; break;
                case AES192_CBC: keyLen = 24; break;
                case AES256_CBC: keyLen = 32; break;
                default: throw new LoadError("Unsupported key encryption cipher (only AES-CBC is supported)");
            }
            iv = ASN1OctetString.getInstance(enc.getObjectAt(1)).getOctets();
            if (iv.length != 16 || iterations < 1 || (declaredKeyLen != null && declaredKeyLen != keyLen)) {
                throw new LoadError("Invalid PBES2 parameters");
            }
        } catch (LoadError e) {
            throw e;
        } catch (Exception e) {
            throw new LoadError("Could not deserialize key data. The data may be in an incorrect format.");
        }
        PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(digest);
        gen.init(passphrase, salt, iterations);
        byte[] key = ((KeyParameter) gen.generateDerivedParameters(keyLen * 8)).getKey();
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new LoadError("Bad decrypt. Incorrect password?");
        }
    }

    static byte[] pkcs8Der(SigningKey key) {
        return Bytes.concat(Bytes.hex("302e020100300506032b657004220420"), key.seed());
    }

    private static String pem(String label, byte[] der) {
        String body = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < body.length(); i += 64) {
            sb.append(body, i, Math.min(body.length(), i + 64)).append('\n');
        }
        return sb.append("-----END ").append(label).append("-----\n").toString();
    }

    static String export(SigningKey key, byte[] passphrase) {
        byte[] der = pkcs8Der(key);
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
        PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(new SHA256Digest());
        gen.init(passphrase, salt, PBKDF2_ITERATIONS);
        byte[] aesKey = ((KeyParameter) gen.generateDerivedParameters(256)).getKey();
        byte[] ciphertext;
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new IvParameterSpec(iv));
            ciphertext = cipher.doFinal(der);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        Arrays.fill(aesKey, (byte) 0);
        ASN1EncodableVector kdfParams = new ASN1EncodableVector();
        kdfParams.add(new DEROctetString(salt));
        kdfParams.add(new ASN1Integer(PBKDF2_ITERATIONS));
        kdfParams.add(new DERSequence(new ASN1ObjectIdentifier(HMAC_SHA256)));
        DERSequence kdf = new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
                new ASN1ObjectIdentifier(PBKDF2), new DERSequence(kdfParams)});
        DERSequence enc = new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
                new ASN1ObjectIdentifier(AES256_CBC), new DEROctetString(iv)});
        DERSequence alg = new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
                new ASN1ObjectIdentifier(PBES2), new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{kdf, enc})});
        DERSequence info = new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{alg, new DEROctetString(ciphertext)});
        try {
            return pem("ENCRYPTED PRIVATE KEY", info.getEncoded("DER"));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
