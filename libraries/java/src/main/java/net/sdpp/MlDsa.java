package net.sdpp;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.EncodedKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.List;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/** Pure ML-DSA (FIPS 204) with an empty context through the JDK provider (JEP 497, Java 24+). */
final class MlDsa {
    /**
     * One supported algorithm.
     *
     * @param name SDPP algorithm name ({@code a=})
     * @param spec JCA parameter set
     * @param jca JCA algorithm name of the parameter set
     * @param publicKeyLength raw public key length (pkEncode)
     * @param signatureLength signature length
     * @param expandedLength expanded private key length (skEncode)
     * @param oidLast last arc of id-ml-dsa-* (2.16.840.1.101.3.4.3.x)
     * @param k matrix rows
     * @param l matrix columns
     */
    record Alg(String name, NamedParameterSpec spec, String jca, int publicKeyLength, int signatureLength,
               int expandedLength, int oidLast, int k, int l) {
        String oid() {
            return "2.16.840.1.101.3.4.3." + oidLast;
        }
    }

    static final Alg MLDSA87 = new Alg("mldsa87", NamedParameterSpec.ML_DSA_87, "ML-DSA-87", 2592, 4627, 4896, 19, 8, 7);
    static final Alg MLDSA65 = new Alg("mldsa65", NamedParameterSpec.ML_DSA_65, "ML-DSA-65", 1952, 3309, 4032, 18, 6, 5);
    /** Supported algorithms, default first. */
    static final List<Alg> ALL = List.of(MLDSA87, MLDSA65);
    static final int SEED_LENGTH = 32;

    /**
     * The JDK's own provider. Keys from a seed and deterministic signing depend on how it draws randomness, and raw
     * key encodings on its key factory, so a provider registered ahead of it (such as Bouncy Castle) is not used.
     */
    private static final Provider SUN = Security.getProvider("SUN");

    private MlDsa() {
    }

    static KeyFactory keyFactory(String algorithm) throws GeneralSecurityException {
        return SUN != null ? KeyFactory.getInstance(algorithm, SUN) : KeyFactory.getInstance(algorithm);
    }

    private static KeyPairGenerator keyPairGenerator() throws GeneralSecurityException {
        return SUN != null ? KeyPairGenerator.getInstance("ML-DSA", SUN) : KeyPairGenerator.getInstance("ML-DSA");
    }

    private static Signature signature() throws GeneralSecurityException {
        return SUN != null ? Signature.getInstance("ML-DSA", SUN) : Signature.getInstance("ML-DSA");
    }

    static Alg byName(String name) {
        for (Alg a : ALL) {
            if (a.name().equals(name)) {
                return a;
            }
        }
        return null;
    }

    static Alg byPublicKeyLength(int length) {
        for (Alg a : ALL) {
            if (a.publicKeyLength() == length) {
                return a;
            }
        }
        return null;
    }

    static Alg byOidLast(int last) {
        for (Alg a : ALL) {
            if (a.oidLast() == last) {
                return a;
            }
        }
        return null;
    }

    /** Hands out fixed bytes: the 32-byte seed for KeyGen, or 32 zero bytes for deterministic signing. */
    private static final class FixedRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[] data;

        FixedRandom(byte[] data) {
            this.data = data.clone();
        }

        @Override
        public void nextBytes(byte[] bytes) {
            if (bytes.length != data.length) {
                throw new IllegalStateException("Unexpected request for " + bytes.length + " random bytes");
            }
            System.arraycopy(data, 0, bytes, 0, bytes.length);
        }
    }

    private static EncodedKeySpec raw(byte[] encoded) {
        return new EncodedKeySpec(encoded) {
            @Override
            public String getFormat() {
                return "RAW";
            }
        };
    }

    /** FIPS 204 ML-DSA.KeyGen_internal(seed): KeyGen draws exactly the 32-byte seed from the random source. */
    static KeyPair keyPair(Alg alg, byte[] seed) {
        if (seed == null || seed.length != SEED_LENGTH) {
            throw new IllegalArgumentException("An ML-DSA seed is 32 octets");
        }
        try {
            KeyPairGenerator g = keyPairGenerator();
            g.initialize(alg.spec(), new FixedRandom(seed));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ML-DSA is not available in this Java runtime (Java 24 or later is required)",
                    e);
        }
    }

    /** The raw public key (FIPS 204 pkEncode). */
    static byte[] rawPublic(PublicKey key) {
        try {
            return keyFactory("ML-DSA").getKeySpec(key, EncodedKeySpec.class).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sign(PrivateKey key, byte[] message, boolean deterministic) {
        try {
            Signature s = signature();
            if (deterministic) {
                s.initSign(key, new FixedRandom(new byte[32]));
            } else {
                s.initSign(key);
            }
            s.update(message);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Pure ML-DSA verification with an empty context; false for any malformed input. */
    static boolean verify(Alg alg, byte[] publicKey, byte[] message, byte[] signature) {
        if (alg == null || publicKey == null || signature == null || publicKey.length != alg.publicKeyLength()
                || signature.length != alg.signatureLength()) {
            return false;
        }
        try {
            PublicKey pk = keyFactory(alg.jca()).generatePublic(raw(publicKey));
            Signature v = signature();
            v.initVerify(pk);
            v.update(message);
            return v.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    static byte[] shake256(byte[] data, int length) {
        SHAKEDigest d = new SHAKEDigest(256);
        d.update(data, 0, data.length);
        byte[] out = new byte[length];
        d.doFinal(out, 0, length);
        return out;
    }

    /** {@code ρ ‖ K ‖ tr}: the first 128 octets of the FIPS 204 expanded private key of a seed. */
    static byte[] expandedPrefix(Alg alg, byte[] seed, byte[] publicKey) {
        byte[] h = shake256(Bytes.concat(seed, new byte[]{(byte) alg.k(), (byte) alg.l()}), 128);
        byte[] out = new byte[128];
        System.arraycopy(h, 0, out, 0, 32);
        System.arraycopy(h, 96, out, 32, 32);
        System.arraycopy(shake256(publicKey, 64), 0, out, 64, 64);
        return out;
    }
}
