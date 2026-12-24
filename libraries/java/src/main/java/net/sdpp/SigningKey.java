package net.sdpp;

import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.Arrays;

/**
 * An ML-DSA-65 or ML-DSA-87 private key (FIPS 204), held as its algorithm and 32-byte seed. Create one with
 * {@link Sdpp#generateKey(String)}, {@link Sdpp#loadKeyFile(byte[], String)}, {@link Sdpp#loadPrivateKey(byte[], String)}
 * or {@link #fromSeed(String, byte[])}.
 */
public final class SigningKey {
    private final MlDsa.Alg alg;
    private final byte[] seed;
    private final PrivateKey privateKey;
    private final byte[] publicKey;

    SigningKey(MlDsa.Alg alg, byte[] seed) {
        if (seed == null || seed.length != MlDsa.SEED_LENGTH) {
            throw new IllegalArgumentException("An ML-DSA seed is 32 octets");
        }
        this.alg = alg;
        this.seed = seed.clone();
        KeyPair pair = MlDsa.keyPair(alg, this.seed);
        this.privateKey = pair.getPrivate();
        this.publicKey = MlDsa.rawPublic(pair.getPublic());
    }

    /**
     * The key for a 32-byte seed (FIPS 204 {@code ξ}).
     *
     * @param algorithm {@code mldsa87} or {@code mldsa65}; null means {@link Sdpp#DEFAULT_ALGORITHM}
     */
    public static SigningKey fromSeed(String algorithm, byte[] seed) {
        return new SigningKey(Keys.algorithm(algorithm), seed);
    }

    /** {@code mldsa87} or {@code mldsa65}. */
    public String algorithm() {
        return alg.name();
    }

    /** A copy of the 32-byte seed. */
    public byte[] seed() {
        return seed.clone();
    }

    /** The raw public key (2592 octets for ML-DSA-87, 1952 for ML-DSA-65). */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    MlDsa.Alg alg() {
        return alg;
    }

    /** Pure ML-DSA with an empty context; hedged unless {@code deterministic}. */
    byte[] sign(byte[] message, boolean deterministic) {
        return MlDsa.sign(privateKey, message, deterministic);
    }

    /** The JDK's PKCS#8 encoding of the key: the seed form, or the expanded key on JDKs before 25.0.4. */
    byte[] jdkEncoding() {
        return privateKey.getEncoded();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SigningKey k && alg == k.alg && MessageDigest.isEqual(seed, k.seed);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(publicKey);
    }

    @Override
    public String toString() {
        return "SigningKey[" + alg.name() + ", ph=" + Core.b64(Core.sha512(publicKey)) + "]";
    }
}
