package net.sdpp;

import java.util.Arrays;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** An Ed25519 private key, held as its 32-byte RFC 8032 seed. */
public final class SigningKey {
    private final byte[] seed;
    private final byte[] publicKey;

    SigningKey(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("An Ed25519 private key is a 32-byte seed");
        }
        this.seed = seed.clone();
        this.publicKey = new Ed25519PrivateKeyParameters(this.seed, 0).generatePublicKey().getEncoded();
    }

    /** Creates a key from a raw 32-byte seed. */
    public static SigningKey fromSeed(byte[] seed) {
        return new SigningKey(seed);
    }

    /** Returns a copy of the 32-byte private seed. */
    public byte[] seed() {
        return seed.clone();
    }

    /** Returns the raw 32-byte Ed25519 public key. */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    byte[] sign(byte[] message) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(seed, 0));
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SigningKey && Arrays.equals(seed, ((SigningKey) other).seed);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(publicKey);
    }

    @Override
    public String toString() {
        return "SigningKey[public=" + Core.b64(publicKey) + "]";
    }
}
