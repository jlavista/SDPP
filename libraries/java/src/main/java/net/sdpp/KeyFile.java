package net.sdpp;

/**
 * An unlocked private key file ({@link Sdpp#loadKeyFile(byte[], String)}): the key and the domain and selector it signs
 * for.
 */
public record KeyFile(String domain, String selector, SigningKey key) {
}
