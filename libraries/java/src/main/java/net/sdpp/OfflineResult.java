package net.sdpp;

/**
 * Per-record result of {@link Sdpp#verifyOffline}; says nothing about domain authorization.
 *
 * @param domain signing domain, or null if the record did not parse
 * @param selector selector, or null if the record did not parse
 * @param time signing time, or null if the record did not parse
 * @param valid true when the digest matches and the strict Ed25519 signature verifies with the enclosed key
 * @param reason human-readable explanation
 */
public record OfflineResult(String domain, String selector, Long time, boolean valid, String reason) {
}