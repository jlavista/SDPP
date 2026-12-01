package net.sdpp;

/**
 * Verification result for one record.
 *
 * @param status one of the exact status strings, for example {@code Verified (DNSSEC)}
 * @param reason human-readable explanation
 * @param domain signing domain, or null
 * @param selector selector, or null
 * @param time signing time in Unix seconds, or null
 * @param timeEvidence RFC 3161 evidence, or null when the record failed before authorization
 */
public record Result(String status, String reason, String domain, String selector, Long time, TimeEvidence timeEvidence) {
}