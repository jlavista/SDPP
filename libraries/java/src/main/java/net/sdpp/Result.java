package net.sdpp;

/**
 * Verification result for one record.
 *
 * @param status one of the exact status strings, for example {@code Verified (DNSSEC)}
 * @param reason human-readable explanation
 * @param domain signing domain, or null when the record could not be parsed
 * @param selector selector, or null when the record could not be parsed
 * @param algorithm the record's {@code a=} value, or null when the record could not be parsed
 * @param time publisher-declared signing time in Unix seconds, or null when the record could not be parsed
 * @param timeEvidence RFC 3161 evidence, or null when the record failed before key authorization
 */
public record Result(String status, String reason, String domain, String selector, String algorithm, Long time,
                     TimeEvidence timeEvidence) {
}
