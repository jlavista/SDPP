package net.sdpp;

/**
 * RFC 3161 time evidence for one record.
 *
 * @param status {@code absent}, {@code not checked}, {@code untrusted} or {@code trusted}
 * @param tokens number of {@code tst=} tokens in the record
 * @param trustedTime earliest trusted genTime in Unix seconds, or null
 * @param authority TSA subject of the earliest trusted token, or null
 */
public record TimeEvidence(String status, int tokens, Long trustedTime, String authority) {
}