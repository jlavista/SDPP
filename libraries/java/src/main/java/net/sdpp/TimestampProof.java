package net.sdpp;

/**
 * A validated RFC 3161 timestamp.
 *
 * @param time TSTInfo genTime in Unix seconds
 * @param authority human-readable subject of the TSA signing certificate
 * @param notAfter earliest notAfter in the validated certification path (signer through trust anchor), in Unix
 *                 seconds
 */
public record TimestampProof(long time, String authority, long notAfter) {
}
