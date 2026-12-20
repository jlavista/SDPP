package net.sdpp;

/**
 * A validated RFC 3161 timestamp.
 *
 * @param time TSTInfo genTime in Unix seconds
 * @param authority human-readable subject of the TSA signing certificate
 * @param notAfter earliest notAfter in the validated certification path (signer through trust anchor), in Unix
 *                 seconds
 * @param anchorSha256 SHA-256 of the actual trust anchor DER, in lowercase hex
 * @param trustSource built-in or user-supplied
 * @param trustVersion version of the built-in trust list, otherwise null
 */
public record TimestampProof(long time, String authority, long notAfter, String anchorSha256,
                             String trustSource, String trustVersion) {
    public TimestampProof(long time, String authority, long notAfter) {
        this(time, authority, notAfter, null, null, null);
    }
}
