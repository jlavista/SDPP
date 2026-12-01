package net.sdpp;

/**
 * A validated RFC 3161 timestamp.
 *
 * @param time TSTInfo genTime in Unix seconds
 * @param authority human-readable subject of the TSA signing certificate
 */
public record TimestampProof(long time, String authority) {
}