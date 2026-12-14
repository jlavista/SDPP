package net.sdpp;

/**
 * A key as a valid key history records it ({@link HistoryReport#keys()}).
 *
 * @param selector the selector
 * @param algorithm the algorithm
 * @param keyFingerprint SHA-512 of the raw public key
 * @param publicKey the raw public key
 * @param root whether the key was added as a root key ({@code r=root})
 * @param added the index of its {@code add} entry
 * @param endorsedBy the endorser of its {@code add}, or null
 * @param anchor the unendorsed entry its endorsements trace back to: its own index when added without endorsement,
 *     otherwise the endorser's anchor
 * @param notAfter the retirement cutoff from its {@code add} or {@code retire}, or null
 * @param revoked the index of its {@code revoke} entry, or null
 */
public record HistoryKey(String selector, String algorithm, byte[] keyFingerprint, byte[] publicKey, boolean root,
                         int added, String endorsedBy, int anchor, Long notAfter, Integer revoked) {
    HistoryKey withNotAfter(long cutoff) {
        return new HistoryKey(selector, algorithm, keyFingerprint, publicKey, root, added, endorsedBy, anchor, cutoff,
                revoked);
    }

    HistoryKey withRevoked(int index) {
        return new HistoryKey(selector, algorithm, keyFingerprint, publicKey, root, added, endorsedBy, anchor, notAfter,
                index);
    }
}
