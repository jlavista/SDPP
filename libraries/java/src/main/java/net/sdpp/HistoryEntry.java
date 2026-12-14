package net.sdpp;

/**
 * One key history entry, checked on its own by {@link Sdpp#parseHistoryEntry(String)}.
 *
 * @param line the entry line, without LF
 * @param unsigned {@code U}: the line up to (not including) {@code ; pb=}, else up to {@code ; ob=}, else the line
 * @param event {@code add}, {@code retire} or {@code revoke}
 * @param domain the domain ({@code d=})
 * @param selector the selector of the key ({@code s=})
 * @param algorithm the key's algorithm ({@code a=})
 * @param keyFingerprint the decoded {@code ph}: SHA-512 of the raw public key
 * @param time the entry's Unix time ({@code t=})
 * @param notAfter the retirement cutoff ({@code na=}), or null
 * @param root whether the entry has {@code r=root}
 * @param prev the decoded {@code prev} (SHA-512 of the previous entry line), or null
 * @param endorser the endorsing selector ({@code es=}), or null
 * @param publicKey the raw public key of an {@code add} ({@code p=}), else null
 * @param endorsement the decoded {@code ob} signature, or null
 * @param digest SHA-512 of {@code line}: the {@code prev} of the next entry and the target of a {@code kh} pointer
 */
public record HistoryEntry(String line, String unsigned, String event, String domain, String selector,
                           String algorithm, byte[] keyFingerprint, long time, Long notAfter, boolean root,
                           byte[] prev, String endorser, byte[] publicKey, byte[] endorsement, byte[] digest) {
}
