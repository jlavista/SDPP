package net.sdpp;

import java.util.List;

/**
 * One parsed SDPP v1 record.
 *
 * @param domain signing domain ({@code d=})
 * @param selector key selector ({@code s=})
 * @param publicKey enclosed 32-byte Ed25519 public key ({@code p=})
 * @param time signing time in Unix seconds ({@code t=})
 * @param digest 32-byte SHA-256 content digest ({@code bh=})
 * @param signature 64-byte Ed25519 signature ({@code b=})
 * @param source decoded publisher-declared source URI ({@code u=}), or null
 * @param timestampTokens Base64 RFC 3161 tokens appended as {@code ; tst=}
 * @param unsigned signing input text through {@code b=}
 */
public record Record(String domain, String selector, byte[] publicKey, long time, byte[] digest, byte[] signature,
                     String source, List<String> timestampTokens, String unsigned) {
}