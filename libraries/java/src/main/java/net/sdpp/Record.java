package net.sdpp;

import java.util.List;

/**
 * One parsed SDPP version 1 record.
 *
 * @param algorithm signature algorithm ({@code a=}), for example {@code mldsa87}
 * @param domain signing domain ({@code d=})
 * @param selector key selector ({@code s=})
 * @param publicKey enclosed raw ML-DSA public key ({@code p=})
 * @param time publisher-declared signing time in Unix seconds ({@code t=})
 * @param digest 64-byte SHA-512 content digest ({@code bh=})
 * @param signature ML-DSA signature ({@code b=})
 * @param source decoded publisher-declared source URI ({@code u=}), or null
 * @param timestampTokens Base64 RFC 3161 tokens appended as {@code ; tst=}
 * @param unsigned record text through {@code "; b="} (the {@code R} of the signing input)
 */
public record Record(String algorithm, String domain, String selector, byte[] publicKey, long time, byte[] digest,
                     byte[] signature, String source, List<String> timestampTokens, String unsigned) {
    public Record {
        timestampTokens = List.copyOf(timestampTokens);
    }
}
