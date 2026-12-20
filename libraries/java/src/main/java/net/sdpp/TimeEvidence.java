package net.sdpp;

import java.util.List;

/**
 * RFC 3161 time evidence for one record.
 *
 * @param status {@code absent}, {@code not checked}, {@code untrusted} or {@code trusted} (at least one direct
 *               token passes)
 * @param tokens number of {@code tst=} fields in the record
 * @param trustedTime original time: genTime of the earliest passing direct token in Unix seconds, or null
 * @param authority TSA of {@code trustedTime}, or null
 * @param renewedTime genTime of the latest passing renewal token in Unix seconds, or null
 * @param renewedAuthority TSA of {@code renewedTime}, or null
 * @param renewBefore earliest certificate notAfter in the validated path of the latest passing token in Unix
 *                    seconds (advisory), or null
 * @param accuracyMs uncertainty of the earliest trusted direct token in milliseconds, or null if absent
 * @param warnings ignored tokens, such as a renewal earlier than the token it covers
 * @param proofs accepted tokens in wire order, numbered from one
 */
public record TimeEvidence(String status, int tokens, Long trustedTime, String authority, Long renewedTime,
                           String renewedAuthority, Long renewBefore, List<String> warnings, Double accuracyMs,
                           List<Proof> proofs) {
    public record Proof(int token, boolean renewal, long time, String authority, String anchorSha256,
                        String trustSource, String trustVersion) {}

    public TimeEvidence(String status, int tokens, Long trustedTime, String authority, Long renewedTime,
                        String renewedAuthority, Long renewBefore, List<String> warnings, Double accuracyMs) {
        this(status, tokens, trustedTime, authority, renewedTime, renewedAuthority, renewBefore, warnings, accuracyMs, List.of());
    }

    public TimeEvidence(String status, int tokens, Long trustedTime, String authority, Long renewedTime,
                        String renewedAuthority, Long renewBefore, List<String> warnings) {
        this(status, tokens, trustedTime, authority, renewedTime, renewedAuthority, renewBefore, warnings, null);
    }

    public TimeEvidence {
        warnings = List.copyOf(warnings);
        proofs = List.copyOf(proofs);
    }
}
