package net.sdpp;

import java.util.List;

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
                     TimeEvidence timeEvidence, List<String> resolvers, Witness.Assessment publicRecord) {
    public Result(String status, String reason, String domain, String selector, String algorithm, Long time, TimeEvidence timeEvidence) {
        this(status, reason, domain, selector, algorithm, time, timeEvidence, List.of(), null);
    }
    public List<Witness> witnesses() { return publicRecord == null ? List.of() : publicRecord.witnesses(); }
    public Long onRecordSince() { return publicRecord == null ? null : publicRecord.onRecordSince(); }
    public Long firstSeen() { return publicRecord == null ? null : publicRecord.firstSeen(); }
    /** True when the oldest matching copy is less than {@code threshold} seconds old: show a new-key warning. */
    public Boolean recent() { return publicRecord == null ? null : publicRecord.recent(); }
    public Long threshold() { return publicRecord == null ? null : publicRecord.threshold(); }
    public Integer minWitnesses() { return publicRecord == null ? null : publicRecord.minWitnesses(); }
    public String path() {
        return switch (status) {
            case Sdpp.VERIFIED_DNSSEC -> "dnssec";
            case Sdpp.VERIFIED_DNS -> "dns";
            case Sdpp.VERIFIED_PUBLIC_RECORD -> "dns+public-record";
            case Sdpp.VERIFIED_DNS_HTTPS -> "dns+https";
            default -> null;
        };
    }
}
