package net.sdpp;

import java.util.List;
import java.util.ArrayList;
import java.util.LinkedHashMap;

/**
 * Result of {@link Sdpp#verify}.
 *
 * @param binding {@code detached} or the embedded format's binding identifier
 * @param records one result per record
 * @param keyLookups number of DNS key lookups performed
 * @param httpsLookups number of publisher HTTPS key fetches performed
 * @param dnssecValidation resolver, caller, or null if no lookup was needed
 * @param resolver configured resolver name, only for built-in lookups
 */
public record Report(String binding, List<Result> records, int keyLookups, int httpsLookups,
                     String dnssecValidation, String resolver) {
    public Report(String binding, List<Result> records, int keyLookups, int httpsLookups) {
        this(binding, records, keyLookups, httpsLookups, null, null);
    }
    public Report {
        records = List.copyOf(records);
    }

    public record Group(String domain, List<Integer> records) {}
    public record Summary(List<String> states, List<Group> domains, boolean allRecordsVerified,
                          Boolean expectedDomainVerified, Boolean expectedDomainPresent, boolean mixedResults) {}

    private int priority(List<Integer> indices) {
        return indices.stream().mapToInt(i -> switch (records.get(i).status()) {
            case Sdpp.VERIFIED_DNSSEC, Sdpp.VERIFIED_DNS_HTTPS, Sdpp.VERIFIED_DNS, Sdpp.VERIFIED_PUBLIC_RECORD -> 0;
            case Sdpp.REVOKED -> 1;
            case Sdpp.INVALID -> 2;
            default -> 3;
        }).min().orElseThrow();
    }

    /** Group by canonical domain, keeping zero-based positions and the detailed results unchanged. */
    public Summary summary(String expectedDomain) {
        if (expectedDomain != null) Sdpp.dnsName(expectedDomain, "a");
        var groups = new LinkedHashMap<String, List<Integer>>();
        var states = new ArrayList<String>();
        boolean match = false;
        for (Result r : records) {
            groups.computeIfAbsent(r.domain(), ignored -> new ArrayList<>()).add(states.size());
            String state = switch (r.status()) {
                case Sdpp.VERIFIED_DNSSEC, Sdpp.VERIFIED_DNS_HTTPS, Sdpp.VERIFIED_DNS, Sdpp.VERIFIED_PUBLIC_RECORD -> "Verified";
                case Sdpp.REVOKED, Sdpp.INVALID -> "Not verified";
                case Sdpp.UNSIGNED -> "No signature";
                default -> "Could not check";
            };
            states.add(state);
            match |= expectedDomain != null && expectedDomain.equals(r.domain()) && state.equals("Verified");
        }
        return new Summary(List.copyOf(states), groups.entrySet().stream()
                .sorted(java.util.Comparator.comparingInt(e -> priority(e.getValue())))
                .map(e -> new Group(e.getKey(), List.copyOf(e.getValue()))).toList(), Sdpp.isVerified(this),
                expectedDomain == null ? null : match, expectedDomain == null ? null : groups.containsKey(expectedDomain),
                records.stream().map(Result::status).distinct().count() > 1);
    }
}