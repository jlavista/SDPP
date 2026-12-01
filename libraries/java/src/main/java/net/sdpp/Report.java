package net.sdpp;

import java.util.List;

/**
 * Result of {@link Sdpp#verify}.
 *
 * @param binding {@code detached} or the embedded format's binding identifier
 * @param records one result per record
 * @param keyLookups number of DNS key lookups performed
 * @param httpsLookups number of publisher HTTPS key fetches performed
 */
public record Report(String binding, List<Result> records, int keyLookups, int httpsLookups) {
    public Report {
        records = List.copyOf(records);
    }
}