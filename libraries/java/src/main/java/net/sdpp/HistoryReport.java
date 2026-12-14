package net.sdpp;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The result of {@link Sdpp#verifyHistory} or {@link Sdpp#readHistory}.
 *
 * @param domain the domain whose history was checked
 * @param entries the entries accepted, in order (none after the first error)
 * @param keys the keys by selector, in order of addition
 * @param findings the findings, in order
 */
public record HistoryReport(String domain, List<HistoryEntry> entries, Map<String, HistoryKey> keys,
                            List<HistoryFinding> findings) {
    public HistoryReport {
        entries = List.copyOf(entries);
        keys = Collections.unmodifiableMap(new LinkedHashMap<>(keys));
        findings = List.copyOf(findings);
    }

    /** True when the history has no error. */
    public boolean valid() {
        return error() == null;
    }

    /** The first error finding, or null. */
    public HistoryFinding error() {
        for (HistoryFinding f : findings) {
            if ("error".equals(f.level())) {
                return f;
            }
        }
        return null;
    }
}
