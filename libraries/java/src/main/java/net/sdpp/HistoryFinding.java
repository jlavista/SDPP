package net.sdpp;

/**
 * One finding about a key history.
 *
 * @param index the 0-based entry index, or null
 * @param level {@code error}, {@code warning} or {@code note}
 * @param code the rule, for example {@code genesis}, {@code unendorsed}, {@code broken-chain} or {@code na-mismatch}
 * @param text a human-readable explanation (wording is free)
 * @param selector the selector concerned, set only by {@link Sdpp#compareHistoryDns}, else null
 */
public record HistoryFinding(Integer index, String level, String code, String text, String selector) {
    HistoryFinding(Integer index, String level, String code, String text) {
        this(index, level, code, text, null);
    }
}
