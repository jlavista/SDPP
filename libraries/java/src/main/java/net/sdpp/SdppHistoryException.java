package net.sdpp;

/**
 * A key history error (the API's {@code HistoryError}): a {@link SdppFormatException} carrying the rule that failed,
 * {@link #code()} (for example {@code malformed}, {@code broken-chain}, {@code needs-root} or {@code not-active}),
 * and {@link #index()}, the 0-based index of the entry concerned or null.
 */
public class SdppHistoryException extends SdppFormatException {
    private static final long serialVersionUID = 1L;
    private final String code;
    private final Integer index;

    /** A {@code malformed} error without index. */
    public SdppHistoryException(String message) {
        this(message, "malformed", null);
    }

    public SdppHistoryException(String message, String code, Integer index) {
        super(message);
        this.code = code;
        this.index = index;
    }

    public SdppHistoryException(String message, Throwable cause) {
        super(message, cause);
        this.code = "malformed";
        this.index = null;
    }

    /** The failed rule, for example {@code malformed} or {@code broken-chain}. */
    public String code() {
        return code;
    }

    /** The 0-based entry index, or null. */
    public Integer index() {
        return index;
    }
}
