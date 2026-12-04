package net.sdpp;

/**
 * A well-framed record this library cannot evaluate: a future SDPP version, or a well-formed version 1 record whose
 * algorithm ({@code a=}) is not implemented. Reported as {@code Unable to verify}, with no key lookup.
 */
public class SdppUnsupportedException extends SdppException {
    private static final long serialVersionUID = 1L;
    private final transient Record record;

    public SdppUnsupportedException(String message) {
        this(message, (Record) null);
    }

    public SdppUnsupportedException(String message, Throwable cause) {
        super(message, cause);
        this.record = null;
    }

    /** An unsupported algorithm: {@code record} is the parsed (well-formed) record. */
    public SdppUnsupportedException(String message, Record record) {
        super(message);
        this.record = record;
    }

    /** The parsed record when the algorithm is unsupported, or null for an unsupported version. */
    public Record record() {
        return record;
    }
}
