package net.sdpp;

/** A well-framed record uses an SDPP version this library does not implement (reported as Unable to verify). */
public class SdppUnsupportedException extends SdppException {
    private static final long serialVersionUID = 1L;

    public SdppUnsupportedException(String message) {
        super(message);
    }

    public SdppUnsupportedException(String message, Throwable cause) {
        super(message, cause);
    }
}