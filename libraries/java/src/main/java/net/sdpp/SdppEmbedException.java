package net.sdpp;

/** A file carries an embedded SDPP block that is malformed, duplicated or misplaced (reported as Invalid). */
public class SdppEmbedException extends SdppFormatException {
    private static final long serialVersionUID = 1L;

    public SdppEmbedException(String message) {
        super(message);
    }

    public SdppEmbedException(String message, Throwable cause) {
        super(message, cause);
    }
}