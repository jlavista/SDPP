package net.sdpp;

/** A signed file's content is outside its binding's supported profile (reported as Unable to verify). */
public class SdppProfileException extends SdppEmbedException {
    private static final long serialVersionUID = 1L;

    public SdppProfileException(String message) {
        super(message);
    }

    public SdppProfileException(String message, Throwable cause) {
        super(message, cause);
    }
}