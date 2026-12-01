package net.sdpp;

/** Base class for every error raised by the SDPP library. */
public class SdppException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public SdppException(String message) {
        super(message);
    }

    public SdppException(String message, Throwable cause) {
        super(message, cause);
    }
}