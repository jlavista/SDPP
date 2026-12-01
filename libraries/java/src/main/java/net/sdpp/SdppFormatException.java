package net.sdpp;

/** Malformed SDPP input: a record, sidecar framing, Base64, domain, URI or file structure is invalid. */
public class SdppFormatException extends SdppException {
    private static final long serialVersionUID = 1L;

    public SdppFormatException(String message) {
        super(message);
    }

    public SdppFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}