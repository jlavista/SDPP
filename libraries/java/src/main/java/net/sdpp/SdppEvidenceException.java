package net.sdpp;

/** An RFC 3161 timestamp token or exchange is unusable or untrusted. */
public class SdppEvidenceException extends SdppException {
    private static final long serialVersionUID = 1L;

    public SdppEvidenceException(String message) {
        super(message);
    }

    public SdppEvidenceException(String message, Throwable cause) {
        super(message, cause);
    }
}