package net.sdpp;

/** Key discovery through DNS or publisher HTTPS failed or disagreed. */
public class SdppDiscoveryException extends SdppException {
    private static final long serialVersionUID = 1L;

    public SdppDiscoveryException(String message) {
        super(message);
    }

    public SdppDiscoveryException(String message, Throwable cause) {
        super(message, cause);
    }
}