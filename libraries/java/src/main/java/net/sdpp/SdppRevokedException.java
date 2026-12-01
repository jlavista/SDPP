package net.sdpp;

/** DNS explicitly revokes the selector with an empty p= key. */
public class SdppRevokedException extends SdppDiscoveryException {
    private static final long serialVersionUID = 1L;

    public SdppRevokedException(String message) {
        super(message);
    }

    public SdppRevokedException(String message, Throwable cause) {
        super(message, cause);
    }
}