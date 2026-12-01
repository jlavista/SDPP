package net.sdpp;

/** The file is not a supported container, or is outside the strict structural profile of its binding. */
public class SdppContainerException extends SdppFormatException {
    private static final long serialVersionUID = 1L;

    public SdppContainerException(String message) {
        super(message);
    }

    public SdppContainerException(String message, Throwable cause) {
        super(message, cause);
    }
}