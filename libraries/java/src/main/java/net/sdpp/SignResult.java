package net.sdpp;

/**
 * Result of {@link Sdpp#signFile}.
 *
 * @param mode {@code embedded} or {@code detached}
 * @param format binding identifier when embedded, otherwise null
 * @param file the signed copy (embedded) or the unchanged original (detached)
 * @param sidecar the detached {@code .sdpp} sidecar bytes, or null when embedded
 */
public record SignResult(String mode, String format, byte[] file, byte[] sidecar) {
}