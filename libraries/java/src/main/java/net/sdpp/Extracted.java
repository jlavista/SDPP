package net.sdpp;

/**
 * Result of {@link Sdpp#extractEmbedded}.
 *
 * @param format binding identifier, for example {@code png}
 * @param content the protected bytes C (the file without its SDPP block)
 * @param payload the embedded record lines (each ending in LF), or null if the file carries no SDPP block
 */
public record Extracted(String format, byte[] content, byte[] payload) {
}