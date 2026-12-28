package net.sdpp;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Internally consistent public file metadata, not evidence of authorization or key ownership.
 * {@code publicKeyBase64} is present only for a .pub file; its {@code ph} is computed from the decoded key.
 * An empty {@code ph} denotes a revocation; its filename and URL are unknown without the prior digest.
 */
public record PublishedKey(String domain, String selector, String algorithm, String ph, Long notAfter,
                           String publicKeyBase64) {
    private static final Pattern FILE = Pattern.compile(
            "v=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=([a-z][a-z0-9-]{0,31}); "
            + "(?:ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?|p=([A-Za-z0-9+/=]+))");

    enum Source { OFFLINE, ARCHIVE, CONFIRMATION }

    public boolean revoked() {
        return ph.isEmpty();
    }

    public String filename() {
        if (revoked()) return null;
        return Sdpp.keyFileStem(ph) + (publicKeyBase64 == null ? ".txt" : ".pub");
    }

    public String url() {
        if (revoked()) return null;
        return publicKeyBase64 == null ? Sdpp.httpsKeyUrl(domain, selector, ph) : Sdpp.publicKeyUrl(domain, selector, ph);
    }

    static PublishedKey parse(byte[] body, Source source) {
        if (body == null || body.length > (source == Source.OFFLINE ? 4096 : Core.MAX_HTTPS_KEY_FILE)) throw malformed();
        int end = body.length;
        if (end > 0 && body[end - 1] == '\n') {
            end--;
            if (source == Source.CONFIRMATION && end > 0 && body[end - 1] == '\r') end--;
        }
        var m = FILE.matcher(new String(body, 0, end, StandardCharsets.US_ASCII));
        if (!m.matches()) throw malformed();
        String domain = m.group(1), selector = m.group(2), algorithm = m.group(3), ph = m.group(4), raw = m.group(6);
        Long na = m.group(5) == null ? null : Long.valueOf(m.group(5));
        if (raw == null) {
            if (body.length > Core.MAX_HTTPS_KEY_FILE || (na != null && na > Core.MAX_TIME)) throw malformed();
        } else if (source != Source.OFFLINE || MlDsa.byName(algorithm) == null) {
            throw malformed();
        }
        try {
            Core.owner(domain, selector);
            if (raw != null) ph = Sdpp.keyFingerprint(Core.decode64(raw, MlDsa.byName(algorithm).publicKeyLength()));
            else if (ph != null) Core.decode64(ph, 64);
        } catch (SdppFormatException e) {
            throw new SdppFormatException("Malformed SDPP public key file", e);
        }
        return new PublishedKey(domain, selector, algorithm, ph == null ? "" : ph, na, raw);
    }

    private static SdppFormatException malformed() {
        return new SdppFormatException("Malformed SDPP public key file");
    }

    void requireActive() {
        if (revoked()) throw new SdppDiscoveryException("Public key file is a revocation, not an active key");
    }

    void check(String expectedDomain, String expectedSelector, String expectedAlgorithm, String expectedPh,
               String expectedFilename) {
        Core.owner(expectedDomain, expectedSelector);
        Core.decode64(expectedPh, 64);
        if (!domain.equals(expectedDomain)) throw new SdppDiscoveryException("Public key file domain mismatch");
        if (!selector.equals(expectedSelector)) throw new SdppDiscoveryException("Public key file selector mismatch");
        if (!algorithm.equals(expectedAlgorithm)) throw new SdppDiscoveryException("Public key file algorithm mismatch");
        requireActive();
        if (!ph.equals(expectedPh)) throw new SdppDiscoveryException("Public key hash mismatch");
        if (!filename().equals(expectedFilename)) throw new SdppDiscoveryException("Public key filename mismatch");
    }
}
