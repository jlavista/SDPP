package net.sdpp;

import java.util.function.Consumer;
import java.util.List;

/**
 * Options for the signing functions. Build with {@link #builder()}; {@link #defaults()} uses the current time.
 */
public final class SignOptions {
    private final String source;
    private final Long time;
    private final String filename;
    private final byte[] existingSidecar;
    private final Boolean embed;
    private final boolean deterministic;
    private final Consumer<String> warn;
    private final String historyPointer;
    private final List<String> witnessPointers;

    private SignOptions(Builder b) {
        this.source = b.source;
        this.time = b.time;
        this.filename = b.filename;
        this.existingSidecar = b.existingSidecar == null ? null : b.existingSidecar.clone();
        this.embed = b.embed;
        this.deterministic = b.deterministic;
        this.warn = b.warn;
        this.historyPointer = b.historyPointer;
        this.witnessPointers = List.copyOf(b.witnessPointers);
    }

    public static SignOptions defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Absolute HTTP(S) URI stored as {@code u=}, or null. */
    public String source() {
        return source;
    }

    /** Signing time in Unix seconds, or null for now. */
    public Long time() {
        return time;
    }

    /** File name used only to route text formats ({@code .html}, {@code .js}, {@code .css}, {@code .json}). */
    public String filename() {
        return filename;
    }

    /** Existing detached sidecar whose lines are kept (co-signature), or null. */
    public byte[] existingSidecar() {
        return existingSidecar == null ? null : existingSidecar.clone();
    }

    /** Embedding is enabled by default except for JS, CSS and JSON, which require explicit {@code embed(true)}. */
    public boolean embed() {
        return !Boolean.FALSE.equals(embed);
    }

    boolean embedFor(String binding) {
        return embed != null ? embed : !"js".equals(binding) && !"css".equals(binding) && !"json".equals(binding);
    }

    /**
     * Whether to use FIPS 204 deterministic ML-DSA signing (default false: hedged, with fresh randomness). Meant for
     * reproducible test vectors; both forms verify identically.
     */
    public boolean deterministic() {
        return deterministic;
    }

    /**
     * Receives the warnings of {@code signFolder} (why a supported file was signed in a sidecar instead of embedded),
     * or null (the default) to print them to standard error as {@code warning: <message>}.
     */
    public Consumer<String> warn() {
        return warn;
    }

    /**
     * The signer's key history pointer ({@link Sdpp#historyPointer(java.util.List)}), appended to every new record as
     * the unsigned evidence field {@code ; kh=<value>} after {@code b=}, or null (the default) for none. Signing fails
     * with {@link IllegalArgumentException} unless it is canonical padded Base64 of 64 octets. Like all evidence it is
     * not signed and never changes a verification result.
     */
    public String historyPointer() {
        return historyPointer;
    }

    long timeOrNow() {
        return time != null ? time : System.currentTimeMillis() / 1000L;
    }

    public List<String> witnessPointers() { return witnessPointers; }

    public static final class Builder {
        private List<String> witnessPointers = List.of();

        public Builder witnessPointers(List<String> values) {
            this.witnessPointers = List.copyOf(values);
            return this;
        }
        private String source;
        private Long time;
        private String filename;
        private byte[] existingSidecar;
        private Boolean embed;
        private boolean deterministic;
        private Consumer<String> warn;
        private String historyPointer;

        private Builder() {
        }

        public Builder source(String source) {
            this.source = source;
            return this;
        }

        public Builder time(long unixSeconds) {
            this.time = unixSeconds;
            return this;
        }

        public Builder filename(String filename) {
            this.filename = filename;
            return this;
        }

        public Builder existingSidecar(byte[] sidecar) {
            this.existingSidecar = sidecar == null ? null : sidecar.clone();
            return this;
        }

        public Builder embed(boolean embed) {
            this.embed = embed;
            return this;
        }

        public Builder deterministic(boolean deterministic) {
            this.deterministic = deterministic;
            return this;
        }

        public Builder warn(Consumer<String> warn) {
            this.warn = warn;
            return this;
        }

        public Builder historyPointer(String historyPointer) {
            this.historyPointer = historyPointer;
            return this;
        }

        public SignOptions build() {
            return new SignOptions(this);
        }
    }
}
