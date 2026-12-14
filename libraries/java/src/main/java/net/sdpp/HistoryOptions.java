package net.sdpp;

/**
 * Options for the key history builders {@link Sdpp#historyAdd}, {@link Sdpp#historyRetire} and
 * {@link Sdpp#historyRevoke}. Build with {@link #builder()}; {@link #defaults()} uses the current time, no endorser.
 * {@code historyRetire} and {@code historyRevoke} use only {@link #time()} and the endorser.
 */
public final class HistoryOptions {
    private final Long time;
    private final String endorser;
    private final SigningKey endorserKey;
    private final boolean root;
    private final Long notAfter;

    private HistoryOptions(Builder b) {
        this.time = b.time;
        this.endorser = b.endorser;
        this.endorserKey = b.endorserKey;
        this.root = b.root;
        this.notAfter = b.notAfter;
    }

    public static HistoryOptions defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The entry's time {@code t} in Unix seconds, or null for now. */
    public Long time() {
        return time;
    }

    /**
     * The selector of the active key that endorses the entry ({@code es=}), or null. Without an endorser, every entry
     * after the first is an unendorsed change, which verifiers and monitors flag.
     */
    public String endorser() {
        return endorser;
    }

    /** The private key of {@link #endorser()}, which signs {@code ob}, or null. */
    public SigningKey endorserKey() {
        return endorserKey;
    }

    /** Whether {@code historyAdd} adds a root key ({@code r=root}; default false). */
    public boolean root() {
        return root;
    }

    /** The retirement cutoff {@code na} of the key {@code historyAdd} adds, or null. */
    public Long notAfter() {
        return notAfter;
    }

    public static final class Builder {
        private Long time;
        private String endorser;
        private SigningKey endorserKey;
        private boolean root;
        private Long notAfter;

        private Builder() {
        }

        public Builder time(long unixSeconds) {
            this.time = unixSeconds;
            return this;
        }

        /** The selector and private key of an active key that endorses the entry. */
        public Builder endorser(String selector, SigningKey key) {
            this.endorser = selector;
            this.endorserKey = key;
            return this;
        }

        public Builder root(boolean root) {
            this.root = root;
            return this;
        }

        public Builder notAfter(long unixSeconds) {
            this.notAfter = unixSeconds;
            return this;
        }

        public HistoryOptions build() {
            return new HistoryOptions(this);
        }
    }
}
