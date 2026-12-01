package net.sdpp;

/** Options for the RFC 3161 functions. Build with {@link #builder()}. */
public final class TimestampOptions {
    private final String record;
    private final String filename;

    private TimestampOptions(Builder b) {
        this.record = b.record;
        this.filename = b.filename;
    }

    public static TimestampOptions defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** 1-based record number or {@code last}; default {@code 1}. */
    public String record() {
        return record;
    }

    /** File name of the target; a {@code .sdpp} suffix forces sidecar parsing, others route embedded formats. */
    public String filename() {
        return filename;
    }

    public static final class Builder {
        private String record = "1";
        private String filename;

        private Builder() {
        }

        public Builder record(int number) {
            this.record = Integer.toString(number);
            return this;
        }

        public Builder record(String numberOrLast) {
            this.record = numberOrLast;
            return this;
        }

        public Builder last() {
            this.record = "last";
            return this;
        }

        public Builder filename(String filename) {
            this.filename = filename;
            return this;
        }

        public TimestampOptions build() {
            return new TimestampOptions(this);
        }
    }
}
