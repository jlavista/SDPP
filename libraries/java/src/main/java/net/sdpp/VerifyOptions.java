package net.sdpp;

import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;

/** Options for {@link Sdpp#verify} and {@link Sdpp#verifyOffline}. Build with {@link #builder()}. */
public final class VerifyOptions {
    @FunctionalInterface
    public interface HttpsFetcher {
        byte[] fetch(String domain, String selector, String ph);
    }

    private final byte[] sidecar;
    private final String filename;
    private final String resolver;
    private final List<X509Certificate> tsaRoots;
    final boolean publicTsaRoots;
    private final Set<String> algorithms;
    private final Function<String, Answer> lookupTxt;
    private final BiFunction<String, String, Answer> lookupProvider;
    private final Witness.Policy witness;
    private final HttpsFetcher fetchHttpsKey;

    private VerifyOptions(Builder b) {
        this.sidecar = b.sidecar == null ? null : b.sidecar.clone();
        this.filename = b.filename;
        this.resolver = b.resolver;
        this.tsaRoots = b.tsaRoots == null ? null : List.copyOf(b.tsaRoots);
        this.publicTsaRoots = b.publicTsaRoots;
        this.algorithms = b.algorithms == null ? null : Set.copyOf(b.algorithms);
        this.lookupTxt = b.lookupTxt;
        if (b.lookupProvider != null && b.lookupTxt != null) throw new IllegalArgumentException("Choose a single DNS hook");
        this.lookupProvider = b.lookupProvider;
        this.witness = b.witness;
        this.fetchHttpsKey = b.fetchHttpsKey;
    }

    public static VerifyOptions defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Detached sidecar bytes, or null to use the embedded signature. */
    public byte[] sidecar() {
        return sidecar == null ? null : sidecar.clone();
    }

    public String filename() {
        return filename;
    }

    /** Resolver name from {@link Sdpp#RESOLVERS}; default {@code cloudflare}. */
    public String resolver() {
        return resolver;
    }

    /** TSA trust anchors, or null to skip timestamp validation. */
    public List<X509Certificate> tsaRoots() {
        return tsaRoots;
    }

    /** Accepted algorithm names (local policy), or null for every supported algorithm. */
    public Set<String> algorithms() {
        return algorithms;
    }

    public Function<String, Answer> lookupTxt() {
        return lookupTxt;
    }

    public HttpsFetcher fetchHttpsKey() {
        return fetchHttpsKey;
    }

    public BiFunction<String, String, Answer> lookupProvider() { return lookupProvider; }
    public Witness.Policy witness() { return witness; }

    public static final class Builder {
        private BiFunction<String, String, Answer> lookupProvider;
        private Witness.Policy witness = Witness.Policy.defaults();

        /** The owner and operator ID; return null only if the transport is unavailable. */
        public Builder lookupProvider(BiFunction<String, String, Answer> hook) {
            this.lookupProvider = hook;
            return this;
        }

        public Builder witness(Witness.Policy policy) {
            this.witness = java.util.Objects.requireNonNull(policy);
            return this;
        }
        private byte[] sidecar;
        private String filename;
        private String resolver = "cloudflare";
        private List<X509Certificate> tsaRoots;
        private boolean publicTsaRoots;
        private Set<String> algorithms;
        private Function<String, Answer> lookupTxt;
        private HttpsFetcher fetchHttpsKey;

        private Builder() {
        }

        public Builder sidecar(byte[] sidecar) {
            this.sidecar = sidecar == null ? null : sidecar.clone();
            return this;
        }

        public Builder filename(String filename) {
            this.filename = filename;
            return this;
        }

        public Builder resolver(String resolver) {
            this.resolver = resolver;
            return this;
        }

        /** PEM bytes of independently trusted TSA roots, or null to skip timestamps. */
        public Builder tsaRoots(byte[] pem) {
            this.tsaRoots = pem == null ? null : Timestamps.loadRoots(pem);
            this.publicTsaRoots = false;
            return this;
        }

        /** The string {@code public} for {@link Sdpp#PUBLIC_TSA_ROOTS_PEM}, PEM text, or null to skip timestamps. */
        public Builder tsaRoots(String pemOrPublic) {
            if (pemOrPublic == null) {
                this.tsaRoots = null;
            } else if (pemOrPublic.equals("public")) {
                this.tsaRoots = Timestamps.publicRoots();
            } else {
                this.tsaRoots = Timestamps.loadRoots(pemOrPublic.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
            this.publicTsaRoots = "public".equals(pemOrPublic);
            return this;
        }

        /** Already loaded roots from {@link Sdpp#loadTsaRoots}, or null to skip timestamps. */
        public Builder tsaRoots(List<X509Certificate> roots) {
            if (roots != null && roots.isEmpty()) {
                throw new IllegalArgumentException("No TSA trust anchor supplied");
            }
            this.tsaRoots = roots;
            this.publicTsaRoots = false;
            return this;
        }

        /**
         * Local policy: the accepted algorithm names (default: both {@link Sdpp#ALGORITHMS}, or null). A record whose
         * algorithm is refused is {@code Unable to verify} with a reason containing {@code policy}, and no lookup.
         */
        public Builder algorithms(Collection<String> algorithms) {
            this.algorithms = algorithms == null ? null : new LinkedHashSet<>(algorithms);
            return this;
        }

        /** Test hook replacing the DoH TXT lookup for an owner name such as {@code key1._sdpp.example.org}. */
        public Builder lookupTxt(Function<String, Answer> lookupTxt) {
            this.lookupTxt = lookupTxt;
            return this;
        }

        /**
         * Explicitly permit publisher confirmation (off by default). The callback returns the body of
         * {@code https://<domain>/.well-known/sdpp/<hash-stem>.json}; throwing or returning null means unavailable.
         */
        public Builder fetchHttpsKey(HttpsFetcher fetchHttpsKey) {
            this.fetchHttpsKey = fetchHttpsKey;
            return this;
        }

        public VerifyOptions build() {
            return new VerifyOptions(this);
        }
    }
}
