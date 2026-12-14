package net.sdpp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The optional key history (draft "Optional Key History", API.md section 6): an append-only list of entries, one per
 * key addition, retirement or revocation, each signed with ML-DSA and linked to the previous entry by SHA-512. Nothing
 * here changes an SDPP verification result; only {@link Doh#fetchHistory} uses the network.
 */
final class KeyHistory {
    static final String ENTRY_VERSION = "SDPPKH1";
    static final int MAX_ENTRIES = 2048;
    static final int MAX_HISTORY = 16777216;
    static final String DIRECTORY = "/.well-known/sdpp/history/";
    static final String POP = "pop";
    static final String ENDORSE = "endorse";

    private static final String HASH = "[A-Za-z0-9+/]{86}==";
    private static final String B64 = "[A-Za-z0-9+/]+={0,2}";
    private static final String TIME = "0|[1-9][0-9]{0,11}";
    private static final String LDH = "[a-z0-9-]+";
    private static final Pattern ENTRY = Pattern.compile(
            "v=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=(" + LDH + "); a=([a-z][a-z0-9-]{0,31}); ph=("
            + HASH + "); t=(" + TIME + ")(?:; na=(" + TIME + "))?(?:; r=(root))?(?:; prev=(" + HASH + "))?(?:; es=("
            + LDH + "))?(?:; p=(" + B64 + "))?(?:; pb=(" + B64 + "))?(?:; ob=(" + B64 + "))?");
    private static final Pattern PRINTABLE = Pattern.compile("[ -~]+");

    private KeyHistory() {
    }

    // ---- locations ----

    private static void checkDomain(String domain) {
        if (domain == null) {
            throw new SdppFormatException("Invalid domain or selector");
        }
        Core.owner(domain, "a");
    }

    static String url(String domain) {
        checkDomain(domain);
        return "https://" + domain + DIRECTORY + "entries.txt";
    }

    static String submitterUrl(String domain) {
        checkDomain(domain);
        return "https://" + domain + DIRECTORY + "submitter.pub";
    }

    static String proofUrl(String domain, int index) {
        checkDomain(domain);
        if (index < 0 || index >= MAX_ENTRIES) {
            throw new IllegalArgumentException("Entry index must be an integer from 0 to " + (MAX_ENTRIES - 1));
        }
        return "https://" + domain + DIRECTORY + index + ".proof";
    }

    // ---- entries ----

    static byte[] signingInput(String role, String unsigned) {
        if (!POP.equals(role) && !ENDORSE.equals(role)) {
            throw new IllegalArgumentException("The role is pop or endorse");
        }
        if (unsigned == null || !isAscii(unsigned)) {
            throw new IllegalArgumentException("U is ASCII text");
        }
        return ("SDPP1-KH\0" + role + "\0" + unsigned).getBytes(StandardCharsets.US_ASCII);
    }

    static HistoryEntry parseEntry(String line) {
        try {
            return parse(line);
        } catch (SdppHistoryException e) {
            throw e;
        } catch (SdppFormatException e) {
            throw new SdppHistoryException(e.getMessage(), e);
        }
    }

    private static HistoryEntry parse(String line) {
        if (line == null || line.length() > Core.MAX_LINE) {
            throw new SdppHistoryException("Entry missing or longer than 131072 octets");
        }
        Matcher m = ENTRY.matcher(line);
        if (!m.matches()) {
            throw new SdppHistoryException("Malformed key history entry");
        }
        String event = m.group(1);
        String domain = m.group(2);
        String selector = m.group(3);
        String algorithm = m.group(4);
        String root = m.group(8);
        String prev = m.group(9);
        String es = m.group(10);
        String p = m.group(11);
        String pb = m.group(12);
        String ob = m.group(13);
        Core.owner(domain, selector);
        if (es != null) {
            Core.owner(domain, es);
        }
        MlDsa.Alg alg = MlDsa.byName(algorithm);
        if (alg == null) {
            throw new SdppHistoryException("Unsupported algorithm " + algorithm);
        }
        long when = Long.parseLong(m.group(6));
        Long cutoff = m.group(7) == null ? null : Long.valueOf(m.group(7));
        if (when > Core.MAX_TIME || (cutoff != null && cutoff > Core.MAX_TIME)) {
            throw new SdppHistoryException("Time out of range");
        }
        if ((es == null) != (ob == null)) {
            throw new SdppHistoryException("es and ob must appear together");
        }
        String unsigned = pb != null ? line.substring(0, m.start(12) - 5)
                : ob != null ? line.substring(0, m.start(13) - 5) : line;
        byte[] fingerprint = Core.decode64(m.group(5), 64);
        byte[] publicKey = null;
        if (event.equals("add")) {
            if (p == null || pb == null) {
                throw new SdppHistoryException("An add entry needs p and pb");
            }
            if (selector.equals(es)) {
                throw new SdppHistoryException("A key cannot endorse its own addition");
            }
            publicKey = Core.decode64(p, alg.publicKeyLength());
            if (!MessageDigest.isEqual(Core.sha512(publicKey), fingerprint)) {
                throw new SdppHistoryException("ph is not the SHA-512 of p");
            }
            if (!MlDsa.verify(alg, publicKey, signingInput(POP, unsigned), Core.decode64(pb, alg.signatureLength()))) {
                throw new SdppHistoryException("The proof of possession (pb) does not verify");
            }
        } else if (root != null || p != null || pb != null) {
            throw new SdppHistoryException("A " + event + " entry has no r, p or pb");
        } else if (event.equals("retire") != (cutoff != null)) {
            throw new SdppHistoryException("A retire entry needs na, and a revoke entry has none");
        }
        return new HistoryEntry(line, unsigned, event, domain, selector, algorithm, fingerprint, when, cutoff,
                root != null, prev == null ? null : Core.decode64(prev, 64), es, publicKey,
                ob == null ? null : Core.decode64(ob), Core.sha512(line.getBytes(StandardCharsets.US_ASCII)));
    }

    static List<String> split(String text) {
        if (text == null) {
            throw new IllegalArgumentException("Expected key history text");
        }
        if (!isAscii(text)) {
            throw new SdppHistoryException("A key history is printable ASCII");
        }
        return split(text.getBytes(StandardCharsets.US_ASCII));
    }

    static List<String> split(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Expected key history bytes");
        }
        if (data.length == 0) {
            return List.of();
        }
        if (data.length > MAX_HISTORY) {
            throw new SdppHistoryException("The key history exceeds " + MAX_HISTORY + " octets");
        }
        if (data[data.length - 1] != '\n') {
            throw new SdppHistoryException("Every key history entry must end in LF");
        }
        int count = 0;
        for (byte b : data) {
            if (b == '\n') {
                count++;
            }
        }
        if (count > MAX_ENTRIES) {
            throw new SdppHistoryException("The key history has more than " + MAX_ENTRIES + " entries");
        }
        List<String> lines = new ArrayList<>(count);
        int start = 0;
        for (int i = 0; i < data.length; i++) {
            if (data[i] != '\n') {
                continue;
            }
            boolean ok = i > start && i - start <= Core.MAX_LINE;
            for (int j = start; ok && j < i; j++) {
                ok = data[j] >= 0x20 && data[j] <= 0x7e;
            }
            if (!ok) {
                throw new SdppHistoryException("Empty line, line over 131072 octets, or octet outside printable ASCII");
            }
            lines.add(new String(data, start, i - start, StandardCharsets.US_ASCII));
            start = i + 1;
        }
        return List.copyOf(lines);
    }

    // ---- verification ----

    /** The mutable state of {@link #verify}, frozen into a {@link HistoryReport} at the end. */
    private static final class State {
        final String domain;
        final List<HistoryEntry> entries = new ArrayList<>();
        final Map<String, HistoryKey> keys = new LinkedHashMap<>();
        final List<HistoryFinding> findings = new ArrayList<>();

        State(String domain) {
            this.domain = domain;
        }

        HistoryReport report() {
            return new HistoryReport(domain, entries, keys, findings);
        }
    }

    static HistoryReport verify(List<String> lines, String domain) {
        checkDomain(domain);
        List<String> all = new ArrayList<>(lines);
        State state = new State(domain);
        if (all.size() > MAX_ENTRIES) {
            state.findings.add(new HistoryFinding(MAX_ENTRIES, "error", "malformed",
                    "The key history has more than " + MAX_ENTRIES + " entries"));
            return state.report();
        }
        if (all.isEmpty()) {
            state.findings.add(new HistoryFinding(null, "error", "empty", "The key history has no entries"));
            return state.report();
        }
        HistoryEntry previous = null;
        for (int i = 0; i < all.size(); i++) {
            HistoryEntry entry;
            try {
                entry = parseEntry(all.get(i));
                apply(state, i, entry, previous);
            } catch (SdppHistoryException e) {
                state.findings.add(new HistoryFinding(i, "error", e.code(), e.getMessage()));
                return state.report();
            }
            state.entries.add(entry);
            previous = entry;
        }
        return state.report();
    }

    static HistoryReport read(byte[] data, String domain) {
        List<String> lines;
        try {
            lines = split(data);
        } catch (SdppHistoryException e) {
            checkDomain(domain);
            return new HistoryReport(domain, List.of(), Map.of(),
                    List.of(new HistoryFinding(null, "error", "malformed", e.getMessage())));
        }
        return verify(lines, domain);
    }

    private static void apply(State state, int i, HistoryEntry entry, HistoryEntry previous) {
        if (!entry.domain().equals(state.domain)) {
            throw new SdppHistoryException("The entry is for " + entry.domain() + ", not " + state.domain,
                    "wrong-domain", null);
        }
        if (previous == null) {
            if (!entry.event().equals("add") || entry.prev() != null || entry.endorser() != null) {
                throw new SdppHistoryException("The first entry must add a key, without prev or an endorsement",
                        "bad-genesis", null);
            }
            state.findings.add(new HistoryFinding(i, "note", "genesis",
                    entry.selector() + " is the first key, trusted on first use"));
        } else if (entry.prev() == null || !MessageDigest.isEqual(entry.prev(), previous.digest())) {
            throw new SdppHistoryException("prev is not the SHA-512 of the previous entry", "broken-chain", null);
        } else if (entry.time() < previous.time()) {
            throw new SdppHistoryException("t is earlier than the previous entry's t", "time-reversal", null);
        }
        Map<String, HistoryKey> active = new LinkedHashMap<>();
        for (HistoryKey key : state.keys.values()) {
            if (key.revoked() == null) {
                active.put(key.selector(), key);
            }
        }
        if (entry.endorser() != null) {
            HistoryKey endorser = active.get(entry.endorser());
            if (endorser == null) {
                throw new SdppHistoryException("The endorser " + entry.endorser() + " is not an active key",
                        "bad-endorser", null);
            }
            List<String> roots = new ArrayList<>();
            for (HistoryKey key : active.values()) {
                if (key.root()) {
                    roots.add(key.selector());
                }
            }
            boolean ownChange = !entry.event().equals("add") && entry.endorser().equals(entry.selector());
            if (!roots.isEmpty() && !endorser.root() && !ownChange) {
                throw new SdppHistoryException("While a root key is active, only a root key ("
                        + String.join(", ", roots) + ") endorses", "needs-root", null);
            }
            MlDsa.Alg alg = MlDsa.byName(endorser.algorithm());
            if (!MlDsa.verify(alg, endorser.publicKey(), signingInput(ENDORSE, entry.unsigned()),
                    entry.endorsement())) {
                throw new SdppHistoryException("The endorsement by " + entry.endorser() + " does not verify",
                        "bad-endorsement", null);
            }
        } else if (previous != null) {
            state.findings.add(new HistoryFinding(i, "warning", "unendorsed",
                    "Unendorsed " + entry.event() + " of " + entry.selector() + ": no active key approved it"));
        }
        HistoryKey key = state.keys.get(entry.selector());
        if (entry.event().equals("add")) {
            if (key != null) {
                throw new SdppHistoryException("The selector " + entry.selector()
                        + " was already added; selectors are never reused", "reused-selector", null);
            }
            int anchor = entry.endorser() == null ? i : active.get(entry.endorser()).anchor();
            state.keys.put(entry.selector(), new HistoryKey(entry.selector(), entry.algorithm(),
                    entry.keyFingerprint(), entry.publicKey(), entry.root(), i, entry.endorser(), anchor,
                    entry.notAfter(), null));
            return;
        }
        if (key == null || key.revoked() != null) {
            throw new SdppHistoryException(entry.selector() + " is not an active key", "not-active", null);
        }
        if (!key.algorithm().equals(entry.algorithm())
                || !MessageDigest.isEqual(key.keyFingerprint(), entry.keyFingerprint())) {
            throw new SdppHistoryException("a or ph differs from the key added for " + entry.selector(), "wrong-key",
                    null);
        }
        if (entry.event().equals("retire")) {
            if (key.notAfter() != null) {
                throw new SdppHistoryException(entry.selector() + " already has a retirement cutoff",
                        "already-retired", null);
            }
            state.keys.put(entry.selector(), key.withNotAfter(entry.notAfter()));
        } else {
            state.keys.put(entry.selector(), key.withRevoked(i));
        }
    }

    // ---- summary ----

    private static String date(long when) {
        return LocalDate.ofEpochDay(Math.floorDiv(when, 86400L)).toString();
    }

    private static String count(int n) {
        return n == 1 ? "1 entry" : n + " entries";
    }

    static String keySummary(HistoryReport report, String selector, byte[] publicKey) {
        HistoryFinding error = report.error();
        if (error != null) {
            String where = error.index() == null ? "" : " at entry #" + error.index();
            return "Key history: INVALID" + where + " (" + error.code() + ")";
        }
        HistoryKey key = selector == null ? null : report.keys().get(selector);
        if (key == null) {
            return "Key history: WARNING, " + selector + " is not in the key history of " + report.domain();
        }
        if (publicKey == null || !MessageDigest.isEqual(key.keyFingerprint(), Core.sha512(publicKey))) {
            return "Key history: WARNING, this is not the key the history records for " + selector;
        }
        String how;
        if (key.added() == 0) {
            how = "first key, trusted on first use";
        } else if (key.anchor() == key.added()) {
            how = "WARNING: unendorsed change";
        } else if (key.anchor() != 0) {
            how = "endorsed by " + key.endorsedBy() + ", but WARNING: that traces back to the unendorsed entry #"
                    + key.anchor();
        } else {
            how = "endorsed by " + key.endorsedBy();
        }
        List<String> parts = new ArrayList<>();
        parts.add("Key history: " + selector + " added " + date(report.entries().get(key.added()).time()) + ", "
                + how);
        if (key.root()) {
            parts.add("WARNING: this is a root key, which must not sign content");
        }
        if (key.notAfter() != null) {
            parts.add("retired from " + date(key.notAfter()));
        }
        if (key.revoked() != null) {
            HistoryEntry revoke = report.entries().get(key.revoked());
            parts.add("revoked " + date(revoke.time()) + (revoke.endorser() == null ? " (WARNING: unendorsed)" : ""));
        }
        long unendorsed = report.findings().stream().filter(f -> "unendorsed".equals(f.code())).count();
        parts.add(count(report.entries().size()) + (unendorsed > 0 ? ", " + unendorsed + " unendorsed" : ""));
        return String.join("; ", parts);
    }

    // ---- monitoring ----

    static List<HistoryFinding> compareDns(HistoryReport report, Map<String, String> dns) {
        if (!report.valid()) {
            return List.of();
        }
        List<HistoryFinding> found = new ArrayList<>();
        TreeSet<String> selectors = new TreeSet<>(dns.keySet());
        for (HistoryKey key : report.keys().values()) {
            if (key.revoked() == null && !key.root()) {
                selectors.add(key.selector());
            }
        }
        for (String selector : selectors) {
            String txt = dns.get(selector);
            HistoryKey key = report.keys().get(selector);
            if (txt == null) {
                if (key != null && key.revoked() == null && !key.root()) {
                    found.add(warning(selector, "missing-from-dns",
                            selector + " is active in the history but has no key record"));
                }
                continue;
            }
            Matcher m = Core.KEY_RECORD.matcher(txt);
            boolean ok = m.matches();
            byte[] ph = null;
            Long cutoff = null;
            if (ok) {
                try {
                    if (m.group(2) != null) {
                        ph = Core.decode64(m.group(2), 64);
                    }
                    if (m.group(3) != null) {
                        cutoff = Long.valueOf(m.group(3));
                        ok = cutoff <= Core.MAX_TIME;
                    }
                } catch (SdppFormatException e) {
                    ok = false;
                }
            }
            if (!ok) {
                found.add(warning(selector, "malformed-dns", "The key record of " + selector + " is malformed"));
            } else if (key == null) {
                if (ph != null) {
                    found.add(warning(selector, "not-in-history",
                            "DNS publishes a key for " + selector + ", which the history lacks"));
                }
            } else if (ph == null) {
                if (key.revoked() == null) {
                    found.add(warning(selector, "revocation-not-logged",
                            selector + " is revoked in DNS but not in the history"));
                }
            } else if (key.revoked() != null) {
                found.add(warning(selector, "revoked-key-in-dns",
                        selector + " is revoked in the history but still published"));
            } else if (!m.group(1).equals(key.algorithm()) || !Arrays.equals(ph, key.keyFingerprint())) {
                found.add(warning(selector, "dns-key-changed",
                        "DNS publishes a different key for " + selector + " than the history"));
            } else if (key.root()) {
                found.add(warning(selector, "root-key-in-dns",
                        "The root key " + selector + " is published in DNS; keep it offline"));
            } else if (!Objects.equals(cutoff, key.notAfter())) {
                found.add(warning(selector, "na-mismatch",
                        "DNS and the history disagree on the retirement cutoff of " + selector));
            }
        }
        return List.copyOf(found);
    }

    private static HistoryFinding warning(String selector, String code, String text) {
        return new HistoryFinding(null, "warning", code, text, selector);
    }

    static List<List<String>> findForks(List<String> lines) {
        Map<String, TreeSet<String>> groups = new LinkedHashMap<>();
        for (String line : lines) {
            HistoryEntry entry = parseEntry(line);
            String group = entry.domain() + "\0" + (entry.prev() == null ? "" : Core.b64(entry.prev()));
            groups.computeIfAbsent(group, k -> new TreeSet<>()).add(line);
        }
        List<List<String>> out = new ArrayList<>();
        for (TreeSet<String> group : groups.values()) {
            if (group.size() > 1) {
                out.add(List.copyOf(group));
            }
        }
        return List.copyOf(out);
    }

    static Integer divergence(List<String> pinned, List<String> current) {
        for (int i = 0; i < pinned.size(); i++) {
            if (i >= current.size() || !Objects.equals(current.get(i), pinned.get(i))) {
                return i;
            }
        }
        return null;
    }

    static byte[] logMessage(String line) {
        if (line == null || line.length() > Core.MAX_LINE || !PRINTABLE.matcher(line).matches()) {
            throw new IllegalArgumentException("Expected a key history entry line");
        }
        try {
            return MessageDigest.getInstance("SHA-256").digest(line.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- the kh evidence field ----

    static String pointer(List<String> lines) {
        if (lines == null || lines.isEmpty()) {
            throw new IllegalArgumentException("An empty key history has no newest entry");
        }
        String last = lines.get(lines.size() - 1);
        if (last == null || !isAscii(last)) {
            throw new IllegalArgumentException("Expected a key history entry line");
        }
        return Core.b64(Core.sha512(last.getBytes(StandardCharsets.US_ASCII)));
    }

    static List<HistoryFinding> checkPointer(HistoryReport report, Record record) {
        List<String> values = new ArrayList<>();
        for (Map.Entry<String, String> field : record.evidence()) {
            if (field.getKey().equals("kh")) {
                values.add(field.getValue());
            }
        }
        if (values.isEmpty() || !report.valid() || !record.domain().equals(report.domain())) {
            return List.of();
        }
        if (values.size() > 1) {
            return List.of(new HistoryFinding(null, "warning", "pointer-ambiguous",
                    "The record has more than one kh pointer; all are ignored"));
        }
        byte[] digest;
        try {
            digest = Core.decode64(values.get(0), 64);
        } catch (SdppFormatException e) {
            return List.of(new HistoryFinding(null, "warning", "pointer-malformed",
                    "The kh pointer is not a SHA-512 entry hash"));
        }
        int j = -1;
        for (int i = 0; i < report.entries().size(); i++) {
            if (MessageDigest.isEqual(report.entries().get(i).digest(), digest)) {
                j = i;
                break;
            }
        }
        if (j < 0) {
            return List.of(new HistoryFinding(null, "warning", "pointer-not-found",
                    "The kh pointer matches no entry: the history was rewritten or the pointer altered"));
        }
        List<HistoryFinding> found = new ArrayList<>();
        found.add(new HistoryFinding(j, "note", "pointer-found",
                "The record claims to have been signed when the history had " + count(j + 1)));
        HistoryKey key = report.keys().get(record.selector());
        if (key != null && key.added() > j) {
            found.add(new HistoryFinding(j, "warning", "pointer-before-added",
                    record.selector() + " was added after entry #" + j));
        }
        if (key != null && key.revoked() != null && key.revoked() <= j) {
            found.add(new HistoryFinding(j, "warning", "pointer-after-revoked",
                    record.selector() + " was revoked at or before entry #" + j));
        }
        return List.copyOf(found);
    }

    // ---- publishing ----

    private static long time(Long value) {
        long when = value == null ? System.currentTimeMillis() / 1000L : value;
        if (when < 0 || when > Core.MAX_TIME) {
            throw new IllegalArgumentException("Times are integers from 0 to " + Core.MAX_TIME);
        }
        return when;
    }

    private static HistoryReport existing(List<String> lines, String domain) {
        if (lines.isEmpty()) {
            checkDomain(domain);
            return null;
        }
        HistoryReport report = verify(lines, domain);
        HistoryFinding error = report.error();
        if (error != null) {
            throw new SdppHistoryException("The existing key history is invalid at entry #" + error.index() + " ("
                    + error.code() + "): " + error.text(), error.code(), error.index());
        }
        return report;
    }

    private static List<String> fields(String event, String domain, String selector, String algorithm,
                                       byte[] fingerprint, long when, Long notAfter, boolean root,
                                       List<String> lines, HistoryOptions options) {
        List<String> fields = new ArrayList<>(List.of("v=" + ENTRY_VERSION, "e=" + event, "d=" + domain,
                "s=" + selector, "a=" + algorithm, "ph=" + Core.b64(fingerprint), "t=" + when));
        if (notAfter != null) {
            fields.add("na=" + time(notAfter));
        }
        if (root) {
            fields.add("r=root");
        }
        if (!lines.isEmpty()) {
            fields.add("prev=" + pointer(lines));
        }
        if (endorsed(options)) {
            if (options.endorserKey() == null) {
                throw new IllegalArgumentException("Expected an ML-DSA private key");
            }
            if (options.endorser() == null) {
                throw new SdppFormatException("Invalid domain or selector");
            }
            Core.owner(domain, options.endorser());
            fields.add("es=" + options.endorser());
        }
        return fields;
    }

    private static boolean endorsed(HistoryOptions options) {
        return options.endorser() != null || options.endorserKey() != null;
    }

    private static String finish(List<String> lines, String domain, String unsigned, SigningKey key,
                                 HistoryOptions options) {
        String line = unsigned;
        if (key != null) {
            line += "; pb=" + Core.b64(key.sign(signingInput(POP, unsigned), false));
        }
        if (endorsed(options)) {
            line += "; ob=" + Core.b64(options.endorserKey().sign(signingInput(ENDORSE, unsigned), false));
        }
        List<String> all = new ArrayList<>(lines);
        all.add(line);
        HistoryFinding error = verify(all, domain).error();
        if (error != null) {
            throw new SdppHistoryException("The new entry would break the key history (" + error.code() + "): "
                    + error.text(), error.code(), error.index());
        }
        return line;
    }

    static String add(List<String> lines, String domain, String selector, SigningKey key, HistoryOptions options) {
        HistoryOptions o = options == null ? HistoryOptions.defaults() : options;
        List<String> history = new ArrayList<>(lines);
        existing(history, domain);
        if (selector == null) {
            throw new SdppFormatException("Invalid domain or selector");
        }
        Core.owner(domain, selector);
        if (key == null) {
            throw new IllegalArgumentException("Expected an ML-DSA private key");
        }
        byte[] publicKey = key.publicKey();
        List<String> fields = fields("add", domain, selector, key.algorithm(), Core.sha512(publicKey), time(o.time()),
                o.notAfter(), o.root(), history, o);
        fields.add("p=" + Core.b64(publicKey));
        return finish(history, domain, String.join("; ", fields), key, o);
    }

    static String retire(List<String> lines, String domain, String selector, long notAfter, HistoryOptions options) {
        return change("retire", lines, domain, selector, notAfter, options);
    }

    static String revoke(List<String> lines, String domain, String selector, HistoryOptions options) {
        return change("revoke", lines, domain, selector, null, options);
    }

    private static String change(String event, List<String> lines, String domain, String selector, Long notAfter,
                                 HistoryOptions options) {
        HistoryOptions o = options == null ? HistoryOptions.defaults() : options;
        List<String> history = new ArrayList<>(lines);
        HistoryReport report = existing(history, domain);
        HistoryKey key = report == null || selector == null ? null : report.keys().get(selector);
        if (key == null || key.revoked() != null) {
            throw new SdppHistoryException(selector + " is not an active key in the history", "not-active",
                    history.size());
        }
        List<String> fields = fields(event, domain, selector, key.algorithm(), key.keyFingerprint(), time(o.time()),
                notAfter, false, history, o);
        return finish(history, domain, String.join("; ", fields), null, o);
    }

    private static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }
}
