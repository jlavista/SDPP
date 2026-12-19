package net.sdpp;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/** Strict PDF structure profile for the embedded PDF binding (port of pdf.py). */
final class PdfProfile {
    private PdfProfile() {
    }

    static final class ProfileException extends Exception {
        private static final long serialVersionUID = 1L;

        ProfileException(String message) {
            super(message);
        }
    }

    private static final String WS = "\u0000\t\n\u000c\r ";
    private static final String DELIM = "()<>[]{}/%";
    private static final int MAX_REVISIONS = 64;
    private static final int MAX_ENTRIES = 1_000_000;
    private static final int MAX_DEPTH = 64;
    private static final int MAX_INFLATE = 64 * 1024 * 1024;
    private static final String WSC = "[\\x00\\t\\n\\x0c\\r ]";
    private static final Pattern OBJ_HEADER = Pattern.compile(
            "(\\d{1,10})" + WSC + "+(\\d{1,5})" + WSC + "+obj(?=[\\x00\\t\\n\\x0c\\r ()<>\\[\\]{}/%])");
    private static final Pattern NUMBER = Pattern.compile("[+-]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)");
    private static final Pattern DIGITS = Pattern.compile("\\d+");
    private static final Pattern REF = Pattern.compile(
            WSC + "+(\\d+)" + WSC + "+R(?=[\\x00\\t\\n\\x0c\\r ()<>\\[\\]{}/%]|$)", Pattern.UNIX_LINES);
    private static final Pattern SUBSECTION = Pattern.compile("(\\d{1,10}) +(\\d{1,10})[ \\t]*(?:\\r\\n|\\n|\\r)");
    private static final Pattern ENTRY = Pattern.compile("(\\d{10}) (\\d{5}) ([nf])(?: \\r| \\n|\\r\\n)");
    private static final Pattern EOL = Pattern.compile("\\r\\n|\\n");
    private static final Pattern HEX_BODY = Pattern.compile("[0-9A-Fa-f\\x00\\t\\n\\x0c\\r ]*");
    private static final Pattern NAME_ESCAPE = Pattern.compile("#([0-9A-Fa-f]{2})");
    private static final Pattern STARTXREF = Pattern.compile("startxref" + WSC + "+\\d{1,20}");

    /** A PDF name; equal to another name with the same bytes. */
    record Name(String bytes) {
    }

    record Ref(BigInteger num, BigInteger gen) {
    }

    /** PDF null (distinct from an absent dictionary key). */
    enum Null { INSTANCE }

    /** Literal and hex strings are parsed to an empty byte string, as in the reference. */
    enum Str { INSTANCE }

    record Entry(int kind, BigInteger a, BigInteger b) {
    }

    private record Obj(BigInteger num, BigInteger gen, int end, Object val, int[] stream) {
    }

    private record Parsed(Object val, int pos) {
    }

    private static boolean ws(int c) {
        return c < 128 && WS.indexOf(c) >= 0;
    }

    private static boolean isNone(Object v) {
        return v == null || v == Null.INSTANCE;
    }

    private static boolean isInt(Object v) {
        return v instanceof BigInteger || v instanceof Boolean;
    }

    private static BigInteger big(Object v) {
        if (v instanceof Boolean b) {
            return b ? BigInteger.ONE : BigInteger.ZERO;
        }
        return (BigInteger) v;
    }

    /** Python {@code v == x} for a numeric literal x. */
    private static boolean numEq(Object v, long x) {
        if (isInt(v)) {
            return big(v).equals(BigInteger.valueOf(x));
        }
        if (v instanceof Double d) {
            return d == (double) x;
        }
        return false;
    }

    private static boolean nameIs(Object v, String name) {
        return v instanceof Name n && n.bytes().equals(name);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> dict(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    private static Object getOr(Map<String, Object> m, String key, Object dflt) {
        return m.containsKey(key) ? m.get(key) : dflt;
    }

    private static final class Parser {
        final byte[] d;
        final String s;
        final int end;

        Parser(byte[] d, String s, int end) {
            this.d = d;
            this.s = s;
            this.end = end;
        }

        int skip(int pos) {
            while (pos < end) {
                int c = d[pos] & 0xFF;
                if (ws(c)) {
                    pos++;
                } else if (c == 0x25) {
                    int q = pos;
                    while (q < end && d[q] != '\r' && d[q] != '\n') {
                        q++;
                    }
                    pos = q;
                } else {
                    break;
                }
            }
            return pos;
        }

        boolean startsWith(String word, int pos) {
            return s.startsWith(word, pos);
        }

        Parsed value(int pos, int depth) throws ProfileException {
            if (depth > MAX_DEPTH) {
                throw new ProfileException("PDF objects nested too deeply");
            }
            pos = skip(pos);
            if (pos >= end) {
                throw new ProfileException("Unexpected end of PDF object");
            }
            if (startsWith("<<", pos)) {
                Map<String, Object> out = new LinkedHashMap<>();
                pos += 2;
                while (true) {
                    pos = skip(pos);
                    if (startsWith(">>", pos)) {
                        return new Parsed(out, pos + 2);
                    }
                    Parsed key = value(pos, depth + 1);
                    if (!(key.val() instanceof Name name)) {
                        throw new ProfileException("PDF dictionary key is not a name");
                    }
                    Parsed v = value(key.pos(), depth + 1);
                    if (out.containsKey(name.bytes())) {
                        throw new ProfileException("Duplicate PDF dictionary key");
                    }
                    out.put(name.bytes(), v.val() == null ? Null.INSTANCE : v.val());
                    pos = v.pos();
                }
            }
            int c = d[pos] & 0xFF;
            if (c == 0x5B) {
                List<Object> items = new ArrayList<>();
                pos++;
                while (true) {
                    pos = skip(pos);
                    if (pos < end && d[pos] == 0x5D) {
                        return new Parsed(items, pos + 1);
                    }
                    Parsed item = value(pos, depth + 1);
                    items.add(item.val() == null ? Null.INSTANCE : item.val());
                    pos = item.pos();
                }
            }
            if (c == 0x3C) {
                int close = s.indexOf('>', pos + 1);
                if (close >= end) {
                    close = -1;
                }
                if (close < 0 || !HEX_BODY.matcher(s.substring(pos + 1, close)).matches()) {
                    throw new ProfileException("Malformed PDF hex string");
                }
                return new Parsed(Str.INSTANCE, close + 1);
            }
            if (c == 0x28) {
                int level = 1;
                pos++;
                while (pos < end && level != 0) {
                    int ch = d[pos] & 0xFF;
                    pos += ch == 0x5C ? 2 : 1;
                    level += ch == 0x28 ? 1 : ch == 0x29 ? -1 : 0;
                }
                if (level != 0) {
                    throw new ProfileException("Unterminated PDF string");
                }
                return new Parsed(Str.INSTANCE, pos);
            }
            if (c == 0x2F) {
                int stop = pos + 1;
                while (stop < end && !ws(d[stop] & 0xFF) && DELIM.indexOf(d[stop] & 0xFF) < 0) {
                    stop++;
                }
                String raw = s.substring(pos + 1, stop);
                Matcher m = NAME_ESCAPE.matcher(raw);
                StringBuilder sb = new StringBuilder();
                while (m.find()) {
                    m.appendReplacement(sb, Matcher.quoteReplacement(
                            String.valueOf((char) Integer.parseInt(m.group(1), 16))));
                }
                m.appendTail(sb);
                return new Parsed(new Name(sb.toString()), stop);
            }
            Matcher m = NUMBER.matcher(s).region(pos, end);
            if (m.lookingAt()) {
                String text = m.group();
                int after = m.end();
                if (DIGITS.matcher(text).matches()) {
                    Matcher ref = REF.matcher(s).region(after, end);
                    if (ref.lookingAt()) {
                        return new Parsed(new Ref(new BigInteger(text), new BigInteger(ref.group(1))), ref.end());
                    }
                    return new Parsed(new BigInteger(text), after);
                }
                return new Parsed(Double.parseDouble(text), after);
            }
            if (startsWith("true", pos)) {
                return new Parsed(Boolean.TRUE, pos + 4);
            }
            if (startsWith("false", pos)) {
                return new Parsed(Boolean.FALSE, pos + 5);
            }
            if (startsWith("null", pos)) {
                return new Parsed(Null.INSTANCE, pos + 4);
            }
            throw new ProfileException("Unexpected token in PDF object");
        }
    }

    static byte[] inflate(byte[] data, Object parms) throws ProfileException {
        Inflater z = new Inflater();
        ByteArrayOutputStream bout = new ByteArrayOutputStream();
        try {
            z.setInput(data);
            byte[] buf = new byte[65536];
            long total = 0;
            while (!z.finished()) {
                int want = (int) Math.min(buf.length, MAX_INFLATE - total);
                if (want == 0) {
                    if (z.getRemaining() > 0 || z.inflate(new byte[1]) > 0) {
                        throw new ProfileException("Decompressed PDF stream too large");
                    }
                    break;
                }
                int got = z.inflate(buf, 0, want);
                if (got == 0 && (z.needsInput() || z.needsDictionary())) {
                    if (z.needsDictionary()) {
                        throw new ProfileException("Corrupt FlateDecode stream");
                    }
                    break;
                }
                bout.write(buf, 0, got);
                total += got;
            }
        } catch (DataFormatException e) {
            throw new ProfileException("Corrupt FlateDecode stream");
        } finally {
            z.end();
        }
        byte[] out = bout.toByteArray();
        Map<String, Object> p = dict(parms);
        if (p == null) {
            return out;
        }
        Object predictor = getOr(p, "Predictor", BigInteger.ONE);
        if (numEq(predictor, 1)) {
            return out;
        }
        if (!isInt(predictor) || big(predictor).compareTo(BigInteger.TEN) < 0
                || big(predictor).compareTo(BigInteger.valueOf(15)) > 0) {
            throw new ProfileException("Unsupported cross-reference stream predictor");
        }
        if (!numEq(getOr(p, "Colors", BigInteger.ONE), 1) || !numEq(getOr(p, "BitsPerComponent", BigInteger.valueOf(8)), 8)) {
            throw new ProfileException("Unsupported cross-reference stream predictor parameters");
        }
        Object col = getOr(p, "Columns", BigInteger.ONE);
        if (!isInt(col) || big(col).signum() < 1 || big(col).compareTo(BigInteger.valueOf(MAX_INFLATE)) > 0
                || out.length / (big(col).intValueExact() + 1) > MAX_ENTRIES
                || !BigInteger.valueOf(out.length).mod(big(col).add(BigInteger.ONE)).equals(BigInteger.ZERO)) {
            throw new ProfileException("Malformed predicted cross-reference stream");
        }
        if (out.length == 0) {
            return out;
        }
        int columns = big(col).intValueExact();
        ByteArrayOutputStream rows = new ByteArrayOutputStream();
        int[] prev = new int[columns];
        for (int i = 0; i < out.length; i += columns + 1) {
            int kind = out[i] & 0xFF;
            int[] row = new int[columns];
            for (int x = 0; x < columns; x++) {
                row[x] = out[i + 1 + x] & 0xFF;
            }
            for (int x = 0; x < columns; x++) {
                int left = x > 0 ? row[x - 1] : 0;
                int up = prev[x];
                int upLeft = x > 0 ? prev[x - 1] : 0;
                if (kind == 1) {
                    row[x] = (row[x] + left) & 255;
                } else if (kind == 2) {
                    row[x] = (row[x] + up) & 255;
                } else if (kind == 3) {
                    row[x] = (row[x] + ((left + up) >> 1)) & 255;
                } else if (kind == 4) {
                    int pp = left + up - upLeft;
                    int pa = Math.abs(pp - left);
                    int pb = Math.abs(pp - up);
                    int pc = Math.abs(pp - upLeft);
                    row[x] = (row[x] + (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft)) & 255;
                } else if (kind != 0) {
                    throw new ProfileException("Malformed PNG predictor row");
                }
            }
            for (int v : row) {
                rows.write(v);
            }
            prev = row;
        }
        return rows.toByteArray();
    }

    private record Section(long at, int end, Map<BigInteger, Entry> entries, Map<String, Object> trailer) {
    }

    private static final class Walker {
        final byte[] d;
        final String s;
        final int anchor;
        final Parser p;
        final Map<Long, Obj> objects = new LinkedHashMap<>();

        Walker(byte[] content, int anchor) {
            this.d = content;
            this.s = Bytes.latin1(content);
            this.anchor = anchor;
            this.p = new Parser(content, s, anchor);
        }

        private boolean wsAt(int pos) {
            return ws(d[pos] & 0xFF);
        }

        Obj objectAt(BigInteger offBig, BigInteger num, BigInteger gen, Map<BigInteger, Entry> view,
                     boolean resolveLength) throws ProfileException {
            if (offBig.bitLength() < 63 && objects.containsKey(offBig.longValue())) {
                Obj o = objects.get(offBig.longValue());
                if ((num != null && !o.num().equals(num)) || (gen != null && !o.gen().equals(gen))) {
                    throw new ProfileException("Cross-reference offset points to a different object");
                }
                return o;
            }
            if (offBig.signum() <= 0 || offBig.compareTo(BigInteger.valueOf(anchor)) >= 0) {
                throw new ProfileException("Cross-reference offset outside the PDF or not at an object boundary");
            }
            int off = offBig.intValue();
            int pos = off;
            while (pos < anchor && wsAt(pos)) {
                pos++;
            }
            if (pos >= anchor || !wsAt(pos - 1)) {
                throw new ProfileException("Cross-reference offset outside the PDF or not at an object boundary");
            }
            Matcher m = OBJ_HEADER.matcher(s).region(pos, anchor);
            if (!m.lookingAt() || (num != null && !new BigInteger(m.group(1)).equals(num))
                    || (gen != null && !new BigInteger(m.group(2)).equals(gen))) {
                throw new ProfileException("Cross-reference offset does not point to the expected object");
            }
            Parsed pv = p.value(m.end(), 0);
            Object val = pv.val();
            pos = p.skip(pv.pos());
            int[] stream = null;
            if (s.startsWith("stream", pos)) {
                Map<String, Object> dv = dict(val);
                if (dv == null) {
                    throw new ProfileException("PDF stream without a dictionary");
                }
                Matcher eol = EOL.matcher(s).region(Math.min(pos + 6, anchor), anchor);
                if (pos + 6 > anchor || !eol.lookingAt()) {
                    throw new ProfileException("Malformed PDF stream keyword");
                }
                Object length = dv.get("Length");
                if (length instanceof Ref r && resolveLength) {
                    Entry entry = view.get(r.num());
                    if (entry == null || entry.kind() != 1) {
                        throw new ProfileException("PDF stream /Length refers to a missing object");
                    }
                    length = objectAt(entry.a(), r.num(), entry.b(), view, false).val();
                }
                if (!(length instanceof BigInteger len) || len.signum() < 0) {
                    throw new ProfileException("PDF stream /Length must be a non-negative integer");
                }
                BigInteger endPos = BigInteger.valueOf(eol.end()).add(len);
                if (endPos.compareTo(BigInteger.valueOf(anchor)) > 0) {
                    throw new ProfileException("PDF stream extends past the end of the file");
                }
                pos = endPos.intValue();
                stream = new int[] {eol.end(), pos};
                while (pos < anchor && wsAt(pos)) {
                    pos++;
                }
                if (!s.startsWith("endstream", pos)) {
                    throw new ProfileException("PDF stream /Length does not end at endstream");
                }
                pos = p.skip(pos + 9);
            }
            if (!s.startsWith("endobj", pos)) {
                throw new ProfileException("PDF object does not end with endobj");
            }
            Obj o = new Obj(new BigInteger(m.group(1)), new BigInteger(m.group(2)), pos + 6, val, stream);
            objects.put((long) off, o);
            return o;
        }

        Section table(long offL) throws ProfileException {
            int off = (int) offL;
            int pos = off + 4;
            Map<BigInteger, Entry> entries = new LinkedHashMap<>();
            if (pos >= d.length || !wsAt(pos)) {
                throw new ProfileException("Malformed xref keyword");
            }
            while (pos < anchor && wsAt(pos)) {
                pos++;
            }
            while (true) {
                Matcher m = SUBSECTION.matcher(s).region(Math.min(pos, anchor), anchor);
                if (pos > anchor || !m.lookingAt()) {
                    break;
                }
                long first = Long.parseLong(m.group(1));
                long count = Long.parseLong(m.group(2));
                pos = m.end();
                if (entries.size() + count > MAX_ENTRIES || pos + 20 * count > anchor) {
                    throw new ProfileException("Cross-reference table too large");
                }
                for (long i = 0; i < count; i++) {
                    Matcher e = ENTRY.matcher(s).region(pos, pos + 20);
                    BigInteger num = BigInteger.valueOf(first + i);
                    if (!e.matches() || entries.containsKey(num)) {
                        throw new ProfileException("Malformed cross-reference entry");
                    }
                    entries.put(num, e.group(3).equals("n")
                            ? new Entry(1, new BigInteger(e.group(1)), new BigInteger(e.group(2)))
                            : new Entry(0, BigInteger.ZERO, BigInteger.ZERO));
                    pos += 20;
                }
            }
            while (pos < anchor && wsAt(pos)) {
                pos++;
            }
            if (!s.startsWith("trailer", pos)) {
                throw new ProfileException("Cross-reference table must be followed by a trailer");
            }
            Parsed t = p.value(pos + 7, 0);
            Map<String, Object> trailer = dict(t.val());
            if (trailer == null) {
                throw new ProfileException("PDF trailer is not a dictionary");
            }
            return new Section(offL, t.pos(), entries, trailer);
        }

        Section stream(long offL) throws ProfileException {
            int off = (int) offL;
            int pos = off;
            while (pos < anchor && wsAt(pos)) {
                pos++;
            }
            Matcher m = OBJ_HEADER.matcher(s).region(Math.min(pos, anchor), anchor);
            if (!m.lookingAt()) {
                throw new ProfileException("startxref does not point to a cross-reference section");
            }
            Obj o = objectAt(BigInteger.valueOf(off), null, null, Map.of(), false);
            Map<String, Object> val = dict(o.val());
            if (o.stream() == null || val == null || !nameIs(val.get("Type"), "XRef")) {
                throw new ProfileException("startxref does not point to a cross-reference stream");
            }
            byte[] data = Arrays.copyOfRange(d, o.stream()[0], o.stream()[1]);
            Object filt = val.get("Filter");
            if (filt instanceof List<?> l && l.size() == 1) {
                filt = l.get(0);
            }
            Object parms = val.get("DecodeParms");
            if (parms instanceof List<?> l && l.size() == 1) {
                parms = l.get(0);
            }
            if (nameIs(filt, "FlateDecode")) {
                data = inflate(data, parms);
            } else if (!isNone(filt)) {
                throw new ProfileException("Unsupported cross-reference stream filter");
            }
            Object w = val.get("W");
            Object size = val.get("Size");
            boolean wOk = w instanceof List<?> wl && wl.size() == 3;
            if (wOk) {
                for (Object x : (List<?>) w) {
                    if (!isInt(x) || big(x).signum() < 0 || big(x).compareTo(BigInteger.valueOf(8)) > 0) {
                        wOk = false;
                    }
                }
            }
            if (!wOk || !isInt(size)) {
                throw new ProfileException("Malformed cross-reference stream /W or /Size");
            }
            Object index = getOr(val, "Index", List.of(BigInteger.ZERO, big(size)));
            boolean iOk = index instanceof List<?> il && il.size() % 2 == 0;
            if (iOk) {
                for (Object x : (List<?>) index) {
                    if (!isInt(x) || big(x).signum() < 0) {
                        iOk = false;
                    }
                }
            }
            if (!iOk) {
                throw new ProfileException("Malformed cross-reference stream /Index");
            }
            List<?> widths = (List<?>) w;
            List<?> idx = (List<?>) index;
            int[] wd = new int[3];
            int row = 0;
            for (int i = 0; i < 3; i++) {
                wd[i] = big(widths.get(i)).intValue();
                row += wd[i];
            }
            BigInteger total = BigInteger.ZERO;
            for (int i = 1; i < idx.size(); i += 2) {
                total = total.add(big(idx.get(i)));
            }
            if (row == 0 || total.compareTo(BigInteger.valueOf(MAX_ENTRIES)) > 0
                    || !BigInteger.valueOf(data.length).equals(BigInteger.valueOf(row).multiply(total))) {
                throw new ProfileException("Cross-reference stream length does not match /W and /Index");
            }
            Map<BigInteger, Entry> entries = new LinkedHashMap<>();
            int at = 0;
            for (int i = 0; i + 1 < idx.size(); i += 2) {
                BigInteger first = big(idx.get(i));
                long count = big(idx.get(i + 1)).longValue();
                for (long k = 0; k < count; k++) {
                    BigInteger num = first.add(BigInteger.valueOf(k));
                    BigInteger[] f = new BigInteger[3];
                    long[] dflt = {1, 0, 0};
                    for (int j = 0; j < 3; j++) {
                        if (wd[j] == 0) {
                            f[j] = BigInteger.valueOf(dflt[j]);
                        } else {
                            f[j] = new BigInteger(1, Arrays.copyOfRange(data, at, at + wd[j]));
                            at += wd[j];
                        }
                    }
                    int kind = f[0].bitLength() < 8 ? f[0].intValue() : -1;
                    if (entries.containsKey(num) || kind < 0 || kind > 2) {
                        throw new ProfileException("Malformed cross-reference stream entry");
                    }
                    entries.put(num, new Entry(kind, f[1], f[2]));
                }
            }
            return new Section(offL, o.end(), entries, val);
        }

        void run(BigInteger startBig) throws ProfileException {
            List<Section> sections = new ArrayList<>();
            Set<BigInteger> seen = new HashSet<>();
            BigInteger at = startBig;
            while (true) {
                if (seen.contains(at) || sections.size() >= MAX_REVISIONS || at.signum() <= 0
                        || at.compareTo(BigInteger.valueOf(anchor)) >= 0) {
                    throw new ProfileException("Invalid or looping /Prev cross-reference chain");
                }
                seen.add(at);
                long a = at.longValue();
                Section sec = s.startsWith("xref", (int) a) ? table(a) : stream(a);
                Map<String, Object> trailer = sec.trailer();
                if (trailer.containsKey("XRefStm")) {
                    throw new ProfileException("Hybrid-reference PDFs are not supported");
                }
                if (trailer.containsKey("Encrypt")) {
                    throw new ProfileException("Encrypted PDFs are not supported");
                }
                Object size = trailer.get("Size");
                boolean bad = !isInt(size);
                if (!bad) {
                    for (BigInteger num : sec.entries().keySet()) {
                        if (num.compareTo(big(size)) >= 0) {
                            bad = true;
                            break;
                        }
                    }
                }
                if (bad) {
                    throw new ProfileException("Cross-reference entries exceed the trailer /Size");
                }
                sections.add(sec);
                Object prev = trailer.get("Prev");
                if (isNone(prev)) {
                    break;
                }
                if (!isInt(prev)) {
                    throw new ProfileException("Malformed /Prev");
                }
                at = big(prev);
            }

            Map<Long, Integer> intervals = new LinkedHashMap<>();
            for (Section sec : sections) {
                intervals.put(sec.at(), sec.end());
            }
            Map<BigInteger, Entry> view = new LinkedHashMap<>();
            for (int i = sections.size() - 1; i >= 0; i--) {
                Map<BigInteger, Entry> entries = sections.get(i).entries();
                Map<BigInteger, Entry> merged = new LinkedHashMap<>(view);
                merged.putAll(entries);
                view = merged;
                for (Map.Entry<BigInteger, Entry> e : entries.entrySet()) {
                    Entry en = e.getValue();
                    if (en.kind() == 1 && e.getKey().signum() != 0) {
                        Obj o = objectAt(en.a(), e.getKey(), en.b(), view, true);
                        long off = en.a().longValue();
                        Integer existing = intervals.putIfAbsent(off, o.end());
                        if (existing != null && existing != o.end()) {
                            throw new ProfileException("Overlapping PDF structures");
                        }
                    }
                }
            }
            Map<Long, List<BigInteger>> objStms = new LinkedHashMap<>();
            for (Map.Entry<Long, Obj> e : objects.entrySet()) {
                Map<String, Object> v = dict(e.getValue().val());
                if (v != null && nameIs(v.get("Type"), "ObjStm")) {
                    objStms.put(e.getKey(), inspectObjStm(e.getValue(), v));
                }
            }
            for (Map.Entry<BigInteger, Entry> e : view.entrySet()) {
                if (e.getValue().kind() == 2) {
                    Entry holder = view.get(e.getValue().a());
                    if (holder == null || holder.kind() != 1 || holder.b().signum() != 0) {
                        throw new ProfileException("Compressed object refers to a missing object stream");
                    }
                    Obj o = holder.a().bitLength() < 63 ? objects.get(holder.a().longValue()) : null;
                    if (o == null) {
                        throw new ProfileException("Compressed object refers to a missing object stream");
                    }
                    List<BigInteger> members = objStms.get(holder.a().longValue());
                    if (members == null) {
                        throw new ProfileException("Compressed object refers to a non-object-stream");
                    }
                    BigInteger idxBig = e.getValue().b();
                    if (idxBig == null || idxBig.signum() < 0
                            || idxBig.compareTo(BigInteger.valueOf(members.size())) >= 0
                            || !members.get(idxBig.intValueExact()).equals(e.getKey())) {
                        throw new ProfileException("Compressed object index does not match object stream");
                    }
                }
            }
            Object root = sections.get(0).trailer().get("Root");
            if (!(root instanceof Ref r) || view.getOrDefault(r.num(), new Entry(0, null, null)).kind() == 0) {
                throw new ProfileException("PDF /Root is missing or not in use");
            }
            for (Section sec : sections) {
                rejectFeatures(sec.trailer(), 0);
            }
            for (Obj o : objects.values()) {
                rejectFeatures(o.val(), 0);
            }
            int pos = 0;
            for (Map.Entry<Long, Integer> e : new TreeMap<>(intervals).entrySet()) {
                long startAt = e.getKey();
                if (startAt < pos || !gapOk(d, s, pos, (int) startAt)) {
                    throw new ProfileException("PDF contains overlapping or unreferenced data");
                }
                pos = e.getValue();
            }
            if (!gapOk(d, s, pos, anchor)) {
                throw new ProfileException("PDF contains unreferenced data after the last revision");
            }
        }

        private List<BigInteger> inspectObjStm(Obj o, Map<String, Object> v) throws ProfileException {
            if (o.stream() == null) {
                throw new ProfileException("Malformed object stream");
            }
            if (v.containsKey("Extends")) {
                throw new ProfileException("Object stream /Extends is not supported");
            }
            Object filt = v.get("Filter");
            if (filt instanceof List<?> l && l.size() == 1) {
                filt = l.get(0);
            }
            Object parms = v.get("DecodeParms");
            if (parms instanceof List<?> l && l.size() == 1) {
                parms = l.get(0);
            }
            int rawLen = o.stream()[1] - o.stream()[0];
            byte[] data;
            if (nameIs(filt, "FlateDecode")) {
                data = inflate(Arrays.copyOfRange(d, o.stream()[0], o.stream()[1]), parms);
            } else if (isNone(filt)) {
                if (rawLen > MAX_INFLATE) {
                    throw new ProfileException("Object stream too large");
                }
                data = Arrays.copyOfRange(d, o.stream()[0], o.stream()[1]);
            } else {
                throw new ProfileException("Unsupported object stream filter");
            }
            Object nObj = v.get("N");
            Object firstObj = v.get("First");
            if (!isInt(nObj) || big(nObj).signum() < 0 || big(nObj).compareTo(BigInteger.valueOf(MAX_ENTRIES)) > 0
                    || !isInt(firstObj) || big(firstObj).signum() < 0
                    || big(firstObj).compareTo(BigInteger.valueOf(data.length)) > 0) {
                throw new ProfileException("Malformed object stream /N or /First");
            }
            int n = big(nObj).intValueExact();
            int first = big(firstObj).intValueExact();
            String dataStr = Bytes.latin1(data);
            Parser hdr = new Parser(data, dataStr, first);
            List<BigInteger> objNums = new ArrayList<>(n);
            int[] relOffsets = new int[n];
            int hpos = 0;
            int prevOff = 0;
            for (int i = 0; i < n; i++) {
                Parsed numP = hdr.value(hpos, 0);
                Parsed offP = hdr.value(numP.pos(), 0);
                if (!isInt(numP.val()) || big(numP.val()).signum() <= 0
                        || !isInt(offP.val()) || big(offP.val()).signum() < 0
                        || big(offP.val()).compareTo(BigInteger.valueOf(data.length - first)) > 0) {
                    throw new ProfileException("Malformed object stream header");
                }
                int relOff = big(offP.val()).intValueExact();
                if (i > 0 && relOff < prevOff) {
                    throw new ProfileException("Object stream offsets are not monotonically non-decreasing");
                }
                prevOff = relOff;
                objNums.add(big(numP.val()));
                relOffsets[i] = relOff;
                hpos = offP.pos();
            }
            if (hdr.skip(hpos) != first) {
                throw new ProfileException("Malformed object stream header");
            }
            if (n > 0) {
                int firstStart = first + relOffsets[0];
                if (new Parser(data, dataStr, firstStart).skip(first) != firstStart) {
                    throw new ProfileException("Unreferenced data before first compressed object");
                }
                for (int i = 0; i < n; i++) {
                    int startPos = first + relOffsets[i];
                    int nextPos = i + 1 < n ? first + relOffsets[i + 1] : data.length;
                    Parser item = new Parser(data, dataStr, nextPos);
                    Parsed obj = item.value(startPos, 0);
                    if (item.skip(obj.pos()) != nextPos) {
                        throw new ProfileException("Unreferenced data in object stream");
                    }
                    Map<String, Object> objDict = dict(obj.val());
                    if (objDict != null && (nameIs(objDict.get("Type"), "ObjStm")
                            || nameIs(objDict.get("Type"), "XRef"))) {
                        throw new ProfileException("Nested object or cross-reference stream in object stream");
                    }
                    rejectFeatures(obj.val(), 0);
                }
            } else if (new Parser(data, dataStr, data.length).skip(first) != data.length) {
                throw new ProfileException("Unreferenced data in empty object stream");
            }
            return objNums;
        }
    }

    private static void rejectFeatures(Object val, int depth) throws ProfileException {
        if (depth > MAX_DEPTH) {
            return;
        }
        Map<String, Object> m = dict(val);
        if (m != null) {
            if (m.containsKey("Encrypt")) {
                throw new ProfileException("Encrypted PDFs are not supported");
            }
            if (m.containsKey("Linearized")) {
                throw new ProfileException("Linearized PDFs are not supported");
            }
            Object type = m.get("Type");
            if (m.containsKey("ByteRange") || nameIs(type, "Sig") || nameIs(type, "DocTimeStamp")) {
                throw new ProfileException("PDFs with existing digital signatures are not supported");
            }
            for (Object item : m.values()) {
                rejectFeatures(item, depth + 1);
            }
        } else if (val instanceof List<?> l) {
            for (Object item : l) {
                rejectFeatures(item, depth + 1);
            }
        }
    }

    private static boolean gapOk(byte[] d, String s, int pos, int end) {
        while (pos < end) {
            int c = d[pos] & 0xFF;
            if (ws(c)) {
                pos++;
            } else if (c == 0x25) {
                int q = pos;
                while (q < end && d[q] != '\r' && d[q] != '\n') {
                    q++;
                }
                pos = q;
            } else if (s.startsWith("startxref", pos)) {
                Matcher m = STARTXREF.matcher(s).region(pos, end);
                if (!m.lookingAt()) {
                    return false;
                }
                pos = m.end();
            } else {
                return false;
            }
        }
        return true;
    }

    static void checkProfile(byte[] content, int anchor, BigInteger start) throws ProfileException {
        new Walker(content, anchor).run(start);
    }
}
