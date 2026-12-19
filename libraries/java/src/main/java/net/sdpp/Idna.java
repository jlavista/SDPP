package net.sdpp;

import java.text.Normalizer;
import java.util.Locale;

/**
 * IDNA2008 round-trip check equivalent to Python's {@code idna.encode(idna.decode(domain))}.
 * Code point validity is derived from the JDK's Unicode tables (RFC 5892 rules), which approximates
 * the generated tables of the Python {@code idna} package.
 */
final class Idna {
    static final class IdnaException extends Exception {
        IdnaException(String message) {
            super(message);
        }
    }

    private Idna() {
    }

    /** Returns encode(decode(domain)) or throws IdnaException. */
    static String roundTrip(String domain) throws IdnaException {
        String[] labels = domain.split("\\.", -1);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < labels.length; i++) {
            String u = ulabel(labels[i]);
            if (i > 0) {
                out.append('.');
            }
            out.append(alabel(u));
        }
        return out.toString();
    }

    private static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }

    static String ulabel(String label) throws IdnaException {
        if (!isAscii(label)) {
            checkLabel(label.codePoints().toArray());
            return label;
        }
        String lower = label.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("xn--")) {
            checkLabel(lower.codePoints().toArray());
            return lower;
        }
        String rest = lower.substring(4);
        if (rest.isEmpty()) {
            throw new IdnaException("Malformed A-label, no Punycode eligible content found");
        }
        if (rest.endsWith("-")) {
            throw new IdnaException("A-label must not end with a hyphen");
        }
        int[] decoded = punycodeDecode(rest);
        checkLabel(decoded);
        return new String(decoded, 0, decoded.length);
    }

    static String alabel(String label) throws IdnaException {
        if (isAscii(label)) {
            ulabel(label);
            if (label.isEmpty() || label.length() > 63) {
                throw new IdnaException("Label too long");
            }
            return label;
        }
        int[] cps = label.codePoints().toArray();
        checkLabel(cps);
        String encoded = "xn--" + punycodeEncode(cps);
        if (encoded.length() > 63) {
            throw new IdnaException("Label too long");
        }
        return encoded;
    }

    // RFC 3492 constants
    private static final int BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

    private static int adapt(long delta, int numPoints, boolean first) {
        delta = first ? delta / DAMP : delta / 2;
        delta += delta / numPoints;
        int k = 0;
        while (delta > ((BASE - TMIN) * TMAX) / 2) {
            delta /= BASE - TMIN;
            k += BASE;
        }
        return (int) (k + (BASE - TMIN + 1) * delta / (delta + SKEW));
    }

    static int[] punycodeDecode(String input) throws IdnaException {
        int pos = input.lastIndexOf('-');
        java.util.List<Integer> output = new java.util.ArrayList<>();
        String extended = input;
        if (pos >= 0) {
            for (int i = 0; i < pos; i++) {
                char c = input.charAt(i);
                if (c > 0x7f) {
                    throw new IdnaException("Invalid A-label");
                }
                output.add((int) c);
            }
            extended = input.substring(pos + 1);
        }
        long n = INITIAL_N;
        long i = 0;
        int bias = INITIAL_BIAS;
        int idx = 0;
        while (idx < extended.length()) {
            long oldi = i;
            long w = 1;
            for (int k = BASE; ; k += BASE) {
                if (idx >= extended.length()) {
                    throw new IdnaException("Invalid A-label");
                }
                char c = extended.charAt(idx++);
                int digit;
                if (c >= 'a' && c <= 'z') {
                    digit = c - 'a';
                } else if (c >= 'A' && c <= 'Z') {
                    digit = c - 'A';
                } else if (c >= '0' && c <= '9') {
                    digit = c - '0' + 26;
                } else {
                    throw new IdnaException("Invalid A-label");
                }
                i += digit * w;
                if (i > 0x7fffffffL * 64) {
                    throw new IdnaException("Invalid A-label");
                }
                int t = k <= bias ? TMIN : (k >= bias + TMAX ? TMAX : k - bias);
                if (digit < t) {
                    break;
                }
                w *= BASE - t;
            }
            bias = adapt(i - oldi, output.size() + 1, oldi == 0);
            n += i / (output.size() + 1);
            i %= output.size() + 1;
            if (n > 0x10FFFF) {
                throw new IdnaException("Invalid A-label");
            }
            output.add((int) i, (int) n);
            i++;
        }
        return output.stream().mapToInt(Integer::intValue).toArray();
    }

    static String punycodeEncode(int[] input) {
        StringBuilder out = new StringBuilder();
        for (int c : input) {
            if (c < 0x80) {
                out.append((char) c);
            }
        }
        int b = out.length();
        int h = b;
        if (b > 0) {
            out.append('-');
        }
        long n = INITIAL_N;
        long delta = 0;
        int bias = INITIAL_BIAS;
        while (h < input.length) {
            long m = Long.MAX_VALUE;
            for (int c : input) {
                if (c >= n && c < m) {
                    m = c;
                }
            }
            delta += (m - n) * (h + 1);
            n = m;
            for (int c : input) {
                if (c < n) {
                    delta++;
                }
                if (c == n) {
                    long q = delta;
                    for (int k = BASE; ; k += BASE) {
                        int t = k <= bias ? TMIN : (k >= bias + TMAX ? TMAX : k - bias);
                        if (q < t) {
                            break;
                        }
                        out.append(digit((int) (t + (q - t) % (BASE - t))));
                        q = (q - t) / (BASE - t);
                    }
                    out.append(digit((int) q));
                    bias = adapt(delta, h + 1, h == b);
                    delta = 0;
                    h++;
                }
            }
            delta++;
            n++;
        }
        return out.toString();
    }

    private static char digit(int d) {
        return (char) (d < 26 ? 'a' + d : '0' + d - 26);
    }

    static void checkLabel(int[] label) throws IdnaException {
        if (label.length == 0) {
            throw new IdnaException("Empty Label");
        }
        String s = new String(label, 0, label.length);
        if (!Normalizer.normalize(s, Normalizer.Form.NFC).equals(s)) {
            throw new IdnaException("Label must be in Normalization Form C");
        }
        if ((label.length >= 4 && label[2] == '-' && label[3] == '-')) {
            throw new IdnaException("Label has disallowed hyphens in 3rd and 4th position");
        }
        if (label[0] == '-' || label[label.length - 1] == '-') {
            throw new IdnaException("Label must not start or end with a hyphen");
        }
        int type0 = Character.getType(label[0]);
        if (type0 == Character.NON_SPACING_MARK || type0 == Character.COMBINING_SPACING_MARK
                || type0 == Character.ENCLOSING_MARK) {
            throw new IdnaException("Label begins with an illegal combining character");
        }
        for (int pos = 0; pos < label.length; pos++) {
            int cp = label[pos];
            String cls = codepointClass(cp);
            if (cls.equals("PVALID")) {
                continue;
            }
            if (cls.equals("CONTEXTJ")) {
                if (!validContextj(label, pos)) {
                    throw new IdnaException("Joiner not allowed at position " + (pos + 1));
                }
                continue;
            }
            if (cls.equals("CONTEXTO")) {
                if (!validContexto(label, pos)) {
                    throw new IdnaException("Codepoint not allowed at position " + (pos + 1));
                }
                continue;
            }
            throw new IdnaException("Codepoint not allowed at position " + (pos + 1));
        }
        checkBidi(label);
    }

    private static boolean in(int cp, int lo, int hi) {
        return cp >= lo && cp <= hi;
    }

    private static String fold(String s) {
        StringBuilder out = new StringBuilder();
        s.codePoints().forEach(cp -> {
            // Default case folding preserves dotless i and folds Cherokee to uppercase.
            if (cp == 0x0131 || in(cp, 0x13A0, 0x13F5)) {
                out.appendCodePoint(cp);
            } else if (in(cp, 0xAB70, 0xABBF) || in(cp, 0x13F8, 0x13FD)) {
                out.appendCodePoint(Character.toUpperCase(cp));
            } else {
                out.append(new String(Character.toChars(cp)).toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT));
            }
        });
        return out.toString();
    }

    private static boolean stable(int cp) {
        String s = new String(Character.toChars(cp));
        String nf = Normalizer.normalize(fold(Normalizer.normalize(s, Normalizer.Form.NFKC)), Normalizer.Form.NFKC);
        return nf.equals(s);
    }

    private static boolean defaultIgnorable(int cp) {
        return cp == 0x034F || in(cp, 0x115F, 0x1160) || in(cp, 0x17B4, 0x17B5) || in(cp, 0x180B, 0x180F)
                || cp == 0x3164 || in(cp, 0xFE00, 0xFE0F) || cp == 0xFFA0 || in(cp, 0xE0000, 0xE0FFF)
                || Character.getType(cp) == Character.FORMAT;
    }

    static String codepointClass(int cp) {
        if (cp == 0x00DF || cp == 0x03C2 || cp == 0x06FD || cp == 0x06FE || cp == 0x0F0B || cp == 0x3007) {
            return "PVALID";
        }
        if (cp == 0x00B7 || cp == 0x0375 || cp == 0x05F3 || cp == 0x05F4 || cp == 0x30FB || in(cp, 0x0660, 0x0669)
                || in(cp, 0x06F0, 0x06F9)) {
            return "CONTEXTO";
        }
        if (cp == 0x0640 || cp == 0x07FA || cp == 0x302E || cp == 0x302F || in(cp, 0x3031, 0x3035) || cp == 0x303B) {
            return "DISALLOWED";
        }
        if ((cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9') || cp == '-') {
            return "PVALID";
        }
        if (cp < 0x80) {
            return "DISALLOWED";
        }
        int type = Character.getType(cp);
        if (type == Character.UNASSIGNED || type == Character.SURROGATE || type == Character.PRIVATE_USE) {
            return "DISALLOWED";
        }
        if (cp == 0x200C || cp == 0x200D) {
            return "CONTEXTJ";
        }
        if (!stable(cp) || defaultIgnorable(cp) || Character.isWhitespace(cp)) {
            return "DISALLOWED";
        }
        if (in(cp, 0x20D0, 0x20FF) || in(cp, 0x1D100, 0x1D1FF) || in(cp, 0x1D200, 0x1D24F)) {
            return "DISALLOWED";
        }
        if (in(cp, 0x1100, 0x11FF) || in(cp, 0xA960, 0xA97F) || in(cp, 0xD7B0, 0xD7FF)) {
            return "DISALLOWED";
        }
        switch (type) {
            case Character.LOWERCASE_LETTER:
            case Character.UPPERCASE_LETTER:
            case Character.OTHER_LETTER:
            case Character.DECIMAL_DIGIT_NUMBER:
            case Character.MODIFIER_LETTER:
            case Character.NON_SPACING_MARK:
            case Character.COMBINING_SPACING_MARK:
                return "PVALID";
            default:
                return "DISALLOWED";
        }
    }

    // Sorted inclusive [start, end] pairs for Unicode ArabicShaping Joining_Type L, D, R (RFC 5892 Appendix A.1).
    private static final int[] JT_L = {
        0xA872, 0xA872, 0x10ACD, 0x10ACD, 0x10AD7, 0x10AD7, 0x10D00, 0x10D00, 0x10ED9, 0x10EEE, 0x10FCB, 0x10FCB
    };
    private static final int[] JT_D = {
        0x0620, 0x0620, 0x0626, 0x0626, 0x0628, 0x0628, 0x062A, 0x062E, 0x0633, 0x063F, 0x0641, 0x0647,
        0x0649, 0x064A, 0x066E, 0x066F, 0x0678, 0x0687, 0x069A, 0x06BF, 0x06C1, 0x06C2, 0x06CC, 0x06CC,
        0x06CE, 0x06CE, 0x06D0, 0x06D1, 0x06FA, 0x06FC, 0x06FF, 0x06FF, 0x0712, 0x0714, 0x071A, 0x071D,
        0x071F, 0x0727, 0x0729, 0x0729, 0x072B, 0x072B, 0x072D, 0x072E, 0x074E, 0x0758, 0x075C, 0x076A,
        0x076D, 0x0770, 0x0772, 0x0772, 0x0775, 0x0777, 0x077A, 0x077F, 0x07CA, 0x07EA, 0x0841, 0x0845,
        0x0848, 0x0848, 0x084A, 0x0853, 0x0855, 0x0855, 0x0860, 0x0860, 0x0862, 0x0865, 0x0868, 0x0868,
        0x0886, 0x0886, 0x0889, 0x088D, 0x088F, 0x088F, 0x08A0, 0x08A9, 0x08AF, 0x08B0, 0x08B3, 0x08B8,
        0x08BA, 0x08C8, 0x1807, 0x1807, 0x1820, 0x1878, 0x1887, 0x18A8, 0x18AA, 0x18AA, 0xA840, 0xA871,
        0x10AC0, 0x10AC4, 0x10AD3, 0x10AD6, 0x10AD8, 0x10ADC, 0x10ADE, 0x10AE0, 0x10AEB, 0x10AEE, 0x10B80, 0x10B80,
        0x10B82, 0x10B82, 0x10B86, 0x10B88, 0x10B8A, 0x10B8B, 0x10B8D, 0x10B8D, 0x10B90, 0x10B90, 0x10BAD, 0x10BAE,
        0x10D01, 0x10D21, 0x10D23, 0x10D23, 0x10EC3, 0x10EC4, 0x10EC6, 0x10EC7, 0x10F30, 0x10F32, 0x10F34, 0x10F44,
        0x10F51, 0x10F53, 0x10F70, 0x10F73, 0x10F76, 0x10F81, 0x10FB0, 0x10FB0, 0x10FB2, 0x10FB3, 0x10FB8, 0x10FB8,
        0x10FBB, 0x10FBC, 0x10FBE, 0x10FBF, 0x10FC1, 0x10FC1, 0x10FC4, 0x10FC4, 0x10FCA, 0x10FCA, 0x1E900, 0x1E943
    };
    private static final int[] JT_R = {
        0x0622, 0x0625, 0x0627, 0x0627, 0x0629, 0x0629, 0x062F, 0x0632, 0x0648, 0x0648, 0x0671, 0x0673,
        0x0675, 0x0677, 0x0688, 0x0699, 0x06C0, 0x06C0, 0x06C3, 0x06CB, 0x06CD, 0x06CD, 0x06CF, 0x06CF,
        0x06D2, 0x06D3, 0x06D5, 0x06D5, 0x06EE, 0x06EF, 0x0710, 0x0710, 0x0715, 0x0719, 0x071E, 0x071E,
        0x0728, 0x0728, 0x072A, 0x072A, 0x072C, 0x072C, 0x072F, 0x072F, 0x074D, 0x074D, 0x0759, 0x075B,
        0x076B, 0x076C, 0x0771, 0x0771, 0x0773, 0x0774, 0x0778, 0x0779, 0x0840, 0x0840, 0x0846, 0x0847,
        0x0849, 0x0849, 0x0854, 0x0854, 0x0856, 0x0858, 0x0867, 0x0867, 0x0869, 0x086A, 0x0870, 0x0882,
        0x088E, 0x088E, 0x08AA, 0x08AC, 0x08AE, 0x08AE, 0x08B1, 0x08B2, 0x08B9, 0x08B9, 0x10AC5, 0x10AC5,
        0x10AC7, 0x10AC7, 0x10AC9, 0x10ACA, 0x10ACE, 0x10AD2, 0x10ADD, 0x10ADD, 0x10AE1, 0x10AE1, 0x10AE4, 0x10AE4,
        0x10AEF, 0x10AEF, 0x10B81, 0x10B81, 0x10B83, 0x10B85, 0x10B89, 0x10B89, 0x10B8C, 0x10B8C, 0x10B8E, 0x10B8F,
        0x10B91, 0x10B91, 0x10BA9, 0x10BAC, 0x10D22, 0x10D22, 0x10EC2, 0x10EC2, 0x10F33, 0x10F33, 0x10F54, 0x10F54,
        0x10F74, 0x10F75, 0x10FB4, 0x10FB6, 0x10FB9, 0x10FBA, 0x10FBD, 0x10FBD, 0x10FC2, 0x10FC3, 0x10FC9, 0x10FC9
    };

    private static boolean inRanges(int cp, int[] ranges) {
        int lo = 0;
        int hi = (ranges.length / 2) - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int start = ranges[mid * 2];
            int end = ranges[mid * 2 + 1];
            if (cp < start) {
                hi = mid - 1;
            } else if (cp > end) {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    /** True iff {@code cp} has Unicode Canonical_Combining_Class == 9 (Virama). */
    private static boolean isVirama(int cp) {
        if (cp == 0x05B0 || cp == 0x3099 || !Character.isDefined(cp)) {
            return false;
        }
        String s = new String(Character.toChars(cp));
        if (!Normalizer.normalize(s, Normalizer.Form.NFD).equals(s)) {
            return false;
        }
        // U+3099 has CCC=8 and U+05B0 has CCC=10; canonical reordering swaps with both iff CCC == 9.
        return Normalizer.normalize(s + "\u3099", Normalizer.Form.NFD).equals("\u3099" + s)
                && Normalizer.normalize("\u05B0" + s, Normalizer.Form.NFD).equals(s + "\u05B0");
    }

    /** Unicode DerivedJoiningType Joining_Type=T (Transparent): Mn/Me/Cf minus explicit non-joining Cf exceptions. */
    private static boolean isJoiningTransparent(int cp) {
        if (in(cp, 0x0600, 0x0605) || cp == 0x06DD || in(cp, 0x0890, 0x0891) || cp == 0x08E2
                || cp == 0x180E || cp == 0x200C || cp == 0x200D || in(cp, 0x2066, 0x2069)
                || cp == 0x110BD || cp == 0x110CD) {
            return false;
        }
        int type = Character.getType(cp);
        return type == Character.NON_SPACING_MARK || type == Character.ENCLOSING_MARK || type == Character.FORMAT;
    }

    /** RFC 5892 Appendix A.1 (ZWNJ) and Appendix A.2 (ZWJ) context rules. */
    private static boolean validContextj(int[] label, int pos) {
        int cp = label[pos];
        if (cp == 0x200D) {
            return pos > 0 && isVirama(label[pos - 1]);
        }
        if (cp == 0x200C) {
            if (pos > 0 && isVirama(label[pos - 1])) {
                return true;
            }
            boolean leftOk = false;
            for (int i = pos - 1; i >= 0; i--) {
                if (isJoiningTransparent(label[i])) {
                    continue;
                }
                leftOk = inRanges(label[i], JT_L) || inRanges(label[i], JT_D);
                break;
            }
            if (!leftOk) {
                return false;
            }
            for (int i = pos + 1; i < label.length; i++) {
                if (isJoiningTransparent(label[i])) {
                    continue;
                }
                return inRanges(label[i], JT_R) || inRanges(label[i], JT_D);
            }
            return false;
        }
        return false;
    }

    private static boolean validContexto(int[] label, int pos) {
        int cp = label[pos];
        if (cp == 0x00B7) {
            return pos > 0 && pos < label.length - 1 && label[pos - 1] == 0x6C && label[pos + 1] == 0x6C;
        }
        if (cp == 0x0375) {
            return pos < label.length - 1 && Character.UnicodeScript.of(label[pos + 1]) == Character.UnicodeScript.GREEK;
        }
        if (cp == 0x05F3 || cp == 0x05F4) {
            return pos > 0 && Character.UnicodeScript.of(label[pos - 1]) == Character.UnicodeScript.HEBREW;
        }
        if (cp == 0x30FB) {
            for (int c : label) {
                if (c == 0x30FB) {
                    continue;
                }
                Character.UnicodeScript s = Character.UnicodeScript.of(c);
                if (s == Character.UnicodeScript.HIRAGANA || s == Character.UnicodeScript.KATAKANA
                        || s == Character.UnicodeScript.HAN) {
                    return true;
                }
            }
            return false;
        }
        if (in(cp, 0x0660, 0x0669)) {
            for (int c : label) {
                if (in(c, 0x06F0, 0x06F9)) {
                    return false;
                }
            }
            return true;
        }
        if (in(cp, 0x06F0, 0x06F9)) {
            for (int c : label) {
                if (in(c, 0x0660, 0x0669)) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static String bidi(int cp) {
        switch (Character.getDirectionality(cp)) {
            case Character.DIRECTIONALITY_LEFT_TO_RIGHT: return "L";
            case Character.DIRECTIONALITY_RIGHT_TO_LEFT: return "R";
            case Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC: return "AL";
            case Character.DIRECTIONALITY_EUROPEAN_NUMBER: return "EN";
            case Character.DIRECTIONALITY_EUROPEAN_NUMBER_SEPARATOR: return "ES";
            case Character.DIRECTIONALITY_EUROPEAN_NUMBER_TERMINATOR: return "ET";
            case Character.DIRECTIONALITY_ARABIC_NUMBER: return "AN";
            case Character.DIRECTIONALITY_COMMON_NUMBER_SEPARATOR: return "CS";
            case Character.DIRECTIONALITY_NONSPACING_MARK: return "NSM";
            case Character.DIRECTIONALITY_BOUNDARY_NEUTRAL: return "BN";
            case Character.DIRECTIONALITY_OTHER_NEUTRALS: return "ON";
            case Character.DIRECTIONALITY_UNDEFINED: return "";
            default: return "OTHER";
        }
    }

    private static void checkBidi(int[] label) throws IdnaException {
        boolean bidiLabel = false;
        for (int cp : label) {
            String d = bidi(cp);
            if (d.isEmpty()) {
                throw new IdnaException("Unknown directionality");
            }
            if (d.equals("R") || d.equals("AL") || d.equals("AN")) {
                bidiLabel = true;
            }
        }
        if (!bidiLabel) {
            return;
        }
        String first = bidi(label[0]);
        boolean rtl;
        if (first.equals("R") || first.equals("AL")) {
            rtl = true;
        } else if (first.equals("L")) {
            rtl = false;
        } else {
            throw new IdnaException("First codepoint in label must be directionality L, R or AL");
        }
        boolean validEnding = false;
        String numberType = null;
        java.util.Set<String> rtlAllowed = java.util.Set.of("R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM");
        java.util.Set<String> ltrAllowed = java.util.Set.of("L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM");
        for (int cp : label) {
            String d = bidi(cp);
            if (rtl) {
                if (!rtlAllowed.contains(d)) {
                    throw new IdnaException("Invalid direction for codepoint in a right-to-left label");
                }
                if (d.equals("R") || d.equals("AL") || d.equals("EN") || d.equals("AN")) {
                    validEnding = true;
                } else if (!d.equals("NSM")) {
                    validEnding = false;
                }
                if (d.equals("AN") || d.equals("EN")) {
                    if (numberType == null) {
                        numberType = d;
                    } else if (!numberType.equals(d)) {
                        throw new IdnaException("Can not mix numeral types in a right-to-left label");
                    }
                }
            } else {
                if (!ltrAllowed.contains(d)) {
                    throw new IdnaException("Invalid direction for codepoint in a left-to-right label");
                }
                if (d.equals("L") || d.equals("EN")) {
                    validEnding = true;
                } else if (!d.equals("NSM")) {
                    validEnding = false;
                }
            }
        }
        if (!validEnding) {
            throw new IdnaException("Label ends with illegal codepoint directionality");
        }
    }
}
