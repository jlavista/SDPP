package net.sdpp;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Strict structural validators for the HTML, JavaScript, CSS and JSON bindings (port of text_formats.py). */
final class TextFormats {
    private TextFormats() {
    }

    static class TextFormatException extends Exception {
        private static final long serialVersionUID = 1L;

        TextFormatException(String message) {
            super(message);
        }
    }

    static final class DuplicateKeyException extends TextFormatException {
        private static final long serialVersionUID = 1L;
        final String key;

        DuplicateKeyException(String message, String key) {
            super(message);
            this.key = key;
        }
    }

    record JsonMember(String key, int keyStart, int valStart, int valEnd) {
    }

    record JsonLayout(int openBrace, int closeBrace, List<JsonMember> members) {
    }

    // --- Python str predicates on code points ---

    static boolean isSpace(int c) {
        return (c >= 0x09 && c <= 0x0D) || (c >= 0x1C && c <= 0x20) || c == 0x85 || c == 0xA0 || c == 0x1680
                || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F
                || c == 0x3000;
    }

    static boolean isAlpha(int c) {
        return Character.isLetter(c);
    }

    static boolean isDigit(int c) {
        int t = Character.getType(c);
        if (t == Character.DECIMAL_DIGIT_NUMBER) {
            return true;
        }
        if (t == Character.OTHER_NUMBER) {
            int v = Character.getNumericValue(c);
            return v >= 0 && v <= 9 && Character.digit(c, 10) < 0 && isDigitLike(c);
        }
        return false;
    }

    private static boolean isDigitLike(int c) {
        // Python's isdigit() covers Numeric_Type=Digit: superscripts, circled/parenthesized/full-stop digits, etc.
        return (c == 0xB2 || c == 0xB3 || c == 0xB9 || (c >= 0x2070 && c <= 0x2079) || (c >= 0x2080 && c <= 0x2089)
                || (c >= 0x2460 && c <= 0x2468) || (c >= 0x2474 && c <= 0x247C) || (c >= 0x2488 && c <= 0x2490)
                || c == 0x24EA || (c >= 0x24F5 && c <= 0x24FD) || c == 0x24FF || (c >= 0x2776 && c <= 0x277E)
                || (c >= 0x2780 && c <= 0x2788) || (c >= 0x278A && c <= 0x2792) || (c >= 0x1369 && c <= 0x1371)
                || c == 0x19DA || (c >= 0x10A40 && c <= 0x10A43) || (c >= 0x1F100 && c <= 0x1F10A));
    }

    static boolean isAlnum(int c) {
        if (Character.isLetter(c)) {
            return true;
        }
        int t = Character.getType(c);
        return t == Character.DECIMAL_DIGIT_NUMBER || t == Character.LETTER_NUMBER || t == Character.OTHER_NUMBER;
    }

    private static int[] decodeNoNul(byte[] data, String label) throws TextFormatException {
        for (byte b : data) {
            if (b == 0) {
                throw new TextFormatException(label + " must not contain NUL bytes");
            }
        }
        String s = Bytes.utf8(data);
        if (s == null) {
            throw new TextFormatException(label + " must be valid UTF-8");
        }
        int[] cps = s.codePoints().toArray();
        if (cps.length > 0 && cps[0] == 0xFEFF) {
            int[] out = new int[cps.length - 1];
            System.arraycopy(cps, 1, out, 0, out.length);
            return out;
        }
        return cps;
    }

    private static boolean startsWith(int[] t, int at, String p) {
        if (at < 0 || at + p.length() > t.length) {
            return false;
        }
        for (int k = 0; k < p.length(); k++) {
            if (t[at + k] != p.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static int find(int[] t, String p, int from) {
        for (int i = Math.max(from, 0); i + p.length() <= t.length; i++) {
            if (startsWith(t, i, p)) {
                return i;
            }
        }
        return -1;
    }

    private static int find(int[] t, int ch, int from) {
        for (int i = Math.max(from, 0); i < t.length; i++) {
            if (t[i] == ch) {
                return i;
            }
        }
        return -1;
    }

    /** Python re.IGNORECASE equality for an ASCII pattern character. */
    private static boolean eqIgnoreCase(int c, int p) {
        if (c == p) {
            return true;
        }
        return Character.toLowerCase(c) == Character.toLowerCase(p) || Character.toUpperCase(c) == Character.toUpperCase(p);
    }

    // --- HTML ---

    private static final String HTML_WS = " \t\r\n\f";

    private static boolean htmlWs(int c) {
        return c < 128 && HTML_WS.indexOf(c) >= 0;
    }

    private static boolean tagStart(int c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    private static boolean tagPart(int c) {
        return tagStart(c) || (c >= '0' && c <= '9') || c == ':' || c == '-';
    }

    /** Length of the match of ^[A-Za-z][A-Za-z0-9:-]* at {@code at}, or 0. */
    private static int tagName(int[] t, int at) {
        if (at >= t.length || !tagStart(t[at])) {
            return 0;
        }
        int j = at + 1;
        while (j < t.length && tagPart(t[j])) {
            j++;
        }
        return j - at;
    }

    private static String str(int[] t, int a, int b) {
        return new String(t, a, b - a);
    }

    private static boolean doctypeAt(int[] t, int i) {
        String word = "<!doctype";
        if (i + word.length() > t.length) {
            return false;
        }
        for (int k = 0; k < word.length(); k++) {
            if (!eqIgnoreCase(t[i + k], word.charAt(k))) {
                return false;
            }
        }
        int p = i + word.length();
        int ws = p;
        while (p < t.length && isSpace(t[p])) {
            p++;
        }
        if (p == ws) {
            return false;
        }
        String html = "html";
        if (p + 4 > t.length) {
            return false;
        }
        for (int k = 0; k < 4; k++) {
            if (!eqIgnoreCase(t[p + k], html.charAt(k))) {
                return false;
            }
        }
        p += 4;
        return p < t.length && (isSpace(t[p]) || t[p] == '>');
    }

    static void checkHtml(byte[] data) throws TextFormatException {
        int[] text = decodeNoNul(data, "HTML");
        int n = text.length;
        int i = 0;
        String firstSig = null;
        String lastSig = null;
        while (i < n) {
            if (htmlWs(text[i])) {
                i++;
                continue;
            }
            if (text[i] != '<') {
                if (firstSig == null) {
                    throw new TextFormatException("HTML must begin with <!DOCTYPE html> or <html>");
                }
                int j = find(text, '<', i);
                if (j < 0) {
                    j = n;
                }
                boolean nonWs = false;
                for (int k = i; k < j; k++) {
                    if (!htmlWs(text[k])) {
                        nonWs = true;
                        break;
                    }
                }
                if (nonWs) {
                    lastSig = "text";
                }
                i = j;
                continue;
            }
            if (startsWith(text, i, "<!--")) {
                int bodyStart = i + 4;
                if (startsWith(text, bodyStart, ">")) {
                    i = bodyStart + 1;
                    continue;
                }
                if (startsWith(text, bodyStart, "->")) {
                    i = bodyStart + 2;
                    continue;
                }
                i = bodyStart;
                while (i + 2 < n && !(text[i] == '-' && text[i + 1] == '-'
                        && (text[i + 2] == '>' || (text[i + 2] == '!' && i + 3 < n && text[i + 3] == '>')))) {
                    i++;
                }
                if (i + 2 >= n) {
                    throw new TextFormatException("Unclosed HTML comment");
                }
                i += text[i + 2] == '!' ? 4 : 3;
                continue;
            }
            if (i + 1 < n && text[i + 1] == '!' && doctypeAt(text, i)) {
                int gt = find(text, '>', i + 2);
                if (gt < 0) {
                    throw new TextFormatException("Unclosed HTML DOCTYPE declaration");
                }
                if (firstSig == null) {
                    firstSig = "doctype";
                }
                lastSig = "doctype";
                i = gt + 1;
                continue;
            }
            if (startsWith(text, i, "</")) {
                int len = tagName(text, i + 2);
                if (len == 0) {
                    throw new TextFormatException("Malformed HTML closing tag");
                }
                String tag = str(text, i + 2, i + 2 + len).toLowerCase(java.util.Locale.ROOT);
                int gt = find(text, '>', i + 2 + len);
                if (gt < 0) {
                    throw new TextFormatException("Unclosed HTML closing tag");
                }
                if (firstSig == null) {
                    throw new TextFormatException("HTML must begin with <!DOCTYPE html> or <html>");
                }
                lastSig = "/" + tag;
                i = gt + 1;
                continue;
            }
            int len = tagName(text, i + 1);
            if (len == 0) {
                if (firstSig == null) {
                    throw new TextFormatException("HTML must begin with <!DOCTYPE html> or <html>");
                }
                lastSig = "text";
                i++;
                continue;
            }
            String tag = str(text, i + 1, i + 1 + len).toLowerCase(java.util.Locale.ROOT);
            int p = i + 1 + len;
            int quote = -1;
            while (p < n) {
                int ch = text[p];
                if (quote != -1) {
                    if (ch == quote) {
                        quote = -1;
                    }
                } else if (ch == '\'' || ch == '"') {
                    quote = ch;
                } else if (ch == '>') {
                    break;
                }
                p++;
            }
            if (p >= n || quote != -1) {
                throw new TextFormatException("Unclosed HTML tag");
            }
            if (firstSig == null) {
                if (!tag.equals("html")) {
                    throw new TextFormatException("HTML must begin with <!DOCTYPE html> or <html>");
                }
                firstSig = "html";
            }
            if (tag.equals("plaintext")) {
                throw new TextFormatException("HTML plaintext consumes the rest of the document");
            }
            lastSig = tag;
            i = p + 1;
            if (java.util.Set.of("script", "style", "textarea", "title", "iframe", "xmp", "noembed",
                    "noframes", "noscript").contains(tag)) {
                int cmEnd = -1;
                for (int s = i; s + 2 + tag.length() < n; s++) {
                    if (text[s] != '<' || text[s + 1] != '/') {
                        continue;
                    }
                    boolean ok = true;
                    for (int k = 0; k < tag.length(); k++) {
                        if (!eqIgnoreCase(text[s + 2 + k], tag.charAt(k))) {
                            ok = false;
                            break;
                        }
                    }
                    int after = s + 2 + tag.length();
                    if (ok && (htmlWs(text[after]) || text[after] == '/' || text[after] == '>')) {
                        cmEnd = after;
                        break;
                    }
                }
                if (cmEnd < 0) {
                    throw new TextFormatException("Unclosed <" + tag + "> element in HTML");
                }
                int gt = find(text, '>', cmEnd);
                if (gt < 0) {
                    throw new TextFormatException("Unclosed </" + tag + "> tag in HTML");
                }
                lastSig = "/" + tag;
                i = gt + 1;
            }
        }
        if (!"doctype".equals(firstSig) && !"html".equals(firstSig)) {
            throw new TextFormatException("HTML must begin with <!DOCTYPE html> or <html>");
        }
        if (!"/html".equals(lastSig)) {
            throw new TextFormatException("HTML must end with </html>");
        }
    }

    // --- JavaScript ---

    private static final Set<String> JS_REGEX_KEYWORDS = Set.of("return", "case", "throw", "in", "of", "typeof",
            "void", "delete", "new", "yield", "await", "else", "do", "export", "default");
    private static final String JS_REGEX_PUNCT = "([{,;:=!?&|^~+*%<>";

    private static boolean jsLineTerm(int c) {
        return c == '\n' || c == '\r' || c == 0x2028 || c == 0x2029;
    }

    private static final class JsState {
        final int[] text;
        final int n;
        boolean regexAllowed = true;
        String prevWord = "";
        final Deque<Integer> templateBraces = new ArrayDeque<>();
        int braceDepth = 0;

        JsState(int[] text) {
            this.text = text;
            this.n = text.length;
        }

        int scanTemplate(int pos) throws TextFormatException {
            while (pos < n) {
                int ch = text[pos];
                if (ch == '\\') {
                    pos += 2;
                    if (pos > n) {
                        throw new TextFormatException("Unterminated escape in JavaScript template literal");
                    }
                    continue;
                }
                if (ch == '`') {
                    regexAllowed = false;
                    prevWord = "";
                    return pos + 1;
                }
                if (ch == '$' && pos + 1 < n && text[pos + 1] == '{') {
                    templateBraces.push(braceDepth);
                    braceDepth++;
                    regexAllowed = true;
                    prevWord = "";
                    return pos + 2;
                }
                pos++;
            }
            throw new TextFormatException("Unclosed template literal in JavaScript");
        }
    }

    static void checkJs(byte[] data) throws TextFormatException {
        if (data.length == 0) {
            throw new TextFormatException("JavaScript file is empty");
        }
        int[] text = decodeNoNul(data, "JavaScript");
        JsState st = new JsState(text);
        int n = text.length;
        int i = 0;
        if (startsWith(text, 0, "#!")) {
            while (i < n && !jsLineTerm(text[i])) {
                i++;
            }
        }
        Deque<Boolean> parenStmt = new ArrayDeque<>();
        while (i < n) {
            int ch = text[i];
            if (isSpace(ch)) {
                i++;
                continue;
            }
            if (ch == '/') {
                int nxt = i + 1 < n ? text[i + 1] : -1;
                if (nxt == '/') {
                    i += 2;
                    while (i < n && !jsLineTerm(text[i])) {
                        i++;
                    }
                    continue;
                }
                if (nxt == '*') {
                    int end = find(text, "*/", i + 2);
                    if (end < 0) {
                        throw new TextFormatException("Unclosed block comment in JavaScript");
                    }
                    i = end + 2;
                    continue;
                }
                if (st.regexAllowed) {
                    i++;
                    boolean inClass = false;
                    boolean closed = false;
                    while (i < n) {
                        int rc = text[i];
                        if (jsLineTerm(rc)) {
                            throw new TextFormatException("Unterminated regular expression in JavaScript");
                        }
                        if (rc == '\\') {
                            i += 2;
                            if (i > n) {
                                throw new TextFormatException("Unterminated regular expression escape in JavaScript");
                            }
                            continue;
                        }
                        if (rc == '[') {
                            inClass = true;
                        } else if (rc == ']' && inClass) {
                            inClass = false;
                        } else if (rc == '/' && !inClass) {
                            i++;
                            while (i < n && isAlpha(text[i])) {
                                i++;
                            }
                            closed = true;
                            break;
                        }
                        i++;
                    }
                    if (!closed) {
                        throw new TextFormatException("Unclosed regular expression in JavaScript");
                    }
                    st.regexAllowed = false;
                    st.prevWord = "";
                    continue;
                }
                i += nxt == '=' ? 2 : 1;
                st.regexAllowed = true;
                st.prevWord = "";
                continue;
            }
            if (ch == '\'' || ch == '"') {
                int quote = ch;
                i++;
                boolean closed = false;
                while (i < n) {
                    int sc = text[i];
                    if (sc == '\\') {
                        i += 2;
                        if (i > n) {
                            throw new TextFormatException("Unterminated string escape in JavaScript");
                        }
                        if (text[i - 1] == '\r' && i < n && text[i] == '\n') {
                            i++;
                        }
                        continue;
                    }
                    if (sc == '\n' || sc == '\r') {
                        throw new TextFormatException("Unterminated string literal in JavaScript");
                    }
                    if (sc == quote) {
                        i++;
                        closed = true;
                        break;
                    }
                    i++;
                }
                if (!closed) {
                    throw new TextFormatException("Unclosed string literal in JavaScript");
                }
                st.regexAllowed = false;
                st.prevWord = "";
                continue;
            }
            if (ch == '`') {
                i = st.scanTemplate(i + 1);
                continue;
            }
            if (ch == '{') {
                st.braceDepth++;
                st.regexAllowed = true;
                st.prevWord = "";
                i++;
                continue;
            }
            if (ch == '}') {
                st.braceDepth--;
                if (!st.templateBraces.isEmpty() && st.braceDepth == st.templateBraces.peek()) {
                    st.templateBraces.pop();
                    i = st.scanTemplate(i + 1);
                    continue;
                }
                st.regexAllowed = true;
                st.prevWord = "";
                i++;
                continue;
            }
            if (isAlpha(ch) || ch == '_' || ch == '$') {
                int start = i;
                i++;
                while (i < n && (isAlnum(text[i]) || text[i] == '_' || text[i] == '$')) {
                    i++;
                }
                String word = str(text, start, i);
                st.regexAllowed = JS_REGEX_KEYWORDS.contains(word);
                st.prevWord = word;
                continue;
            }
            if (isDigit(ch)) {
                i++;
                while (i < n && (isAlnum(text[i]) || text[i] == '.' || text[i] == '_')) {
                    i++;
                }
                st.regexAllowed = false;
                st.prevWord = "";
                continue;
            }
            if (ch == '(') {
                String w = st.prevWord;
                parenStmt.push(w.equals("if") || w.equals("while") || w.equals("for") || w.equals("with"));
                st.regexAllowed = true;
                st.prevWord = "";
                i++;
                continue;
            }
            if (ch == ')') {
                st.regexAllowed = !parenStmt.isEmpty() && parenStmt.pop();
                st.prevWord = "";
                i++;
                continue;
            }
            if (ch == ']') {
                st.regexAllowed = false;
                st.prevWord = "";
                i++;
                continue;
            }
            if ((ch == '+' || ch == '-') && i + 1 < n && text[i + 1] == ch) {
                st.prevWord = "";
                i += 2;
                continue;
            }
            st.regexAllowed = (ch < 128 && JS_REGEX_PUNCT.indexOf(ch) >= 0) || ch == '-';
            st.prevWord = "";
            i++;
        }
        if (!st.templateBraces.isEmpty()) {
            throw new TextFormatException("Unclosed template expression in JavaScript");
        }
    }

    // --- CSS ---

    static void checkCss(byte[] data) throws TextFormatException {
        if (data.length == 0) {
            throw new TextFormatException("CSS file is empty");
        }
        int[] text = decodeNoNul(data, "CSS");
        int n = text.length;
        int i = 0;
        int brace = 0;
        int paren = 0;
        while (i < n) {
            int ch = text[i];
            if (ch == '/' && i + 1 < n && text[i + 1] == '*') {
                int end = find(text, "*/", i + 2);
                if (end < 0) {
                    throw new TextFormatException("Unclosed comment in CSS");
                }
                i = end + 2;
                continue;
            }
            if (ch == '\'' || ch == '"') {
                int quote = ch;
                i++;
                boolean closed = false;
                while (i < n) {
                    int sc = text[i];
                    if (sc == '\\') {
                        i += 2;
                        if (i > n) {
                            throw new TextFormatException("Unterminated escape in CSS string");
                        }
                        if (text[i - 1] == '\r' && i < n && text[i] == '\n') {
                            i++;
                        }
                        continue;
                    }
                    if (sc == '\n' || sc == '\r' || sc == '\f') {
                        throw new TextFormatException("Unterminated string in CSS");
                    }
                    if (sc == quote) {
                        i++;
                        closed = true;
                        break;
                    }
                    i++;
                }
                if (!closed) {
                    throw new TextFormatException("Unclosed string in CSS");
                }
                continue;
            }
            if (ch == '\\') {
                if (i + 1 >= n) {
                    throw new TextFormatException("Dangling escape at end of CSS");
                }
                i += 2;
                continue;
            }
            if (ch == '{') {
                brace++;
            } else if (ch == '}') {
                brace--;
                if (brace < 0) {
                    throw new TextFormatException("Unbalanced '}' in CSS");
                }
            } else if (ch == '(') {
                paren++;
            } else if (ch == ')') {
                paren--;
                if (paren < 0) {
                    throw new TextFormatException("Unbalanced ')' in CSS");
                }
            }
            i++;
        }
        if (brace != 0 || paren != 0) {
            throw new TextFormatException("Unclosed block or parentheses in CSS");
        }
    }

    // --- JSON ---

    static final int JSON_MAX_DEPTH = 256;

    private static boolean jsonWs(int b) {
        return b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D;
    }

    private static boolean hex(int b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    }

    private static int skipWs(byte[] d, int pos) {
        while (pos < d.length && jsonWs(d[pos] & 0xFF)) {
            pos++;
        }
        return pos;
    }

    private record Parsed(String value, int end) {
    }

    private static String seg(byte[] d, int a, int b) {
        return new String(d, a, b - a, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static boolean hex4(byte[] d, int at) {
        if (at + 4 > d.length) {
            return false;
        }
        for (int k = 0; k < 4; k++) {
            if (!hex(d[at + k] & 0xFF)) {
                return false;
            }
        }
        return true;
    }

    private static Parsed parseString(byte[] d, int pos) throws TextFormatException {
        int n = d.length;
        if (pos >= n || d[pos] != 0x22) {
            throw new TextFormatException("Expected JSON string");
        }
        pos++;
        StringBuilder out = new StringBuilder();
        int segStart = pos;
        while (pos < n) {
            int b = d[pos] & 0xFF;
            if (b == 0x22) {
                if (pos > segStart) {
                    out.append(seg(d, segStart, pos));
                }
                return new Parsed(out.toString(), pos + 1);
            }
            if (b < 0x20) {
                throw new TextFormatException("Unescaped control character in JSON string");
            }
            if (b == 0x5C) {
                if (pos > segStart) {
                    out.append(seg(d, segStart, pos));
                }
                pos++;
                if (pos >= n) {
                    throw new TextFormatException("Unterminated JSON string escape");
                }
                int esc = d[pos] & 0xFF;
                switch (esc) {
                    case 0x22 -> out.append('"');
                    case 0x5C -> out.append('\\');
                    case 0x2F -> out.append('/');
                    case 0x62 -> out.append('\b');
                    case 0x66 -> out.append('\f');
                    case 0x6E -> out.append('\n');
                    case 0x72 -> out.append('\r');
                    case 0x74 -> out.append('\t');
                    case 0x75 -> {
                    }
                    default -> throw new TextFormatException("Invalid escape sequence in JSON string");
                }
                if (esc == 0x75) {
                    if (pos + 5 > n || !hex4(d, pos + 1)) {
                        throw new TextFormatException("Invalid \\u escape in JSON string");
                    }
                    int code = Integer.parseInt(Bytes.latin1(Bytes.slice(d, pos + 1, pos + 5)), 16);
                    pos += 5;
                    if (code >= 0xD800 && code <= 0xDBFF) {
                        if (pos + 6 > n || d[pos] != '\\' || d[pos + 1] != 'u' || !hex4(d, pos + 2)) {
                            throw new TextFormatException("Unpaired high surrogate in JSON string");
                        }
                        int low = Integer.parseInt(Bytes.latin1(Bytes.slice(d, pos + 2, pos + 6)), 16);
                        if (low < 0xDC00 || low > 0xDFFF) {
                            throw new TextFormatException("Invalid surrogate pair in JSON string");
                        }
                        pos += 6;
                        out.appendCodePoint(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00));
                    } else if (code >= 0xDC00 && code <= 0xDFFF) {
                        throw new TextFormatException("Unpaired low surrogate in JSON string");
                    } else {
                        out.appendCodePoint(code);
                    }
                } else {
                    pos++;
                }
                segStart = pos;
                continue;
            }
            pos++;
        }
        throw new TextFormatException("Unterminated JSON string");
    }

    private static boolean digit(byte[] d, int pos) {
        return pos < d.length && d[pos] >= 0x30 && d[pos] <= 0x39;
    }

    private static int parseNumber(byte[] d, int pos) throws TextFormatException {
        int n = d.length;
        if (pos < n && d[pos] == 0x2D) {
            pos++;
        }
        if (!digit(d, pos)) {
            throw new TextFormatException("Invalid JSON number");
        }
        if (d[pos] == 0x30) {
            pos++;
            if (digit(d, pos)) {
                throw new TextFormatException("Leading zero in JSON number");
            }
        } else {
            while (digit(d, pos)) {
                pos++;
            }
        }
        if (pos < n && d[pos] == 0x2E) {
            pos++;
            if (!digit(d, pos)) {
                throw new TextFormatException("Invalid fractional part in JSON number");
            }
            while (digit(d, pos)) {
                pos++;
            }
        }
        if (pos < n && (d[pos] == 0x65 || d[pos] == 0x45)) {
            pos++;
            if (pos < n && (d[pos] == 0x2B || d[pos] == 0x2D)) {
                pos++;
            }
            if (!digit(d, pos)) {
                throw new TextFormatException("Invalid exponent in JSON number");
            }
            while (digit(d, pos)) {
                pos++;
            }
        }
        return pos;
    }

    private static int parseValue(byte[] d, int pos, int depth) throws TextFormatException {
        if (depth > JSON_MAX_DEPTH) {
            throw new TextFormatException("JSON nesting exceeds maximum depth");
        }
        int n = d.length;
        if (pos >= n) {
            throw new TextFormatException("Unexpected end of JSON");
        }
        int b = d[pos] & 0xFF;
        if (b == 0x7B) {
            return parseObjectInner(d, pos, depth + 1, null);
        }
        if (b == 0x5B) {
            pos = skipWs(d, pos + 1);
            if (pos < n && d[pos] == 0x5D) {
                return pos + 1;
            }
            while (true) {
                pos = parseValue(d, pos, depth + 1);
                pos = skipWs(d, pos);
                if (pos >= n) {
                    throw new TextFormatException("Unterminated JSON array");
                }
                if (d[pos] == 0x5D) {
                    return pos + 1;
                }
                if (d[pos] != 0x2C) {
                    throw new TextFormatException("Expected ',' or ']' in JSON array");
                }
                pos = skipWs(d, pos + 1);
            }
        }
        if (b == 0x22) {
            return parseString(d, pos).end();
        }
        if (b == 0x74 && Bytes.regionEquals(d, pos, Bytes.ascii("true"))) {
            return pos + 4;
        }
        if (b == 0x66 && Bytes.regionEquals(d, pos, Bytes.ascii("false"))) {
            return pos + 5;
        }
        if (b == 0x6E && Bytes.regionEquals(d, pos, Bytes.ascii("null"))) {
            return pos + 4;
        }
        if (b == 0x2D || (b >= 0x30 && b <= 0x39)) {
            return parseNumber(d, pos);
        }
        throw new TextFormatException("Invalid JSON value");
    }

    private static int parseObjectInner(byte[] d, int pos, int depth, List<JsonMember> members)
            throws TextFormatException {
        if (depth > JSON_MAX_DEPTH) {
            throw new TextFormatException("JSON nesting exceeds maximum depth");
        }
        int n = d.length;
        if (pos >= n || d[pos] != 0x7B) {
            throw new TextFormatException("JSON root must be an object {...}");
        }
        pos = skipWs(d, pos + 1);
        Set<String> seen = new HashSet<>();
        if (pos < n && d[pos] == 0x7D) {
            return pos + 1;
        }
        while (true) {
            int keyStart = pos;
            Parsed key = parseString(d, pos);
            pos = key.end();
            if (!seen.add(key.value())) {
                throw new DuplicateKeyException("Duplicate JSON object key: " + pyRepr(key.value()), key.value());
            }
            pos = skipWs(d, pos);
            if (pos >= n || d[pos] != 0x3A) {
                throw new TextFormatException("Expected ':' after JSON object key");
            }
            int valStart = skipWs(d, pos + 1);
            int valEnd = parseValue(d, valStart, depth);
            if (members != null) {
                members.add(new JsonMember(key.value(), keyStart, valStart, valEnd));
            }
            pos = skipWs(d, valEnd);
            if (pos >= n) {
                throw new TextFormatException("Unterminated JSON object");
            }
            if (d[pos] == 0x7D) {
                return pos + 1;
            }
            if (d[pos] != 0x2C) {
                throw new TextFormatException("Expected ',' or '}' in JSON object");
            }
            pos = skipWs(d, pos + 1);
        }
    }

    private static String pyRepr(String s) {
        String q = s.contains("'") && !s.contains("\"") ? "\"" : "'";
        StringBuilder b = new StringBuilder(q);
        s.codePoints().forEach(c -> {
            if (c == '\\') {
                b.append("\\\\");
            } else if (c == q.charAt(0)) {
                b.append('\\').append((char) c);
            } else if (c == '\n') {
                b.append("\\n");
            } else if (c == '\r') {
                b.append("\\r");
            } else if (c == '\t') {
                b.append("\\t");
            } else if (c < 0x20 || c == 0x7F) {
                b.append(String.format("\\x%02x", c));
            } else {
                b.appendCodePoint(c);
            }
        });
        return b.append(q).toString();
    }

    static JsonLayout parseJsonObject(byte[] d) throws TextFormatException {
        if (Bytes.startsWith(d, new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF})) {
            throw new TextFormatException("JSON must not include a UTF-8 BOM");
        }
        if (Bytes.utf8(d) == null) {
            throw new TextFormatException("JSON must be valid UTF-8");
        }
        int start = skipWs(d, 0);
        if (start >= d.length || d[start] != 0x7B) {
            throw new TextFormatException("JSON root must be an object {...}");
        }
        List<JsonMember> members = new ArrayList<>();
        int end = parseObjectInner(d, start, 1, members);
        if (skipWs(d, end) != d.length) {
            throw new TextFormatException("Trailing characters after JSON object");
        }
        return new JsonLayout(start, end - 1, List.copyOf(members));
    }

    static List<String> parseJsonStringArray(byte[] d, int start, int end) throws TextFormatException {
        int pos = start;
        if (pos >= end || d[pos] != 0x5B) {
            throw new TextFormatException("\"$sdpp\" value must be a JSON array of strings");
        }
        pos = skipWs(d, pos + 1);
        List<String> items = new ArrayList<>();
        if (pos < end && d[pos] == 0x5D) {
            if (pos + 1 != end) {
                throw new TextFormatException("Malformed \"$sdpp\" array");
            }
            return items;
        }
        while (true) {
            Parsed s = parseString(d, pos);
            items.add(s.value());
            pos = skipWs(d, s.end());
            if (pos >= end) {
                throw new TextFormatException("Unterminated \"$sdpp\" array");
            }
            if (d[pos] == 0x5D) {
                if (pos + 1 != end) {
                    throw new TextFormatException("Malformed \"$sdpp\" array");
                }
                return items;
            }
            if (d[pos] != 0x2C) {
                throw new TextFormatException("Expected \",\" or \"]\" in \"$sdpp\" array");
            }
            pos = skipWs(d, pos + 1);
        }
    }
}
