using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

internal class TextFormatError : Exception
{
    public TextFormatError(string message) : base(message) { }
}

internal sealed class TextDuplicateKeyError : TextFormatError
{
    public TextDuplicateKeyError(string message, string key) : base(message) { Key = key; }
    public string Key { get; }
}

internal sealed record JsonMember(string Key, int KeyStart, int ValStart, int ValEnd);

internal sealed record JsonObjectLayout(int OpenBrace, int CloseBrace, List<JsonMember> Members);

/// <summary>Port of sdpp/text_formats.py.</summary>
internal static class TextFormats
{
    private static string DecodeUtf8NoNul(byte[] data, string label)
    {
        if (Array.IndexOf(data, (byte)0) >= 0) throw new TextFormatError($"{label} must not contain NUL bytes");
        try { return B.StrictUtf8.GetString(data); }
        catch (DecoderFallbackException) { throw new TextFormatError($"{label} must be valid UTF-8"); }
    }

    private static int[] CodePoints(string s)
    {
        var o = new List<int>(s.Length);
        foreach (var r in s.EnumerateRunes()) o.Add(r.Value);
        return o.ToArray();
    }

    // --- HTML ------------------------------------------------------------------------------------

    private const string HtmlWs = " \t\r\n\f";
    private static readonly HashSet<string> HtmlRawTags = new() { "script", "style", "textarea", "title" };
    private static readonly Regex HtmlDoctype = new(@"\A<!doctype\s+html(?:\s|>)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex HtmlTagName = new(@"\A[A-Za-z][A-Za-z0-9:-]*", RegexOptions.CultureInvariant);

    public static void CheckHtml(byte[] data)
    {
        var text = DecodeUtf8NoNul(data, "HTML");
        if (text.StartsWith('\ufeff')) text = text[1..];
        var n = text.Length;
        var i = 0;
        string? firstSig = null, lastSig = null;
        while (i < n)
        {
            if (HtmlWs.Contains(text[i])) { i++; continue; }
            if (text[i] != '<')
            {
                if (firstSig is null) throw new TextFormatError("HTML must begin with <!DOCTYPE html> or <html>");
                var j = text.IndexOf('<', i);
                if (j < 0) j = n;
                if (text[i..j].Trim(HtmlWs.ToCharArray()).Length > 0) lastSig = "text";
                i = j;
                continue;
            }
            if (At(text, i, "<!--"))
            {
                var bodyStart = i + 4;
                if (At(text, bodyStart, ">")) { i = bodyStart + 1; continue; }
                if (At(text, bodyStart, "->")) { i = bodyStart + 2; continue; }
                var endStd = text.IndexOf("-->", bodyStart, StringComparison.Ordinal);
                var endAlt = text.IndexOf("--!>", bodyStart, StringComparison.Ordinal);
                if (endStd < 0 && endAlt < 0) throw new TextFormatError("Unclosed HTML comment");
                i = endStd >= 0 && (endAlt < 0 || endStd < endAlt) ? endStd + 3 : endAlt + 4;
                continue;
            }
            if (At(text, i, "<!") && HtmlDoctype.IsMatch(text[i..]))
            {
                var gt = text.IndexOf('>', i + 2);
                if (gt < 0) throw new TextFormatError("Unclosed HTML DOCTYPE declaration");
                firstSig ??= "doctype";
                lastSig = "doctype";
                i = gt + 1;
                continue;
            }
            if (At(text, i, "</"))
            {
                var m0 = HtmlTagName.Match(text[(i + 2)..]);
                if (!m0.Success) throw new TextFormatError("Malformed HTML closing tag");
                var ctag = m0.Value.ToLowerInvariant();
                var gt = text.IndexOf('>', i + 2 + ctag.Length);
                if (gt < 0) throw new TextFormatError("Unclosed HTML closing tag");
                if (firstSig is null) throw new TextFormatError("HTML must begin with <!DOCTYPE html> or <html>");
                lastSig = "/" + ctag;
                i = gt + 1;
                continue;
            }
            var m = HtmlTagName.Match(text[(i + 1)..]);
            if (!m.Success)
            {
                if (firstSig is null) throw new TextFormatError("HTML must begin with <!DOCTYPE html> or <html>");
                lastSig = "text";
                i++;
                continue;
            }
            var tag = m.Value.ToLowerInvariant();
            var p = i + 1 + tag.Length;
            char? quote = null;
            while (p < n)
            {
                var ch = text[p];
                if (quote is not null) { if (ch == quote) quote = null; }
                else if (ch is '\'' or '"') quote = ch;
                else if (ch == '>') break;
                p++;
            }
            if (p >= n || quote is not null) throw new TextFormatError("Unclosed HTML tag");
            if (firstSig is null)
            {
                if (tag != "html") throw new TextFormatError("HTML must begin with <!DOCTYPE html> or <html>");
                firstSig = "html";
            }
            var selfClosing = text[p - 1] == '/';
            lastSig = tag;
            i = p + 1;
            if (HtmlRawTags.Contains(tag) && !selfClosing)
            {
                var closeRe = new Regex("</" + tag + @"(?=[\s/>])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                var cm = closeRe.Match(text, i);
                if (!cm.Success) throw new TextFormatError($"Unclosed <{tag}> element in HTML");
                var gt = text.IndexOf('>', cm.Index + cm.Length);
                if (gt < 0) throw new TextFormatError($"Unclosed </{tag}> tag in HTML");
                lastSig = "/" + tag;
                i = gt + 1;
            }
        }
        if (firstSig is not ("doctype" or "html")) throw new TextFormatError("HTML must begin with <!DOCTYPE html> or <html>");
        if (lastSig != "/html") throw new TextFormatError("HTML must end with </html>");
    }

    private static bool At(string s, int pos, string prefix) =>
        pos >= 0 && pos <= s.Length && s.AsSpan(pos).StartsWith(prefix, StringComparison.Ordinal);

    // --- JavaScript ------------------------------------------------------------------------------

    private static readonly HashSet<string> JsRegexKeywords = new()
    {
        "return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "export", "default",
    };
    private const string JsRegexPunct = "([{,;:=!?&|^~+*%<>";

    private static bool IsLineTerm(int c) => c is '\n' or '\r' or 0x2028 or 0x2029;

    private static bool PyIsAlpha(int c)
    {
        if (c < 0x80) return (c | 0x20) >= 'a' && (c | 0x20) <= 'z';
        return Rune.IsValid(c) && Rune.IsLetter(new Rune(c));
    }

    private static bool PyIsDigit(int c)
    {
        if (c < 0x80) return c >= '0' && c <= '9';
        if (!Rune.IsValid(c)) return false;
        return CharUnicodeInfo.GetDigitValue(new Rune(c).ToString(), 0) >= 0;
    }

    private static bool PyIsAlnum(int c)
    {
        if (c < 0x80) return PyIsAlpha(c) || (c >= '0' && c <= '9');
        if (PyIsAlpha(c) || PyIsDigit(c)) return true;
        return Rune.IsValid(c) && CharUnicodeInfo.GetNumericValue(new Rune(c).ToString(), 0) != -1;
    }

    private static bool PyIsSpace(int c)
    {
        if (c is >= 0x1c and <= 0x1f) return true;
        return Rune.IsValid(c) && Rune.IsWhiteSpace(new Rune(c));
    }

    private static int Find(int[] t, string pat, int start)
    {
        for (var i = Math.Max(0, start); i + pat.Length <= t.Length; i++)
        {
            var ok = true;
            for (var k = 0; k < pat.Length; k++)
                if (t[i + k] != pat[k]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }

    public static void CheckJs(byte[] data)
    {
        if (data.Length == 0) throw new TextFormatError("JavaScript file is empty");
        var s = DecodeUtf8NoNul(data, "JavaScript");
        if (s.StartsWith('\ufeff')) s = s[1..];
        var text = CodePoints(s);
        var n = text.Length;
        var i = 0;
        if (n >= 2 && text[0] == '#' && text[1] == '!')
            while (i < n && !IsLineTerm(text[i])) i++;
        var regexAllowed = true;
        var prevWord = "";
        var templateBraces = new List<int>();
        var parenStmt = new List<bool>();
        var braceDepth = 0;

        int ScanTemplate(int pos)
        {
            while (pos < n)
            {
                var ch = text[pos];
                if (ch == '\\')
                {
                    pos += 2;
                    if (pos > n) throw new TextFormatError("Unterminated escape in JavaScript template literal");
                    continue;
                }
                if (ch == '`')
                {
                    regexAllowed = false;
                    prevWord = "";
                    return pos + 1;
                }
                if (ch == '$' && pos + 1 < n && text[pos + 1] == '{')
                {
                    templateBraces.Add(braceDepth);
                    braceDepth++;
                    regexAllowed = true;
                    prevWord = "";
                    return pos + 2;
                }
                pos++;
            }
            throw new TextFormatError("Unclosed template literal in JavaScript");
        }

        while (i < n)
        {
            var ch = text[i];
            if (PyIsSpace(ch)) { i++; continue; }
            if (ch == '/')
            {
                var nxt = i + 1 < n ? text[i + 1] : -1;
                if (nxt == '/')
                {
                    i += 2;
                    while (i < n && !IsLineTerm(text[i])) i++;
                    continue;
                }
                if (nxt == '*')
                {
                    var end = Find(text, "*/", i + 2);
                    if (end < 0) throw new TextFormatError("Unclosed block comment in JavaScript");
                    i = end + 2;
                    continue;
                }
                if (regexAllowed)
                {
                    i++;
                    var inClass = false;
                    var closed = false;
                    while (i < n)
                    {
                        var rc = text[i];
                        if (IsLineTerm(rc)) throw new TextFormatError("Unterminated regular expression in JavaScript");
                        if (rc == '\\')
                        {
                            i += 2;
                            if (i > n) throw new TextFormatError("Unterminated regular expression escape in JavaScript");
                            continue;
                        }
                        if (rc == '[') inClass = true;
                        else if (rc == ']' && inClass) inClass = false;
                        else if (rc == '/' && !inClass)
                        {
                            i++;
                            while (i < n && PyIsAlpha(text[i])) i++;
                            closed = true;
                            break;
                        }
                        i++;
                    }
                    if (!closed) throw new TextFormatError("Unclosed regular expression in JavaScript");
                    regexAllowed = false;
                    prevWord = "";
                    continue;
                }
                i += nxt == '=' ? 2 : 1;
                regexAllowed = true;
                prevWord = "";
                continue;
            }
            if (ch is '\'' or '"')
            {
                var quote = ch;
                i++;
                var closed = false;
                while (i < n)
                {
                    var sc = text[i];
                    if (sc == '\\')
                    {
                        i += 2;
                        if (i > n) throw new TextFormatError("Unterminated string escape in JavaScript");
                        if (text[i - 1] == '\r' && i < n && text[i] == '\n') i++;
                        continue;
                    }
                    if (sc is '\n' or '\r') throw new TextFormatError("Unterminated string literal in JavaScript");
                    if (sc == quote) { i++; closed = true; break; }
                    i++;
                }
                if (!closed) throw new TextFormatError("Unclosed string literal in JavaScript");
                regexAllowed = false;
                prevWord = "";
                continue;
            }
            if (ch == '`') { i = ScanTemplate(i + 1); continue; }
            if (ch == '{')
            {
                braceDepth++;
                regexAllowed = true;
                prevWord = "";
                i++;
                continue;
            }
            if (ch == '}')
            {
                braceDepth--;
                if (templateBraces.Count > 0 && braceDepth == templateBraces[^1])
                {
                    templateBraces.RemoveAt(templateBraces.Count - 1);
                    i = ScanTemplate(i + 1);
                    continue;
                }
                regexAllowed = true;
                prevWord = "";
                i++;
                continue;
            }
            if (PyIsAlpha(ch) || ch is '_' or '$')
            {
                var start = i;
                i++;
                while (i < n && (PyIsAlnum(text[i]) || text[i] is '_' or '$')) i++;
                var sb = new StringBuilder();
                for (var k = start; k < i; k++) sb.Append(char.ConvertFromUtf32(text[k]));
                var word = sb.ToString();
                regexAllowed = JsRegexKeywords.Contains(word);
                prevWord = word;
                continue;
            }
            if (PyIsDigit(ch))
            {
                i++;
                while (i < n && (PyIsAlnum(text[i]) || text[i] is '.' or '_')) i++;
                regexAllowed = false;
                prevWord = "";
                continue;
            }
            if (ch == '(')
            {
                parenStmt.Add(prevWord is "if" or "while" or "for" or "with");
                regexAllowed = true;
                prevWord = "";
                i++;
                continue;
            }
            if (ch == ')')
            {
                if (parenStmt.Count > 0) { regexAllowed = parenStmt[^1]; parenStmt.RemoveAt(parenStmt.Count - 1); }
                else regexAllowed = false;
                prevWord = "";
                i++;
                continue;
            }
            if (ch == ']')
            {
                regexAllowed = false;
                prevWord = "";
                i++;
                continue;
            }
            if (ch is '+' or '-' && i + 1 < n && text[i + 1] == ch)
            {
                prevWord = "";
                i += 2;
                continue;
            }
            regexAllowed = (ch < 0x80 && JsRegexPunct.Contains((char)ch)) || ch == '-';
            prevWord = "";
            i++;
        }
        if (templateBraces.Count > 0) throw new TextFormatError("Unclosed template expression in JavaScript");
    }

    // --- CSS -------------------------------------------------------------------------------------

    public static void CheckCss(byte[] data)
    {
        if (data.Length == 0) throw new TextFormatError("CSS file is empty");
        var s = DecodeUtf8NoNul(data, "CSS");
        if (s.StartsWith('\ufeff')) s = s[1..];
        var text = CodePoints(s);
        var n = text.Length;
        var i = 0;
        int braceDepth = 0, parenDepth = 0;
        while (i < n)
        {
            var ch = text[i];
            if (ch == '/' && i + 1 < n && text[i + 1] == '*')
            {
                var end = Find(text, "*/", i + 2);
                if (end < 0) throw new TextFormatError("Unclosed comment in CSS");
                i = end + 2;
                continue;
            }
            if (ch is '\'' or '"')
            {
                var quote = ch;
                i++;
                var closed = false;
                while (i < n)
                {
                    var sc = text[i];
                    if (sc == '\\')
                    {
                        i += 2;
                        if (i > n) throw new TextFormatError("Unterminated escape in CSS string");
                        if (text[i - 1] == '\r' && i < n && text[i] == '\n') i++;
                        continue;
                    }
                    if (sc is '\n' or '\r' or '\f') throw new TextFormatError("Unterminated string in CSS");
                    if (sc == quote) { i++; closed = true; break; }
                    i++;
                }
                if (!closed) throw new TextFormatError("Unclosed string in CSS");
                continue;
            }
            if (ch == '\\')
            {
                if (i + 1 >= n) throw new TextFormatError("Dangling escape at end of CSS");
                i += 2;
                continue;
            }
            if (ch == '{') braceDepth++;
            else if (ch == '}')
            {
                braceDepth--;
                if (braceDepth < 0) throw new TextFormatError("Unbalanced '}' in CSS");
            }
            else if (ch == '(') parenDepth++;
            else if (ch == ')')
            {
                parenDepth--;
                if (parenDepth < 0) throw new TextFormatError("Unbalanced ')' in CSS");
            }
            i++;
        }
        if (braceDepth != 0 || parenDepth != 0) throw new TextFormatError("Unclosed block or parentheses in CSS");
    }

    // --- JSON ------------------------------------------------------------------------------------

    private const int JsonMaxDepth = 256;

    private static bool IsJsonWs(byte b) => b is 0x20 or 0x09 or 0x0A or 0x0D;
    private static bool IsHex(byte b) => b is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';

    private static int SkipWs(byte[] d, int pos)
    {
        while (pos < d.Length && IsJsonWs(d[pos])) pos++;
        return pos;
    }

    private static (string, int) ParseString(byte[] d, int pos)
    {
        var n = d.Length;
        if (pos >= n || d[pos] != 0x22) throw new TextFormatError("Expected JSON string");
        pos++;
        var o = new StringBuilder();
        var segStart = pos;
        while (pos < n)
        {
            var b = d[pos];
            if (b == 0x22)
            {
                if (pos > segStart) o.Append(Utf8Segment(d, segStart, pos));
                return (o.ToString(), pos + 1);
            }
            if (b < 0x20) throw new TextFormatError("Unescaped control character in JSON string");
            if (b == 0x5C)
            {
                if (pos > segStart) o.Append(Utf8Segment(d, segStart, pos));
                pos++;
                if (pos >= n) throw new TextFormatError("Unterminated JSON string escape");
                var esc = d[pos];
                switch (esc)
                {
                    case 0x22: o.Append('"'); pos++; break;
                    case 0x5C: o.Append('\\'); pos++; break;
                    case 0x2F: o.Append('/'); pos++; break;
                    case 0x62: o.Append('\b'); pos++; break;
                    case 0x66: o.Append('\f'); pos++; break;
                    case 0x6E: o.Append('\n'); pos++; break;
                    case 0x72: o.Append('\r'); pos++; break;
                    case 0x74: o.Append('\t'); pos++; break;
                    case 0x75:
                    {
                        if (pos + 5 > n || !Enumerable.Range(pos + 1, 4).All(k => IsHex(d[k])))
                            throw new TextFormatError("Invalid \\u escape in JSON string");
                        var code = Convert.ToInt32(Encoding.ASCII.GetString(d, pos + 1, 4), 16);
                        pos += 5;
                        if (code is >= 0xD800 and <= 0xDBFF)
                        {
                            if (pos + 6 > n || d[pos] != 0x5C || d[pos + 1] != 0x75 || !Enumerable.Range(pos + 2, 4).All(k => IsHex(d[k])))
                                throw new TextFormatError("Unpaired high surrogate in JSON string");
                            var low = Convert.ToInt32(Encoding.ASCII.GetString(d, pos + 2, 4), 16);
                            if (low is < 0xDC00 or > 0xDFFF) throw new TextFormatError("Invalid surrogate pair in JSON string");
                            pos += 6;
                            o.Append((char)code).Append((char)low);
                        }
                        else if (code is >= 0xDC00 and <= 0xDFFF) throw new TextFormatError("Unpaired low surrogate in JSON string");
                        else o.Append((char)code);
                        break;
                    }
                    default: throw new TextFormatError("Invalid escape sequence in JSON string");
                }
                segStart = pos;
                continue;
            }
            pos++;
        }
        throw new TextFormatError("Unterminated JSON string");
    }

    private static string Utf8Segment(byte[] d, int start, int end)
    {
        try { return B.StrictUtf8.GetString(d, start, end - start); }
        catch (DecoderFallbackException) { throw new TextFormatError("JSON must be valid UTF-8"); }
    }

    private static bool Digit(byte[] d, int pos) => pos < d.Length && d[pos] >= 0x30 && d[pos] <= 0x39;

    private static int ParseNumber(byte[] d, int pos)
    {
        var n = d.Length;
        if (pos < n && d[pos] == 0x2D) pos++;
        if (!Digit(d, pos)) throw new TextFormatError("Invalid JSON number");
        if (d[pos] == 0x30)
        {
            pos++;
            if (Digit(d, pos)) throw new TextFormatError("Leading zero in JSON number");
        }
        else while (Digit(d, pos)) pos++;
        if (pos < n && d[pos] == 0x2E)
        {
            pos++;
            if (!Digit(d, pos)) throw new TextFormatError("Invalid fractional part in JSON number");
            while (Digit(d, pos)) pos++;
        }
        if (pos < n && d[pos] is 0x65 or 0x45)
        {
            pos++;
            if (pos < n && d[pos] is 0x2B or 0x2D) pos++;
            if (!Digit(d, pos)) throw new TextFormatError("Invalid exponent in JSON number");
            while (Digit(d, pos)) pos++;
        }
        return pos;
    }

    private static int ParseValue(byte[] d, int pos, int depth)
    {
        if (depth > JsonMaxDepth) throw new TextFormatError("JSON nesting exceeds maximum depth");
        var n = d.Length;
        if (pos >= n) throw new TextFormatError("Unexpected end of JSON");
        var b = d[pos];
        if (b == 0x7B) return ParseObjectInner(d, pos, depth + 1, false).end;
        if (b == 0x5B)
        {
            pos = SkipWs(d, pos + 1);
            if (pos < n && d[pos] == 0x5D) return pos + 1;
            while (true)
            {
                pos = ParseValue(d, pos, depth + 1);
                pos = SkipWs(d, pos);
                if (pos >= n) throw new TextFormatError("Unterminated JSON array");
                if (d[pos] == 0x5D) return pos + 1;
                if (d[pos] != 0x2C) throw new TextFormatError("Expected ',' or ']' in JSON array");
                pos = SkipWs(d, pos + 1);
            }
        }
        if (b == 0x22) return ParseString(d, pos).Item2;
        if (b == 0x74 && B.At(d, pos, "true")) return pos + 4;
        if (b == 0x66 && B.At(d, pos, "false")) return pos + 5;
        if (b == 0x6E && B.At(d, pos, "null")) return pos + 4;
        if (b == 0x2D || (b >= 0x30 && b <= 0x39)) return ParseNumber(d, pos);
        throw new TextFormatError("Invalid JSON value");
    }

    private static (List<JsonMember> members, int end) ParseObjectInner(byte[] d, int pos, int depth, bool collect)
    {
        if (depth > JsonMaxDepth) throw new TextFormatError("JSON nesting exceeds maximum depth");
        var n = d.Length;
        if (pos >= n || d[pos] != 0x7B) throw new TextFormatError("JSON root must be an object {...}");
        pos = SkipWs(d, pos + 1);
        var members = new List<JsonMember>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (pos < n && d[pos] == 0x7D) return (members, pos + 1);
        while (true)
        {
            var keyStart = pos;
            (var key, pos) = ParseString(d, pos);
            if (!seen.Add(key)) throw new TextDuplicateKeyError($"Duplicate JSON object key: {PyRepr(key)}", key);
            pos = SkipWs(d, pos);
            if (pos >= n || d[pos] != 0x3A) throw new TextFormatError("Expected ':' after JSON object key");
            var valStart = SkipWs(d, pos + 1);
            var valEnd = ParseValue(d, valStart, depth);
            if (collect) members.Add(new JsonMember(key, keyStart, valStart, valEnd));
            pos = SkipWs(d, valEnd);
            if (pos >= n) throw new TextFormatError("Unterminated JSON object");
            if (d[pos] == 0x7D) return (members, pos + 1);
            if (d[pos] != 0x2C) throw new TextFormatError("Expected ',' or '}' in JSON object");
            pos = SkipWs(d, pos + 1);
        }
    }

    /// <summary>Python repr() of a str (used only in error messages).</summary>
    internal static string PyRepr(string s)
    {
        var q = s.Contains('\'') && !s.Contains('"') ? '"' : '\'';
        var sb = new StringBuilder().Append(q);
        foreach (var r in s.EnumerateRunes())
        {
            var c = r.Value;
            if (c == q || c == '\\') sb.Append('\\').Append((char)c);
            else if (c == '\t') sb.Append("\\t");
            else if (c == '\n') sb.Append("\\n");
            else if (c == '\r') sb.Append("\\r");
            else if (c < 0x20 || c == 0x7f) sb.Append($"\\x{c:x2}");
            else if (c < 0x7f) sb.Append((char)c);
            else
            {
                var cat = Rune.GetUnicodeCategory(r);
                var printable = cat is not (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
                    or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator
                    or UnicodeCategory.ParagraphSeparator or UnicodeCategory.SpaceSeparator);
                if (printable) sb.Append(r.ToString());
                else if (c <= 0xff) sb.Append($"\\x{c:x2}");
                else if (c <= 0xffff) sb.Append($"\\u{c:x4}");
                else sb.Append($"\\U{c:x8}");
            }
        }
        return sb.Append(q).ToString();
    }

    public static JsonObjectLayout ParseJsonObject(byte[] d)
    {
        if (B.At(d, 0, new byte[] { 0xEF, 0xBB, 0xBF })) throw new TextFormatError("JSON must not include a UTF-8 BOM");
        try { B.StrictUtf8.GetString(d); }
        catch (DecoderFallbackException) { throw new TextFormatError("JSON must be valid UTF-8"); }
        var start = SkipWs(d, 0);
        if (start >= d.Length || d[start] != 0x7B) throw new TextFormatError("JSON root must be an object {...}");
        var (members, end) = ParseObjectInner(d, start, 1, true);
        var tail = SkipWs(d, end);
        if (tail != d.Length) throw new TextFormatError("Trailing characters after JSON object");
        return new JsonObjectLayout(start, end - 1, members);
    }

    public static List<string> ParseJsonStringArray(byte[] d, int start, int end)
    {
        var pos = start;
        if (pos >= end || d[pos] != 0x5B) throw new TextFormatError("\"$sdpp\" value must be a JSON array of strings");
        pos = SkipWs(d, pos + 1);
        var items = new List<string>();
        if (pos < end && d[pos] == 0x5D)
        {
            if (pos + 1 != end) throw new TextFormatError("Malformed \"$sdpp\" array");
            return items;
        }
        while (true)
        {
            (var s, pos) = ParseString(d, pos);
            items.Add(s);
            pos = SkipWs(d, pos);
            if (pos >= end) throw new TextFormatError("Unterminated \"$sdpp\" array");
            if (d[pos] == 0x5D)
            {
                if (pos + 1 != end) throw new TextFormatError("Malformed \"$sdpp\" array");
                return items;
            }
            if (d[pos] != 0x2C) throw new TextFormatError("Expected \",\" or \"]\" in \"$sdpp\" array");
            pos = SkipWs(d, pos + 1);
        }
    }
}
