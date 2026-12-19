using System.IO.Compression;
using System.Numerics;

namespace Sdpp;

internal sealed class ProfileError : Exception
{
    public ProfileError(string message) : base(message) { }
}

/// <summary>Port of sdpp/pdf.py: strict PDF cross-reference structure profile.</summary>
internal static class Pdf
{
    private const int MaxRevisions = 64;
    private const int MaxEntries = 1_000_000;
    private const int MaxDepth = 64;
    private const int MaxInflate = 64 * 1024 * 1024;

    internal static bool IsWs(byte c) => c is 0 or 9 or 10 or 12 or 13 or 32;
    private static bool IsDelim(byte c) => c is (byte)'(' or (byte)')' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']'
        or (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%';
    private static bool IsDigit(byte c) => c >= '0' && c <= '9';

    // PDF object model (mirrors the Python types used by pdf.py).
    internal sealed class PdfDict
    {
        public readonly Dictionary<string, object> Map = new(StringComparer.Ordinal);
        public readonly List<string> Order = new();
        public void Set(string k, object v)
        {
            if (!Map.ContainsKey(k)) Order.Add(k);
            Map[k] = v;
        }
        public bool Has(string k) => Map.ContainsKey(k);
        public object? Get(string k) => Map.TryGetValue(k, out var v) ? v : null;
        public IEnumerable<object> Values => Order.Select(k => Map[k]);
    }

    internal sealed record PdfName(string Value);
    internal sealed record PdfRef(BigInteger Num, BigInteger Gen);
    internal sealed class PdfString { public static readonly PdfString Empty = new(); }
    internal sealed class PdfNull { public static readonly PdfNull Value = new(); }

    /// <summary>Python isinstance(v, int) (bool included).</summary>
    private static bool IsInt(object? v) => v is BigInteger or bool;
    private static BigInteger IntOf(object v) => v is bool b ? (b ? 1 : 0) : (BigInteger)v;

    /// <summary>Python ==: numeric equality across int/bool/float.</summary>
    private static bool NumEq(object? v, int n) => v switch
    {
        BigInteger i => i == n,
        bool b => (b ? 1 : 0) == n,
        double d => d == n,
        _ => false,
    };

    private static bool NameIs(object? v, string name) => v is PdfName nm && nm.Value == name;

    private static string L1(byte[] d, int start, int end) => B.Latin1.GetString(d, start, end - start);

    private sealed class Parser
    {
        private readonly byte[] _d;
        private readonly int _end;

        public Parser(byte[] d, int end) { _d = d; _end = end; }

        public int Skip(int pos)
        {
            while (pos < _end)
            {
                var c = _d[pos];
                if (IsWs(c)) pos++;
                else if (c == 0x25)
                {
                    var p = pos;
                    while (p < _end && _d[p] != '\r' && _d[p] != '\n') p++;
                    pos = p;
                }
                else break;
            }
            return pos;
        }

        private bool At(int pos, string s) => pos + s.Length <= _end && B.At(_d, pos, s);

        private bool AtKeyword(int pos, string kw) =>
            At(pos, kw) && (pos + kw.Length == _end || IsWs(_d[pos + kw.Length]) || IsDelim(_d[pos + kw.Length]));

        public (object value, int pos) Value(int pos, int depth = 0)
        {
            if (depth > MaxDepth) throw new ProfileError("PDF objects nested too deeply");
            var d = _d;
            pos = Skip(pos);
            if (pos >= _end) throw new ProfileError("Unexpected end of PDF object");
            if (At(pos, "<<"))
            {
                var o = new PdfDict();
                pos += 2;
                while (true)
                {
                    pos = Skip(pos);
                    if (At(pos, ">>")) return (o, pos + 2);
                    var (key, p2) = Value(pos, depth + 1);
                    if (key is not PdfName name) throw new ProfileError("PDF dictionary key is not a name");
                    if (o.Has(name.Value)) throw new ProfileError("Duplicate key in PDF dictionary");
                    var (val, p3) = Value(p2, depth + 1);
                    o.Set(name.Value, val);
                    pos = p3;
                }
            }
            var c = d[pos];
            if (c == 0x5B)
            {
                var items = new List<object>();
                pos++;
                while (true)
                {
                    pos = Skip(pos);
                    if (pos < _end && d[pos] == 0x5D) return (items, pos + 1);
                    var (item, p2) = Value(pos, depth + 1);
                    items.Add(item);
                    pos = p2;
                }
            }
            if (c == 0x3C)
            {
                var close = B.Find(d, new byte[] { (byte)'>' }, pos + 1, _end);
                if (close < 0) throw new ProfileError("Malformed PDF hex string");
                for (var k = pos + 1; k < close; k++)
                {
                    var h = d[k];
                    if (!(IsDigit(h) || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F') || IsWs(h)))
                        throw new ProfileError("Malformed PDF hex string");
                }
                return (PdfString.Empty, close + 1);
            }
            if (c == 0x28)
            {
                var level = 1;
                pos++;
                while (pos < _end && level != 0)
                {
                    var ch = d[pos];
                    pos += ch == 0x5C ? 2 : 1;
                    level += ch == 0x28 ? 1 : ch == 0x29 ? -1 : 0;
                }
                if (level != 0) throw new ProfileError("Unterminated PDF string");
                return (PdfString.Empty, pos);
            }
            if (c == 0x2F)
            {
                var stop = pos + 1;
                while (stop < _end && !IsWs(d[stop]) && !IsDelim(d[stop])) stop++;
                var name = new List<byte>();
                for (var k = pos + 1; k < stop; k++)
                {
                    if (d[k] == '#' && k + 2 < stop && IsHexByte(d[k + 1]) && IsHexByte(d[k + 2]))
                    {
                        name.Add(Convert.ToByte(L1(d, k + 1, k + 3), 16));
                        k += 2;
                    }
                    else name.Add(d[k]);
                }
                return (new PdfName(B.Latin1.GetString(name.ToArray())), stop);
            }
            var num = MatchNumber(d, pos, _end);
            if (num > pos)
            {
                var text = L1(d, pos, num);
                if (text.All(ch => ch >= '0' && ch <= '9'))
                {
                    var r = MatchRef(d, num, _end);
                    if (r is not null) return (new PdfRef(BigInteger.Parse(text), r.Value.gen), r.Value.end);
                    return (BigInteger.Parse(text), num);
                }
                return (PyFloat(text), num);
            }
            if (AtKeyword(pos, "true")) return (true, pos + 4);
            if (AtKeyword(pos, "false")) return (false, pos + 5);
            if (AtKeyword(pos, "null")) return (PdfNull.Value, pos + 4);
            throw new ProfileError("Unexpected token in PDF object");
        }
    }

    private static bool IsHexByte(byte h) => IsDigit(h) || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');

    private static double PyFloat(string text)
    {
        var t = text;
        if (t.EndsWith('.')) t += "0";
        if (t.StartsWith('.') ) t = "0" + t;
        t = t.Replace("+.", "+0.").Replace("-.", "-0.");
        return double.Parse(t, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>NUMBER = [+-]?(?:\d+(?:\.\d*)?|\.\d+) matched at pos with endpos end; returns match end or pos.</summary>
    private static int MatchNumber(byte[] d, int pos, int end)
    {
        var p = pos;
        if (p < end && (d[p] == '+' || d[p] == '-')) p++;
        if (p < end && IsDigit(d[p]))
        {
            while (p < end && IsDigit(d[p])) p++;
            if (p < end && d[p] == '.')
            {
                p++;
                while (p < end && IsDigit(d[p])) p++;
            }
            return p;
        }
        if (p + 1 < end && d[p] == '.' && IsDigit(d[p + 1]))
        {
            p++;
            while (p < end && IsDigit(d[p])) p++;
            return p;
        }
        return pos;
    }

    /// <summary>[WS]+(\d+)[WS]+R(?=[WS()&lt;&gt;\[\]{}/%]|$) at pos with endpos end.</summary>
    private static (BigInteger gen, int end)? MatchRef(byte[] d, int pos, int end)
    {
        var p = pos;
        if (!(p < end && IsWs(d[p]))) return null;
        while (p < end && IsWs(d[p])) p++;
        var ds = p;
        while (p < end && IsDigit(d[p])) p++;
        if (p == ds) return null;
        var gen = BigInteger.Parse(L1(d, ds, p));
        if (!(p < end && IsWs(d[p]))) return null;
        while (p < end && IsWs(d[p])) p++;
        if (!(p < end && d[p] == 'R')) return null;
        p++;
        if (p < end && !(IsWs(d[p]) || IsDelim(d[p]))) return null;
        return (gen, p);
    }

    /// <summary>OBJ_HEADER = (\d{1,10})WS+(\d{1,5})WS+obj(?=WS|DELIM) at pos with endpos end.</summary>
    private static (BigInteger num, BigInteger gen, int end)? MatchObjHeader(byte[] d, int pos, int end)
    {
        var p = pos;
        while (p < end && IsDigit(d[p])) p++;
        if (p == pos || p - pos > 10) return null;
        var num = BigInteger.Parse(L1(d, pos, p));
        if (!(p < end && IsWs(d[p]))) return null;
        while (p < end && IsWs(d[p])) p++;
        var gs = p;
        while (p < end && IsDigit(d[p])) p++;
        if (p == gs || p - gs > 5) return null;
        var gen = BigInteger.Parse(L1(d, gs, p));
        if (!(p < end && IsWs(d[p]))) return null;
        while (p < end && IsWs(d[p])) p++;
        if (!(p + 3 <= end && d[p] == 'o' && d[p + 1] == 'b' && d[p + 2] == 'j')) return null;
        p += 3;
        if (!(p < end && (IsWs(d[p]) || IsDelim(d[p])))) return null;
        return (num, gen, p);
    }

    private static int? MatchEol(byte[] d, int pos, int end)
    {
        if (pos + 2 <= end && d[pos] == '\r' && d[pos + 1] == '\n') return pos + 2;
        if (pos < end && d[pos] == '\n') return pos + 1;
        return null;
    }

    /// <summary>SUBSECTION = (\d{1,10}) +(\d{1,10})[ \t]*(?:\r\n|\n|\r) at pos with endpos end.</summary>
    private static (BigInteger first, BigInteger count, int end)? MatchSubsection(byte[] d, int pos, int end)
    {
        var p = pos;
        while (p < end && IsDigit(d[p])) p++;
        if (p == pos || p - pos > 10) return null;
        var first = BigInteger.Parse(L1(d, pos, p));
        if (!(p < end && d[p] == ' ')) return null;
        while (p < end && d[p] == ' ') p++;
        var cs = p;
        while (p < end && IsDigit(d[p])) p++;
        if (p == cs || p - cs > 10) return null;
        var count = BigInteger.Parse(L1(d, cs, p));
        while (p < end && (d[p] == ' ' || d[p] == '\t')) p++;
        if (p + 2 <= end && d[p] == '\r' && d[p + 1] == '\n') p += 2;
        else if (p < end && (d[p] == '\n' || d[p] == '\r')) p++;
        else return null;
        return (first, count, p);
    }

    private static bool AllDigits(byte[] d, int start, int len)
    {
        for (var k = start; k < start + len; k++) if (!IsDigit(d[k])) return false;
        return true;
    }

    internal static byte[] Inflate(byte[] data, object? parms)
    {
        if (data.Length == 0) throw new ProfileError("Corrupt FlateDecode stream");
        byte[] o;
        try
        {
            using var z = new ZLibStream(new MemoryStream(data), CompressionMode.Decompress);
            using var ms = new MemoryStream();
            var buf = new byte[81920];
            while (true)
            {
                var r = z.Read(buf, 0, buf.Length);
                if (r == 0) break;
                ms.Write(buf, 0, r);
                if (ms.Length > MaxInflate) throw new ProfileError("Cross-reference stream too large");
            }
            o = ms.ToArray();
        }
        catch (InvalidDataException) { throw new ProfileError("Corrupt FlateDecode stream"); }
        if (parms is not PdfDict pd) return o;
        var predictor = pd.Has("Predictor") ? pd.Get("Predictor") : BigInteger.One;
        if (NumEq(predictor, 1)) return o;
        if (!IsInt(predictor) || !(IntOf(predictor!) >= 10 && IntOf(predictor!) <= 15))
            throw new ProfileError("Unsupported cross-reference stream predictor");
        var colors = pd.Has("Colors") ? pd.Get("Colors") : BigInteger.One;
        var bpc = pd.Has("BitsPerComponent") ? pd.Get("BitsPerComponent") : new BigInteger(8);
        if (!NumEq(colors, 1) || !NumEq(bpc, 8)) throw new ProfileError("Unsupported cross-reference stream predictor parameters");
        var colObj = pd.Has("Columns") ? pd.Get("Columns") : BigInteger.One;
        if (!IsInt(colObj)) throw new ProfileError("Malformed predicted cross-reference stream");
        var colBig = IntOf(colObj!);
        if (colBig < 1 || colBig > MaxInflate || o.Length / (colBig + 1) > MaxEntries || o.Length % (colBig + 1) != 0)
            throw new ProfileError("Malformed predicted cross-reference stream");
        if (o.Length == 0) return o;
        var columns = (int)colBig;
        using var outMs = new MemoryStream();
        var prev = new byte[columns];
        for (var i = 0; i < o.Length; i += columns + 1)
        {
            var kind = o[i];
            var row = o.AsSpan(i + 1, columns).ToArray();
            for (var x = 0; x < columns; x++)
            {
                int left = x > 0 ? row[x - 1] : 0, up = prev[x], upLeft = x > 0 ? prev[x - 1] : 0;
                switch (kind)
                {
                    case 0: break;
                    case 1: row[x] = (byte)(row[x] + left); break;
                    case 2: row[x] = (byte)(row[x] + up); break;
                    case 3: row[x] = (byte)(row[x] + ((left + up) >> 1)); break;
                    case 4:
                        var p = left + up - upLeft;
                        int pa = Math.Abs(p - left), pb = Math.Abs(p - up), pc = Math.Abs(p - upLeft);
                        row[x] = (byte)(row[x] + (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft));
                        break;
                    default: throw new ProfileError("Malformed PNG predictor row");
                }
            }
            outMs.Write(row);
            prev = row;
        }
        return outMs.ToArray();
    }

    private sealed record Entry(int Kind, BigInteger A, BigInteger B);
    private sealed record Obj(BigInteger Num, BigInteger Gen, int End, object Value, (int, int)? Stream);

    private sealed class Walker
    {
        private readonly byte[] _d;
        private readonly int _anchor;
        private readonly Parser _p;
        private readonly Dictionary<int, Obj> _objects = new();

        public Walker(byte[] content, int anchor)
        {
            _d = content;
            _anchor = anchor;
            _p = new Parser(content, anchor);
        }

        public (object val, int end, (int, int)? stream) ObjectAt(BigInteger offBig, BigInteger? num, BigInteger? gen,
            Dictionary<BigInteger, Entry> view, bool resolveLength = true)
        {
            if (offBig > 0 && offBig < _anchor && _objects.TryGetValue((int)offBig, out var cached))
            {
                if ((num is not null && cached.Num != num) || (gen is not null && cached.Gen != gen))
                    throw new ProfileError("Cross-reference offset points to a different object");
                return (cached.Value, cached.End, cached.Stream);
            }
            var d = _d;
            if (!(offBig > 0 && offBig < _anchor)) throw new ProfileError("Cross-reference offset outside the PDF or not at an object boundary");
            var off = (int)offBig;
            var pos = off;
            while (pos < _anchor && IsWs(d[pos])) pos++;
            if (pos >= _anchor || !IsWs(d[pos - 1])) throw new ProfileError("Cross-reference offset outside the PDF or not at an object boundary");
            var m = MatchObjHeader(d, pos, _anchor);
            if (m is null || (num is not null && m.Value.num != num) || (gen is not null && m.Value.gen != gen))
                throw new ProfileError("Cross-reference offset does not point to the expected object");
            var (val, p2) = _p.Value(m.Value.end);
            pos = _p.Skip(p2);
            (int, int)? stream = null;
            if (B.At(d, pos, "stream"))
            {
                if (val is not PdfDict vd) throw new ProfileError("PDF stream without a dictionary");
                var eol = MatchEol(d, pos + 6, _anchor);
                if (eol is null) throw new ProfileError("Malformed PDF stream keyword");
                var length = vd.Get("Length");
                if (length is PdfRef lr && resolveLength)
                {
                    if (!view.TryGetValue(lr.Num, out var entry) || entry.Kind != 1)
                        throw new ProfileError("PDF stream /Length refers to a missing object");
                    length = ObjectAt(entry.A, lr.Num, entry.B, view, false).val;
                }
                if (length is not BigInteger len || len < 0) throw new ProfileError("PDF stream /Length must be a non-negative integer");
                var endPos = eol.Value + len;
                if (endPos > _anchor) throw new ProfileError("PDF stream extends past the end of the file");
                pos = (int)endPos;
                stream = (eol.Value, pos);
                while (pos < _anchor && IsWs(d[pos])) pos++;
                if (!B.At(d, pos, "endstream")) throw new ProfileError("PDF stream /Length does not end at endstream");
                pos = _p.Skip(pos + 9);
            }
            if (!B.At(d, pos, "endobj")) throw new ProfileError("PDF object does not end with endobj");
            var end = pos + 6;
            _objects[off] = new Obj(m.Value.num, m.Value.gen, end, val, stream);
            return (val, end, stream);
        }

        public (Dictionary<BigInteger, Entry> entries, PdfDict trailer, int end) Table(int off)
        {
            var d = _d;
            var pos = off + 4;
            var entries = new Dictionary<BigInteger, Entry>();
            if (pos >= d.Length || !IsWs(d[pos])) throw new ProfileError("Malformed xref keyword");
            while (pos < _anchor && IsWs(d[pos])) pos++;
            while (true)
            {
                var m = MatchSubsection(d, pos, _anchor);
                if (m is null) break;
                var (first, count, mend) = m.Value;
                pos = mend;
                if (entries.Count + count > MaxEntries || pos + 20 * count > _anchor)
                    throw new ProfileError("Cross-reference table too large");
                for (var i = 0; i < (int)count; i++)
                {
                    var ok = pos + 20 <= d.Length && AllDigits(d, pos, 10) && d[pos + 10] == ' ' && AllDigits(d, pos + 11, 5)
                             && d[pos + 16] == ' ' && (d[pos + 17] == 'n' || d[pos + 17] == 'f')
                             && ((d[pos + 18] == ' ' && (d[pos + 19] == '\r' || d[pos + 19] == '\n')) || (d[pos + 18] == '\r' && d[pos + 19] == '\n'));
                    if (!ok || entries.ContainsKey(first + i)) throw new ProfileError("Malformed cross-reference entry");
                    entries[first + i] = d[pos + 17] == 'n'
                        ? new Entry(1, BigInteger.Parse(L1(d, pos, pos + 10)), BigInteger.Parse(L1(d, pos + 11, pos + 16)))
                        : new Entry(0, 0, 0);
                    pos += 20;
                }
            }
            while (pos < _anchor && IsWs(d[pos])) pos++;
            if (!B.At(d, pos, "trailer")) throw new ProfileError("Cross-reference table must be followed by a trailer");
            var (trailer, end) = _p.Value(pos + 7);
            if (trailer is not PdfDict td) throw new ProfileError("PDF trailer is not a dictionary");
            return (entries, td, end);
        }

        public (Dictionary<BigInteger, Entry> entries, PdfDict trailer, int end) Stream(int off)
        {
            var pos = off;
            while (pos < _anchor && IsWs(_d[pos])) pos++;
            if (MatchObjHeader(_d, pos, _anchor) is null) throw new ProfileError("startxref does not point to a cross-reference section");
            var (val, end, stream) = ObjectAt(off, null, null, new Dictionary<BigInteger, Entry>(), false);
            if (stream is null || val is not PdfDict vd || !NameIs(vd.Get("Type"), "XRef"))
                throw new ProfileError("startxref does not point to a cross-reference stream");
            var data = _d[stream.Value.Item1..stream.Value.Item2];
            var filt = vd.Has("Filter") ? vd.Get("Filter") : null;
            if (filt is List<object> fl && fl.Count == 1) filt = fl[0];
            var parms = vd.Get("DecodeParms");
            if (parms is List<object> pl && pl.Count == 1) parms = pl[0];
            if (NameIs(filt, "FlateDecode")) data = Inflate(data, parms);
            else if (filt is not null && filt is not PdfNull) throw new ProfileError("Unsupported cross-reference stream filter");
            var widthsObj = vd.Get("W");
            var size = vd.Get("Size");
            if (widthsObj is not List<object> widths || widths.Count != 3
                || !widths.All(w => IsInt(w) && IntOf(w) >= 0 && IntOf(w) <= 8) || !IsInt(size))
                throw new ProfileError("Malformed cross-reference stream /W or /Size");
            var indexObj = vd.Has("Index") ? vd.Get("Index") : new List<object> { BigInteger.Zero, size! };
            if (indexObj is not List<object> index || index.Count % 2 != 0 || !index.All(i => IsInt(i) && IntOf(i) >= 0))
                throw new ProfileError("Malformed cross-reference stream /Index");
            var w = widths.Select(x => (int)IntOf(x)).ToArray();
            var row = w.Sum();
            BigInteger total = 0;
            for (var k = 1; k < index.Count; k += 2) total += IntOf(index[k]);
            if (row == 0 || total > MaxEntries || data.Length != row * total)
                throw new ProfileError("Cross-reference stream length does not match /W and /Index");
            var entries = new Dictionary<BigInteger, Entry>();
            var at = 0;
            BigInteger Field(int width, int dflt)
            {
                if (width == 0) return dflt;
                BigInteger v = 0;
                for (var k = 0; k < width; k++) v = v << 8 | data[at + k];
                at += width;
                return v;
            }
            for (var k = 0; k + 1 < index.Count; k += 2)
            {
                var first = IntOf(index[k]);
                var count = IntOf(index[k + 1]);
                for (var num = first; num < first + count; num++)
                {
                    var kind = Field(w[0], 1);
                    var a = Field(w[1], 0);
                    var b = Field(w[2], 0);
                    if (entries.ContainsKey(num) || kind > 2) throw new ProfileError("Malformed cross-reference stream entry");
                    entries[num] = new Entry((int)kind, a, b);
                }
            }
            return (entries, vd, end);
        }

        public void Run(BigInteger start)
        {
            var sections = new List<(int at, int end, Dictionary<BigInteger, Entry> entries, PdfDict trailer)>();
            var seen = new HashSet<BigInteger>();
            var atBig = start;
            while (true)
            {
                if (seen.Contains(atBig) || sections.Count >= MaxRevisions || !(atBig > 0 && atBig < _anchor))
                    throw new ProfileError("Invalid or looping /Prev cross-reference chain");
                seen.Add(atBig);
                var at = (int)atBig;
                var (entries, trailer, end) = B.At(_d, at, "xref") ? Table(at) : Stream(at);
                if (trailer.Has("XRefStm")) throw new ProfileError("Hybrid-reference PDFs are not supported");
                if (trailer.Has("Encrypt")) throw new ProfileError("Encrypted PDFs are not supported");
                var size = trailer.Get("Size");
                if (!IsInt(size) || entries.Keys.Any(num => num >= IntOf(size!)))
                    throw new ProfileError("Cross-reference entries exceed the trailer /Size");
                sections.Add((at, end, entries, trailer));
                var prev = trailer.Get("Prev");
                if (prev is null || prev is PdfNull) break;
                if (!IsInt(prev)) throw new ProfileError("Malformed /Prev");
                atBig = IntOf(prev);
            }

            var intervals = new Dictionary<int, int>();
            foreach (var s in sections) intervals[s.at] = s.end;
            var view = new Dictionary<BigInteger, Entry>();
            for (var si = sections.Count - 1; si >= 0; si--)
            {
                var entries = sections[si].entries;
                view = new Dictionary<BigInteger, Entry>(view);
                foreach (var kv in entries) view[kv.Key] = kv.Value;
                foreach (var kv in entries)
                {
                    var (kind, a, b) = (kv.Value.Kind, kv.Value.A, kv.Value.B);
                    if (kind == 1 && kv.Key != 0)
                    {
                        var end = ObjectAt(a, kv.Key, b, view).end;
                        var ai = (int)a;
                        if (!intervals.TryGetValue(ai, out var existing)) intervals[ai] = existing = end;
                        if (existing != end) throw new ProfileError("Overlapping PDF structures");
                    }
                }
            }
            var objStmNums = new Dictionary<int, List<BigInteger>>();
            long totalObjStmInflated = 0;
            foreach (var kv in _objects)
            {
                if (kv.Value.Value is PdfDict hd && NameIs(hd.Get("Type"), "ObjStm"))
                    objStmNums[kv.Key] = InspectObjStm(kv.Value, hd, ref totalObjStmInflated);
            }
            foreach (var kv in view)
            {
                if (kv.Value.Kind != 2) continue;
                if (!view.TryGetValue(kv.Value.A, out var holder) || holder.Kind != 1)
                    throw new ProfileError("Compressed object refers to a missing object stream");
                if (!(holder.A > 0 && holder.A < _anchor) || !_objects.ContainsKey((int)holder.A))
                    throw new ProfileError("Compressed object refers to a missing object stream");
                if (!objStmNums.TryGetValue((int)holder.A, out var nums))
                    throw new ProfileError("Compressed object refers to a non-object-stream");
                if (kv.Value.B < 0 || kv.Value.B >= nums.Count || nums[(int)kv.Value.B] != kv.Key)
                    throw new ProfileError("Compressed object index does not match object stream");
            }

            var root = sections[0].trailer.Get("Root");
            if (root is not PdfRef rr || !view.TryGetValue(rr.Num, out var re) || re.Kind == 0)
                throw new ProfileError("PDF /Root is missing or not in use");
            foreach (var o in _objects.Values) RejectFeatures(o.Value);

            var pos = 0;
            foreach (var kv in intervals.OrderBy(k => k.Key))
            {
                if (kv.Key < pos || !GapOk(_d, pos, kv.Key)) throw new ProfileError("PDF contains overlapping or unreferenced data");
                pos = kv.Value;
            }
            if (!GapOk(_d, pos, _anchor)) throw new ProfileError("PDF contains unreferenced data after the last revision");
        }

        private List<BigInteger> InspectObjStm(Obj obj, PdfDict hd, ref long totalInflated)
        {
            if (obj.Stream is null) throw new ProfileError("Object stream without stream data");
            if (hd.Has("Extends")) throw new ProfileError("Extended object streams are not supported");
            var data = _d[obj.Stream.Value.Item1..obj.Stream.Value.Item2];
            var filt = hd.Has("Filter") ? hd.Get("Filter") : null;
            if (filt is List<object> fl && fl.Count == 1) filt = fl[0];
            var parms = hd.Get("DecodeParms");
            if (parms is List<object> pl && pl.Count == 1) parms = pl[0];
            if (NameIs(filt, "FlateDecode")) data = Inflate(data, parms);
            else if (filt is not null && filt is not PdfNull) throw new ProfileError("Unsupported object stream filter");
            totalInflated += data.Length;
            if (totalInflated > MaxInflate) throw new ProfileError("Object stream too large");
            if (hd.Get("N") is not BigInteger nBig || nBig < 0 || nBig > MaxEntries)
                throw new ProfileError("Malformed object stream /N");
            if (hd.Get("First") is not BigInteger firstBig || firstBig < 0 || firstBig > data.Length)
                throw new ProfileError("Malformed object stream /First");
            var n = (int)nBig;
            var first = (int)firstBig;
            var hp = new Parser(data, first);
            var hpos = 0;
            var pairs = new List<(BigInteger Num, int Offset)>();
            var seenNums = new HashSet<BigInteger>();
            var prevOff = -1;
            for (var i = 0; i < n; i++)
            {
                var (numObj, p1) = hp.Value(hpos);
                var (offObj, p2) = hp.Value(p1);
                if (numObj is not BigInteger objNum || objNum <= 0 || offObj is not BigInteger relOff || relOff < 0)
                    throw new ProfileError("Malformed object stream header");
                var absOff = first + relOff;
                if (absOff >= data.Length) throw new ProfileError("Object stream entry offset out of bounds");
                var offInt = (int)relOff;
                if (offInt <= prevOff) throw new ProfileError("Object stream offsets must be strictly increasing");
                if (!seenNums.Add(objNum)) throw new ProfileError("Duplicate object number in object stream");
                prevOff = offInt;
                pairs.Add((objNum, (int)absOff));
                hpos = p2;
            }
            if (hp.Skip(hpos) != first) throw new ProfileError("Unexpected trailing data in object stream header");
            if (n == 0)
            {
                if (new Parser(data, data.Length).Skip(first) != data.Length)
                    throw new ProfileError("Unexpected data in empty object stream");
            }
            else
            {
                if (pairs[0].Offset > first && new Parser(data, pairs[0].Offset).Skip(first) != pairs[0].Offset)
                    throw new ProfileError("Unexpected data before first object in object stream");
                for (var i = 0; i < n; i++)
                {
                    var objStart = pairs[i].Offset;
                    var objEnd = i + 1 < n ? pairs[i + 1].Offset : data.Length;
                    var op = new Parser(data, objEnd);
                    var (objVal, endPos) = op.Value(objStart);
                    if (op.Skip(endPos) != objEnd)
                        throw new ProfileError("Unexpected trailing data in object stream object");
                    if (objVal is PdfDict od && (NameIs(od.Get("Type"), "ObjStm") || NameIs(od.Get("Type"), "XRef")))
                        throw new ProfileError("Nested object or cross-reference stream in object stream");
                    RejectFeatures(objVal);
                }
            }
            return pairs.Select(p => p.Num).ToList();
        }
    }

    private static void RejectFeatures(object? val, int depth = 0)
    {
        if (depth > MaxDepth) return;
        if (val is PdfDict d)
        {
            if (d.Has("Linearized")) throw new ProfileError("Linearized PDFs are not supported");
            if (d.Has("Encrypt")) throw new ProfileError("Encrypted PDFs are not supported");
            var t = d.Get("Type");
            if (d.Has("ByteRange") || NameIs(t, "Sig") || NameIs(t, "DocTimeStamp"))
                throw new ProfileError("PDFs with existing digital signatures are not supported");
            foreach (var item in d.Values) RejectFeatures(item, depth + 1);
        }
        else if (val is List<object> l)
        {
            foreach (var item in l) RejectFeatures(item, depth + 1);
        }
    }

    private static bool GapOk(byte[] d, int pos, int end)
    {
        while (pos < end)
        {
            var c = d[pos];
            if (IsWs(c)) pos++;
            else if (c == 0x25)
            {
                while (pos < end && d[pos] != '\r' && d[pos] != '\n') pos++;
            }
            else if (B.At(d, pos, "startxref"))
            {
                var p = pos + 9;
                if (!(p < end && IsWs(d[p]))) return false;
                while (p < end && IsWs(d[p])) p++;
                var ds = p;
                while (p < end && p - ds < 20 && IsDigit(d[p])) p++;
                if (p == ds) return false;
                pos = p;
            }
            else return false;
        }
        return true;
    }

    public static void CheckProfile(byte[] content, int anchor, BigInteger start)
    {
        try { new Walker(content, anchor).Run(start); }
        catch (InsufficientExecutionStackException) { throw new ProfileError("PDF objects nested too deeply"); }
    }
}
