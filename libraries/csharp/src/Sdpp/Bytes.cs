using System.Text;

namespace Sdpp;

internal static class B
{
    public static readonly Encoding Latin1 = Encoding.Latin1;
    public static readonly Encoding Ascii = Encoding.ASCII;
    public static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] A(string s) => Encoding.Latin1.GetBytes(s);

    public static byte[] Cat(params byte[][] parts)
    {
        var total = 0;
        foreach (var p in parts) total += p.Length;
        var o = new byte[total];
        var at = 0;
        foreach (var p in parts) { Buffer.BlockCopy(p, 0, o, at, p.Length); at += p.Length; }
        return o;
    }

    /// <summary>Python-style slice data[start:end] with clamping.</summary>
    public static byte[] S(byte[] d, int start, int? end = null)
    {
        var e = end ?? d.Length;
        if (start < 0) start = 0;
        if (e > d.Length) e = d.Length;
        if (start >= e) return Array.Empty<byte>();
        return d.AsSpan(start, e - start).ToArray();
    }

    public static bool At(byte[] d, int pos, byte[] prefix)
    {
        if (pos < 0 || pos > d.Length) return false;
        return d.AsSpan(pos).StartsWith(prefix);
    }

    public static bool At(byte[] d, int pos, string prefix) => At(d, pos, A(prefix));

    public static bool Ends(byte[] d, byte[] suffix) => d.AsSpan().EndsWith(suffix);

    public static int Find(byte[] d, byte[] pat, int start = 0, int? end = null)
    {
        var e = Math.Min(end ?? d.Length, d.Length);
        if (start < 0) start = 0;
        if (start > e) return -1;
        var i = d.AsSpan(start, e - start).IndexOf(pat);
        return i < 0 ? -1 : i + start;
    }

    public static int RFind(byte[] d, byte[] pat, int start = 0, int? end = null)
    {
        var e = Math.Min(end ?? d.Length, d.Length);
        if (start < 0) start = 0;
        if (start > e) return -1;
        var i = d.AsSpan(start, e - start).LastIndexOf(pat);
        return i < 0 ? -1 : i + start;
    }

    public static bool Contains(byte[] d, byte[] pat) => Find(d, pat) >= 0;

    public static bool Eq(byte[]? a, byte[]? b)
    {
        if (a is null || b is null) return a is null && b is null;
        return a.AsSpan().SequenceEqual(b);
    }

    public static bool Eq(byte[] d, int start, int end, byte[] b)
    {
        if (start < 0 || end > d.Length || start > end) return false;
        return d.AsSpan(start, end - start).SequenceEqual(b);
    }

    public static List<byte[]> Split(byte[] d, byte sep)
    {
        var o = new List<byte[]>();
        var start = 0;
        for (var i = 0; i < d.Length; i++)
        {
            if (d[i] == sep) { o.Add(S(d, start, i)); start = i + 1; }
        }
        o.Add(S(d, start));
        return o;
    }

    public static byte[] Join(byte[] sep, IEnumerable<byte[]> parts)
    {
        using var ms = new MemoryStream();
        var first = true;
        foreach (var p in parts)
        {
            if (!first) ms.Write(sep);
            ms.Write(p);
            first = false;
        }
        return ms.ToArray();
    }

    public static uint Be32(byte[] d, int pos) => (uint)(d[pos] << 24 | d[pos + 1] << 16 | d[pos + 2] << 8 | d[pos + 3]);
    public static ulong Be64(byte[] d, int pos) => (ulong)Be32(d, pos) << 32 | Be32(d, pos + 4);
    public static int Be16(byte[] d, int pos) => d[pos] << 8 | d[pos + 1];
    public static uint Le32(byte[] d, int pos) => (uint)(d[pos] | d[pos + 1] << 8 | d[pos + 2] << 16 | d[pos + 3] << 24);
    public static int Le16(byte[] d, int pos) => d[pos] | d[pos + 1] << 8;

    public static byte[] ToBe32(long v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    public static byte[] ToBe16(int v) => new[] { (byte)(v >> 8), (byte)v };
    public static byte[] ToLe32(long v) => new[] { (byte)v, (byte)(v >> 8), (byte)(v >> 16), (byte)(v >> 24) };
    public static byte[] ToLe16(int v) => new[] { (byte)v, (byte)(v >> 8) };

    public static string B64(byte[] d) => Convert.ToBase64String(d);
}
