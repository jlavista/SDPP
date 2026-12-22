using System.IO.Compression;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Sdpp;

internal sealed record ExtractedRaw(string Binding, byte[] Content, byte[]? Payload);

internal sealed class Binding
{
    public required string Name { get; init; }
    public required Func<byte[], bool> Detect { get; init; }
    public required Func<byte[], (byte[] content, byte[]? payload)> Split { get; init; }
    public required Func<byte[], byte[], byte[]> Insert { get; init; }
    public required byte[] Hint { get; init; }
}

/// <summary>Port of sdpp/embed.py (16 embedded bindings).</summary>
internal static class Embed
{
    public const string SupportedFormatsText = "PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON";

    private static SdppUnsupportedContainerException UC(string m, Exception? inner = null) => new(m, inner);

    private static readonly byte[] LF = { 10 };

    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        var c = (uint)n;
        for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();

    private static uint Crc32(byte[] d, int start, int len)
    {
        var c = 0xFFFFFFFFu;
        for (var i = start; i < start + len; i++) c = CrcTable[(c ^ d[i]) & 0xff] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }

    // --- PNG ------------------------------------------------------------------------------------

    private static readonly byte[] PngSignature = { 0x89, (byte)'P', (byte)'N', (byte)'G', 13, 10, 0x1a, 10 };
    private static readonly byte[] PngChunk = B.A("sdPP");

    private static List<(string type, int start, int end)> PngChunks(byte[] d)
    {
        if (!B.At(d, 0, PngSignature)) throw UC("Not a PNG file");
        var pos = PngSignature.Length;
        var chunks = new List<(string, int, int)>();
        while (true)
        {
            if (pos + 12 > d.Length) throw UC("Truncated PNG chunk");
            long length = B.Be32(d, pos);
            var end = pos + 12 + length;
            var ctype = B.Latin1.GetString(d, pos + 4, 4);
            if (length > 0x7FFFFFFF || end > d.Length || !ctype.All(char.IsAsciiLetter)) throw UC("Malformed PNG chunk");
            var e = (int)end;
            if (Crc32(d, pos + 4, e - 4 - (pos + 4)) != B.Be32(d, e - 4)) throw UC("PNG chunk CRC mismatch");
            chunks.Add((ctype, pos, e));
            pos = e;
            if (ctype == "IEND") break;
        }
        if (chunks[0].Item1 != "IHDR" || pos != d.Length) throw UC("PNG must start with IHDR and end with IEND");
        return chunks;
    }

    private static (byte[], byte[]?) PngSplit(byte[] d)
    {
        var found = PngChunks(d).Where(c => c.type == "sdPP").ToList();
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException("Multiple SDPP chunks in PNG");
        var (_, start, end) = found[0];
        return (B.Cat(d[..start], d[end..]), d[(start + 8)..(end - 4)]);
    }

    private static byte[] PngInsert(byte[] content, byte[] payload)
    {
        var chunks = PngChunks(content);
        if (chunks.Any(c => c.type == "sdPP")) throw UC("PNG already contains an SDPP chunk");
        var body = B.Cat(PngChunk, payload);
        var chunk = B.Cat(B.ToBe32(payload.Length), body, B.ToBe32(Crc32(body, 0, body.Length)));
        var at = chunks[^1].start;
        return B.Cat(content[..at], chunk, content[at..]);
    }

    // --- JPEG -----------------------------------------------------------------------------------

    private static readonly byte[] JpegId = B.A("SDPP\0");

    /// <summary>The chunk carried by every APP15 segment except the last: 65535 − 2 − 7 octets (length, <c>SDPP\0</c>, sequence, count).</summary>
    private const int JpegChunk = 0xFFFF - 2 - 7;

    private static List<(int marker, int start, int end)> JpegSegments(byte[] d)
    {
        if (!B.At(d, 0, new byte[] { 0xff, 0xd8 })) throw UC("Not a JPEG file");
        var pos = 2;
        var segs = new List<(int, int, int)>();
        while (true)
        {
            if (pos + 4 > d.Length || d[pos] != 0xFF) throw UC("Malformed JPEG header");
            int marker = d[pos + 1];
            if (marker is 0x00 or 0x01 or 0xFF || (marker >= 0xD0 && marker <= 0xD9))
                throw UC("Unexpected JPEG marker before the first scan");
            var length = B.Be16(d, pos + 2);
            var end = pos + 2 + length;
            if (length < 2 || end > d.Length) throw UC("Truncated JPEG segment");
            segs.Add((marker, pos, end));
            if (marker == 0xDA) return segs;
            pos = end;
        }
    }

    private static bool IsAppN(int marker) => marker >= 0xE0 && marker <= 0xEF;

    /// <summary>An APP15 segment whose data starts with <c>SDPP\0</c>.</summary>
    private static bool IsJpegBlock(byte[] d, (int marker, int start, int end) s) =>
        s.marker == 0xEF && s.end - s.start - 4 >= JpegId.Length && B.At(d, s.start + 4, JpegId);

    /// <summary>Reassembles the block: adjacent APP15 <c>SDPP\0</c> segments with sequence numbers 1..n and count n, ending the leading APPn run.</summary>
    private static (byte[], byte[]?) JpegSplit(byte[] d)
    {
        var segs = JpegSegments(d);
        int first = -1, last = -1;
        for (var i = 0; i < segs.Count; i++)
        {
            if (!IsJpegBlock(d, segs[i])) continue;
            if (first < 0) first = i;
            last = i;
        }
        if (first < 0) return (d, null);
        var count = last - first + 1;
        if (count > 16) throw new SdppEmbedException("Too many JPEG SDPP segments");
        var payload = new MemoryStream();
        for (var i = 0; i < count; i++)
        {
            var s = segs[first + i];
            if (!IsJpegBlock(d, s)) throw new SdppEmbedException("SDPP segments in JPEG are not adjacent");
            var body = d[(s.start + 4)..s.end];
            if (body.Length < JpegId.Length + 3) throw new SdppEmbedException("Truncated SDPP segment in JPEG");
            if (body[JpegId.Length + 1] != count) throw new SdppEmbedException("SDPP segment count mismatch in JPEG");
            if (body[JpegId.Length] != i + 1) throw new SdppEmbedException("SDPP segments in JPEG are out of sequence");
            var chunk = body.AsSpan(JpegId.Length + 2);
            if (i < count - 1 && chunk.Length != JpegChunk) throw new SdppEmbedException("Short non-final SDPP segment in JPEG");
            payload.Write(chunk);
        }
        if (segs.Take(first).Any(s => !IsAppN(s.marker)) || IsAppN(segs[last + 1].marker))
            throw new SdppEmbedException("SDPP segments in JPEG are not at the end of the leading APPn segments");
        return (B.Cat(d[..segs[first].start], d[segs[last].end..]), payload.ToArray());
    }

    private static byte[] JpegInsert(byte[] content, byte[] payload)
    {
        var segs = JpegSegments(content);
        if (segs.Any(s => IsJpegBlock(content, s))) throw UC("JPEG already contains an SDPP segment");
        var n = (payload.Length + JpegChunk - 1) / JpegChunk;
        if (n is 0 or > 16 || payload.Length + 11 * n > Core.MaxData)
            throw UC("JPEG SDPP payload exceeds 16 APP15 segments or the framed size limit");
        var at = segs.First(s => !IsAppN(s.marker)).start;
        var block = new MemoryStream();
        for (var i = 0; i < n; i++)
        {
            var chunk = payload.AsSpan(i * JpegChunk, Math.Min(JpegChunk, payload.Length - i * JpegChunk));
            block.Write(new byte[] { 0xff, 0xef });
            block.Write(B.ToBe16(2 + JpegId.Length + 2 + chunk.Length));
            block.Write(JpegId);
            block.Write(new[] { (byte)(i + 1), (byte)n });
            block.Write(chunk);
        }
        return B.Cat(content[..at], block.ToArray(), content[at..]);
    }
    // --- WebP -----------------------------------------------------------------------------------

    private static readonly byte[] WebpChunk = B.A("SDPP");

    private static List<(string fourcc, int start, int end, int length)> WebpChunks(byte[] d)
    {
        if (d.Length < 12 || !B.At(d, 0, "RIFF") || !B.Eq(d, 8, 12, B.A("WEBP"))) throw UC("Not a WebP file");
        long riffSize = B.Le32(d, 4);
        if (riffSize < 4 || 8 + riffSize != d.Length) throw UC("Malformed WebP RIFF size");
        var pos = 12;
        var chunks = new List<(string, int, int, int)>();
        while (pos < d.Length)
        {
            if (pos + 8 > d.Length) throw UC("Truncated WebP chunk");
            if (Enumerable.Range(pos, 4).Any(k => d[k] < 0x20 || d[k] > 0x7E)) throw UC("Malformed WebP chunk FourCC");
            var fourcc = B.Latin1.GetString(d, pos, 4);
            long length = B.Le32(d, pos + 4);
            var pad = length & 1;
            var end = pos + 8 + length + pad;
            if (end > d.Length) throw UC("Truncated WebP chunk payload");
            if (pad != 0 && d[pos + 8 + length] != 0) throw UC("Non-zero padding byte in WebP chunk");
            chunks.Add((fourcc, pos, (int)end, (int)length));
            pos = (int)end;
        }
        if (chunks.Count == 0 || chunks[0].Item1 is not ("VP8 " or "VP8L" or "VP8X"))
            throw UC("WebP must start with a VP8, VP8L or VP8X chunk");
        return chunks;
    }

    private static (byte[], byte[]?) WebpSplit(byte[] d)
    {
        var found = WebpChunks(d).Where(c => c.fourcc == "SDPP").ToList();
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException("Multiple SDPP chunks in WebP");
        var (_, start, end, length) = found[0];
        var newSize = (long)B.Le32(d, 4) - (end - start);
        var content = B.Cat(B.A("RIFF"), B.ToLe32(newSize), d[8..start], d[end..]);
        return (content, d[(start + 8)..(start + 8 + length)]);
    }

    private static byte[] WebpInsert(byte[] content, byte[] payload)
    {
        if (WebpChunks(content).Any(c => c.fourcc == "SDPP")) throw UC("WebP already contains an SDPP chunk");
        var pad = (payload.Length & 1) != 0 ? new byte[] { 0 } : Array.Empty<byte>();
        var chunk = B.Cat(WebpChunk, B.ToLe32(payload.Length), payload, pad);
        var newSize = (long)B.Le32(content, 4) + chunk.Length;
        if (newSize > 0xFFFFFFFF) throw UC("WebP file exceeds 4 GiB RIFF limit");
        return B.Cat(B.A("RIFF"), B.ToLe32(newSize), content[8..], chunk);
    }

    // --- GIF ------------------------------------------------------------------------------------

    private static readonly byte[] GifAppId = B.A("SDPP    1.0");

    private static int GifSkipSubblocks(byte[] d, int pos)
    {
        while (true)
        {
            if (pos >= d.Length) throw UC("Truncated GIF sub-block");
            var size = d[pos];
            pos++;
            if (size == 0) return pos;
            if (pos + size > d.Length) throw UC("Truncated GIF sub-block data");
            pos += size;
        }
    }

    private static (int trailer, List<(string kind, int start, int end, byte[]? payload)> blocks) GifBlocks(byte[] d)
    {
        if (d.Length < 14 || !(B.At(d, 0, "GIF87a") || B.At(d, 0, "GIF89a"))) throw UC("Not a GIF file");
        var pos = 13;
        var packed = d[10];
        if ((packed & 0x80) != 0)
        {
            pos += 3 * (1 << ((packed & 0x07) + 1));
            if (pos > d.Length) throw UC("Truncated GIF global color table");
        }
        var blocks = new List<(string, int, int, byte[]?)>();
        var hasImage = false;
        while (pos < d.Length)
        {
            var intro = d[pos];
            if (intro == 0x3B)
            {
                if (pos + 1 != d.Length) throw UC("Trailing bytes after GIF trailer");
                if (!hasImage) throw UC("GIF contains no image descriptor");
                return (pos, blocks);
            }
            if (intro == 0x2C)
            {
                if (pos + 10 > d.Length) throw UC("Truncated GIF image descriptor");
                var p = pos + 10;
                var lct = d[pos + 9];
                if ((lct & 0x80) != 0) p += 3 * (1 << ((lct & 0x07) + 1));
                if (p + 1 > d.Length) throw UC("Truncated GIF image data");
                p = GifSkipSubblocks(d, p + 1);
                hasImage = true;
                blocks.Add(("img", pos, p, null));
                pos = p;
            }
            else if (intro == 0x21)
            {
                if (pos + 3 > d.Length) throw UC("Truncated GIF extension");
                var label = d[pos + 1];
                var p = pos + 2;
                if (label == 0xFF && d[p] == 11 && p + 12 <= d.Length && B.Eq(d, p + 1, p + 12, GifAppId))
                {
                    var q = p + 12;
                    var parts = new List<byte[]>();
                    while (true)
                    {
                        if (q >= d.Length) throw new SdppEmbedException("Truncated SDPP application extension in GIF");
                        var sz = d[q];
                        q++;
                        if (sz == 0) break;
                        if (q + sz > d.Length) throw new SdppEmbedException("Truncated SDPP application extension in GIF");
                        parts.Add(d[q..(q + sz)]);
                        q += sz;
                    }
                    blocks.Add(("sdpp", pos, q, B.Cat(parts.ToArray())));
                    pos = q;
                }
                else
                {
                    p = GifSkipSubblocks(d, p);
                    blocks.Add(("ext", pos, p, null));
                    pos = p;
                }
            }
            else throw UC($"Unexpected GIF block introducer 0x{intro:x2}");
        }
        throw UC("Missing GIF trailer");
    }

    private static (byte[], byte[]?) GifSplit(byte[] d)
    {
        var (_, blocks) = GifBlocks(d);
        var found = blocks.Where(b => b.kind == "sdpp").ToList();
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException("Multiple SDPP extensions in GIF");
        var (_, start, end, payload) = found[0];
        return (B.Cat(d[..start], d[end..]), payload);
    }

    private static byte[] GifInsert(byte[] content, byte[] payload)
    {
        var (trailer, blocks) = GifBlocks(content);
        if (blocks.Any(b => b.kind == "sdpp")) throw UC("GIF already contains an SDPP extension");
        using var sub = new MemoryStream();
        for (var i = 0; i < payload.Length; i += 255)
        {
            var len = Math.Min(255, payload.Length - i);
            sub.WriteByte((byte)len);
            sub.Write(payload, i, len);
        }
        sub.WriteByte(0);
        var ext = B.Cat(new byte[] { 0x21, 0xff, 0x0b }, GifAppId, sub.ToArray());
        return B.Cat(content[..trailer], ext, content[trailer..]);
    }

    // --- PDF ------------------------------------------------------------------------------------

    private static readonly byte[] PdfBegin = B.A("%SDPP-BEGIN\n");
    private static readonly byte[] PdfEnd = B.A("%SDPP-END\n");
    private static readonly byte[] PdfLine = B.A("%SDPP ");
    private static readonly Regex PdfTail = new(
        "(?:\r\n|\r|\n)(startxref(?:\r\n|\r|\n)([0-9]{1,20})(?:\r\n|\r|\n)%%EOF(?:\r\n|\n)?)\\z", RegexOptions.CultureInvariant);
    private static readonly Regex PdfHeader = new(@"\A%PDF-[12]\.[0-9]", RegexOptions.CultureInvariant);

    private static bool HasBlockStart(byte[] d, byte[] marker)
    {
        if (B.At(d, 0, marker)) return true;
        return B.Find(d, B.Cat(new byte[] { 10 }, marker)) >= 0 || B.Find(d, B.Cat(new byte[] { 13 }, marker)) >= 0;
    }

    private static (int anchor, BigInteger offset) PdfAnchor(byte[] d)
    {
        if (!PdfHeader.IsMatch(B.Latin1.GetString(d, 0, Math.Min(d.Length, 16)))) throw UC("Not a PDF file");
        var window = Math.Max(0, d.Length - 1024);
        var m = PdfTail.Match(B.Latin1.GetString(d, window, d.Length - window));
        if (!m.Success) throw UC("PDF must end with startxref, an offset and %%EOF on separate lines");
        return (window + m.Groups[1].Index, BigInteger.Parse(m.Groups[2].Value));
    }

    private static int PdfProfile(byte[] content)
    {
        var (anchor, offset) = PdfAnchor(content);
        if (B.Contains(content, B.A("/Encrypt"))) throw UC("Encrypted PDFs are not supported");
        if (B.Contains(content, B.A("/ByteRange"))) throw UC("PDFs with existing digital signatures are not supported");
        if (HasBlockStart(content, PdfBegin)) throw UC("PDF already contains an SDPP block");
        try { Pdf.CheckProfile(content, anchor, offset); }
        catch (ProfileError ex) { throw UC(ex.Message, ex); }
        return anchor;
    }

    private static (byte[], byte[]?) PdfSplit(byte[] d)
    {
        var (anchor, _) = PdfAnchor(d);
        if (!d.AsSpan(0, anchor).EndsWith(PdfEnd))
        {
            if (HasBlockStart(d, PdfBegin))
                throw new SdppEmbedException("SDPP block is not directly before the final startxref (was the PDF changed after signing?)");
            return (d, null);
        }
        var begin = B.RFind(d, PdfBegin, 0, anchor);
        if (begin < 0 || (begin > 0 && d[begin - 1] != 10 && d[begin - 1] != 13))
            throw new SdppEmbedException("Malformed SDPP block framing in PDF");
        var body = B.S(d, begin + PdfBegin.Length, anchor - PdfEnd.Length);
        var payload = LinesPayload(body, PdfLine, "Malformed SDPP block framing in PDF");
        var content = B.Cat(d[..begin], d[anchor..]);
        if (HasBlockStart(content, PdfBegin))
            throw new SdppEmbedException("Multiple SDPP blocks in PDF");
        return (content, payload);
    }

    /// <summary>Shared by PDF and JS: body lines each prefixed, ending with LF.</summary>
    private static byte[] LinesPayload(byte[] body, byte[] prefix, string error)
    {
        var lines = B.Split(body, 10);
        var last = lines[^1];
        lines.RemoveAt(lines.Count - 1);
        if (body.Length == 0 || last.Length != 0 || !lines.All(l => B.At(l, 0, prefix))) throw new SdppEmbedException(error);
        return B.Cat(lines.Select(l => B.Cat(l[prefix.Length..], LF)).ToArray());
    }

    private static byte[] PrefixedBlock(byte[] begin, byte[] prefix, byte[] end, byte[] payload)
    {
        var lines = B.Split(payload[..^1], 10);
        return B.Cat(begin, B.Cat(lines.Select(l => B.Cat(prefix, l, LF)).ToArray()), end);
    }

    private static byte[] PdfInsert(byte[] content, byte[] payload)
    {
        var at = PdfProfile(content);
        if (payload.Length == 0 || payload[^1] != 10) throw UC("Payload must end with LF");
        var block = PrefixedBlock(PdfBegin, PdfLine, PdfEnd, payload);
        return B.Cat(content[..at], block, content[at..]);
    }

    // --- MOV / MP4 ------------------------------------------------------------------------------

    private static readonly byte[] MovUuid = Convert.FromHexString("7948f0df1b7654498c0efcd2c295a890");
    private static readonly byte[] Mp4Uuid = Convert.FromHexString("79ea1f0546b75b3dbf656fa42ebc3daf");
    private static readonly HashSet<string> MovLegacyAtoms = new() { "wide", "moov", "mdat", "free", "skip", "pnot" };

    private static List<(string kind, int start, int end, int header)> IsoBoxes(byte[] d, string label)
    {
        var pos = 0;
        var boxes = new List<(string, int, int, int)>();
        while (pos < d.Length)
        {
            if (pos + 8 > d.Length) throw UC($"Truncated {label} box");
            ulong size = B.Be32(d, pos);
            var kind = B.Latin1.GetString(d, pos + 4, 4);
            var header = 8;
            if (size == 1)
            {
                if (pos + 16 > d.Length) throw UC($"Truncated {label} box");
                size = B.Be64(d, pos + 8);
                header = 16;
            }
            else if (size == 0) throw UC($"{label} boxes that extend to the end of the file are not supported");
            if (size < (ulong)header || (ulong)pos + size > (ulong)d.Length) throw UC($"Malformed {label} box size");
            boxes.Add((kind, pos, pos + (int)size, header));
            pos += (int)size;
        }
        return boxes;
    }

    private static List<(string kind, int start, int end, int header)> MovBoxes(byte[] d)
    {
        var boxes = IsoBoxes(d, "MOV");
        if (boxes.Count == 0) throw UC("Empty MOV file");
        var first = boxes[0].kind;
        if (first == "ftyp")
        {
            if (d.Length < 12 || !B.Eq(d, 8, 12, B.A("qt  "))) throw UC("MOV ftyp box must declare major brand 'qt  '");
        }
        else if (MovLegacyAtoms.Contains(first))
        {
            if (!boxes.Any(b => b.kind == "moov")) throw UC("MOV without ftyp must contain a moov atom");
        }
        else throw UC("Not a QuickTime MOV file");
        return boxes;
    }

    private static bool MovDetect(byte[] d)
    {
        if (d.Length >= 12 && B.Eq(d, 4, 8, B.A("ftyp")) && B.Eq(d, 8, 12, B.A("qt  "))) return true;
        if (d.Length >= 8 && MovLegacyAtoms.Contains(B.Latin1.GetString(d, 4, 4)))
        {
            try
            {
                MovBoxes(d);
                return true;
            }
            catch (SdppUnsupportedContainerException) { return B.Contains(d, MovUuid); }
        }
        return false;
    }

    private static bool IsUuidBlock(byte[] d, (string kind, int start, int end, int header) box, byte[] target) =>
        box.kind == "uuid" && box.end - box.start >= box.header + 16 && B.Eq(d, box.start + box.header, box.start + box.header + 16, target);

    private static (byte[], byte[]?) UuidSplit(byte[] d, List<(string kind, int start, int end, int header)> boxes, byte[] uuid, string label)
    {
        var found = boxes.Where(b => IsUuidBlock(d, b, uuid)).ToList();
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException($"Multiple SDPP boxes in {label}");
        var (_, start, end, header) = found[0];
        return (B.Cat(d[..start], d[end..]), d[(start + header + 16)..end]);
    }

    private static (byte[], byte[]?) MovSplit(byte[] d) => UuidSplit(d, MovBoxes(d), MovUuid, "MOV");

    private static byte[] MovInsert(byte[] content, byte[] payload)
    {
        if (MovBoxes(content).Any(b => IsUuidBlock(content, b, MovUuid))) throw UC("MOV already contains an SDPP box");
        return B.Cat(content, B.ToBe32(24 + (long)payload.Length), B.A("uuid"), MovUuid, payload);
    }

    private static bool Mp4Detect(byte[] d) => B.Eq(B.S(d, 4, 8), B.A("ftyp")) && !B.Eq(B.S(d, 8, 12), B.A("qt  "));

    private static List<(string kind, int start, int end, int header)> Mp4Boxes(byte[] d)
    {
        var boxes = IsoBoxes(d, "MP4");
        if (boxes.Count == 0 || boxes[0].kind != "ftyp") throw UC("MP4 must start with an ftyp box");
        if (d.Length >= 12 && B.Eq(d, 8, 12, B.A("qt  "))) throw UC("QuickTime MOV files use the mov binding, not mp4");
        return boxes;
    }

    private static (byte[], byte[]?) Mp4Split(byte[] d) => UuidSplit(d, Mp4Boxes(d), Mp4Uuid, "MP4");

    private static byte[] Mp4Insert(byte[] content, byte[] payload)
    {
        if (Mp4Boxes(content).Any(b => IsUuidBlock(content, b, Mp4Uuid))) throw UC("MP4 already contains an SDPP box");
        return B.Cat(content, B.ToBe32(24 + (long)payload.Length), B.A("uuid"), Mp4Uuid, payload);
    }

    // --- WebM -----------------------------------------------------------------------------------

    private static readonly byte[] EbmlHeaderId = { 0x1a, 0x45, 0xdf, 0xa3 };
    private static readonly byte[] EbmlDoctypeId = { 0x42, 0x82 };
    private static readonly byte[] EbmlSegmentId = { 0x18, 0x53, 0x80, 0x67 };
    private static readonly byte[] EbmlVoidId = { 0xec };
    private static readonly byte[] WebmPrefix = B.A("SDPP\0");

    private static (byte[] id, int pos) EbmlReadId(byte[] d, int pos)
    {
        if (pos >= d.Length || d[pos] == 0) throw UC("Malformed EBML element ID");
        var b0 = d[pos];
        int width = 1, mask = 0x80;
        while (width <= 4 && (b0 & mask) == 0) { width++; mask >>= 1; }
        if (width > 4 || pos + width > d.Length) throw UC("Malformed EBML element ID");
        return (d[pos..(pos + width)], pos + width);
    }

    private static (BigInteger? size, int pos) EbmlReadSize(byte[] d, int pos)
    {
        if (pos >= d.Length || d[pos] == 0) throw UC("Malformed EBML VINT size");
        var b0 = d[pos];
        int width = 1, mask = 0x80;
        while (width <= 8 && (b0 & mask) == 0) { width++; mask >>= 1; }
        if (width > 8 || pos + width > d.Length) throw UC("Truncated EBML VINT size");
        BigInteger val = b0 & (mask - 1);
        for (var i = 1; i < width; i++) val = (val << 8) | d[pos + i];
        if (val == (BigInteger.One << (7 * width)) - 1) return (null, pos + width);
        return (val, pos + width);
    }

    private static byte[] EbmlEncodeSize(long val)
    {
        for (var width = 1; width <= 8; width++)
        {
            if (val <= (1L << (7 * width)) - 2)
            {
                var raw = new byte[width];
                for (var k = 0; k < width; k++) raw[width - 1 - k] = (byte)(val >> (8 * k));
                raw[0] |= (byte)(1 << (8 - width));
                return raw;
            }
        }
        throw UC("EBML element size overflow");
    }

    private static (byte[]? doctype, int end) EbmlHeaderDoctype(byte[] d)
    {
        if (!B.At(d, 0, EbmlHeaderId)) throw UC("Not an EBML file");
        var (size, start) = EbmlReadSize(d, 4);
        if (size is null || size > 65536 || start + size > d.Length) throw UC("Malformed EBML header size");
        var end = start + (int)size.Value;
        var pos = start;
        byte[]? doctype = null;
        while (pos < end)
        {
            var (eid, afterId) = EbmlReadId(d, pos);
            var (esize, estart) = EbmlReadSize(d, afterId);
            if (esize is null || estart + esize > end) throw UC("Malformed element in EBML header");
            var ee = estart + (int)esize.Value;
            if (B.Eq(eid, EbmlDoctypeId))
            {
                var dt = d[estart..ee];
                var n = dt.Length;
                while (n > 0 && dt[n - 1] == 0) n--;
                doctype = dt[..n];
            }
            pos = ee;
        }
        return (doctype, end);
    }

    private static bool WebmDetect(byte[] d)
    {
        if (!B.At(d, 0, EbmlHeaderId)) return false;
        try
        {
            var (doctype, _) = EbmlHeaderDoctype(d);
            return doctype is not null && B.Eq(doctype, B.A("webm"));
        }
        catch (SdppUnsupportedContainerException)
        {
            return B.Contains(d, WebmPrefix) && B.Contains(B.S(d, 0, 128), B.A("webm"));
        }
    }

    private static List<(int start, int end, byte[] payload)> WebmBlocks(byte[] d)
    {
        var (doctype, pos) = EbmlHeaderDoctype(d);
        if (doctype is null || !B.Eq(doctype, B.A("webm"))) throw UC("EBML DocType must be 'webm'");
        var blocks = new List<(int, int, byte[])>();
        var hasSegment = false;
        while (pos < d.Length)
        {
            var elemStart = pos;
            var (eid, afterId) = EbmlReadId(d, pos);
            var (size, bodyStart) = EbmlReadSize(d, afterId);
            if (B.Eq(eid, EbmlSegmentId))
            {
                hasSegment = true;
                if (size is null)
                {
                    var cpos = bodyStart;
                    while (cpos < d.Length)
                    {
                        var (cid, cafter) = EbmlReadId(d, cpos);
                        var (csize, cbody) = EbmlReadSize(d, cafter);
                        if (csize is null)
                            throw UC("WebM files with unknown-size elements inside an unknown-size Segment are not supported");
                        var cendBig = cbody + csize.Value;
                        if (cendBig > d.Length) throw UC("Truncated WebM Segment child element");
                        var cend = (int)cendBig;
                        if (B.Eq(cid, EbmlVoidId) && B.Eq(B.S(d, cbody, cbody + WebmPrefix.Length), WebmPrefix))
                            blocks.Add((cpos, cend, B.S(d, cbody + WebmPrefix.Length, cend)));
                        cpos = cend;
                    }
                    pos = cpos;
                }
                else
                {
                    var endBig = bodyStart + size.Value;
                    if (endBig > d.Length) throw UC("Truncated WebM Segment");
                    var end = (int)endBig;
                    var cpos = bodyStart;
                    while (cpos < end)
                    {
                        byte[] cid;
                        int cafter, cbody;
                        BigInteger? csize;
                        try
                        {
                            (cid, cafter) = EbmlReadId(d, cpos);
                            (csize, cbody) = EbmlReadSize(d, cafter);
                        }
                        catch (SdppUnsupportedContainerException) { break; }
                        if (csize is null || cbody + csize.Value > end) break;
                        if (B.Eq(cid, EbmlVoidId) && B.Eq(B.S(d, cbody, cbody + WebmPrefix.Length), WebmPrefix))
                            throw new SdppEmbedException("SDPP element must be a top-level trailing Void after a finite WebM Segment");
                        cpos = cbody + (int)csize.Value;
                    }
                    pos = end;
                }
            }
            else if (B.Eq(eid, EbmlVoidId))
            {
                if (size is null || bodyStart + size.Value > d.Length) throw UC("Malformed WebM Void element");
                var end = bodyStart + (int)size.Value;
                if (B.Eq(B.S(d, bodyStart, bodyStart + WebmPrefix.Length), WebmPrefix))
                    blocks.Add((elemStart, end, B.S(d, bodyStart + WebmPrefix.Length, end)));
                pos = end;
            }
            else if (B.Eq(eid, EbmlHeaderId))
            {
                if (size is null || bodyStart + size.Value > d.Length) throw UC("Malformed WebM EBML header");
                pos = bodyStart + (int)size.Value;
            }
            else throw UC("Unexpected top-level EBML element in WebM");
        }
        if (!hasSegment) throw UC("WebM file must contain a Segment element");
        return blocks;
    }

    private static (byte[], byte[]?) WebmSplit(byte[] d)
    {
        var found = WebmBlocks(d);
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException("Multiple SDPP elements in WebM");
        var (start, end, payload) = found[0];
        return (B.Cat(d[..start], d[end..]), payload);
    }

    private static byte[] WebmInsert(byte[] content, byte[] payload)
    {
        if (WebmBlocks(content).Count > 0) throw UC("WebM already contains an SDPP element");
        var body = B.Cat(WebmPrefix, payload);
        return B.Cat(content, EbmlVoidId, EbmlEncodeSize(body.Length), body);
    }

    // --- MP3 ------------------------------------------------------------------------------------

    private static readonly byte[] Mp3Owner = B.A("https://sdpp.net\0");
    private static readonly byte[] Mp3Header = { (byte)'I', (byte)'D', (byte)'3', 4, 0, 0 };
    private const int Mp3MaxLeadingTags = 16;

    private static byte[] Synchsafe(long value)
    {
        if (value >= 1 << 28) throw UC("ID3 tag too large");
        return new[] { (byte)((value >> 21) & 0x7f), (byte)((value >> 14) & 0x7f), (byte)((value >> 7) & 0x7f), (byte)(value & 0x7f) };
    }

    private static int Unsynchsafe(byte[] raw)
    {
        if (raw.Any(b => (b & 0x80) != 0)) throw new SdppEmbedException("Malformed ID3 size");
        return raw[0] << 21 | raw[1] << 14 | raw[2] << 7 | raw[3];
    }

    private static bool Layer3(byte[] d, int pos)
    {
        // Two complete frames at calculated offsets. VBR and padding may vary.
        var start = pos;
        for (var i = 0; i < 2; i++)
        {
            if (d.Length - pos < 4 || d[pos] != 0xFF || (d[pos + 1] & 0xE6) != 0xE2) return false;
            int version = d[pos + 1] >> 3 & 3, rate = d[pos + 2] >> 2 & 3, index = d[pos + 2] >> 4;
            if (version == 1 || rate == 3 || index is 0 or 15 || (d[pos + 3] & 3) == 2
                || ((d[start + 1] ^ d[pos + 1]) & 24) != 0 || ((d[start + 2] ^ d[pos + 2]) & 12) != 0) return false;
            ReadOnlySpan<int> rates = [44100, 48000, 32000];
            ReadOnlySpan<int> kbps = version == 3 ? [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
                : [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
            var hz = rates[rate] >> (version == 3 ? 0 : version == 2 ? 1 : 2);
            var size = (version == 3 ? 144000 : 72000) * kbps[index] / hz + (d[pos + 2] >> 1 & 1);
            if (size > d.Length - pos) return false;
            pos += size;
        }
        return true;
    }

    private static bool Mp3Detect(byte[] d) =>
        (d.Length >= 6 && B.At(d, 0, "ID3") && d[3] is 2 or 3 or 4 && d[4] == 0)
        || Layer3(d, 0);

    private static List<(int start, int end, byte[]? payload)> Mp3Tags(byte[] d)
    {
        if (!Mp3Detect(d)) throw UC("Not an MP3 file");
        var pos = 0;
        var tags = new List<(int, int, byte[]?)>();
        while (B.At(d, pos, "ID3"))
        {
            if (tags.Count >= Mp3MaxLeadingTags || d.Length - pos < 10 || d[pos + 3] is < 2 or > 4
                || d[pos + 4] != 0 || (d[pos + 5] & (255 >> d[pos + 3])) != 0) throw UC("Malformed leading ID3v2 tags");
            int size;
            try { size = Unsynchsafe(d[(pos + 6)..(pos + 10)]); }
            catch (SdppEmbedException ex) { throw UC("Malformed ID3v2 size", ex); }
            var end = pos + 10 + size + ((d[pos + 5] & 0x10) != 0 ? 10 : 0);
            if (end > d.Length) throw UC("Truncated ID3v2 tag");
            byte[]? payload = null;
            var frame = d[(pos + 10)..end];
            if (B.Eq(d, pos, pos + 6, Mp3Header) && B.At(frame, 0, "PRIV") && B.Eq(B.S(frame, 10, 10 + Mp3Owner.Length), Mp3Owner))
            {
                if (!B.Eq(B.S(frame, 8, 10), new byte[] { 0, 0 }) || 10 + Unsynchsafe(B.S(frame, 4, 8)) != frame.Length)
                    throw new SdppEmbedException("Malformed SDPP ID3 frame");
                payload = frame[(10 + Mp3Owner.Length)..];
            }
            tags.Add((pos, end, payload));
            pos = end;
        }
        if (!Layer3(d, pos)) throw UC("Expected MPEG Layer III audio after ID3 tags");
        return tags;
    }

    private static (byte[], byte[]?) Mp3Split(byte[] d)
    {
        var found = Mp3Tags(d).Where(t => t.payload is not null).ToList();
        if (found.Count == 0) return (d, null);
        if (found.Count > 1) throw new SdppEmbedException("Multiple SDPP tags in MP3");
        var (start, end, payload) = found[0];
        return (B.Cat(d[..start], d[end..]), payload);
    }

    private static byte[] Mp3Insert(byte[] content, byte[] payload)
    {
        var tags = Mp3Tags(content);
        if (tags.Count >= Mp3MaxLeadingTags) throw UC("Too many leading ID3v2 tags to add a signature");
        if (tags.Any(t => t.payload is not null)) throw UC("MP3 already contains an SDPP tag");
        var body = B.Cat(Mp3Owner, payload);
        var frame = B.Cat(B.A("PRIV"), Synchsafe(body.Length), new byte[] { 0, 0 }, body);
        var at = tags.Count > 0 ? tags[^1].end : 0;
        return B.Cat(content[..at], Mp3Header, Synchsafe(frame.Length), frame, content[at..]);
    }

    // --- OOXML ----------------------------------------------------------------------------------

    private static readonly byte[] ZipLfh = { (byte)'P', (byte)'K', 3, 4 };
    private static readonly byte[] ZipDd = { (byte)'P', (byte)'K', 7, 8 };
    private static readonly byte[] ZipCdh = { (byte)'P', (byte)'K', 1, 2 };
    private static readonly byte[] ZipEocd = { (byte)'P', (byte)'K', 5, 6 };
    private static readonly byte[] ZipZip64Loc = { (byte)'P', (byte)'K', 6, 7 };
    private static readonly byte[] ZipBegin = B.A("SDPP-BEGIN\n");
    private static readonly byte[] ZipEnd = B.A("SDPP-END\n");
    private static readonly (string kind, string part)[] OoxmlParts =
    {
        ("docx", "word/document.xml"), ("xlsx", "xl/workbook.xml"), ("pptx", "ppt/presentation.xml"),
    };

    private static string? OfficeMainType(string part) => part switch
    {
        "word/document.xml" => "wordprocessingml.document",
        "xl/workbook.xml" => "spreadsheetml.sheet",
        "ppt/presentation.xml" => "presentationml.presentation",
        _ => null
    };

    private static bool OfficePath(string name) => name == "[Content_Types].xml"
        || (name.All(c => char.IsAsciiLetterOrDigit(c) || "._~/-".Contains(c))
            && name.Split('/').All(p => p.Length > 0 && !p.EndsWith('.')));

    // DeflateStream can silently accept EOF and read ahead. Deliver the last byte separately
    // so Position reveals trailing data; asking for another byte indicates an unfinished stream.
    private sealed class ManifestSource(byte[] data, int start, int length) : MemoryStream(data, start, length, false)
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            int remaining = (int)(Length - Position);
            if (count > 0 && remaining == 0) throw new EndOfStreamException();
            if (remaining > 1) count = Math.Min(count, remaining - 1);
            return base.Read(buffer, offset, count);
        }
    }

    private static string OfficeManifest(byte[] d, int start, uint comp, int method, uint size, uint crc)
    {
        const string bad = "Malformed or unsupported OOXML content types";
        if (size > Core.MaxData || comp > Core.MaxData) throw UC(bad);
        XElement root;
        try
        {
            using var source = method == 8 ? new ManifestSource(d, start, (int)comp) : new MemoryStream(d, start, (int)comp, false);
            using Stream stream = method == 8 ? new DeflateStream(source, CompressionMode.Decompress) : source;
            var raw = new byte[size];
            stream.ReadExactly(raw);
            if (stream.ReadByte() != -1 || source.Position != source.Length ||
                Crc32(raw, 0, raw.Length) != crc || Array.IndexOf(raw, (byte)0) >= 0)
                throw UC(bad);
            using var text = new StringReader(B.StrictUtf8.GetString(raw).TrimStart('\ufeff'));
            using var reader = XmlReader.Create(text, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            root = XElement.Load(reader);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or XmlException or DecoderFallbackException)
        {
            throw UC(bad, ex);
        }
        XNamespace ns = "http://schemas.openxmlformats.org/package/2006/content-types";
        if (root.Name != ns + "Types" || root.Nodes().OfType<XText>().Any(t => !string.IsNullOrWhiteSpace(t.Value))) throw UC(bad);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var main = "";
        foreach (var child in root.Elements())
        {
            var over = child.Name == ns + "Override";
            var part = (string?)child.Attribute(over ? "PartName" : "Extension") ?? "";
            var mime = ((string?)child.Attribute("ContentType") ?? "").ToLowerInvariant();
            if ((!over && child.Name != ns + "Default") || child.HasElements || !string.IsNullOrWhiteSpace(child.Value)
                || child.Attributes().Count(a => !a.IsNamespaceDeclaration) != 2 || part.Length == 0 || !seen.Add(part)
                || (over ? part[0] != '/' || !OfficePath(part[1..]) : part.Contains('/'))
                || mime.Length == 0 || mime.Contains("macro") || mime.Contains("vba") || mime.Contains("digital-signature"))
                throw UC(bad);
            var name = over ? part[1..] : "";
            if (OfficeMainType(name.ToLowerInvariant()) is not null || mime.EndsWith(".main+xml", StringComparison.Ordinal))
            {
                var expected = OfficeMainType(name);
                if (main != "" || expected is null || mime != $"application/vnd.openxmlformats-officedocument.{expected}.main+xml")
                    throw UC(bad);
                main = name;
            }
        }
        return main;
    }

    private static bool UnsupportedZipExtra(byte[] extra)
    {
        var pos = 0;
        while (pos + 4 <= extra.Length)
        {
            var hid = B.Le16(extra, pos);
            var size = B.Le16(extra, pos + 2);
            if (hid is 1 or 0x7075) return true; // ZIP64 or Unicode path alias
            pos += 4 + size;
        }
        return pos != extra.Length;
    }

    private static (string kind, int eocdPos, byte[] comment) OoxmlParse(byte[] d, string? expected = null)
    {
        var n = d.Length;
        if (n < 22 || !B.At(d, 0, ZipLfh)) throw UC("Not an OOXML ZIP archive");
        var minEocd = Math.Max(0, n - 22 - 0xFFFF);
        var eocdPos = -1;
        var pos = n - 22;
        while (pos >= minEocd)
        {
            var idx = B.RFind(d, ZipEocd, minEocd, pos + 4);
            if (idx < 0) break;
            if (idx + 22 <= n)
            {
                long cdSize0 = B.Le32(d, idx + 12), cdOff0 = B.Le32(d, idx + 16);
                var comLen0 = B.Le16(d, idx + 20);
                if (idx + 22 + comLen0 == n && (cdOff0 + cdSize0 == idx || cdOff0 == 0xFFFFFFFF))
                {
                    eocdPos = idx;
                    break;
                }
            }
            pos = idx - 1;
        }
        if (eocdPos < 0) throw UC("Malformed or trailing data around ZIP end-of-central-directory");
        if (d.AsSpan(eocdPos + 22).IndexOf(ZipEocd) >= 0) throw UC("Ambiguous ZIP end-of-central-directory");
        int disk = B.Le16(d, eocdPos + 4), cdDisk = B.Le16(d, eocdPos + 6), nDisk = B.Le16(d, eocdPos + 8), nTot = B.Le16(d, eocdPos + 10);
        long cdSize = B.Le32(d, eocdPos + 12), cdOffL = B.Le32(d, eocdPos + 16);
        if ((eocdPos >= 20 && B.Eq(d, eocdPos - 20, eocdPos - 16, ZipZip64Loc))
            || disk == 0xFFFF || cdDisk == 0xFFFF || nDisk == 0xFFFF || nTot == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffL == 0xFFFFFFFF)
            throw UC("ZIP64 OOXML archives are not supported");
        if (disk != 0 || cdDisk != 0 || nDisk != nTot || nTot == 0) throw UC("Multi-disk or empty OOXML archives are not supported");
        if (cdOffL + cdSize != eocdPos) throw UC("Malformed OOXML central directory bounds");
        var cdOff = (int)cdOffL;

        var entries = new List<(long lfhOff, int flags, int method, uint crc, uint comp, uint uncomp, byte[] nameBytes, string name)>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        var folded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cpos = cdOff;
        for (var k = 0; k < nTot; k++)
        {
            if (cpos + 46 > eocdPos || !B.Eq(d, cpos, cpos + 4, ZipCdh)) throw UC("Malformed OOXML central directory header");
            int flags = B.Le16(d, cpos + 8), method = B.Le16(d, cpos + 10);
            uint crc = B.Le32(d, cpos + 16), comp = B.Le32(d, cpos + 20), uncomp = B.Le32(d, cpos + 24);
            int nlen = B.Le16(d, cpos + 28), elen = B.Le16(d, cpos + 30), clen = B.Le16(d, cpos + 32);
            uint lfhOff = B.Le32(d, cpos + 42);
            var end = cpos + 46 + nlen + elen + clen;
            if (end > eocdPos) throw UC("Truncated OOXML central directory entry");
            if ((flags & ~0x080E) != 0 || method is not (0 or 8) || (method == 0 && comp != uncomp) || B.Le16(d, cpos + 34) != 0)
                throw UC("Unsupported OOXML ZIP flags, method or disk");
            var extra = d[(cpos + 46 + nlen)..(cpos + 46 + nlen + elen)];
            if (comp == 0xFFFFFFFF || uncomp == 0xFFFFFFFF || lfhOff == 0xFFFFFFFF || UnsupportedZipExtra(extra))
                throw UC("Unsupported OOXML ZIP entry metadata");
            var nameBytes = d[(cpos + 46)..(cpos + 46 + nlen)];
            if (nameBytes.Length == 0 || Array.IndexOf(nameBytes, (byte)0) >= 0) throw UC("Invalid OOXML entry name");
            string name;
            try { name = B.StrictUtf8.GetString(nameBytes); }
            catch (DecoderFallbackException ex) { throw UC("Non-UTF-8 OOXML entry name", ex); }
            var lower = PyLower(name);
            if (!OfficePath(name) || !folded.Add(name) || (OfficeMainType(lower) is not null && lower != name)
                || lower.Split('/')[^1] is "vbaproject.bin" or "vbadata.xml" || lower.Contains("/macrosheets/"))
                throw UC("Unsafe or duplicate OOXML entry name");
            if (lower == "_xmlsignatures" || lower.StartsWith("_xmlsignatures/", StringComparison.Ordinal))
                throw UC("OOXML files with existing digital signatures are not supported");
            names.Add(name);
            entries.Add((lfhOff, flags, method, crc, comp, uncomp, nameBytes, name));
            cpos = end;
        }
        if (cpos != eocdPos) throw UC("Unexpected gap between OOXML central directory and EOCD");

        entries = entries.OrderBy(e => e.lfhOff).ToList();
        long lpos = 0;
        var main = "";
        foreach (var (lfhOff, flags, method, crc, comp, uncomp, nameBytes, name) in entries)
        {
            if (lfhOff != lpos) throw UC("Unreferenced gap or overlap between OOXML entries");
            var lp = (int)lpos;
            if (lp + 30 > cdOff || !B.Eq(d, lp, lp + 4, ZipLfh)) throw UC("Malformed OOXML local file header");
            int lflags = B.Le16(d, lp + 6), lmethod = B.Le16(d, lp + 8);
            uint lcrc = B.Le32(d, lp + 14), lcomp = B.Le32(d, lp + 18), luncomp = B.Le32(d, lp + 22);
            int lnlen = B.Le16(d, lp + 26), lelen = B.Le16(d, lp + 28);
            var hdrEnd = lp + 30 + lnlen + lelen;
            if (hdrEnd > cdOff) throw UC("Truncated OOXML local file header");
            if (lflags != flags || lmethod != method || !B.Eq(d, lp + 30, lp + 30 + lnlen, nameBytes))
                throw UC("OOXML local header does not match central directory");
            var lextra = d[(lp + 30 + lnlen)..hdrEnd];
            if (lcomp == 0xFFFFFFFF || luncomp == 0xFFFFFFFF || UnsupportedZipExtra(lextra))
                throw UC("Unsupported OOXML ZIP local metadata");
            lpos = hdrEnd + (long)comp;
            if (lpos > cdOff) throw UC("OOXML entry data overflows central directory");
            if (name == "[Content_Types].xml") main = OfficeManifest(d, hdrEnd, comp, method, uncomp, crc);
            if ((flags & 8) != 0)
            {
                if ((lcrc | lcomp | luncomp) != 0 && (lcrc != crc || lcomp != comp || luncomp != uncomp))
                    throw UC("Conflicting OOXML descriptor metadata");
                var q = (int)lpos;
                if (q + 16 <= cdOff && B.Eq(d, q, q + 4, ZipDd)
                    && B.Le32(d, q + 4) == crc && B.Le32(d, q + 8) == comp && B.Le32(d, q + 12) == uncomp)
                    lpos += 16;
                else if (q + 12 <= cdOff && B.Le32(d, q) == crc && B.Le32(d, q + 4) == comp && B.Le32(d, q + 8) == uncomp)
                    lpos += 12;
                else throw UC("Malformed OOXML data descriptor");
            }
            else if (lcrc != crc || lcomp != comp || luncomp != uncomp) throw UC("OOXML local header size/CRC mismatch");
        }
        if (lpos != cdOff) throw UC("Unreferenced bytes between OOXML entries and central directory");

        if (!names.Contains("[Content_Types].xml")) throw UC("ZIP archive is not an OOXML document");
        var matched = OoxmlParts.Where(p => names.Contains(p.part)).Select(p => p.kind).ToList();
        if (matched.Count != 1 || !names.Contains(main)) throw UC("ZIP archive does not uniquely identify DOCX, XLSX or PPTX");
        var kind = matched[0];
        if (expected is not null && kind != expected)
            throw UC($"Expected {expected.ToUpperInvariant()} archive, found {kind.ToUpperInvariant()}");
        return (kind, eocdPos, d[(eocdPos + 22)..]);
    }

    private static string PyLower(string s) => s.Replace("\u0130", "i\u0307").ToLowerInvariant();

    private static string? OoxmlDetectKind(byte[] d)
    {
        if (d.Length < 22 || !B.At(d, 0, ZipLfh)) return null;
        try { return OoxmlParse(d).kind; }
        catch (SdppUnsupportedContainerException)
        {
            if (B.Contains(d, ZipBegin) && B.Contains(d, B.A("[Content_Types].xml")))
            {
                var matched = OoxmlParts.Where(p => B.Contains(d, B.A(p.part))).Select(p => p.kind).ToList();
                if (matched.Count == 1) return matched[0];
            }
            return null;
        }
    }

    private static Func<byte[], (byte[], byte[]?)> OoxmlSplit(string kind) => d =>
    {
        var up = kind.ToUpperInvariant();
        var (_, eocdPos, comment) = OoxmlParse(d, kind);
        if (!B.Ends(comment, ZipEnd))
        {
            if (B.Contains(comment, ZipBegin)) throw new SdppEmbedException($"SDPP block is not at the end of the {up} ZIP comment");
            return (d, null);
        }
        var begin = B.RFind(comment, ZipBegin);
        if (begin < 0) throw new SdppEmbedException($"Malformed SDPP block framing in {up} ZIP comment");
        var orig = comment[..begin];
        if (B.Contains(orig, ZipBegin) || B.Contains(orig, ZipEnd)) throw new SdppEmbedException($"Multiple SDPP blocks in {up} ZIP comment");
        var payload = B.S(comment, begin + ZipBegin.Length, comment.Length - ZipEnd.Length);
        var content = B.Cat(d[..(eocdPos + 20)], B.ToLe16(orig.Length), orig);
        return (content, payload);
    };

    private static Func<byte[], byte[], byte[]> OoxmlInsert(string kind) => (content, payload) =>
    {
        var up = kind.ToUpperInvariant();
        var (_, eocdPos, comment) = OoxmlParse(content, kind);
        if (B.Contains(comment, ZipBegin) || B.Contains(comment, ZipEnd)) throw UC($"{up} already contains an SDPP block");
        if (payload.Length == 0 || payload[^1] != 10 || B.Contains(payload, ZipBegin) || B.Contains(payload, ZipEnd))
            throw UC("Invalid SDPP payload for OOXML ZIP comment");
        var newComment = B.Cat(comment, ZipBegin, payload, ZipEnd);
        if (newComment.Length > 0xFFFF) throw UC($"{up} ZIP comment exceeds 65535 bytes");
        return B.Cat(content[..(eocdPos + 20)], B.ToLe16(newComment.Length), newComment);
    };

    // --- HTML -----------------------------------------------------------------------------------

    private static readonly byte[] HtmlBom = [0xef, 0xbb, 0xbf];
    private static readonly byte[] HtmlHint = B.A("<!--SDPP-HTML1:");
    private static readonly byte[] HtmlBegin = B.Cat(HtmlBom, HtmlHint);
    private static readonly byte[] HtmlEnd = B.A("-->");

    private static (byte[], byte[]?) TrailerSplit(byte[] d, byte[] begin, byte[] hint, byte[] end, string label)
    {
        if (!B.Ends(d, end))
        {
            if (B.Contains(d, hint)) throw new SdppEmbedException($"SDPP block is not at the end of the {label} file");
            return (d, null);
        }
        var b = B.RFind(d, begin);
        if (b < 0) throw new SdppEmbedException($"Malformed SDPP block framing in {label}");
        var content = d[..b];
        if (B.Contains(content, hint)) throw new SdppEmbedException($"Multiple SDPP blocks in {label}");
        return (content, B.S(d, b + begin.Length, d.Length - end.Length));
    }

    private static (byte[], byte[]?) HtmlSplit(byte[] d)
    {
        if (!B.At(d, 0, HtmlBegin))
        {
            if (B.Contains(d, HtmlHint)) throw new SdppEmbedException("Misplaced HTML signature");
            return (d, null);
        }
        var at = HtmlBegin.Length;
        var end = B.Find(d, HtmlEnd, at + 2, Core.MaxData + HtmlBom.Length);
        if (end <= at + 2 || (d[at] != '0' && d[at] != '1') || d[at + 1] != ':')
            throw new SdppEmbedException("Malformed HTML signature header");
        byte[] payload;
        try { payload = Convert.FromBase64String(Encoding.ASCII.GetString(d, at + 2, end - at - 2)); }
        catch (FormatException) { throw new SdppEmbedException("Invalid HTML signature Base64"); }
        var body = d[(end + HtmlEnd.Length)..];
        if (B.Contains(body, HtmlHint) || B.At(body, 0, HtmlBom))
            throw new SdppEmbedException("Duplicate HTML signature or BOM");
        return (d[at] == '1' ? B.Cat(HtmlBom, body) : body, payload);
    }

    private static byte[] HtmlInsert(byte[] content, byte[] payload)
    {
        var bom = B.At(content, 0, HtmlBom);
        var body = bom ? content[HtmlBom.Length..] : content;
        if (B.Contains(body, HtmlHint) || B.At(body, 0, HtmlBom) || !HtmlSniff(content))
            throw UC("Expected a complete UTF-8 HTML document");
        if (!bom)
        {
            var prefix = Encoding.Latin1.GetString(body, 0, Math.Min(body.Length, 1024));
            var matches = Regex.Matches(prefix, @"charset[\t\n\f\r ]*=[\t\n\f\r ]*[""']?([^\t\n\f\r ""';/>]*)",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            if (matches.Count == 0 && body.Any(b => b > 127))
                throw UC("No UTF-8 declaration; use a sidecar");
            foreach (Match m in matches)
                if (m.Groups[1].Value.ToLowerInvariant() is not ("utf8" or "utf-8"))
                    throw UC("Conflicting HTML encoding; use a sidecar");
        }
        return B.Cat(HtmlBegin, B.A(bom ? "1:" : "0:"), B.A(Convert.ToBase64String(payload)), HtmlEnd, body);
    }

    // --- JavaScript -----------------------------------------------------------------------------

    private static readonly byte[] JsBegin = B.A("\n//SDPP-BEGIN\n");
    private static readonly byte[] JsHint = B.A("//SDPP-BEGIN\n");
    private static readonly byte[] JsLine = B.A("//SDPP ");
    private static readonly byte[] JsEnd = B.A("//SDPP-END\n");

    private static bool JsBlock(byte[] d) => HasBlockStart(d, JsHint);

    private static (byte[], byte[]?) JsSplit(byte[] d)
    {
        if (!B.Ends(d, JsEnd))
        {
            if (JsBlock(d)) throw new SdppEmbedException("SDPP block is not at the end of the JavaScript file");
            return (d, null);
        }
        var begin = B.RFind(d, JsBegin);
        if (begin < 0) throw new SdppEmbedException("Malformed SDPP block framing in JavaScript");
        var content = d[..begin];
        if (JsBlock(content)) throw new SdppEmbedException("Multiple SDPP blocks in JavaScript");
        var body = B.S(d, begin + JsBegin.Length, d.Length - JsEnd.Length);
        return (content, LinesPayload(body, JsLine, "Malformed SDPP block framing in JavaScript"));
    }

    private static byte[] JsInsert(byte[] content, byte[] payload)
    {
        if (JsBlock(content)) throw UC("JavaScript already contains an SDPP block");
        try { TextFormats.CheckJs(content); }
        catch (TextFormatError ex) { throw UC(ex.Message, ex); }
        if (payload.Length == 0 || payload[^1] != 10) throw UC("Payload must end with LF");
        return B.Cat(content, PrefixedBlock(JsBegin, JsLine, JsEnd, payload));
    }

    // --- CSS ------------------------------------------------------------------------------------

    private static readonly byte[] CssBegin = B.A("\n/*SDPP-BEGIN\n");
    private static readonly byte[] CssHint = B.A("/*SDPP-BEGIN\n");
    private static readonly byte[] CssEnd = B.A("SDPP-END*/\n");

    private static (byte[], byte[]?) CssSplit(byte[] d) => TrailerSplit(d, CssBegin, CssHint, CssEnd, "CSS");

    private static byte[] CssInsert(byte[] content, byte[] payload)
    {
        if (B.Contains(content, CssHint)) throw UC("CSS already contains an SDPP block");
        try { TextFormats.CheckCss(content); }
        catch (TextFormatError ex) { throw UC(ex.Message, ex); }
        if (payload.Length == 0 || payload[^1] != 10 || B.Contains(payload, B.A("*/")) || B.Contains(payload, B.A("/*")))
            throw UC("Invalid SDPP payload for CSS comment");
        return B.Cat(content, CssBegin, payload, CssEnd);
    }

    // --- JSON -----------------------------------------------------------------------------------

    private const string JsonKey = "$sdpp";
    private static readonly byte[] JsonHint = B.A("\"$sdpp\":[");

    private static bool BadJsonByte(byte b) => b < 0x20 || b > 0x7E || b == 0x22 || b == 0x5C;

    private static (byte[], byte[]?) JsonSplit(byte[] d)
    {
        JsonObjectLayout layout;
        try { layout = TextFormats.ParseJsonObject(d); }
        catch (TextDuplicateKeyError ex)
        {
            if (ex.Key == JsonKey) throw new SdppEmbedException("Multiple \"$sdpp\" keys in JSON", ex);
            throw UC(ex.Message, ex);
        }
        catch (TextFormatError ex) { throw UC(ex.Message, ex); }
        var idx = layout.Members.FindIndex(m => m.Key == JsonKey);
        if (idx < 0) return (d, null);
        if (idx != layout.Members.Count - 1) throw new SdppEmbedException("\"$sdpp\" member must be the final top-level property");
        var member = layout.Members[idx];
        List<string> items;
        try { items = TextFormats.ParseJsonStringArray(d, member.ValStart, member.ValEnd); }
        catch (TextFormatError ex) { throw new SdppEmbedException(ex.Message, ex); }
        if (items.Count == 0) throw new SdppEmbedException("\"$sdpp\" array must not be empty");
        var parts = new List<byte[]>();
        foreach (var item in items)
        {
            if (item.Any(c => c > 0x7f)) throw new SdppEmbedException("\"$sdpp\" records must be ASCII");
            var raw = Encoding.ASCII.GetBytes(item);
            if (raw.Any(BadJsonByte)) throw new SdppEmbedException("Malformed character in JSON \"$sdpp\" record");
            parts.Add(B.Cat(raw, LF));
        }
        var sliceStart = layout.Members.Count > 1 ? layout.Members[^2].ValEnd : member.KeyStart;
        return (B.Cat(d[..sliceStart], d[member.ValEnd..]), B.Cat(parts.ToArray()));
    }

    private static byte[] JsonInsert(byte[] content, byte[] payload)
    {
        JsonObjectLayout layout;
        try { layout = TextFormats.ParseJsonObject(content); }
        catch (TextFormatError ex) { throw UC(ex.Message, ex); }
        if (layout.Members.Any(m => m.Key == JsonKey)) throw UC("JSON already contains a \"$sdpp\" property");
        if (payload.Length == 0 || payload[^1] != 10) throw UC("Payload must end with LF");
        var lines = B.Split(payload[..^1], 10);
        if (lines.Count == 0 || lines.Any(l => l.Length == 0 || l.Any(BadJsonByte))) throw UC("Invalid SDPP payload for JSON");
        var arr = B.Cat(B.A("["), B.Join(B.A(","), lines.Select(l => B.Cat(B.A("\""), l, B.A("\"")))), B.A("]"));
        int at;
        byte[] block;
        if (layout.Members.Count > 0)
        {
            at = layout.Members[^1].ValEnd;
            block = B.Cat(B.A(",\"$sdpp\":"), arr);
        }
        else
        {
            at = layout.CloseBrace;
            block = B.Cat(B.A("\"$sdpp\":"), arr);
        }
        return B.Cat(content[..at], block, content[at..]);
    }

    // --- Dispatch -------------------------------------------------------------------------------

    private static bool HtmlSniff(byte[] d)
    {
        if (B.Contains(d, HtmlHint)) return true;
        if (d.Length == 0 || Array.IndexOf(d, (byte)0) >= 0) return false;
        string text;
        try { text = B.StrictUtf8.GetString(d); }
        catch (DecoderFallbackException) { return false; }
        if (text.StartsWith('\ufeff')) text = text[1..];
        text = text.Trim(' ', '\t', '\r', '\n', '\f');
        var low = PyLowerFull(text);
        return (low.StartsWith("<!doctype html", StringComparison.Ordinal) || low.StartsWith("<html", StringComparison.Ordinal))
               && low.EndsWith("</html>", StringComparison.Ordinal);
    }

    private static string PyLowerFull(string s) => PyLower(s);

    private static byte[] StripJsonWs(byte[] d, bool left, bool right)
    {
        int s = 0, e = d.Length;
        if (left) while (s < e && d[s] is 0x20 or 0x09 or 0x0D or 0x0A) s++;
        if (right) while (e > s && d[e - 1] is 0x20 or 0x09 or 0x0D or 0x0A) e--;
        return d[s..e];
    }

    private static bool JsonSniff(byte[] d)
    {
        var stripped = StripJsonWs(d, true, false);
        if (!B.At(stripped, 0, "{")) return false;
        if (B.Contains(d, JsonHint)) return true;
        if (!B.Ends(StripJsonWs(stripped, false, true), B.A("}"))) return false;
        try
        {
            TextFormats.ParseJsonObject(d);
            return true;
        }
        catch (TextFormatError) { return false; }
    }

    private static readonly Binding[] BinaryBindings =
    {
        new() { Name = "png", Detect = d => B.At(d, 0, PngSignature), Split = PngSplit, Insert = PngInsert, Hint = PngChunk },
        new() { Name = "jpeg", Detect = d => B.At(d, 0, new byte[] { 0xff, 0xd8, 0xff }), Split = JpegSplit, Insert = JpegInsert, Hint = JpegId },
        new() { Name = "webp", Detect = d => d.Length >= 12 && B.At(d, 0, "RIFF") && B.Eq(d, 8, 12, B.A("WEBP")), Split = WebpSplit, Insert = WebpInsert, Hint = WebpChunk },
        new() { Name = "gif", Detect = d => B.At(d, 0, "GIF87a") || B.At(d, 0, "GIF89a"), Split = GifSplit, Insert = GifInsert, Hint = GifAppId },
        new() { Name = "pdf", Detect = d => B.At(d, 0, "%PDF-"), Split = PdfSplit, Insert = PdfInsert, Hint = PdfBegin },
        new() { Name = "mov", Detect = MovDetect, Split = MovSplit, Insert = MovInsert, Hint = MovUuid },
        new() { Name = "mp4", Detect = Mp4Detect, Split = Mp4Split, Insert = Mp4Insert, Hint = Mp4Uuid },
        new() { Name = "webm", Detect = WebmDetect, Split = WebmSplit, Insert = WebmInsert, Hint = WebmPrefix },
        new() { Name = "mp3", Detect = Mp3Detect, Split = Mp3Split, Insert = Mp3Insert, Hint = Mp3Owner },
        new() { Name = "docx", Detect = d => OoxmlDetectKind(d) == "docx", Split = OoxmlSplit("docx"), Insert = OoxmlInsert("docx"), Hint = ZipBegin },
        new() { Name = "xlsx", Detect = d => OoxmlDetectKind(d) == "xlsx", Split = OoxmlSplit("xlsx"), Insert = OoxmlInsert("xlsx"), Hint = ZipBegin },
        new() { Name = "pptx", Detect = d => OoxmlDetectKind(d) == "pptx", Split = OoxmlSplit("pptx"), Insert = OoxmlInsert("pptx"), Hint = ZipBegin },
    };

    private static readonly Binding HtmlBinding = new() { Name = "html", Detect = HtmlSniff, Split = HtmlSplit, Insert = HtmlInsert, Hint = HtmlHint };
    private static readonly Binding JsBinding = new() { Name = "js", Detect = JsBlock, Split = JsSplit, Insert = JsInsert, Hint = JsHint };
    private static readonly Binding CssBinding = new() { Name = "css", Detect = d => B.Contains(d, CssHint), Split = CssSplit, Insert = CssInsert, Hint = CssHint };
    private static readonly Binding JsonBinding = new() { Name = "json", Detect = JsonSniff, Split = JsonSplit, Insert = JsonInsert, Hint = JsonHint };

    public static readonly Binding[] Bindings = BinaryBindings.Concat(new[] { HtmlBinding, JsBinding, CssBinding, JsonBinding }).ToArray();

    private static readonly Dictionary<string, Binding> TextByExt = new(StringComparer.Ordinal)
    {
        [".html"] = HtmlBinding, [".htm"] = HtmlBinding, [".js"] = JsBinding, [".mjs"] = JsBinding, [".cjs"] = JsBinding,
        [".css"] = CssBinding, [".json"] = JsonBinding,
    };

    /// <summary>pathlib.Path(filename).suffix.</summary>
    internal static string Suffix(string filename)
    {
        var name = filename.Replace('\\', '/');
        name = name.TrimEnd('/');
        var slash = name.LastIndexOf('/');
        if (slash >= 0) name = name[(slash + 1)..];
        var dot = name.LastIndexOf('.');
        if (dot <= 0 || dot == name.Length - 1) return "";
        return name[dot..];
    }

    public static Binding? Detect(byte[] d, string? filename = null)
    {
        if (d.Length >= 22 && B.At(d, 0, ZipLfh))
        {
            var kind = OoxmlDetectKind(d);
            return kind is null ? null : BinaryBindings.First(b => b.Name == kind);
        }
        foreach (var b in BinaryBindings)
        {
            if (b.Name is "docx" or "xlsx" or "pptx") continue;
            if (b.Name == "mp3" && !B.At(d, 0, "ID3") && !Suffix(filename ?? "").Equals(".mp3", StringComparison.OrdinalIgnoreCase)) continue;
            if (b.Detect(d)) return b;
        }
        if (B.At(d, 0, HtmlBegin)) return HtmlBinding;
        if (B.Ends(d, JsEnd) && B.Contains(d, JsBegin)) return JsBinding;
        if (B.Ends(d, CssEnd) && B.Contains(d, CssBegin)) return CssBinding;
        var stripped = StripJsonWs(d, true, false);
        if (B.Contains(d, JsonHint) && B.At(stripped, 0, "{") && B.Ends(StripJsonWs(stripped, false, true), B.A("}"))) return JsonBinding;
        if (!string.IsNullOrEmpty(filename) && TextByExt.TryGetValue(Suffix(filename).ToLowerInvariant(), out var byExt)) return byExt;
        if (B.Contains(d, HtmlHint)) return HtmlBinding;
        if (JsBlock(d)) return JsBinding;
        if (B.Contains(d, CssHint)) return CssBinding;
        if (B.Contains(d, JsonHint) && B.At(stripped, 0, "{")) return JsonBinding;
        if (string.IsNullOrEmpty(filename))
        {
            if (HtmlSniff(d)) return HtmlBinding;
            if (JsonSniff(d)) return JsonBinding;
        }
        return null;
    }

    public static ExtractedRaw? Extract(byte[] d, string? filename = null)
    {
        var binding = Detect(d, filename);
        if (binding is null) return null;
        byte[] content;
        byte[]? payload;
        try { (content, payload) = binding.Split(d); }
        catch (SdppUnsupportedContainerException ex)
        {
            if (B.Contains(d, binding.Hint))
                throw new SdppEmbedException($"Malformed {binding.Name.ToUpperInvariant()} structure around an SDPP block: {ex.Message}", ex);
            return new ExtractedRaw(binding.Name, d, null);
        }
        if (payload is null) return new ExtractedRaw(binding.Name, d, null);
        if (payload.Length == 0) throw new SdppEmbedException("Empty embedded SDPP payload");
        if (d.Length - content.Length > Core.MaxData) throw new SdppEmbedException("SDPP data exceeds 1048576 octets");
        byte[] canonical;
        try { canonical = binding.Insert(content, payload); }
        catch (SdppUnsupportedContainerException ex)
        {
            if (binding == HtmlBinding) throw new SdppEmbedException($"Malformed signed HTML document: {ex.Message}", ex);
            throw new SdppUnsupportedProfileException(
                $"Signed {binding.Name.ToUpperInvariant()} content is outside the supported profile: {ex.Message}", ex);
        }
        if (!B.Eq(canonical, d)) throw new SdppEmbedException("SDPP block is not in its canonical position");
        return new ExtractedRaw(binding.Name, content, payload);
    }

    /// <summary>Re-insert a payload into C with the binding for (data, filename); maps the internal error type.</summary>
    public static byte[] InsertFor(Binding binding, byte[] content, byte[] payload) => binding.Insert(content, payload);

    /// <summary>The file with its SDPP block replaced by <paramref name="payload"/> (record lines), checked to round-trip exactly.</summary>
    public static byte[] Rewrite(byte[] d, string? filename, ExtractedRaw found, byte[] payload)
    {
        Core.SplitSidecar(payload);
        var binding = Detect(d, filename);
        if (binding is null || binding.Name != found.Binding)
            throw new SdppUnsupportedContainerException("Cannot rewrite the SDPP block of this file");
        var signed = InsertFor(binding, found.Content, payload);
        if (signed.Length - found.Content.Length > Core.MaxData)
            throw new SdppUnsupportedContainerException($"The SDPP data would exceed {Core.MaxData} octets");
        var check = Extract(signed, filename);
        if (check is null || !B.Eq(check.Content, found.Content) || !B.Eq(check.Payload, payload))
            throw new SdppEmbedException("Embedded signature did not round-trip");
        return signed;
    }

    public static byte[] SignEmbedded(byte[] d, PrivateKey key, string domain, string selector, long timestamp,
        string? source = null, string? filename = null, bool deterministic = false, string? historyPointer = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        var found = Extract(d, filename) ?? throw new SdppUnsupportedContainerException($"Embedding supports {SupportedFormatsText} files");
        if (found.Payload is not null)
        {
            try { Core.SplitSidecar(found.Payload); }
            catch (SdppFormatException ex) { throw new SdppEmbedException($"Malformed existing embedded SDPP payload: {ex.Message}", ex); }
        }
        var digest = System.Security.Cryptography.SHA512.HashData(found.Content);
        var line = Core.SignLine(digest, key, domain, selector, timestamp, source, found.Binding, deterministic, historyPointer, witnessPointers);
        var next = B.Cat(found.Payload ?? Array.Empty<byte>(), line, LF);
        if (next.Length > Core.MaxData)
            throw new SdppUnsupportedContainerException($"The SDPP data would exceed {Core.MaxData} octets");
        return Rewrite(d, filename, found, next);
    }
}
