package net.sdpp;

import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

/** The 16 embedded bindings (port of embed.py). */
final class Embed {
    private Embed() {
    }

    static final String SUPPORTED_TEXT = "PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, "
            + "DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON";

    record Split(byte[] content, byte[] payload) {
    }

    interface Splitter {
        Split split(byte[] data);
    }

    interface Inserter {
        byte[] insert(byte[] content, byte[] payload);
    }

    record Binding(String name, Predicate<byte[]> detect, Splitter split, Inserter insert, byte[] hint) {
    }

    record Found(String binding, byte[] content, byte[] payload) {
    }

    private static SdppContainerException unsupported(String m) {
        return new SdppContainerException(m);
    }

    private static SdppEmbedException embedError(String m) {
        return new SdppEmbedException(m);
    }

    private static byte[] b(String s) {
        return Bytes.ascii(s);
    }

    private static long crc32(byte[]... parts) {
        CRC32 c = new CRC32();
        for (byte[] p : parts) {
            c.update(p);
        }
        return c.getValue();
    }

    // --- PNG ---

    static final byte[] PNG_SIGNATURE = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    static final byte[] PNG_CHUNK = b("sdPP");

    private record Chunk(byte[] type, int start, int end) {
    }

    private static boolean alpha4(byte[] t) {
        if (t.length != 4) {
            return false;
        }
        for (byte x : t) {
            if (!((x >= 'A' && x <= 'Z') || (x >= 'a' && x <= 'z'))) {
                return false;
            }
        }
        return true;
    }

    private static List<Chunk> pngChunks(byte[] data) {
        if (!Bytes.startsWith(data, PNG_SIGNATURE)) {
            throw unsupported("Not a PNG file");
        }
        long pos = PNG_SIGNATURE.length;
        List<Chunk> chunks = new ArrayList<>();
        while (true) {
            if (pos + 12 > data.length) {
                throw unsupported("Truncated PNG chunk");
            }
            long length = Bytes.u32be(data, (int) pos);
            long end = pos + 12 + length;
            byte[] ctype = Bytes.slice(data, pos + 4, pos + 8);
            if (length > 0x7FFFFFFFL || end > data.length || !alpha4(ctype)) {
                throw unsupported("Malformed PNG chunk");
            }
            if (crc32(Bytes.slice(data, pos + 4, end - 4)) != Bytes.u32be(data, (int) end - 4)) {
                throw unsupported("PNG chunk CRC mismatch");
            }
            chunks.add(new Chunk(ctype, (int) pos, (int) end));
            pos = end;
            if (Arrays.equals(ctype, b("IEND"))) {
                break;
            }
        }
        if (!Arrays.equals(chunks.get(0).type(), b("IHDR")) || pos != data.length) {
            throw unsupported("PNG must start with IHDR and end with IEND");
        }
        return chunks;
    }

    private static Split pngSplit(byte[] data) {
        List<Chunk> found = pngChunks(data).stream().filter(c -> Arrays.equals(c.type(), PNG_CHUNK)).toList();
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP chunks in PNG");
        }
        Chunk c = found.get(0);
        return new Split(Bytes.concat(Bytes.slice(data, 0, c.start()), Bytes.slice(data, c.end())),
                Bytes.slice(data, c.start() + 8, c.end() - 4));
    }

    private static byte[] pngInsert(byte[] content, byte[] payload) {
        List<Chunk> chunks = pngChunks(content);
        if (chunks.stream().anyMatch(c -> Arrays.equals(c.type(), PNG_CHUNK))) {
            throw unsupported("PNG already contains an SDPP chunk");
        }
        byte[] chunk = Bytes.concat(Bytes.be(payload.length, 4), PNG_CHUNK, payload,
                Bytes.be(crc32(PNG_CHUNK, payload), 4));
        int at = chunks.get(chunks.size() - 1).start();
        return Bytes.concat(Bytes.slice(content, 0, at), chunk, Bytes.slice(content, at));
    }

    // --- JPEG ---

    static final byte[] JPEG_ID = {'S', 'D', 'P', 'P', 0};
    /** Payload octets in every APP15 segment except the last: 65535 - 2 - 7 (length, "SDPP\0", sequence, count). */
    static final int JPEG_CHUNK = 0xFFFF - 2 - JPEG_ID.length - 2;

    private record Seg(int marker, int start, int end) {
    }

    private static boolean isAppn(int marker) {
        return marker >= 0xE0 && marker <= 0xEF;
    }

    private static List<Seg> jpegSegments(byte[] data) {
        if (!Bytes.startsWith(data, new byte[] {(byte) 0xFF, (byte) 0xD8})) {
            throw unsupported("Not a JPEG file");
        }
        int pos = 2;
        List<Seg> segs = new ArrayList<>();
        while (true) {
            if (pos + 4 > data.length || Bytes.u8(data, pos) != 0xFF) {
                throw unsupported("Malformed JPEG header");
            }
            int marker = Bytes.u8(data, pos + 1);
            if (marker == 0x00 || marker == 0x01 || marker == 0xFF || (marker >= 0xD0 && marker <= 0xD9)) {
                throw unsupported("Unexpected JPEG marker before the first scan");
            }
            int length = Bytes.u8(data, pos + 2) << 8 | Bytes.u8(data, pos + 3);
            int end = pos + 2 + length;
            if (length < 2 || end > data.length) {
                throw unsupported("Truncated JPEG segment");
            }
            segs.add(new Seg(marker, pos, end));
            if (marker == 0xDA) {
                return segs;
            }
            pos = end;
        }
    }

    /** An APP15 segment whose data starts with "SDPP\0". */
    private static boolean isJpegBlock(byte[] data, Seg s) {
        return s.marker() == 0xEF && s.end() - s.start() - 4 >= JPEG_ID.length
                && Bytes.sliceEquals(data, s.start() + 4, s.start() + 4 + JPEG_ID.length, JPEG_ID);
    }

    /**
     * Reassembles the SDPP block: one or more adjacent APP15 "SDPP\0" segments, each with a 1-based sequence
     * number and the segment count, at the end of the leading run of APPn segments.
     */
    private static Split jpegSplit(byte[] data) {
        List<Seg> segs = jpegSegments(data);
        int first = -1;
        int last = -1;
        for (int i = 0; i < segs.size(); i++) {
            if (isJpegBlock(data, segs.get(i))) {
                if (first < 0) {
                    first = i;
                }
                last = i;
            }
        }
        if (first < 0) {
            return new Split(data, null);
        }
        List<Seg> block = segs.subList(first, last + 1);
        if (block.size() > 16) {
            throw embedError("Too many JPEG SDPP segments");
        }
        Bytes.Builder payload = new Bytes.Builder();
        for (int i = 0; i < block.size(); i++) {
            Seg s = block.get(i);
            if (!isJpegBlock(data, s)) {
                throw embedError("SDPP segments in JPEG are not adjacent");
            }
            int body = s.start() + 4;
            if (s.end() - body < JPEG_ID.length + 3) {
                throw embedError("Truncated SDPP segment in JPEG");
            }
            if (Bytes.u8(data, body + JPEG_ID.length + 1) != block.size()) {
                throw embedError("SDPP segment count mismatch in JPEG");
            }
            if (Bytes.u8(data, body + JPEG_ID.length) != i + 1) {
                throw embedError("SDPP segments in JPEG are out of sequence");
            }
            int chunk = body + JPEG_ID.length + 2;
            if (i < block.size() - 1 && s.end() - chunk != JPEG_CHUNK) {
                throw embedError("Short non-final SDPP segment in JPEG");
            }
            payload.add(Bytes.slice(data, chunk, s.end()));
        }
        for (Seg s : segs.subList(0, first)) {
            if (!isAppn(s.marker())) {
                throw embedError("SDPP segments in JPEG are not at the end of the leading APPn segments");
            }
        }
        if (isAppn(segs.get(last + 1).marker())) {
            throw embedError("SDPP segments in JPEG are not at the end of the leading APPn segments");
        }
        return new Split(Bytes.concat(Bytes.slice(data, 0, block.get(0).start()),
                Bytes.slice(data, block.get(block.size() - 1).end())), payload.toByteArray());
    }

    private static byte[] jpegInsert(byte[] content, byte[] payload) {
        List<Seg> segs = jpegSegments(content);
        if (segs.stream().anyMatch(s -> isJpegBlock(content, s))) {
            throw unsupported("JPEG already contains an SDPP segment");
        }
        int n = (payload.length + JPEG_CHUNK - 1) / JPEG_CHUNK;
        if (n == 0 || n > 16 || payload.length + 11 * n > Core.MAX_DATA) {
            throw unsupported("JPEG SDPP payload exceeds 16 APP15 segments or the framed size limit");
        }
        int at = segs.stream().filter(s -> !isAppn(s.marker())).findFirst().get().start();
        Bytes.Builder block = new Bytes.Builder();
        for (int i = 0; i < n; i++) {
            byte[] chunk = Bytes.slice(payload, (long) i * JPEG_CHUNK, Math.min((long) (i + 1) * JPEG_CHUNK, payload.length));
            block.add(new byte[] {(byte) 0xFF, (byte) 0xEF}).add(Bytes.be(2 + JPEG_ID.length + 2 + chunk.length, 2))
                    .add(JPEG_ID).add(new byte[] {(byte) (i + 1), (byte) n}).add(chunk);
        }
        return Bytes.concat(Bytes.slice(content, 0, at), block.toByteArray(), Bytes.slice(content, at));
    }

    // --- WebP ---

    static final byte[] WEBP_CHUNK = b("SDPP");

    private record RChunk(byte[] fourcc, int start, int end, int length) {
    }

    private static List<RChunk> webpChunks(byte[] data) {
        if (data.length < 12 || !Bytes.sliceEquals(data, 0, 4, b("RIFF")) || !Bytes.sliceEquals(data, 8, 12, b("WEBP"))) {
            throw unsupported("Not a WebP file");
        }
        long riffSize = Bytes.u32le(data, 4);
        if (riffSize < 4 || 8 + riffSize != data.length) {
            throw unsupported("Malformed WebP RIFF size");
        }
        long pos = 12;
        List<RChunk> chunks = new ArrayList<>();
        while (pos < data.length) {
            if (pos + 8 > data.length) {
                throw unsupported("Truncated WebP chunk");
            }
            byte[] fourcc = Bytes.slice(data, pos, pos + 4);
            for (byte x : fourcc) {
                if ((x & 0xFF) < 0x20 || (x & 0xFF) > 0x7E) {
                    throw unsupported("Malformed WebP chunk FourCC");
                }
            }
            long length = Bytes.u32le(data, (int) pos + 4);
            long pad = length & 1;
            long end = pos + 8 + length + pad;
            if (end > data.length) {
                throw unsupported("Truncated WebP chunk payload");
            }
            if (pad != 0 && data[(int) (pos + 8 + length)] != 0) {
                throw unsupported("Non-zero padding byte in WebP chunk");
            }
            chunks.add(new RChunk(fourcc, (int) pos, (int) end, (int) length));
            pos = end;
        }
        if (chunks.isEmpty() || !(Arrays.equals(chunks.get(0).fourcc(), b("VP8 "))
                || Arrays.equals(chunks.get(0).fourcc(), b("VP8L")) || Arrays.equals(chunks.get(0).fourcc(), b("VP8X")))) {
            throw unsupported("WebP must start with a VP8, VP8L or VP8X chunk");
        }
        return chunks;
    }

    private static Split webpSplit(byte[] data) {
        List<RChunk> found = webpChunks(data).stream().filter(c -> Arrays.equals(c.fourcc(), WEBP_CHUNK)).toList();
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP chunks in WebP");
        }
        RChunk c = found.get(0);
        long newSize = Bytes.u32le(data, 4) - (c.end() - c.start());
        byte[] content = Bytes.concat(b("RIFF"), Bytes.le(newSize, 4), Bytes.slice(data, 8, c.start()),
                Bytes.slice(data, c.end()));
        return new Split(content, Bytes.slice(data, c.start() + 8, (long) c.start() + 8 + c.length()));
    }

    private static byte[] webpInsert(byte[] content, byte[] payload) {
        if (webpChunks(content).stream().anyMatch(c -> Arrays.equals(c.fourcc(), WEBP_CHUNK))) {
            throw unsupported("WebP already contains an SDPP chunk");
        }
        byte[] pad = (payload.length & 1) != 0 ? new byte[1] : new byte[0];
        byte[] chunk = Bytes.concat(WEBP_CHUNK, Bytes.le(payload.length, 4), payload, pad);
        long newSize = Bytes.u32le(content, 4) + chunk.length;
        if (newSize > 0xFFFFFFFFL) {
            throw unsupported("WebP file exceeds 4 GiB RIFF limit");
        }
        return Bytes.concat(b("RIFF"), Bytes.le(newSize, 4), Bytes.slice(content, 8), chunk);
    }

    // --- GIF ---

    static final byte[] GIF_APP_ID = b("SDPP    1.0");

    private record GBlock(String kind, int start, int end, byte[] payload) {
    }

    private record GifLayout(int trailer, List<GBlock> blocks) {
    }

    private static int gifSkipSubblocks(byte[] data, int pos) {
        while (true) {
            if (pos >= data.length) {
                throw unsupported("Truncated GIF sub-block");
            }
            int size = Bytes.u8(data, pos);
            pos++;
            if (size == 0) {
                return pos;
            }
            if (pos + size > data.length) {
                throw unsupported("Truncated GIF sub-block data");
            }
            pos += size;
        }
    }

    private static boolean gifMagic(byte[] d) {
        byte[] head = Bytes.slice(d, 0, 6);
        return Arrays.equals(head, b("GIF87a")) || Arrays.equals(head, b("GIF89a"));
    }

    private static GifLayout gifBlocks(byte[] data) {
        if (data.length < 14 || !gifMagic(data)) {
            throw unsupported("Not a GIF file");
        }
        int pos = 13;
        int packed = Bytes.u8(data, 10);
        if ((packed & 0x80) != 0) {
            pos += 3 * (1 << ((packed & 0x07) + 1));
            if (pos > data.length) {
                throw unsupported("Truncated GIF global color table");
            }
        }
        List<GBlock> blocks = new ArrayList<>();
        boolean hasImage = false;
        while (pos < data.length) {
            int intro = Bytes.u8(data, pos);
            if (intro == 0x3B) {
                if (pos + 1 != data.length) {
                    throw unsupported("Trailing bytes after GIF trailer");
                }
                if (!hasImage) {
                    throw unsupported("GIF contains no image descriptor");
                }
                return new GifLayout(pos, blocks);
            }
            if (intro == 0x2C) {
                if (pos + 10 > data.length) {
                    throw unsupported("Truncated GIF image descriptor");
                }
                int p = pos + 10;
                int lct = Bytes.u8(data, pos + 9);
                if ((lct & 0x80) != 0) {
                    p += 3 * (1 << ((lct & 0x07) + 1));
                }
                if (p + 1 > data.length) {
                    throw unsupported("Truncated GIF image data");
                }
                p = gifSkipSubblocks(data, p + 1);
                hasImage = true;
                blocks.add(new GBlock("img", pos, p, null));
                pos = p;
            } else if (intro == 0x21) {
                if (pos + 3 > data.length) {
                    throw unsupported("Truncated GIF extension");
                }
                int label = Bytes.u8(data, pos + 1);
                int p = pos + 2;
                if (label == 0xFF && Bytes.u8(data, p) == 11 && p + 12 <= data.length
                        && Bytes.sliceEquals(data, p + 1, p + 12, GIF_APP_ID)) {
                    int q = p + 12;
                    List<byte[]> parts = new ArrayList<>();
                    while (true) {
                        if (q >= data.length) {
                            throw embedError("Truncated SDPP application extension in GIF");
                        }
                        int sz = Bytes.u8(data, q);
                        q++;
                        if (sz == 0) {
                            break;
                        }
                        if (q + sz > data.length) {
                            throw embedError("Truncated SDPP application extension in GIF");
                        }
                        parts.add(Bytes.slice(data, q, q + sz));
                        q += sz;
                    }
                    blocks.add(new GBlock("sdpp", pos, q, Bytes.join(parts)));
                    pos = q;
                } else {
                    p = gifSkipSubblocks(data, p);
                    blocks.add(new GBlock("ext", pos, p, null));
                    pos = p;
                }
            } else {
                throw unsupported(String.format("Unexpected GIF block introducer 0x%02x", intro));
            }
        }
        throw unsupported("Missing GIF trailer");
    }

    private static Split gifSplit(byte[] data) {
        List<GBlock> found = gifBlocks(data).blocks().stream().filter(x -> x.kind().equals("sdpp")).toList();
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP extensions in GIF");
        }
        GBlock g = found.get(0);
        return new Split(Bytes.concat(Bytes.slice(data, 0, g.start()), Bytes.slice(data, g.end())), g.payload());
    }

    private static byte[] gifInsert(byte[] content, byte[] payload) {
        GifLayout layout = gifBlocks(content);
        if (layout.blocks().stream().anyMatch(x -> x.kind().equals("sdpp"))) {
            throw unsupported("GIF already contains an SDPP extension");
        }
        java.io.ByteArrayOutputStream sub = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < payload.length; i += 255) {
            byte[] chunk = Bytes.slice(payload, i, i + 255);
            sub.write(chunk.length);
            sub.writeBytes(chunk);
        }
        sub.write(0);
        byte[] ext = Bytes.concat(new byte[] {0x21, (byte) 0xFF, 0x0B}, GIF_APP_ID, sub.toByteArray());
        int t = layout.trailer();
        return Bytes.concat(Bytes.slice(content, 0, t), ext, Bytes.slice(content, t));
    }

    // --- PDF ---

    static final byte[] PDF_BEGIN = b("%SDPP-BEGIN\n");
    static final byte[] PDF_END = b("%SDPP-END\n");
    static final byte[] PDF_LINE = b("%SDPP ");
    private static final Pattern PDF_TAIL = Pattern.compile(
            "(?:\\r\\n|\\r|\\n)(startxref(?:\\r\\n|\\r|\\n)(\\d{1,20})(?:\\r\\n|\\r|\\n)%%EOF(?:\\r\\n|\\n)?)\\z");

    private record Anchor(int at, BigInteger offset) {
    }

    private static Anchor pdfAnchor(byte[] data) {
        if (!(data.length >= 8 && Bytes.startsWith(data, b("%PDF-")) && (data[5] == '1' || data[5] == '2')
                && data[6] == '.' && data[7] >= '0' && data[7] <= '9')) {
            throw unsupported("Not a PDF file");
        }
        int window = Math.max(0, data.length - 1024);
        String tail = Bytes.latin1(Bytes.slice(data, window));
        Matcher m = PDF_TAIL.matcher(tail);
        if (!m.find()) {
            throw unsupported("PDF must end with startxref, an offset and %%EOF on separate lines");
        }
        return new Anchor(window + m.start(1), new BigInteger(m.group(2)));
    }

    /** Python {@code re.search(rb"(?:^|[\r\n])<marker>", data)}. */
    private static boolean lineMarker(byte[] data, byte[] marker) {
        if (Bytes.startsWith(data, marker)) {
            return true;
        }
        return Bytes.contains(data, Bytes.concat(new byte[] {'\n'}, marker))
                || Bytes.contains(data, Bytes.concat(new byte[] {'\r'}, marker));
    }

    private static int pdfProfile(byte[] content) {
        Anchor a = pdfAnchor(content);
        if (Bytes.contains(content, b("/Encrypt"))) {
            throw unsupported("Encrypted PDFs are not supported");
        }
        if (Bytes.contains(content, b("/ByteRange"))) {
            throw unsupported("PDFs with existing digital signatures are not supported");
        }
        if (lineMarker(content, PDF_BEGIN)) {
            throw unsupported("PDF already contains an SDPP block");
        }
        try {
            PdfProfile.checkProfile(content, a.at(), a.offset());
        } catch (PdfProfile.ProfileException e) {
            throw unsupported(e.getMessage());
        }
        return a.at();
    }

    private static Split prefixedLines(byte[] body, byte[] prefix, String error) {
        List<byte[]> lines = new ArrayList<>(Bytes.split(body, (byte) '\n'));
        if (body.length == 0 || lines.remove(lines.size() - 1).length != 0
                || !lines.stream().allMatch(l -> Bytes.startsWith(l, prefix))) {
            throw embedError(error);
        }
        List<byte[]> out = new ArrayList<>();
        for (byte[] l : lines) {
            out.add(Bytes.slice(l, prefix.length));
            out.add(new byte[] {'\n'});
        }
        return new Split(null, Bytes.join(out));
    }

    private static byte[] prefixedBlock(byte[] begin, byte[] prefix, byte[] end, byte[] payload) {
        List<byte[]> parts = new ArrayList<>();
        parts.add(begin);
        for (byte[] line : Bytes.split(Bytes.slice(payload, 0, payload.length - 1), (byte) '\n')) {
            parts.add(prefix);
            parts.add(line);
            parts.add(new byte[] {'\n'});
        }
        parts.add(end);
        return Bytes.join(parts);
    }

    private static Split pdfSplit(byte[] data) {
        int anchor = pdfAnchor(data).at();
        if (!Bytes.endsWith(Bytes.slice(data, 0, anchor), PDF_END)) {
            if (lineMarker(data, PDF_BEGIN)) {
                throw embedError("SDPP block is not directly before the final startxref (was the PDF changed after signing?)");
            }
            return new Split(data, null);
        }
        int begin = Bytes.rfind(data, PDF_BEGIN, 0, anchor);
        if (begin < 0 || (begin > 0 && data[begin - 1] != '\n' && data[begin - 1] != '\r')) {
            throw embedError("Malformed SDPP block framing in PDF");
        }
        byte[] body = Bytes.slice(data, begin + PDF_BEGIN.length, anchor - PDF_END.length);
        byte[] payload = prefixedLines(body, PDF_LINE, "Malformed SDPP block framing in PDF").payload();
        byte[] stripped = Bytes.concat(Bytes.slice(data, 0, begin), Bytes.slice(data, anchor));
        if (lineMarker(stripped, PDF_BEGIN)) {
            throw embedError("Duplicate SDPP block in PDF");
        }
        return new Split(stripped, payload);
    }

    private static byte[] pdfInsert(byte[] content, byte[] payload) {
        int at = pdfProfile(content);
        if (!Bytes.endsWith(payload, new byte[] {'\n'})) {
            throw unsupported("Payload must end with LF");
        }
        byte[] block = prefixedBlock(PDF_BEGIN, PDF_LINE, PDF_END, payload);
        return Bytes.concat(Bytes.slice(content, 0, at), block, Bytes.slice(content, at));
    }

    // --- MOV / MP4 ---

    static final byte[] MOV_UUID = Bytes.hex("7948f0df1b7654498c0efcd2c295a890");
    static final byte[] MP4_UUID = Bytes.hex("79ea1f0546b75b3dbf656fa42ebc3daf");
    private static final Set<String> MOV_LEGACY_ATOMS = Set.of("wide", "moov", "mdat", "free", "skip", "pnot");

    private record Box(String kind, int start, int end, int header) {
    }

    private static List<Box> isoBoxes(byte[] data, String label) {
        long pos = 0;
        List<Box> boxes = new ArrayList<>();
        while (pos < data.length) {
            if (pos + 8 > data.length) {
                throw unsupported("Truncated " + label + " box");
            }
            BigInteger size = BigInteger.valueOf(Bytes.u32be(data, (int) pos));
            String kind = Bytes.latin1(Bytes.slice(data, pos + 4, pos + 8));
            int header = 8;
            if (size.equals(BigInteger.ONE)) {
                if (pos + 16 > data.length) {
                    throw unsupported("Truncated " + label + " box");
                }
                size = new BigInteger(1, Bytes.slice(data, pos + 8, pos + 16));
                header = 16;
            } else if (size.signum() == 0) {
                throw unsupported(label + " boxes that extend to the end of the file are not supported");
            }
            if (size.compareTo(BigInteger.valueOf(header)) < 0
                    || BigInteger.valueOf(pos).add(size).compareTo(BigInteger.valueOf(data.length)) > 0) {
                throw unsupported("Malformed " + label + " box size");
            }
            boxes.add(new Box(kind, (int) pos, (int) (pos + size.longValue()), header));
            pos += size.longValue();
        }
        return boxes;
    }

    private static String kind4(byte[] d, int a, int b) {
        return Bytes.latin1(Bytes.slice(d, a, b));
    }

    private static List<Box> movBoxes(byte[] data) {
        List<Box> boxes = isoBoxes(data, "MOV");
        if (boxes.isEmpty()) {
            throw unsupported("Empty MOV file");
        }
        String first = boxes.get(0).kind();
        if (first.equals("ftyp")) {
            if (data.length < 12 || !kind4(data, 8, 12).equals("qt  ")) {
                throw unsupported("MOV ftyp box must declare major brand 'qt  '");
            }
        } else if (MOV_LEGACY_ATOMS.contains(first)) {
            if (boxes.stream().noneMatch(x -> x.kind().equals("moov"))) {
                throw unsupported("MOV without ftyp must contain a moov atom");
            }
        } else {
            throw unsupported("Not a QuickTime MOV file");
        }
        return boxes;
    }

    private static boolean movDetect(byte[] data) {
        if (data.length >= 12 && kind4(data, 4, 8).equals("ftyp") && kind4(data, 8, 12).equals("qt  ")) {
            return true;
        }
        if (data.length >= 8 && MOV_LEGACY_ATOMS.contains(kind4(data, 4, 8))) {
            try {
                movBoxes(data);
                return true;
            } catch (SdppContainerException e) {
                return Bytes.contains(data, MOV_UUID);
            }
        }
        return false;
    }

    private static boolean isUuidBlock(byte[] data, Box box, byte[] target) {
        return box.kind().equals("uuid") && box.end() - box.start() >= box.header() + 16
                && Bytes.sliceEquals(data, box.start() + box.header(), box.start() + box.header() + 16, target);
    }

    private static Split uuidSplit(byte[] data, List<Box> boxes, byte[] uuid, String label) {
        List<Box> found = boxes.stream().filter(x -> isUuidBlock(data, x, uuid)).toList();
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP boxes in " + label);
        }
        Box x = found.get(0);
        return new Split(Bytes.concat(Bytes.slice(data, 0, x.start()), Bytes.slice(data, x.end())),
                Bytes.slice(data, x.start() + x.header() + 16, x.end()));
    }

    private static byte[] uuidAppend(byte[] content, byte[] uuid, byte[] payload) {
        return Bytes.concat(content, Bytes.be(24L + payload.length, 4), b("uuid"), uuid, payload);
    }

    private static Split movSplit(byte[] data) {
        return uuidSplit(data, movBoxes(data), MOV_UUID, "MOV");
    }

    private static byte[] movInsert(byte[] content, byte[] payload) {
        if (movBoxes(content).stream().anyMatch(x -> isUuidBlock(content, x, MOV_UUID))) {
            throw unsupported("MOV already contains an SDPP box");
        }
        return uuidAppend(content, MOV_UUID, payload);
    }

    private static boolean mp4Detect(byte[] data) {
        return kind4(data, 4, 8).equals("ftyp") && !kind4(data, 8, 12).equals("qt  ");
    }

    private static List<Box> mp4Boxes(byte[] data) {
        List<Box> boxes = isoBoxes(data, "MP4");
        if (boxes.isEmpty() || !boxes.get(0).kind().equals("ftyp")) {
            throw unsupported("MP4 must start with an ftyp box");
        }
        if (data.length >= 12 && kind4(data, 8, 12).equals("qt  ")) {
            throw unsupported("QuickTime MOV files use the mov binding, not mp4");
        }
        return boxes;
    }

    private static Split mp4Split(byte[] data) {
        return uuidSplit(data, mp4Boxes(data), MP4_UUID, "MP4");
    }

    private static byte[] mp4Insert(byte[] content, byte[] payload) {
        if (mp4Boxes(content).stream().anyMatch(x -> isUuidBlock(content, x, MP4_UUID))) {
            throw unsupported("MP4 already contains an SDPP box");
        }
        return uuidAppend(content, MP4_UUID, payload);
    }

    // --- WebM ---

    static final byte[] EBML_HEADER_ID = {0x1A, 0x45, (byte) 0xDF, (byte) 0xA3};
    static final byte[] EBML_DOCTYPE_ID = {0x42, (byte) 0x82};
    static final byte[] EBML_SEGMENT_ID = {0x18, 0x53, (byte) 0x80, 0x67};
    static final byte[] EBML_VOID_ID = {(byte) 0xEC};
    static final byte[] WEBM_PREFIX = {'S', 'D', 'P', 'P', 0};

    private record Id(byte[] id, int next) {
    }

    /** size == null means unknown size. */
    private record Size(Long size, int next) {
    }

    private static Id ebmlReadId(byte[] data, int pos) {
        if (pos >= data.length || data[pos] == 0) {
            throw unsupported("Malformed EBML element ID");
        }
        int b0 = Bytes.u8(data, pos);
        int width = 1;
        int mask = 0x80;
        while (width <= 4 && (b0 & mask) == 0) {
            width++;
            mask >>= 1;
        }
        if (width > 4 || pos + width > data.length) {
            throw unsupported("Malformed EBML element ID");
        }
        return new Id(Bytes.slice(data, pos, pos + width), pos + width);
    }

    private static Size ebmlReadSize(byte[] data, int pos) {
        if (pos >= data.length || data[pos] == 0) {
            throw unsupported("Malformed EBML VINT size");
        }
        int b0 = Bytes.u8(data, pos);
        int width = 1;
        int mask = 0x80;
        while (width <= 8 && (b0 & mask) == 0) {
            width++;
            mask >>= 1;
        }
        if (width > 8 || pos + width > data.length) {
            throw unsupported("Truncated EBML VINT size");
        }
        long val = b0 & (mask - 1);
        for (int i = 1; i < width; i++) {
            val = (val << 8) | Bytes.u8(data, pos + i);
        }
        if (val == (1L << (7 * width)) - 1) {
            return new Size(null, pos + width);
        }
        return new Size(val, pos + width);
    }

    private static byte[] ebmlEncodeSize(long val) {
        for (int width = 1; width <= 8; width++) {
            if (val <= (1L << (7 * width)) - 2) {
                byte[] raw = Bytes.be(val, width);
                raw[0] |= (byte) (1 << (8 - width));
                return raw;
            }
        }
        throw unsupported("EBML element size overflow");
    }

    private record Header(byte[] doctype, int end) {
    }

    private static Header ebmlHeaderDoctype(byte[] data) {
        if (!Bytes.startsWith(data, EBML_HEADER_ID)) {
            throw unsupported("Not an EBML file");
        }
        Size sz = ebmlReadSize(data, 4);
        if (sz.size() == null || sz.size() > 65536 || sz.next() + sz.size() > data.length) {
            throw unsupported("Malformed EBML header size");
        }
        int end = (int) (sz.next() + sz.size());
        int pos = sz.next();
        byte[] doctype = null;
        while (pos < end) {
            Id id = ebmlReadId(data, pos);
            Size es = ebmlReadSize(data, id.next());
            if (es.size() == null || es.next() + es.size() > end) {
                throw unsupported("Malformed element in EBML header");
            }
            if (Arrays.equals(id.id(), EBML_DOCTYPE_ID)) {
                byte[] raw = Bytes.slice(data, es.next(), es.next() + es.size());
                int n = raw.length;
                while (n > 0 && raw[n - 1] == 0) {
                    n--;
                }
                doctype = Arrays.copyOf(raw, n);
            }
            pos = (int) (es.next() + es.size());
        }
        return new Header(doctype, end);
    }

    private static boolean webmDetect(byte[] data) {
        if (!Bytes.startsWith(data, EBML_HEADER_ID)) {
            return false;
        }
        try {
            return Arrays.equals(ebmlHeaderDoctype(data).doctype(), b("webm"));
        } catch (SdppContainerException e) {
            return Bytes.contains(data, WEBM_PREFIX) && Bytes.contains(Bytes.slice(data, 0, 128), b("webm"));
        }
    }

    private record WBlock(int start, int end, byte[] payload) {
    }

    private static List<WBlock> webmBlocks(byte[] data) {
        Header h = ebmlHeaderDoctype(data);
        if (!Arrays.equals(h.doctype(), b("webm"))) {
            throw unsupported("EBML DocType must be 'webm'");
        }
        int pos = h.end();
        List<WBlock> blocks = new ArrayList<>();
        boolean hasSegment = false;
        while (pos < data.length) {
            int elemStart = pos;
            Id id = ebmlReadId(data, pos);
            Size sz = ebmlReadSize(data, id.next());
            int bodyStart = sz.next();
            if (Arrays.equals(id.id(), EBML_SEGMENT_ID)) {
                hasSegment = true;
                if (sz.size() == null) {
                    int cpos = bodyStart;
                    while (cpos < data.length) {
                        Id cid = ebmlReadId(data, cpos);
                        Size cs = ebmlReadSize(data, cid.next());
                        if (cs.size() == null) {
                            throw unsupported("WebM files with unknown-size elements inside an unknown-size Segment are not supported");
                        }
                        long cend = cs.next() + cs.size();
                        if (cend > data.length) {
                            throw unsupported("Truncated WebM Segment child element");
                        }
                        if (Arrays.equals(cid.id(), EBML_VOID_ID)
                                && Bytes.sliceEquals(data, cs.next(), cs.next() + WEBM_PREFIX.length, WEBM_PREFIX)) {
                            blocks.add(new WBlock(cpos, (int) cend, Bytes.slice(data, cs.next() + WEBM_PREFIX.length, cend)));
                        }
                        cpos = (int) cend;
                    }
                    pos = cpos;
                } else {
                    long end = bodyStart + sz.size();
                    if (end > data.length) {
                        throw unsupported("Truncated WebM Segment");
                    }
                    int cpos = bodyStart;
                    while (cpos < end) {
                        Id cid;
                        Size cs;
                        try {
                            cid = ebmlReadId(data, cpos);
                            cs = ebmlReadSize(data, cid.next());
                        } catch (SdppContainerException e) {
                            break;
                        }
                        if (cs.size() == null || cs.next() + cs.size() > end) {
                            break;
                        }
                        if (Arrays.equals(cid.id(), EBML_VOID_ID)
                                && Bytes.sliceEquals(data, cs.next(), cs.next() + WEBM_PREFIX.length, WEBM_PREFIX)) {
                            throw embedError("SDPP element must be a top-level trailing Void after a finite WebM Segment");
                        }
                        cpos = (int) (cs.next() + cs.size());
                    }
                    pos = (int) end;
                }
            } else if (Arrays.equals(id.id(), EBML_VOID_ID)) {
                if (sz.size() == null || bodyStart + sz.size() > data.length) {
                    throw unsupported("Malformed WebM Void element");
                }
                int end = (int) (bodyStart + sz.size());
                if (Bytes.sliceEquals(data, bodyStart, bodyStart + WEBM_PREFIX.length, WEBM_PREFIX)) {
                    blocks.add(new WBlock(elemStart, end, Bytes.slice(data, bodyStart + WEBM_PREFIX.length, end)));
                }
                pos = end;
            } else if (Arrays.equals(id.id(), EBML_HEADER_ID)) {
                if (sz.size() == null || bodyStart + sz.size() > data.length) {
                    throw unsupported("Malformed WebM EBML header");
                }
                pos = (int) (bodyStart + sz.size());
            } else {
                throw unsupported("Unexpected top-level EBML element in WebM");
            }
        }
        if (!hasSegment) {
            throw unsupported("WebM file must contain a Segment element");
        }
        return blocks;
    }

    private static Split webmSplit(byte[] data) {
        List<WBlock> found = webmBlocks(data);
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP elements in WebM");
        }
        WBlock w = found.get(0);
        return new Split(Bytes.concat(Bytes.slice(data, 0, w.start()), Bytes.slice(data, w.end())), w.payload());
    }

    private static byte[] webmInsert(byte[] content, byte[] payload) {
        if (!webmBlocks(content).isEmpty()) {
            throw unsupported("WebM already contains an SDPP element");
        }
        byte[] body = Bytes.concat(WEBM_PREFIX, payload);
        return Bytes.concat(content, EBML_VOID_ID, ebmlEncodeSize(body.length), body);
    }

    // --- MP3 ---

    static final byte[] MP3_OWNER = b("https://sdpp.net\0");
    static final byte[] MP3_HEADER = {'I', 'D', '3', 4, 0, 0};
    private static final int MP3_MAX_LEADING_TAGS = 16;

    private static byte[] synchsafe(long value) {
        if (value >= 1L << 28) {
            throw unsupported("ID3 tag too large");
        }
        return new byte[] {(byte) ((value >> 21) & 0x7F), (byte) ((value >> 14) & 0x7F), (byte) ((value >> 7) & 0x7F),
                (byte) (value & 0x7F)};
    }

    private static int unsynchsafe(byte[] raw) {
        for (byte x : raw) {
            if ((x & 0x80) != 0) {
                throw embedError("Malformed ID3 size");
            }
        }
        return raw[0] << 21 | raw[1] << 14 | raw[2] << 7 | raw[3];
    }

    private static boolean layer3(byte[] d, int pos) {
        // Two complete frames at calculated offsets. VBR and padding may vary.
        int start = pos;
        for (int i = 0; i < 2; i++) {
            if (d.length - pos < 4 || Bytes.u8(d, pos) != 0xFF || (d[pos + 1] & 0xE6) != 0xE2) {
                return false;
            }
            int version = d[pos + 1] >> 3 & 3, rate = d[pos + 2] >> 2 & 3, index = Bytes.u8(d, pos + 2) >> 4;
            if (version == 1 || rate == 3 || index == 0 || index == 15 || (d[pos + 3] & 3) == 2
                    || ((d[start + 1] ^ d[pos + 1]) & 24) != 0 || ((d[start + 2] ^ d[pos + 2]) & 12) != 0) {
                return false;
            }
            int[] kbps = version == 3 ? new int[]{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}
                    : new int[]{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160};
            int hz = new int[]{44100, 48000, 32000}[rate] >> (version == 3 ? 0 : version == 2 ? 1 : 2);
            int size = (version == 3 ? 144000 : 72000) * kbps[index] / hz + (d[pos + 2] >> 1 & 1);
            if (size > d.length - pos) {
                return false;
            }
            pos += size;
        }
        return true;
    }

    private static boolean mp3Detect(byte[] data) {
        return (data.length >= 6 && Bytes.sliceEquals(data, 0, 3, b("ID3")) && data[3] >= 2 && data[3] <= 4 && data[4] == 0)
                || layer3(data, 0);
    }

    private record Tag(int start, int end, byte[] payload) {
    }

    private static List<Tag> mp3Tags(byte[] data) {
        if (!mp3Detect(data)) {
            throw unsupported("Not an MP3 file");
        }
        int pos = 0;
        List<Tag> tags = new ArrayList<>();
        while (Bytes.sliceEquals(data, pos, pos + 3, b("ID3"))) {
            if (tags.size() >= MP3_MAX_LEADING_TAGS || data.length - pos < 10 || data[pos + 3] < 2 || data[pos + 3] > 4
                    || data[pos + 4] != 0 || (data[pos + 5] & (255 >> data[pos + 3])) != 0) {
                throw unsupported("Malformed leading ID3v2 tags");
            }
            int size;
            try {
                size = unsynchsafe(Bytes.slice(data, pos + 6, pos + 10));
            } catch (SdppEmbedException e) {
                throw unsupported("Malformed ID3v2 size");
            }
            long end = (long) pos + 10 + size + ((data[pos + 5] & 0x10) != 0 ? 10 : 0);
            if (end > data.length) {
                throw unsupported("Truncated ID3v2 tag");
            }
            byte[] payload = null;
            byte[] frame = Bytes.slice(data, pos + 10, end);
            if (Bytes.sliceEquals(data, pos, pos + 6, MP3_HEADER) && Bytes.sliceEquals(frame, 0, 4, b("PRIV"))
                    && Bytes.sliceEquals(frame, 10, 10 + MP3_OWNER.length, MP3_OWNER)) {
                if (!Bytes.sliceEquals(frame, 8, 10, new byte[2])
                        || 10L + unsynchsafe(Bytes.slice(frame, 4, 8)) != frame.length) {
                    throw embedError("Malformed SDPP ID3 frame");
                }
                payload = Bytes.slice(frame, 10 + MP3_OWNER.length);
            }
            tags.add(new Tag(pos, (int) end, payload));
            pos = (int) end;
        }
        if (!layer3(data, pos)) {
            throw unsupported("Expected MPEG Layer III audio after ID3 tags");
        }
        return tags;
    }

    private static Split mp3Split(byte[] data) {
        List<Tag> found = mp3Tags(data).stream().filter(t -> t.payload() != null).toList();
        if (found.isEmpty()) {
            return new Split(data, null);
        }
        if (found.size() > 1) {
            throw embedError("Multiple SDPP tags in MP3");
        }
        Tag t = found.get(0);
        return new Split(Bytes.concat(Bytes.slice(data, 0, t.start()), Bytes.slice(data, t.end())), t.payload());
    }

    private static byte[] mp3Insert(byte[] content, byte[] payload) {
        List<Tag> tags = mp3Tags(content);
        if (tags.size() >= MP3_MAX_LEADING_TAGS) {
            throw unsupported("Too many leading ID3v2 tags to add a signature");
        }
        if (tags.stream().anyMatch(t -> t.payload() != null)) {
            throw unsupported("MP3 already contains an SDPP tag");
        }
        byte[] body = Bytes.concat(MP3_OWNER, payload);
        byte[] frame = Bytes.concat(b("PRIV"), synchsafe(body.length), new byte[2], body);
        int at = tags.isEmpty() ? 0 : tags.get(tags.size() - 1).end();
        return Bytes.concat(Bytes.slice(content, 0, at), MP3_HEADER, synchsafe(frame.length), frame,
                Bytes.slice(content, at));
    }

    // --- OOXML ---

    static final byte[] ZIP_LFH = {'P', 'K', 3, 4};
    static final byte[] ZIP_DD = {'P', 'K', 7, 8};
    static final byte[] ZIP_CDH = {'P', 'K', 1, 2};
    static final byte[] ZIP_EOCD = {'P', 'K', 5, 6};
    static final byte[] ZIP_ZIP64_LOC = {'P', 'K', 6, 7};
    static final byte[] ZIP_BEGIN = b("SDPP-BEGIN\n");
    static final byte[] ZIP_END = b("SDPP-END\n");
    private static final String[][] OOXML_PARTS = {
        {"docx", "word/document.xml"}, {"xlsx", "xl/workbook.xml"}, {"pptx", "ppt/presentation.xml"}};

    private static final Map<String, String> MAIN_TYPES = Map.of(
            "word/document.xml", "wordprocessingml.document",
            "xl/workbook.xml", "spreadsheetml.sheet",
            "ppt/presentation.xml", "presentationml.presentation");
    private static final Pattern OFFICE_PATH = Pattern.compile("[a-zA-Z0-9._~/-]+");

    private static boolean officePath(String name) {
        if (name.equals("[Content_Types].xml")) {
            return true;
        }
        return OFFICE_PATH.matcher(name).matches()
                && Arrays.stream(name.split("/", -1)).allMatch(p -> !p.isEmpty() && !p.endsWith("."));
    }

    private static String officeManifest(byte[] data, int start, ZEntry e) {
        String bad = "Malformed or unsupported OOXML content types";
        if (e.uncomp() > Core.MAX_DATA || e.comp() > Core.MAX_DATA) {
            throw unsupported(bad);
        }
        byte[] raw;
        if (e.method() == 8) {
            Inflater inflater = new Inflater(true);
            try {
                inflater.setInput(data, start, (int) e.comp());
                byte[] out = new byte[(int) e.uncomp() + 1];
                int n = inflater.inflate(out);
                if (n != e.uncomp() || !inflater.finished() || inflater.getRemaining() != 0) {
                    throw unsupported(bad);
                }
                raw = Arrays.copyOf(out, n);
            } catch (DataFormatException ex) {
                throw unsupported(bad);
            } finally {
                inflater.end();
            }
        } else {
            raw = Bytes.slice(data, start, start + e.comp());
        }
        String text = Bytes.utf8(raw);
        if (text == null || text.indexOf(0) >= 0 || crc32(raw) != e.crc()) {
            throw unsupported(bad);
        }
        XMLInputFactory factory = XMLInputFactory.newDefaultFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        int depth = 0;
        String main = "";
        Set<String> seen = new HashSet<>();
        try {
            XMLStreamReader reader = factory.createXMLStreamReader(new StringReader(text.startsWith("\ufeff") ? text.substring(1) : text));
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.DTD || ((event == XMLStreamConstants.CHARACTERS
                        || event == XMLStreamConstants.CDATA) && !reader.isWhiteSpace())) {
                    throw unsupported(bad);
                }
                if (event == XMLStreamConstants.END_ELEMENT) {
                    depth--;
                }
                if (event != XMLStreamConstants.START_ELEMENT) {
                    continue;
                }
                if (!"http://schemas.openxmlformats.org/package/2006/content-types".equals(reader.getNamespaceURI())) {
                    throw unsupported(bad);
                }
                String local = reader.getLocalName();
                if (++depth == 1 && local.equals("Types")) {
                    continue;
                }
                boolean override = local.equals("Override");
                String part = reader.getAttributeValue("", override ? "PartName" : "Extension");
                String mime = reader.getAttributeValue("", "ContentType");
                if (depth != 2 || (!override && !local.equals("Default")) || reader.getAttributeCount() != 2
                        || part == null || part.isEmpty() || !seen.add(pyLower(part)) || mime == null || mime.isEmpty()
                        || (override ? !part.startsWith("/") || !officePath(part.substring(1)) : part.contains("/"))) {
                    throw unsupported(bad);
                }
                mime = pyLower(mime);
                if (mime.contains("macro") || mime.contains("vba") || mime.contains("digital-signature")) {
                    throw unsupported(bad);
                }
                String name = override ? part.substring(1) : "";
                if (MAIN_TYPES.containsKey(pyLower(name)) || mime.endsWith(".main+xml")) {
                    String expected = MAIN_TYPES.get(name);
                    if (!main.isEmpty() || expected == null
                            || !mime.equals("application/vnd.openxmlformats-officedocument." + expected + ".main+xml")) {
                        throw unsupported(bad);
                    }
                    main = name;
                }
            }
            reader.close();
        } catch (XMLStreamException ex) {
            throw unsupported(bad);
        }
        return main;
    }

    private static boolean unsupportedZipExtra(byte[] extra) {
        int pos = 0;
        while (pos + 4 <= extra.length) {
            int hid = Bytes.u16le(extra, pos);
            int size = Bytes.u16le(extra, pos + 2);
            if (hid == 1 || hid == 0x7075) { // ZIP64 or Unicode path alias
                return true;
            }
            pos += 4 + size;
        }
        return pos != extra.length;
    }

    private record ZEntry(long lfhOff, int flags, int method, long crc, long comp, long uncomp, byte[] nameBytes) {
    }

    private record Ooxml(String kind, int eocdPos, byte[] comment) {
    }

    private static Ooxml ooxmlParse(byte[] data, String expected) {
        int n = data.length;
        if (n < 22 || !Bytes.startsWith(data, ZIP_LFH)) {
            throw unsupported("Not an OOXML ZIP archive");
        }
        int minEocd = Math.max(0, n - 22 - 0xFFFF);
        int eocdPos = -1;
        int pos = n - 22;
        while (pos >= minEocd) {
            int idx = Bytes.rfind(data, ZIP_EOCD, minEocd, pos + 4);
            if (idx < 0) {
                break;
            }
            long cdSize = Bytes.u32le(data, idx + 12);
            long cdOff = Bytes.u32le(data, idx + 16);
            int comLen = Bytes.u16le(data, idx + 20);
            if (idx + 22 + comLen == n && (cdOff + cdSize == idx || cdOff == 0xFFFFFFFFL)) {
                eocdPos = idx;
                break;
            }
            pos = idx - 1;
        }
        if (eocdPos < 0) {
            throw unsupported("Malformed or trailing data around ZIP end-of-central-directory");
        }
        if (Bytes.contains(Bytes.slice(data, eocdPos + 22), ZIP_EOCD)) {
            throw unsupported("Ambiguous ZIP end-of-central-directory");
        }
        int disk = Bytes.u16le(data, eocdPos + 4);
        int cdDisk = Bytes.u16le(data, eocdPos + 6);
        int nDisk = Bytes.u16le(data, eocdPos + 8);
        int nTot = Bytes.u16le(data, eocdPos + 10);
        long cdSize = Bytes.u32le(data, eocdPos + 12);
        long cdOff = Bytes.u32le(data, eocdPos + 16);
        if ((eocdPos >= 20 && Bytes.sliceEquals(data, eocdPos - 20, eocdPos - 16, ZIP_ZIP64_LOC))
                || disk == 0xFFFF || cdDisk == 0xFFFF || nDisk == 0xFFFF || nTot == 0xFFFF
                || cdSize == 0xFFFFFFFFL || cdOff == 0xFFFFFFFFL) {
            throw unsupported("ZIP64 OOXML archives are not supported");
        }
        if (disk != 0 || cdDisk != 0 || nDisk != nTot || nTot == 0) {
            throw unsupported("Multi-disk or empty OOXML archives are not supported");
        }
        if (cdOff + cdSize != eocdPos) {
            throw unsupported("Malformed OOXML central directory bounds");
        }
        List<ZEntry> entries = new ArrayList<>();
        Set<String> names = new HashSet<>();
        Set<String> folded = new HashSet<>();
        long cpos = cdOff;
        for (int k = 0; k < nTot; k++) {
            if (cpos + 46 > eocdPos || !Bytes.sliceEquals(data, cpos, cpos + 4, ZIP_CDH)) {
                throw unsupported("Malformed OOXML central directory header");
            }
            int c = (int) cpos;
            int flags = Bytes.u16le(data, c + 8);
            int method = Bytes.u16le(data, c + 10);
            long crc = Bytes.u32le(data, c + 16);
            long comp = Bytes.u32le(data, c + 20);
            long uncomp = Bytes.u32le(data, c + 24);
            int nlen = Bytes.u16le(data, c + 28);
            int elen = Bytes.u16le(data, c + 30);
            int clen = Bytes.u16le(data, c + 32);
            long lfhOff = Bytes.u32le(data, c + 42);
            long end = cpos + 46 + nlen + elen + clen;
            if (end > eocdPos) {
                throw unsupported("Truncated OOXML central directory entry");
            }
            if ((flags & ~0x080E) != 0 || (method != 0 && method != 8) || (method == 0 && comp != uncomp)
                    || Bytes.u16le(data, c + 34) != 0) {
                throw unsupported("Unsupported OOXML ZIP flags, method or disk");
            }
            byte[] extra = Bytes.slice(data, c + 46 + nlen, c + 46 + nlen + elen);
            if (comp == 0xFFFFFFFFL || uncomp == 0xFFFFFFFFL || lfhOff == 0xFFFFFFFFL || unsupportedZipExtra(extra)) {
                throw unsupported("Unsupported OOXML ZIP entry metadata");
            }
            byte[] nameBytes = Bytes.slice(data, c + 46, c + 46 + nlen);
            if (nameBytes.length == 0 || Bytes.contains(nameBytes, new byte[1])) {
                throw unsupported("Invalid OOXML entry name");
            }
            String name = Bytes.utf8(nameBytes);
            if (name == null) {
                throw unsupported("Non-UTF-8 OOXML entry name");
            }
            String lower = pyLower(name);
            if (!officePath(name) || !folded.add(lower) || (MAIN_TYPES.containsKey(lower) && !name.equals(lower))
                    || ("/" + lower).endsWith("/vbaproject.bin") || ("/" + lower).endsWith("/vbadata.xml")
                    || lower.contains("/macrosheets/")) {
                throw unsupported("Unsafe or duplicate OOXML entry name");
            }
            if (lower.equals("_xmlsignatures") || lower.startsWith("_xmlsignatures/")) {
                throw unsupported("OOXML files with existing digital signatures are not supported");
            }
            names.add(name);
            entries.add(new ZEntry(lfhOff, flags, method, crc, comp, uncomp, nameBytes));
            cpos = end;
        }
        if (cpos != eocdPos) {
            throw unsupported("Unexpected gap between OOXML central directory and EOCD");
        }
        entries.sort((x, y) -> Long.compare(x.lfhOff(), y.lfhOff()));
        long lpos = 0;
        String main = "";
        for (ZEntry e : entries) {
            if (e.lfhOff() != lpos) {
                throw unsupported("Unreferenced gap or overlap between OOXML entries");
            }
            if (lpos + 30 > cdOff || !Bytes.sliceEquals(data, lpos, lpos + 4, ZIP_LFH)) {
                throw unsupported("Malformed OOXML local file header");
            }
            int l = (int) lpos;
            int lflags = Bytes.u16le(data, l + 6);
            int lmethod = Bytes.u16le(data, l + 8);
            long lcrc = Bytes.u32le(data, l + 14);
            long lcomp = Bytes.u32le(data, l + 18);
            long luncomp = Bytes.u32le(data, l + 22);
            int lnlen = Bytes.u16le(data, l + 26);
            int lelen = Bytes.u16le(data, l + 28);
            long hdrEnd = lpos + 30 + lnlen + lelen;
            if (hdrEnd > cdOff) {
                throw unsupported("Truncated OOXML local file header");
            }
            if (lflags != e.flags() || lmethod != e.method() || !Bytes.sliceEquals(data, l + 30, l + 30 + lnlen, e.nameBytes())) {
                throw unsupported("OOXML local header does not match central directory");
            }
            byte[] lextra = Bytes.slice(data, l + 30 + lnlen, hdrEnd);
            if (lcomp == 0xFFFFFFFFL || luncomp == 0xFFFFFFFFL || unsupportedZipExtra(lextra)) {
                throw unsupported("Unsupported OOXML ZIP local metadata");
            }
            lpos = hdrEnd + e.comp();
            if (lpos > cdOff) {
                throw unsupported("OOXML entry data overflows central directory");
            }
            if (Arrays.equals(e.nameBytes(), b("[Content_Types].xml"))) {
                main = officeManifest(data, (int) hdrEnd, e);
            }
            if ((e.flags() & 8) != 0) {
                if ((lcrc | lcomp | luncomp) != 0 && (lcrc != e.crc() || lcomp != e.comp() || luncomp != e.uncomp())) {
                    throw unsupported("Conflicting OOXML descriptor metadata");
                }
                int q = (int) lpos;
                if (lpos + 16 <= cdOff && Bytes.sliceEquals(data, lpos, lpos + 4, ZIP_DD)
                        && Bytes.u32le(data, q + 4) == e.crc() && Bytes.u32le(data, q + 8) == e.comp()
                        && Bytes.u32le(data, q + 12) == e.uncomp()) {
                    lpos += 16;
                } else if (lpos + 12 <= cdOff && Bytes.u32le(data, q) == e.crc() && Bytes.u32le(data, q + 4) == e.comp()
                        && Bytes.u32le(data, q + 8) == e.uncomp()) {
                    lpos += 12;
                } else {
                    throw unsupported("Malformed OOXML data descriptor");
                }
            } else if (lcrc != e.crc() || lcomp != e.comp() || luncomp != e.uncomp()) {
                throw unsupported("OOXML local header size/CRC mismatch");
            }
        }
        if (lpos != cdOff) {
            throw unsupported("Unreferenced bytes between OOXML entries and central directory");
        }
        if (!names.contains("[Content_Types].xml")) {
            throw unsupported("ZIP archive is not an OOXML document");
        }
        List<String> matched = new ArrayList<>();
        for (String[] part : OOXML_PARTS) {
            if (names.contains(part[1])) {
                matched.add(part[0]);
            }
        }
        if (matched.size() != 1 || !names.contains(main)) {
            throw unsupported("ZIP archive does not uniquely identify DOCX, XLSX or PPTX");
        }
        String kind = matched.get(0);
        if (expected != null && !kind.equals(expected)) {
            throw unsupported("Expected " + expected.toUpperCase(Locale.ROOT) + " archive, found "
                    + kind.toUpperCase(Locale.ROOT));
        }
        return new Ooxml(kind, eocdPos, Bytes.slice(data, eocdPos + 22));
    }

    /** Python str.lower() (full Unicode lowercase mapping). */
    private static String pyLower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }

    private static String ooxmlDetectKind(byte[] data) {
        if (data.length < 22 || !Bytes.startsWith(data, ZIP_LFH)) {
            return null;
        }
        try {
            return ooxmlParse(data, null).kind();
        } catch (SdppContainerException e) {
            if (Bytes.contains(data, ZIP_BEGIN) && Bytes.contains(data, b("[Content_Types].xml"))) {
                List<String> matched = new ArrayList<>();
                for (String[] part : OOXML_PARTS) {
                    if (Bytes.contains(data, b(part[1]))) {
                        matched.add(part[0]);
                    }
                }
                if (matched.size() == 1) {
                    return matched.get(0);
                }
            }
            return null;
        }
    }

    private static Splitter ooxmlSplit(String kind) {
        String up = kind.toUpperCase(Locale.ROOT);
        return data -> {
            Ooxml o = ooxmlParse(data, kind);
            byte[] comment = o.comment();
            if (!Bytes.endsWith(comment, ZIP_END)) {
                if (Bytes.contains(comment, ZIP_BEGIN)) {
                    throw embedError("SDPP block is not at the end of the " + up + " ZIP comment");
                }
                return new Split(data, null);
            }
            int begin = Bytes.rfind(comment, ZIP_BEGIN);
            if (begin < 0) {
                throw embedError("Malformed SDPP block framing in " + up + " ZIP comment");
            }
            byte[] orig = Bytes.slice(comment, 0, begin);
            if (Bytes.contains(orig, ZIP_BEGIN) || Bytes.contains(orig, ZIP_END)) {
                throw embedError("Multiple SDPP blocks in " + up + " ZIP comment");
            }
            byte[] payload = Bytes.slice(comment, begin + ZIP_BEGIN.length, comment.length - ZIP_END.length);
            byte[] content = Bytes.concat(Bytes.slice(data, 0, o.eocdPos() + 20), Bytes.le(orig.length, 2), orig);
            return new Split(content, payload);
        };
    }

    private static Inserter ooxmlInsert(String kind) {
        String up = kind.toUpperCase(Locale.ROOT);
        return (content, payload) -> {
            Ooxml o = ooxmlParse(content, kind);
            byte[] comment = o.comment();
            if (Bytes.contains(comment, ZIP_BEGIN) || Bytes.contains(comment, ZIP_END)) {
                throw unsupported(up + " already contains an SDPP block");
            }
            if (!Bytes.endsWith(payload, new byte[] {'\n'}) || Bytes.contains(payload, ZIP_BEGIN)
                    || Bytes.contains(payload, ZIP_END)) {
                throw unsupported("Invalid SDPP payload for OOXML ZIP comment");
            }
            byte[] newComment = Bytes.concat(comment, ZIP_BEGIN, payload, ZIP_END);
            if (newComment.length > 0xFFFF) {
                throw unsupported(up + " ZIP comment exceeds 65535 bytes");
            }
            return Bytes.concat(Bytes.slice(content, 0, o.eocdPos() + 20), Bytes.le(newComment.length, 2), newComment);
        };
    }

    // --- HTML / JS / CSS ---

    static final byte[] HTML_BOM = {(byte) 0xef, (byte) 0xbb, (byte) 0xbf};
    static final byte[] HTML_HINT = b("<!--SDPP-HTML1:");
    static final byte[] HTML_BEGIN = Bytes.concat(HTML_BOM, HTML_HINT);
    static final byte[] HTML_END = b("-->");
    static final byte[] JS_BEGIN = b("\n//SDPP-BEGIN\n");
    static final byte[] JS_HINT = b("//SDPP-BEGIN\n");
    static final byte[] JS_LINE = b("//SDPP ");
    static final byte[] JS_END = b("//SDPP-END\n");
    static final byte[] CSS_BEGIN = b("\n/*SDPP-BEGIN\n");
    static final byte[] CSS_HINT = b("/*SDPP-BEGIN\n");
    static final byte[] CSS_END = b("SDPP-END*/\n");

    private static Split trailingSplit(byte[] data, byte[] begin, byte[] hint, byte[] end, String label) {
        if (!Bytes.endsWith(data, end)) {
            if (Bytes.contains(data, hint)) {
                throw embedError("SDPP block is not at the end of the " + label + " file");
            }
            return new Split(data, null);
        }
        int at = Bytes.rfind(data, begin);
        if (at < 0) {
            throw embedError("Malformed SDPP block framing in " + label);
        }
        byte[] content = Bytes.slice(data, 0, at);
        if (Bytes.contains(content, hint)) {
            throw embedError("Multiple SDPP blocks in " + label);
        }
        return new Split(content, Bytes.slice(data, at + begin.length, data.length - end.length));
    }

    private static Split htmlSplit(byte[] data) {
        if (!Bytes.startsWith(data, HTML_BEGIN)) {
            if (Bytes.contains(data, HTML_HINT)) throw embedError("Misplaced HTML signature");
            return new Split(data, null);
        }
        int at = HTML_BEGIN.length;
        int end = Bytes.find(data, HTML_END, at + 2, Core.MAX_DATA + HTML_BOM.length);
        if (end <= at + 2 || (data[at] != '0' && data[at] != '1') || data[at + 1] != ':') {
            throw embedError("Malformed HTML signature header");
        }
        byte[] payload;
        try {
            payload = Base64.getDecoder().decode(Bytes.slice(data, at + 2, end));
        } catch (IllegalArgumentException e) {
            throw embedError("Invalid HTML signature Base64");
        }
        byte[] body = Bytes.slice(data, end + HTML_END.length);
        if (Bytes.contains(body, HTML_HINT) || Bytes.startsWith(body, HTML_BOM)) {
            throw embedError("Duplicate HTML signature or BOM");
        }
        return new Split(data[at] == '1' ? Bytes.concat(HTML_BOM, body) : body, payload);
    }

    private static final Pattern HTML_CHARSET = Pattern.compile("(?i)charset[\\t\\n\\f\\r ]*=[\\t\\n\\f\\r ]*[\"']?([^\\t\\n\\f\\r \"';/>]*)");

    private static byte[] htmlInsert(byte[] content, byte[] payload) {
        boolean bom = Bytes.startsWith(content, HTML_BOM);
        byte[] body = bom ? Bytes.slice(content, HTML_BOM.length) : content;
        if (Bytes.contains(body, HTML_HINT) || Bytes.startsWith(body, HTML_BOM) || !htmlSniff(content)) {
            throw unsupported("Expected a complete UTF-8 HTML document");
        }
        if (!bom) {
            Matcher matcher = HTML_CHARSET.matcher(new String(body, 0, Math.min(body.length, 1024), StandardCharsets.ISO_8859_1));
            boolean declared = false;
            while (matcher.find()) {
                declared = true;
                if (!matcher.group(1).equalsIgnoreCase("utf-8") && !matcher.group(1).equalsIgnoreCase("utf8")) {
                    throw unsupported("Conflicting HTML encoding; use a sidecar");
                }
            }
            if (!declared) {
                for (byte value : body) if (value < 0) throw unsupported("No UTF-8 declaration; use a sidecar");
            }
        }
        return Bytes.concat(HTML_BEGIN, b(bom ? "1:" : "0:"), Base64.getEncoder().encode(payload), HTML_END, body);
    }

    private static boolean jsBlock(byte[] data) {
        return lineMarker(data, JS_HINT);
    }

    private static Split jsSplit(byte[] data) {
        if (!Bytes.endsWith(data, JS_END)) {
            if (jsBlock(data)) {
                throw embedError("SDPP block is not at the end of the JavaScript file");
            }
            return new Split(data, null);
        }
        int begin = Bytes.rfind(data, JS_BEGIN);
        if (begin < 0) {
            throw embedError("Malformed SDPP block framing in JavaScript");
        }
        byte[] content = Bytes.slice(data, 0, begin);
        if (jsBlock(content)) {
            throw embedError("Multiple SDPP blocks in JavaScript");
        }
        byte[] body = Bytes.slice(data, begin + JS_BEGIN.length, data.length - JS_END.length);
        return new Split(content, prefixedLines(body, JS_LINE, "Malformed SDPP block framing in JavaScript").payload());
    }

    private static byte[] jsInsert(byte[] content, byte[] payload) {
        if (jsBlock(content)) {
            throw unsupported("JavaScript already contains an SDPP block");
        }
        try {
            TextFormats.checkJs(content);
        } catch (TextFormats.TextFormatException e) {
            throw unsupported(e.getMessage());
        }
        if (!Bytes.endsWith(payload, new byte[] {'\n'})) {
            throw unsupported("Payload must end with LF");
        }
        return Bytes.concat(content, prefixedBlock(JS_BEGIN, JS_LINE, JS_END, payload));
    }

    private static Split cssSplit(byte[] data) {
        return trailingSplit(data, CSS_BEGIN, CSS_HINT, CSS_END, "CSS");
    }

    private static byte[] cssInsert(byte[] content, byte[] payload) {
        if (Bytes.contains(content, CSS_HINT)) {
            throw unsupported("CSS already contains an SDPP block");
        }
        try {
            TextFormats.checkCss(content);
        } catch (TextFormats.TextFormatException e) {
            throw unsupported(e.getMessage());
        }
        if (!Bytes.endsWith(payload, new byte[] {'\n'}) || Bytes.contains(payload, b("*/"))
                || Bytes.contains(payload, b("/*"))) {
            throw unsupported("Invalid SDPP payload for CSS comment");
        }
        return Bytes.concat(content, CSS_BEGIN, payload, CSS_END);
    }

    // --- JSON ---

    static final String JSON_KEY = "$sdpp";
    static final byte[] JSON_HINT = b("\"$sdpp\":[");

    private static boolean jsonRecordByte(int x) {
        return x >= 0x20 && x <= 0x7E && x != 0x22 && x != 0x5C;
    }

    private static Split jsonSplit(byte[] data) {
        TextFormats.JsonLayout layout;
        try {
            layout = TextFormats.parseJsonObject(data);
        } catch (TextFormats.DuplicateKeyException e) {
            if (e.key.equals(JSON_KEY)) {
                throw embedError("Multiple \"$sdpp\" keys in JSON");
            }
            throw unsupported(e.getMessage());
        } catch (TextFormats.TextFormatException e) {
            throw unsupported(e.getMessage());
        }
        List<TextFormats.JsonMember> members = layout.members();
        int idx = -1;
        for (int i = 0; i < members.size(); i++) {
            if (members.get(i).key().equals(JSON_KEY)) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            return new Split(data, null);
        }
        if (idx != members.size() - 1) {
            throw embedError("\"$sdpp\" member must be the final top-level property");
        }
        TextFormats.JsonMember member = members.get(idx);
        List<String> items;
        try {
            items = TextFormats.parseJsonStringArray(data, member.valStart(), member.valEnd());
        } catch (TextFormats.TextFormatException e) {
            throw embedError(e.getMessage());
        }
        if (items.isEmpty()) {
            throw embedError("\"$sdpp\" array must not be empty");
        }
        List<byte[]> parts = new ArrayList<>();
        for (String item : items) {
            if (!item.chars().allMatch(ch -> ch < 128)) {
                throw embedError("\"$sdpp\" records must be ASCII");
            }
            byte[] raw = item.getBytes(StandardCharsets.US_ASCII);
            for (byte x : raw) {
                if (!jsonRecordByte(x & 0xFF)) {
                    throw embedError("Malformed character in JSON \"$sdpp\" record");
                }
            }
            parts.add(raw);
            parts.add(new byte[] {'\n'});
        }
        int sliceStart = members.size() > 1 ? members.get(members.size() - 2).valEnd() : member.keyStart();
        byte[] content = Bytes.concat(Bytes.slice(data, 0, sliceStart), Bytes.slice(data, member.valEnd()));
        return new Split(content, Bytes.join(parts));
    }

    private static byte[] jsonInsert(byte[] content, byte[] payload) {
        TextFormats.JsonLayout layout;
        try {
            layout = TextFormats.parseJsonObject(content);
        } catch (TextFormats.TextFormatException e) {
            throw unsupported(e.getMessage());
        }
        if (layout.members().stream().anyMatch(m -> m.key().equals(JSON_KEY))) {
            throw unsupported("JSON already contains a \"$sdpp\" property");
        }
        if (!Bytes.endsWith(payload, new byte[] {'\n'})) {
            throw unsupported("Payload must end with LF");
        }
        List<byte[]> lines = Bytes.split(Bytes.slice(payload, 0, payload.length - 1), (byte) '\n');
        for (byte[] line : lines) {
            boolean ok = line.length > 0;
            for (byte x : line) {
                ok &= jsonRecordByte(x & 0xFF);
            }
            if (!ok) {
                throw unsupported("Invalid SDPP payload for JSON");
            }
        }
        List<byte[]> arr = new ArrayList<>();
        arr.add(b("["));
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) {
                arr.add(b(","));
            }
            arr.add(b("\""));
            arr.add(lines.get(i));
            arr.add(b("\""));
        }
        arr.add(b("]"));
        byte[] array = Bytes.join(arr);
        int at;
        byte[] block;
        if (!layout.members().isEmpty()) {
            at = layout.members().get(layout.members().size() - 1).valEnd();
            block = Bytes.concat(b(",\"$sdpp\":"), array);
        } else {
            at = layout.closeBrace();
            block = Bytes.concat(b("\"$sdpp\":"), array);
        }
        return Bytes.concat(Bytes.slice(content, 0, at), block, Bytes.slice(content, at));
    }

    // --- Dispatch ---

    private static boolean htmlSniff(byte[] data) {
        if (Bytes.contains(data, HTML_HINT)) {
            return true;
        }
        if (data.length == 0 || Bytes.contains(data, new byte[1])) {
            return false;
        }
        String text = Bytes.utf8(data);
        if (text == null) {
            return false;
        }
        int a = text.startsWith("\ufeff") ? 1 : 0;
        int z = text.length();
        while (a < z && " \t\r\n\f".indexOf(text.charAt(a)) >= 0) {
            a++;
        }
        while (z > a && " \t\r\n\f".indexOf(text.charAt(z - 1)) >= 0) {
            z--;
        }
        String low = pyLower(text.substring(a, z));
        return (low.startsWith("<!doctype html") || low.startsWith("<html")) && low.endsWith("</html>");
    }

    private static boolean jsonSniff(byte[] data) {
        byte[] stripped = Bytes.lstrip(data, " \t\r\n");
        if (!Bytes.startsWith(stripped, b("{"))) {
            return false;
        }
        if (Bytes.contains(data, JSON_HINT)) {
            return true;
        }
        if (!Bytes.endsWith(Bytes.rstrip(stripped, " \t\r\n"), b("}"))) {
            return false;
        }
        try {
            TextFormats.parseJsonObject(data);
            return true;
        } catch (TextFormats.TextFormatException e) {
            return false;
        }
    }

    static final List<Binding> BINARY = List.of(
            new Binding("png", d -> Bytes.startsWith(d, PNG_SIGNATURE), Embed::pngSplit, Embed::pngInsert, PNG_CHUNK),
            new Binding("jpeg", d -> Bytes.startsWith(d, new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF}),
                    Embed::jpegSplit, Embed::jpegInsert, JPEG_ID),
            new Binding("webp", d -> d.length >= 12 && Bytes.sliceEquals(d, 0, 4, b("RIFF"))
                    && Bytes.sliceEquals(d, 8, 12, b("WEBP")), Embed::webpSplit, Embed::webpInsert, WEBP_CHUNK),
            new Binding("gif", Embed::gifMagic, Embed::gifSplit, Embed::gifInsert, GIF_APP_ID),
            new Binding("pdf", d -> Bytes.startsWith(d, b("%PDF-")), Embed::pdfSplit, Embed::pdfInsert, PDF_BEGIN),
            new Binding("mov", Embed::movDetect, Embed::movSplit, Embed::movInsert, MOV_UUID),
            new Binding("mp4", Embed::mp4Detect, Embed::mp4Split, Embed::mp4Insert, MP4_UUID),
            new Binding("webm", Embed::webmDetect, Embed::webmSplit, Embed::webmInsert, WEBM_PREFIX),
            new Binding("mp3", Embed::mp3Detect, Embed::mp3Split, Embed::mp3Insert, MP3_OWNER),
            new Binding("docx", d -> "docx".equals(ooxmlDetectKind(d)), ooxmlSplit("docx"), ooxmlInsert("docx"), ZIP_BEGIN),
            new Binding("xlsx", d -> "xlsx".equals(ooxmlDetectKind(d)), ooxmlSplit("xlsx"), ooxmlInsert("xlsx"), ZIP_BEGIN),
            new Binding("pptx", d -> "pptx".equals(ooxmlDetectKind(d)), ooxmlSplit("pptx"), ooxmlInsert("pptx"), ZIP_BEGIN));

    static final Binding HTML = new Binding("html", Embed::htmlSniff, Embed::htmlSplit, Embed::htmlInsert, HTML_HINT);
    static final Binding JS = new Binding("js", Embed::jsBlock, Embed::jsSplit, Embed::jsInsert, JS_HINT);
    static final Binding CSS = new Binding("css", d -> Bytes.contains(d, CSS_HINT), Embed::cssSplit, Embed::cssInsert,
            CSS_HINT);
    static final Binding JSON = new Binding("json", Embed::jsonSniff, Embed::jsonSplit, Embed::jsonInsert, JSON_HINT);

    static final List<Binding> BINDINGS;

    static {
        List<Binding> all = new ArrayList<>(BINARY);
        all.addAll(List.of(HTML, JS, CSS, JSON));
        BINDINGS = List.copyOf(all);
    }

    private static final Map<String, Binding> TEXT_BY_EXT = Map.of(".html", HTML, ".htm", HTML, ".js", JS, ".mjs", JS,
            ".cjs", JS, ".css", CSS, ".json", JSON);

    /** Python {@code PurePath(filename).suffix} (both separators, as on Windows). */
    static String suffix(String filename) {
        String name = filename;
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        int i = name.lastIndexOf('.');
        if (i > 0 && i < name.length() - 1) {
            return name.substring(i);
        }
        return "";
    }

    static Binding detect(byte[] data, String filename) {
        if (data.length >= 22 && Bytes.startsWith(data, ZIP_LFH)) {
            String kind = ooxmlDetectKind(data);
            if (kind != null) {
                for (Binding x : BINARY) {
                    if (x.name().equals(kind)) {
                        return x;
                    }
                }
            }
            return null;
        }
        for (Binding x : BINARY) {
            if (x.name().equals("docx") || x.name().equals("xlsx") || x.name().equals("pptx")) {
                continue;
            }
            if (x.name().equals("mp3") && !Bytes.startsWith(data, b("ID3"))
                    && (filename == null || !suffix(filename).equalsIgnoreCase(".mp3"))) {
                continue;
            }
            if (x.detect().test(data)) {
                return x;
            }
        }
        if (Bytes.startsWith(data, HTML_BEGIN)) {
            return HTML;
        }
        if (Bytes.endsWith(data, JS_END) && Bytes.contains(data, JS_BEGIN)) {
            return JS;
        }
        if (Bytes.endsWith(data, CSS_END) && Bytes.contains(data, CSS_BEGIN)) {
            return CSS;
        }
        byte[] stripped = Bytes.lstrip(data, " \t\r\n");
        if (Bytes.contains(data, JSON_HINT) && Bytes.startsWith(stripped, b("{"))
                && Bytes.endsWith(Bytes.rstrip(stripped, " \t\r\n"), b("}"))) {
            return JSON;
        }
        if (filename != null && !filename.isEmpty()) {
            Binding byExt = TEXT_BY_EXT.get(pyLower(suffix(filename)));
            if (byExt != null) {
                return byExt;
            }
        }
        if (Bytes.contains(data, HTML_HINT)) {
            return HTML;
        }
        if (jsBlock(data)) {
            return JS;
        }
        if (Bytes.contains(data, CSS_HINT)) {
            return CSS;
        }
        if (Bytes.contains(data, JSON_HINT) && Bytes.startsWith(stripped, b("{"))) {
            return JSON;
        }
        if (filename == null || filename.isEmpty()) {
            if (htmlSniff(data)) {
                return HTML;
            }
            if (jsonSniff(data)) {
                return JSON;
            }
        }
        return null;
    }

    static Found extract(byte[] data, String filename) {
        Binding binding = detect(data, filename);
        if (binding == null) {
            return null;
        }
        Split split;
        try {
            split = binding.split().split(data);
        } catch (SdppContainerException e) {
            if (Bytes.contains(data, binding.hint())) {
                throw embedError("Malformed " + binding.name().toUpperCase(Locale.ROOT)
                        + " structure around an SDPP block: " + e.getMessage());
            }
            return new Found(binding.name(), data, null);
        }
        if (split.payload() == null) {
            return new Found(binding.name(), data, null);
        }
        if (split.payload().length == 0) {
            throw embedError("Empty embedded SDPP payload");
        }
        if (data.length - split.content().length > Core.MAX_DATA) {
            throw embedError("SDPP data exceeds " + Core.MAX_DATA + " octets");
        }
        byte[] canonical;
        try {
            canonical = binding.insert().insert(split.content(), split.payload());
        } catch (SdppContainerException e) {
            if (binding == HTML) {
                throw embedError("Malformed signed HTML document: " + e.getMessage());
            }
            throw new SdppProfileException("Signed " + binding.name().toUpperCase(Locale.ROOT)
                    + " content is outside the supported profile: " + e.getMessage());
        }
        if (!Arrays.equals(canonical, data)) {
            throw embedError("SDPP block is not in its canonical position");
        }
        return new Found(binding.name(), split.content(), split.payload());
    }

    static byte[] signEmbedded(byte[] data, SigningKey key, String domain, String selector, long timestamp,
                               String source, String filename, boolean deterministic, String historyPointer, List<String> witnessPointers) {
        Found found = extract(data, filename);
        if (found == null) {
            throw unsupported("Embedding supports " + SUPPORTED_TEXT + " files");
        }
        byte[] line = Core.signLine(Core.sha512(found.content()), key, domain, selector, timestamp, source,
                found.binding(), deterministic, historyPointer, witnessPointers);
        byte[] payload = Bytes.concat(found.payload() == null ? new byte[0] : found.payload(), line, new byte[] {'\n'});
        return rewrite(data, filename, found, payload);
    }

    /** The file with its SDPP block replaced by {@code payload} (record lines), checked to round-trip exactly. */
    static byte[] rewrite(byte[] data, String filename, Found found, byte[] payload) {
        Core.splitSidecar(payload);
        Binding binding = detect(data, filename);
        if (binding == null || !binding.name().equals(found.binding())) {
            throw unsupported("Cannot rewrite the SDPP block of this file");
        }
        byte[] signed = binding.insert().insert(found.content(), payload);
        if (signed.length - found.content().length > Core.MAX_DATA) {
            throw unsupported("The SDPP data would exceed " + Core.MAX_DATA + " octets");
        }
        Found check = extract(signed, filename);
        if (check == null || !Arrays.equals(check.content(), found.content()) || !Arrays.equals(check.payload(), payload)) {
            throw embedError("Embedded signature did not round-trip");
        }
        return signed;
    }
}
