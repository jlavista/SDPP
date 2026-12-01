package net.sdpp;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Python-like byte string helpers (slices clamp, find/rfind with ranges, split keeps empty pieces). */
final class Bytes {
    private Bytes() {
    }

    /** Appending byte buffer. */
    static final class Builder {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Builder add(byte[] b) {
            out.writeBytes(b);
            return this;
        }

        Builder add(char c) {
            out.write(c);
            return this;
        }

        byte[] toByteArray() {
            return out.toByteArray();
        }
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    static String latin1(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    static byte[] slice(byte[] d, long a, long b) {
        int n = d.length;
        long s = Math.max(0, Math.min(a, n));
        long e = Math.max(s, Math.min(b, n));
        return Arrays.copyOfRange(d, (int) s, (int) e);
    }

    static byte[] slice(byte[] d, long a) {
        return slice(d, a, d.length);
    }

    static boolean regionEquals(byte[] d, long at, byte[] pat) {
        if (at < 0 || at + pat.length > d.length) {
            return false;
        }
        for (int i = 0; i < pat.length; i++) {
            if (d[(int) at + i] != pat[i]) {
                return false;
            }
        }
        return true;
    }

    /** Python {@code d[a:b] == pat}. */
    static boolean sliceEquals(byte[] d, long a, long b, byte[] pat) {
        return Arrays.equals(slice(d, a, b), pat);
    }

    static boolean startsWith(byte[] d, byte[] p) {
        return regionEquals(d, 0, p);
    }

    static boolean endsWith(byte[] d, byte[] p) {
        return regionEquals(d, (long) d.length - p.length, p);
    }

    static int find(byte[] d, byte[] p) {
        return find(d, p, 0, d.length);
    }

    static int find(byte[] d, byte[] p, int from, int to) {
        to = Math.min(to, d.length);
        from = Math.max(from, 0);
        for (int i = from; i + p.length <= to; i++) {
            if (regionEquals(d, i, p)) {
                return i;
            }
        }
        return -1;
    }

    static int rfind(byte[] d, byte[] p) {
        return rfind(d, p, 0, d.length);
    }

    static int rfind(byte[] d, byte[] p, int from, int to) {
        to = Math.min(to, d.length);
        from = Math.max(from, 0);
        for (int i = to - p.length; i >= from; i--) {
            if (regionEquals(d, i, p)) {
                return i;
            }
        }
        return -1;
    }

    static boolean contains(byte[] d, byte[] p) {
        return find(d, p) >= 0;
    }

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, at, p.length);
            at += p.length;
        }
        return out;
    }

    static List<byte[]> split(byte[] d, byte sep) {
        List<byte[]> out = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < d.length; i++) {
            if (d[i] == sep) {
                out.add(Arrays.copyOfRange(d, start, i));
                start = i + 1;
            }
        }
        out.add(Arrays.copyOfRange(d, start, d.length));
        return out;
    }

    static byte[] join(List<byte[]> parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    static int u8(byte[] d, int i) {
        return d[i] & 0xFF;
    }

    static int u16le(byte[] d, int i) {
        return u8(d, i) | u8(d, i + 1) << 8;
    }

    static long u32le(byte[] d, int i) {
        return (long) u16le(d, i) | (long) u16le(d, i + 2) << 16;
    }

    static long u32be(byte[] d, int i) {
        return (long) u8(d, i) << 24 | (long) u8(d, i + 1) << 16 | (long) u8(d, i + 2) << 8 | u8(d, i + 3);
    }

    static byte[] be(long v, int width) {
        byte[] out = new byte[width];
        for (int i = width - 1; i >= 0; i--) {
            out[i] = (byte) v;
            v >>>= 8;
        }
        return out;
    }

    static byte[] le(long v, int width) {
        byte[] out = new byte[width];
        for (int i = 0; i < width; i++) {
            out[i] = (byte) v;
            v >>>= 8;
        }
        return out;
    }

    static byte[] hex(String h) {
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    /** Python {@code bytes.lstrip(chars)}. */
    static byte[] lstrip(byte[] d, String chars) {
        int i = 0;
        while (i < d.length && chars.indexOf((char) (d[i] & 0xFF)) >= 0) {
            i++;
        }
        return Arrays.copyOfRange(d, i, d.length);
    }

    static byte[] rstrip(byte[] d, String chars) {
        int i = d.length;
        while (i > 0 && chars.indexOf((char) (d[i - 1] & 0xFF)) >= 0) {
            i--;
        }
        return Arrays.copyOfRange(d, 0, i);
    }

    /** Strict UTF-8 decoding (Python {@code bytes.decode("utf-8")}), or null if invalid. */
    static String utf8(byte[] d) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(d)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }
}
