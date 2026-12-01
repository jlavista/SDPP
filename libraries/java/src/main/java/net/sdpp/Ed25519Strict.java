package net.sdpp;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** Strict Ed25519 checks: canonical encodings, [8]P != identity for A and R, S &lt; L, cofactorless equation. */
final class Ed25519Strict {
    static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    static final BigInteger L = BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
    private static final BigInteger D2 = D.shiftLeft(1).mod(P);
    private static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final Point IDENTITY = new Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO);
    private static final Point BASE;

    static {
        BigInteger y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
        byte[] enc = le(y);
        BASE = decode(enc);
    }

    private record Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t) {
    }

    private Ed25519Strict() {
    }

    private static byte[] le(BigInteger v) {
        byte[] be = v.toByteArray();
        byte[] out = new byte[32];
        for (int i = 0; i < 32 && i < be.length; i++) {
            out[i] = be[be.length - 1 - i];
        }
        return out;
    }

    private static BigInteger fromLe(byte[] b, int off, int len) {
        byte[] be = new byte[len];
        for (int i = 0; i < len; i++) {
            be[i] = b[off + len - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static Point decode(byte[] s) {
        if (s.length != 32) {
            return null;
        }
        byte[] c = s.clone();
        int sign = (c[31] >> 7) & 1;
        c[31] &= 0x7f;
        BigInteger y = fromLe(c, 0, 32);
        if (y.compareTo(P) >= 0) {
            return null;
        }
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
        BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
        BigInteger v3 = v.modPow(BigInteger.valueOf(3), P);
        BigInteger v7 = v3.multiply(v3).multiply(v).mod(P);
        BigInteger x = u.multiply(v3).multiply(u.multiply(v7).mod(P)
                .modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P)).mod(P);
        BigInteger vx2 = v.multiply(x).multiply(x).mod(P);
        if (!vx2.equals(u)) {
            if (vx2.equals(u.negate().mod(P))) {
                x = x.multiply(SQRT_M1).mod(P);
            } else {
                return null;
            }
        }
        if (x.signum() == 0 && sign == 1) {
            return null;
        }
        if (x.testBit(0) != (sign == 1)) {
            x = P.subtract(x);
        }
        return new Point(x, y, BigInteger.ONE, x.multiply(y).mod(P));
    }

    private static byte[] encode(Point p) {
        BigInteger zi = p.z.modInverse(P);
        BigInteger x = p.x.multiply(zi).mod(P);
        BigInteger y = p.y.multiply(zi).mod(P);
        byte[] out = le(y);
        if (x.testBit(0)) {
            out[31] |= (byte) 0x80;
        }
        return out;
    }

    private static Point add(Point p, Point q) {
        BigInteger a = p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(P);
        BigInteger b = p.y.add(p.x).multiply(q.y.add(q.x)).mod(P);
        BigInteger c = p.t.multiply(D2).multiply(q.t).mod(P);
        BigInteger d = p.z.shiftLeft(1).multiply(q.z).mod(P);
        BigInteger e = b.subtract(a), f = d.subtract(c), g = d.add(c), h = b.add(a);
        return new Point(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P));
    }

    private static Point mul(BigInteger k, Point p) {
        Point r = IDENTITY;
        for (int i = k.bitLength() - 1; i >= 0; i--) {
            r = add(r, r);
            if (k.testBit(i)) {
                r = add(r, p);
            }
        }
        return r;
    }

    private static Point neg(Point p) {
        return new Point(P.subtract(p.x).mod(P), p.y, p.z, P.subtract(p.t).mod(P));
    }

    private static final byte[] IDENTITY_BYTES = encode(IDENTITY);

    static boolean canonicalPoint(byte[] point) {
        if (point == null || point.length != 32) {
            return false;
        }
        Point p = decode(point);
        return p != null && Arrays.equals(encode(p), point);
    }

    static boolean validKey(byte[] key) {
        if (!canonicalPoint(key)) {
            return false;
        }
        Point p = decode(key);
        for (int i = 0; i < 3; i++) {
            p = add(p, p);
        }
        return !Arrays.equals(encode(p), IDENTITY_BYTES);
    }

    static boolean verify(byte[] key, byte[] signature, byte[] msg) {
        if (key == null || signature == null || msg == null || !validKey(key) || signature.length != 64) {
            return false;
        }
        byte[] r = Arrays.copyOfRange(signature, 0, 32);
        if (!validKey(r)) {
            return false;
        }
        BigInteger s = fromLe(signature, 32, 32);
        if (s.compareTo(L) >= 0) {
            return false;
        }
        MessageDigest sha;
        try {
            sha = MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        sha.update(r);
        sha.update(key);
        sha.update(msg);
        byte[] h = sha.digest();
        BigInteger k = fromLe(h, 0, 64).mod(L);
        Point a = decode(key);
        Point check = add(mul(s, BASE), mul(k, neg(a)));
        return Arrays.equals(encode(check), r);
    }
}
