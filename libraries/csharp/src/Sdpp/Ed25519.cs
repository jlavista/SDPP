using System.Numerics;
using System.Security.Cryptography;

namespace Sdpp;

/// <summary>
/// Verify-only Ed25519 (RFC 8032) for DNSSEC algorithm 15 (RFC 8080), used solely by the NSEC3 opt-out check in
/// <see cref="Doh"/> to validate a third-party parent zone's RRSIG. It is not an SDPP signature algorithm: SDPP records
/// are ML-DSA only, and a record naming <c>a=ed25519</c> is an unknown algorithm.
/// </summary>
internal static class Ed25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * Inv(121666));
    private static readonly BigInteger D2 = Mod(2 * D);
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly Point Identity = new(0, 1, 1, 0);
    private static readonly Point Base = Decode(Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666"))!;

    private sealed record Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    private static BigInteger Mod(BigInteger a)
    {
        var r = a % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

    private static Point Add(Point a, Point b)
    {
        var A = Mod((a.Y - a.X) * (b.Y - b.X));
        var Bv = Mod((a.Y + a.X) * (b.Y + b.X));
        var C = Mod(a.T * D2 % P * b.T);
        var Dv = Mod(2 * a.Z * b.Z);
        var E = Bv - A;
        var F = Dv - C;
        var G = Dv + C;
        var H = Bv + A;
        return new Point(Mod(E * F), Mod(G * H), Mod(F * G), Mod(E * H));
    }

    private static Point Mul(BigInteger k, Point p)
    {
        var q = Identity;
        for (var i = (int)k.GetBitLength() - 1; i >= 0; i--)
        {
            q = Add(q, q);
            if (!(k >> i).IsEven) q = Add(q, p);
        }
        return q;
    }

    private static bool Equal(Point a, Point b) =>
        Mod(a.X * b.Z - b.X * a.Z).IsZero && Mod(a.Y * b.Z - b.Y * a.Z).IsZero;

    private static BigInteger FromLe(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: false);

    /// <summary>RFC 8032 section 5.1.3 decoding: rejects y ≥ p, non-squares and the negative-zero x encoding.</summary>
    private static Point? Decode(ReadOnlySpan<byte> s)
    {
        if (s.Length != 32) return null;
        var buf = s.ToArray();
        var sign = buf[31] >> 7;
        buf[31] &= 0x7f;
        var y = FromLe(buf);
        if (y >= P) return null;
        var y2 = Mod(y * y);
        var u = Mod(y2 - 1);
        var v = Mod(D * y2 + 1);
        var v3 = Mod(v * v * v);
        var x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v3 * v3 * v), (P - 5) / 8, P));
        var vx2 = Mod(v * x * x);
        if (vx2 != u)
        {
            if (vx2 == Mod(-u)) x = Mod(x * SqrtM1);
            else return null;
        }
        if (x.IsZero && sign == 1) return null;
        if ((int)(x % 2) != sign) x = P - x;
        return new Point(x, y, 1, Mod(x * y));
    }

    /// <summary>
    /// RFC 8032 section 5.1.7 verification of a 64-octet signature by a 32-octet public key, with S &lt; L and the
    /// cofactorless equation [S]B = R + [k]A, as Go's crypto/ed25519 and OpenSSL check it.
    /// </summary>
    public static bool Verify(byte[] key, byte[] sig, byte[] msg)
    {
        if (sig.Length != 64) return false;
        var a = Decode(key);
        var r = Decode(sig.AsSpan(0, 32));
        if (a is null || r is null) return false;
        var s = FromLe(sig.AsSpan(32));
        if (s >= L) return false;
        var k = FromLe(SHA512.HashData(B.Cat(sig[..32], key, msg))) % L;
        return Equal(Mul(s, Base), Add(r, Mul(k, a)));
    }
}
