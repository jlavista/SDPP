using System.Numerics;
using System.Security.Cryptography;

namespace Sdpp;

/// <summary>Minimal Ed25519 (RFC 8032) with the strict SDPP verification profile of core.strict_verify.</summary>
internal static class Ed25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    internal static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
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

    private static byte[] Encode(Point p)
    {
        var zi = Inv(p.Z);
        var x = Mod(p.X * zi);
        var y = Mod(p.Y * zi);
        var o = Le32(y);
        if (!x.IsEven) o[31] |= 0x80;
        return o;
    }

    private static byte[] Le32(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: false);
        var o = new byte[32];
        Array.Copy(raw, o, Math.Min(32, raw.Length));
        return o;
    }

    private static BigInteger FromLe(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: false);

    /// <summary>Strict decoding: rejects y ≥ p, non-squares and the negative-zero x encoding.</summary>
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

    /// <summary>The canonical-encoding check of core.canonical_point.</summary>
    public static bool CanonicalPoint(ReadOnlySpan<byte> s) => Decode(s) is not null;

    /// <summary>core.valid_key: canonical and [8]P is not the identity.</summary>
    public static bool ValidKey(ReadOnlySpan<byte> s)
    {
        var p = Decode(s);
        if (p is null) return false;
        for (var i = 0; i < 3; i++) p = Add(p, p);
        return !Equal(p, Identity);
    }

    public static bool StrictVerify(byte[] key, byte[] sig, byte[] msg)
    {
        if (key.Length != 32 || sig.Length != 64 || !ValidKey(key) || !ValidKey(sig.AsSpan(0, 32))) return false;
        var s = FromLe(sig.AsSpan(32));
        if (s >= L) return false;
        var a = Decode(key)!;
        var r = Decode(sig.AsSpan(0, 32))!;
        var k = FromLe(SHA512.HashData(B.Cat(sig[..32], key, msg))) % L;
        // Cofactorless equation, as OpenSSL checks it.
        return Equal(Mul(s, Base), Add(r, Mul(k, a)));
    }

    private static (BigInteger a, byte[] prefix) Expand(byte[] seed)
    {
        var h = SHA512.HashData(seed);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
        return (FromLe(h.AsSpan(0, 32)), h[32..]);
    }

    public static byte[] PublicKey(byte[] seed) => Encode(Mul(Expand(seed).a, Base));

    public static byte[] Sign(byte[] seed, byte[] msg)
    {
        var (a, prefix) = Expand(seed);
        var pub = Encode(Mul(a, Base));
        var r = FromLe(SHA512.HashData(B.Cat(prefix, msg))) % L;
        var R = Encode(Mul(r, Base));
        var k = FromLe(SHA512.HashData(B.Cat(R, pub, msg))) % L;
        var S = (r + k * a) % L;
        return B.Cat(R, Le32(S));
    }

    /// <summary>Plain RFC 8032 verification (used for DNSSEC algorithm 15).</summary>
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
