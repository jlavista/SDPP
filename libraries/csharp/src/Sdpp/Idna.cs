namespace Sdpp;

// Only lowercase ASCII wire labels enter here. Use identical IDNA2008 properties
// in ICU, NLS and invariant globalization modes, without UTS 46 mappings.
internal static partial class Idna
{
    private static SdppFormatException Invalid() => new("Invalid IDNA domain");

    // RFC 3492 section 6.2. The LDH check and 63-octet bound are enforced by Core.Owner.
    private static List<int> Decode(ReadOnlySpan<char> encoded)
    {
        int split = encoded.LastIndexOf('-');
        if (split == 0 || split == encoded.Length - 1) throw Invalid();
        var points = new List<int>(encoded.Length);
        for (int j = 0; j < split; j++) points.Add(encoded[j]);
        int pos = split + 1, n = 128, bias = 72, i = 0;
        while (pos < encoded.Length)
        {
            int old = i, weight = 1;
            for (int k = 36; ; k += 36)
            {
                if (pos == encoded.Length) throw Invalid();
                char c = encoded[pos++];
                int digit = c switch { >= 'a' and <= 'z' => c - 'a', >= '0' and <= '9' => c - '0' + 26, _ => throw Invalid() };
                if (digit > (int.MaxValue - i) / weight) throw Invalid();
                i += digit * weight;
                int threshold = Math.Clamp(k - bias, 1, 26);
                if (digit < threshold) break;
                if (weight > int.MaxValue / (36 - threshold)) throw Invalid();
                weight *= 36 - threshold;
            }
            int count = points.Count + 1;
            int delta = (i - old) / (old == 0 ? 700 : 2);
            delta += delta / count;
            bias = 0;
            while (delta > 455) { delta /= 35; bias += 36; }
            bias += 36 * delta / (delta + 38);
            if (i / count > 0x10ffff - n) throw Invalid();
            n += i / count;
            i %= count;
            points.Insert(i++, n);
        }
        return points;
    }

    private readonly record struct Props(int Bits)
    {
        public int Bidi => Bits & 7;
        public int Joining => Bits >> 3 & 7;
        public int Script => Bits >> 6 & 3;
        public int Combining => Bits >> 8 & 255;
        public bool Mark => (Bits & 0x10000) != 0;
    }

    private static Props Lookup(int cp)
    {
        int index = Ranges.BinarySearch(((long)cp << 17) | 0x1ffff);
        var p = new Props((int)(Ranges[~index - 1] & 0x1ffff));
        return p.Bits == 0 ? throw Invalid() : p;
    }

    internal static (bool Rtl, bool ValidBidiLabel) Validate(ReadOnlySpan<char> encoded)
    {
        var s = Decode(encoded);
        var p = s.ConvertAll(Lookup);
        if (p[0].Mark || s[0] == '-' || s[^1] == '-' || (s.Count >= 4 && s[2] == '-' && s[3] == '-')) throw Invalid();
        bool rtl = p.Exists(x => x.Bidi is 2 or 4);
        if (rtl && (p[0].Bidi != 2 || p.Exists(x => x.Bidi == 1) ||
            p.FindLast(x => x.Bidi != 5).Bidi is not (2 or 3 or 4) ||
            (p.Exists(x => x.Bidi == 3) && p.Exists(x => x.Bidi == 4)))) throw Invalid();
        if (s.Exists(c => c is >= 0x660 and <= 0x669) && s.Exists(c => c is >= 0x6f0 and <= 0x6f9)) throw Invalid();

        int starter = -1, previous = 0;
        for (int i = 0; i < s.Count; i++)
        {
            int cp = s[i], cc = p[i].Combining;
            if (cc != 0 && cc < previous) throw Invalid();
            if (starter >= 0 && (previous == 0 || previous < cc) &&
                NonNfcPairs.BinarySearch(((long)starter << 21) | (uint)cp) >= 0) throw Invalid();
            if (cc == 0) starter = cp;
            previous = cc;

            // RFC 5892 Appendix A: contextual punctuation and join controls.
            bool valid = cp switch
            {
                0xb7 => i > 0 && i + 1 < s.Count && s[i - 1] == 'l' && s[i + 1] == 'l',
                0x375 => i + 1 < s.Count && p[i + 1].Script == 1,
                0x5f3 or 0x5f4 => i > 0 && p[i - 1].Script == 2,
                0x30fb => p.Exists(x => x.Script == 3),
                0x200c or 0x200d when i > 0 && p[i - 1].Combining == 9 => true,
                0x200c => JoiningContext(p, i),
                0x200d => false,
                _ => true
            };
            if (!valid) throw Invalid();
        }
        return (rtl, rtl || (p[0].Bidi == 1 && p.FindLast(x => x.Bidi != 5).Bidi is 1 or 3));
    }

    private static bool JoiningContext(List<Props> p, int i)
    {
        int left = i - 1, right = i + 1;
        while (left >= 0 && p[left].Joining == 4) left--;
        while (right < p.Count && p[right].Joining == 4) right++;
        return left >= 0 && right < p.Count && (p[left].Joining & 1) != 0 && (p[right].Joining & 2) != 0;
    }
}
