using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Sdpp;

internal sealed class DnsFormatException : Exception
{
    public DnsFormatException(string message) : base(message) { }
}

/// <summary>An absolute DNS name; comparison is ASCII case-insensitive like dnspython.</summary>
internal sealed class DnsWireName : IEquatable<DnsWireName>
{
    public static readonly DnsWireName Root = new(Array.Empty<byte[]>());
    public byte[][] Labels { get; }

    public DnsWireName(byte[][] labels) => Labels = labels;

    public static DnsWireName FromText(string text)
    {
        var t = text.EndsWith('.') ? text[..^1] : text;
        if (t.Length == 0) return Root;
        return new DnsWireName(t.Split('.').Select(l => Encoding.ASCII.GetBytes(l)).ToArray());
    }

    public DnsWireName Parent() => Labels.Length == 0 ? throw new DnsFormatException("The root has no parent") : new DnsWireName(Labels[1..]);

    public bool IsSubdomainOf(DnsWireName other) =>
        Labels.Length >= other.Labels.Length &&
        new DnsWireName(Labels[(Labels.Length - other.Labels.Length)..]).Equals(other);

    public byte[] CanonicalWire()
    {
        var ms = new MemoryStream();
        foreach (var l in Labels)
        {
            ms.WriteByte((byte)l.Length);
            foreach (var c in l) ms.WriteByte(c is >= (byte)'A' and <= (byte)'Z' ? (byte)(c + 32) : c);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    public bool Equals(DnsWireName? other)
    {
        if (other is null || other.Labels.Length != Labels.Length) return false;
        for (var i = 0; i < Labels.Length; i++)
        {
            var a = Labels[i];
            var b = other.Labels[i];
            if (a.Length != b.Length) return false;
            for (var j = 0; j < a.Length; j++)
                if (Lower(a[j]) != Lower(b[j])) return false;
        }
        return true;
    }

    private static byte Lower(byte c) => c is >= (byte)'A' and <= (byte)'Z' ? (byte)(c + 32) : c;
    public override bool Equals(object? obj) => Equals(obj as DnsWireName);
    public override int GetHashCode() => Convert.ToHexString(CanonicalWire()).GetHashCode();
    public override string ToString() => Labels.Length == 0 ? "." : string.Join(".", Labels.Select(l => B.Latin1.GetString(l))) + ".";
}

internal sealed class DnsRecord
{
    public required DnsWireName Name { get; init; }
    public required int Type { get; init; }
    public required int Class { get; init; }
    public required uint Ttl { get; init; }
    public required byte[] Rdata { get; init; }
    public DnsWireName? Target { get; init; }
    public DnsWireName? Signer { get; init; }
    public int Covers { get; init; }
}

internal sealed class DnsMessage
{
    public const int A = 1, CNAME = 5, SOA = 6, TXT = 16, OPT = 41, DS = 43, RRSIG = 46, DNSKEY = 48, NSEC3 = 50;
    public const int QR = 0x8000, TC = 0x0200, RD = 0x0100, RA = 0x0080, AD = 0x0020, CD = 0x0010;

    public int Id { get; init; }
    public int Flags { get; init; }
    public List<(DnsWireName Name, int Type, int Class)> Question { get; } = new();
    public List<DnsRecord> Answer { get; } = new();
    public List<DnsRecord> Authority { get; } = new();
    public int Rcode { get; set; }
    public List<(int Code, byte[] Data)> Options { get; } = new();

    public static byte[] Query(DnsWireName name, int type)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0, 0, (RD | AD) >> 8, (RD | AD) & 0xff, 0, 1, 0, 0, 0, 0, 0, 1 });
        foreach (var l in name.Labels)
        {
            ms.WriteByte((byte)l.Length);
            ms.Write(l);
        }
        ms.WriteByte(0);
        ms.Write(B.ToBe16(type));
        ms.Write(B.ToBe16(1));
        // OPT: root owner, payload 1232, DO bit.
        ms.Write(new byte[] { 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 8, 0, 8, 0, 4, 0, 1, 0, 0 });
        return ms.ToArray();
    }

    private static DnsWireName ReadName(byte[] m, ref int pos)
    {
        var labels = new List<byte[]>();
        var p = pos;
        var jumped = false;
        var hops = 0;
        var total = 1;
        while (true)
        {
            if (p >= m.Length) throw new DnsFormatException("Truncated DNS name");
            int len = m[p];
            if ((len & 0xc0) == 0xc0)
            {
                if (p + 1 >= m.Length) throw new DnsFormatException("Truncated DNS pointer");
                var target = (len & 0x3f) << 8 | m[p + 1];
                if (!jumped) pos = p + 2;
                jumped = true;
                if (target >= p || ++hops > 128) throw new DnsFormatException("Bad DNS compression pointer");
                p = target;
                continue;
            }
            if ((len & 0xc0) != 0) throw new DnsFormatException("Bad DNS label type");
            p++;
            if (len == 0) break;
            if (p + len > m.Length) throw new DnsFormatException("Truncated DNS label");
            total += len + 1;
            if (total > 255) throw new DnsFormatException("DNS name too long");
            labels.Add(m[p..(p + len)]);
            p += len;
        }
        if (!jumped) pos = p;
        return new DnsWireName(labels.ToArray());
    }

    public static DnsMessage Parse(byte[] m)
    {
        if (m.Length < 12) throw new DnsFormatException("DNS message too short");
        var msg = new DnsMessage { Id = B.Be16(m, 0), Flags = B.Be16(m, 2) };
        var counts = new[] { B.Be16(m, 4), B.Be16(m, 6), B.Be16(m, 8), B.Be16(m, 10) };
        var pos = 12;
        for (var i = 0; i < counts[0]; i++)
        {
            var n = ReadName(m, ref pos);
            if (pos + 4 > m.Length) throw new DnsFormatException("Truncated question");
            msg.Question.Add((n, B.Be16(m, pos), B.Be16(m, pos + 2)));
            pos += 4;
        }
        var rcodeHigh = 0;
        var optSeen = false;
        for (var section = 1; section <= 3; section++)
        {
            for (var i = 0; i < counts[section]; i++)
            {
                var n = ReadName(m, ref pos);
                if (pos + 10 > m.Length) throw new DnsFormatException("Truncated resource record");
                int type = B.Be16(m, pos), cls = B.Be16(m, pos + 2);
                var ttl = B.Be32(m, pos + 4);
                var rdlen = B.Be16(m, pos + 8);
                pos += 10;
                if (pos + rdlen > m.Length) throw new DnsFormatException("Truncated rdata");
                var start = pos;
                var rdata = m[start..(start + rdlen)];
                pos += rdlen;
                DnsWireName? target = null, signer = null;
                var covers = 0;
                if (type is CNAME)
                {
                    var p = start;
                    target = ReadName(m, ref p);
                    if (p != pos) throw new DnsFormatException("Bad CNAME rdata");
                }
                else if (type is SOA)
                {
                    var p = start;
                    ReadName(m, ref p);
                    ReadName(m, ref p);
                    if (p + 20 != pos) throw new DnsFormatException("Bad SOA rdata");
                }
                else if (type is RRSIG)
                {
                    if (rdlen < 19) throw new DnsFormatException("Bad RRSIG rdata");
                    covers = B.Be16(m, start);
                    var p = start + 18;
                    signer = ReadName(m, ref p);
                    if (p > pos) throw new DnsFormatException("Bad RRSIG rdata");
                }
                else if (type is TXT)
                {
                    var p = 0;
                    while (p < rdata.Length) p += 1 + rdata[p];
                    if (p != rdata.Length) throw new DnsFormatException("Bad TXT rdata");
                }
                if (type == OPT)
                {
                    if (section != 3 || optSeen || n.Labels.Length != 0) throw new DnsFormatException("Bad OPT record");
                    optSeen = true;
                    rcodeHigh = (int)(ttl >> 24);
                    var p = 0;
                    while (p < rdata.Length)
                    {
                        if (p + 4 > rdata.Length) throw new DnsFormatException("Bad EDNS option");
                        int code = B.Be16(rdata, p), olen = B.Be16(rdata, p + 2);
                        if (p + 4 + olen > rdata.Length) throw new DnsFormatException("Bad EDNS option");
                        msg.Options.Add((code, rdata[(p + 4)..(p + 4 + olen)]));
                        p += 4 + olen;
                    }
                    continue;
                }
                var rr = new DnsRecord { Name = n, Type = type, Class = cls, Ttl = ttl, Rdata = rdata, Target = target, Signer = signer, Covers = covers };
                if (section == 1) msg.Answer.Add(rr);
                else if (section == 2) msg.Authority.Add(rr);
            }
        }
        if (pos != m.Length) throw new DnsFormatException("Trailing data in DNS message");
        msg.Rcode = (msg.Flags & 0xf) | rcodeHigh << 4;
        return msg;
    }

    /// <summary>dnspython-style RRsets: grouped by (name, type, class, covers) in order of first appearance, duplicate rdata dropped.</summary>
    public static List<List<DnsRecord>> Rrsets(IEnumerable<DnsRecord> records)
    {
        var sets = new List<List<DnsRecord>>();
        foreach (var r in records)
        {
            var set = sets.FirstOrDefault(s => s[0].Name.Equals(r.Name) && s[0].Type == r.Type && s[0].Class == r.Class && s[0].Covers == r.Covers);
            if (set is null) sets.Add(new List<DnsRecord> { r });
            else if (!set.Any(x => CanonicalRdata(x).AsSpan().SequenceEqual(CanonicalRdata(r)))) set.Add(r);
        }
        return sets;
    }

    public static byte[] CanonicalRdata(DnsRecord r) => r.Type switch
    {
        CNAME => r.Target!.CanonicalWire(),
        _ => r.Rdata,
    };

    public static string RcodeText(int rcode) => rcode switch
    {
        0 => "NOERROR", 1 => "FORMERR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 4 => "NOTIMP", 5 => "REFUSED",
        6 => "YXDOMAIN", 7 => "YXRRSET", 8 => "NXRRSET", 9 => "NOTAUTH", 10 => "NOTZONE", 16 => "BADVERS",
        23 => "BADCOOKIE", _ => rcode.ToString(),
    };
}

/// <summary>Port of sdpp/doh.py: DNS-over-HTTPS TXT lookup with DNSSEC state, and the publisher HTTPS key fetch.</summary>
internal static class Doh
{
    public static readonly IReadOnlyDictionary<string, string> Resolvers = new Dictionary<string, string>
    {
        ["cloudflare"] = "https://cloudflare-dns.com/dns-query",
        ["google"] = "https://dns.google/dns-query",
        ["quad9"] = "https://dns.quad9.net/dns-query",
        ["dnssb"] = "https://doh.dns.sb/dns-query",
    };
    public static readonly string[] ResolverNames = { "cloudflare", "google", "quad9", "dnssb" };

    private const int EdeOption = 15;
    private const int EdeSynthesized = 29;

    internal static DnsMessage ReadResponse(byte[] query, DnsWireName qname, int qtype, byte[] wire)
    {
        var response = DnsMessage.Parse(wire);
        var isResponse = (response.Flags & DnsMessage.QR) != 0 && response.Id == B.Be16(query, 0) &&
                         ((response.Flags >> 11) & 0xf) == 0;
        var sameQuestion = response.Question.Count == 1 && response.Question[0].Name.Equals(qname) &&
                           response.Question[0].Type == qtype && response.Question[0].Class == 1;
        if (!isResponse || !sameQuestion || (response.Flags & DnsMessage.RA) == 0 ||
            (response.Flags & (DnsMessage.TC | DnsMessage.CD)) != 0 || response.Rcode != 0)
            throw new SdppDiscoveryException($"Unusable DNS response ({DnsMessage.RcodeText(response.Rcode)})");
        if (response.Options.Any(o => o.Code == EdeOption && (o.Data.Length < 2 || B.Be16(o.Data, 0) != EdeSynthesized)))
            throw new SdppDiscoveryException("Resolver reported an extended DNS error");
        return response;
    }

    internal static Answer ReadTxt(DnsWireName name, DnsMessage response)
    {
        var seen = new HashSet<DnsWireName>();
        var ad = (response.Flags & DnsMessage.AD) != 0;
        var sets = DnsMessage.Rrsets(response.Answer);
        for (var i = 0; i < 9; i++)
        {
            if (!seen.Add(name)) throw new SdppDiscoveryException("DNS alias loop");
            var current = name;
            var items = sets.Where(s => s[0].Name.Equals(current) && s[0].Class == 1).ToList();
            var aliases = items.Where(s => s[0].Type == DnsMessage.CNAME).SelectMany(s => s).Select(r => r.Target!).ToList();
            var txt = items.Where(s => s[0].Type == DnsMessage.TXT).SelectMany(s => s).Select(r => TxtValue(r.Rdata)).ToList();
            if (aliases.Count == 0) return new Answer(txt, ad ? "secure" : "indeterminate");
            if (!ad) throw new SdppDiscoveryException("Cannot establish DNSSEC status of the alias chain");
            if (aliases.Count != 1 || txt.Count != 0) throw new SdppDiscoveryException("Ambiguous DNS alias");
            name = aliases[0];
        }
        throw new SdppDiscoveryException("DNS alias limit reached");
    }

    private static string TxtValue(byte[] rdata)
    {
        var sb = new StringBuilder();
        var p = 0;
        while (p < rdata.Length)
        {
            int len = rdata[p];
            sb.Append(B.Latin1.GetString(rdata, p + 1, len));
            p += 1 + len;
        }
        return sb.ToString();
    }

    private static DnsWireName? Soa(IEnumerable<DnsRecord> section)
    {
        var rows = DnsMessage.Rrsets(section).Where(s => s[0].Type == DnsMessage.SOA && s[0].Class == 1).ToList();
        return rows.Count == 1 ? rows[0][0].Name : null;
    }

    private static string Base32Hex(byte[] data)
    {
        const string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
        var sb = new StringBuilder();
        int value = 0, bits = 0;
        foreach (var b in data)
        {
            value = (value << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                sb.Append(alphabet[(value >> bits) & 31]);
            }
        }
        if (bits > 0) sb.Append(alphabet[(value << (5 - bits)) & 31]);
        return sb.ToString();
    }

    internal static bool AuthenticatedOptOut(DnsMessage response, DnsWireName zone, DnsWireName parent, DnsMessage keyResponse, long? now = null)
    {
        if ((keyResponse.Flags & DnsMessage.AD) == 0 || zone.Labels.Length == 0 || !zone.Parent().Equals(parent)) return false;
        var keys = DnsMessage.Rrsets(keyResponse.Answer)
            .Where(s => s[0].Name.Equals(parent) && s[0].Class == 1 && s[0].Type == DnsMessage.DNSKEY).ToList();
        if (keys.Count != 1) return false;
        var authority = DnsMessage.Rrsets(response.Authority);
        var when = now ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var rrset in authority)
        {
            var rr = rrset[0];
            if (rr.Type != DnsMessage.NSEC3 || rr.Class != 1 || rr.Name.Labels.Length == 0 ||
                !rr.Name.Parent().Equals(parent) || rrset.Count != 1)
                continue;
            var start = B.Latin1.GetString(rr.Name.Labels[0]).ToUpperInvariant();
            if (start.Length != 32 || !start.All(c => "0123456789ABCDEFGHIJKLMNOPQRSTUV".Contains(c))) continue;
            var d = rr.Rdata;
            if (d.Length < 5) continue;
            int alg = d[0], flags = d[1], iterations = B.Be16(d, 2), saltLen = d[4];
            if (5 + saltLen + 1 > d.Length) continue;
            var salt = d[5..(5 + saltLen)];
            var hashLen = d[5 + saltLen];
            if (6 + saltLen + hashLen > d.Length) continue;
            var next = d[(6 + saltLen)..(6 + saltLen + hashLen)];
            if (flags != 1 || alg != 1 || iterations > 50 || next.Length != 20) continue;
            var hash = SHA1.HashData(B.Cat(zone.CanonicalWire(), salt));
            for (var i = 0; i < iterations; i++) hash = SHA1.HashData(B.Cat(hash, salt));
            var target = Base32Hex(hash);
            var end = Base32Hex(next);
            var covered = string.CompareOrdinal(start, end) < 0
                ? string.CompareOrdinal(start, target) < 0 && string.CompareOrdinal(target, end) < 0
                : string.CompareOrdinal(target, start) > 0 || string.CompareOrdinal(target, end) < 0;
            if (!covered) continue;
            foreach (var sigset in authority)
            {
                if (!sigset[0].Name.Equals(rr.Name) || sigset[0].Class != rr.Class || sigset[0].Type != DnsMessage.RRSIG ||
                    sigset[0].Covers != rr.Type)
                    continue;
                foreach (var sig in sigset)
                {
                    if (!sig.Signer!.Equals(parent) || sig.Rdata[3] != rr.Name.Labels.Length) continue;
                    if (ValidateRrsig(rr, sig, keys[0], when)) return true;
                }
            }
        }
        return false;
    }

    internal static bool ValidateRrsig(DnsRecord rr, DnsRecord sig, List<DnsRecord> keys, long now)
    {
        var s = sig.Rdata;
        int algorithm = s[2];
        var originalTtl = B.Be32(s, 4);
        long expiration = B.Be32(s, 8), inception = B.Be32(s, 12);
        var keyTag = B.Be16(s, 16);
        if (now > expiration || now < inception) return false;
        var signerLen = sig.Signer!.CanonicalWire().Length;
        // Signer names are never compressed (RFC 4034 section 3.1.7), so the signature follows the inline name.
        var signerWireLen = 0;
        var p = 18;
        while (p < s.Length && s[p] != 0) { p += 1 + s[p]; }
        signerWireLen = p + 1 - 18;
        if (signerWireLen != signerLen) return false;
        var signature = s[(18 + signerLen)..];
        var data = new MemoryStream();
        data.Write(s, 0, 18);
        data.Write(sig.Signer.CanonicalWire());
        data.Write(rr.Name.CanonicalWire());
        data.Write(B.ToBe16(rr.Type));
        data.Write(B.ToBe16(rr.Class));
        data.Write(B.ToBe32(originalTtl));
        var rdata = DnsMessage.CanonicalRdata(rr);
        data.Write(B.ToBe16(rdata.Length));
        data.Write(rdata);
        var signed = data.ToArray();
        foreach (var key in keys)
        {
            var k = key.Rdata;
            if (k.Length < 4 || k[3] != algorithm || k[2] != 3 || (B.Be16(k, 0) & 0x0180) != 0x0100) continue;
            if (KeyTag(k) != keyTag) continue;
            try
            {
                if (CheckSignature(algorithm, k[4..], signature, signed)) return true;
            }
            catch (CryptographicException) { }
        }
        return false;
    }

    private static int KeyTag(byte[] rdata)
    {
        long ac = 0;
        for (var i = 0; i < rdata.Length; i++) ac += (i & 1) != 0 ? rdata[i] : rdata[i] << 8;
        ac += (ac >> 16) & 0xffff;
        return (int)(ac & 0xffff);
    }

    private static bool CheckSignature(int algorithm, byte[] pub, byte[] signature, byte[] data)
    {
        switch (algorithm)
        {
            case 5 or 7 or 8 or 10:
            {
                if (pub.Length < 1) return false;
                int elen = pub[0], off = 1;
                if (elen == 0)
                {
                    if (pub.Length < 3) return false;
                    elen = B.Be16(pub, 1);
                    off = 3;
                }
                if (elen == 0 || off + elen >= pub.Length) return false;
                var exponent = pub[off..(off + elen)];
                var modulus = pub[(off + elen)..];
                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Exponent = exponent, Modulus = modulus });
                var hash = algorithm switch
                {
                    8 => HashAlgorithmName.SHA256,
                    10 => HashAlgorithmName.SHA512,
                    _ => HashAlgorithmName.SHA1,
                };
                return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
            }
            case 13 or 14:
            {
                var size = algorithm == 13 ? 32 : 48;
                if (pub.Length != size * 2 || signature.Length != size * 2) return false;
                using var ec = ECDsa.Create(new ECParameters
                {
                    Curve = algorithm == 13 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint { X = pub[..size], Y = pub[size..] },
                });
                return ec.VerifyData(data, signature, algorithm == 13 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
            }
            case 15:
                return pub.Length == 32 && signature.Length == 64 && Ed25519.Verify(pub, signature, data);
            default:
                return false;
        }
    }

    internal static bool UnsignedDelegation(DnsWireName name, Func<DnsWireName, int, DnsMessage> query)
    {
        var enclosing = query(name, DnsMessage.SOA);
        if ((enclosing.Flags & DnsMessage.AD) != 0 ||
            enclosing.Answer.Any(rr => rr.Type != DnsMessage.SOA && rr.Type != DnsMessage.RRSIG))
            return false;
        var zone = Soa(enclosing.Answer) ?? Soa(enclosing.Authority);
        if (zone is null || !name.IsSubdomainOf(zone)) return false;
        for (var i = 0; i < 8; i++)
        {
            if (zone.Equals(DnsWireName.Root)) break;
            var denial = query(zone, DnsMessage.DS);
            var parent = Soa(denial.Authority);
            if (denial.Answer.Count > 0 || parent is null || parent.Equals(zone) || !zone.IsSubdomainOf(parent)) break;
            if ((denial.Flags & DnsMessage.AD) != 0 || denial.Authority.Any(rr => rr.Type == DnsMessage.NSEC3))
            {
                var cut = query(zone, DnsMessage.SOA);
                if ((cut.Flags & DnsMessage.AD) != 0 || !zone.Equals(Soa(cut.Answer))) return false;
                return (denial.Flags & DnsMessage.AD) != 0 ||
                       AuthenticatedOptOut(denial, zone, parent, query(parent, DnsMessage.DNSKEY));
            }
            zone = parent;
        }
        return false;
    }

    private static HttpClient Client(SocketsHttpHandler handler) => new(handler)
    {
        DefaultRequestVersion = HttpVersion.Version20,
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        Timeout = Timeout.InfiniteTimeSpan,
    };

    internal static byte[] ResponseBytes(HttpResponseMessage response, string? mediaType, int limit, DateTime deadline,
        CancellationToken ct, string? sizeError = null, int? gzipWireLimit = null)
    {
        var type = response.Content.Headers.ContentType?.MediaType?.Trim().ToLowerInvariant() ?? "";
        var encoding = response.Content.Headers.ContentEncoding.Count == 0 ? "identity" : string.Join(", ", response.Content.Headers.ContentEncoding);
        bool gzip = gzipWireLimit.HasValue && encoding.Equals("gzip", StringComparison.OrdinalIgnoreCase);
        if ((int)response.StatusCode != 200 || (mediaType != null && type != mediaType) || (!gzip && encoding != "identity"))
            throw new SdppDiscoveryException($"Unexpected response (HTTP {(int)response.StatusCode}; expected {mediaType})");
        int wireLimit = gzip ? gzipWireLimit.GetValueOrDefault() : limit;
        using var stream = response.Content.ReadAsStream(ct);
        // Every read ends at the deadline: a server that stops sending would otherwise hold a synchronous read forever.
        var remaining = deadline - DateTime.UtcNow;
        using var timer = new CancellationTokenSource(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
        var body = new MemoryStream();
        var buffer = new byte[8192];
        int n;
        while ((n = stream.ReadAsync(buffer, timer.Token).AsTask().GetAwaiter().GetResult()) > 0)
        {
            if (body.Length + n > wireLimit)
                throw new SdppDiscoveryException(sizeError ?? "Response exceeds size or time limit");
            if (DateTime.UtcNow > deadline)
                throw new SdppDiscoveryException("Response exceeds size or time limit");
            body.Write(buffer, 0, n);
        }
        if (!gzip) return body.ToArray();
        body.Position = 0;
        using var decoded = new System.IO.Compression.GZipStream(body, System.IO.Compression.CompressionMode.Decompress);
        var bytes = new byte[limit + 1];
        int count = decoded.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
        // GZipStream can silently return the plaintext from a truncated stream. Require the size trailer too.
        if (count > limit || body.Length < 18 || B.Le32(body.GetBuffer(), (int)body.Length - 4) != count || DateTime.UtcNow > deadline)
            throw new SdppDiscoveryException("Invalid, oversized or late gzip replay");
        return bytes[..count];
    }

    private static string HttpErrorText(Exception ex) => ex switch
    {
        TaskCanceledException or OperationCanceledException => "timed out",
        HttpRequestException { InnerException: { } inner } h => $"{h.Message} ({inner.Message})",
        _ => ex.Message,
    };

    internal sealed class NoAgreement(string message, string[] responders) : SdppDiscoveryException(message)
    {
        internal string[] Responders { get; } = responders;
    }

    internal static Answer Agreement(string name, string primary, Func<string, string, Answer?>? provider)
    {
        var pool = new[] { primary, "google", "cloudflare", "quad9", "dnssb" }.Distinct().ToArray();
        var answers = new Answer?[pool.Length];
        void Ask(int i)
        {
            try { answers[i] = provider == null ? Lookup(name, pool[i]) : provider(name, pool[i]); }
            catch (Exception ex) when (ex is TimeoutException or HttpRequestException or OperationCanceledException ||
                ex is SdppDiscoveryException { InnerException: HttpRequestException or OperationCanceledException or TimeoutException })
            { answers[i] = null; }
            catch (SdppDiscoveryException) { answers[i] = new Answer([], "indeterminate"); }
        }
        Ask(0);
        if (answers[0] is { State: not "insecure" } first) return first with { Resolvers = [primary] };
        Parallel.Invoke(() => Ask(1), () => Ask(2));
        if (answers.Take(3).Count(a => a == null) == 1) Ask(3);
        var ids = pool.Where((_, i) => answers[i] != null).ToArray();
        var lines = new List<(string Line, string State)>();
        var conflict = false;
        foreach (var answer in answers.OfType<Answer>())
        {
            if (answer.State is not ("secure" or "insecure")) { conflict = true; continue; }
            KeyRecord key;
            try { key = Core.ParseKeyRecord(answer.Txt); }
            catch (SdppDiscoveryException) { conflict = true; continue; }
            if (key.Ph == null) return answer with { Resolvers = ids };
            lines.Add((key.Line, answer.State));
        }
        var consistent = !conflict && lines.Distinct().Count() == 1;
        if (answers[0] == null && consistent && lines[0].State == "secure")
            throw new NoAgreement($"Primary resolver {primary} unavailable; secure answers from other resolvers cannot replace it", ids);
        if (!consistent || lines.Count < 3 || lines[0].State != "insecure")
            throw new NoAgreement("Fewer than three agreeing unsigned DNS answers", ids);
        return new Answer([lines[0].Line], "insecure") { Resolvers = ids };
    }

    public static Answer Lookup(string name, string resolver)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseProxy = true,
            };
            using var client = Client(handler);
            DnsMessage Query(DnsWireName qname, int qtype)
            {
                var remaining = deadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero) throw new SdppDiscoveryException("DNS lookup deadline exceeded", new TimeoutException());
                var q = DnsMessage.Query(qname, qtype);
                var encoded = Core.UrlB64NoPad(q);
                using var cts = new CancellationTokenSource(remaining < TimeSpan.FromSeconds(5) ? remaining : TimeSpan.FromSeconds(5));
                // HTTP/2 when offered (Quad9 refuses HTTP/1.1 with 505); the synchronous Send supports only HTTP/1.x.
                using var req = new HttpRequestMessage(HttpMethod.Get, Resolvers[resolver] + "?dns=" + encoded)
                {
                    Version = HttpVersion.Version20,
                    VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                };
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
                req.Headers.AcceptEncoding.Add(new StringWithQualityHeaderValue("identity"));
                using var res = client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).GetAwaiter().GetResult();
                if (res.StatusCode != HttpStatusCode.OK) throw new HttpRequestException($"DoH HTTP {(int)res.StatusCode}");
                return ReadResponse(q, qname, qtype, ResponseBytes(res, "application/dns-message", 65535, deadline, cts.Token));
            }
            var qn = DnsWireName.FromText(name);
            var answer = ReadTxt(qn, Query(qn, DnsMessage.TXT));
            if (answer.State != "secure" && answer.Txt.Any(Core.IsKeyCandidate) && UnsignedDelegation(qn, Query))
                return new Answer(answer.Txt, "insecure");
            return answer;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or DnsFormatException)
        {
            throw new SdppDiscoveryException($"DoH lookup failed: {HttpErrorText(ex)}", ex);
        }
    }

    // Python ipaddress is_global / is_multicast / is_reserved (Python 3.13 tables).
    private static readonly (string Net, int Bits)[] V4Private =
    {
        ("0.0.0.0", 8), ("10.0.0.0", 8), ("127.0.0.0", 8), ("169.254.0.0", 16), ("172.16.0.0", 12), ("192.0.0.0", 24),
        ("192.0.0.170", 31), ("192.0.2.0", 24), ("192.168.0.0", 16), ("198.18.0.0", 15), ("198.51.100.0", 24),
        ("203.0.113.0", 24), ("240.0.0.0", 4), ("255.255.255.255", 32), ("100.64.0.0", 10),
    };
    private static readonly (string Net, int Bits)[] V4PrivateExceptions = { ("192.0.0.9", 32), ("192.0.0.10", 32) };
    private static readonly (string Net, int Bits)[] V6Private =
    {
        ("::1", 128), ("::", 128), ("::ffff:0:0", 96), ("64:ff9b:1::", 48), ("100::", 64), ("2001::", 23),
        ("2001:db8::", 32), ("2002::", 16), ("3fff::", 20), ("fc00::", 7), ("fe80::", 10),
    };
    private static readonly (string Net, int Bits)[] V6PrivateExceptions =
    {
        ("2001:1::1", 128), ("2001:1::2", 128), ("2001:3::", 32), ("2001:4:112::", 48), ("2001:20::", 28), ("2001:30::", 28),
    };
    private static readonly (string Net, int Bits)[] V6Reserved =
    {
        ("::", 8), ("100::", 8), ("200::", 7), ("400::", 6), ("800::", 5), ("1000::", 4), ("4000::", 3), ("6000::", 3),
        ("8000::", 3), ("a000::", 3), ("c000::", 3), ("e000::", 4), ("f000::", 5), ("f800::", 6), ("fe00::", 9),
    };

    private static bool In(IPAddress ip, (string Net, int Bits)[] nets)
    {
        var a = new BigInteger(ip.GetAddressBytes(), isUnsigned: true, isBigEndian: true);
        var width = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        foreach (var (net, bits) in nets)
        {
            var n = IPAddress.Parse(net);
            if (n.AddressFamily != ip.AddressFamily) continue;
            var b = new BigInteger(n.GetAddressBytes(), isUnsigned: true, isBigEndian: true);
            if (a >> (width - bits) == b >> (width - bits)) return true;
        }
        return false;
    }

    internal static bool IsPublic(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var priv = In(ip, V4Private) && !In(ip, V4PrivateExceptions);
            var multicast = In(ip, new[] { ("224.0.0.0", 4) });
            var reserved = In(ip, new[] { ("240.0.0.0", 4) });
            return !priv && !multicast && !reserved;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv4MappedToIPv6) return IsPublic(ip.MapToIPv4());
            var priv = In(ip, V6Private) && !In(ip, V6PrivateExceptions);
            return !priv && !In(ip, new[] { ("ff00::", 8) }) && !In(ip, V6Reserved);
        }
        return false;
    }

    /// <summary>
    /// The one host a publisher HTTPS redirect may target: <c>www.&lt;domain&gt;</c>, or <c>&lt;domain&gt;</c> without its
    /// leading <c>www.</c> label when the remainder still has at least two labels ("" when none).
    /// </summary>
    internal static string AlternateHost(string domain)
    {
        if (!domain.StartsWith("www.", StringComparison.Ordinal)) return "www." + domain;
        var rest = domain[4..];
        return rest.Contains('.') ? rest : "";
    }

    /// <summary>
    /// Whether a publisher HTTPS key redirect may be followed: status 301, 302, 307 or 308 to
    /// <c>https://&lt;alternate&gt;/.well-known/sdpp/&lt;hash-stem&gt;.json</c> on the default port (absent or :443), without
    /// userinfo, query or fragment. A relative Location is resolved against the request URL (RFC 3986 section 5.2).
    /// </summary>
    public static bool RedirectAllowed(string domain, string selector, string ph, int status, string? location)
    {
        if (domain is null || selector is null) return false;
        try
        {
            Core.Owner(domain, selector);
            return RedirectOk(domain, $"/.well-known/sdpp/{Sdpp.KeyFileStem(ph)}.json", status, location);
        }
        catch (SdppFormatException) { return false; }
    }

    /// <summary><see cref="RedirectAllowed"/> for any absolute <paramref name="path"/> on the validated <paramref name="domain"/>: the same path on the alternate host.</summary>
    private static bool RedirectOk(string domain, string path, int status, string? location)
    {
        if (status is not (301 or 302 or 307 or 308) || location is null) return false;
        var alt = AlternateHost(domain);
        if (alt.Length == 0 || location.Any(c => c is <= ' ' or >= '\x7f' or '?' or '#' or '\\')) return false;
        var rest = location;
        var colon = SchemeEnd(location);
        if (colon >= 0)
        {
            if (!location[..colon].Equals("https", StringComparison.OrdinalIgnoreCase)) return false;
            rest = location[(colon + 1)..];
        }
        // Without an authority the reference resolves to the requested host, which is never the alternate.
        if (!rest.StartsWith("//", StringComparison.Ordinal)) return false;
        var slash = rest.IndexOf('/', 2);
        var authority = slash < 0 ? rest[2..] : rest[2..slash];
        var target = slash < 0 ? "" : rest[slash..];
        if (authority.Contains('@')) return false;
        var host = authority.ToLowerInvariant();
        return (host == alt || host == alt + ":443") && RemoveDotSegments(target) == path;
    }

    /// <summary>The index of the colon ending a leading URI scheme, or -1.</summary>
    private static int SchemeEnd(string uri)
    {
        for (var i = 0; i < uri.Length; i++)
        {
            var c = uri[i];
            if (char.IsAsciiLetter(c)) continue;
            if (i > 0 && (char.IsAsciiDigit(c) || c is '+' or '-' or '.')) continue;
            return c == ':' && i > 0 ? i : -1;
        }
        return -1;
    }

    /// <summary>RFC 3986 section 5.2.4.</summary>
    private static string RemoveDotSegments(string input)
    {
        var output = new StringBuilder();
        void DropLast()
        {
            var s = output.ToString();
            var i = s.LastIndexOf('/');
            output.Length = i < 0 ? 0 : i;
        }
        while (input.Length > 0)
        {
            if (input.StartsWith("../", StringComparison.Ordinal)) input = input[3..];
            else if (input.StartsWith("./", StringComparison.Ordinal)) input = input[2..];
            else if (input.StartsWith("/./", StringComparison.Ordinal)) input = input[2..];
            else if (input == "/.") input = "/";
            else if (input.StartsWith("/../", StringComparison.Ordinal))
            {
                input = input[3..];
                DropLast();
            }
            else if (input == "/..")
            {
                input = "/";
                DropLast();
            }
            else if (input is "." or "..") input = "";
            else
            {
                var next = input.IndexOf('/', input[0] == '/' ? 1 : 0);
                if (next < 0) next = input.Length;
                output.Append(input[..next]);
                input = input[next..];
            }
        }
        return output.ToString();
    }

    private static void PublicHost(string host)
    {
        if (host.EndsWith(".localhost", StringComparison.Ordinal) || host.EndsWith(".local", StringComparison.Ordinal) ||
            host.EndsWith(".internal", StringComparison.Ordinal) || host.EndsWith(".home.arpa", StringComparison.Ordinal) ||
            host == "home.arpa")
            throw new SdppDiscoveryException("Publisher HTTPS requires a public DNS hostname");
    }

    /// <summary>
    /// The network under publisher HTTPS (a test seam): name resolution, and the HTTP handler whose connections go to one
    /// checked address while TLS and Host use the name.
    /// </summary>
    internal sealed record PublisherNet(Func<string, IPAddress[]> Resolve, Func<IPAddress, HttpMessageHandler> Handler)
    {
        public static readonly PublisherNet Real = new(host => Dns.GetHostAddresses(host + "."), PinnedHandler);
    }

    private static SocketsHttpHandler PinnedHandler(IPAddress pinned) => new()
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None,
        UseProxy = false,
        SslOptions = { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 },
        ConnectCallback = async (_, token) =>
        {
            var socket = new Socket(pinned.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(pinned, 443), token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
    };

    /// <summary>
    /// One GET of <c>https://&lt;host&gt;&lt;path&gt;</c> from a public address of the host, without following redirects:
    /// a 301, 302, 307 or 308 yields its status and Location, anything else must be HTTP 200 application/json of at most
    /// <paramref name="limit"/> octets. Transport failures are reported as "<paramref name="what"/>: reason".
    /// </summary>
    private static (int Status, string? Location, byte[]? Body) PublisherGet(PublisherNet net, string host, string path, int limit,
        DateTime deadline, string what)
    {
        PublicHost(host);
        try
        {
            var addresses = net.Resolve(host);
            if (addresses.Length == 0 || addresses.Any(ip => !IsPublic(ip)))
                throw new SdppDiscoveryException("Publisher HTTPS destination is not public");
            var distinct = addresses.Distinct().ToList();
            for (var i = 0; i < distinct.Count; i++)
            {
                var remaining = deadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero) throw new SdppDiscoveryException("Publisher HTTPS deadline exceeded");
                var pinned = distinct[i];
                using var handler = net.Handler(pinned);
                using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
                using var cts = new CancellationTokenSource(remaining < TimeSpan.FromSeconds(3) ? remaining : TimeSpan.FromSeconds(3));
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, $"https://{host}{path}");
                    req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                    req.Headers.AcceptEncoding.Add(new StringWithQualityHeaderValue("identity"));
                    using var res = client.Send(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                    var status = (int)res.StatusCode;
                    if (status is 301 or 302 or 307 or 308)
                    {
                        var location = res.Headers.NonValidated.TryGetValues("Location", out var values) ? values.FirstOrDefault() : null;
                        return (status, location ?? "", null);
                    }
                    return (status, null, ResponseBytes(res, "application/json", limit, deadline, cts.Token));
                }
                catch (Exception ex) when (IsConnectFailure(ex) && i < distinct.Count - 1)
                {
                }
            }
            throw new SdppDiscoveryException("Publisher HTTPS could not connect");
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or SocketException)
        {
            throw new SdppDiscoveryException($"{what}: {HttpErrorText(ex)}", ex);
        }
    }

    /// <summary>GET <c>https://&lt;domain&gt;&lt;path&gt;</c> under the publisher HTTPS rules, following at most one allowed redirect.</summary>
    private static byte[] PublisherFetch(PublisherNet net, string domain, string path, int limit, int seconds, string what)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        var (status, location, body) = PublisherGet(net, domain, path, limit, deadline, what);
        if (body is not null) return body;
        if (!RedirectOk(domain, path, status, location))
            throw new SdppDiscoveryException($"Publisher HTTPS redirect (HTTP {status}) is not allowed");
        (_, _, body) = PublisherGet(net, AlternateHost(domain), path, limit, deadline, what);
        return body ?? throw new SdppDiscoveryException("Publisher HTTPS redirected more than once");
    }

    /// <summary>
    /// GET <c>https://&lt;domain&gt;/.well-known/sdpp/&lt;hash-stem&gt;.json</c>, following at most one redirect allowed by
    /// <see cref="RedirectAllowed"/>, and return the body (HTTP 200, application/json, at most 4096 octets).
    /// </summary>
    public static byte[] FetchHttpsKey(string domain, string selector, string ph) => FetchHttpsKey(domain, selector, ph, PublisherNet.Real);

    internal static byte[] FetchHttpsKey(string domain, string selector, string ph, PublisherNet net)
    {
        Core.Owner(domain, selector);
        return PublisherFetch(net, domain, $"/.well-known/sdpp/{Sdpp.KeyFileStem(ph)}.json", Core.MaxHttpsBody, 8,
            "Publisher HTTPS key unavailable or invalid");
    }

    private static bool IsConnectFailure(Exception ex) =>
        ex is OperationCanceledException ||
        (ex is HttpRequestException h && (h.InnerException is SocketException || h.HttpRequestError == HttpRequestError.ConnectionError));
}
