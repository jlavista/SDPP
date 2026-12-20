using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// Offline RFC 3161 operations with SHA-512 imprints (port of sdpp/timestamps.py). Only caller-supplied TSA roots confer
/// trust. Tokens signed with ML-DSA (RFC 9882) are recognized and reported as an unsupported token algorithm.
/// </summary>
internal static class Timestamps
{
    private const string SignedDataOid = "1.2.840.113549.1.7.2";
    private const string TstInfoOid = "1.2.840.113549.1.9.16.1.4";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
    private const string RsaSsaPssOid = "1.2.840.113549.1.1.10";
    private const string Mgf1Oid = "1.2.840.113549.1.1.8";
    public const string UnsupportedTokenAlgorithm = "unsupported token algorithm";

    // id-ml-dsa-44, id-ml-dsa-65 and id-ml-dsa-87 (RFC 9882 signer algorithms).
    private static readonly HashSet<string> MlDsaAlgorithms = new()
    {
        "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19",
    };
    private const string ContentTypeAttr = "1.2.840.113549.1.9.3";
    private const string MessageDigestAttr = "1.2.840.113549.1.9.4";
    private const string EssV1 = "1.2.840.113549.1.9.16.2.12";
    private const string EssV2 = "1.2.840.113549.1.9.16.2.47";
    private const string TimeStampingEku = "1.3.6.1.5.5.7.3.8";

    private static readonly Dictionary<string, HashAlgorithmName> Sha2 = new()
    {
        [Sha256Oid] = HashAlgorithmName.SHA256,
        ["2.16.840.1.101.3.4.2.2"] = HashAlgorithmName.SHA384,
        ["2.16.840.1.101.3.4.2.3"] = HashAlgorithmName.SHA512,
    };

    // CMS signer and certificate signature algorithms built on SHA-2 (or hash-agnostic RSA/PSS identifiers).
    private static readonly HashSet<string> SignerAlgorithms = new()
    {
        "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13", "1.2.840.10045.2.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3",
        "1.2.840.10045.4.3.4",
    };
    private static readonly HashSet<string> CertSignatureAlgorithms = new()
    {
        "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13",
        "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",
    };

    private static readonly Regex CertPattern = new(
        @"-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----", RegexOptions.CultureInvariant);

    public static TsaRoots LoadRoots(string pem, bool builtIn = false)
    {
        var roots = new List<X509Certificate2>();
        foreach (Match m in CertPattern.Matches(pem))
        {
            try { roots.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(Regex.Replace(m.Groups[1].Value, @"\s", "")))); }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                throw new SdppException($"Invalid PEM certificate: {ex.Message}", ex);
            }
        }
        if (roots.Count == 0)
            throw new SdppException("Supply at least one independently trusted TSA CA certificate in PEM format");
        return new TsaRoots(roots, builtIn);
    }

    /// <summary>
    /// A DER TimeStampReq v1 over SHA-512(<paramref name="target"/>): the decoded signature (direct token) or the decoded
    /// preceding token (renewal); 128-bit random nonce, certReq true.
    /// </summary>
    public static byte[] Request(byte[] target)
    {
        if (target is null || target.Length == 0) throw new SdppException("Nothing to timestamp");
        var nonce = new BigInteger(RandomNumberGenerator.GetBytes(16), isUnsigned: true, isBigEndian: true);
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(1);
            using (w.PushSequence())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(Sha512Oid);
                    w.WriteNull();
                }
                w.WriteOctetString(SHA512.HashData(target));
            }
            w.WriteInteger(nonce);
            w.WriteBoolean(true);
        }
        return w.Encode();
    }

    /// <summary>The SHA-512 hashed message of a request's message imprint.</summary>
    public static byte[] RequestImprint(byte[] request)
    {
        try
        {
            var top = new AsnReader(request, AsnEncodingRules.BER);
            var req = top.ReadSequence();
            top.ThrowIfNotEmpty();
            req.ReadInteger();
            var mi = req.ReadSequence();
            var alg = mi.ReadSequence().ReadObjectIdentifier();
            var hashed = mi.ReadOctetString();
            if (alg != Sha512Oid) throw new SdppEvidenceException("Timestamp request does not use a SHA-512 imprint");
            return hashed;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException or InvalidOperationException)
        {
            throw new SdppEvidenceException($"Invalid timestamp request: {ex.Message}", ex);
        }
    }

    /// <summary>The SHA-512 hashed message of a token's TSTInfo message imprint (no validation).</summary>
    public static byte[] Imprint(byte[] token)
    {
        try { return Info(token).Info.Hashed; }
        catch (SdppEvidenceException) { throw; }
        catch (Exception ex) when (ex is AsnContentException or FormatException or ArgumentException or InvalidOperationException
                                       or OverflowException)
        {
            throw new SdppEvidenceException($"Unusable RFC 3161 evidence: {ex.Message}", ex);
        }
    }

    internal sealed class TstInfo
    {
        public required string Policy { get; init; }
        public required byte[] Hashed { get; init; }
        public BigInteger? Nonce { get; init; }
        public required DateTimeOffset GenTime { get; init; }
        public byte[]? Tsa { get; init; }

        /// <summary>The encoded Accuracy SEQUENCE, or null when the token omits accuracy.</summary>
        public byte[]? Accuracy { get; init; }

        /// <summary>The genTime content octets, as encoded.</summary>
        public byte[] GenTimeText { get; init; } = Array.Empty<byte>();
    }

    private sealed class SignerParts
    {
        public required string DigestAlgorithm { get; init; }
        public required string SignatureAlgorithm { get; init; }
        public byte[]? SignatureAlgorithmParams { get; init; }
        public required List<(string Oid, List<byte[]> Values)> Attributes { get; init; }
    }

    private static AsnReader Reader(byte[] data, out AsnReader outer)
    {
        outer = new AsnReader(data, AsnEncodingRules.BER);
        return outer;
    }

    private static (List<byte[]> Signers, TstInfo Info) Info(byte[] contentInfo)
    {
        var top = new AsnReader(contentInfo, AsnEncodingRules.BER);
        var ci = top.ReadSequence();
        top.ThrowIfNotEmpty();
        if (ci.ReadObjectIdentifier() != SignedDataOid) throw new SdppEvidenceException("Expected a CMS SignedData timestamp token");
        var explicitContent = ci.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        var sd = explicitContent.ReadSequence();
        sd.ReadInteger();
        sd.ReadSetOf();
        var enc = sd.ReadSequence();
        var eType = enc.ReadObjectIdentifier();
        byte[]? eContent = null;
        if (enc.HasData)
        {
            var wrapped = enc.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            eContent = wrapped.ReadOctetString();
        }
        if (eType != TstInfoOid || eContent is null || eContent.Length == 0)
            throw new SdppEvidenceException("Token does not contain TSTInfo");
        var signers = new List<byte[]>();
        while (sd.HasData)
        {
            var tag = sd.PeekTag();
            if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)) ||
                tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
            {
                sd.ReadEncodedValue();
                continue;
            }
            var set = sd.ReadSetOf(skipSortOrderValidation: true);
            while (set.HasData) signers.Add(set.ReadEncodedValue().ToArray());
        }
        var info = ParseTstInfo(eContent);
        return (signers, info);
    }

    private static TstInfo ParseTstInfo(byte[] data)
    {
        var top = new AsnReader(data, AsnEncodingRules.BER);
        var s = top.ReadSequence();
        top.ThrowIfNotEmpty();
        var version = s.ReadInteger();
        var policy = s.ReadObjectIdentifier();
        var mi = s.ReadSequence();
        var alg = mi.ReadSequence();
        var hashOid = alg.ReadObjectIdentifier();
        var hashed = mi.ReadOctetString();
        s.ReadInteger();
        var genTimeText = s.PeekContentBytes().ToArray();
        var genTime = s.ReadGeneralizedTime();
        BigInteger? nonce = null;
        byte[]? tsa = null;
        byte[]? accuracy = null;
        var critical = false;
        if (s.HasData && s.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence)) accuracy = s.ReadEncodedValue().ToArray();
        if (s.HasData && s.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean)) s.ReadBoolean();
        if (s.HasData && s.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) nonce = s.ReadInteger();
        if (s.HasData && s.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
        {
            var t = s.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            tsa = t.ReadEncodedValue().ToArray();
            t.ThrowIfNotEmpty();
        }
        if (s.HasData && s.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
        {
            var exts = s.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
            while (exts.HasData)
            {
                var ext = exts.ReadSequence();
                ext.ReadObjectIdentifier();
                if (ext.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && ext.ReadBoolean()) critical = true;
                ext.ReadOctetString();
                ext.ThrowIfNotEmpty();
            }
        }
        s.ThrowIfNotEmpty();
        if (version != 1 || hashOid != Sha512Oid)
            throw new SdppEvidenceException("Expected version 1 TSTInfo with a SHA-512 imprint");
        if (critical) throw new SdppEvidenceException("Unsupported critical TSTInfo extension");
        return new TstInfo
        {
            Policy = policy, Hashed = hashed, Nonce = nonce, GenTime = genTime, Tsa = tsa, Accuracy = accuracy,
            GenTimeText = genTimeText,
        };
    }

    private static SignerParts ParseSigner(byte[] der)
    {
        var top = new AsnReader(der, AsnEncodingRules.BER);
        var s = top.ReadSequence();
        s.ReadInteger();
        s.ReadEncodedValue();
        var digest = s.ReadSequence().ReadObjectIdentifier();
        var attrs = new List<(string, List<byte[]>)>();
        var signedTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        if (s.HasData && s.PeekTag().HasSameClassAndValue(signedTag))
        {
            var set = s.ReadSetOf(true, signedTag);
            while (set.HasData)
            {
                var a = set.ReadSequence();
                var oid = a.ReadObjectIdentifier();
                var values = new List<byte[]>();
                var vs = a.ReadSetOf(skipSortOrderValidation: true);
                while (vs.HasData) values.Add(vs.ReadEncodedValue().ToArray());
                attrs.Add((oid, values));
            }
        }
        else throw new SdppEvidenceException("Missing signed attributes");
        var sigAlgSeq = s.ReadSequence();
        var sigAlg = sigAlgSeq.ReadObjectIdentifier();
        byte[]? sigAlgParams = sigAlgSeq.HasData ? sigAlgSeq.ReadEncodedValue().ToArray() : null;
        sigAlgSeq.ThrowIfNotEmpty();
        return new SignerParts { DigestAlgorithm = digest, SignatureAlgorithm = sigAlg, SignatureAlgorithmParams = sigAlgParams, Attributes = attrs };
    }

    private sealed record EssId(HashAlgorithmName Hash, byte[] CertHash, byte[]? IssuerName, BigInteger? Serial, bool HasIssuerSerial);

    private static List<EssId> SigningIds(byte[] value, bool v2)
    {
        var top = new AsnReader(value, AsnEncodingRules.BER);
        var s = top.ReadSequence();
        top.ThrowIfNotEmpty();
        var certs = s.ReadSequence();
        if (s.HasData)
        {
            var policies = s.ReadSequence();
            while (policies.HasData) policies.ReadSequence().ReadObjectIdentifier();
        }
        s.ThrowIfNotEmpty();
        var ids = new List<EssId>();
        while (certs.HasData)
        {
            var c = certs.ReadSequence();
            var hash = v2 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;
            if (v2 && c.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
            {
                var alg = c.ReadSequence();
                var oid = alg.ReadObjectIdentifier();
                hash = oid switch
                {
                    "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
                    _ when Sha2.TryGetValue(oid, out var h) => h,
                    _ => throw new FormatException($"Unsupported ESS hash algorithm {oid}"),
                };
            }
            var certHash = c.ReadOctetString();
            byte[]? issuer = null;
            BigInteger? serial = null;
            var has = false;
            if (c.HasData)
            {
                has = true;
                var isr = c.ReadSequence();
                var names = isr.ReadSequence();
                var count = 0;
                while (names.HasData)
                {
                    count++;
                    var tag = names.PeekTag();
                    if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
                    {
                        var dn = names.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4));
                        issuer = dn.ReadEncodedValue().ToArray();
                    }
                    else names.ReadEncodedValue();
                }
                if (count != 1) issuer = null;
                serial = isr.ReadInteger();
                if (isr.HasData) isr.ReadEncodedValue();
            }
            c.ThrowIfNotEmpty();
            ids.Add(new EssId(hash, certHash, issuer, serial, has));
        }
        return ids;
    }

    private static bool MatchesId(EssId id, X509Certificate2 cert)
    {
        var digest = id.Hash.Name switch
        {
            "SHA1" => SHA1.HashData(cert.RawData),
            "SHA256" => SHA256.HashData(cert.RawData),
            "SHA384" => SHA384.HashData(cert.RawData),
            _ => SHA512.HashData(cert.RawData),
        };
        if (!B.Eq(digest, id.CertHash)) return false;
        if (!id.HasIssuerSerial) return true;
        if (id.IssuerName is null || id.Serial is null) return false;
        var serial = CertSerial(cert.GetSerialNumber());
        return serial == id.Serial && NameEquals(id.IssuerName, cert.IssuerName.RawData);
    }

    internal static BigInteger CertSerial(byte[] littleEndianUnsigned) =>
        new(littleEndianUnsigned, isUnsigned: true, isBigEndian: false);

    private static bool NameEquals(byte[] a, byte[] b) =>
        B.Eq(a, b) || string.Equals(new X500DistinguishedName(a).Name, new X500DistinguishedName(b).Name, StringComparison.OrdinalIgnoreCase);

    private static bool StrongKey(X509Certificate2 cert)
    {
        var oid = cert.PublicKey.Oid.Value;
        if (oid == "1.2.840.113549.1.1.1")
        {
            using var rsa = cert.GetRSAPublicKey();
            return rsa is not null && rsa.KeySize >= 2048;
        }
        if (oid == "1.2.840.10045.2.1")
        {
            using var ec = cert.GetECDsaPublicKey();
            var curve = ec?.ExportParameters(false).Curve;
            var name = curve?.Oid?.Value ?? "";
            var friendly = curve?.Oid?.FriendlyName ?? "";
            return name is "1.2.840.10045.3.1.7" or "1.3.132.0.34" or "1.3.132.0.35" ||
                   friendly is "nistP256" or "nistP384" or "nistP521" or "ECDSA_P256" or "ECDSA_P384" or "ECDSA_P521";
        }
        return false;
    }

    internal static (string Oid, byte[]? Params) CertSignatureAlgorithm(X509Certificate2 cert)
    {
        var r = new AsnReader(cert.RawData, AsnEncodingRules.DER).ReadSequence();
        r.ReadEncodedValue();
        var alg = r.ReadSequence();
        var oid = alg.ReadObjectIdentifier();
        byte[]? parms = alg.HasData ? alg.ReadEncodedValue().ToArray() : null;
        alg.ThrowIfNotEmpty();
        return (oid, parms);
    }

    /// <summary>
    /// Strict DER validation of RFC 4055 RSASSA-PSS-params: explicit SHA-256/384/512 hashAlgorithm, matching MGF1
    /// maskGenAlgorithm, positive saltLength (default 20), and trailerField == 1 (default 1). Rejects default SHA-1.
    /// </summary>
    internal static bool ValidRsaSsaPssParams(byte[]? rawParams)
    {
        if (rawParams is null || rawParams.Length == 0) return false;
        try
        {
            var top = new AsnReader(rawParams, AsnEncodingRules.DER);
            var seq = top.ReadSequence();
            top.ThrowIfNotEmpty();

            var t0 = new Asn1Tag(TagClass.ContextSpecific, 0, true);
            if (!seq.HasData || !seq.PeekTag().HasSameClassAndValue(t0)) return false;
            var hWrap = seq.ReadSequence(t0);
            var hAlg = hWrap.ReadSequence();
            var hashOid = hAlg.ReadObjectIdentifier();
            if (!Sha2.ContainsKey(hashOid)) return false;
            if (hAlg.HasData) hAlg.ReadNull();
            hAlg.ThrowIfNotEmpty();
            hWrap.ThrowIfNotEmpty();

            var t1 = new Asn1Tag(TagClass.ContextSpecific, 1, true);
            if (!seq.HasData || !seq.PeekTag().HasSameClassAndValue(t1)) return false;
            var mWrap = seq.ReadSequence(t1);
            var mAlg = mWrap.ReadSequence();
            if (mAlg.ReadObjectIdentifier() != Mgf1Oid) return false;
            var mHash = mAlg.ReadSequence();
            if (mHash.ReadObjectIdentifier() != hashOid) return false;
            if (mHash.HasData) mHash.ReadNull();
            mHash.ThrowIfNotEmpty();
            mAlg.ThrowIfNotEmpty();
            mWrap.ThrowIfNotEmpty();

            var t2 = new Asn1Tag(TagClass.ContextSpecific, 2, true);
            if (seq.HasData && seq.PeekTag().HasSameClassAndValue(t2))
            {
                var sWrap = seq.ReadSequence(t2);
                var saltLen = sWrap.ReadInteger();
                sWrap.ThrowIfNotEmpty();
                if (saltLen <= 0) return false;
            }

            var t3 = new Asn1Tag(TagClass.ContextSpecific, 3, true);
            if (seq.HasData && seq.PeekTag().HasSameClassAndValue(t3))
            {
                var trWrap = seq.ReadSequence(t3);
                var trailer = trWrap.ReadInteger();
                trWrap.ThrowIfNotEmpty();
                if (trailer != 1) return false;
            }

            seq.ThrowIfNotEmpty();
            return true;
        }
        catch (AsnContentException) { return false; }
    }

    /// <summary>Validates one token whose imprint must be SHA-512(target) against the roots.</summary>
    public static Func<byte[], byte[], TimestampProof> Validator(TsaRoots roots)
    {
        if (roots.Certificates.Count == 0) throw new SdppException("No TSA trust anchor supplied");
        return (raw, target) => Validate(raw, target, roots.Certificates, roots.BuiltIn);
    }

    private static readonly Regex GenTimeForm = new(@"\A([0-9]{14})(?:\.([0-9]*[1-9]))?Z\z", RegexOptions.CultureInvariant);

    // 9999-12-31T23:59:59.999999Z in microseconds since the epoch.
    private static readonly BigInteger MaxMicros = new BigInteger(Core.MaxTime) * 1_000_000 + 999_999;

    /// <summary>
    /// T_high = genTime + accuracy in microseconds since the epoch, at full precision (fractions finer than a microsecond
    /// round up), or null when the token omits accuracy.
    /// </summary>
    internal static BigInteger? UpperBound(TstInfo info) => UpperBound(info, out _);

    private static BigInteger? UpperBound(TstInfo info, out decimal? accuracyMs)
    {
        accuracyMs = null;
        if (info.Accuracy is null) return null;
        try
        {
            var outer = new AsnReader(info.Accuracy, AsnEncodingRules.BER);
            var seq = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            var millisTag = new Asn1Tag(TagClass.ContextSpecific, 0);
            var microsTag = new Asn1Tag(TagClass.ContextSpecific, 1);
            BigInteger? seconds = null, millis = null, micros = null;
            if (seq.HasData && seq.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) seconds = seq.ReadInteger();
            if (seq.HasData && seq.PeekTag().HasSameClassAndValue(millisTag)) millis = seq.ReadInteger(millisTag);
            if (seq.HasData && seq.PeekTag().HasSameClassAndValue(microsTag)) micros = seq.ReadInteger(microsTag);
            seq.ThrowIfNotEmpty();
            if (seconds < 0 || millis is { } ms && (ms < 1 || ms > 999) || micros is { } us && (us < 1 || us > 999))
                throw new SdppEvidenceException("Invalid TSTInfo accuracy");
            var m = GenTimeForm.Match(Encoding.Latin1.GetString(info.GenTimeText));
            if (!m.Success) throw new SdppEvidenceException("genTime is not in the RFC 3161 form YYYYMMDDhhmmss[.f]Z");
            var digits = m.Groups[1].Value;
            int Field(int start, int length) => int.Parse(digits.AsSpan(start, length), NumberStyles.None, CultureInfo.InvariantCulture);
            var whole = new DateTime(Field(0, 4), Field(4, 2), Field(6, 2), Field(8, 2), Field(10, 2), Field(12, 2), DateTimeKind.Utc);
            var fraction = m.Groups[2].Value;
            var micro = int.Parse(fraction.Length > 6 ? fraction[..6] : fraction.PadRight(6, '0'), NumberStyles.None,
                CultureInfo.InvariantCulture) + (fraction.Length > 6 && fraction[6..].Trim('0').Length > 0 ? 1 : 0);
            var upper = new BigInteger(new DateTimeOffset(whole).ToUnixTimeSeconds()) * 1_000_000 + micro
                        + (seconds ?? 0) * 1_000_000 + (millis ?? 0) * 1000 + (micros ?? 0);
            if (upper > MaxMicros) throw new SdppEvidenceException("Unusable genTime or accuracy: the upper bound is after year 9999");
            accuracyMs = (decimal)((seconds ?? 0) * 1_000_000 + (millis ?? 0) * 1000 + (micros ?? 0)) / 1000m;
            return upper;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException or FormatException or OverflowException)
        {
            throw new SdppEvidenceException($"Unusable genTime or accuracy: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Null when a token over the signature passes and establishes T_high &lt;= <paramref name="notAfter"/>, a key record's
    /// <c>na</c> retirement cutoff (draft "Key records"); otherwise why not. Renewal tokens, and tokens that omit accuracy,
    /// never qualify.
    /// </summary>
    public static string? CutoffProblem(Record record, string binding, IReadOnlyList<X509Certificate2> roots, long notAfter)
    {
        var cutoff = new BigInteger(notAfter) * 1_000_000;
        bool passed = false, exceeded = false;
        foreach (var token in record.TimestampTokens)
        {
            BigInteger? upper;
            try
            {
                var raw = Core.Decode64(token);
                var target = Core.DirectTarget(record, binding, Imprint(raw));
                if (target is null) continue;
                Validate(raw, target, roots);
                upper = UpperBound(Info(raw).Info);
            }
            catch (Exception ex) when (ex is SdppFormatException or SdppEvidenceException) { continue; }
            passed = true;
            if (upper is not null && upper <= cutoff) return null;
            exceeded |= upper is not null;
        }
        if (!passed) return Core.NoTimestampBeforeCutoff;
        return exceeded ? "trusted timestamp exceeds retirement cutoff" : "the RFC 3161 timestamp omits accuracy (unknown uncertainty)";
    }

    private static TimestampProof Validate(byte[] raw, byte[] target, IReadOnlyList<X509Certificate2> roots, bool builtIn = false)
    {
        try
        {
            if (raw is null || target is null || !(raw.Length > 0 && raw.Length <= Core.MaxLine) || target.Length == 0)
                throw new SdppEvidenceException("Unexpected token or target size");
            var (signers, info) = Info(raw);
            var imprint = SHA512.HashData(target);
            if (!B.Eq(info.Hashed, imprint))
                throw new SdppEvidenceException("Timestamp imprint does not match the SDPP signature or preceding token");
            if (signers.Count != 1) throw new FormatException("signer_infos should contain exactly one entry");
            var signer = ParseSigner(signers[0]);
            if (MlDsaAlgorithms.Contains(signer.SignatureAlgorithm)) throw new SdppEvidenceException(UnsupportedTokenAlgorithm);
            var ess = signer.Attributes.Where(a => a.Oid is EssV1 or EssV2).ToList();
            if (ess.Count == 0 || ess.Select(a => a.Oid).Distinct().Count() != ess.Count)
                throw new SdppEvidenceException("Missing or repeated signing-certificate attribute");
            var moment = info.GenTime;

            // CMS signature, message digest, content type and algorithm policy (as pyhanko's validate_tst_signed_data).
            if (!Sha2.ContainsKey(signer.DigestAlgorithm) || !SignerAlgorithms.Contains(signer.SignatureAlgorithm) ||
                (signer.SignatureAlgorithm == RsaSsaPssOid && !ValidRsaSsaPssParams(signer.SignatureAlgorithmParams)))
                throw new SdppEvidenceException("TSA signature or certification path did not validate");
            var ct = signer.Attributes.Where(a => a.Oid == ContentTypeAttr).ToList();
            var md = signer.Attributes.Where(a => a.Oid == MessageDigestAttr).ToList();
            if (ct.Count != 1 || ct[0].Values.Count != 1 || md.Count != 1 || md[0].Values.Count != 1 ||
                new AsnReader(ct[0].Values[0], AsnEncodingRules.BER).ReadObjectIdentifier() != TstInfoOid)
                throw new SdppEvidenceException("TSA signature or certification path did not validate");
            var cms = new SignedCms();
            cms.Decode(raw);
            var si = cms.SignerInfos[0];
            var leaf = si.Certificate;
            if (leaf is null) throw new SdppEvidenceException("TSA signature or certification path did not validate");
            try { si.CheckSignature(true); }
            catch (CryptographicException) { throw new SdppEvidenceException("TSA signature or certification path did not validate"); }

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (var root in roots) chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.ExtraStore.AddRange(cms.Certificates);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationTime = moment.UtcDateTime;
            chain.ChainPolicy.VerificationTimeIgnored = false;
            if (!chain.Build(leaf))
                throw new SdppEvidenceException("TSA signature or certification path did not validate");
            var path = chain.ChainElements.Select(e => e.Certificate).ToList();
            var anchor = path[^1];
            if (!B.Eq(path[0].RawData, leaf.RawData) || !roots.Any(r => B.Eq(r.RawData, anchor.RawData)))
                throw new SdppEvidenceException("TSA signature or certification path did not validate");
            for (var i = 0; i < path.Count; i++)
            {
                if (!StrongKey(path[i]))
                    throw new SdppEvidenceException("TSA signature or certification path did not validate");
                if (i < path.Count - 1)
                {
                    var (certSigOid, certSigParams) = CertSignatureAlgorithm(path[i]);
                    if (!CertSignatureAlgorithms.Contains(certSigOid) ||
                        (certSigOid == RsaSsaPssOid && !ValidRsaSsaPssParams(certSigParams)))
                        throw new SdppEvidenceException("TSA signature or certification path did not validate");
                }
            }

            var eku = leaf.Extensions["2.5.29.37"] as X509EnhancedKeyUsageExtension;
            if (eku is null || !eku.Critical || eku.EnhancedKeyUsages.Count != 1 || eku.EnhancedKeyUsages[0].Value != TimeStampingEku)
                throw new SdppEvidenceException("TSA signer must have critical, exclusive timestamp-signing EKU");
            if (leaf.Extensions["2.5.29.15"] is X509KeyUsageExtension ku &&
                (ku.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) == 0)
                throw new SdppEvidenceException("TSA key usage does not permit signing");
            if (info.Tsa is not null && !TsaNameMatches(info.Tsa, leaf))
                throw new SdppEvidenceException("TSA name does not identify signer");
            if (path.Any(c => !(new DateTimeOffset(c.NotBefore.ToUniversalTime()) <= moment && moment <= new DateTimeOffset(c.NotAfter.ToUniversalTime()))))
                throw new SdppEvidenceException("TSA certificate path not valid at genTime");
            foreach (var attr in ess)
            {
                if (attr.Values.Count != 1) throw new SdppEvidenceException("Invalid signing-certificate attribute");
                var ids = SigningIds(attr.Values[0], attr.Oid == EssV2);
                if (ids.Count == 0 || !MatchesId(ids[0], leaf) || ids.Skip(1).Any(id => !path.Any(c => MatchesId(id, c))))
                    throw new SdppEvidenceException("Signing-certificate identifier does not match TSA path");
            }
            var notAfter = path.Min(c => new DateTimeOffset(c.NotAfter.ToUniversalTime()).ToUnixTimeSeconds());
            UpperBound(info, out var accuracyMs);
            return new TimestampProof(moment.ToUnixTimeSeconds(), HumanFriendly(leaf.SubjectName.RawData), notAfter)
            {
                GenTime = moment, AccuracyMs = accuracyMs,
                AnchorSha256 = Convert.ToHexStringLower(SHA256.HashData(anchor.RawData)),
                TrustSource = builtIn ? "built-in" : "user-supplied",
                TrustVersion = builtIn ? Sdpp.PublicTsaRootsVersion : null,
            };
        }
        catch (SdppEvidenceException) { throw; }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or FormatException or ArgumentException
                                       or InvalidOperationException or OverflowException or KeyNotFoundException)
        {
            throw new SdppEvidenceException($"Unusable RFC 3161 evidence: {ex.Message}", ex);
        }
    }

    private static bool TsaNameMatches(byte[] generalName, X509Certificate2 leaf)
    {
        var r = new AsnReader(generalName, AsnEncodingRules.BER);
        var tag = r.PeekTag();
        if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
        {
            var dn = r.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4)).ReadEncodedValue().ToArray();
            if (NameEquals(dn, leaf.SubjectName.RawData)) return true;
        }
        if (leaf.Extensions["2.5.29.17"] is not { } san) return false;
        var sans = new AsnReader(san.RawData, AsnEncodingRules.BER).ReadSequence();
        while (sans.HasData)
        {
            if (B.Eq(sans.ReadEncodedValue().ToArray(), generalName)) return true;
        }
        return false;
    }

    private static readonly Dictionary<string, string> NameTypes = new()
    {
        ["2.5.4.3"] = "Common Name", ["2.5.4.4"] = "Surname", ["2.5.4.5"] = "Serial Number", ["2.5.4.6"] = "Country",
        ["2.5.4.7"] = "Locality", ["2.5.4.8"] = "State/Province", ["2.5.4.9"] = "Street Address",
        ["2.5.4.10"] = "Organization", ["2.5.4.11"] = "Organizational Unit", ["2.5.4.12"] = "Title",
        ["2.5.4.15"] = "Business Category", ["2.5.4.17"] = "Postal Code", ["2.5.4.20"] = "Telephone Number",
        ["2.5.4.41"] = "Name", ["2.5.4.42"] = "Given Name", ["2.5.4.43"] = "Initials", ["2.5.4.44"] = "Generation Qualifier",
        ["2.5.4.45"] = "Unique Identifier", ["2.5.4.46"] = "DN Qualifier", ["2.5.4.65"] = "Pseudonym",
        ["2.5.4.97"] = "Organization Identifier", ["2.23.133.2.1"] = "TPM Manufacturer", ["2.23.133.2.2"] = "TPM Model",
        ["2.23.133.2.3"] = "TPM Version", ["2.23.133.2.4"] = "Platform Manufacturer", ["2.23.133.2.5"] = "Platform Model",
        ["2.23.133.2.6"] = "Platform Version", ["1.2.840.113549.1.9.1"] = "Email Address",
        ["1.3.6.1.4.1.311.60.2.1.1"] = "Incorporation Locality", ["1.3.6.1.4.1.311.60.2.1.2"] = "Incorporation State/Province",
        ["1.3.6.1.4.1.311.60.2.1.3"] = "Incorporation Country", ["0.9.2342.19200300.100.1.1"] = "User ID",
        ["0.9.2342.19200300.100.1.25"] = "Domain Component", ["0.2.262.1.10.7.20"] = "Name Distinguisher",
    };

    private static string AttributeValue(byte[] encoded)
    {
        var r = new AsnReader(encoded, AsnEncodingRules.BER);
        var tag = r.PeekTag();
        if (tag.TagClass == TagClass.Universal)
        {
            switch ((UniversalTagNumber)tag.TagValue)
            {
                case UniversalTagNumber.UTF8String: return r.ReadCharacterString(UniversalTagNumber.UTF8String);
                case UniversalTagNumber.PrintableString: return r.ReadCharacterString(UniversalTagNumber.PrintableString);
                case UniversalTagNumber.IA5String: return r.ReadCharacterString(UniversalTagNumber.IA5String);
                case UniversalTagNumber.BMPString: return r.ReadCharacterString(UniversalTagNumber.BMPString);
                case UniversalTagNumber.T61String: return B.Latin1.GetString(r.ReadOctetString(new Asn1Tag(UniversalTagNumber.T61String)));
                case UniversalTagNumber.UniversalString:
                    return Encoding.UTF32.GetString(r.ReadOctetString(new Asn1Tag(UniversalTagNumber.UniversalString)).Chunk(4).SelectMany(c => c.Reverse()).ToArray());
                case UniversalTagNumber.VisibleString: return r.ReadCharacterString(UniversalTagNumber.VisibleString);
                case UniversalTagNumber.NumericString: return r.ReadCharacterString(UniversalTagNumber.NumericString);
            }
        }
        return Convert.ToHexString(encoded).ToLowerInvariant();
    }

    // asn1crypto's Name.human_friendly, which timestamps.py reports as the authority.
    internal static string HumanFriendly(byte[] name)
    {
        var data = new List<(string Key, object Value)>();
        string? last = null;
        var seq = new AsnReader(name, AsnEncodingRules.BER).ReadSequence();
        while (seq.HasData)
        {
            var rdn = seq.ReadSetOf(skipSortOrderValidation: true);
            while (rdn.HasData)
            {
                var tv = rdn.ReadSequence();
                var oid = tv.ReadObjectIdentifier();
                var value = AttributeValue(tv.ReadEncodedValue().ToArray());
                var field = NameTypes.TryGetValue(oid, out var f) ? f : oid;
                last = field;
                var i = data.FindIndex(d => d.Key == field);
                if (i >= 0) data[i] = (field, new List<object> { data[i].Value, value });
                else data.Add((field, value));
            }
        }
        IEnumerable<(string Key, object Value)> keys = data;
        if (last == "Country") keys = data.AsEnumerable().Reverse();
        var toJoin = keys.Select(d => $"{d.Key}: {Humanize(d.Value)}").ToList();
        var separator = toJoin.Any(e => e.Contains(',')) ? "; " : ", ";
        toJoin.Reverse();
        return string.Join(separator, toJoin);
    }

    private static string Humanize(object value) =>
        value is List<object> list ? string.Join(", ", list.Select(Humanize).Reverse()) : (string)value;

    /// <summary>Checks a TimeStampResp against its request and the covered target bytes and returns the token.</summary>
    public static byte[] ResponseToken(byte[] response, byte[] query, byte[] target)
    {
        try
        {
            var qtop = new AsnReader(query, AsnEncodingRules.BER);
            var req = qtop.ReadSequence();
            qtop.ThrowIfNotEmpty();
            var reqVersion = req.ReadInteger();
            var mi = req.ReadSequence();
            var reqAlg = mi.ReadSequence().ReadObjectIdentifier();
            var reqHash = mi.ReadOctetString();
            string? reqPolicy = null;
            BigInteger? reqNonce = null;
            var certReq = false;
            if (req.HasData && req.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier)) reqPolicy = req.ReadObjectIdentifier();
            if (req.HasData && req.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) reqNonce = req.ReadInteger();
            if (req.HasData && req.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean)) certReq = req.ReadBoolean();
            if (req.HasData) req.ReadEncodedValue();
            req.ThrowIfNotEmpty();

            var rtop = new AsnReader(response, AsnEncodingRules.BER);
            var resp = rtop.ReadSequence();
            rtop.ThrowIfNotEmpty();
            var status = resp.ReadSequence().ReadInteger();
            if (status != 0 && status != 1) throw new SdppEvidenceException("The authority did not grant the timestamp request");
            if (!resp.HasData) throw new FormatException("Missing timeStampToken");
            var token = resp.ReadEncodedValue().ToArray();
            resp.ThrowIfNotEmpty();
            var (_, info) = Info(token);
            if (reqVersion != 1 || !certReq || reqNonce is null || reqNonce != info.Nonce || reqAlg != Sha512Oid
                || !B.Eq(reqHash, SHA512.HashData(target)) || (reqPolicy is not null && reqPolicy != info.Policy))
                throw new SdppEvidenceException("Timestamp request, response nonce, policy or selected signature does not match");
            return token;
        }
        catch (Exception ex) when (ex is AsnContentException or FormatException or ArgumentException
                                       or InvalidOperationException or OverflowException)
        {
            throw new SdppEvidenceException($"Invalid timestamp exchange: {ex.Message}", ex);
        }
    }
}
