using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>One supported signature algorithm (the registry of draft-lavista-sdpp-04).</summary>
internal sealed class Alg
{
    public required string Name { get; init; }
    public required MLDsaAlgorithm Params { get; init; }
    public required byte OidByte { get; init; }
    public required int PublicKeySize { get; init; }
    public required int SignatureSize { get; init; }
    public required int ExpandedKeySize { get; init; }

    /// <summary>id-ml-dsa-65 or id-ml-dsa-87.</summary>
    public string Oid => "2.16.840.1.101.3.4.3." + OidByte;

    public static readonly Alg MlDsa87 = new()
    {
        Name = "mldsa87", Params = MLDsaAlgorithm.MLDsa87, OidByte = 19, PublicKeySize = 2592, SignatureSize = 4627, ExpandedKeySize = 4896,
    };

    public static readonly Alg MlDsa65 = new()
    {
        Name = "mldsa65", Params = MLDsaAlgorithm.MLDsa65, OidByte = 18, PublicKeySize = 1952, SignatureSize = 3309, ExpandedKeySize = 4032,
    };

    /// <summary>Default first.</summary>
    public static readonly IReadOnlyList<Alg> All = new[] { MlDsa87, MlDsa65 };

    public static readonly IReadOnlyList<string> Names = All.Select(a => a.Name).ToArray();

    public static Alg? ByName(string? name) => All.FirstOrDefault(a => a.Name == name);

    public static Alg? ByOid(string oid) => All.FirstOrDefault(a => a.Oid == oid);

    public static Alg Require(string? name) =>
        ByName(name) ?? throw new SdppFormatException($"Unknown algorithm '{name}'; expected one of {string.Join(", ", Names)}");

    public static Alg ForPublicKey(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return All.FirstOrDefault(a => a.PublicKeySize == publicKey.Length)
               ?? throw new SdppFormatException("Expected a raw ML-DSA-87 (2592-octet) or ML-DSA-65 (1952-octet) public key");
    }

    /// <summary>Throws <see cref="SdppPlatformException"/> when .NET cannot provide ML-DSA here.</summary>
    public static void EnsureSupported()
    {
        if (MLDsa.IsSupported) return;
        var why = OperatingSystem.IsMacOS() ? ".NET does not implement ML-DSA on macOS"
            : OperatingSystem.IsLinux() ? ".NET needs OpenSSL 3.5 or later for ML-DSA on Linux"
            : OperatingSystem.IsWindows() ? "this Windows version's CNG does not provide ML-DSA"
            : ".NET does not implement ML-DSA on this operating system";
        throw new SdppPlatformException($"ML-DSA is not available on {RuntimeInformation.OSDescription}: {why}");
    }

    public static bool Verify(Alg alg, byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != alg.PublicKeySize || signature.Length != alg.SignatureSize) return false;
        EnsureSupported();
        try
        {
            using var key = MLDsa.ImportMLDsaPublicKey(alg.Params, publicKey);
            return key.VerifyData(message, signature);
        }
        catch (CryptographicException) { return false; }
    }
}

/// <summary>An ML-DSA private key: an algorithm name (<c>mldsa87</c> or <c>mldsa65</c>) and the 32-byte FIPS 204 seed ξ.</summary>
public sealed class PrivateKey
{
    private readonly byte[] _seed;
    private byte[]? _public;

    /// <summary>A key from its algorithm name and 32-byte seed.</summary>
    public PrivateKey(string algorithm, byte[] seed)
    {
        Info = Alg.Require(algorithm);
        if (seed is null || seed.Length != 32) throw new SdppFormatException("An ML-DSA private key seed is 32 octets");
        _seed = (byte[])seed.Clone();
    }

    internal Alg Info { get; }

    /// <summary><c>mldsa87</c> or <c>mldsa65</c>.</summary>
    public string Algorithm => Info.Name;

    /// <summary>A copy of the 32-byte seed.</summary>
    public byte[] Seed => (byte[])_seed.Clone();

    /// <summary>The raw ML-DSA public key (2592 or 1952 bytes).</summary>
    public byte[] PublicKey
    {
        get
        {
            if (_public is null)
            {
                using var key = Open();
                _public = key.ExportMLDsaPublicKey();
            }
            return (byte[])_public.Clone();
        }
    }

    internal MLDsa Open()
    {
        Alg.EnsureSupported();
        return MLDsa.ImportMLDsaPrivateSeed(Info.Params, _seed);
    }

    /// <summary>Pure ML-DSA, empty context, hedged.</summary>
    internal byte[] Sign(byte[] message)
    {
        using var key = Open();
        return key.SignData(message);
    }

    /// <summary>The algorithm only; the seed is never printed.</summary>
    public override string ToString() => $"PrivateKey({Algorithm})";
}

/// <summary>
/// What a private key file says about itself while it is still locked: the domain and selector it signs for, and whether
/// its key is encrypted. The label is not authenticated; only the published key record proves that a key belongs to a
/// domain and selector.
/// </summary>
public sealed record KeyLabel(string Domain, string Selector, bool Encrypted);

/// <summary>An unlocked private key file: the key and the domain and selector it signs for.</summary>
public sealed record KeyFile(string Domain, string Selector, PrivateKey Key);

/// <summary>PKCS#8 ML-DSA private keys (RFC 9881), unencrypted and PBES2-encrypted, and the labeled files that hold them.</summary>
internal static class Keys
{
    public const int MaxKeyFile = 16384;
    public const int Pbkdf2Iterations = 600_000;
    private const string Pbes2Oid = "1.2.840.113549.1.5.13";
    private const string Pbkdf2Oid = "1.2.840.113549.1.5.12";
    private const string HmacSha1Oid = "1.2.840.113549.2.7";
    private const string HmacSha256Oid = "1.2.840.113549.2.9";
    private const string Aes256CbcOid = "2.16.840.1.101.3.4.1.42";
    private static readonly byte[] SeedPrefix = Convert.FromHexString("3034020100300b06096086480165030403");
    private static readonly byte[] SeedChoice = Convert.FromHexString("04228020");
    private static readonly Regex PemBlock = new(
        @"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([\s\S]*?)-----END \1-----", RegexOptions.CultureInvariant);
    private static readonly Regex FileLabel = new(
        @"\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n", RegexOptions.CultureInvariant);
    private static readonly Regex FileBlock = new(
        @"\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----\n*\z", RegexOptions.CultureInvariant);

    /// <summary>The label of a key file and its PEM block (with LF line ends), without decoding the block.</summary>
    private static (KeyLabel Label, string Pem) ParseFile(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length > MaxKeyFile) throw new SdppFormatException($"The key file is larger than {MaxKeyFile} octets");
        // One character per octet, so that a byte order mark or other text never disappears.
        var text = B.Latin1.GetString(data).Replace("\r\n", "\n", StringComparison.Ordinal);
        var label = FileLabel.Match(text);
        if (!label.Success)
        {
            throw new SdppFormatException("The key file must begin with the lines \"SDPP-Domain: <domain>\" and " +
                                          "\"SDPP-Selector: <selector>\", then an empty line. They say what the key signs for");
        }
        var (domain, selector) = (label.Groups[1].Value, label.Groups[2].Value);
        try { Core.Owner(domain, selector); }
        catch (SdppFormatException ex)
        {
            throw new SdppFormatException($"The key file names an invalid domain or selector: {ex.Message}", ex);
        }
        var pem = text[label.Length..];
        var block = FileBlock.Match(pem);
        if (!block.Success)
        {
            throw new SdppFormatException("After its SDPP-Domain and SDPP-Selector lines, the key file must contain one PEM " +
                                          "private key and nothing else");
        }
        return (new KeyLabel(domain, selector, block.Groups[1].Value != "PRIVATE KEY"), pem);
    }

    public static KeyLabel Label(byte[] data) => ParseFile(data).Label;

    /// <summary>The label first, so that a label error comes before a missing passphrase.</summary>
    public static KeyFile LoadFile(byte[] data, byte[]? passphrase)
    {
        var (label, pem) = ParseFile(data);
        return new KeyFile(label.Domain, label.Selector, Load(B.Ascii.GetBytes(pem), passphrase));
    }

    /// <summary>The key file text: the label, an empty line and the PEM of <see cref="Export"/>.</summary>
    public static string ExportFile(PrivateKey key, string domain, string selector, byte[]? passphrase)
    {
        Core.Owner(domain, selector);
        return $"SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n" + Export(key, passphrase);
    }

    private static byte[] Secret(byte[] passphrase)
    {
        if (passphrase.Length == 0) throw new SdppFormatException("Passphrase must be nonempty");
        return passphrase;
    }

    public static PrivateKey Generate(string? algorithm)
    {
        var alg = Alg.Require(algorithm);
        Alg.EnsureSupported();
        using var key = MLDsa.GenerateKey(alg.Params);
        return new PrivateKey(alg.Name, key.ExportMLDsaPrivateSeed());
    }

    /// <summary>The first <c>PRIVATE KEY</c> or <c>ENCRYPTED PRIVATE KEY</c> PEM block; other blocks are skipped.</summary>
    public static PrivateKey Load(byte[] raw, byte[]? passphrase)
    {
        ArgumentNullException.ThrowIfNull(raw);
        try
        {
            Match? block = null;
            var otherPrivate = false;
            foreach (Match m in PemBlock.Matches(B.Latin1.GetString(raw)))
            {
                var label = m.Groups[1].Value;
                if (label is "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY")
                {
                    block = m;
                    break;
                }
                otherPrivate |= label.EndsWith(" PRIVATE KEY", StringComparison.Ordinal);
            }
            if (block is null)
            {
                if (otherPrivate) throw new SdppFormatException("Expected an ML-DSA-87 or ML-DSA-65 private key in PKCS#8 format");
                throw new FormatException("Could not find a PEM private key block");
            }
            var der = Convert.FromBase64String(Regex.Replace(block.Groups[2].Value, @"\s", ""));
            if (block.Groups[1].Value == "ENCRYPTED PRIVATE KEY")
            {
                if (passphrase is null) throw new SdppFormatException("This private key is encrypted; a passphrase is required");
                der = Decrypt(der, Secret(passphrase));
            }
            return FromPkcs8(der);
        }
        catch (SdppException) { throw; }
        catch (Exception ex) when (ex is FormatException or AsnContentException or CryptographicException or ArgumentException
                                       or OverflowException or InvalidOperationException)
        {
            throw new SdppFormatException($"Cannot load private key (wrong passphrase or unsupported key file): {ex.Message}", ex);
        }
    }

    /// <summary>OneAsymmetricKey with the RFC 9881 <c>seed</c> or <c>both</c> private key; <c>expandedKey</c> alone is refused.</summary>
    private static PrivateKey FromPkcs8(byte[] der)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var seq = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        var version = seq.ReadInteger();
        if (version != 0 && version != 1) throw new FormatException("Unsupported PKCS#8 version");
        var algId = seq.ReadSequence();
        var alg = Alg.ByOid(algId.ReadObjectIdentifier())
                  ?? throw new SdppFormatException("Expected an ML-DSA-87 or ML-DSA-65 private key (another algorithm was supplied)");
        if (algId.HasData) throw new FormatException("ML-DSA algorithm identifiers have no parameters");
        var inner = new AsnReader(seq.ReadOctetString(), AsnEncodingRules.DER);
        var choice = inner.PeekTag();
        byte[] seed;
        byte[]? expanded = null;
        if (choice.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            seed = inner.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0));
        else if (choice.HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var both = inner.ReadSequence();
            seed = both.ReadOctetString();
            expanded = both.ReadOctetString();
            both.ThrowIfNotEmpty();
        }
        else if (choice.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            throw new SdppFormatException("The expandedKey-only ML-DSA private key form is refused; supply the seed or both form");
        else throw new FormatException("Malformed ML-DSA private key");
        inner.ThrowIfNotEmpty();
        if (seed.Length != 32) throw new FormatException("An ML-DSA seed is 32 bytes");
        var key = new PrivateKey(alg.Name, seed);
        if (expanded is not null)
        {
            using var k = key.Open();
            if (!CryptographicOperations.FixedTimeEquals(k.ExportMLDsaPrivateKey(), expanded))
                throw new SdppFormatException("The ML-DSA expandedKey does not match the seed");
        }
        if (seq.HasData && seq.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            seq.ReadEncodedValue();
        if (seq.HasData && seq.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
        {
            var pub = seq.ReadBitString(out var unused, new Asn1Tag(TagClass.ContextSpecific, 1));
            if (unused != 0 || !B.Eq(pub, key.PublicKey)) throw new SdppFormatException("The PKCS#8 public key does not match the seed");
        }
        seq.ThrowIfNotEmpty();
        return key;
    }

    private static byte[] Decrypt(byte[] der, byte[] secret)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var info = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        var alg = info.ReadSequence();
        if (alg.ReadObjectIdentifier() != Pbes2Oid) throw new FormatException("Unsupported key encryption (expected PBES2)");
        var pbes2 = alg.ReadSequence();
        alg.ThrowIfNotEmpty();
        var kdf = pbes2.ReadSequence();
        if (kdf.ReadObjectIdentifier() != Pbkdf2Oid) throw new FormatException("Unsupported key derivation (expected PBKDF2)");
        var kp = kdf.ReadSequence();
        kdf.ThrowIfNotEmpty();
        var salt = kp.ReadOctetString();
        var iterations = kp.ReadInteger();
        if (iterations < 1 || iterations > 10_000_000) throw new FormatException("Unsupported PBKDF2 iteration count");
        int? keyLength = null;
        if (kp.HasData && kp.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) keyLength = (int)kp.ReadInteger();
        var prf = HashAlgorithmName.SHA1;
        if (kp.HasData)
        {
            var p = kp.ReadSequence();
            prf = p.ReadObjectIdentifier() switch
            {
                HmacSha1Oid => HashAlgorithmName.SHA1,
                HmacSha256Oid => HashAlgorithmName.SHA256,
                _ => throw new FormatException("Unsupported PBKDF2 PRF (expected HMAC-SHA256 or HMAC-SHA1)"),
            };
            if (p.HasData) p.ReadNull();
            p.ThrowIfNotEmpty();
        }
        kp.ThrowIfNotEmpty();
        var enc = pbes2.ReadSequence();
        pbes2.ThrowIfNotEmpty();
        var size = enc.ReadObjectIdentifier() switch
        {
            "2.16.840.1.101.3.4.1.2" => 16,
            "2.16.840.1.101.3.4.1.22" => 24,
            Aes256CbcOid => 32,
            _ => throw new FormatException("Unsupported key cipher (expected AES-CBC)"),
        };
        var iv = enc.ReadOctetString();
        enc.ThrowIfNotEmpty();
        if (iv.Length != 16 || (keyLength is not null && keyLength != size)) throw new FormatException("Invalid AES-CBC parameters");
        var data = info.ReadOctetString();
        info.ThrowIfNotEmpty();
        var key = Rfc2898DeriveBytes.Pbkdf2(secret, salt, (int)iterations, prf, size);
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(data, iv, PaddingMode.PKCS7);
    }

    private static string Pem(string label, byte[] der)
    {
        var body = Convert.ToBase64String(der);
        var sb = new StringBuilder($"-----BEGIN {label}-----\n");
        for (var i = 0; i < body.Length; i += 64) sb.Append(body, i, Math.Min(64, body.Length - i)).Append('\n');
        return sb.Append($"-----END {label}-----\n").ToString();
    }

    /// <summary>The seed-only PKCS#8 DER (RFC 9881).</summary>
    public static byte[] Pkcs8(PrivateKey key) => B.Cat(SeedPrefix, new[] { key.Info.OidByte }, SeedChoice, key.Seed);

    public static string Export(PrivateKey key, byte[]? passphrase)
    {
        var der = Pkcs8(key);
        if (passphrase is null) return Pem("PRIVATE KEY", der);
        var salt = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var secret = Rfc2898DeriveBytes.Pbkdf2(Secret(passphrase), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        byte[] ciphertext;
        using (var aes = Aes.Create())
        {
            aes.Key = secret;
            ciphertext = aes.EncryptCbc(der, iv, PaddingMode.PKCS7);
        }
        CryptographicOperations.ZeroMemory(der);
        CryptographicOperations.ZeroMemory(secret);
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(Pbes2Oid);
                using (w.PushSequence())
                {
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(Pbkdf2Oid);
                        using (w.PushSequence())
                        {
                            w.WriteOctetString(salt);
                            w.WriteInteger(Pbkdf2Iterations);
                            using (w.PushSequence())
                            {
                                w.WriteObjectIdentifier(HmacSha256Oid);
                                w.WriteNull();
                            }
                        }
                    }
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(Aes256CbcOid);
                        w.WriteOctetString(iv);
                    }
                }
            }
            w.WriteOctetString(ciphertext);
        }
        return Pem("ENCRYPTED PRIVATE KEY", w.Encode());
    }
}
