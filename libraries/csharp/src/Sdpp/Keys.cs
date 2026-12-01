using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>PKCS#8 (unencrypted and PBES2-encrypted) Ed25519 private keys.</summary>
internal static class Keys
{
    public const int Pbkdf2Iterations = 600_000;
    private const string Ed25519Oid = "1.3.101.112";
    private const string Pbes2Oid = "1.2.840.113549.1.5.13";
    private const string Pbkdf2Oid = "1.2.840.113549.1.5.12";
    private static readonly byte[] Pkcs8Prefix = Convert.FromHexString("302e020100300506032b657004220420");
    private static readonly Regex PemBlock = new(
        @"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([\s\S]*?)-----END \1-----", RegexOptions.CultureInvariant);

    private static byte[] Secret(byte[] passphrase)
    {
        if (passphrase.Length == 0) throw new SdppException("Passphrase must be nonempty");
        return passphrase;
    }

    public static PrivateKey Load(byte[] raw, byte[]? passphrase)
    {
        if (raw.Length == 32 && !B.At(raw, 0, B.A("-----"))) return new PrivateKey(raw);
        var encrypted = B.Contains(raw, B.A("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        if (encrypted && passphrase is null)
            throw new SdppException("This private key is encrypted; a passphrase is required");
        var secret = encrypted ? Secret(passphrase!) : null;
        byte[] der;
        string label;
        try
        {
            var m = PemBlock.Match(B.Latin1.GetString(raw));
            if (!m.Success) throw new FormatException("Could not find a PEM private key block");
            label = m.Groups[1].Value;
            if (label is not ("PRIVATE KEY" or "ENCRYPTED PRIVATE KEY"))
            {
                if (label.EndsWith(" PRIVATE KEY", StringComparison.Ordinal)) throw new SdppException("Expected an Ed25519 private key");
                throw new FormatException($"Unsupported PEM block '{label}'");
            }
            var body = Regex.Replace(m.Groups[2].Value, @"\s", "");
            der = Convert.FromBase64String(body);
            if (label == "ENCRYPTED PRIVATE KEY")
            {
                if (secret is null) throw new SdppException("This private key is encrypted; a passphrase is required");
                der = Decrypt(der, secret);
            }
            return FromPkcs8(der);
        }
        catch (SdppException) { throw; }
        catch (Exception ex) when (ex is FormatException or AsnContentException or CryptographicException or ArgumentException)
        {
            throw new SdppException($"Cannot load private key (wrong passphrase or unsupported key file): {ex.Message}", ex);
        }
    }

    private static PrivateKey FromPkcs8(byte[] der)
    {
        var outer = new AsnReader(der, AsnEncodingRules.BER);
        var seq = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        var version = seq.ReadInteger();
        if (version != 0 && version != 1) throw new FormatException("Unsupported PKCS#8 version");
        var alg = seq.ReadSequence();
        var oid = alg.ReadObjectIdentifier();
        if (oid != Ed25519Oid) throw new SdppException("Expected an Ed25519 private key");
        if (alg.HasData) throw new FormatException("Unexpected Ed25519 algorithm parameters");
        var inner = new AsnReader(seq.ReadOctetString(), AsnEncodingRules.BER);
        var seed = inner.ReadOctetString();
        inner.ThrowIfNotEmpty();
        if (seed.Length != 32) throw new FormatException("Invalid Ed25519 private key length");
        // Optional attributes [0] and public key [1] are accepted and ignored.
        while (seq.HasData) seq.ReadEncodedValue();
        return new PrivateKey(seed);
    }

    private static byte[] Decrypt(byte[] der, byte[] secret)
    {
        var outer = new AsnReader(der, AsnEncodingRules.BER);
        var info = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        var alg = info.ReadSequence();
        if (alg.ReadObjectIdentifier() != Pbes2Oid) throw new FormatException("Unsupported key encryption (expected PBES2)");
        var pbes2 = alg.ReadSequence();
        var kdf = pbes2.ReadSequence();
        if (kdf.ReadObjectIdentifier() != Pbkdf2Oid) throw new FormatException("Unsupported key derivation (expected PBKDF2)");
        var kp = kdf.ReadSequence();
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
                "1.2.840.113549.2.7" => HashAlgorithmName.SHA1,
                "1.2.840.113549.2.9" => HashAlgorithmName.SHA256,
                _ => throw new FormatException("Unsupported PBKDF2 PRF"),
            };
            if (p.HasData) p.ReadNull();
        }
        kp.ThrowIfNotEmpty();
        var enc = pbes2.ReadSequence();
        var size = enc.ReadObjectIdentifier() switch
        {
            "2.16.840.1.101.3.4.1.2" => 16,
            "2.16.840.1.101.3.4.1.22" => 24,
            "2.16.840.1.101.3.4.1.42" => 32,
            _ => throw new FormatException("Unsupported key cipher (expected AES-CBC)"),
        };
        var iv = enc.ReadOctetString();
        if (iv.Length != 16 || (keyLength is not null && keyLength != size)) throw new FormatException("Invalid AES-CBC parameters");
        var data = info.ReadOctetString();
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

    public static string Export(PrivateKey key, byte[]? passphrase)
    {
        var der = B.Cat(Pkcs8Prefix, key.Seed);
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
                            using (w.PushSequence()) w.WriteObjectIdentifier("1.2.840.113549.2.9");
                        }
                    }
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42");
                        w.WriteOctetString(iv);
                    }
                }
            }
            w.WriteOctetString(ciphertext);
        }
        return Pem("ENCRYPTED PRIVATE KEY", w.Encode());
    }
}
