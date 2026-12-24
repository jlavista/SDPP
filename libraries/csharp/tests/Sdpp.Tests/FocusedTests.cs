using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sdpp.Tests;

/// <summary>A test-only RFC 3161 authority (ECDSA P-256 root and timestamp signer). Never trust its root outside tests.</summary>
internal sealed class TestTsa
{
    public static readonly DateTimeOffset NotBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public const string Policy = "2.999.1";
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private long _serial = 1;

    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }
    public string RootPem => Root.ExportCertificatePem();

    public TestTsa(bool ekuCritical = true, string label = "SDPP TEST ONLY")
    {
        var rootRequest = new CertificateRequest($"CN={label} root", _rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var rootSki = new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false);
        rootRequest.CertificateExtensions.Add(rootSki);
        Root = rootRequest.CreateSelfSigned(NotBefore, NotBefore.AddYears(10));

        var leafRequest = new CertificateRequest($"CN={label} timestamp signer", _leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, ekuCritical));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(rootSki));
        using var leaf = leafRequest.Create(Root, NotBefore, NotBefore.AddYears(5), new byte[] { 0x01, 0x23, 0x45, 0x67 });
        Leaf = leaf.CopyWithPrivateKey(_leafKey);
    }

    public static long Unix(DateTime t) => new DateTimeOffset(t.ToUniversalTime()).ToUnixTimeSeconds();

    /// <summary>The earliest notAfter of the path (leaf, root).</summary>
    public long NotAfter => Math.Min(Unix(Leaf.NotAfter), Unix(Root.NotAfter));

    /// <summary>A granted TimeStampResp for a DER TimeStampReq.</summary>
    public byte[] Reply(byte[] request, long genTime, bool badNonce = false, int status = 0)
    {
        var req = new AsnReader(request, AsnEncodingRules.DER).ReadSequence();
        req.ReadInteger();
        var imprint = req.ReadSequence();
        imprint.ReadSequence();
        var hashed = imprint.ReadOctetString();
        if (req.HasData && req.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier)) req.ReadObjectIdentifier();
        BigInteger? nonce = req.HasData && req.PeekTag().HasSameClassAndValue(Asn1Tag.Integer) ? req.ReadInteger() : null;
        return Response(Token(hashed, badNonce ? nonce + 1 : nonce, genTime), status);
    }

    /// <summary>A CMS SignedData token over a TSTInfo with a SHA-512 imprint, signed with ESS signing-certificate v2.</summary>
    public byte[] Token(byte[] hashed, BigInteger? nonce, long genTime)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(1);
            w.WriteObjectIdentifier(Policy);
            using (w.PushSequence())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.3");
                    w.WriteNull();
                }
                w.WriteOctetString(hashed);
            }
            w.WriteInteger(_serial++);
            w.WriteGeneralizedTime(DateTimeOffset.FromUnixTimeSeconds(genTime), omitFractionalSeconds: true);
            if (nonce is { } n) w.WriteInteger(n);
        }
        var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), w.Encode()), detached: false);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, Leaf)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly,
        };
        var ess = new AsnWriter(AsnEncodingRules.DER);
        using (ess.PushSequence())
        using (ess.PushSequence())
        using (ess.PushSequence())
            ess.WriteOctetString(SHA256.HashData(Leaf.RawData));
        signer.SignedAttributes.Add(new AsnEncodedData("1.2.840.113549.1.9.16.2.47", ess.Encode()));
        cms.ComputeSignature(signer, silent: true);
        return cms.Encode();
    }

    public static byte[] Response(byte[] token, int status = 0)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            using (w.PushSequence()) w.WriteInteger(status);
            w.WriteEncodedValue(token);
        }
        return w.Encode();
    }
}

public class FocusedKeys
{
    private static string Pem(string label, byte[] der) => new string(PemEncoding.Write(label, der)) + "\n";

    [Fact]
    public void GeneratedKeysRoundTrip()
    {
        foreach (var (alg, size) in new[] { ("mldsa87", 2592), ("mldsa65", 1952) })
        {
            var key = Sdpp.GenerateKey(alg);
            var pub = Sdpp.PublicKey(key);
            Assert.Equal((alg, size, 32), (key.Algorithm, pub.Length, key.Seed.Length));
            Assert.Equal(alg, Sdpp.KeyAlgorithm(pub));
            var file = Sdpp.LoadKeyFile(Sdpp.ExportPrivateKey(key, "example.org", "key1"));
            Assert.Equal(("example.org", "key1"), (file.Domain, file.Selector));
            Assert.Equal(pub, Sdpp.PublicKey(file.Key));
            Assert.Equal($"v=SDPP1; a={alg}; ph={Convert.ToBase64String(SHA512.HashData(pub))}", Sdpp.DnsTxtRecord(pub));
        }
        Assert.Equal("mldsa87", Sdpp.GenerateKey().Algorithm);
        Assert.NotEqual(Sdpp.GenerateKey().Seed, Sdpp.GenerateKey().Seed);
        foreach (var bad in new[] { "mldsa44", "ed25519", "MLDSA87", "" })
            Assert.ThrowsAny<SdppException>(() => Sdpp.GenerateKey(bad));
        Assert.ThrowsAny<SdppException>(() => Sdpp.KeyAlgorithm(new byte[32]));
        Assert.Equal("v=SDPP1; a=mldsa87; ph=", Sdpp.RevocationTxtRecord());
        Assert.Equal("v=SDPP1; a=mldsa65; ph=", Sdpp.RevocationTxtRecord("mldsa65"));
        Assert.ThrowsAny<SdppException>(() => Sdpp.RevocationTxtRecord("ed25519"));
    }

    [Fact]
    public void EncryptedExportIsPbes2Sha256Aes256With600000Iterations()
    {
        var key = Sdpp.GenerateKey();
        const string passphrase = "pässwörd ✓";
        const string label = "SDPP-Domain: example.org\nSDPP-Selector: key1\n\n";
        var file = Sdpp.ExportPrivateKey(key, "example.org", "key1", passphrase);
        var other = Sdpp.ExportPrivateKey(key, "example.org", "key1", passphrase);
        Assert.StartsWith(label + "-----BEGIN ENCRYPTED PRIVATE KEY-----\n", file);
        Assert.Equal(new KeyLabel("example.org", "key1", true), Sdpp.KeyFileLabel(file));
        var pem = file[label.Length..];
        var fields = PemEncoding.Find(pem);
        var der = Convert.FromBase64String(pem[fields.Base64Data]);

        var epki = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var alg = epki.ReadSequence();
        Assert.Equal("1.2.840.113549.1.5.13", alg.ReadObjectIdentifier());
        var pbes2 = alg.ReadSequence();
        var kdf = pbes2.ReadSequence();
        Assert.Equal("1.2.840.113549.1.5.12", kdf.ReadObjectIdentifier());
        var kdfParams = kdf.ReadSequence();
        Assert.Equal(16, kdfParams.ReadOctetString().Length);
        Assert.Equal(600000, (int)kdfParams.ReadInteger());
        if (kdfParams.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) Assert.Equal(32, (int)kdfParams.ReadInteger());
        var prf = kdfParams.ReadSequence();
        Assert.Equal("1.2.840.113549.2.9", prf.ReadObjectIdentifier());
        var scheme = pbes2.ReadSequence();
        Assert.Equal("2.16.840.1.101.3.4.1.42", scheme.ReadObjectIdentifier());
        Assert.Equal(16, scheme.ReadOctetString().Length);
        Assert.NotEmpty(epki.ReadOctetString());
        Assert.False(epki.HasData);
        Assert.NotEqual(file, other);

        // .NET's own PKCS#8 reader decrypts it to the seed-only form.
        var info = Pkcs8PrivateKeyInfo.DecryptAndDecode(passphrase, der, out _);
        Assert.Equal("2.16.840.1.101.3.4.3.19", info.AlgorithmId.Value);
        Assert.Equal(new byte[] { 0x80, 0x20 }.Concat(key.Seed).ToArray(), info.PrivateKeyBytes.ToArray());

        var loaded = Sdpp.LoadKeyFile(file, passphrase);
        Assert.Equal(("example.org", "key1"), (loaded.Domain, loaded.Selector));
        Assert.Equal(key.Seed, loaded.Key.Seed);
        Assert.Equal(key.Seed, Sdpp.LoadKeyFile(Encoding.ASCII.GetBytes(file), Encoding.UTF8.GetBytes(passphrase)).Key.Seed);
        Assert.Contains("wrong passphrase", Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadKeyFile(file, "wrong")).Message);
        Assert.Contains("passphrase is required", Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadKeyFile(file)).Message);
        Assert.Contains("nonempty", Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadKeyFile(file, "")).Message);
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.ExportPrivateKey(key, "example.org", "key1", ""));
        foreach (var (domain, selector) in new[] { ("", "key1"), ("example.org", ""), ("Example.org", "key1"), ("example.org\nX", "key1") })
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.ExportPrivateKey(key, domain, selector));
    }

    [Fact]
    public void DotNetKeyFormsSeedLoadsExpandedOnlyRefused()
    {
        foreach (var (alg, mldsa) in new[] { ("mldsa87", MLDsaAlgorithm.MLDsa87), ("mldsa65", MLDsaAlgorithm.MLDsa65) })
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            using var fromSeed = MLDsa.ImportMLDsaPrivateSeed(mldsa, seed);
            var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes192Cbc, HashAlgorithmName.SHA256, 2048);
            Assert.Equal(seed, Sdpp.LoadPrivateKey(Pem("PRIVATE KEY", fromSeed.ExportPkcs8PrivateKey())).Seed);
            var encrypted = Pem("ENCRYPTED PRIVATE KEY", fromSeed.ExportEncryptedPkcs8PrivateKey("pw", pbe));
            var key = Sdpp.LoadPrivateKey(encrypted, "pw");
            Assert.Equal(alg, key.Algorithm);
            Assert.Equal(seed, key.Seed);

            using var expanded = MLDsa.ImportMLDsaPrivateKey(mldsa, fromSeed.ExportMLDsaPrivateKey());
            var plain = Pem("PRIVATE KEY", expanded.ExportPkcs8PrivateKey());
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey(plain));
            var hidden = Pem("ENCRYPTED PRIVATE KEY", expanded.ExportEncryptedPkcs8PrivateKey("pw", pbe));
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey(hidden, "pw"));

            // PBES1/PKCS#12 encryption is not PBES2.
            var legacy = new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 2048);
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey(Pem("ENCRYPTED PRIVATE KEY", fromSeed.ExportEncryptedPkcs8PrivateKey("pw", legacy)), "pw"));
        }
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey(RandomNumberGenerator.GetBytes(32)));
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey("not a key"));
    }
}

public class FocusedSigning
{
    private static Answer Any(string _) => Fx.Secure;

    [SkippableFact]
    public void CoSignaturesUpToSixteenRecordsWithDistinctOwners()
    {
        var content = Fx.Content;
        var sidecar = Fx.Sidecar;
        for (var i = 2; i <= 16; i++)
            sidecar = Sdpp.SignDetached(content, "example.org", $"key{i}", Fx.Key, time: Fx.T + i, existingSidecar: sidecar);
        Assert.Equal(16, Sdpp.ParseSidecar(sidecar).Count);
        Assert.StartsWith(Fx.RecordLine + "\n", Encoding.ASCII.GetString(sidecar));
        var net = new Net { Dns = Any };
        var report = net.Verify(content, sidecar);
        Assert.Equal(Enumerable.Repeat(Sdpp.VerifiedDnssec, 16), report.Records.Select(r => r.Status));
        Assert.Equal(16, report.KeyLookups);
        Assert.Equal(Enumerable.Range(1, 16).Select(i => $"key{i}._sdpp.example.org"), net.Names);

        var before = (byte[])sidecar.Clone();
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.SignDetached(content, "example.org", "key17", Fx.Key, existingSidecar: sidecar));
        Assert.Equal(before, sidecar);

        // A co-signature with the other algorithm.
        var mixed = Sdpp.SignDetached(content, "example.org", "key2", Fx.KeyOf("mldsa65-detached-source"), time: Fx.T, existingSidecar: Fx.Sidecar);
        var key2 = Fx.Vector("mldsa65-detached-source").S("dns_txt");
        var both = new Net { Dns = name => new Answer(new[] { name.StartsWith("key2.") ? key2 : Fx.Ref.S("dns_txt") }, "secure") }.Verify(content, mixed);
        Assert.Equal(new[] { ("mldsa87", Sdpp.VerifiedDnssec), ("mldsa65", Sdpp.VerifiedDnssec) }, both.Records.Select(r => (r.Algorithm!, r.Status)));
    }

    [SkippableFact]
    public void SourceTimeAndDeterministicOptions()
    {
        var content = Fx.Content;
        var key = Fx.Key;
        var record = Sdpp.ParseRecord(Sdpp.ParseSidecar(Sdpp.SignDetached(content, "example.org", "key1", key, "https://example.org/a?b=c#d")).Single());
        Assert.Equal("https://example.org/a?b=c#d", record.Source);
        Assert.InRange(record.Time, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 300, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 5);
        foreach (var bad in new[] { "ftp://example.org/x", "example.org/x", "https://example.org/a b", "https://example.org/" + new string('a', 2030) })
            Assert.ThrowsAny<SdppException>(() => Sdpp.SignDetached(content, "example.org", "key1", key, bad));
        Assert.ThrowsAny<SdppException>(() => Sdpp.SignDetached(content, "Example.org", "key1", key));
        Assert.ThrowsAny<SdppException>(() => Sdpp.SignDetached(content, "example.org", "key_1", key));

        var png = Fx.Sample("sample.png");
        Assert.Throws<SdppUnsupportedException>(() => Sdpp.SignEmbedded(png, "example.org", "key1", key, deterministic: true));
        Assert.Throws<SdppUnsupportedException>(() => Sdpp.SignFile(png, "example.org", "key1", key, deterministic: true));
        Assert.Throws<SdppUnsupportedException>(() => Sdpp.SignFolder(AppContext.BaseDirectory, "example.org", "key1", key, deterministic: true));
    }

    [SkippableFact]
    public void SignFileFallsBackToSidecar()
    {
        var png = Fx.Sample("sample.png");
        var embedded = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, time: Fx.T);
        Assert.Equal(("embedded", (string?)"png", (byte[]?)null), (embedded.Mode, embedded.Format, embedded.Sidecar));
        Assert.Equal(png, Sdpp.StripEmbedded(embedded.File));
        var detached = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, embed: false, time: Fx.T);
        Assert.Equal(("detached", (string?)null), (detached.Mode, detached.Format));
        Assert.Equal(png, detached.File);
        var unknown = new byte[1000];
        var other = Sdpp.SignFile(unknown, "example.org", "key1", Fx.Key, time: Fx.T, filename: "data.bin");
        Assert.Equal("detached", other.Mode);
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(unknown, other.Sidecar).Records.Single().Status);
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(png, detached.Sidecar).Records.Single().Status);
    }

    [SkippableFact]
    public void JpegPayloadSpansAdjacentApp15Segments()
    {
        var jpeg = Fx.Sample("sample.jpg");
        var signed = jpeg;
        for (var i = 0; i < 7; i++) signed = Sdpp.SignEmbedded(signed, "example.org", "key1", Fx.Key, time: Fx.T + i);
        var payload = Sdpp.ExtractEmbedded(signed)!.Payload!;
        Assert.Equal(7, Sdpp.ParseSidecar(payload).Count);
        Assert.True(payload.Length > 65526);

        var segments = new List<(int Offset, int Length, byte[] Data)>();
        for (var at = 2; signed[at] == 0xFF && signed[at + 1] != 0xDA;)
        {
            var length = (signed[at + 2] << 8) | signed[at + 3];
            if (signed[at + 1] == 0xEF && Encoding.ASCII.GetString(signed, at + 4, 5) == "SDPP\0")
                segments.Add((at, length, signed[(at + 4)..(at + 2 + length)]));
            at += 2 + length;
        }
        Assert.Equal(2, segments.Count);
        Assert.Equal(65535, segments[0].Length);
        Assert.Equal(segments[0].Offset + 2 + 65535, segments[1].Offset);
        Assert.Equal(new byte[] { 1, 2 }, segments.Select(s => s.Data[5]));
        Assert.Equal(new byte[] { 2, 2 }, segments.Select(s => s.Data[6]));
        Assert.Equal(65526, segments[0].Data.Length - 7);
        Assert.Equal(payload, segments.SelectMany(s => s.Data[7..]).ToArray());
        Assert.Equal(jpeg, Sdpp.StripEmbedded(signed));
        Assert.Equal(Enumerable.Repeat(Sdpp.VerifiedDnssec, 7), Net.Secure().Verify(signed).Records.Select(r => r.Status));
    }

    [SkippableFact]
    public void SignFolderSignsOnceDropsStaleAndRemovesRedundantSidecars()
    {
        var dir = Fx.Scratch("folder");
        try
        {
            var png = Fx.Sample("sample.png");
            File.WriteAllBytes(Path.Combine(dir, "a.png"), png);
            File.WriteAllText(Path.Combine(dir, "notes.txt"), "hello\n");
            Directory.CreateDirectory(Path.Combine(dir, ".hidden"));
            File.WriteAllText(Path.Combine(dir, ".hidden", "x.txt"), "not signed");
            Directory.CreateDirectory(Path.Combine(dir, "sub"));
            File.WriteAllBytes(Path.Combine(dir, "sub", "c.png"), png);
            File.WriteAllBytes(Path.Combine(dir, "sub", "c.png.sdpp"), Sdpp.SignDetached(png, "example.org", "key1", Fx.Key, time: Fx.T - 10));
            File.WriteAllBytes(Path.Combine(dir, "sub", "d.txt"), Encoding.ASCII.GetBytes("new text"));
            File.WriteAllBytes(Path.Combine(dir, "sub", "d.txt.sdpp"), Sdpp.SignDetached(Encoding.ASCII.GetBytes("old text"), "example.org", "key1", Fx.Key, time: Fx.T - 10));
            var warnings = new List<string>();

            var written = Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T, warn: warnings.Add);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(File.GetUnixFileMode(Path.Combine(dir, "notes.txt")), File.GetUnixFileMode(Path.Combine(dir, "notes.txt.sdpp")));
            Assert.Equal(new[] { "a.png", "notes.txt.sdpp", Path.Combine("sub", "c.png"), Path.Combine("sub", "d.txt.sdpp") },
                written.Select(p => Path.GetRelativePath(dir, p)));
            Assert.Empty(warnings);
            Assert.False(File.Exists(Path.Combine(dir, "sub", "c.png.sdpp")));
            Assert.False(File.Exists(Path.Combine(dir, ".hidden", "x.txt.sdpp")));
            var d = Net.Secure().Verify(File.ReadAllBytes(Path.Combine(dir, "sub", "d.txt")), File.ReadAllBytes(Path.Combine(dir, "sub", "d.txt.sdpp")));
            Assert.Equal(new[] { (Sdpp.VerifiedDnssec, (long?)Fx.T) }, d.Records.Select(r => (r.Status, r.Time)));
            Assert.True(Sdpp.IsVerified(Net.Secure().Verify(File.ReadAllBytes(Path.Combine(dir, "a.png")))));

            Assert.Empty(Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T + 1, warn: warnings.Add));
            File.WriteAllText(Path.Combine(dir, "notes.txt"), "changed\n");
            Assert.Equal(new[] { Path.Combine(dir, "notes.txt.sdpp") }, Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T + 2));
            Assert.Single(Sdpp.ParseSidecar(File.ReadAllBytes(Path.Combine(dir, "notes.txt.sdpp"))));
        }
        finally { Directory.Delete(dir, true); }
    }

    // An unsigned PNG whose sidecar holds one current detached record from another signer (other.example / k).
    private static (string Dir, string File, byte[] Png, byte[] Other) CoSignerFolder()
    {
        var dir = Fx.Scratch("cosign");
        var png = Fx.Sample("sample.png");
        var file = Path.Combine(dir, "a.png");
        File.WriteAllBytes(file, png);
        var other = Sdpp.SignDetached(png, "other.example", "k", Fx.Key, time: Fx.T);
        File.WriteAllBytes(file + ".sdpp", other);
        return (dir, file, png, other);
    }

    [SkippableFact]
    public void SignFolderCoSignsInAnotherSignersSidecar()
    {
        var (dir, file, png, other) = CoSignerFolder();
        try
        {
            var warnings = new List<string>();
            Assert.Equal(new[] { file + ".sdpp" }, Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T, warn: warnings.Add));
            Assert.Equal(png, File.ReadAllBytes(file));
            var sidecar = File.ReadAllBytes(file + ".sdpp");
            var lines = Sdpp.ParseSidecar(sidecar);
            Assert.Equal(2, lines.Count);
            Assert.Equal(Encoding.ASCII.GetString(other), lines[0] + "\n");
            Assert.Contains("; d=example.org; s=key1; ", lines[1]);
            Assert.Contains("a.png.sdpp", Assert.Single(warnings));
            var net = new Net { Dns = name => name == Fx.Ref.S("dns_owner") || name == "k._sdpp.other.example" ? Fx.Secure : Fx.Empty };
            Assert.Equal(new[] { Sdpp.VerifiedDnssec, Sdpp.VerifiedDnssec }, net.Verify(png, sidecar).Records.Select(r => r.Status));
        }
        finally { Directory.Delete(dir, true); }
    }

    [SkippableFact]
    public void SignFolderRerunWritesNothingAndIsSilent()
    {
        var (dir, file, png, _) = CoSignerFolder();
        try
        {
            Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T, warn: _ => { });
            var sidecar = File.ReadAllBytes(file + ".sdpp");
            var warnings = new List<string>();
            Assert.Empty(Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T + 1, warn: warnings.Add));
            Assert.Empty(warnings);
            Assert.Equal(png, File.ReadAllBytes(file));
            Assert.Equal(sidecar, File.ReadAllBytes(file + ".sdpp"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [SkippableFact]
    public void SignFolderWithoutEmbedSkipsOurEmbeddedRecord()
    {
        var dir = Fx.Scratch("embedded-skip");
        try
        {
            var file = Path.Combine(dir, "a.png");
            var signed = Sdpp.SignEmbedded(Fx.Sample("sample.png"), "example.org", "key1", Fx.Key, time: Fx.T);
            File.WriteAllBytes(file, signed);
            var warnings = new List<string>();
            Assert.Empty(Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, embed: false, time: Fx.T + 1, warn: warnings.Add));
            Assert.Empty(warnings);
            Assert.False(File.Exists(file + ".sdpp"));
            Assert.Equal(signed, File.ReadAllBytes(file));
        }
        finally { Directory.Delete(dir, true); }
    }

    [SkippableFact]
    public void SignFolderMovesOurSidecarRecordIntoTheFile()
    {
        var dir = Fx.Scratch("move");
        try
        {
            var png = Fx.Sample("sample.png");
            var file = Path.Combine(dir, "a.png");
            File.WriteAllBytes(file, png);
            File.WriteAllBytes(file + ".sdpp", Sdpp.SignDetached(png, "example.org", "key1", Fx.Key, time: Fx.T));
            var warnings = new List<string>();
            Assert.Equal(new[] { file }, Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T + 1, warn: warnings.Add));
            Assert.Empty(warnings);
            Assert.False(File.Exists(file + ".sdpp"));
            var signed = File.ReadAllBytes(file);
            Assert.Equal(png, Sdpp.StripEmbedded(signed, "a.png"));
            var report = Net.Secure().Verify(signed, null, "a.png");
            var result = Assert.Single(report.Records);
            Assert.Equal(("png", Sdpp.VerifiedDnssec, (long?)(Fx.T + 1)), (report.Binding, result.Status, result.Time));
        }
        finally { Directory.Delete(dir, true); }
    }
}

public class FocusedVerify
{
    private static void AssertUnsigned(byte[] data, string? filename, string binding, string reason)
    {
        var net = new Net();
        var report = net.Verify(data, filename: filename);
        var result = report.Records.Single();
        Assert.Equal((binding, Sdpp.Unsigned, reason), (report.Binding, result.Status, result.Reason));
        Assert.Equal((0, 0), (report.KeyLookups, report.HttpsLookups));
        Assert.Empty(net.Names);
        Assert.Empty(net.Fetches);
        Assert.Empty(Sdpp.VerifyOffline(data, filename: filename));
    }

    // API.md 4: `binding` is the detected format, also for an unsigned file; `detached` only for a sidecar or an unsupported file.
    [Fact]
    public void UnsignedFileReportsItsFormatOrDetached()
    {
        var png = Fx.Sample("sample.png");
        AssertUnsigned(png, "sample.png", "png", "No embedded signature found");
        AssertUnsigned(png, null, "png", "No embedded signature found");
        var bin = new byte[] { 0x00, 0x01, 0x02, 0x03, 0xfe, 0xff };
        AssertUnsigned(bin, "data.bin", "detached", "No detached signature supplied");
        AssertUnsigned(bin, null, "detached", "No detached signature supplied");
        // A sidecar makes the binding detached even for a supported format.
        var withSidecar = new Net().Verify(png, Fx.Line("v=SDPP1; malformed"), "sample.png");
        Assert.Equal(("detached", Sdpp.Invalid), (withSidecar.Binding, withSidecar.Records.Single().Status));
    }

    [SkippableFact]
    public void UnsignedEmbeddedVectorsReportTheirFormat()
    {
        var cases = Fx.EmbeddedCases.Where(c => c.Has("unsigned_base64")).ToList();
        Assert.Equal(Sdpp.SupportedFormats.Order(), cases.Select(c => c.S("binding")).Distinct().Order());
        foreach (var c in cases)
            AssertUnsigned(Convert.FromBase64String(c.S("unsigned_base64")), c.S("filename"), c.S("binding"), "No embedded signature found");
    }

    // API.md 4: a malformed block (Invalid) and a signed file outside its profile (Unable to verify) keep the detected format.
    [SkippableFact]
    public void FileLevelFailuresReportTheDetectedFormat()
    {
        var net = new Net();
        var png = Fx.Sample("sample.png");
        var signed = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T);
        var chunk = signed[(png.Length - 12)..^12]; // the sdPP chunk goes just before the 12-octet IEND chunk
        byte[] twice = [.. signed[..^12], .. chunk, .. signed[^12..]];
        var report = net.Verify(twice, null, "a.png");
        var result = Assert.Single(report.Records);
        Assert.Equal(("png", Sdpp.Invalid, (string?)null), (report.Binding, result.Status, result.Algorithm));
        Assert.Contains("Multiple SDPP chunks", result.Reason);
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.VerifyOffline(twice, null, "a.png"));

        var pdf = Fx.EmbeddedCases.First(c => c.S("id") == "pdf");
        var signedPdf = Convert.FromBase64String(pdf.S("signed_base64"));
        var at = Array.IndexOf(signedPdf, (byte)'\n') + 1;
        byte[] encrypted = [.. signedPdf[..at], .. Encoding.ASCII.GetBytes("%/Encrypt\n"), .. signedPdf[at..]];
        report = net.Verify(encrypted, null, pdf.Str("filename"));
        result = Assert.Single(report.Records);
        Assert.Equal(("pdf", Sdpp.UnableToVerify, (string?)null), (report.Binding, result.Status, result.Algorithm));
        Assert.Contains("outside the supported profile", result.Reason);
        Assert.Throws<SdppUnsupportedProfileException>(() => Sdpp.VerifyOffline(encrypted, null, pdf.Str("filename")));
        Assert.Equal((0, 0), (report.KeyLookups, report.HttpsLookups));
        Assert.Empty(net.Names);
    }

    [SkippableFact]
    public void UnsignedAndIsVerified()
    {
        var net = Net.Secure();
        var report = net.Verify(Fx.Content);
        Assert.Equal(("detached", Sdpp.Unsigned, 0), (report.Binding, report.Records.Single().Status, report.KeyLookups));
        Assert.False(Sdpp.IsVerified(report));
        Assert.Empty(net.Names);

        var two = Sdpp.SignDetached(Fx.Content, "example.org", "other", Fx.Key, time: Fx.T, existingSidecar: Fx.Sidecar);
        var mixed = Net.Secure().Verify(Fx.Content, two);
        Assert.Equal(new[] { Sdpp.VerifiedDnssec, Sdpp.UnableToVerify }, mixed.Records.Select(r => r.Status));
        Assert.False(Sdpp.IsVerified(mixed));
        Assert.True(Sdpp.IsVerified(Net.Secure().Verify(Fx.Content, Fx.Sidecar)));
    }

    [SkippableFact]
    public void PolicyAndOptions()
    {
        var net = Net.Secure();
        var refused = net.Verify(Fx.Content, Fx.Sidecar, algorithms: new[] { "mldsa65" }).Records.Single();
        Assert.Equal(Sdpp.UnableToVerify, refused.Status);
        Assert.Contains("policy", refused.Reason);
        Assert.Equal("mldsa87", refused.Algorithm);
        Assert.Empty(net.Names);
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(Fx.Content, Fx.Sidecar, algorithms: Array.Empty<string>()).Records.Single().Status);
        Assert.ThrowsAny<SdppException>(() => Net.Secure().Verify(Fx.Content, Fx.Sidecar, algorithms: new[] { "ed25519" }));
        Assert.ThrowsAny<SdppException>(() => Sdpp.Verify(Fx.Content, Fx.Sidecar, resolver: "example", lookupTxt: Fx.SecureLookup));
    }

    [SkippableFact]
    public void RevocationLineFromRevocationTxtRecord()
    {
        foreach (var alg in Sdpp.Algorithms)
        {
            var revoked = new Net { Dns = _ => new Answer(new[] { Sdpp.RevocationTxtRecord(alg) }, "secure") }.Verify(Fx.Content, Fx.Sidecar);
            Assert.Equal(Sdpp.Revoked, revoked.Records.Single().Status);
        }
    }

    [SkippableFact]
    public void OfflineVerification()
    {
        var offline = Sdpp.VerifyOffline(Fx.Content, Fx.Sidecar).Single();
        Assert.True(offline.Valid);
        var other = Sdpp.VerifyOffline(Encoding.ASCII.GetBytes("other"), Fx.Sidecar).Single();
        Assert.False(other.Valid);
        Assert.Contains("digest", other.Reason);
        Assert.Empty(Sdpp.VerifyOffline(Fx.Content));
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.VerifyOffline(Fx.Content, Encoding.ASCII.GetBytes(Fx.RecordLine)));
    }
}

public class FocusedTimestamps
{
    private static readonly TestTsa Tsa = new();

    private static Result Check(byte[] content, byte[] sidecar, TsaRoots roots) => Net.Secure().Verify(content, sidecar, roots: roots).Records.Single();

    [SkippableFact]
    public void RequestIsDerV1Sha512WithNonce()
    {
        var signature = Sdpp.ParseRecord(Fx.RecordLine).Signature;
        var request = Sdpp.TimestampRequest(Fx.Sidecar);
        var r = new AsnReader(request, AsnEncodingRules.DER).ReadSequence();
        Assert.Equal(1, (int)r.ReadInteger());
        var imprint = r.ReadSequence();
        var alg = imprint.ReadSequence();
        Assert.Equal("2.16.840.1.101.3.4.2.3", alg.ReadObjectIdentifier());
        alg.ReadNull();
        Assert.Equal(SHA512.HashData(signature), imprint.ReadOctetString());
        var nonce = r.ReadInteger();
        Assert.True(nonce.Sign > 0 && nonce.GetByteCount(isUnsigned: true) <= 16);
        Assert.True(r.ReadBoolean());
        Assert.False(r.HasData);
        Assert.NotEqual(request, Sdpp.TimestampRequest(Fx.Sidecar, Sdpp.LastRecord));

        foreach (var bad in new[] { "0", "2", "-1", "x" })
            Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(Fx.Sidecar, bad));
        Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(Fx.Sidecar, renew: true));
        Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(Encoding.ASCII.GetBytes("v=1; a=mldsa87\n")));
        var forged = Fx.Line(Sdpp.ParseRecord(Fx.RecordLine).Unsigned + Convert.ToBase64String(new byte[4627]));
        Assert.Contains("invalid signature", Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(forged)).Message);
        Assert.ThrowsAny<SdppException>(() => Sdpp.FetchTimestamp("ftp://timestamp.example/", request));
        Assert.ThrowsAny<SdppException>(() => Sdpp.FetchTimestamp("file:///c:/x", request));
    }

    [SkippableFact]
    public void DirectRenewalBackdatedRenewalAndLimit()
    {
        TsaRoots roots = Tsa.RootPem;
        var signature = Sdpp.ParseRecord(Fx.RecordLine).Signature;
        var request = Sdpp.TimestampRequest(Fx.Sidecar);
        var direct = Sdpp.TimestampAttach(Fx.Sidecar, request, Tsa.Reply(request, Fx.T + 60), roots);
        var token = Convert.FromBase64String(Sdpp.ParseRecord(Sdpp.ParseSidecar(direct).Single()).TimestampTokens.Single());
        var proof = Sdpp.VerifyTimestamp(token, signature, roots);
        Assert.Equal((Fx.T + 60, "Common Name: SDPP TEST ONLY timestamp signer", Tsa.NotAfter), (proof.Time, proof.Authority, proof.NotAfter));
        var e = Check(Fx.Content, direct, roots).TimeEvidence!;
        Assert.Equal(("trusted", 1, (long?)(Fx.T + 60), (long?)null, (long?)Tsa.NotAfter), (e.Status, e.Tokens, e.TrustedTime, e.RenewedTime, e.RenewBefore));
        Assert.Equal("absent", Check(Fx.Content, Fx.Sidecar, roots).TimeEvidence!.Status);

        var renewRequest = Sdpp.TimestampRequest(direct, renew: true);
        var renewed = Sdpp.TimestampAttach(direct, renewRequest, Tsa.Reply(renewRequest, Fx.T + 120), roots);
        e = Check(Fx.Content, renewed, roots).TimeEvidence!;
        Assert.Equal(("trusted", 2, (long?)(Fx.T + 60), (long?)(Fx.T + 120)), (e.Status, e.Tokens, e.TrustedTime, e.RenewedTime));
        Assert.Equal(e.Authority, e.RenewedAuthority);
        Assert.Empty(e.Warnings);

        // A renewal earlier than its target is ignored with a warning, never Invalid.
        var backRequest = Sdpp.TimestampRequest(renewed, renew: true);
        var backReply = Tsa.Reply(backRequest, Fx.T + 30);
        Assert.Throws<SdppEvidenceException>(() => Sdpp.TimestampAttach(Fx.Sidecar, backRequest, backReply, roots));
        var backdated = Sdpp.TimestampAttach(renewed, backRequest, backReply, roots);
        var b = Check(Fx.Content, backdated, roots);
        Assert.Equal(Sdpp.VerifiedDnssec, b.Status);
        Assert.Equal(("trusted", 3, (long?)(Fx.T + 120)), (b.TimeEvidence!.Status, b.TimeEvidence.Tokens, b.TimeEvidence.RenewedTime));
        Assert.Contains(b.TimeEvidence.Warnings, w => w.Contains("earlier", StringComparison.Ordinal));

        // Two more direct tokens reach the limit of four.
        var thirdRequest = Sdpp.TimestampRequest(renewed);
        var full = Sdpp.TimestampAttach(renewed, thirdRequest, Tsa.Reply(thirdRequest, Fx.T + 90), roots, renew: false);
        var fourthRequest = Sdpp.TimestampRequest(full);
        full = Sdpp.TimestampAttach(full, fourthRequest, Tsa.Reply(fourthRequest, Fx.T + 100), roots);
        Assert.Equal(4, Sdpp.ParseRecord(Sdpp.ParseSidecar(full).Single()).TimestampTokens.Count);
        Assert.Contains("four", Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(full)).Message);
        e = Check(Fx.Content, full, roots).TimeEvidence!;
        Assert.Equal(("trusted", 4, (long?)(Fx.T + 60), (long?)(Fx.T + 120)), (e.Status, e.Tokens, e.TrustedTime, e.RenewedTime));
        Assert.Equal(Sdpp.Invalid, Check(Fx.Content, Fx.Line(Fx.RecordLine + string.Concat(Enumerable.Repeat("; tst=" + Convert.ToBase64String(token), 5))), roots).Status);
    }

    [SkippableFact]
    public void AttachRejectsBadEvidenceAndLeavesInputUnchanged()
    {
        TsaRoots roots = Tsa.RootPem;
        var sidecar = Fx.Sidecar;
        var before = (byte[])sidecar.Clone();
        var request = Sdpp.TimestampRequest(sidecar);
        var otherRequest = Sdpp.TimestampRequest(sidecar);
        var untrusted = new TestTsa();
        var weak = new TestTsa(ekuCritical: false);
        var cases = new (string Name, Func<byte[]> Attach)[]
        {
            ("nonce", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, Fx.T + 60, badNonce: true), roots)),
            ("other request", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(otherRequest, Fx.T + 60), roots)),
            ("rejection", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, Fx.T + 60, status: 2), roots)),
            ("untrusted root", () => Sdpp.TimestampAttach(sidecar, request, untrusted.Reply(request, Fx.T + 60), roots)),
            ("public roots", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, Fx.T + 60), Sdpp.PublicRoots)),
            ("non-critical EKU", () => Sdpp.TimestampAttach(sidecar, request, weak.Reply(request, Fx.T + 60), weak.RootPem)),
            ("after notAfter", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, Tsa.NotAfter + 60), roots)),
            ("before notBefore", () => Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, TestTsa.NotBefore.ToUnixTimeSeconds() - 60), roots)),
        };
        foreach (var (name, attach) in cases)
        {
            var ex = Xunit.Record.Exception(attach);
            Assert.True(ex is SdppEvidenceException, $"{name}: {ex?.GetType().Name ?? "accepted"} {ex?.Message}");
        }
        Assert.Equal(before, sidecar);
        Assert.NotEmpty(Sdpp.TimestampAttach(sidecar, request, Tsa.Reply(request, Fx.T + 60), roots));
    }

    [SkippableFact]
    public void EmbeddedPngTimestamp()
    {
        TsaRoots roots = Tsa.RootPem;
        var png = Fx.Sample("sample.png");
        var signed = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T);
        signed = Sdpp.SignEmbedded(signed, "example.org", "key1", Fx.Key, time: Fx.T + 1);
        var request = Sdpp.TimestampRequest(signed, Sdpp.LastRecord, "a.png");
        var stamped = Sdpp.TimestampAttach(signed, request, Tsa.Reply(request, Fx.T + 60), roots, Sdpp.LastRecord, "a.png");
        Assert.Equal(png, Sdpp.StripEmbedded(stamped));
        var report = Net.Secure().Verify(stamped, null, "a.png", roots);
        Assert.Equal(new[] { ("absent", (long?)null), ("trusted", (long?)(Fx.T + 60)) },
            report.Records.Select(r => (r.TimeEvidence!.Status, r.TimeEvidence.TrustedTime)));
        Assert.True(Sdpp.IsVerified(report));
    }

    [Fact]
    public void BundledPublicRoots()
    {
        var subjects = Sdpp.LoadTsaRoots(Sdpp.PublicTsaRootsPem).Certificates.Select(c => c.Subject).ToList();
        Assert.Contains(subjects, s => s.Contains("CN=DigiCert Trusted Root G4", StringComparison.Ordinal));
        Assert.Contains(subjects, s => s.Contains("CN=USERTrust RSA Certification Authority", StringComparison.Ordinal));
        Assert.Equal(new[] { "http://timestamp.digicert.com", "https://timestamp.sectigo.com" }, Sdpp.DefaultTsaUrls);
        Assert.ThrowsAny<SdppException>(() => Sdpp.LoadTsaRoots("no certificates"));
    }
}

/// <summary>
/// DNSSEC algorithm 15 (Ed25519, RFC 8080) in the NSEC3 opt-out check. Ed25519 is not an SDPP signature algorithm, so the
/// SDPP vectors never reach this code.
/// </summary>
public class FocusedDnssec
{
    private static byte[] Be(long value, int size) => Enumerable.Range(0, size).Select(i => (byte)(value >> (8 * (size - 1 - i)))).ToArray();

    [Theory]
    [InlineData("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
    [InlineData("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
    [InlineData("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
    public void Ed25519VerifiesRfc8032Section71Tests1To3(string publicKey, string message, string signature)
    {
        byte[] pk = Convert.FromHexString(publicKey), msg = Convert.FromHexString(message), sig = Convert.FromHexString(signature);
        Assert.True(Ed25519.Verify(pk, sig, msg));
        foreach (var (bytes, index) in new[] { (sig, 0), (sig, 32), (sig, 63), (pk, 0), (msg, 0) })
        {
            if (index >= bytes.Length) continue;
            bytes[index] ^= 0x01;
            Assert.False(Ed25519.Verify(pk, sig, msg));
            bytes[index] ^= 0x01;
        }
        Assert.False(Ed25519.Verify(pk, sig[..63], msg));
        Assert.True(Ed25519.Verify(pk, sig, msg));
    }

    // RFC 8080 section 6.1 as corrected by verified Errata 4935: the published RRSIGs omit the algorithm and count 3 labels.
    [Theory]
    [InlineData("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", 3613,
        "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==")]
    [InlineData("zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=", 35217,
        "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==")]
    public void Rfc8080ExampleValidatesThroughTheRrsigCheck(string publicKey, int keyTag, string signature)
    {
        const long inception = 1438207200, expiration = 1440021600;
        var owner = DnsWireName.FromText("example.com.");
        var mx = new DnsRecord
        {
            Name = owner, Type = 15, Class = 1, Ttl = 3600,
            Rdata = [0, 10, .. DnsWireName.FromText("mail.example.com.").CanonicalWire()],
        };
        var dnskey = new DnsRecord
        {
            Name = owner, Type = DnsMessage.DNSKEY, Class = 1, Ttl = 3600,
            Rdata = [0x01, 0x01, 3, 15, .. Convert.FromBase64String(publicKey)],
        };
        bool Check(byte[] sig, long now, int tag) => Doh.ValidateRrsig(mx, new DnsRecord
        {
            Name = owner, Type = DnsMessage.RRSIG, Class = 1, Ttl = 3600, Signer = owner, Covers = 15,
            Rdata = [0, 15, 15, 2, .. Be(3600, 4), .. Be(expiration, 4), .. Be(inception, 4), .. Be(tag, 2), .. owner.CanonicalWire(), .. sig],
        }, new List<DnsRecord> { dnskey }, now);

        var good = Convert.FromBase64String(signature);
        Assert.True(Check(good, 1439000000, keyTag));
        Assert.True(Check(good, inception, keyTag));
        Assert.True(Check(good, expiration, keyTag));
        Assert.False(Check(good, inception - 1, keyTag));
        Assert.False(Check(good, expiration + 1, keyTag));
        Assert.False(Check(good, 1439000000, keyTag ^ 1));
        var flipped = (byte[])good.Clone();
        flipped[10] ^= 0x01;
        Assert.False(Check(flipped, 1439000000, keyTag));
    }

    // An NSEC3 opt-out denial from org. for example.org., signed with algorithm 15 by dnspython 2.9.2 in the shape of
    // python/tests/wire_fixture.py: Ed25519 seed 00 01 .. 1f, key tag 34258, inception 1700000000, expiration 1700086400.
    private const string OptOutDenial =
        "AACBgAABAAAAAwAAB2V4YW1wbGUDb3JnAAArAAHAFAAGAAEAAAA8ACECbnPAFAVhZG1pbsAUAAAAAQAAAAEAAAABAAAAAQAAAAEgTVZOUTI1SjhNTzhH" +
        "RTUyN1BJS09DTjVSTDcyUzJPMFPAFAAyAAEAAAA8ACMBAQAAABS376EWaLYRBxRHzKmGXLupxcFgHAAHIgAAAAACkMBKAC4AAQAAADwAVwAyDwIAAAA8" +
        "ZVVCgGVT8QCF0gNvcmcAYjANAVZar9U/h6NWNz3GygH24WBRNCjsCiaeKfSrjb3st3wCKfVSMcdOnMXtYWMB+EI99nMSVp3wwdpFYtVBCg==";
    private const string OptOutKeys = "AACBoAABAAEAAAAAA29yZwAAMAABwAwAMAABAAAAPAAkAQADDwOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";

    [Fact]
    public void Ed25519SignedOptOutParentIsAuthenticated()
    {
        var zone = DnsWireName.FromText("example.org.");
        var parent = DnsWireName.FromText("org.");
        var denial = Convert.FromBase64String(OptOutDenial);
        var keys = Convert.FromBase64String(OptOutKeys);
        bool Check(byte[] d, byte[] k, long now) => Doh.AuthenticatedOptOut(DnsMessage.Parse(d), zone, parent, DnsMessage.Parse(k), now);

        Assert.True(Check(denial, keys, 1700040000));
        Assert.False(Check(denial, keys, 1700086401));
        var unauthenticated = (byte[])keys.Clone();
        unauthenticated[3] &= unchecked((byte)~DnsMessage.AD);
        Assert.False(Check(denial, unauthenticated, 1700040000));
        // The RRSIG is the last record, so its Ed25519 signature is the last 64 octets.
        var forged = (byte[])denial.Clone();
        forged[^64] ^= 0x01;
        Assert.False(Check(forged, keys, 1700040000));
    }

    [SkippableFact]
    public void Ed25519RecordIsAnUnknownAlgorithmWithoutLookups()
    {
        var record = Sdpp.ParseRecord(Fx.RecordLine);
        var renamed = record.Unsigned.Replace("a=mldsa87;", "a=ed25519;", StringComparison.Ordinal);
        var ed25519Sized = renamed.Replace("p=" + Convert.ToBase64String(record.PublicKey) + ";",
            "p=" + Convert.ToBase64String(new byte[32]) + ";", StringComparison.Ordinal) + Convert.ToBase64String(new byte[64]);
        foreach (var line in new[] { renamed + Convert.ToBase64String(record.Signature), ed25519Sized })
        {
            Assert.Contains("a=ed25519;", line);
            var net = Net.Secure();
            var report = net.Verify(Fx.Content, Fx.Line(line));
            var result = report.Records.Single();
            Assert.Equal((Sdpp.UnableToVerify, "ed25519", "Unsupported signature algorithm ed25519"), (result.Status, result.Algorithm, result.Reason));
            Assert.Equal((0, 0), (report.KeyLookups, report.HttpsLookups));
            Assert.Empty(net.Names);
            Assert.Empty(net.Fetches);
            Assert.Throws<SdppUnsupportedAlgorithmException>(() => Sdpp.ParseRecord(line));
        }
    }
}
