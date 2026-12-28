using System.Diagnostics;
using System.Formats.Asn1;
using System.IO.Compression;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sdpp.Tests;

public class Wave2TimestampTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static byte[] EncodeRsaSsaPssParams(string? hashOid, string? mgfOid, string? mgfHashOid, int? saltLength, int? trailerField)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            if (hashOid is not null)
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                using (w.PushSequence())
                    w.WriteObjectIdentifier(hashOid);
            }
            if (mgfOid is not null)
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(mgfOid);
                    if (mgfHashOid is not null)
                    {
                        using (w.PushSequence())
                            w.WriteObjectIdentifier(mgfHashOid);
                    }
                }
            }
            if (saltLength is { } s)
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
                    w.WriteInteger(s);
            }
            if (trailerField is { } tr)
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
                    w.WriteInteger(tr);
            }
        }
        return w.Encode();
    }

    private static byte[] BuildTstToken(
        X509Certificate2 leaf,
        byte[] hashed,
        DateTimeOffset genTime,
        BigInteger? nonce = null,
        bool includeIssuerSerial = false,
        BigInteger? overrideIssuerSerial = null,
        RSASignaturePadding? rsaPadding = null,
        string? digestOid = null)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(1);
            w.WriteObjectIdentifier("2.999.1");
            using (w.PushSequence())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.3");
                    w.WriteNull();
                }
                w.WriteOctetString(hashed);
            }
            w.WriteInteger(42);
            w.WriteGeneralizedTime(genTime, omitFractionalSeconds: genTime.Ticks % TimeSpan.TicksPerSecond == 0);
            if (nonce is { } n) w.WriteInteger(n);
        }

        var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), w.Encode()), detached: false);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, leaf, privateKey: null, rsaPadding)
        {
            DigestAlgorithm = new Oid(digestOid ?? "2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly,
        };

        var ess = new AsnWriter(AsnEncodingRules.DER);
        using (ess.PushSequence())
        using (ess.PushSequence())
        using (ess.PushSequence())
        {
            ess.WriteOctetString(SHA256.HashData(leaf.RawData));
            if (includeIssuerSerial)
            {
                using (ess.PushSequence())
                {
                    using (ess.PushSequence())
                    using (ess.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
                        ess.WriteEncodedValue(leaf.IssuerName.RawData);
                    var serial = overrideIssuerSerial ?? new BigInteger(leaf.GetSerialNumber(), isUnsigned: true, isBigEndian: false);
                    ess.WriteInteger(serial);
                }
            }
        }
        signer.SignedAttributes.Add(new AsnEncodedData("1.2.840.113549.1.9.16.2.47", ess.Encode()));
        cms.ComputeSignature(signer, silent: true);
        return cms.Encode();
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreateTsaCertPair(
        byte[] leafSerialBigEndian,
        bool useRsa = false,
        HashAlgorithmName? leafCertSignHash = null,
        RSASignaturePadding? certSignPadding = null)
    {
        if (!useRsa)
        {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootReq = new CertificateRequest("CN=SDPP TEST HighBit Root", rootKey, HashAlgorithmName.SHA256);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            var ski = new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false);
            rootReq.CertificateExtensions.Add(ski);
            var root = rootReq.CreateSelfSigned(BaseTime, BaseTime.AddYears(10));

            var leafReq = new CertificateRequest("CN=SDPP TEST HighBit Leaf", leafKey, HashAlgorithmName.SHA256);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, true));
            leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
            leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));
            using var leafPub = leafReq.Create(root, BaseTime, BaseTime.AddYears(5), leafSerialBigEndian);
            return (root, leafPub.CopyWithPrivateKey(leafKey));
        }
        else
        {
            var pad = certSignPadding ?? RSASignaturePadding.Pss;
            var rootHash = HashAlgorithmName.SHA256;
            var leafHash = leafCertSignHash ?? HashAlgorithmName.SHA256;
            using var rootKey = RSA.Create(2048);
            using var leafKey = RSA.Create(2048);
            var rootReq = new CertificateRequest("CN=SDPP TEST PSS Root", rootKey, rootHash, pad);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            var ski = new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false);
            rootReq.CertificateExtensions.Add(ski);
            var root = rootReq.CreateSelfSigned(BaseTime, BaseTime.AddYears(10));

            var leafReq = new CertificateRequest("CN=SDPP TEST PSS Leaf", leafKey, leafHash, pad);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, true));
            leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
            leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));
            var gen = X509SignatureGenerator.CreateForRSA(rootKey, pad);
            using var leafPub = leafReq.Create(root.SubjectName, gen, BaseTime, BaseTime.AddYears(5), leafSerialBigEndian);
            return (root, leafPub.CopyWithPrivateKey(leafKey));
        }
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreateRsaPssSha1LeafCert(byte[] leafSerialBigEndian)
    {
        using var rootKey = RSA.Create(2048);
        using var leafKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=SDPP TEST PSS-SHA1 Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var ski = new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false);
        rootReq.CertificateExtensions.Add(ski);
        var root = rootReq.CreateSelfSigned(BaseTime, BaseTime.AddYears(10));

        var leafReq = new CertificateRequest("CN=SDPP TEST PSS-SHA1 Leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, true));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
        leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));
        var gen = X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pss);
        using var template = leafReq.Create(root.SubjectName, gen, BaseTime, BaseTime.AddYears(5), leafSerialBigEndian);

        // Rewrite tbsCertificate.signature and outer signatureAlgorithm to RSASSA-PSS with empty (default SHA-1) params.
        var algW = new AsnWriter(AsnEncodingRules.DER);
        using (algW.PushSequence())
        {
            algW.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (algW.PushSequence()) { } // empty RSASSA-PSS-params -> default SHA-1 per RFC 4055
        }
        var pssSha1Alg = algW.Encode();

        var certReader = new AsnReader(template.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbsReader = certReader.ReadSequence();
        var tbsW = new AsnWriter(AsnEncodingRules.DER);
        using (tbsW.PushSequence())
        {
            tbsW.WriteEncodedValue(tbsReader.ReadEncodedValue().Span); // [0] version
            tbsW.WriteEncodedValue(tbsReader.ReadEncodedValue().Span); // serialNumber
            _ = tbsReader.ReadEncodedValue();                          // replace signature AlgorithmIdentifier
            tbsW.WriteEncodedValue(pssSha1Alg);
            while (tbsReader.HasData)
                tbsW.WriteEncodedValue(tbsReader.ReadEncodedValue().Span);
        }
        var tbsBytes = tbsW.Encode();
        var sig = rootKey.SignData(tbsBytes, HashAlgorithmName.SHA1, RSASignaturePadding.Pss);

        var outW = new AsnWriter(AsnEncodingRules.DER);
        using (outW.PushSequence())
        {
            outW.WriteEncodedValue(tbsBytes);
            outW.WriteEncodedValue(pssSha1Alg);
            outW.WriteBitString(sig);
        }
        using var leafPub = X509CertificateLoader.LoadCertificate(outW.Encode());
        return (root, leafPub.CopyWithPrivateKey(leafKey));
    }

    [Fact]
    public void HighBitTsaCertSerialWithIssuerSerialVerifies()
    {
        // High-bit MSB (>= 0x80) serial number; previously new BigInteger(cert.GetSerialNumber()) went negative
        // whenever GetSerialNumber() returned unsigned little-endian bytes without a trailing 0x00 sign byte.
        byte[] serialBe = [0x81, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        byte[] unpaddedLe = [0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x81];
        var expectedSerial = new BigInteger(serialBe, isUnsigned: true, isBigEndian: true);
        Assert.True(new BigInteger(unpaddedLe) < 0);
        Assert.Equal(expectedSerial, Timestamps.CertSerial(unpaddedLe));

        var (root, leaf) = CreateTsaCertPair(serialBe);
        using (root)
        using (leaf)
        {
            Assert.Equal(expectedSerial, Timestamps.CertSerial(leaf.GetSerialNumber()));
            TsaRoots roots = root.ExportCertificatePem();
            var target = Encoding.ASCII.GetBytes("test-signature-bytes");
            var genTime = BaseTime.AddDays(30);
            var token = BuildTstToken(leaf, SHA512.HashData(target), genTime, includeIssuerSerial: true);
            var proof = Sdpp.VerifyTimestamp(token, target, roots);
            Assert.Equal(genTime.ToUnixTimeSeconds(), proof.Time);

            // Wrong serial in IssuerSerial must still fail.
            var wrongToken = BuildTstToken(leaf, SHA512.HashData(target), genTime, includeIssuerSerial: true, overrideIssuerSerial: expectedSerial + 1);
            Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(wrongToken, target, roots));
        }
    }

    [Fact]
    public void RsaSsaPssParamsStrictValidation()
    {
        const string sha1 = "1.3.14.3.2.26";
        const string sha256 = "2.16.840.1.101.3.4.2.1";
        const string sha384 = "2.16.840.1.101.3.4.2.2";
        const string sha512 = "2.16.840.1.101.3.4.2.3";
        const string mgf1 = "1.2.840.113549.1.1.8";

        Assert.False(Timestamps.ValidRsaSsaPssParams(null));
        Assert.False(Timestamps.ValidRsaSsaPssParams(Array.Empty<byte>()));
        Assert.False(Timestamps.ValidRsaSsaPssParams(new byte[] { 0x05, 0x00 })); // NULL
        Assert.False(Timestamps.ValidRsaSsaPssParams(new byte[] { 0x30, 0x00 })); // empty SEQUENCE (default SHA-1)
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha1, mgf1, sha1, 20, 1)));
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, null, null, 32, null))); // default MGF1-SHA1
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, mgf1, sha1, 32, null))); // MGF1-SHA1
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, mgf1, sha384, 32, null))); // mismatched MGF1
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, mgf1, sha256, 0, null))); // saltLength == 0
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, mgf1, sha256, -1, null))); // saltLength < 0
        Assert.False(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha256, mgf1, sha256, 32, 2))); // trailerField != 1

        var validSha256 = EncodeRsaSsaPssParams(sha256, mgf1, sha256, 32, null);
        Assert.True(Timestamps.ValidRsaSsaPssParams(validSha256));
        Assert.True(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha384, mgf1, sha384, 48, 1)));
        Assert.True(Timestamps.ValidRsaSsaPssParams(EncodeRsaSsaPssParams(sha512, mgf1, sha512, null, null)));

        // Non-DER indefinite-length outer SEQUENCE must be rejected.
        var r = new AsnReader(validSha256, AsnEncodingRules.DER);
        var body = r.ReadSequence().ReadEncodedValue(); // check non-empty valid; rebuild indefinite wrapper from content
        var innerBytes = validSha256[2..]; // validSha256 length < 128
        Assert.Equal(validSha256.Length - 2, validSha256[1]);
        byte[] indef = [0x30, 0x80, .. innerBytes, 0x00, 0x00];
        Assert.False(Timestamps.ValidRsaSsaPssParams(indef));
        _ = body;
    }

    [Fact]
    public void RsaSsaPssEndToEndAcceptsSha256AndRejectsSha1()
    {
        var target = Encoding.ASCII.GetBytes("pss-test-signature");
        var genTime = BaseTime.AddDays(30);

        // 1. Valid SHA-256 RSASSA-PSS cert + SHA-256 RSASSA-PSS CMS signature -> accepted.
        {
            var (root, leaf) = CreateTsaCertPair([0x90, 0x01, 0x02, 0x03], useRsa: true, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            using (root)
            using (leaf)
            {
                var token = BuildTstToken(leaf, SHA512.HashData(target), genTime, includeIssuerSerial: true, rsaPadding: RSASignaturePadding.Pss);
                var proof = Sdpp.VerifyTimestamp(token, target, root.ExportCertificatePem());
                Assert.Equal(genTime.ToUnixTimeSeconds(), proof.Time);
            }
        }

        // 2. Leaf cert signed with default-params (SHA-1) RSASSA-PSS -> rejected even when CMS signer uses SHA-256 PSS.
        {
            var (root, leaf) = CreateRsaPssSha1LeafCert([0x90, 0x01, 0x02, 0x04]);
            using (root)
            using (leaf)
            {
                var (oid, parms) = Timestamps.CertSignatureAlgorithm(leaf);
                Assert.Equal("1.2.840.113549.1.1.10", oid);
                Assert.False(Timestamps.ValidRsaSsaPssParams(parms));
                var token = BuildTstToken(leaf, SHA512.HashData(target), genTime, rsaPadding: RSASignaturePadding.Pss);
                Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(token, target, root.ExportCertificatePem()));
            }
        }

        // 3. CMS SignerInfo with RSASSA-PSS SHA-1 (empty/default params) -> rejected.
        {
            var (root, leaf) = CreateTsaCertPair([0x90, 0x01, 0x02, 0x05], useRsa: true, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            using (root)
            using (leaf)
            {
                var sha1Token = BuildTstToken(leaf, SHA512.HashData(target), genTime, rsaPadding: RSASignaturePadding.Pss, digestOid: "1.3.14.3.2.26");
                Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(sha1Token, target, root.ExportCertificatePem()));
            }
        }
    }

    [SkippableFact]
    public void SubSecondGenTimeRenewalMonotonicity()
    {
        var (root, leaf) = CreateTsaCertPair([0x82, 0x10, 0x20, 0x30]);
        using (root)
        using (leaf)
        {
            TsaRoots roots = root.ExportCertificatePem();
            var sig = Sdpp.ParseRecord(Fx.RecordLine).Signature;
            var t1 = new DateTimeOffset(2026, 4, 1, 12, 0, 0, 750, TimeSpan.Zero);
            var t2Earlier = new DateTimeOffset(2026, 4, 1, 12, 0, 0, 250, TimeSpan.Zero);
            var t2Later = new DateTimeOffset(2026, 4, 1, 12, 0, 0, 900, TimeSpan.Zero);
            Assert.Equal(t1.ToUnixTimeSeconds(), t2Earlier.ToUnixTimeSeconds());

            var tok1 = BuildTstToken(leaf, SHA512.HashData(sig), t1);
            var tok2Earlier = BuildTstToken(leaf, SHA512.HashData(tok1), t2Earlier);
            var tok2Later = BuildTstToken(leaf, SHA512.HashData(tok1), t2Later);

            var earlierSidecar = Fx.Line(Fx.RecordLine + "; tst=" + Convert.ToBase64String(tok1) + "; tst=" + Convert.ToBase64String(tok2Earlier));
            var earlierResult = Net.Secure().Verify(Fx.Content, earlierSidecar, roots: roots).Records.Single();
            Assert.Equal(Sdpp.VerifiedDnssec, earlierResult.Status);
            Assert.Equal(t1.ToUnixTimeSeconds(), earlierResult.TimeEvidence!.TrustedTime);
            Assert.Null(earlierResult.TimeEvidence.RenewedTime);
            Assert.Contains("Timestamp 2 renews timestamp 1 but has an earlier time; ignored", earlierResult.TimeEvidence.Warnings);

            var laterSidecar = Fx.Line(Fx.RecordLine + "; tst=" + Convert.ToBase64String(tok1) + "; tst=" + Convert.ToBase64String(tok2Later));
            var laterResult = Net.Secure().Verify(Fx.Content, laterSidecar, roots: roots).Records.Single();
            Assert.Equal(Sdpp.VerifiedDnssec, laterResult.Status);
            Assert.Equal(t1.ToUnixTimeSeconds(), laterResult.TimeEvidence!.TrustedTime);
            Assert.Equal(t2Later.ToUnixTimeSeconds(), laterResult.TimeEvidence.RenewedTime);
            Assert.Empty(laterResult.TimeEvidence.Warnings);
        }
    }
}

public class Wave2DohTests
{
    [Fact]
    public void SsrfBlocks192_0_0_24ExceptDot9AndDot10()
    {
        Assert.False(Doh.IsPublic(IPAddress.Parse("192.0.0.0")));
        Assert.False(Doh.IsPublic(IPAddress.Parse("192.0.0.8")));
        Assert.True(Doh.IsPublic(IPAddress.Parse("192.0.0.9")));
        Assert.True(Doh.IsPublic(IPAddress.Parse("192.0.0.10")));
        Assert.False(Doh.IsPublic(IPAddress.Parse("192.0.0.11")));
        Assert.False(Doh.IsPublic(IPAddress.Parse("192.0.0.200")));
        Assert.False(Doh.IsPublic(IPAddress.Parse("192.0.0.255")));
        Assert.True(Doh.IsPublic(IPAddress.Parse("192.0.1.1")));

        // IPv4-mapped IPv6 addresses follow the same rules.
        Assert.False(Doh.IsPublic(IPAddress.Parse("::ffff:192.0.0.8")));
        Assert.False(Doh.IsPublic(IPAddress.Parse("::ffff:192.0.0.200")));
        Assert.True(Doh.IsPublic(IPAddress.Parse("::ffff:192.0.0.9")));
        Assert.True(Doh.IsPublic(IPAddress.Parse("::ffff:192.0.0.10")));
    }

    [Fact]
    public void AlternateHostWwwComAndHttpsBareCr()
    {
        Assert.Equal("", Doh.AlternateHost("www.com"));
        var ph = Fx.Ref.S("key_fingerprint_base64");
        var path = "/.well-known/sdpp/" + Sdpp.KeyFileStem(ph) + ".txt";
        Assert.False(Doh.RedirectAllowed("www.com", "k", ph, 301, "https://www.www.com" + path));
        Assert.False(Doh.RedirectAllowed("www.com", "k", ph, 301, "https://com" + path));

        var line = Fx.Ref.S("https_body").TrimEnd('\n');
        foreach (var eol in new[] { "", "\n", "\r\n" })
            Assert.Equal(ph, PublishedKey.Parse(Encoding.ASCII.GetBytes(line + eol), PublishedKey.Source.Confirmation).Ph);
        Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Encoding.ASCII.GetBytes(line + "\r")));
        Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Encoding.ASCII.GetBytes(line + "\r\n")));
        Assert.Throws<SdppFormatException>(() => PublishedKey.Parse(Encoding.ASCII.GetBytes(line + "\r\n"), PublishedKey.Source.Archive));
    }
}

public class Wave2KeyTests
{
    private static string Pem(string label, byte[] der) => new string(PemEncoding.Write(label, der)) + "\n";

    private static byte[] ExtractPemDer(string pem)
    {
        var f = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[f.Base64Data]);
    }

    private static byte[] SequenceContent(byte[] derSeq)
    {
        Assert.Equal(0x30, derSeq[0]);
        if (derSeq[1] < 0x80) return derSeq[2..];
        var lenBytes = derSeq[1] & 0x7F;
        return derSeq[(2 + lenBytes)..];
    }

    [Fact]
    public void RejectsNonDerBerPkcs8AndPbes2()
    {
        var key = Sdpp.GenerateKey("mldsa65");
        var plainPem = Sdpp.ExportPrivateKey(key, "example.org", "key1");
        var plainDer = ExtractPemDer(plainPem);
        var plainBody = SequenceContent(plainDer);

        // Indefinite-length BER outer SEQUENCE (30 80 ... 00 00)
        byte[] indefPlain = [0x30, 0x80, .. plainBody, 0x00, 0x00];
        Assert.Throws<SdppFormatException>(() => Sdpp.LoadPrivateKey(Pem("PRIVATE KEY", indefPlain)));

        // Non-minimal long-form length (30 82 00 <len> ...) when length fits in 1 byte
        Assert.True(plainBody.Length < 128);
        byte[] nonMinimalPlain = [0x30, 0x82, 0x00, (byte)plainBody.Length, .. plainBody];
        Assert.Throws<SdppFormatException>(() => Sdpp.LoadPrivateKey(Pem("PRIVATE KEY", nonMinimalPlain)));

        // Encrypted PBES2 key with indefinite-length BER outer SEQUENCE
        const string pass = "test-passphrase";
        var encPem = Sdpp.ExportPrivateKey(key, "example.org", "key1", pass);
        var encDer = ExtractPemDer(encPem);
        var encBody = SequenceContent(encDer);
        byte[] indefEnc = [0x30, 0x80, .. encBody, 0x00, 0x00];
        Assert.Throws<SdppFormatException>(() => Sdpp.LoadPrivateKey(Pem("ENCRYPTED PRIVATE KEY", indefEnc), pass));

        // Strict DER originals still load cleanly.
        Assert.Equal(key.PublicKey, Sdpp.LoadKeyFile(plainPem).Key.PublicKey);
        Assert.Equal(key.PublicKey, Sdpp.LoadKeyFile(encPem, pass).Key.PublicKey);
    }
}

public class Wave2PdfAndEmbedTests
{
    private static byte[] ZlibCompress(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var z = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            z.Write(raw);
        return ms.ToArray();
    }

    private static byte[] BuildSimplePdf(string catalogBody)
    {
        var ms = new MemoryStream();
        void W(string s) => ms.Write(Encoding.ASCII.GetBytes(s));
        W("%PDF-1.4\n");
        var off1 = ms.Position;
        W($"1 0 obj\n<< {catalogBody} >>\nendobj\n");
        var off2 = ms.Position;
        W("2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
        var xref = ms.Position;
        W("xref\n0 3\n");
        W("0000000000 65535 f \n");
        W($"{off1:D10} 00000 n \n");
        W($"{off2:D10} 00000 n \n");
        W("trailer\n<< /Size 3 /Root 1 0 R >>\n");
        W($"startxref\n{xref}\n%%EOF\n");
        return ms.ToArray();
    }

    private static byte[] BuildObjStmPdf(string objStmHeaderAndBody, int n, int first, string extraObjStmEntries = "", bool compress = true)
    {
        var rawObjStm = Encoding.ASCII.GetBytes(objStmHeaderAndBody);
        var objStmBytes = compress ? ZlibCompress(rawObjStm) : rawObjStm;
        var filterPart = compress ? "/Filter /FlateDecode " : "";

        var ms = new MemoryStream();
        void W(string s) => ms.Write(Encoding.ASCII.GetBytes(s));
        void WB(byte[] b) => ms.Write(b);

        W("%PDF-1.5\n");
        var off1 = ms.Position;
        W("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        var off3 = ms.Position;
        W($"3 0 obj\n<< /Type /ObjStm /N {n} /First {first} {filterPart}{extraObjStmEntries}/Length {objStmBytes.Length} >>\nstream\n");
        WB(objStmBytes);
        W("\nendstream\nendobj\n");

        var off4 = ms.Position;
        // XRef stream: W = [1 4 1], Size = 5
        // obj 0: type 0, 0, 255
        // obj 1: type 1, off1, 0
        // obj 2: type 2, objStm=3, index=0
        // obj 3: type 1, off3, 0
        // obj 4: type 1, off4, 0
        byte[] Be4(long v) => [(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v];
        byte[] xrefRaw =
        [
            0, 0, 0, 0, 0, 255,
            1, .. Be4(off1), 0,
            2, .. Be4(3), 0,
            1, .. Be4(off3), 0,
            1, .. Be4(off4), 0,
        ];
        var xrefComp = ZlibCompress(xrefRaw);
        W($"4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Root 1 0 R /Filter /FlateDecode /Length {xrefComp.Length} >>\nstream\n");
        WB(xrefComp);
        W("\nendstream\nendobj\n");
        W($"startxref\n{off4}\n%%EOF\n");
        return ms.ToArray();
    }

    [Fact]
    public void EmptyFlateStreamAndHugeColumnsDoSRejectedCleanly()
    {
        // RFC 1950 valid zlib stream decompressing to 0 bytes (ZLibStream skips headers on 0-byte writes).
        byte[] emptyZlib = [0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];

        var hugeCols = new Pdf.PdfDict();
        hugeCols.Set("Predictor", new BigInteger(12));
        hugeCols.Set("Columns", BigInteger.Parse("10000000000000000000"));
        Assert.Throws<ProfileError>(() => Pdf.Inflate(Array.Empty<byte>(), hugeCols));
        Assert.Throws<ProfileError>(() => Pdf.Inflate(emptyZlib, hugeCols));

        // Columns within MaxInflate on a valid empty zlib stream must not allocate huge buffers.
        var bigCols = new Pdf.PdfDict();
        bigCols.Set("Predictor", new BigInteger(12));
        bigCols.Set("Columns", new BigInteger(60_000_000));
        Assert.Empty(Pdf.Inflate(emptyZlib, bigCols));

        // End-to-end PDF XRef stream with empty FlateDecode + huge /Columns throws ProfileError (no Overflow/OOM).
        var ms = new MemoryStream();
        void W(string s) => ms.Write(Encoding.ASCII.GetBytes(s));
        W("%PDF-1.5\n");
        var off1 = ms.Position;
        W("1 0 obj\n<< /Type /XRef /Size 2 /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 999999999999999 >> /Length 0 >>\nstream\n\nendstream\nendobj\n");
        W($"startxref\n{off1}\n%%EOF\n");
        var pdf = ms.ToArray();
        Assert.Throws<ProfileError>(() => pdf.CheckPdfProfile());
        Assert.Throws<SdppUnsupportedContainerException>(() => Sdpp.SignEmbedded(pdf, "example.org", "key1", Fx.Key, time: Fx.T, filename: "bad.pdf"));
    }

    [Fact]
    public void DuplicatePdfDictionaryKeyRejected()
    {
        var good = BuildSimplePdf("/Type /Catalog /Pages 2 0 R");
        good.CheckPdfProfile();

        var dup = BuildSimplePdf("/Type /Catalog /Type /Catalog /Pages 2 0 R");
        var ex = Assert.Throws<ProfileError>(() => dup.CheckPdfProfile());
        Assert.Contains("Duplicate", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Escaped hex duplicate key (/T#79pe == /Type) must also be rejected.
        var escapedDup = BuildSimplePdf("/Type /Catalog /T#79pe /Catalog /Pages 2 0 R");
        Assert.Throws<ProfileError>(() => escapedDup.CheckPdfProfile());
    }

    [SkippableFact]
    public void ObjStmDecompressedAndInspected()
    {
        const string header = "2 0 ";
        var goodObjStm = BuildObjStmPdf(header + "<< /Type /Pages /Count 0 /Kids [] >>", 1, header.Length);
        goodObjStm.CheckPdfProfile();
        var signed = Sdpp.SignEmbedded(goodObjStm, "example.org", "key1", Fx.Key, time: Fx.T, filename: "objstm.pdf");
        var report = Net.Secure().Verify(signed, null, "objstm.pdf");
        Assert.Equal(("pdf", Sdpp.VerifiedDnssec), (report.Binding, report.Records.Single().Status));

        // Hidden /Encrypt inside /ObjStm must be rejected.
        var hiddenEncrypt = BuildObjStmPdf(header + "<< /Type /Pages /Count 0 /Kids [] /Encrypt 9 0 R >>", 1, header.Length);
        Assert.Throws<ProfileError>(() => hiddenEncrypt.CheckPdfProfile());

        // Hidden /ByteRange inside /ObjStm must be rejected.
        var hiddenByteRange = BuildObjStmPdf(header + "<< /Type /Pages /ByteRange [0 1 2 3] >>", 1, header.Length);
        Assert.Throws<ProfileError>(() => hiddenByteRange.CheckPdfProfile());

        // Hidden /Type /Sig inside /ObjStm must be rejected.
        var hiddenSig = BuildObjStmPdf(header + "<< /Type /Sig >>", 1, header.Length);
        Assert.Throws<ProfileError>(() => hiddenSig.CheckPdfProfile());

        // Duplicate dict key inside /ObjStm must be rejected.
        var dupKey = BuildObjStmPdf(header + "<< /Type /Pages /Count 0 /Count 1 >>", 1, header.Length);
        Assert.Throws<ProfileError>(() => dupKey.CheckPdfProfile());

        // /Extends on /ObjStm must be rejected.
        var extends = BuildObjStmPdf(header + "<< /Type /Pages /Count 0 /Kids [] >>", 1, header.Length, extraObjStmEntries: "/Extends 1 0 R ");
        Assert.Throws<ProfileError>(() => extends.CheckPdfProfile());
    }

    [SkippableFact]
    public void DuplicatePdfSdppBeginReturnsInvalidNotUnableToVerify()
    {
        var pdf = BuildSimplePdf("/Type /Catalog /Pages 2 0 R");
        var signed = Sdpp.SignEmbedded(pdf, "example.org", "key1", Fx.Key, time: Fx.T, filename: "a.pdf");
        var begin = Encoding.ASCII.GetBytes("%SDPP-BEGIN\n");
        var startxref = Encoding.ASCII.GetBytes("startxref");
        var blockStart = signed.AsSpan().IndexOf(begin);
        var blockEnd = signed.AsSpan().LastIndexOf(startxref);
        Assert.True(blockStart > 0 && blockEnd > blockStart);
        var block = signed[blockStart..blockEnd];
        byte[] duplicated = [.. signed[..blockStart], .. block, .. signed[blockStart..]];

        var ex = Assert.Throws<SdppEmbedException>(() => Sdpp.ExtractEmbedded(duplicated, "a.pdf"));
        Assert.IsNotType<SdppUnsupportedProfileException>(ex);

        var report = Net.Secure().Verify(duplicated, null, "a.pdf");
        var result = Assert.Single(report.Records);
        Assert.Equal(("pdf", Sdpp.Invalid), (report.Binding, result.Status));

        // SignFile must propagate SdppEmbedException rather than falling back to a detached sidecar.
        Assert.Throws<SdppEmbedException>(() => Sdpp.SignFile(duplicated, "example.org", "key1", Fx.Key, time: Fx.T + 1, filename: "a.pdf"));
    }
}

internal static class PdfTestExt
{
    public static void CheckPdfProfile(this byte[] pdf)
    {
        var anchor = pdf.AsSpan().LastIndexOf(Encoding.ASCII.GetBytes("startxref"));
        var tail = Encoding.ASCII.GetString(pdf, anchor, pdf.Length - anchor);
        var num = tail.Split('\n', StringSplitOptions.RemoveEmptyEntries)[1].Trim();
        Pdf.CheckProfile(pdf, anchor, BigInteger.Parse(num));
    }
}

public class Wave2SignFileAndFolderTests
{
    private static bool TryCreateDirLink(string linkPath, string targetPath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkPath}\" \"{targetPath}\"")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                p!.WaitForExit();
                return p.ExitCode == 0;
            }
            Directory.CreateSymbolicLink(linkPath, targetPath);
            return true;
        }
        catch { return false; }
    }

    private static bool TryCreateFileSymlink(string linkPath, string targetPath)
    {
        try { File.CreateSymbolicLink(linkPath, targetPath); return true; }
        catch { return false; }
    }

    [SkippableFact]
    public void SignFilePropagatesEmbedExceptionAndInvalidArgs()
    {
        var png = Fx.Sample("sample.png");
        var signed = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T);
        var chunk = signed[(png.Length - 12)..^12];
        byte[] duplicateChunkPng = [.. signed[..^12], .. chunk, .. signed[^12..]];

        // Malformed existing embedded block must throw SdppEmbedException, NOT fall back to detached.
        Assert.Throws<SdppEmbedException>(() => Sdpp.SignFile(duplicateChunkPng, "example.org", "key1", Fx.Key, time: Fx.T + 1, filename: "a.png"));

        // Invalid signer args must throw SdppFormatException directly.
        Assert.Throws<SdppFormatException>(() => Sdpp.SignFile(png, "", "key1", Fx.Key, time: Fx.T));
        Assert.Throws<SdppFormatException>(() => Sdpp.SignFile(png, "example.org", "BAD_SELECTOR", Fx.Key, time: Fx.T));
        Assert.Throws<SdppFormatException>(() => Sdpp.SignFile(png, "example.org", "key1", Fx.Key, time: -1));
        Assert.Throws<SdppFormatException>(() => Sdpp.SignFile(png, "example.org", "key1", Fx.Key, source: "ftp://example.org/", time: Fx.T));
        Assert.Throws<SdppFormatException>(() => Sdpp.SignFile(png, "example.org", "key1", Fx.Key, source: "https://user@example.org/", time: Fx.T));

        // Unsupported profile (signed PDF outside profile) still falls back cleanly to detached.
        var pdfCase = Fx.EmbeddedCases.First(c => c.S("id") == "pdf");
        var signedPdf = Convert.FromBase64String(pdfCase.S("signed_base64"));
        var nl = Array.IndexOf(signedPdf, (byte)'\n') + 1;
        byte[] outsideProfilePdf = [.. signedPdf[..nl], .. Encoding.ASCII.GetBytes("%/Encrypt\n"), .. signedPdf[nl..]];
        var fallback = Sdpp.SignFile(outsideProfilePdf, "example.org", "key1", Fx.Key, time: Fx.T, filename: "out.pdf");
        Assert.Equal("detached", fallback.Mode);
        Assert.NotNull(fallback.Sidecar);
    }

    [SkippableFact]
    public void SignFolderSkipsSymlinksAndJunctions()
    {
        var root = Fx.Scratch("symlink-root");
        var outside = Fx.Scratch("symlink-outside");
        try
        {
            var realFile = Path.Combine(root, "real.txt");
            File.WriteAllText(realFile, "real content");
            var outsideFile = Path.Combine(outside, "secret.txt");
            File.WriteAllText(outsideFile, "outside secret");

            var dirLink = Path.Combine(root, "linked_dir");
            Assert.True(TryCreateDirLink(dirLink, outside), "Failed to create directory junction/symlink for test");
            Assert.True(Folder.IsLink(new DirectoryInfo(dirLink)));

            // A junction at the sidecar path (<file>.sdpp) must cause SignFolder to skip without writing/deleting it.
            var sidecarOwner = Path.Combine(root, "guarded.txt");
            File.WriteAllText(sidecarOwner, "guarded");
            var sidecarLink = sidecarOwner + ".sdpp";
            var sidecarTargetDir = Path.Combine(outside, "target_dir");
            Directory.CreateDirectory(sidecarTargetDir);
            Assert.True(TryCreateDirLink(sidecarLink, sidecarTargetDir));
            Assert.True(Folder.IsLink(new FileInfo(sidecarLink)));

            // If OS permits unprivileged file symlinks (Unix or Windows Developer Mode), test those too.
            var symFile = Path.Combine(root, "symfile.txt");
            var createdFileLink = TryCreateFileSymlink(symFile, outsideFile);
            var symSidecarOwner = Path.Combine(root, "symsidecar.txt");
            var outsideSidecarTarget = Path.Combine(outside, "hijack.txt");
            File.WriteAllText(outsideSidecarTarget, "untouched");
            var createdSidecarFileLink = false;
            if (createdFileLink)
            {
                File.WriteAllText(symSidecarOwner, "body");
                createdSidecarFileLink = TryCreateFileSymlink(symSidecarOwner + ".sdpp", outsideSidecarTarget);
            }

            var warnings = new List<string>();
            var written = Sdpp.SignFolder(root, "example.org", "key1", Fx.Key, time: Fx.T, warn: warnings.Add);

            Assert.Equal(new[] { realFile + ".sdpp" }, written);
            Assert.False(File.Exists(outsideFile + ".sdpp"));
            Assert.True(Directory.Exists(sidecarLink));
            Assert.Contains(warnings, w => w.Contains("symbolic link", StringComparison.Ordinal));
            if (createdFileLink) Assert.False(File.Exists(symFile + ".sdpp"));
            if (createdSidecarFileLink) Assert.Equal("untouched", File.ReadAllText(outsideSidecarTarget));
        }
        finally
        {
            // Remove junctions/links before recursive delete so we don't confuse older runtimes.
            foreach (var p in new[] { Path.Combine(root, "linked_dir"), Path.Combine(root, "guarded.txt.sdpp") })
                if (Directory.Exists(p)) Directory.Delete(p, false);
            if (Directory.Exists(root)) Directory.Delete(root, true);
            if (Directory.Exists(outside)) Directory.Delete(outside, true);
        }
    }

    [SkippableFact]
    public void SignFolderDoesNotSkipForgedOrWrongKeyOrWrongBindingRecords()
    {
        var dir = Fx.Scratch("forged-folder");
        try
        {
            var attackerKey = Sdpp.GenerateKey("mldsa87");
            var png = Fx.Sample("sample.png");

            // 1. Forged detached sidecar: matching d/s/p/bh, corrupted ML-DSA signature -> must be replaced.
            var aTxt = Path.Combine(dir, "a.txt");
            var aBytes = Encoding.ASCII.GetBytes("alpha");
            File.WriteAllBytes(aTxt, aBytes);
            var genuineA = Sdpp.SignDetached(aBytes, "example.org", "key1", Fx.Key, time: Fx.T);
            var recA = Sdpp.ParseRecord(Sdpp.ParseSidecar(genuineA).Single());
            var badSigA = (byte[])recA.Signature.Clone();
            badSigA[0] ^= 0x01;
            var forgedA = Encoding.ASCII.GetBytes(recA.Unsigned + Convert.ToBase64String(badSigA) + "\n");
            File.WriteAllBytes(aTxt + ".sdpp", forgedA);

            // 2. Attacker-signed detached sidecar: valid signature under attackerKey, same d=example.org / s=key1 -> must NOT skip.
            var bTxt = Path.Combine(dir, "b.txt");
            var bBytes = Encoding.ASCII.GetBytes("beta");
            File.WriteAllBytes(bTxt, bBytes);
            File.WriteAllBytes(bTxt + ".sdpp", Sdpp.SignDetached(bBytes, "example.org", "key1", attackerKey, time: Fx.T));

            // 3. Forged embedded PNG: matching d/s/p/bh, corrupted ML-DSA signature -> must be replaced.
            var cPng = Path.Combine(dir, "c.png");
            var signedC = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T);
            var extractedC = Embed.Extract(signedC, "c.png")!;
            var recC = Sdpp.ParseRecord(Sdpp.ParseSidecar(extractedC.Payload!).Single());
            var badSigC = (byte[])recC.Signature.Clone();
            badSigC[0] ^= 0x01;
            var forgedPayloadC = Encoding.ASCII.GetBytes(recC.Unsigned + Convert.ToBase64String(badSigC) + "\n");
            File.WriteAllBytes(cPng, Embed.Rewrite(signedC, "c.png", extractedC, forgedPayloadC));

            // 4. Attacker-signed embedded PNG: valid signature under attackerKey, same d=example.org / s=key1 -> must NOT skip.
            var dPng = Path.Combine(dir, "d.png");
            File.WriteAllBytes(dPng, Sdpp.SignEmbedded(png, "example.org", "key1", attackerKey, time: Fx.T));

            // 5. Cross-binding replay: valid "detached" record embedded into PNG -> wrong binding, must be replaced.
            var ePng = Path.Combine(dir, "e.png");
            var detachedForPng = Sdpp.SignDetached(png, "example.org", "key1", Fx.Key, time: Fx.T);
            File.WriteAllBytes(ePng, Embed.Rewrite(png, "e.png", new ExtractedRaw("png", png, null), detachedForPng));

            var written = Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T + 10, warn: _ => { });
            Assert.Equal(new[] { aTxt + ".sdpp", bTxt + ".sdpp", cPng, dPng, ePng }, written);

            // Verify a.txt: forged record replaced with single valid record.
            var repA = Net.Secure().Verify(aBytes, File.ReadAllBytes(aTxt + ".sdpp"));
            Assert.Equal(Sdpp.VerifiedDnssec, Assert.Single(repA.Records).Status);

            // Verify b.txt: co-signed with our genuine key (2 records: attacker's Invalid/wrong-key + ours VerifiedDnssec).
            var repB = Net.Secure().Verify(bBytes, File.ReadAllBytes(bTxt + ".sdpp"));
            Assert.Equal(2, repB.Records.Count);
            Assert.Equal(Sdpp.VerifiedDnssec, repB.Records[1].Status);

            // Verify c.png: forged embedded record replaced with single valid record.
            var repC = Net.Secure().Verify(File.ReadAllBytes(cPng), null, "c.png");
            Assert.Equal(Sdpp.VerifiedDnssec, Assert.Single(repC.Records).Status);

            // Verify d.png: co-signed with our genuine key (2 records: attacker + ours VerifiedDnssec).
            var repD = Net.Secure().Verify(File.ReadAllBytes(dPng), null, "d.png");
            Assert.Equal(2, repD.Records.Count);
            Assert.Equal(Sdpp.VerifiedDnssec, repD.Records[1].Status);

            // Verify e.png: cross-binding replayed record replaced with single valid "png" record.
            var repE = Net.Secure().Verify(File.ReadAllBytes(ePng), null, "e.png");
            Assert.Equal(("png", Sdpp.VerifiedDnssec), (repE.Binding, Assert.Single(repE.Records).Status));
        }
        finally { Directory.Delete(dir, true); }
    }
}
