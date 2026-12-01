using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sdpp.Tests;

public class KeyTests
{
    [Fact]
    public void KeyFormatsAndDnsHelpers()
    {
        var p = Fx.P;
        var pub = Sdpp.PublicKey(Fx.Key);
        Assert.Equal(p.GetProperty("public_key_base64").GetString(), Convert.ToBase64String(pub));
        Assert.Equal(p.GetProperty("dns_owner").GetString(), Sdpp.DnsName("example.org", "key1") + ".");
        Assert.Equal(p.GetProperty("dns_txt").GetString(), Sdpp.DnsTxtRecord(pub));
        Assert.Equal("v=SDPP1; k=ed25519; p=", Sdpp.RevocationTxtRecord());
        Assert.Equal(p.GetProperty("https_url").GetString(), Sdpp.HttpsKeyUrl("example.org", "key1"));
        Assert.Equal(p.GetProperty("https_body").GetString(), Sdpp.HttpsKeyFile(pub));
        foreach (var (d, s) in new[] { ("example", "key1"), ("Example.org", "key1"), ("example.123", "k"), ("example.org", "_k") })
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.DnsName(d, s));

        var plain = Sdpp.ExportPrivateKey(Fx.Key);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", plain);
        Assert.Equal(pub, Sdpp.PublicKey(Sdpp.LoadPrivateKey(plain)));
        var locked = Sdpp.ExportPrivateKey(Fx.Key, "correct horse");
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", locked);
        Assert.Equal(pub, Sdpp.PublicKey(Sdpp.LoadPrivateKey(Encoding.ASCII.GetBytes(locked), "correct horse")));
        foreach (var pw in new[] { null, "wrong" })
            Assert.ThrowsAny<SdppException>(() => Sdpp.LoadPrivateKey(locked, pw));

        // .NET's own PKCS#8 reader accepts what we write (PBES2/PBKDF2-SHA256/AES-256-CBC).
        var der = Convert.FromBase64String(string.Concat(locked.Split('\n').Where(l => !l.StartsWith("-----"))));
        var info = System.Security.Cryptography.Pkcs.Pkcs8PrivateKeyInfo.DecryptAndDecode("correct horse".AsSpan(), der, out _);
        Assert.Equal("1.3.101.112", info.AlgorithmId.Value);

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.ThrowsAny<SdppException>(() => Sdpp.LoadPrivateKey(ec.ExportPkcs8PrivateKeyPem()));
        Assert.Equal(32, Sdpp.PublicKey(Sdpp.GenerateKey()).Length);
    }
}

public class VectorTests
{
    [Fact]
    public void PositiveVectorAndStrictEd25519()
    {
        var p = Fx.P;
        Assert.Equal(Fx.Sidecar, Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T));
        var record = Sdpp.ParseRecord(p.GetProperty("record").GetString()!);
        Assert.Equal(("example.org", "key1", Fx.T, (string?)null, 0),
            (record.Domain, record.Selector, record.Time, record.Source, record.TimestampTokens.Count));
        Assert.Equal(p.GetProperty("signature_base64").GetString(), Convert.ToBase64String(record.Signature));
        var prefix = Convert.ToHexString(Encoding.ASCII.GetBytes("SDPP1\0detached\0")).ToLowerInvariant();
        Assert.Equal(p.GetProperty("signature_input_hex").GetString()![prefix.Length..],
            Convert.ToHexString(Encoding.UTF8.GetBytes(record.Unsigned)).ToLowerInvariant());
        Assert.True(Sdpp.VerifyOffline(Fx.Content, Fx.Sidecar)[0].Valid);

        foreach (var t in Fx.Vectors.GetProperty("strict_ed25519_negative_tests").EnumerateArray())
            Assert.False(Sdpp.StrictVerify(Convert.FromBase64String(t.GetProperty("public_key_base64").GetString()!),
                Convert.FromBase64String(t.GetProperty("signature_base64").GetString()!),
                Convert.FromHexString(t.GetProperty("message_hex").GetString()!)), t.GetProperty("id").GetString());
        foreach (var t in Fx.Load("ed25519-boundaries.json").GetProperty("tests").EnumerateArray())
            Assert.Equal(t.GetProperty("accept").GetBoolean(), Sdpp.StrictVerify(Convert.FromHexString(t.GetProperty("key").GetString()!),
                Convert.FromHexString(t.GetProperty("sig").GetString()!), Encoding.UTF8.GetBytes(t.GetProperty("msg").GetString()!)));
    }

    [Fact]
    public void VersionEnvelopes()
    {
        foreach (var c in Fx.Vectors.GetProperty("version_envelopes").EnumerateArray())
        {
            var line = c.GetProperty("record").GetString()!;
            var expected = c.GetProperty("expected").GetString()!;
            var ex = Assert.ThrowsAny<SdppException>(() => Sdpp.ParseRecord(line));
            if (expected == "Unable to verify") Assert.IsType<SdppUnsupportedException>(ex);
            else Assert.IsAssignableFrom<SdppFormatException>(ex);
            var report = Sdpp.Verify(Fx.Content, Encoding.UTF8.GetBytes(line + "\n"), lookupTxt: Fx.NoNetwork, fetchHttpsKey: Fx.NoNetwork);
            Assert.Equal(expected, report.Records[0].Status);
        }
    }

    private static Result Status(byte[] content, byte[]? sidecar, Func<string, Answer>? resolve = null, TsaRoots? roots = null, string? filename = null) =>
        Sdpp.Verify(content, sidecar, filename, tsaRoots: roots, lookupTxt: resolve ?? Fx.SecureLookup, fetchHttpsKey: Fx.NoNetwork).Records[0];

    [Fact]
    public void ProtocolNegativeCases()
    {
        Assert.Equal("Invalid", Status(Fx.Content.Concat("x"u8.ToArray()).ToArray(), Fx.Sidecar, Fx.NoNetwork).Status);
        var moved = Fx.Replace(Fx.Sidecar, "t=1795284000", "t=1795284001");
        Assert.Equal("Signature does not match the enclosed key", Status(Fx.Content, moved, Fx.NoNetwork).Reason);
        var noncanonical = Fx.Replace(Fx.Sidecar, "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=", "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh=");
        Assert.Equal("Invalid", Status(Fx.Content, noncanonical, Fx.NoNetwork).Status);
        Assert.Equal("Unable to verify", Status(Fx.Content, Fx.Sidecar, _ => new Answer(Array.Empty<string>(), "secure")).Status);
        Assert.Equal("Revoked", Status(Fx.Content, Fx.Sidecar, _ => new Answer(new[] { Sdpp.RevocationTxtRecord() }, "insecure")).Status);

        var stamped = Encoding.ASCII.GetBytes(Fx.P.GetProperty("record").GetString() + "; tst=" + Fx.Stamp.GetProperty("token_base64").GetString() + "\n");
        var result = Status(Fx.Content, stamped, roots: "public");
        Assert.Equal(("Verified (DNSSEC)", "untrusted"), (result.Status, result.TimeEvidence!.Status));
        Assert.Equal("Unsigned", Sdpp.Verify(Fx.Content).Records[0].Status);
        Assert.False(Sdpp.IsVerified(Sdpp.Verify(Fx.Content)));

        var pdf = Fx.Case("pdf");
        var unsigned = Fx.Unsigned("pdf");
        var detached = Encoding.ASCII.GetString(Sdpp.SignDetached(unsigned, "example.org", "key1", Fx.Key, time: Fx.T)).TrimEnd('\n');
        var forged = Fx.Replace(Fx.Signed("pdf"), pdf.GetProperty("record").GetString()!, detached);
        Assert.NotEqual(Fx.Signed("pdf"), forged);
        Assert.Equal("Signature does not match the enclosed key", Status(forged, null, Fx.NoNetwork).Reason);

        var broken = Fx.Signed("html").Concat("<p>after</p>\n"u8.ToArray()).ToArray();
        Assert.Equal("Invalid", Status(broken, null, Fx.NoNetwork, filename: "page.html").Status);
    }

    [Fact]
    public void DnsAssuranceCases()
    {
        var other = Sdpp.PublicKey(Sdpp.LoadPrivateKey(Enumerable.Repeat((byte)1, 32).ToArray()));
        foreach (var c in Fx.Load("sdpp-dns-assurance-cases-00.json").GetProperty("cases").EnumerateArray())
        {
            string? Get(string k) => c.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var id = Get("id");
            Answer Resolve(string name)
            {
                var state = Get("dnssec_status");
                if ((c.TryGetProperty("resolver_trusted", out var rt) && rt.ValueKind == JsonValueKind.False)
                    || Get("transport") == "https-authentication-failed" || state is "bogus" or "resolver-error")
                    throw new SdppDiscoveryException("Simulated discovery failure");
                IReadOnlyList<string> txt = Get("key_record") switch
                {
                    "different" => new[] { Sdpp.DnsTxtRecord(other) },
                    "p=" => new[] { Sdpp.RevocationTxtRecord() },
                    "invalid-base64" => new[] { "v=SDPP1; k=ed25519; p=!" },
                    "missing" => Array.Empty<string>(),
                    "two-sdpp-candidates" => Fx.Secure.Txt.Concat(Fx.Secure.Txt).ToArray(),
                    _ => Fx.Secure.Txt,
                };
                return new Answer(txt, state is "secure" or "insecure" ? state : "indeterminate");
            }
            byte[] Confirm(string domain, string selector)
            {
                var https = Get("https_key");
                Assert.True(https is not null, $"{id}: unexpected publisher contact");
                if (https == "unavailable") throw new SdppDiscoveryException("Simulated HTTPS failure");
                return https == "match" ? Sdpp.PublicKey(Fx.Key) : other;
            }
            var mismatch = Get("digest") == "mismatch";
            var content = mismatch ? Fx.Content.Concat("!"u8.ToArray()).ToArray() : Fx.Content;
            var report = Sdpp.Verify(content, Fx.Sidecar, lookupTxt: Resolve, fetchHttpsKey: Confirm);
            Assert.True(Get("expect")!.Split(';')[0] == report.Records[0].Status, $"{id}: got {report.Records[0].Status} ({report.Records[0].Reason})");
            if (mismatch) Assert.Equal(0, report.KeyLookups);
        }
    }
}

public class TimestampTests
{
    [Fact]
    public void PublishedTimestampExample()
    {
        var token = Convert.FromBase64String(Fx.Stamp.GetProperty("token_base64").GetString()!);
        var signature = Convert.FromBase64String(Fx.P.GetProperty("signature_base64").GetString()!);
        var rootPem = Fx.Stamp.GetProperty("tsa_root_pem").GetString()!;
        var proof = Sdpp.VerifyTimestamp(token, signature, rootPem);
        Assert.Equal(Fx.Stamp.GetProperty("trusted_time").GetInt64(), proof.Time);
        Assert.Contains("SDPP TEST ONLY", proof.Authority);
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(token, signature, "public"));
        Assert.ThrowsAny<SdppException>(() => Sdpp.LoadTsaRoots(Array.Empty<byte>()));
        var badSig = (byte[])signature.Clone();
        badSig[0] ^= 1;
        Assert.Throws<SdppEvidenceException>(() => Sdpp.VerifyTimestamp(token, badSig, rootPem));

        var stamped = Encoding.ASCII.GetBytes(Fx.P.GetProperty("record").GetString() + "; tst=" + Fx.Stamp.GetProperty("token_base64").GetString() + "\n");
        var report = Sdpp.Verify(Fx.Content, stamped, tsaRoots: Encoding.ASCII.GetBytes(rootPem), lookupTxt: Fx.SecureLookup);
        var ev = report.Records[0].TimeEvidence!;
        Assert.Equal(("trusted", (long?)Fx.Stamp.GetProperty("trusted_time").GetInt64()), (ev.Status, ev.TrustedTime));
        Assert.Equal(new[] { Fx.Stamp.GetProperty("token_base64").GetString()! }, Sdpp.ParseRecord(stamped[..^1]).TimestampTokens);
    }

    [Fact]
    public void RequestRejectsInvalidRecords()
    {
        Assert.ThrowsAny<SdppException>(() => Sdpp.TimestampRequest(Fx.Replace(Fx.Sidecar, "t=1795284000", "t=1795284001")));
        var query = Sdpp.TimestampRequest(Fx.Sidecar);
        Assert.Equal(0x30, query[0]);
        var imprint = SHA256.HashData(Convert.FromBase64String(Fx.P.GetProperty("signature_base64").GetString()!));
        Assert.Equal(Fx.Stamp.GetProperty("signature_imprint_sha256").GetString(), Convert.ToHexString(imprint).ToLowerInvariant());
        Assert.Contains(Convert.ToHexString(imprint), Convert.ToHexString(Sdpp.TimestampRequest(Fx.Sidecar, "last")));
    }
}

public class EmbeddedTests
{
    private static readonly Dictionary<string, Func<byte[], byte[], int>> Flip = new()
    {
        ["png"] = (u, s) => 40, ["jpeg"] = (u, s) => s.Length - 40, ["webp"] = (u, s) => 24, ["gif"] = (u, s) => 24,
        ["pdf"] = (u, s) => 200, ["mov"] = (u, s) => u.Length - 40, ["mp4"] = (u, s) => u.Length - 40, ["webm"] = (u, s) => 80,
        ["mp3"] = (u, s) => 600, ["docx"] = (u, s) => 100, ["xlsx"] = (u, s) => 100, ["pptx"] = (u, s) => 100,
        ["html"] = (u, s) => 60, ["js"] = (u, s) => 20, ["css"] = (u, s) => 15, ["json"] = (u, s) => 12,
    };

    public static IEnumerable<object[]> Bindings() => Fx.Embedded.Select(c => new object[] { c.GetProperty("binding").GetString()! });

    [Fact]
    public void SupportedFormatsMatchVectors() =>
        Assert.Equal(Fx.Embedded.Select(c => c.GetProperty("binding").GetString()!), Sdpp.SupportedFormats);

    [Theory]
    [MemberData(nameof(Bindings))]
    public void EmbeddedVector(string binding)
    {
        var c = Fx.Case(binding);
        var unsigned = Fx.Unsigned(binding);
        var signed = Fx.Signed(binding);
        var name = Fx.Names.GetValueOrDefault(binding);
        var found = Sdpp.ExtractEmbedded(signed)!;
        Assert.Equal(binding, found.Format);
        Assert.Equal(unsigned, found.Content);
        Assert.Equal(Encoding.UTF8.GetBytes(c.GetProperty("record").GetString() + "\n"), found.Payload);
        Assert.Equal(c.GetProperty("content_sha256_base64").GetString(), Convert.ToBase64String(SHA256.HashData(unsigned)));
        Assert.Equal(binding, Sdpp.DetectFormat(signed));
        Assert.Equal(unsigned, Sdpp.StripEmbedded(signed));
        Assert.Equal("Verified (DNSSEC)", Sdpp.Verify(signed, lookupTxt: Fx.SecureLookup).Records[0].Status);
        Assert.True(Sdpp.VerifyOffline(signed)[0].Valid);
        Assert.Equal(signed, Sdpp.SignEmbedded(unsigned, "example.org", "key1", Fx.Key, time: Fx.T, filename: name));
        var result = Sdpp.SignFile(unsigned, "example.org", "key1", Fx.Key, time: Fx.T, filename: name);
        Assert.Equal(("embedded", binding, (byte[]?)null), (result.Mode, result.Format, result.Sidecar));
        Assert.Equal(signed, result.File);
        var flipped = (byte[])signed.Clone();
        flipped[Flip[binding](unsigned, signed)] ^= 1;
        Assert.Equal("Invalid", Sdpp.Verify(flipped, lookupTxt: Fx.SecureLookup).Records[0].Status);
        Assert.Equal("Unsigned", Sdpp.Verify(unsigned, filename: name, lookupTxt: Fx.NoNetwork).Records[0].Status);
    }

    [Fact]
    public void SignFileFallsBackAndOtherFiles()
    {
        var text = "plain text"u8.ToArray();
        Assert.Null(Sdpp.ExtractEmbedded(text));
        Assert.Null(Sdpp.DetectFormat(text, "notes.txt"));
        Assert.ThrowsAny<SdppFormatException>(() => Sdpp.StripEmbedded(text));
        var result = Sdpp.SignFile(text, "example.org", "key1", Fx.Key, time: Fx.T);
        Assert.Equal(("detached", (string?)null), (result.Mode, result.Format));
        Assert.Equal(text, result.File);
        Assert.True(Sdpp.VerifyOffline(result.File, result.Sidecar)[0].Valid);
        var cosigned = Sdpp.SignDetached(text, "example.com", "k2", Sdpp.GenerateKey(), existingSidecar: result.Sidecar,
            source: "https://example.com/notes.txt");
        var lines = Sdpp.ParseSidecar(cosigned);
        Assert.Equal(2, lines.Count);
        Assert.Equal("https://example.com/notes.txt", Sdpp.ParseRecord(lines[1]).Source);
        Assert.Equal("detached", Sdpp.SignFile(Fx.Unsigned("png"), "example.org", "key1", Fx.Key, embed: false, time: Fx.T).Mode);
    }

    [Fact]
    public void SignFolder()
    {
        var root = Fx.Scratch("folder");
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "sub"));
            File.WriteAllBytes(Path.Combine(root, "sub", "image.png"), Fx.Unsigned("png"));
            File.WriteAllBytes(Path.Combine(root, "notes.txt"), "hello"u8.ToArray());
            File.WriteAllBytes(Path.Combine(root, ".hidden"), "skip"u8.ToArray());
            var written = Sdpp.SignFolder(root, "example.org", "key1", Fx.Key);
            Assert.Equal(new[] { "image.png", "notes.txt.sdpp" }, written.Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
            Assert.Empty(Sdpp.SignFolder(root, "example.org", "key1", Fx.Key));
            Assert.True(Sdpp.IsVerified(Sdpp.Verify(File.ReadAllBytes(Path.Combine(root, "sub", "image.png")), lookupTxt: Fx.SecureLookup)));
            Assert.True(Sdpp.IsVerified(Sdpp.Verify("hello"u8.ToArray(), File.ReadAllBytes(Path.Combine(root, "notes.txt.sdpp")), lookupTxt: Fx.SecureLookup)));
        }
        finally { Directory.Delete(root, true); }
    }
}
