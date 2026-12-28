using System.Text;

namespace Sdpp.Tests;

public class PublishedKeyTests
{
    private const string Domain = "example.org", Selector = "key1", Algorithm = "mldsa87";
    private const string Ph = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==";
    private const string Stem = "gh7q-lenc-mzts-7hep-z4d3";
    private const string Url = "https://example.org/.well-known/sdpp/" + Stem;
    private const string Txt = "v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=" + Ph + "\n";
    private static byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);
    private static Answer Unsigned(string name) => new(Fx.Secure.Txt, "insecure");

    [Fact]
    public void ExactlyOneHundredBitsLocateButNeverAuthorize()
    {
        var abc = Convert.ToBase64String(Core.KeyDigest(Bytes("abc")));
        Assert.Equal("3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==", abc);
        Assert.Equal("3wxt-limt-mf5l-vtcb-one2.txt", Sdpp.InspectKeyFile(Bytes(Txt.Replace(Ph, abc))).Filename);
        var other = Txt.Replace(Ph, abc);
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([Bytes(Txt), Bytes(other)]));
        Sdpp.CheckKeyFiles([Bytes(Txt), Bytes(other.Replace("key1", "key2"))]);
        foreach (var bad in new[] { abc[..86], abc[..85] + "x==", Convert.ToBase64String(new byte[63]),
                     Convert.ToBase64String(new byte[65]), abc.Replace('+', '-') })
        {
            Assert.Throws<SdppFormatException>(() => Sdpp.KeyFileStem(bad));
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(Txt.Replace(Ph, bad))));
        }
        var digest = Convert.FromBase64String(Ph);
        digest[12] ^= 0x08;
        var collision = Convert.ToBase64String(digest);
        Assert.Equal(Stem, Sdpp.KeyFileStem(collision));
        var altered = Bytes(Txt.Replace(Ph, collision));
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([Bytes(Txt), altered]));
        var net = new Net { Dns = Unsigned, Https = (_, _, _) => altered };
        var result = net.Verify(Fx.Content, Fx.Sidecar).Records.Single();
        Assert.Equal(Sdpp.UnableToVerify, result.Status);
        Assert.Equal("Public key hash mismatch", result.Reason);
        digest[12] ^= 0x10;
        var changed = Sdpp.InspectKeyFile(Bytes(Txt.Replace(Ph, Convert.ToBase64String(digest))));
        Assert.NotEqual(Stem + ".txt", changed.Filename);
        Assert.Equal(Selector, changed.Selector);
    }

    [Fact]
    public void RevocationIsInspectableButHasNoLocationOrActiveBinding()
    {
        var tombstone = Txt.Replace(Ph, "").TrimEnd('\n');
        foreach (var ending in new[] { "", "\n" })
        {
            var body = Bytes(tombstone + ending);
            var file = Sdpp.InspectKeyFile(body);
            Assert.Equal((Domain, Selector, Algorithm, ""), (file.Domain, file.Selector, file.Algorithm, file.Ph));
            Assert.True(file.Revoked);
            Assert.Null(file.Filename);
            Assert.Null(file.Url);
            Assert.Equal(file, PublishedKey.Parse(body, PublishedKey.Source.Archive));
            Assert.Throws<SdppDiscoveryException>(() => Sdpp.ValidateKeyFile(body, Domain, Selector, Algorithm, Ph, Stem + ".txt"));
            Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([body]));
        }
        Assert.Throws<SdppFormatException>(() => Sdpp.KeyFileStem(""));
        foreach (var suffix in new[] { "; na=1", "\r\n", "\n\n" })
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(tombstone + suffix)));
        var net = new Net { Dns = Unsigned, Https = (_, _, _) => Bytes(tombstone + "\r\n") };
        Assert.Equal(Sdpp.UnableToVerify, net.Verify(Fx.Content, Fx.Sidecar).Records.Single().Status);
    }

    [Fact]
    public void RenamedExportsAreSelfDescribingButNotAuthorized()
    {
        var key = Fx.Key.PublicKey;
        Assert.Equal(Txt, Sdpp.HttpsKeyFile(key, Domain, Selector));
        var work = Fx.Scratch("published-keys");
        try
        {
            foreach (var ext in new[] { ".txt", ".pub" })
            {
                var text = ext == ".txt" ? Txt : Sdpp.PublicKeyFile(key, Domain, Selector);
                var original = Path.Combine(work, Stem + ext);
                var download = Path.Combine(work, "download.txt");
                File.WriteAllBytes(original, Bytes(text));
                File.Move(original, download);
                var file = Sdpp.InspectKeyFile(File.ReadAllBytes(download));
                File.Delete(download);
                Assert.Equal((Domain, Selector, Ph, Stem + ext, Url + ext),
                    (file.Domain, file.Selector, file.Ph, file.Filename, file.Url));
                Assert.Equal(file, Sdpp.InspectKeyFile(Bytes(text.TrimEnd('\n'))));
                var crlf = Bytes(text.Replace("\n", "\r\n"));
                Assert.Throws<SdppFormatException>(() => Sdpp.ValidateKeyFile(crlf, Domain, Selector, Algorithm, Ph, Stem + ext));
                if (ext == ".pub")
                {
                    Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(crlf));
                    Assert.Throws<SdppFormatException>(() => PublishedKey.Parse(crlf, PublishedKey.Source.Confirmation));
                }
                foreach (var field in new[] { "v=SDPP1; ", "d=example.org; ", "s=key1; ", "a=mldsa87; " })
                {
                    Assert.Equal(2, text.Split(field).Length);
                    foreach (var replacement in new[] { "", field + field, field[..2] + "; " })
                    {
                        var broken = Bytes(text.Replace(field, replacement));
                        Assert.Throws<SdppFormatException>(() => Sdpp.ValidateKeyFile(broken, Domain, Selector, Algorithm, Ph, Stem + ext));
                    }
                }
            }
        }
        finally { Directory.Delete(work, true); }
        foreach (var bad in new[] { Fx.Ref.S("dns_txt"), Convert.ToBase64String(key), Txt.Replace(Domain, "Example.org"),
                     Txt.Replace(Domain, "example.org."), Txt.Replace(Selector, "-bad"), Txt.Replace("\n", "; na=01\n"),
                     Txt.Replace("\n", "; ph=" + Ph), Sdpp.PublicKeyFile(key, Domain, Selector).Replace(Algorithm, "mldsa65") })
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(bad)));
        Assert.False(Sdpp.IsVerified(Net.Secure().Verify(Fx.Content, Bytes(Txt))));
    }

    [Fact]
    public void PublisherIdentityAndConflicts()
    {
        var txt = Bytes(Txt);
        foreach (var (from, to, reason) in new[] { (Domain, "sub.example.org", "domain"),
                     (Selector, "key2", "selector"), (Algorithm, "mldsa65", "algorithm") })
        {
            var changed = Bytes(Txt.Replace(from, to));
            var error = Assert.Throws<SdppDiscoveryException>(() =>
                Sdpp.ValidateKeyFile(changed, Domain, Selector, Algorithm, Ph, Stem + ".txt"));
            Assert.Contains(reason + " mismatch", error.Message);
        }
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.ValidateKeyFile(txt, Domain, Selector, Algorithm, Ph, "key1.txt"));
        Sdpp.CheckKeyFiles([txt, Bytes(Sdpp.PublicKeyFile(Fx.Key.PublicKey, Domain, Selector)),
            Bytes(Sdpp.HttpsKeyFile(Fx.Key.PublicKey, "sub.example.org", Selector))]);
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([txt, Bytes(Txt.Replace("key1", "key2"))]));
        var net = new Net { Dns = Unsigned, Https = (_, _, _) => txt };
        byte[] sidecar = [.. Fx.Sidecar, .. Fx.Sidecar, .. Sdpp.SignDetached(Fx.Content, "sub.example.org", Selector, Fx.Key),
            .. Sdpp.SignDetached(Fx.Content, Domain, "key2", Fx.Key)];
        var report = net.Verify(Fx.Content, sidecar);
        Assert.Equal(new[] { Sdpp.VerifiedDnsHttps, Sdpp.VerifiedDnsHttps, Sdpp.UnableToVerify, Sdpp.UnableToVerify },
            report.Records.Select(r => r.Status));
        Assert.Equal(3, report.HttpsLookups);
    }

    [Fact]
    public void OriginalKeyLocatesHistoryButCannotOverrideDns()
    {
        var record = Sdpp.ParseRecord(Fx.RecordLine);
        var original = Sdpp.KeyFingerprint(record.PublicKey);
        var next = new PrivateKey(Algorithm, new byte[32]);
        var rotated = Sdpp.KeyFingerprint(next.PublicKey);
        Assert.NotEqual(Sdpp.KeyFileStem(original), Sdpp.KeyFileStem(rotated));
        var net = new Net { Dns = _ => throw new SdppDiscoveryException("offline") };
        Assert.False(Sdpp.IsVerified(net.Verify(Fx.Content, Fx.Sidecar)));
        Assert.Empty(net.Fetches);
        var oldUrl = Sdpp.HttpsKeyUrl(record.Domain, record.Selector, original);
        Assert.Equal(Url + ".txt", oldUrl);
        var history = Sdpp.ValidateKeyFile(Bytes(Txt), Domain, Selector, record.Algorithm, original, Stem + ".txt");
        Assert.Equal(oldUrl, history.Url);
        var current = new Net
        {
            Dns = _ => new([Sdpp.DnsTxtRecord(next.PublicKey)], "insecure"),
            Https = (domain, selector, ph) =>
            {
                Assert.Equal(rotated, ph);
                return Bytes(Sdpp.HttpsKeyFile(next.PublicKey, domain, selector));
            },
        };
        byte[] both = [.. Sdpp.SignDetached(Fx.Content, Domain, Selector, next), .. Fx.Sidecar];
        var report = current.Verify(Fx.Content, both);
        Assert.Equal(new[] { Sdpp.VerifiedDnsHttps, Sdpp.UnableToVerify }, report.Records.Select(r => r.Status));
        Assert.Equal(1, report.HttpsLookups);
    }

    [Fact]
    public void ArchiveWindowIsNewestFirstAndReportsTruncation()
    {
        int[] days = [1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 10, 10, 11, 12, 33];
        foreach (var id in new[] { "ia", "arquivo" })
        foreach (var (count, size) in new[] { (8, 65536), (9, 0), (days.Length, 0), (8, 65537) })
        {
            var rows = days.Take(count).Select(day =>
            {
                var stamp = $"201601{day:D2}000000";
                var url = Url + ".txt" + (day == 11 ? "?other" : "");
                var status = day == 12 ? "404" : "200";
                return id == "ia" ? $"[\"{stamp}\",\"{url}\",\"{status}\",\"-\"]"
                    : $"{{\"timestamp\":\"{stamp}\",\"url\":\"{url}\",\"status\":\"{status}\",\"digest\":\"-\"}}";
            });
            var index = id == "ia" ? "[[\"timestamp\",\"original\",\"statuscode\",\"digest\"]," + string.Join(",", rows) + "]"
                : string.Join("\n", rows);
            var bytes = Bytes(index.PadRight(size));
            var policy = new WitnessOptions(Ids: [id], Get: (url, limit, at) =>
            {
                if (at is null)
                {
                    Assert.Equal(65536, limit);
                    Assert.EndsWith(id == "ia" ? "&limit=-9" : "&sort=reverse&limit=9", url);
                    return bytes;
                }
                Assert.Equal(512, limit);
                Assert.True(bytes.Length <= 65536);
                return Bytes(url.Contains("20160110000000id_/") ? Txt.Replace(Ph, "") : Txt);
            });
            var result = Sdpp.Verify(Fx.Content, Fx.Sidecar, witness: policy, lookupProvider: (name, _) => Unsigned(name)).Records.Single();
            var witness = result.Witnesses.Single();
            Assert.Equal(count >= 9 || bytes.Length > 65536, witness.Note.Contains("truncated"));
            if (bytes.Length > 65536)
            {
                Assert.Empty(witness.Observations);
                Assert.Equal(Sdpp.VerifiedDns, result.Status);
                continue;
            }
            int newest = count == days.Length ? 10 : 8;
            Assert.Equal(8, witness.Observations.Count);
            for (var i = 0; i < 8; i++)
                Assert.EndsWith($"201601{newest - i:D2}000000id_/{Url}.txt", witness.Observations[i].Url);
            Assert.Equal(newest == 10 ? Sdpp.UnableToVerify : Sdpp.VerifiedPublicRecord, result.Status);
        }
    }

    [Fact]
    public void SecureSecondariesCannotReplaceAnUnavailablePrimary()
    {
        foreach (var reserve in new[] { "same", "timeout", "changed", "insecure", "revoked" })
        {
            Answer? Ask(string owner, string id)
            {
                if (id == "google") throw new TimeoutException();
                return (id == "dnssb" ? reserve : "same") switch
                {
                    "timeout" => null,
                    "changed" => new([Fx.Ref.S("dns_txt") + "; na=123"], "secure"),
                    "insecure" => Unsigned(owner),
                    "revoked" => new(["v=SDPP1; a=mldsa87; ph="], "secure"),
                    _ => Fx.Secure
                };
            }
            var report = Sdpp.Verify(Fx.Content, Fx.Sidecar, resolver: "google", lookupProvider: Ask,
                witness: new(Get: (_, _, _) => throw new InvalidOperationException("witness lookup")),
                fetchHttpsKey: (_, _, _) => throw new InvalidOperationException("publisher"));
            var result = report.Records.Single();
            Assert.Equal(reserve == "revoked" ? Sdpp.Revoked : Sdpp.UnableToVerify, result.Status);
            Assert.Equal(reserve is "same" or "timeout", result.Reason.Contains("Primary resolver google unavailable"));
            Assert.Equal(reserve == "timeout" ? new[] { "cloudflare", "quad9" } : new[] { "cloudflare", "quad9", "dnssb" },
                result.Resolvers);
            Assert.Null(result.PublicRecord);
            Assert.Equal(0, report.HttpsLookups);
        }
    }

    [Fact]
    public void ArchiveChecksOriginalIdentityAtTheExactUrl()
    {
        var index = Bytes("[[\"timestamp\",\"original\",\"statuscode\",\"digest\"],[\"20160101000000\",\""
            + Url + ".txt\",\"200\",\"-\"]]");
        var dns = Fx.Ref.S("dns_txt");
        foreach (var capture in new[] { Txt.Replace(Domain, "sub.example.org"), Txt.Replace(Selector, "key2"),
                     Txt.Replace(Algorithm, "mldsa65"), dns, Txt.Replace("\n", "\r\n") })
        {
            var policy = new WitnessOptions(Ids: ["ia"], Get: (_, _, at) => at is null ? index : Bytes(capture));
            var result = Sdpp.Verify(Fx.Content, Fx.Sidecar, witness: policy, lookupProvider: (name, _) => Unsigned(name));
            bool malformed = capture == dns || capture.EndsWith("\r\n", StringComparison.Ordinal);
            Assert.Equal(malformed ? Sdpp.VerifiedDns : Sdpp.UnableToVerify, result.Records.Single().Status);
        }
    }
}
