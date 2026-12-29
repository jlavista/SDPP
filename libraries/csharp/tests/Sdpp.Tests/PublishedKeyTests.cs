using System.IO.Compression;
using System.Text;

namespace Sdpp.Tests;

public class PublishedKeyTests
{
    private const string Domain = "example.org", Selector = "key1", Algorithm = "mldsa87";
    private const string Ph = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==";
    private const string Stem = "gh7q-lenc-mzts-7hep-z4d3";
    private const string Name = Stem + ".json";
    private const string Url = "https://example.org/.well-known/sdpp/" + Name;
    private static readonly string Json = Fx.Ref.S("https_body");
    private const string Marker = """{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}""" + "\n";
    private static byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);
    private static Answer Unsigned(string name) => new(Fx.Secure.Txt, "insecure");

    [Fact]
    public void ExactlyOneHundredBitsLocateButNeverAuthorize()
    {
        var abc = Convert.ToBase64String(Core.KeyDigest(Bytes("abc")));
        Assert.Equal("3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==", abc);
        Assert.Equal("3wxt-limt-mf5l-vtcb-one2", Sdpp.KeyFileStem(abc));
        var other = Sdpp.HttpsKeyFile(new byte[2592], Domain, Selector);
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([Bytes(Json), Bytes(other)]));
        Sdpp.CheckKeyFiles([Bytes(Json), Bytes(other.Replace("key1", "key2"))]);
        foreach (var bad in new[] { abc[..86], abc[..85] + "x==", Convert.ToBase64String(new byte[63]),
                     Convert.ToBase64String(new byte[65]), abc.Replace('+', '-') })
        {
            Assert.Throws<SdppFormatException>(() => Sdpp.KeyFileStem(bad));
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(Json.Replace(Ph, bad))));
        }
        var digest = Convert.FromBase64String(Ph);
        digest[12] ^= 0x08;
        var collision = Convert.ToBase64String(digest);
        Assert.Equal(Stem, Sdpp.KeyFileStem(collision));
        var altered = Bytes(Json.Replace(Ph, collision));
        Assert.Throws<SdppFormatException>(() => Sdpp.CheckKeyFiles([Bytes(Json), altered]));
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.ValidateKeyFile(Bytes(Json), Domain, Selector, Algorithm, collision, Name));
        var net = new Net { Dns = Unsigned, Https = (_, _, _) => altered };
        var result = net.Verify(Fx.Content, Fx.Sidecar).Records.Single();
        Assert.Equal(Sdpp.UnableToVerify, result.Status);
        digest[12] ^= 0x18;
        Assert.NotEqual(Stem, Sdpp.KeyFileStem(Convert.ToBase64String(digest)));
    }

    [Fact]
    public void RevocationIsInspectableButHasNoLocationOrActiveBinding()
    {
        Assert.Equal(Marker, Sdpp.RevocationHttpsKeyFile(Domain, Selector, Ph, Algorithm));
        Assert.Throws<SdppFormatException>(() => Sdpp.RevocationHttpsKeyFile(Domain, Selector, "", Algorithm));
        var body = Bytes(Marker);
        var file = Sdpp.InspectKeyFile(body);
        Assert.Equal((Domain, Selector, Algorithm, ""), (file.Domain, file.Selector, file.Algorithm, file.Ph));
        Assert.True(file.Revoked);
        Assert.Null(file.Filename);
        Assert.Null(file.Url);
        Assert.Null(file.PublicKeyBase64);
        Assert.Equal(file, PublishedKey.Parse(body, PublishedKey.Source.Archive));
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.ValidateKeyFile(body, Domain, Selector, Algorithm, Ph, Name));
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([body]));
        foreach (var bad in new[] { Marker.TrimEnd(), Marker.Replace("}", ",\"na\":1}"), Marker.Replace("\n", "\r\n"),
                     Marker + "\n", Json.Replace(Ph, "") })
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(bad)));
        var net = new Net { Dns = Unsigned, Https = (_, _, _) => body };
        Assert.Equal(Sdpp.UnableToVerify, net.Verify(Fx.Content, Fx.Sidecar).Records.Single().Status);
    }

    [Fact]
    public void RenamedExportsAreSelfDescribingButNotAuthorized()
    {
        var key = Fx.Key.PublicKey;
        Assert.Equal(Json, Sdpp.HttpsKeyFile(key, Domain, Selector));
        Assert.Equal(Json, Sdpp.PublicKeyFile(key, Domain, Selector));
        Assert.Equal(Url, Sdpp.PublicKeyUrl(Domain, Selector, Ph));
        var work = Fx.Scratch("published-keys");
        try
        {
            var original = Path.Combine(work, Name);
            var download = Path.Combine(work, "download");
            File.WriteAllBytes(original, Bytes(Json));
            File.Move(original, download);
            var file = Sdpp.InspectKeyFile(File.ReadAllBytes(download));
            Assert.Equal((Domain, Selector, Ph, Name, Url), (file.Domain, file.Selector, file.Ph, file.Filename, file.Url));
            Assert.Equal(key, Convert.FromBase64String(file.PublicKeyBase64!));
        }
        finally { Directory.Delete(work, true); }
        foreach (var field in new[] { "\"v\":\"SDPP1\",", "\"d\":\"example.org\",", "\"s\":\"key1\",", "\"a\":\"mldsa87\"," })
        foreach (var replacement in new[] { "", field + field, field[..5] + "\"," })
        {
            var broken = Bytes(Json.Replace(field, replacement));
            Assert.Throws<SdppFormatException>(() => Sdpp.ValidateKeyFile(broken, Domain, Selector, Algorithm, Ph, Name));
        }
        foreach (var bad in new[] { Fx.Ref.S("dns_txt"), Convert.ToBase64String(key), Json.Replace(Domain, "Example.org"),
                     Json.Replace(Domain, "example.org."), Json.Replace(Selector, "-bad"), Json.Replace("}", ",\"na\":01}"),
                     Json.Replace("}", ",\"na\":253402300800}"), Json.Replace("}", ",\"na\":\"1\"}"),
                     Json.Replace(Algorithm, "mldsa65"), Json.Replace(Algorithm, "future") })
            Assert.Throws<SdppFormatException>(() => Sdpp.InspectKeyFile(Bytes(bad)));
        Assert.False(Sdpp.IsVerified(Net.Secure().Verify(Fx.Content, Bytes(Json))));
    }

    [Fact]
    public void PublisherIdentityAndConflicts()
    {
        var txt = Bytes(Json);
        foreach (var (from, to, reason) in new[] { (Domain, "sub.example.org", "domain"),
                     (Selector, "key2", "selector"), (Algorithm, "mldsa65", "algorithm") })
        {
            var changed = Bytes(from == Algorithm ? Sdpp.HttpsKeyFile(new byte[1952], Domain, Selector) : Json.Replace(from, to));
            var error = Assert.Throws<SdppDiscoveryException>(() =>
                Sdpp.ValidateKeyFile(changed, Domain, Selector, Algorithm, Ph, Name));
            Assert.Contains(reason + " mismatch", error.Message);
        }
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.ValidateKeyFile(txt, Domain, Selector, Algorithm, Ph, "key1.txt"));
        Sdpp.CheckKeyFiles([txt, Bytes(Sdpp.PublicKeyFile(Fx.Key.PublicKey, Domain, Selector)),
            Bytes(Sdpp.HttpsKeyFile(Fx.Key.PublicKey, "sub.example.org", Selector))]);
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([txt, Bytes(Json.Replace("key1", "key2"))]));
        Assert.Throws<SdppDiscoveryException>(() => Sdpp.CheckKeyFiles([txt, Bytes(Sdpp.HttpsKeyFile(Fx.Key.PublicKey, Domain, Selector, 0))]));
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
        Assert.Equal(Url, oldUrl);
        var history = Sdpp.ValidateKeyFile(Bytes(Json), Domain, Selector, record.Algorithm, original, Name);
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
                var url = Url + (day == 11 ? "?other" : "");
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
                Assert.Equal(4096, limit);
                Assert.True(bytes.Length <= 65536);
                return Bytes(url.Contains("20160110000000id_/") ? Marker : Json);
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
                Assert.EndsWith($"201601{newest - i:D2}000000id_/{Url}", witness.Observations[i].Url);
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
    public void GzipReplayPreservesBytesAndEnforcesBothLimits()
    {
        static byte[] Gzip(byte[] body)
        {
            using var wire = new MemoryStream();
            using (var gzip = new GZipStream(wire, CompressionMode.Compress, true)) gzip.Write(body);
            return wire.ToArray();
        }
        static byte[] Read(byte[] wire, string encoding = "gzip", int? gzipLimit = 8192, string type = "application/json",
            int status = 200, int seconds = 5)
        {
            using var response = new HttpResponseMessage((System.Net.HttpStatusCode)status) { Content = new ByteArrayContent(wire) };
            response.Content.Headers.ContentEncoding.Add(encoding);
            response.Content.Headers.TryAddWithoutValidation("Content-Type", type);
            return Doh.ResponseBytes(response, "application/json", 4096, DateTime.UtcNow.AddSeconds(seconds),
                CancellationToken.None, gzipWireLimit: gzipLimit);
        }

        var body = Bytes(Json);
        var wire = Gzip(body);
        Assert.Equal(body, Read(wire, "GZip", type: "application/json; charset=utf-8"));
        Assert.Equal(wire, Read(wire, "identity"));
        Assert.Equal(4096, Read(Gzip(new byte[4096])).Length);
        Assert.Throws<SdppDiscoveryException>(() => Read(Gzip(new byte[4097])));
        Assert.Throws<SdppDiscoveryException>(() => Read(wire, "br"));
        Assert.Throws<SdppDiscoveryException>(() => Read(wire, gzipLimit: null));
        Assert.Throws<SdppDiscoveryException>(() => Read(wire, type: "text/plain"));
        Assert.Throws<SdppDiscoveryException>(() => Read(wire, status: 302));
        Assert.True(Xunit.Record.Exception(() => Read(wire, seconds: -1)) is OperationCanceledException or SdppDiscoveryException);
        Assert.True(Xunit.Record.Exception(() => Read(wire[..^1])) is InvalidDataException or SdppDiscoveryException);
        // Use the optional gzip filename to reach the wire limit without changing the plaintext.
        byte[] Padded(int length)
        {
            byte[] bytes = [.. wire[..10], .. Enumerable.Repeat((byte)'x', length - wire.Length - 1), 0, .. wire[10..]];
            bytes[3] |= 8;
            return bytes;
        }
        Assert.Equal(body, Read(Padded(8192)));
        Assert.Throws<SdppDiscoveryException>(() => Read(Padded(8193)));
    }

    [Fact]
    public void ArchiveChecksOriginalIdentityAtTheExactUrl()
    {
        var index = Bytes("[[\"timestamp\",\"original\",\"statuscode\",\"digest\"],[\"20160101000000\",\""
            + Url + "\",\"200\",\"-\"]]");
        var dns = Fx.Ref.S("dns_txt");
        var future = Json.Replace(Algorithm, "future-1").Replace(Convert.ToBase64String(Fx.Key.PublicKey), "+/8=")
            .Replace(Ph, Core.B64(Core.KeyDigest(Convert.FromBase64String("+/8="))));
        var largeKey = new byte[2952];
        var full = Json.Replace(Algorithm, "future1").Replace(Core.B64(Fx.Key.PublicKey), Core.B64(largeKey))
            .Replace(Ph, Core.B64(Core.KeyDigest(largeKey)));
        Assert.Equal(4096, full.Length);
        var conflicts = new[] { Json.Replace(Domain, "sub.example.org"), Json.Replace(Selector, "key2"),
            Sdpp.HttpsKeyFile(new byte[1952], Domain, Selector), Json.Replace("}", ",\"na\":0}"),
            full, future, Marker.Replace(Algorithm, "future-1") };
        var malformed = new[] { dns, Json.Replace("\n", "\r\n"), Json.TrimEnd(), Json.Replace(Algorithm, "mldsa65"),
            full.Replace(Domain, "x" + Domain), future.Replace("+/8=", "+/9="), future.Replace("+/8=", ""), future.Replace("+/8=", "AAAA") };
        foreach (var capture in conflicts.Concat(malformed))
        {
            var policy = new WitnessOptions(Ids: ["ia"], Get: (_, _, at) => at is null ? index : Bytes(capture));
            var result = Sdpp.Verify(Fx.Content, Fx.Sidecar, witness: policy, lookupProvider: (name, _) => Unsigned(name));
            Assert.Equal(malformed.Contains(capture) ? Sdpp.VerifiedDns : Sdpp.UnableToVerify, result.Records.Single().Status);
        }
    }
}
