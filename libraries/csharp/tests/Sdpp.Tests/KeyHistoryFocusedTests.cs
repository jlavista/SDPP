using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Sdpp.Tests;

/// <summary>The <c>historyPointer</c> signing option (<c>; kh=</c>) on every signing function.</summary>
public class FocusedHistoryPointer
{
    private static readonly string Pointer = Convert.ToBase64String(SHA512.HashData("x"u8));

    /// <summary>Values that are not canonical Base64 of 64 octets.</summary>
    private static IEnumerable<string> BadPointers()
    {
        yield return "AAAA";
        yield return "";
        yield return Pointer.TrimEnd('=');
        var chars = Pointer.ToCharArray();
        chars[85]++; // the low bits of the last Base64 digit of 64 octets must be zero
        yield return new string(chars);
        yield return Convert.ToBase64String(new byte[63]);
        yield return Convert.ToBase64String(new byte[65]);
        yield return Pointer + "; zz=1";
    }

    private static string Newest(byte[] sidecarOrPayload) => Sdpp.ParseSidecar(sidecarOrPayload).Last();

    private static string EmbeddedNewest(byte[] file) => Newest(Sdpp.ExtractEmbedded(file)!.Payload!);

    private static void HasPointer(string line)
    {
        Assert.EndsWith("; kh=" + Pointer, line, StringComparison.Ordinal);
        var record = Sdpp.ParseRecord(line);
        Assert.Equal(new[] { KeyValuePair.Create("kh", Pointer) }, record.Evidence);
        Assert.DoesNotContain("kh=", record.Unsigned, StringComparison.Ordinal);
    }

    [SkippableFact]
    public void HistoryPointerIsTheBase64Sha512OfTheNewestLine()
    {
        Assert.Equal(Pointer, Sdpp.HistoryPointer(new[] { "older", "x" }));
        Assert.ThrowsAny<SdppException>(() => Sdpp.HistoryPointer(Array.Empty<string>()));
        Assert.Equal(Pointer, Sdpp.ParseRecord(Newest(Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T,
            historyPointer: Sdpp.HistoryPointer(new[] { "x" })))).Evidence.Single().Value);
    }

    [SkippableFact]
    public void DetachedRecordsCarryThePointer()
    {
        var sidecar = Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T, historyPointer: Pointer);
        Assert.EndsWith($"; kh={Pointer}\n", Encoding.ASCII.GetString(sidecar), StringComparison.Ordinal);
        HasPointer(Newest(sidecar));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(Fx.Content, sidecar).Records.Single().Status);

        // A co-signature: only the new record carries the pointer.
        var both = Sdpp.ParseSidecar(Sdpp.SignDetached(Fx.Content, "example.org", "key2", Fx.Key, time: Fx.T,
            existingSidecar: Fx.Sidecar, historyPointer: Pointer));
        Assert.Equal(Fx.RecordLine, both[0]);
        HasPointer(both[1]);
        Assert.DoesNotContain(Sdpp.ParseSidecar(Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T)), l => l.Contains("kh="));
    }

    [SkippableFact]
    public void EmbeddedAndFileRecordsCarryThePointer()
    {
        var png = Fx.Sample("sample.png");
        var embedded = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T, historyPointer: Pointer);
        HasPointer(EmbeddedNewest(embedded));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(embedded).Records.Single().Status);

        var file = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, time: Fx.T, historyPointer: Pointer);
        Assert.Equal("embedded", file.Mode);
        HasPointer(EmbeddedNewest(file.File));

        var detached = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, embed: false, time: Fx.T, historyPointer: Pointer);
        Assert.Equal("detached", detached.Mode);
        HasPointer(Newest(detached.Sidecar!));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(png, detached.Sidecar).Records.Single().Status);

        var unknown = Sdpp.SignFile(new byte[100], "example.org", "key1", Fx.Key, time: Fx.T, filename: "data.bin", historyPointer: Pointer);
        Assert.Equal("detached", unknown.Mode);
        HasPointer(Newest(unknown.Sidecar!));
    }

    [SkippableFact]
    public void FolderRecordsCarryThePointer()
    {
        var dir = Fx.Scratch("kh-folder");
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "a.png"), Fx.Sample("sample.png"));
            File.WriteAllText(Path.Combine(dir, "notes.txt"), "hello\n");
            var written = Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T, warn: _ => { }, historyPointer: Pointer);
            Assert.Equal(new[] { "a.png", "notes.txt.sdpp" }, written.Select(p => Path.GetRelativePath(dir, p)));
            var png = File.ReadAllBytes(Path.Combine(dir, "a.png"));
            HasPointer(EmbeddedNewest(png));
            Assert.True(Sdpp.IsVerified(Net.Secure().Verify(png)));
            HasPointer(Newest(File.ReadAllBytes(Path.Combine(dir, "notes.txt.sdpp"))));
        }
        finally { Directory.Delete(dir, true); }
    }

    [SkippableFact]
    public void InvalidPointersAreRefusedBeforeSigning()
    {
        var png = Fx.Sample("sample.png");
        var dir = Fx.Scratch("kh-refused");
        try
        {
            File.WriteAllText(Path.Combine(dir, "notes.txt"), "hello\n");
            foreach (var bad in BadPointers())
            {
                Assert.ThrowsAny<SdppException>(() => Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, historyPointer: bad));
                Assert.ThrowsAny<SdppException>(() => Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, historyPointer: bad));
                Assert.ThrowsAny<SdppException>(() => Sdpp.SignFile(png, "example.org", "key1", Fx.Key, historyPointer: bad));
                Assert.ThrowsAny<SdppException>(() => Sdpp.SignFile(png, "example.org", "key1", Fx.Key, embed: false, historyPointer: bad));
                Assert.ThrowsAny<SdppException>(() => Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, historyPointer: bad));
            }
            Assert.Equal(new[] { "notes.txt" }, Directory.GetFiles(dir).Select(Path.GetFileName));
        }
        finally { Directory.Delete(dir, true); }
    }
}

/// <summary><c>examples/key-history/entries.txt</c>, read as the Python library reads it.</summary>
public class FocusedExampleHistory
{
    [SkippableFact]
    public void ExampleHistoryReadsLikePython()
    {
        var path = Path.Combine(Fx.Repo, "examples", "key-history", "entries.txt");
        Fx.Need(File.Exists(path), "examples/key-history/entries.txt is missing");
        var data = File.ReadAllBytes(path);
        var report = Sdpp.ReadHistory(data, "example.org");
        Assert.True(report.Valid, report.Error?.Text);
        Assert.Equal(5, report.Entries.Count);
        Assert.Equal(new[] { "add", "add", "add", "retire", "revoke" }, report.Entries.Select(e => e.Event));
        Assert.Equal(
            new (string, bool, int, string?, long?, int?)[]
            {
                ("root", true, 0, null, null, null), ("key1", false, 1, "root", 1790812800, 4), ("key2", false, 2, "root", null, null),
            },
            report.Keys.Values.Select(k => (k.Selector, k.Root, k.Added, k.EndorsedBy, k.NotAfter, k.Revoked)));
        Assert.Equal((0, "note", "genesis"), report.Findings.Select(f => (f.Index, f.Level, f.Code)).Single());
        string Summary(string selector) => Sdpp.HistoryKeySummary(report, selector, report.Keys[selector].PublicKey);
        Assert.Equal("Key history: root added 2026-01-12, first key, trusted on first use; WARNING: this is a root key, which must not sign content; 5 entries",
            Summary("root"));
        Assert.Equal("Key history: key1 added 2026-01-12, endorsed by root; retired from 2026-10-01; revoked 2026-11-02; 5 entries", Summary("key1"));
        Assert.Equal("Key history: key2 added 2026-09-01, endorsed by root; 5 entries", Summary("key2"));
        Assert.Equal("JAXKrGuCgeElJW1tzZpE0kXYRDBB13v8bHVoO98ixU+ynshSvBkYn9fUqT8icQT8gpk8CAW0KQfR1RU9bHaeCw==",
            Sdpp.HistoryPointer(Sdpp.SplitHistory(data)));
    }
}

/// <summary>The key record retirement cutoff <c>na</c>: the builders, and the check on both authorization paths.</summary>
public class FocusedKeyRecordCutoff
{
    [SkippableFact]
    public void BuildersAppendNa()
    {
        var pub = Sdpp.PublicKey(Fx.Key);
        var plain = Sdpp.DnsTxtRecord(pub);
        Assert.Equal(Fx.Ref.S("dns_txt"), plain);
        Assert.Equal(plain + "\n", Sdpp.HttpsKeyFile(pub));
        Assert.Equal(plain + "; na=1800468000", Sdpp.DnsTxtRecord(pub, 1800468000));
        Assert.Equal(plain + "; na=1800468000\n", Sdpp.HttpsKeyFile(pub, 1800468000));
        Assert.Equal(plain + "; na=0", Sdpp.DnsTxtRecord(pub, 0));
        Assert.Equal(plain + "; na=253402300799\n", Sdpp.HttpsKeyFile(pub, 253402300799));
        foreach (var bad in new[] { -1L, 253402300800L, long.MinValue, long.MaxValue })
        {
            Assert.ThrowsAny<SdppException>(() => Sdpp.DnsTxtRecord(pub, bad));
            Assert.ThrowsAny<SdppException>(() => Sdpp.HttpsKeyFile(pub, bad));
        }
    }

    [SkippableFact]
    public void CutoffAppliesOnBothAuthorizationPaths()
    {
        var section = Fx.Require(Fx.KeyHistoryVectors, "key_record_cutoff").GetProperty("key_record_cutoff");
        var content = Convert.FromHexString(section.S("content_hex"));
        var roots = Sdpp.LoadTsaRoots(section.S("tsa_root_pem"));
        var record = section.S("record_with_tokens");
        var owner = section.S("dns_owner");
        var pub = Sdpp.ParseRecord(record).PublicKey;
        const long upper = 1795284061, below = 1795284060; // the token's time 1795284060 plus its accuracy of 1 second
        const string exceeds = "Key record retired at 2026-11-21T18:01:00Z (na=1795284060); trusted timestamp exceeds retirement cutoff";
        const string untimed = "Key record retired at 2026-11-21T18:01:01Z (na=1795284061); verification requires a trusted RFC 3161 timestamp before cutoff";

        (string Status, string Reason, long? NotAfter) Check(string state, long? na, TsaRoots? tsa, string? https = null, string? line = null)
        {
            var net = new Net
            {
                Dns = name => name == owner ? new Answer(new[] { Sdpp.DnsTxtRecord(pub, na) }, state) : Fx.Empty,
                Https = (_, _) => Encoding.ASCII.GetBytes(https ?? Sdpp.HttpsKeyFile(pub, na)),
            };
            var r = net.Verify(content, Fx.Line(line ?? record), roots: tsa).Records.Single();
            Assert.Equal(state == "insecure" && (na == null || (na == upper && tsa != null && line == null)) ? 1 : 0, net.Fetches.Count);
            return (r.Status, r.Reason, r.KeyNotAfter);
        }

        // DNSSEC path.
        Assert.Equal((Sdpp.VerifiedDnssec, (long?)null), Pick(Check("secure", null, roots)));
        Assert.Equal((Sdpp.VerifiedDnssec, (long?)upper), Pick(Check("secure", upper, roots)));
        Assert.Equal((Sdpp.UnableToVerify, exceeds, (long?)below), Check("secure", below, roots));
        Assert.Equal((Sdpp.UnableToVerify, untimed, (long?)upper), Check("secure", upper, null));

        // DNS + HTTPS path: the same cutoff, before fetching the publisher line.
        Assert.Equal((Sdpp.VerifiedDnsHttps, (long?)null), Pick(Check("insecure", null, roots)));
        Assert.Equal((Sdpp.VerifiedDnsHttps, (long?)upper), Pick(Check("insecure", upper, roots)));
        Assert.Equal((Sdpp.UnableToVerify, exceeds, (long?)below), Check("insecure", below, roots));
        Assert.Equal((Sdpp.UnableToVerify, untimed, (long?)upper), Check("insecure", upper, null));
        Assert.Equal((Sdpp.UnableToVerify, untimed, (long?)upper), Check("insecure", upper, roots, line: section.S("record_without_tokens")));
        Assert.Equal((Sdpp.UnableToVerify, "Publisher HTTPS line differs from the DNS key record", (long?)upper),
            Check("insecure", upper, roots, https: Sdpp.HttpsKeyFile(pub)));
    }

    private static (string Status, long? NotAfter) Pick((string Status, string Reason, long? NotAfter) r) => (r.Status, r.NotAfter);
}

/// <summary>
/// <see cref="Sdpp.FetchHistory"/> and <see cref="Sdpp.FetchHttpsKey"/> through the <see cref="Doh.PublisherNet"/> seam: no
/// real network.
/// </summary>
public class FocusedHistoryFetch
{
    private const string History = "/.well-known/sdpp/history/entries.txt";
    private const string Key1 = "/.well-known/sdpp/key1.txt";
    private static readonly byte[] Body = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("v=SDPPKH1\n", 1000)));

    /// <summary>One publisher response.</summary>
    private sealed record Reply(int Status, byte[] Body, string? Type = "text/plain", string? Location = null, string? ContentEncoding = null);

    private static Reply Moved(int status, string location) => new(status, Array.Empty<byte>(), null, location);

    /// <summary>
    /// A fake publisher: example.org resolves to 9.9.9.9 and www.example.org to 9.9.9.10 unless <c>Addresses</c> says
    /// otherwise. Every request must reach an address of its own host, by HTTPS on the default port, for
    /// <c>Path</c> without a query or credentials, asking for text/plain; a host without a route or an address in
    /// <c>Down</c> refuses the connection.
    /// </summary>
    private sealed class Publisher
    {
        public required string Path { get; init; }
        public Dictionary<string, Reply> Routes { get; init; } = new();
        public Dictionary<string, string[]> Addresses { get; init; } = new();
        public HashSet<string> Down { get; init; } = new();
        public List<string> Seen { get; } = new();

        public Doh.PublisherNet Net => new(Resolve, ip => new Handler(this, ip));

        private IPAddress[] Resolve(string host) =>
            (Addresses.TryGetValue(host, out var listed) ? listed
                : host == "example.org" ? new[] { "9.9.9.9" }
                : host == "www.example.org" ? new[] { "9.9.9.10" }
                : throw new System.Net.Sockets.SocketException(11001)).Select(IPAddress.Parse).ToArray();

        private HttpResponseMessage Answer(IPAddress ip, HttpRequestMessage request)
        {
            if (Down.Contains(ip.ToString())) throw new HttpRequestException(HttpRequestError.ConnectionError, "Connection refused");
            var uri = request.RequestUri!;
            Assert.Contains(ip, Resolve(uri.Host));
            Assert.Equal(("https", 443, Path, ""), (uri.Scheme, uri.Port, uri.AbsolutePath, uri.Query));
            Assert.Contains(request.Headers.Accept, a => a.MediaType == "text/plain");
            Assert.False(request.Headers.Contains("Cookie"));
            Assert.Null(request.Headers.Authorization);
            Assert.Null(request.Headers.Referrer);
            Seen.Add(uri.Host);
            if (!Routes.TryGetValue(uri.Host, out var reply)) throw new HttpRequestException(HttpRequestError.ConnectionError, "No route");
            var response = new HttpResponseMessage((HttpStatusCode)reply.Status) { Content = new ByteArrayContent(reply.Body), RequestMessage = request };
            if (reply.Type is not null) response.Content.Headers.TryAddWithoutValidation("Content-Type", reply.Type);
            if (reply.ContentEncoding is not null) response.Content.Headers.ContentEncoding.Add(reply.ContentEncoding);
            if (reply.Location is not null) response.Headers.TryAddWithoutValidation("Location", reply.Location);
            return response;
        }

        private sealed class Handler(Publisher publisher, IPAddress ip) : HttpMessageHandler
        {
            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
                publisher.Answer(ip, request);

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(publisher.Answer(ip, request));
        }
    }

    private static string Refused(Publisher publisher, int limit = KeyHistory.MaxHistory) =>
        Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHistory("example.org", publisher.Net, limit)).Message;

    [Fact]
    public void HistoryIsFetchedFromAPinnedPublicAddress()
    {
        var publisher = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body) } };
        Assert.Equal(Body, Doh.FetchHistory("example.org", publisher.Net));
        Assert.Equal(new[] { "example.org" }, publisher.Seen);
        var charset = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body, "text/plain; charset=utf-8") } };
        Assert.Equal(Body, Doh.FetchHistory("example.org", charset.Net));

        foreach (var reply in new[] { new Reply(200, Body, "text/html"), new Reply(200, Body, null), new Reply(404, Body),
                     new Reply(200, Body, ContentEncoding: "gzip"), Moved(303, "https://www.example.org" + History) })
            Assert.StartsWith("Unexpected response", Refused(new Publisher { Path = History, Routes = { ["example.org"] = reply } }));

        foreach (var address in new[] { "127.0.0.1", "10.1.2.3", "::1" })
        {
            var local = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body) }, Addresses = { ["example.org"] = new[] { address } } };
            Assert.Contains("not public", Refused(local));
            Assert.Empty(local.Seen);
        }
        var mixed = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body) }, Addresses = { ["example.org"] = new[] { "9.9.9.9", "10.1.2.3" } } };
        Assert.Contains("not public", Refused(mixed));
        Assert.Contains("public DNS hostname", Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHistory("printer.local", publisher.Net)).Message);
        Assert.ThrowsAny<SdppFormatException>(() => Doh.FetchHistory("Example.org", publisher.Net));
    }

    [Fact]
    public void HistoryFollowsAtMostOneAllowedRedirect()
    {
        var moved = new Publisher
        {
            Path = History,
            Routes = { ["example.org"] = Moved(308, "https://www.example.org" + History), ["www.example.org"] = new(200, Body) },
        };
        Assert.Equal(Body, Doh.FetchHistory("example.org", moved.Net));
        Assert.Equal(new[] { "example.org", "www.example.org" }, moved.Seen);

        foreach (var location in new[] { "https://www.example.org" + Key1, "https://example.net" + History, "https://www.example.org" + History + "?x",
                     "http://www.example.org" + History, "https://www.example.org:8443" + History })
        {
            var elsewhere = new Publisher { Path = History, Routes = { ["example.org"] = Moved(301, location) } };
            Assert.Equal("Publisher HTTPS redirect (HTTP 301) is not allowed", Refused(elsewhere));
            Assert.Equal(new[] { "example.org" }, elsewhere.Seen);
        }

        var back = new Publisher
        {
            Path = History,
            Routes = { ["example.org"] = Moved(301, "https://www.example.org" + History), ["www.example.org"] = Moved(302, "https://example.org" + History) },
        };
        Assert.Contains("more than once", Refused(back));

        var local = new Publisher
        {
            Path = History,
            Routes = { ["example.org"] = Moved(301, "https://www.example.org" + History), ["www.example.org"] = new(200, Body) },
            Addresses = { ["www.example.org"] = new[] { "192.168.1.1" } },
        };
        Assert.Contains("not public", Refused(local));
        Assert.Equal(new[] { "example.org" }, local.Seen);
    }

    [Fact]
    public void HistoryIsBoundedAndTriesEachAddress()
    {
        var publisher = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body) } };
        Assert.Contains("size or time", Refused(publisher, Body.Length - 1));
        Assert.Equal(Body, Doh.FetchHistory("example.org", publisher.Net, Body.Length));

        var fallback = new Publisher
        {
            Path = History,
            Routes = { ["example.org"] = new(200, Body) },
            Addresses = { ["example.org"] = new[] { "9.9.9.8", "9.9.9.9" } },
            Down = { "9.9.9.8" },
        };
        Assert.Equal(Body, Doh.FetchHistory("example.org", fallback.Net));

        var down = new Publisher { Path = History, Routes = { ["example.org"] = new(200, Body) }, Down = { "9.9.9.9" } };
        Assert.Equal("Key history unavailable: Connection refused", Refused(down));
        var unresolved = new Publisher { Path = History, Addresses = { ["example.org"] = Array.Empty<string>() } };
        Assert.Contains("not public", Refused(unresolved));
    }

    [Fact]
    public void HttpsKeyUsesTheSameRules()
    {
        var line = Encoding.ASCII.GetBytes("v=SDPP1; a=mldsa87; ph=\n");
        var moved = new Publisher
        {
            Path = Key1,
            Routes = { ["example.org"] = Moved(307, "https://www.example.org" + Key1), ["www.example.org"] = new(200, line) },
        };
        Assert.Equal(line, Doh.FetchHttpsKey("example.org", "key1", moved.Net));
        Assert.Equal(new[] { "example.org", "www.example.org" }, moved.Seen);

        var full = new byte[256];
        Assert.Equal(full, Doh.FetchHttpsKey("example.org", "key1", new Publisher { Path = Key1, Routes = { ["example.org"] = new(200, full) } }.Net));
        var over = new Publisher { Path = Key1, Routes = { ["example.org"] = new(200, new byte[257]) } };
        Assert.Contains("size or time", Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", over.Net)).Message);
        var history = new Publisher { Path = Key1, Routes = { ["example.org"] = Moved(301, "https://www.example.org" + History) } };
        Assert.Contains("not allowed", Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", history.Net)).Message);
        var down = new Publisher { Path = Key1, Down = { "9.9.9.9" } };
        Assert.Equal("Publisher HTTPS key unavailable or invalid: Connection refused",
            Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", down.Net)).Message);
    }
}
