using System.Net;
using System.Text;

namespace Sdpp.Tests;

public class FocusedWitnessPointers
{
    private const string Pointer = "ia:20261121120000";

    private static string Newest(byte[] sidecarOrPayload) => Sdpp.ParseSidecar(sidecarOrPayload).Last();

    private static string EmbeddedNewest(byte[] file) => Newest(Sdpp.ExtractEmbedded(file)!.Payload!);

    private static void HasPointer(string line)
    {
        Assert.EndsWith("; wit=" + Pointer, line, StringComparison.Ordinal);
        var record = Sdpp.ParseRecord(line);
        Assert.Equal(new[] { KeyValuePair.Create("wit", Pointer) }, record.Evidence);
        Assert.DoesNotContain("wit=", record.Unsigned, StringComparison.Ordinal);
    }

    [SkippableFact]
    public void DetachedRecordsCarryThePointer()
    {
        var sidecar = Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T, witnessPointers: new[] { Pointer });
        Assert.EndsWith($"; wit={Pointer}\n", Encoding.ASCII.GetString(sidecar), StringComparison.Ordinal);
        HasPointer(Newest(sidecar));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(Fx.Content, sidecar).Records.Single().Status);

        // A co-signature: only the new record carries the pointer.
        var both = Sdpp.ParseSidecar(Sdpp.SignDetached(Fx.Content, "example.org", "key2", Fx.Key, time: Fx.T,
            existingSidecar: Fx.Sidecar, witnessPointers: new[] { Pointer }));
        Assert.Equal(Fx.RecordLine, both[0]);
        HasPointer(both[1]);
        Assert.DoesNotContain(Sdpp.ParseSidecar(Sdpp.SignDetached(Fx.Content, "example.org", "key1", Fx.Key, time: Fx.T)), l => l.Contains("wit="));
    }

    [SkippableFact]
    public void EmbeddedAndFileRecordsCarryThePointer()
    {
        var png = Fx.Sample("sample.png");
        var embedded = Sdpp.SignEmbedded(png, "example.org", "key1", Fx.Key, time: Fx.T, witnessPointers: new[] { Pointer });
        HasPointer(EmbeddedNewest(embedded));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(embedded).Records.Single().Status);

        var file = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, time: Fx.T, witnessPointers: new[] { Pointer });
        Assert.Equal("embedded", file.Mode);
        HasPointer(EmbeddedNewest(file.File));

        var detached = Sdpp.SignFile(png, "example.org", "key1", Fx.Key, embed: false, time: Fx.T, witnessPointers: new[] { Pointer });
        Assert.Equal("detached", detached.Mode);
        HasPointer(Newest(detached.Sidecar!));
        Assert.Equal(Sdpp.VerifiedDnssec, Net.Secure().Verify(png, detached.Sidecar).Records.Single().Status);

        var unknown = Sdpp.SignFile(new byte[100], "example.org", "key1", Fx.Key, time: Fx.T, filename: "data.bin", witnessPointers: new[] { Pointer });
        Assert.Equal("detached", unknown.Mode);
        HasPointer(Newest(unknown.Sidecar!));
    }

    [SkippableFact]
    public void FolderRecordsCarryThePointer()
    {
        var dir = Fx.Scratch("wit-folder");
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "a.png"), Fx.Sample("sample.png"));
            File.WriteAllText(Path.Combine(dir, "notes.txt"), "hello\n");
            var written = Sdpp.SignFolder(dir, "example.org", "key1", Fx.Key, time: Fx.T, warn: _ => { }, witnessPointers: new[] { Pointer });
            Assert.Equal(new[] { "a.png", "notes.txt.sdpp" }, written.Select(p => Path.GetRelativePath(dir, p)));
            var png = File.ReadAllBytes(Path.Combine(dir, "a.png"));
            HasPointer(EmbeddedNewest(png));
            Assert.True(Sdpp.IsVerified(Net.Secure().Verify(png)));
            HasPointer(Newest(File.ReadAllBytes(Path.Combine(dir, "notes.txt.sdpp"))));
        }
        finally { Directory.Delete(dir, true); }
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
        var https = Fx.Ref.S("https_body").TrimEnd('\n');
        Assert.Equal(https + "\n", Sdpp.HttpsKeyFile(pub, "example.org", "key1"));
        Assert.Equal(plain + "; na=1800468000", Sdpp.DnsTxtRecord(pub, 1800468000));
        Assert.Equal(https.Replace("}", ",\"na\":1800468000}\n"), Sdpp.HttpsKeyFile(pub, "example.org", "key1", 1800468000));
        Assert.Equal(plain + "; na=0", Sdpp.DnsTxtRecord(pub, 0));
        Assert.Equal(https.Replace("}", ",\"na\":253402300799}\n"), Sdpp.HttpsKeyFile(pub, "example.org", "key1", 253402300799));
        foreach (var bad in new[] { -1L, 253402300800L, long.MinValue, long.MaxValue })
        {
            Assert.ThrowsAny<SdppException>(() => Sdpp.DnsTxtRecord(pub, bad));
            Assert.ThrowsAny<SdppException>(() => Sdpp.HttpsKeyFile(pub, "example.org", "key1", bad));
        }
    }

    [SkippableFact]
    public void CutoffAppliesOnBothAuthorizationPaths()
    {
        var section = Fx.Require(Fx.EvidenceVectors, "key_record_cutoff").GetProperty("key_record_cutoff");
        var content = Convert.FromHexString(section.S("content_hex"));
        var roots = Sdpp.LoadTsaRoots(section.S("tsa_root_pem"));
        var record = section.S("record_with_tokens");
        var owner = section.S("dns_owner");
        var parsed = Sdpp.ParseRecord(record);
        var pub = parsed.PublicKey;
        const long upper = 1795284061, below = 1795284060; // the token's time 1795284060 plus its accuracy of 1 second
        const string exceeds = "Key record retired at 2026-11-21T18:01:00Z (na=1795284060); trusted timestamp exceeds retirement cutoff";
        const string untimed = "Key record retired at 2026-11-21T18:01:01Z (na=1795284061); verification requires a trusted RFC 3161 timestamp before cutoff";

        (string Status, string Reason, long? NotAfter) Check(string state, long? na, TsaRoots? tsa, string? https = null, string? line = null)
        {
            var net = new Net
            {
                Dns = name => name == owner ? new Answer(new[] { Sdpp.DnsTxtRecord(pub, na) }, state) : Fx.Empty,
                Https = (domain, selector, _) => Encoding.ASCII.GetBytes(https ?? Sdpp.HttpsKeyFile(pub, domain, selector, na)),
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
        Assert.Equal((Sdpp.UnableToVerify, "Publisher HTTPS retirement cutoff mismatch", (long?)upper),
            Check("insecure", upper, roots, https: Sdpp.HttpsKeyFile(pub, parsed.Domain, parsed.Selector)));
    }

    private static (string Status, long? NotAfter) Pick((string Status, string Reason, long? NotAfter) r) => (r.Status, r.NotAfter);
}

public class FocusedHttpsKeyFetch
{
    private const string Key1 = "/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.json";

    /// <summary>One publisher response.</summary>
    private sealed record Reply(int Status, byte[] Body, string? Type = "application/json", string? Location = null, string? ContentEncoding = null);

    private static Reply Moved(int status, string location) => new(status, Array.Empty<byte>(), null, location);

    /// <summary>
    /// A fake publisher: example.org resolves to 9.9.9.9 and www.example.org to 9.9.9.10 unless <c>Addresses</c> says
    /// otherwise. Every request must reach an address of its own host, by HTTPS on the default port, for
    /// <c>Path</c> without a query or credentials, asking for application/json; a host without a route or an address in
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
            Assert.Contains(request.Headers.Accept, a => a.MediaType == "application/json");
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

    [Fact]
    public void HttpsKeyChecksRedirectsAndBodySize()
    {
        var ph = Fx.Ref.S("key_fingerprint_base64");
        var line = Encoding.ASCII.GetBytes(Fx.Ref.S("https_body"));
        var moved = new Publisher
        {
            Path = Key1,
            Routes = { ["example.org"] = Moved(307, "https://www.example.org" + Key1), ["www.example.org"] = new(200, line, "application/json; charset=utf-8") },
        };
        Assert.Equal(line, Doh.FetchHttpsKey("example.org", "key1", ph, moved.Net));
        Assert.Equal(new[] { "example.org", "www.example.org" }, moved.Seen);

        var legacy = new Publisher { Path = Key1, Routes = { ["example.org"] = new(200, line, "text/plain") } };
        Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", ph, legacy.Net));
        var full = new byte[4096];
        Assert.Equal(full, Doh.FetchHttpsKey("example.org", "key1", ph, new Publisher { Path = Key1, Routes = { ["example.org"] = new(200, full) } }.Net));
        var over = new Publisher { Path = Key1, Routes = { ["example.org"] = new(200, new byte[4097]) } };
        Assert.Contains("size or time", Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", ph, over.Net)).Message);
        var wrongPath = new Publisher { Path = Key1, Routes = { ["example.org"] = Moved(301, "https://www.example.org" + Key1.Replace("gh7q", "gh7r")) } };
        Assert.Contains("not allowed", Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", ph, wrongPath.Net)).Message);
        var down = new Publisher { Path = Key1, Down = { "9.9.9.9" } };
        Assert.Equal("Publisher HTTPS key unavailable or invalid: Connection refused",
            Assert.Throws<SdppDiscoveryException>(() => Doh.FetchHttpsKey("example.org", "key1", ph, down.Net)).Message);
    }
}
