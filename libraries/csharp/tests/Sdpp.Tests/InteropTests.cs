using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

namespace Sdpp.Tests;

/// <summary>
/// Interop with the Python library (repository folder <c>python</c>). Opt-in: set SDPP_PYTHON to a Python that has the
/// library's dependencies (cryptography, asn1crypto, pyhanko, httpx). Skipped while the Python package is not 0.4.0-preview.10.
/// With SDPP_REQUIRE_FIXTURES=1 the tests fail instead of being skipped.
/// </summary>
public class InteropTests
{
    private const string Domain = "interop.example";
    private const string Selector = "s1";
    private const long Time = Fx.T + 3600;
    private const string Source = "https://interop.example/file?id=1";
    private const string Passphrase = "pässwörd ✓";
    private const long PyGenTime = 1795284060; // python/tests/tsa_helper.py GEN_TIME
    private static readonly long PyLeafNotAfter = new DateTimeOffset(2026, 12, 15, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();

    private static readonly string? PythonExe = Environment.GetEnvironmentVariable("SDPP_PYTHON");

    /// <summary>Skips the test unless <paramref name="ready"/>, or fails it with SDPP_REQUIRE_FIXTURES=1.</summary>
    private static void Require(bool ready, string reason)
    {
        if (!ready && Environment.GetEnvironmentVariable("SDPP_REQUIRE_FIXTURES") == "1")
            Assert.Fail("Python interoperability is required: " + reason);
        Skip.IfNot(ready, reason);
    }

    private static JsonNode Python(JsonObject command)
    {
        Require(!string.IsNullOrEmpty(PythonExe), "set SDPP_PYTHON to run the Python interop tests");
        var python = Path.Combine(Fx.Repo, "python");
        var init = Path.Combine(python, "sdpp", "__init__.py");
        Require(File.Exists(init) && File.ReadAllText(init).Contains("__version__ = \"0.4.0-preview.10\"", StringComparison.Ordinal),
            "the Python library is not version 0.4.0-preview.10 yet");
        var psi = new ProcessStartInfo(PythonExe!, $"\"{Path.Combine(AppContext.BaseDirectory, "interop_helper.py")}\"")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.Environment["PYTHONPATH"] = python + Path.PathSeparator + Path.Combine(python, "tests");
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        using var proc = Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        proc.StandardInput.Write(command.ToJsonString());
        proc.StandardInput.Close();
        proc.WaitForExit();
        Assert.True(proc.ExitCode == 0, "Python helper failed: " + stderr.Result);
        return JsonNode.Parse(stdout.Result)!;
    }

    private static string? B64(byte[]? b) => b is null ? null : Convert.ToBase64String(b);
    private static byte[]? Bytes(JsonNode? n) => n is null ? null : Convert.FromBase64String(n.GetValue<string>());

    private static System.Text.Json.JsonElement Case(string id) => Fx.EmbeddedCases.Single(c => c.S("id") == id);

    /// <summary>Every embedded format unsigned and already signed (a co-signature), plus three detached inputs.</summary>
    private static List<(string Label, byte[] Data, string? Filename, bool Embed)> Inputs()
    {
        var inputs = new List<(string, byte[], string?, bool)>();
        foreach (var c in Fx.EmbeddedCases.Where(c => !c.Has("expect") && c.S("id") == c.S("binding")))
        {
            var binding = c.S("binding");
            inputs.Add((binding, Convert.FromBase64String(c.S("unsigned_base64")), c.Str("filename"), true));
            inputs.Add((binding + "-cosign", Convert.FromBase64String(c.S("signed_base64")), c.Str("filename"), true));
        }
        inputs.Add(("detached-text", Encoding.UTF8.GetBytes("Grüße, interop\r\n"), "notes.txt", true));
        inputs.Add(("detached-png", Fx.Sample("sample.png"), "sample.png", false));
        inputs.Add(("detached-zeros", new byte[4096], null, true));
        Assert.Equal(Sdpp.SupportedFormats.Count * 2 + 3, inputs.Count);
        return inputs;
    }

    private static Dictionary<string, string> Owners(byte[]? publicKey)
    {
        var txt = new Dictionary<string, string> { [Fx.Ref.S("dns_owner")] = Fx.Ref.S("dns_txt") };
        if (publicKey is not null) txt[Sdpp.DnsName(Domain, Selector)] = Sdpp.DnsTxtRecord(publicKey);
        return txt;
    }

    private static JsonObject Txt(Dictionary<string, string> owners) =>
        new(owners.Select(o => KeyValuePair.Create(o.Key, (JsonNode?)new JsonArray(o.Value))));

    private static Net Hooks(Dictionary<string, string> owners) =>
        new() { Dns = name => owners.TryGetValue(name, out var line) ? new Answer(new[] { line }, "secure") : Fx.Empty };

    private static List<string> SignedParts(byte[] file, byte[]? sidecar, string? filename) =>
        Sdpp.ParseSidecar(sidecar ?? Sdpp.ExtractEmbedded(file, filename)!.Payload!).Select(l => Sdpp.ParseRecord(l).Unsigned).ToList();

    [SkippableFact]
    public void PythonSignsCSharpVerifiesAndRecordsMatch()
    {
        var inputs = Inputs();
        foreach (var algorithm in Sdpp.Algorithms)
        {
            var key = Sdpp.GenerateKey(algorithm);
            // Python signs as the domain and selector of the key file.
            var py = Python(new JsonObject
            {
                ["op"] = "sign", ["key_file"] = Sdpp.ExportPrivateKey(key, Domain, Selector),
                ["time"] = Time, ["source"] = Source,
                ["jobs"] = new JsonArray(inputs.Select(i => (JsonNode)new JsonObject
                {
                    ["data"] = B64(i.Data), ["filename"] = i.Filename, ["embed"] = i.Embed,
                }).ToArray()),
            }).AsArray();
            var net = Hooks(Owners(Sdpp.PublicKey(key)));
            for (var i = 0; i < inputs.Count; i++)
            {
                var (label, data, filename, embed) = inputs[i];
                label = $"{algorithm} {label}";
                var mine = Sdpp.SignFile(data, Domain, Selector, key, embed, Source, Time, filename: filename);
                var file = Bytes(py[i]!["file"])!;
                var sidecar = Bytes(py[i]!["sidecar"]);
                Assert.True(py[i]!["mode"]!.GetValue<string>() == mine.Mode, label);
                Assert.True(py[i]!["format"]?.GetValue<string>() == mine.Format, label);
                // Hedged signatures differ only in b=, so the files have the same length and the same text up to each b=.
                Assert.True(file.Length == mine.File.Length && sidecar?.Length == mine.Sidecar?.Length, label + ": sizes differ");
                Assert.Equal(SignedParts(mine.File, mine.Sidecar, filename), SignedParts(file, sidecar, filename));
                if (mine.Sidecar is null) Assert.Equal(Sdpp.StripEmbedded(mine.File, filename), Sdpp.StripEmbedded(file, filename));
                else Assert.Equal(data, file);
                var report = net.Verify(file, sidecar, filename);
                Assert.True(Sdpp.IsVerified(report), label + ": " + string.Join(", ", report.Records.Select(r => r.Reason)));
                Assert.Equal(label.EndsWith("-cosign", StringComparison.Ordinal) ? 2 : 1, report.Records.Count);
                Assert.Equal(algorithm, report.Records[^1].Algorithm);
            }
        }
    }

    [SkippableFact]
    public void CSharpSignsPythonVerifies()
    {
        var inputs = Inputs();
        foreach (var algorithm in Sdpp.Algorithms)
        {
            var key = Sdpp.GenerateKey(algorithm);
            var signed = inputs.Select(i => Sdpp.SignFile(i.Data, Domain, Selector, key, i.Embed, Source, Time, filename: i.Filename)).ToList();
            var jobs = new JsonArray(inputs.Select((x, i) => (JsonNode)new JsonObject
            {
                ["data"] = B64(signed[i].File), ["sidecar"] = B64(signed[i].Sidecar), ["filename"] = x.Filename,
            }).ToArray());
            var tampered = (byte[])signed[^1].File.Clone();
            tampered[100] ^= 1;
            jobs.Add(new JsonObject { ["data"] = B64(tampered), ["sidecar"] = B64(signed[^1].Sidecar) });
            var py = Python(new JsonObject { ["op"] = "verify", ["txt"] = Txt(Owners(Sdpp.PublicKey(key))), ["jobs"] = jobs }).AsArray();
            for (var i = 0; i < inputs.Count; i++)
            {
                var label = $"{algorithm} {inputs[i].Label}: {py[i]!.ToJsonString()}";
                var records = py[i]!["records"]!.AsArray();
                Assert.True(records.All(r => r!["status"]!.GetValue<string>() == Sdpp.VerifiedDnssec), label);
                Assert.True((signed[i].Format ?? "detached") == py[i]!["binding"]!.GetValue<string>(), label);
                Assert.Equal((algorithm, Domain, Time), (records[^1]!["algorithm"]!.GetValue<string>(),
                    records[^1]!["domain"]!.GetValue<string>(), records[^1]!["time"]!.GetValue<long>()));
            }
            Assert.Equal(Sdpp.Invalid, py[^1]!["records"]![0]!["status"]!.GetValue<string>());
        }
    }

    [SkippableFact]
    public void PrivateKeysInterchange()
    {
        foreach (var algorithm in Sdpp.Algorithms)
        {
            var key = Sdpp.GenerateKey(algorithm);
            var pub = Sdpp.PublicKey(key);
            var plain = Sdpp.ExportPrivateKey(key, Domain, Selector);
            var py = Python(new JsonObject
            {
                ["op"] = "keys", ["passphrase"] = Passphrase,
                ["csharp_encrypted"] = Sdpp.ExportPrivateKey(key, Domain, Selector, Passphrase), ["csharp_plain"] = plain,
            });
            Assert.Equal(algorithm, py["algorithm"]!.GetValue<string>());
            foreach (var name in new[] { "csharp_plain", "csharp_encrypted" })
            {
                Assert.Equal(pub, Bytes(py[name + "_public"]));
                Assert.Equal((Domain, Selector), (py[name + "_domain"]!.GetValue<string>(), py[name + "_selector"]!.GetValue<string>()));
            }
            Assert.Equal(pub, Bytes(py["openssl_encrypted_public"]));
            Assert.Equal(plain, py["python_plain"]!.GetValue<string>());
            var file = py["python_encrypted"]!.GetValue<string>();
            Assert.Equal(new KeyLabel(Domain, Selector, true), Sdpp.KeyFileLabel(file));
            Assert.Equal(key.Seed, Sdpp.LoadKeyFile(file, Passphrase).Key.Seed);
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadKeyFile(file, "wrong"));
            // cryptography writes a bare PKCS#8 PEM, without a label.
            var pem = py["cryptography_encrypted"]!.GetValue<string>();
            Assert.Equal(key.Seed, Sdpp.LoadPrivateKey(pem, Passphrase).Seed);
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadPrivateKey(pem, "wrong"));
            Assert.ThrowsAny<SdppFormatException>(() => Sdpp.LoadKeyFile(pem, Passphrase));
        }
    }

    [SkippableFact]
    public void TimestampsWithPythonTestTsa()
    {
        var key = Sdpp.GenerateKey("mldsa65");
        var owners = Owners(Sdpp.PublicKey(key));
        var png = Convert.FromBase64String(Case("png").S("signed_base64"));
        var cosigned = Sdpp.SignEmbedded(png, Domain, Selector, key, time: Fx.T);
        var targets = new[] { Fx.Sidecar, png, cosigned };
        var requests = targets.Select(t => Sdpp.TimestampRequest(t, Sdpp.LastRecord)).ToArray();
        var tsa = Python(new JsonObject
        {
            ["op"] = "tsa",
            ["jobs"] = new JsonArray(requests.Select(r => (JsonNode)new JsonObject { ["request"] = B64(r), ["epoch"] = PyGenTime }).ToArray()),
        });
        var root = tsa["root"]!.GetValue<string>();
        var replies = tsa["replies"]!.AsArray().Select(r => Bytes(r)!).ToArray();
        var outputs = targets.Select((t, i) => Sdpp.TimestampAttach(t, requests[i], replies[i], root, Sdpp.LastRecord)).ToArray();
        Assert.ThrowsAny<SdppEvidenceException>(() => Sdpp.TimestampAttach(Fx.Sidecar, requests[0], replies[1], root));
        Assert.ThrowsAny<SdppEvidenceException>(() => Sdpp.TimestampAttach(Fx.Sidecar, requests[0], replies[0], Sdpp.PublicRoots));

        // A renewal of the stamped sidecar from a second Python test authority (a new root).
        var renewRequest = Sdpp.TimestampRequest(outputs[0], renew: true);
        var second = Python(new JsonObject
        {
            ["op"] = "tsa", ["jobs"] = new JsonArray(new JsonObject { ["request"] = B64(renewRequest), ["epoch"] = PyGenTime + 60 }),
        });
        var roots = root + second["root"]!.GetValue<string>();
        var renewed = Sdpp.TimestampAttach(outputs[0], renewRequest, Bytes(second["replies"]![0])!, roots);

        // The C# test authority, verified by Python as well.
        var csharpTsa = new TestTsa();
        var request = Sdpp.TimestampRequest(Fx.Sidecar);
        var csharpStamped = Sdpp.TimestampAttach(Fx.Sidecar, request, csharpTsa.Reply(request, Fx.T + 60), csharpTsa.RootPem);
        roots += csharpTsa.RootPem;

        var jobs = new List<(byte[] Data, byte[]? Sidecar, long Trusted, long? Renewed, long RenewBefore)>
        {
            (Fx.Content, outputs[0], PyGenTime, null, PyLeafNotAfter), (outputs[1], null, PyGenTime, null, PyLeafNotAfter),
            (outputs[2], null, PyGenTime, null, PyLeafNotAfter), (Fx.Content, renewed, PyGenTime, PyGenTime + 60, PyLeafNotAfter),
            (Fx.Content, csharpStamped, Fx.T + 60, null, csharpTsa.NotAfter),
        };
        var net = Hooks(owners);
        foreach (var (data, sidecar, trusted, renewedTime, renewBefore) in jobs)
        {
            var e = net.Verify(data, sidecar, roots: roots).Records[^1].TimeEvidence!;
            Assert.Equal(("trusted", (long?)trusted, renewedTime, (long?)renewBefore), (e.Status, e.TrustedTime, e.RenewedTime, e.RenewBefore));
        }
        Assert.Equal(Convert.FromBase64String(Case("png").S("unsigned_base64")), Sdpp.StripEmbedded(outputs[1]));
        var py = Python(new JsonObject
        {
            ["op"] = "verify", ["txt"] = Txt(owners), ["tsa_roots"] = roots,
            ["jobs"] = new JsonArray(jobs.Select(j => (JsonNode)new JsonObject { ["data"] = B64(j.Data), ["sidecar"] = B64(j.Sidecar) }).ToArray()),
        }).AsArray();
        for (var i = 0; i < jobs.Count; i++)
        {
            var last = py[i]!["records"]!.AsArray()[^1]!;
            var label = py[i]!.ToJsonString();
            Assert.True(last["status"]!.GetValue<string>() == Sdpp.VerifiedDnssec, label);
            Assert.True(last["time_evidence"]!.GetValue<string>() == "trusted", label);
            Assert.True(last["trusted_time"]!.GetValue<long>() == jobs[i].Trusted, label);
            Assert.True(last["renewed_time"]?.GetValue<long>() == jobs[i].Renewed, label);
        }
    }
}

/// <summary>Opt-in live check of the published example (set SDPP_LIVE=1): real DNS-over-HTTPS and publisher HTTPS.</summary>
public class LiveTests
{
    [SkippableFact]
    public void SdppNetDispatch()
    {
        Skip.IfNot(Environment.GetEnvironmentVariable("SDPP_LIVE") == "1", "set SDPP_LIVE=1 to run the live DNS/HTTPS check");
        using var http = new HttpClient();
        var content = http.GetByteArrayAsync("https://sdpp.net/examples/dispatch.txt").Result;
        var sidecar = http.GetByteArrayAsync("https://sdpp.net/examples/dispatch.txt.sdpp").Result;
        Assert.True(Encoding.ASCII.GetString(sidecar).StartsWith("v=1; a=mldsa87;", StringComparison.Ordinal),
            "sdpp.net does not serve the 0.3.0 example yet (expected a v=1; a=mldsa87; record for selector pq1)");
        var report = Sdpp.Verify(content, sidecar);
        Assert.Equal(new[] { (Sdpp.VerifiedDnssec, (string?)"sdpp.net", (string?)"pq1") },
            report.Records.Select(r => (r.Status, r.Domain, r.Selector)).ToArray());
        var answer = Sdpp.LookupKey("sdpp.net", "pq1");
        Assert.Equal("secure", answer.State);
        var dns = Core.ParseKeyRecord(answer.Txt);
        var ph = Core.B64(dns.Ph!);
        var body = Sdpp.FetchHttpsKey("sdpp.net", "pq1", ph);
        var file = PublishedKey.Parse(body, PublishedKey.Source.Confirmation);
        file.Check("sdpp.net", "pq1", dns.Algorithm, ph, Sdpp.KeyFileStem(ph) + ".json");
        Assert.Equal(dns.NotAfter, file.NotAfter);
        Assert.Equal("secure", Sdpp.LookupKey("sdpp.net", "pq1", "google").State);
    }

    /// <summary>Both default authorities, validated with the bundled public roots (not covered by the fixtures).</summary>
    [SkippableFact]
    public void DefaultTimestampAuthorities()
    {
        Skip.IfNot(Environment.GetEnvironmentVariable("SDPP_LIVE") == "1", "set SDPP_LIVE=1 to contact the public TSAs");
        foreach (var (url, name) in Sdpp.DefaultTsaUrls.Zip(new[] { "DigiCert", "Sectigo" }))
        {
            var request = Sdpp.TimestampRequest(Fx.Sidecar);
            var stamped = Sdpp.TimestampAttach(Fx.Sidecar, request, Sdpp.FetchTimestamp(url, request), Sdpp.PublicRoots);
            var e = Net.Secure().Verify(Fx.Content, stamped, roots: Sdpp.PublicRoots).Records.Single().TimeEvidence!;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Assert.True(e.Status == "trusted" && Math.Abs(e.TrustedTime!.Value - now) < 600, $"{url}: {e}");
            Assert.True(e.RenewBefore > now, $"{url}: {e}");
            Assert.Contains(name, e.Authority);
        }
    }
}
