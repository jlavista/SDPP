using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sdpp.Tests;

/// <summary>Interop with the Python reference implementation. Set SDPP_PYTHON to a Python with the reference
/// package's dependencies (cryptography, asn1crypto, pyhanko, httpx); the package itself is taken from ../python.</summary>
public class InteropTests
{
    private const string Domain = "interop.example";
    private const string Selector = "s1";
    private const long Time = 1800000000;
    private const string Source = "https://interop.example/file";

    private static readonly string? PythonExe = Environment.GetEnvironmentVariable("SDPP_PYTHON");

    private static JsonNode Python(JsonObject command)
    {
        Skip.If(string.IsNullOrEmpty(PythonExe), "set SDPP_PYTHON to run Python interop tests");
        var python = Path.Combine(Path.GetDirectoryName(Fx.Dir)!, "python");
        var psi = new ProcessStartInfo(PythonExe!, $"\"{Path.Combine(AppContext.BaseDirectory, "interop_helper.py")}\"")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
        };
        psi.Environment["PYTHONPATH"] = python + Path.PathSeparator + Path.Combine(python, "tests");
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        using var proc = Process.Start(psi)!;
        proc.StandardInput.Write(command.ToJsonString());
        proc.StandardInput.Close();
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        Assert.True(proc.ExitCode == 0, "Python helper failed: " + stderr);
        return JsonNode.Parse(stdout.Result)!;
    }

    private static string? B64(byte[]? b) => b is null ? null : Convert.ToBase64String(b);
    private static byte[]? Bytes(JsonNode? n) => n is null ? null : Convert.FromBase64String(n.GetValue<string>());

    private static List<(string Label, byte[] Data, string? Filename, bool Embed)> Inputs()
    {
        var inputs = new List<(string, byte[], string?, bool)>();
        foreach (var c in Fx.Embedded)
        {
            var b = c.GetProperty("binding").GetString()!;
            var name = Fx.Names.GetValueOrDefault(b);
            inputs.Add((b, Fx.Unsigned(b), name, true));
            inputs.Add((b + "-cosign", Fx.Signed(b), name, true));
        }
        inputs.Add(("detached-text", Encoding.UTF8.GetBytes("Grüße, interop\r\n"), "notes.txt", true));
        inputs.Add(("detached-png", Fx.Unsigned("png"), null, false));
        inputs.Add(("detached-random", RandomNumberGenerator.GetBytes(4096), null, true));
        return inputs;
    }

    private static JsonObject Txt(params byte[][] publicKeys)
    {
        var txt = new JsonObject
        {
            [Sdpp.DnsName("example.org", "key1")] = new JsonArray(Fx.Secure.Txt[0]),
        };
        foreach (var pub in publicKeys) txt[Sdpp.DnsName(Domain, Selector)] = new JsonArray(Sdpp.DnsTxtRecord(pub));
        return txt;
    }

    [SkippableFact]
    public void PythonSignsCSharpVerifiesAndBytesMatch()
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var key = Sdpp.LoadPrivateKey(seed);
        var inputs = Inputs();
        var jobs = new JsonArray(inputs.Select(i => (JsonNode)new JsonObject
        {
            ["data"] = B64(i.Data), ["filename"] = i.Filename, ["embed"] = i.Embed,
        }).ToArray());
        var py = Python(new JsonObject
        {
            ["op"] = "sign", ["seed_hex"] = Convert.ToHexString(seed), ["domain"] = Domain, ["selector"] = Selector,
            ["time"] = Time, ["source"] = Source, ["jobs"] = jobs,
        }).AsArray();
        var txt = Txt(Sdpp.PublicKey(key));
        Answer Lookup(string name) => new(txt[name]?.AsArray().Select(n => n!.GetValue<string>()).ToArray() ?? Array.Empty<string>(), "secure");
        for (var i = 0; i < inputs.Count; i++)
        {
            var (label, data, filename, embed) = inputs[i];
            var mine = Sdpp.SignFile(data, Domain, Selector, key, embed, Source, Time, filename);
            var theirs = py[i]!;
            Assert.True(theirs["mode"]!.GetValue<string>() == mine.Mode, label);
            Assert.True(theirs["format"]?.GetValue<string>() == mine.Format, label);
            Assert.True(Bytes(theirs["file"])!.SequenceEqual(mine.File), label + ": signed file differs from Python");
            Assert.True((Bytes(theirs["sidecar"]) ?? Array.Empty<byte>()).SequenceEqual(mine.Sidecar ?? Array.Empty<byte>()), label + ": sidecar differs");
            var report = Sdpp.Verify(Bytes(theirs["file"])!, Bytes(theirs["sidecar"]), filename, lookupTxt: Lookup, fetchHttpsKey: Fx.NoNetwork);
            Assert.True(report.Records.All(r => r.Status == Sdpp.VerifiedDnssec), label + ": " + string.Join(",", report.Records.Select(r => r.Reason)));
            Assert.Equal(label.EndsWith("-cosign") ? 2 : 1, report.Records.Count);
        }
    }

    [SkippableFact]
    public void CSharpSignsPythonVerifies()
    {
        var key = Sdpp.GenerateKey();
        var inputs = Inputs();
        var signed = inputs.Select(i => Sdpp.SignFile(i.Data, Domain, Selector, key, i.Embed, Source, Time, i.Filename)).ToList();
        var jobs = new JsonArray(inputs.Select((x, i) => (JsonNode)new JsonObject
        {
            ["data"] = B64(signed[i].File), ["sidecar"] = B64(signed[i].Sidecar), ["filename"] = x.Filename,
        }).ToArray());
        // A tampered copy must fail in Python too.
        var tampered = (byte[])signed[^1].File.Clone();
        tampered[100] ^= 1;
        jobs.Add(new JsonObject { ["data"] = B64(tampered), ["sidecar"] = B64(signed[^1].Sidecar) });
        var py = Python(new JsonObject { ["op"] = "verify", ["txt"] = Txt(Sdpp.PublicKey(key)), ["jobs"] = jobs }).AsArray();
        for (var i = 0; i < inputs.Count; i++)
        {
            var records = py[i]!["records"]!.AsArray();
            Assert.True(records.All(r => r!["status"]!.GetValue<string>() == "Verified (DNSSEC)"), inputs[i].Label + ": " + py[i]!.ToJsonString());
            Assert.Equal(signed[i].Format ?? "detached", py[i]!["binding"]!.GetValue<string>());
            Assert.Equal(Time, records[^1]!["time"]!.GetValue<long>());
        }
        Assert.Equal("Invalid", py[^1]!["records"]![0]!["status"]!.GetValue<string>());
    }

    [SkippableFact]
    public void PrivateKeysInterchange()
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var key = Sdpp.LoadPrivateKey(seed);
        var py = Python(new JsonObject
        {
            ["op"] = "keys", ["seed_hex"] = Convert.ToHexString(seed), ["passphrase"] = "pässword",
            ["csharp_encrypted"] = Sdpp.ExportPrivateKey(key, "pässword"), ["csharp_plain"] = Sdpp.ExportPrivateKey(key),
        });
        var pub = Sdpp.PublicKey(key);
        Assert.Equal(pub, Bytes(py["csharp_encrypted_public"]));
        Assert.Equal(pub, Bytes(py["csharp_plain_public"]));
        Assert.Equal(Sdpp.ExportPrivateKey(key), py["python_plain"]!.GetValue<string>());
        Assert.Equal(pub, Sdpp.PublicKey(Sdpp.LoadPrivateKey(py["python_encrypted"]!.GetValue<string>(), "pässword")));
        Assert.Equal(pub, Sdpp.PublicKey(Sdpp.LoadPrivateKey(py["cryptography_encrypted"]!.GetValue<string>(), "pässword")));
        Assert.ThrowsAny<SdppException>(() => Sdpp.LoadPrivateKey(py["python_encrypted"]!.GetValue<string>(), "wrong"));
    }

    [SkippableFact]
    public void TimestampsWithPythonTestTsa()
    {
        const long genTime = 1795284060;
        var png = Fx.Signed("png");
        var cosigned = Sdpp.SignEmbedded(png, "interop.example", "s1", Sdpp.GenerateKey(), time: Fx.T);
        var targets = new[] { Fx.Sidecar, png, cosigned };
        var requests = targets.Select(t => Sdpp.TimestampRequest(t, "last")).ToArray();
        var tsa = Python(new JsonObject { ["op"] = "tsa", ["requests"] = new JsonArray(requests.Select(r => (JsonNode)B64(r)!).ToArray()) });
        var root = tsa["root"]!.GetValue<string>();
        var replies = tsa["replies"]!.AsArray().Select(r => Bytes(r)!).ToArray();
        var jobs = new JsonArray();
        var outs = new List<byte[]>();
        for (var i = 0; i < targets.Length; i++)
        {
            var output = Sdpp.TimestampAttach(targets[i], requests[i], replies[i], root, "last");
            outs.Add(output);
            var isSidecar = i == 0;
            var report = Sdpp.Verify(isSidecar ? Fx.Content : output, isSidecar ? output : null, tsaRoots: root,
                lookupTxt: name => name.EndsWith("example.org") ? Fx.Secure : new Answer(Array.Empty<string>(), "secure"));
            Assert.Equal(genTime, report.Records[^1].TimeEvidence!.TrustedTime);
            Assert.Equal("trusted", report.Records[^1].TimeEvidence!.Status);
            if (!isSidecar) Assert.Equal(Fx.Unsigned("png"), Sdpp.StripEmbedded(output));
            jobs.Add(new JsonObject { ["data"] = B64(isSidecar ? Fx.Content : output), ["sidecar"] = isSidecar ? B64(output) : null });
        }
        // Reply to a different request is rejected; a token under an unknown root is rejected.
        Assert.ThrowsAny<SdppEvidenceException>(() => Sdpp.TimestampAttach(Fx.Sidecar, requests[0], replies[1], root));
        Assert.ThrowsAny<SdppEvidenceException>(() => Sdpp.TimestampAttach(Fx.Sidecar, requests[0], replies[0], "public"));

        var py = Python(new JsonObject { ["op"] = "verify", ["txt"] = Txt(), ["tsa_roots"] = root, ["jobs"] = jobs }).AsArray();
        foreach (var r in py)
        {
            var last = r!["records"]!.AsArray()[^1]!;
            Assert.Equal("trusted", last["time_evidence"]!.GetValue<string>());
            Assert.Equal(genTime, last["trusted_time"]!.GetValue<long>());
        }
    }
}

public class LiveTests
{
    [SkippableFact]
    public void SdppNetDispatch()
    {
        Skip.IfNot(Environment.GetEnvironmentVariable("SDPP_LIVE") == "1", "set SDPP_LIVE=1 to run the live DNS/HTTPS check");
        using var http = new HttpClient();
        var content = http.GetByteArrayAsync("https://sdpp.net/examples/dispatch.txt").Result;
        var sidecar = http.GetByteArrayAsync("https://sdpp.net/examples/dispatch.txt.sdpp").Result;
        var report = Sdpp.Verify(content, sidecar);
        Assert.Equal(new[] { ("Verified (DNS + HTTPS)", (string?)"sdpp.net", (string?)"demo1") },
            report.Records.Select(r => (r.Status, r.Domain, r.Selector)).ToArray());
        Assert.Equal("insecure", Sdpp.LookupKey("sdpp.net", "demo1").State);
        Assert.Equal(32, Sdpp.FetchHttpsKey("sdpp.net", "demo1").Length);
        Assert.Equal("insecure", Sdpp.LookupKey("sdpp.net", "demo1", "google").State);
    }
}
