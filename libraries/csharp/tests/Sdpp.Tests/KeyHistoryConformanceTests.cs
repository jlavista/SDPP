using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sdpp.Tests;

/// <summary>
/// API.md "Conformance" 6: <c>sdpp-keyhistory-vectors-00.json</c> (written by <c>python/tools/keyhistory_vectors.py</c>),
/// checked section by section like <c>python/tests/test_conformance_keyhistory.py</c>; the fixture's <c>sections</c> member
/// defines what each section checks.
/// </summary>
public class KeyHistoryConformance
{
    private static readonly Encoding Ascii =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static JsonElement V => Fx.Require(Fx.KeyHistoryVectors, "histories");

    // --- Fixture helpers (lines_of, domain_of, report_of, public, frame) --------------------------------------------

    private static JsonElement ById(string section, string id) => V.Items(section).FirstOrDefault(e => e.Str("id") == id);

    private static List<string> Strings(JsonElement array) => array.EnumerateArray().Select(e => e.GetString()!).ToList();

    private static int? IntOrNull(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : e.GetInt32();

    private static long? LongOrNull(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : e.GetInt64();

    private static PrivateKey Private(string id)
    {
        var item = ById("keys", id);
        return new PrivateKey(item.S("algorithm"), Convert.FromHexString(item.S("seed_hex")));
    }

    private static byte[] Public(string id) => Convert.FromBase64String(ById("keys", id).S("public_key_base64"));

    /// <summary>A history's lines, or an invalid case's: the first <c>count</c> lines of its history, then <c>append</c>.</summary>
    private static List<string> LinesOf(string? name)
    {
        if (name is null) return new List<string>();
        var history = ById("histories", name);
        if (history.ValueKind == JsonValueKind.Object) return Strings(history.GetProperty("lines"));
        var c = ById("invalid", name);
        return LinesOf(c.Str("history")).Take(c.GetProperty("count").GetInt32()).Concat(Strings(c.GetProperty("append"))).ToList();
    }

    private static string DomainOf(string name)
    {
        var history = ById("histories", name);
        return (history.ValueKind == JsonValueKind.Object ? history : ById("invalid", name)).S("domain");
    }

    private static HistoryReport ReportOf(string name) => Sdpp.VerifyHistory(LinesOf(name), DomainOf(name));

    private static byte[] Frame(IEnumerable<string> lines) => Ascii.GetBytes(string.Concat(lines.Select(l => l + "\n")));

    private static string Resolve(string reference)
    {
        var parts = reference.Split(':');
        Assert.Equal(2, parts.Length);
        return LinesOf(parts[0])[int.Parse(parts[1], CultureInfo.InvariantCulture)];
    }

    // --- The report as JSON, shaped like the fixture (report_json, finding) -----------------------------------------

    private static JsonNode Finding(HistoryFinding f) => f.Selector is not null
        ? new JsonObject { ["selector"] = f.Selector, ["level"] = f.Level, ["code"] = f.Code }
        : new JsonObject { ["index"] = f.Index, ["level"] = f.Level, ["code"] = f.Code };

    private static JsonArray Findings(IEnumerable<HistoryFinding> found) => new(found.Select(Finding).ToArray<JsonNode?>());

    private static JsonObject ReportJson(HistoryReport report) => new()
    {
        ["valid"] = report.Valid,
        ["entries"] = new JsonArray(report.Entries.Select(e => new JsonObject
        {
            ["event"] = e.Event, ["selector"] = e.Selector, ["algorithm"] = e.Algorithm, ["time"] = e.Time,
            ["not_after"] = e.NotAfter, ["root"] = e.Root, ["endorser"] = e.Endorser,
            ["digest_base64"] = Convert.ToBase64String(e.Digest),
            ["log_message_hex"] = Convert.ToHexStringLower(Sdpp.HistoryLogMessage(e.Line)),
        }).ToArray<JsonNode?>()),
        ["keys"] = new JsonArray(report.Keys.Values.Select(k => new JsonObject
        {
            ["selector"] = k.Selector, ["algorithm"] = k.Algorithm,
            ["key_fingerprint_base64"] = Convert.ToBase64String(k.KeyFingerprint), ["root"] = k.Root, ["added"] = k.Added,
            ["endorsed_by"] = k.EndorsedBy, ["anchor"] = k.Anchor, ["not_after"] = k.NotAfter, ["revoked"] = k.Revoked,
        }).ToArray<JsonNode?>()),
        ["findings"] = Findings(report.Findings),
    };

    private static JsonNode? Node(JsonElement e) => JsonNode.Parse(e.GetRawText());

    /// <summary>Compact JSON with object members sorted, so equal values compare equal as strings (and diff readably).</summary>
    private static string Canon(JsonNode? node) => Sorted(node)?.ToJsonString(Plain) ?? "null";

    private static JsonNode? Sorted(JsonNode? node) => node switch
    {
        JsonObject o => new JsonObject(o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, Sorted(p.Value)))),
        JsonArray a => new JsonArray(a.Select(Sorted).ToArray()),
        null => null,
        _ => node.DeepClone(),
    };

    private static void SameJson(JsonNode? expected, JsonNode? actual) => Assert.Equal(Canon(expected), Canon(actual));

    /// <summary>Runs <paramref name="check"/> on every case and reports all failures by case id (at least one case).</summary>
    private static void Each(IEnumerable<JsonElement> cases, Action<JsonElement> check, Func<JsonElement, string>? id = null)
    {
        var failures = new List<string>();
        var count = 0;
        foreach (var c in cases)
        {
            count++;
            try { check(c); }
            catch (Exception ex) when (ex is not SkipException)
            {
                failures.Add($"{(id is null ? c.S("id") : id(c))}: {ex.GetType().Name}: {ex.Message}");
            }
        }
        Assert.True(count > 0, "The section has no cases");
        Assert.True(failures.Count == 0, $"{failures.Count} of {count} case(s) failed:\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Verify a one-record sidecar with secure DNS answers from <paramref name="dns"/> (name → TXT; other names have none)
    /// and no HTTPS; the vectors never need the HTTPS key.
    /// </summary>
    private static Result VerifyStatus(string line, IEnumerable<(string Name, string Txt)> dns, byte[] content, TsaRoots? roots = null)
    {
        var txt = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in dns) txt[name] = value;
        var net = new Net { Dns = name => txt.TryGetValue(name, out var t) ? new Answer(new[] { t }, "secure") : Fx.Empty };
        var report = net.Verify(content, Ascii.GetBytes(line + "\n"), roots: roots);
        Assert.Empty(net.Fetches);
        return Assert.Single(report.Records);
    }

    private static IEnumerable<(string Name, string Txt)> DnsOf(JsonElement section) =>
        section.Items("dns").Select(d => (d.S("name"), d.S("txt"))).ToList();

    // --- Sections ---------------------------------------------------------------------------------------------------

    [SkippableFact]
    public void Keys() => Each(V.Items("keys"), item =>
    {
        var id = item.S("id");
        var key = Private(id);
        var loaded = Sdpp.LoadPrivateKey(item.S("private_key_pem"));
        Assert.Equal(Public(id), Sdpp.PublicKey(key));
        Assert.Equal(Public(id), Sdpp.PublicKey(loaded));
        Assert.Equal(item.S("algorithm"), Sdpp.KeyAlgorithm(key));
        Assert.Equal(item.S("private_key_pem"), Sdpp.ExportPrivateKey(key));
        Assert.Equal(item.S("key_fingerprint_base64"), Sdpp.KeyFingerprint(Public(id)));
        Assert.Equal(item.S("dns_txt"), Sdpp.DnsTxtRecord(Public(id)));
    });

    [SkippableFact]
    public void Histories() => Each(V.Items("histories"), c =>
    {
        var lines = Strings(c.GetProperty("lines"));
        var domain = c.S("domain");
        var expect = Node(c.GetProperty("expect"))!.AsObject();
        var pointer = expect["pointer"]!.GetValue<string>();
        expect.Remove("pointer");
        var data = Frame(lines);
        SameJson(expect, ReportJson(Sdpp.VerifyHistory(lines, domain)));
        SameJson(expect, ReportJson(Sdpp.ReadHistory(data, domain)));
        SameJson(expect, ReportJson(Sdpp.ReadHistory(Ascii.GetString(data), domain)));
        Assert.Equal(pointer, Sdpp.HistoryPointer(lines));
        Assert.Equal(lines, Sdpp.SplitHistory(data));
        Assert.Equal(lines, Sdpp.SplitHistory(Ascii.GetString(data)));
    });

    [SkippableFact]
    public void InvalidHistories() => Each(V.Items("invalid"), c =>
    {
        var lines = LinesOf(c.S("id"));
        var domain = c.S("domain");
        var report = Sdpp.VerifyHistory(lines, domain);
        var expect = c.GetProperty("expect");
        Assert.False(report.Valid);
        Assert.Equal((IntOrNull(expect.GetProperty("index")), expect.S("code")), (report.Error!.Index, report.Error.Code));
        Assert.Equal(expect.GetProperty("entries").GetInt32(), report.Entries.Count);
        SameJson(Node(expect.GetProperty("findings")), Findings(report.Findings));
        Assert.Equal(c.S("expect_summary"), Sdpp.HistoryKeySummary(report, "key1", Public("key1")));
        if (lines.Count > 0) SameJson(ReportJson(report), ReportJson(Sdpp.ReadHistory(Frame(lines), domain)));
    });

    [SkippableFact]
    public void Framing() => Each(V.Items("framing"), c =>
    {
        byte[] data;
        if (c.Str("data_base64") is { } b64) data = Convert.FromBase64String(b64);
        else if (c.Str("history") is { } history) data = Frame(LinesOf(history));
        else
        {
            var recipe = c.GetProperty("generate");
            var line = Encoding.ASCII.GetBytes(new string('x', recipe.GetProperty("line_length").GetInt32()) + "\n");
            var count = recipe.GetProperty("lines").GetInt32();
            data = new byte[line.Length * count];
            for (var i = 0; i < count; i++) line.CopyTo(data, i * line.Length);
        }
        if (c.Has("expect_lines")) Assert.Equal(c.GetProperty("expect_lines").GetInt32(), Sdpp.SplitHistory(data).Count);
        else
        {
            var error = Assert.Throws<SdppHistoryException>(() => Sdpp.SplitHistory(data));
            Assert.Equal(("malformed", (int?)null), (error.Code, error.Index));
        }
        var report = Sdpp.ReadHistory(data, V.S("domain"));
        SameJson(Node(c.GetProperty("expect_findings")), Findings(report.Findings));
        Assert.Equal(c.S("expect_summary"), Sdpp.HistoryKeySummary(report, "key1", Public("key1")));
    });

    [SkippableFact]
    public void Summaries() => Each(V.Items("summaries"),
        c => Assert.Equal(c.S("expect"), Sdpp.HistoryKeySummary(ReportOf(c.S("history")), c.S("selector"), Public(c.S("key")))),
        c => $"{c.S("history")}-{c.S("selector")}-{c.S("key")}");

    [SkippableFact]
    public void DnsComparison() => Each(V.Items("dns"), c =>
    {
        var dns = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var item in c.Items("dns")) dns[item.S("selector")] = item.Str("txt");
        SameJson(Node(c.GetProperty("expect")), Findings(Sdpp.CompareHistoryDns(ReportOf(c.S("history")), dns)));
    });

    [SkippableFact]
    public void Pointers()
    {
        var section = V.GetProperty("pointers");
        var content = Convert.FromHexString(section.S("content_hex"));
        var dns = DnsOf(section);
        Each(section.Items("cases"), c =>
        {
            var record = Sdpp.ParseRecord(c.S("record"));
            SameJson(Node(c.GetProperty("expect")), Findings(Sdpp.CheckHistoryPointer(ReportOf(c.S("history")), record)));
            Assert.Equal(section.L("record_time"), record.Time);
            Assert.Equal(SHA512.HashData(content), record.Digest);
            Assert.Equal(c.S("expect_status"), VerifyStatus(c.S("record"), dns, content).Status);
        });
    }

    [SkippableFact]
    public void SigningWithAPointer()
    {
        var lines = LinesOf("rotation");
        var content = Convert.FromHexString(V.GetProperty("pointers").S("content_hex"));
        var sidecar = Sdpp.SignDetached(content, "example.org", "key3", Private("key3"), historyPointer: Sdpp.HistoryPointer(lines));
        var pointer = ById("histories", "rotation").GetProperty("expect").S("pointer");
        Assert.EndsWith($"; kh={pointer}\n", Encoding.ASCII.GetString(sidecar), StringComparison.Ordinal);
        Assert.ThrowsAny<SdppException>(() =>
            Sdpp.SignDetached("x"u8.ToArray(), "example.org", "key3", Private("key3"), historyPointer: "AAAA"));
    }

    [SkippableFact]
    public void Divergence() => Each(V.Items("divergence"), c =>
    {
        List<string> Copy(string name) =>
            LinesOf(c.GetProperty(name).S("history")).Take(c.GetProperty(name).GetProperty("count").GetInt32()).ToList();
        Assert.Equal(IntOrNull(c.GetProperty("expect")), Sdpp.HistoryDivergence(Copy("pinned"), Copy("current")));
    });

    [SkippableFact]
    public void Forks() => Each(V.Items("forks"), c =>
    {
        var found = Sdpp.FindHistoryForks(c.Items("lines").Select(r => Resolve(r.GetString()!)).ToList());
        var expect = c.Items("expect").Select(g => g.EnumerateArray().Select(r => Resolve(r.GetString()!)).ToList()).ToList();
        Assert.Equal(expect.Count, found.Count);
        for (var i = 0; i < expect.Count; i++) Assert.Equal(expect[i], found[i]);
    });

    [SkippableFact]
    public void Builders() => Each(V.Items("builders"), c =>
    {
        var lines = LinesOf(c.S("history")).Take(c.GetProperty("count").GetInt32()).ToList();
        (string, PrivateKey)? by = c.Str("endorser") is { } endorser ? (endorser, Private(endorser)) : null;
        var domain = V.S("domain");
        var operation = c.S("operation");
        string Run() => operation switch
        {
            "add" => Sdpp.HistoryAdd(lines, domain, c.S("selector"), Private(c.S("key")), time: c.L("time"), endorser: by,
                root: c.GetProperty("root").GetBoolean(), notAfter: LongOrNull(c.GetProperty("not_after"))),
            "retire" => Sdpp.HistoryRetire(lines, domain, c.S("selector"), c.L("not_after"), time: c.L("time"), endorser: by),
            _ => Sdpp.HistoryRevoke(lines, domain, c.S("selector"), time: c.L("time"), endorser: by),
        };
        if (c.Str("expect_error") is { } code)
        {
            Assert.Equal(code, Assert.Throws<SdppHistoryException>(() => Run()).Code);
            return;
        }
        var line = Run();
        var u = c.S("expect_unsigned");
        if (operation == "add")
        {
            Assert.StartsWith(u + "; pb=", line, StringComparison.Ordinal);
            Assert.Equal(by is not null, line.Contains("; ob=", StringComparison.Ordinal));
        }
        else if (by is not null) Assert.StartsWith(u + "; ob=", line, StringComparison.Ordinal);
        else Assert.Equal(u, line);
        Assert.Equal(u, Sdpp.ParseHistoryEntry(line).Unsigned);
        var report = Sdpp.VerifyHistory(lines.Append(line), domain);
        Assert.True(report.Valid, report.Error?.Text);
        SameJson(Node(c.GetProperty("expect_findings")), Findings(report.Findings));
    });

    [SkippableFact]
    public void Urls()
    {
        var urls = V.GetProperty("urls");
        var domain = urls.S("domain");
        Assert.Equal(urls.S("history_url"), Sdpp.HistoryUrl(domain));
        Assert.Equal(urls.S("submitter_url"), Sdpp.HistorySubmitterUrl(domain));
        Assert.NotEmpty(urls.Items("proofs"));
        foreach (var proof in urls.Items("proofs"))
            Assert.Equal(proof.S("url"), Sdpp.HistoryProofUrl(domain, proof.GetProperty("index").GetInt32()));
        Assert.NotEmpty(urls.Items("invalid_proof_indexes"));
        foreach (var index in urls.Items("invalid_proof_indexes"))
            Assert.ThrowsAny<SdppException>(() => Sdpp.HistoryProofUrl(domain, index.GetInt32()));
    }

    [SkippableFact]
    public void SigningInputs()
    {
        var section = V.GetProperty("signing_inputs");
        var line = LinesOf(section.S("history"))[section.GetProperty("index").GetInt32()];
        var entry = Sdpp.ParseHistoryEntry(line);
        Assert.Equal(section.S("unsigned"), entry.Unsigned);
        var signatures = new Dictionary<string, byte[]?>
        {
            ["pop"] = Core.Decode64(line.Split("; pb=")[1].Split("; ob=")[0]),
            ["endorse"] = entry.Endorsement,
        };
        var signers = new Dictionary<string, string?> { ["pop"] = entry.Selector, ["endorse"] = entry.Endorser };
        Each(section.Items("inputs"), item =>
        {
            var role = item.S("role");
            var data = Convert.FromHexString(item.S("hex"));
            Assert.Equal(data, Sdpp.HistorySigningInput(role, section.S("unsigned")));
            var key = Private(signers[role]!);
            Assert.True(Alg.Verify(Alg.Require(key.Algorithm), Sdpp.PublicKey(key), data, signatures[role]!), "signature");
        }, item => item.S("role"));
    }

    [SkippableFact]
    public void LogMessageRejects()
    {
        var values = V.Items("log_message_rejects").Select(v => v.GetString()!)
            .Append(new string('x', V.GetProperty("log_message_reject_length").GetInt32())).ToList();
        Assert.True(values.Count > 1);
        foreach (var value in values) Assert.ThrowsAny<SdppException>(() => Sdpp.HistoryLogMessage(value));
    }

    [SkippableFact]
    public void EvidenceTail()
    {
        var section = V.GetProperty("evidence_tail");
        var content = Convert.FromHexString(section.S("content_hex"));
        var dns = DnsOf(section);
        Each(section.Items("cases"), c =>
        {
            var line = section.S("base_record") + c.S("tail");
            if (c.S("expect") == "parse")
            {
                var evidence = Sdpp.ParseRecord(line).Evidence.Select(p => new JsonArray(p.Key, p.Value)).ToArray<JsonNode?>();
                SameJson(Node(c.GetProperty("evidence")), new JsonArray(evidence));
            }
            else Assert.ThrowsAny<SdppFormatException>(() => Sdpp.ParseRecord(line));
            Assert.Equal(c.S("expect_status"), VerifyStatus(line, dns, content).Status);
        });
    }

    [SkippableFact]
    public void KeyRecordCutoff()
    {
        var section = V.GetProperty("key_record_cutoff");
        var content = Convert.FromHexString(section.S("content_hex"));
        var roots = Sdpp.LoadTsaRoots(section.S("tsa_root_pem"));
        Each(section.Items("cases"), c =>
        {
            var record = section.S(c.GetProperty("tokens").GetBoolean() ? "record_with_tokens" : "record_without_tokens");
            var dns = new[] { (section.S("dns_owner"), c.S("dns_txt")) };
            var result = VerifyStatus(record, dns, content, c.GetProperty("tsa_roots").GetBoolean() ? roots : null);
            Assert.Equal(c.S("expect"), result.Status);
            if (c.Str("expect_reason_contains") is { Length: > 0 } reason) Assert.Contains(reason, result.Reason);
        });
    }
}
