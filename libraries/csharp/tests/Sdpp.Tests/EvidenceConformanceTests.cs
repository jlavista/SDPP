using System.Text;
using System.Text.Json;

namespace Sdpp.Tests;

public class EvidenceConformance
{
    private static JsonElement V => Fx.Require(Fx.EvidenceVectors, "evidence_tail");

    private static readonly Encoding Ascii =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    /// <summary>Runs <paramref name="check"/> on every case and reports all failures by case id (at least one case).</summary>
    private static void Each(IEnumerable<JsonElement> cases, Action<JsonElement> check)
    {
        var failures = new List<string>();
        var count = 0;
        foreach (var c in cases)
        {
            count++;
            try { check(c); }
            catch (Exception ex) when (ex is not SkipException)
            {
                failures.Add($"{c.S("id")}: {ex.GetType().Name}: {ex.Message}");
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
                var evidence = Sdpp.ParseRecord(line).Evidence.Select(p => new[] { p.Key, p.Value }).ToArray();
                Assert.Equal(c.GetProperty("evidence").Deserialize<string[][]>(), evidence);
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
