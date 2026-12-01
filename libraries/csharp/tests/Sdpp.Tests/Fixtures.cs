using System.Text;
using System.Text.Json;

namespace Sdpp.Tests;

internal static class Fx
{
    public const long T = 1795284000;

    public static readonly string Dir = FindFixtures();

    private static string FindFixtures()
    {
        var env = Environment.GetEnvironmentVariable("SDPP_FIXTURES");
        if (!string.IsNullOrEmpty(env) && File.Exists(Path.Combine(env, "sdpp-test-vectors-00.json"))) return env;
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "fixtures");
            if (File.Exists(Path.Combine(candidate, "sdpp-test-vectors-00.json"))) return candidate;
        }
        throw new InvalidOperationException("Cannot find the SDPP fixtures folder; set SDPP_FIXTURES");
    }

    public static JsonElement Load(string name) => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Dir, name))).RootElement;

    public static readonly JsonElement Vectors = Load("sdpp-test-vectors-00.json");
    public static readonly JsonElement P = Vectors.GetProperty("positive");
    public static readonly byte[] Content = Convert.FromHexString(P.GetProperty("content_hex").GetString()!);
    public static readonly byte[] Sidecar = Encoding.ASCII.GetBytes(P.GetProperty("record").GetString()! + "\n");
    public static readonly PrivateKey Key = Sdpp.LoadPrivateKey(Convert.FromHexString(P.GetProperty("seed_hex").GetString()!));
    public static readonly Answer Secure = new(new[] { P.GetProperty("dns_txt").GetString()! }, "secure");
    public static readonly JsonElement Stamp = Load("sdpp-timestamp-example-00.json");
    public static readonly List<JsonElement> Embedded = Load("sdpp-embedded-vectors-00.json").GetProperty("cases").EnumerateArray().ToList();

    public static readonly Dictionary<string, string> Names = new()
    {
        ["html"] = "page.html", ["js"] = "app.js", ["css"] = "site.css", ["json"] = "data.json",
    };

    public static JsonElement Case(string binding) => Embedded.First(c => c.GetProperty("binding").GetString() == binding);
    public static byte[] Unsigned(string binding) => Convert.FromBase64String(Case(binding).GetProperty("unsigned_base64").GetString()!);
    public static byte[] Signed(string binding) => Convert.FromBase64String(Case(binding).GetProperty("signed_base64").GetString()!);

    public static Answer SecureLookup(string _) => Secure;

    public static byte[] NoNetwork(string a, string b) => throw new InvalidOperationException("Unexpected network access");
    public static Answer NoNetwork(string a) => throw new InvalidOperationException("Unexpected network access");

    public static byte[] Replace(byte[] data, string from, string to)
    {
        var s = Encoding.Latin1.GetString(data);
        Assert.Contains(from, s);
        return Encoding.Latin1.GetBytes(s.Replace(from, to));
    }

    public static string Scratch(string name)
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "scratch", name + "-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }
}
