using System.Security.Cryptography;
using System.Text;

namespace Sdpp;

/// <summary>Port of cli.sign_folder.</summary>
internal static class Folder
{
    private static readonly byte[] LF = { 10 };

    // Records whose digest still matches the content; null if the payload is missing or any record is stale.
    private static List<byte[]>? CurrentRecords(byte[]? payload, byte[] contentDigest)
    {
        if (payload is null) return null;
        List<byte[]> lines;
        List<CoreRecord> records;
        try
        {
            lines = Core.SplitSidecar(payload);
            records = lines.Select(l => Core.Parse(Encoding.ASCII.GetString(l))).ToList();
        }
        catch (Exception ex) when (ex is SdppFormatException or SdppUnsupportedException) { return null; }
        return records.All(r => B.Eq(r.Digest, contentDigest)) ? lines : null;
    }

    private static byte[] Lines(IEnumerable<byte[]> lines) => B.Cat(lines.Select(l => B.Cat(l, LF)).ToArray());

    private static int ComparePaths(string[] a, string[] b)
    {
        for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            var c = string.CompareOrdinal(Norm(a[i]), Norm(b[i]));
            if (c != 0) return c;
        }
        return a.Length.CompareTo(b.Length);
    }

    // pathlib compares Windows paths case-insensitively.
    private static string Norm(string s) => OperatingSystem.IsWindows() ? s.ToLowerInvariant() : s;

    public static IReadOnlyList<string> Sign(string folder, PrivateKey key, string domain, string selector, bool embedFiles)
    {
        if (!Directory.Exists(folder)) throw new SdppException($"{folder} is not a folder");
        var mine = Encoding.ASCII.GetBytes($"; d={domain}; s={selector}; ");
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var written = new List<string>();
        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = false };
        var root = Path.GetFullPath(folder);
        var files = Directory.EnumerateFiles(folder, "*", options)
            .Select(p => (Path: p, Parts: Path.GetRelativePath(root, Path.GetFullPath(p)).Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)))
            .ToList();
        files.Sort((x, y) => ComparePaths(x.Parts, y.Parts));
        foreach (var (path, parts) in files)
        {
            if (Embed.Suffix(Path.GetFileName(path)) == ".sdpp" || parts.Any(p => p.StartsWith('.'))) continue;
            var data = File.ReadAllBytes(path);
            var name = Path.GetFileName(path);
            ExtractedRaw? found = null;
            if (embedFiles)
            {
                try { found = Embed.Extract(data, name); }
                catch (SdppFormatException ex) { Console.Error.WriteLine($"warning: {path}: {ex.Message}; using a .sdpp sidecar instead"); }
            }
            if (found is not null)
            {
                var contentDigest = SHA256.HashData(found.Content);
                var lines = CurrentRecords(found.Payload, contentDigest) ?? new List<byte[]>();
                if (lines.Any(l => B.Contains(l, mine))) continue;
                var payload = Lines(lines);
                var line = Core.SignLine(contentDigest, key, domain, selector, now, null, found.Binding);
                byte[]? signed = null;
                ExtractedRaw? check = null;
                try
                {
                    var binding = Embed.Detect(data, name)!;
                    signed = binding.Insert(found.Content, B.Cat(payload, line, LF));
                    check = Embed.Extract(signed, name);
                }
                catch (SdppFormatException ex)
                {
                    Console.Error.WriteLine($"warning: {path}: {ex.Message}; using a .sdpp sidecar instead");
                    signed = null;
                }
                if (signed is not null)
                {
                    if (check is null || !B.Eq(check.Content, found.Content))
                        throw new SdppException($"{path}: embedded signature did not round-trip");
                    File.WriteAllBytes(path, signed);
                    var embeddedSidecar = path + ".sdpp";
                    if (File.Exists(embeddedSidecar))
                    {
                        var prior = CurrentRecords(File.ReadAllBytes(embeddedSidecar), contentDigest);
                        if (prior is null || prior.All(l => B.Contains(l, mine))) File.Delete(embeddedSidecar);
                        else Console.Error.WriteLine($"warning: {embeddedSidecar} has other domains' signatures; keeping it alongside embedded {path}");
                    }
                    written.Add(path);
                    continue;
                }
            }
            var sidecar = path + ".sdpp";
            var digest = SHA256.HashData(data);
            var existing = File.Exists(sidecar) ? File.ReadAllBytes(sidecar) : null;
            var current = CurrentRecords(existing, digest) ?? new List<byte[]>();
            if (current.Any(l => B.Contains(l, mine))) continue;
            var record = Core.Sign(digest, key, domain, selector, now);
            File.WriteAllBytes(sidecar, B.Cat(Lines(current), record));
            written.Add(sidecar);
        }
        return written;
    }
}
