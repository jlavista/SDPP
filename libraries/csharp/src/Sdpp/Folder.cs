using System.Security.Cryptography;
using System.Text;

namespace Sdpp;

/// <summary>Port of <c>sdpp sign-folder</c> (Python <c>sign_folder</c>, the canonical behavior).</summary>
internal static class Folder
{
    private static readonly byte[] LF = { 10 };

    // The payload's lines when every record parses and covers the digest; otherwise none (a stale set is replaced whole).
    private static List<byte[]> CurrentRecords(byte[]? payload, byte[] digest)
    {
        if (payload is null) return new List<byte[]>();
        try
        {
            var lines = Core.SplitSidecar(payload);
            if (lines.All(l => B.Eq(Core.Parse(Encoding.ASCII.GetString(l)).Digest, digest))) return lines;
        }
        catch (Exception ex) when (ex is SdppFormatException or SdppUnsupportedException) { }
        return new List<byte[]>();
    }

    // At most MaxData + 1 octets (enough to tell an oversized sidecar), or null when the file does not exist.
    private static byte[]? ReadOptional(string path)
    {
        FileStream stream;
        try { stream = File.OpenRead(path); }
        catch (FileNotFoundException) { return null; }
        using (stream)
        {
            var buffer = new byte[(int)Math.Min(stream.Length, Core.MaxData + 1L)];
            var n = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return n == buffer.Length ? buffer : buffer[..n];
        }
    }

    private static byte[] Lines(List<byte[]> lines, byte[] line) => B.Cat(Core.JoinLines(lines), line, LF);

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

    public static IReadOnlyList<string> Sign(string folder, PrivateKey key, string domain, string selector, bool embedFiles,
        long now, bool deterministic, Action<string>? warn)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(key);
        if (!Directory.Exists(folder)) throw new SdppException($"{folder} is not a folder");
        if (deterministic) throw new SdppUnsupportedException(Core.DeterministicUnavailable);
        Core.Owner(domain, selector);
        warn ??= m => Console.Error.WriteLine("warning: " + m);
        var mine = Encoding.ASCII.GetBytes($"; d={domain}; s={selector}; ");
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
            var sidecar = path + ".sdpp";
            var existing = ReadOptional(sidecar);
            var whole = SHA512.HashData(data);
            var detached = CurrentRecords(existing, whole);
            string? fallback = null; // why a file that could carry an embedded signature gets a sidecar instead
            ExtractedRaw? found;
            try { found = Embed.Extract(data, name); }
            catch (SdppFormatException ex) { found = null; fallback = ex.Message; }
            var digest = found is null ? null : SHA512.HashData(found.Content);
            var embedded = found is null ? new List<byte[]>() : CurrentRecords(found.Payload, digest!);
            if (embedded.Any(l => B.Contains(l, mine))) continue;
            if (embedFiles && found is not null && detached.Any(l => !B.Contains(l, mine)))
            {
                found = null;
                fallback = $"{name}.sdpp holds other signers' signatures, which embedding would invalidate by changing the file";
            }
            if (embedFiles && found is not null)
            {
                var line = Core.SignLine(digest!, key, domain, selector, now, null, found.Binding, deterministic);
                byte[]? signed = null;
                try { signed = Embed.Rewrite(data, name, found, Lines(embedded, line)); }
                catch (SdppFormatException ex) { fallback = ex.Message; }
                if (signed is not null)
                {
                    File.WriteAllBytes(path, signed);
                    if (existing is not null) File.Delete(sidecar);
                    written.Add(path);
                    continue;
                }
            }
            if (detached.Any(l => B.Contains(l, mine))) continue;
            if (embedFiles && fallback is not null) warn($"{path}: {fallback}; signing in {name}.sdpp instead");
            var output = Lines(detached, Core.SignLine(whole, key, domain, selector, now, null, Core.Detached, deterministic));
            try { Core.SplitSidecar(output); }
            catch (SdppFormatException ex) { throw new SdppFormatException($"{sidecar}: {ex.Message}", ex); }
            File.WriteAllBytes(sidecar, output);
            written.Add(sidecar);
        }
        return written;
    }
}
