using System.Security.Cryptography;
using System.Text;

namespace Sdpp;

/// <summary>Port of <c>sdpp sign-folder</c> (Python <c>sign_folder</c>, the canonical behavior).</summary>
internal static class Folder
{
    private static readonly byte[] LF = { 10 };

    private sealed record VerifiedLine(byte[] Raw, Record Record);

    private static void ReplaceFile(string path, byte[] contents)
    {
        var tmp = Path.Combine(Path.GetDirectoryName(path)!, ".sdpp-" + Guid.NewGuid().ToString("N"));
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows() && File.Exists(path))
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var file = new FileStream(tmp, options);
        try
        {
            file.Write(contents);
            file.Close();
            if (!OperatingSystem.IsWindows() && File.Exists(path)) File.SetUnixFileMode(tmp, File.GetUnixFileMode(path));
            File.Move(tmp, path, true);
        }
        finally
        {
            file.Dispose();
            File.Delete(tmp);
        }
    }

    private static List<VerifiedLine>? CurrentRecords(byte[]? payload, byte[] digest, string binding)
    {
        if (payload is null) return new List<VerifiedLine>();
        try
        {
            var lines = Core.SplitSidecar(payload);
            var parsed = new List<VerifiedLine>(lines.Count);
            foreach (var l in lines)
            {
                Record record;
                try { record = Core.Parse(Encoding.ASCII.GetString(l)); }
                catch (SdppUnsupportedException) { return null; }
                catch (SdppFormatException) { continue; }
                if (B.Eq(record.Digest, digest) && Core.SignatureValid(record, binding))
                    parsed.Add(new VerifiedLine(l, record));
            }
            return parsed;
        }
        catch (Exception ex) when (ex is SdppFormatException or SdppUnsupportedException) { }
        return new List<VerifiedLine>();
    }

    private static bool IsMine(Record record, string domain, string selector, byte[] pub) =>
        record.Domain == domain && record.Selector == selector && B.Eq(record.PublicKey, pub);

    private static bool HasMine(List<VerifiedLine> records, string domain, string selector, byte[] pub) =>
        records.Any(r => IsMine(r.Record, domain, selector, pub));

    internal static bool IsLink(FileSystemInfo info)
    {
        try
        {
            if (info.LinkTarget is not null) return true;
            if (!OperatingSystem.IsWindows())
            {
                var attrs = info.Attributes;
                if (attrs != (FileAttributes)(-1) && attrs.HasFlag(FileAttributes.ReparsePoint))
                    return true;
            }
        }
        catch (IOException) { return true; }
        catch (UnauthorizedAccessException) { return true; }
        return false;
    }

    // Walk directories without following symbolic links or NTFS directory junctions.
    private static List<(string Path, string[] Parts)> WalkFiles(string root)
    {
        var files = new List<(string Path, string[] Parts)>();
        var rootInfo = new DirectoryInfo(root);
        if (IsLink(rootInfo)) return files;
        var pending = new Stack<DirectoryInfo>();
        pending.Push(rootInfo);
        var options = new EnumerationOptions { RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = false };
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            foreach (var entry in dir.EnumerateFileSystemInfos("*", options))
            {
                if (IsLink(entry)) continue;
                if (entry is DirectoryInfo sub)
                {
                    if (sub.Name.StartsWith('.')) continue;
                    pending.Push(sub);
                }
                else if (entry is FileInfo file)
                {
                    var parts = Path.GetRelativePath(root, file.FullName)
                        .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                    files.Add((file.FullName, parts));
                }
            }
        }
        files.Sort((x, y) => ComparePaths(x.Parts, y.Parts));
        return files;
    }

    // At most MaxData + 1 octets (enough to tell an oversized sidecar), or null when the file does not exist.
    private static byte[]? ReadOptional(string path)
    {
        if (IsLink(new FileInfo(path))) return null;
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

    private static byte[] Lines(List<VerifiedLine> lines, byte[] line) =>
        B.Cat(Core.JoinLines(lines.Select(x => x.Raw)), line, LF);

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

    public static IReadOnlyList<string> Sign(string folder, PrivateKey key, string domain, string selector, bool? embed,
        long now, bool deterministic, Action<string>? warn, string? historyPointer = null, IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(key);
        if (!Directory.Exists(folder)) throw new SdppException($"{folder} is not a folder");
        if (deterministic) throw new SdppUnsupportedException(Core.DeterministicUnavailable);
        Core.Owner(domain, selector);
        if (historyPointer is not null) Core.CheckHistoryPointerValue(historyPointer);
        warn ??= m => Console.Error.WriteLine("warning: " + m);
        var pub = key.PublicKey;
        var written = new List<string>();
        var root = Path.GetFullPath(folder);
        foreach (var (path, parts) in WalkFiles(root))
        {
            if (Embed.Suffix(Path.GetFileName(path)) == ".sdpp" || parts.Any(p => p.StartsWith('.'))) continue;
            if (IsLink(new FileInfo(path))) continue;
            var name = Path.GetFileName(path);
            var sidecar = path + ".sdpp";
            if (IsLink(new FileInfo(sidecar)))
            {
                warn($"{path}: sidecar {name}.sdpp is a symbolic link; skipping");
                continue;
            }
            var data = File.ReadAllBytes(path);
            var existing = ReadOptional(sidecar);
            var whole = SHA512.HashData(data);
            var detached = CurrentRecords(existing, whole, Core.Detached);
            string? fallback = null; // why a file that could carry an embedded signature gets a sidecar instead
            ExtractedRaw? found;
            try { found = Embed.Extract(data, name); }
            catch (SdppFormatException ex) { found = null; fallback = ex.Message; }
            var digest = found is null ? null : SHA512.HashData(found.Content);
            var embedded = found is null ? new List<VerifiedLine>() : CurrentRecords(found.Payload, digest!, found.Binding);
            if (detached is null || embedded is null)
            {
                warn($"{path}: unsupported record; leaving file and sidecar unchanged");
                continue;
            }
            if (HasMine(embedded, domain, selector, pub)) continue;
            var embedFiles = embed ?? found?.Binding is not ("js" or "css" or "json");
            if (embedFiles && found is not null && detached.Any(x => !IsMine(x.Record, domain, selector, pub)))
            {
                found = null;
                fallback = $"{name}.sdpp holds other signers' signatures, which embedding would invalidate by changing the file";
            }
            if (embedFiles && found is not null)
            {
                var line = Core.SignLine(digest!, key, domain, selector, now, null, found.Binding, deterministic, historyPointer, witnessPointers);
                byte[]? signed = null;
                try { signed = Embed.Rewrite(data, name, found, Lines(embedded, line)); }
                catch (SdppFormatException ex) { fallback = ex.Message; }
                if (signed is not null)
                {
                    if (IsLink(new FileInfo(path))) continue;
                    ReplaceFile(path, signed);
                    if (existing is not null && !IsLink(new FileInfo(sidecar))) File.Delete(sidecar);
                    written.Add(path);
                    continue;
                }
            }
            if (HasMine(detached, domain, selector, pub)) continue;
            if (embedFiles && fallback is not null) warn($"{path}: {fallback}; signing in {name}.sdpp instead");
            var output = Lines(detached, Core.SignLine(whole, key, domain, selector, now, null, Core.Detached, deterministic, historyPointer, witnessPointers));
            try { Core.SplitSidecar(output); }
            catch (SdppFormatException ex) { throw new SdppFormatException($"{sidecar}: {ex.Message}", ex); }
            if (IsLink(new FileInfo(sidecar))) continue;
            ReplaceFile(sidecar, output);
            written.Add(sidecar);
        }
        return written;
    }
}
