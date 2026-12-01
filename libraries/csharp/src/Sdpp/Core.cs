using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>An Ed25519 private key (the 32-byte RFC 8032 seed).</summary>
public sealed class PrivateKey
{
    private readonly byte[] _seed;
    private byte[]? _public;

    public PrivateKey(byte[] seed)
    {
        if (seed is null || seed.Length != 32) throw new ArgumentException("An Ed25519 private key is a 32-byte seed");
        _seed = (byte[])seed.Clone();
    }

    /// <summary>A copy of the 32-byte seed.</summary>
    public byte[] Seed => (byte[])_seed.Clone();

    /// <summary>The raw 32-byte public key.</summary>
    public byte[] PublicKey => (byte[])(_public ??= Ed25519.PublicKey(_seed)).Clone();

    internal byte[] Sign(byte[] message) => Ed25519.Sign(_seed, message);
}

internal sealed record CoreRecord(string Domain, string Selector, byte[] PublicKey, long Timestamp, byte[] Digest,
    byte[] Signature, string Unsigned, string[] Tokens);

internal sealed record CoreResult(string Status, string Reason, string? Domain = null, string? Selector = null,
    long? Timestamp = null, TimeEvidence? TimeEvidence = null);

internal sealed class CoreReport
{
    public List<CoreResult> Records { get; } = new();
    public int KeyLookups { get; set; }
    public int HttpsLookups { get; set; }
}

/// <summary>Port of sdpp/core.py.</summary>
internal static class Core
{
    public const int MaxRecord = 32768;
    public const int MaxSidecar = 32 * (MaxRecord + 1);
    public const int MaxLookups = 8;
    public const string KeyPrefix = "v=SDPP1; k=ed25519; p=";

    private static readonly Regex Label = new(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly Regex RecordRe = new(
        @"\Av=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); " +
        @"p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex Version = new(@"\Av=([1-9][0-9]{0,3})(?:; [ -~]+)?\z", RegexOptions.CultureInvariant);
    private static readonly Regex Token = new(@"\A[!-:<-~]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex BindingRe = new(@"\A[a-z][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant);
    private static readonly Regex NumericTld = new(@"\A(?:[0-9]+|0x[0-9a-f]*)\z", RegexOptions.CultureInvariant);
    private static readonly Regex KeyCandidate = new(@"\Av=SDPP1(?:;|$)", RegexOptions.CultureInvariant);
    private static readonly Regex Printable = new(@"\A[ -~]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex StdB64 = new(@"\A[A-Za-z0-9+/]*={0,2}\z", RegexOptions.CultureInvariant);

    public static string B64(byte[] data) => Convert.ToBase64String(data);

    /// <summary>base64.b64decode(validate=True) then the canonical/size check.</summary>
    public static byte[] Decode64(string value, int? size = null)
    {
        byte[] raw;
        if (!StdB64.IsMatch(value) || value.Length % 4 != 0) throw new SdppFormatException("Invalid Base64");
        try { raw = Convert.FromBase64String(value); }
        catch (FormatException ex) { throw new SdppFormatException("Invalid Base64", ex); }
        if ((size is not null && raw.Length != size) || B64(raw) != value)
            throw new SdppFormatException("Wrong length or noncanonical Base64");
        return raw;
    }

    public static string UrlB64NoPad(byte[] data) => Convert.ToBase64String(data).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    public static string Owner(string domain, string selector)
    {
        var labels = domain.Split('.');
        var name = $"{selector}._sdpp.{domain}";
        if (labels.Length < 2 || !Label.IsMatch(selector) || !labels.All(Label.IsMatch) || name.Length > 253)
            throw new SdppFormatException("Invalid domain or selector");
        if (NumericTld.IsMatch(labels[^1])) throw new SdppFormatException("Signing domain cannot be a numeric host");
        if (labels.Any(s => s.StartsWith("xn--", StringComparison.Ordinal)))
        {
            string again;
            try
            {
                var idn = new System.Globalization.IdnMapping { UseStd3AsciiRules = true, AllowUnassigned = false };
                again = idn.GetAscii(idn.GetUnicode(domain));
            }
            catch (ArgumentException ex) { throw new SdppFormatException("Invalid IDNA domain", ex); }
            if (again != domain) throw new SdppFormatException("Noncanonical IDNA domain");
        }
        return name;
    }

    public static void CheckSource(string uri)
    {
        bool valid;
        try
        {
            var (scheme, netloc, hostname) = UrlSplit(uri);
            valid = uri.All(c => c >= '!' && c <= '~') && Rfc3986.IsUri(uri) && (scheme == "http" || scheme == "https")
                    && !string.IsNullOrEmpty(hostname) && !netloc.Contains('@');
        }
        catch (FormatException ex) { throw new SdppFormatException("Invalid source URI", ex); }
        if (!valid) throw new SdppFormatException("Expected an absolute HTTP(S) source URI without userinfo");
    }

    /// <summary>Enough of urllib.parse.urlsplit for check_source: (scheme, netloc, hostname).</summary>
    private static (string scheme, string netloc, string? hostname) UrlSplit(string url)
    {
        url = url.Trim(Enumerable.Range(0, 33).Select(i => (char)i).ToArray());
        url = new string(url.Where(c => c != '\t' && c != '\r' && c != '\n').ToArray());
        var scheme = "";
        var i = url.IndexOf(':');
        if (i > 0 && char.IsAsciiLetter(url[0]) && url[..i].All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.'))
        {
            scheme = url[..i].ToLowerInvariant();
            url = url[(i + 1)..];
        }
        var netloc = "";
        if (url.StartsWith("//", StringComparison.Ordinal))
        {
            var end = url.Length;
            foreach (var c in "/?#")
            {
                var w = url.IndexOf(c, 2);
                if (w >= 0) end = Math.Min(end, w);
            }
            netloc = url[2..end];
            if ((netloc.Contains('[') && !netloc.Contains(']')) || (netloc.Contains(']') && !netloc.Contains('[')))
                throw new FormatException("Invalid IPv6 URL");
        }
        var hostinfo = netloc[(netloc.LastIndexOf('@') + 1)..];
        string host;
        var ob = hostinfo.IndexOf('[');
        if (ob >= 0)
        {
            var bracketed = hostinfo[(ob + 1)..];
            var cb = bracketed.IndexOf(']');
            host = cb >= 0 ? bracketed[..cb] : bracketed;
        }
        else
        {
            var colon = hostinfo.IndexOf(':');
            host = colon >= 0 ? hostinfo[..colon] : hostinfo;
        }
        return (scheme, netloc, host.Length == 0 ? null : host.ToLowerInvariant());
    }

    public static CoreRecord Parse(string line)
    {
        if (line.Length > MaxRecord) throw new SdppFormatException("Record exceeds 32768 octets");
        var version = Version.Match(line);
        if (!version.Success) throw new SdppFormatException("Malformed version envelope");
        if (version.Groups[1].Value != "1") throw new SdppUnsupportedException("Unsupported SDPP version");
        var parts = line.Split("; tst=");
        var signed = parts[0];
        var tokens = parts[1..];
        var m = RecordRe.Match(signed);
        if (!m.Success || tokens.Any(t => !Token.IsMatch(t))) throw new SdppFormatException("Malformed SDPP record");
        string domain = m.Groups[1].Value, selector = m.Groups[2].Value, p = m.Groups[3].Value, ts = m.Groups[4].Value;
        string? url = m.Groups[5].Success ? m.Groups[5].Value : null;
        string bh = m.Groups[6].Value, sig = m.Groups[7].Value;
        Owner(domain, selector);
        var timestamp = long.Parse(ts, System.Globalization.CultureInfo.InvariantCulture);
        if (timestamp > 253402300799) throw new SdppFormatException("Timestamp out of range");
        if (url is not null)
        {
            var raw = DecodeUrlB64(url);
            if (UrlB64NoPad(raw) != url) throw new SdppFormatException("Noncanonical source URI encoding");
            if (raw.Any(b => b > 0x7f)) throw new SdppFormatException("Invalid source URI encoding");
            CheckSource(Encoding.ASCII.GetString(raw));
        }
        var publicKey = Decode64(p, 32);
        var digest = Decode64(bh, 32);
        var signature = Decode64(sig, 64);
        return new CoreRecord(domain, selector, publicKey, timestamp, digest, signature, signed[..^sig.Length], tokens);
    }

    /// <summary>base64.urlsafe_b64decode(url + padding) for a [A-Za-z0-9_-]+ string.</summary>
    public static byte[] DecodeUrlB64(string url)
    {
        if (url.Length % 4 == 1) throw new SdppFormatException("Invalid source URI encoding");
        var s = url.Replace('-', '+').Replace('_', '/') + new string('=', (4 - url.Length % 4) % 4);
        // Python's decoder ignores nonzero trailing bits; .NET does too.
        return Convert.FromBase64String(s);
    }

    public static byte[] Message(string unsigned, string binding = "detached")
    {
        if (!BindingRe.IsMatch(binding)) throw new ArgumentException("Invalid binding identifier");
        return System.Security.Cryptography.SHA256.HashData(B.Cat(B.A("SDPP1\0" + binding + "\0"), Encoding.ASCII.GetBytes(unsigned)));
    }

    public static byte[] SignLine(byte[] digest, PrivateKey key, string domain, string selector, long timestamp,
        string? source = null, string binding = "detached")
    {
        Owner(domain, selector);
        var url = "";
        if (source is not null)
        {
            CheckSource(source);
            url = "; u=" + UrlB64NoPad(Encoding.ASCII.GetBytes(source));
        }
        var unsigned = $"v=1; a=ed25519-sha256; d={domain}; s={selector}; p={B64(key.PublicKey)}; t={timestamp}{url}; bh={B64(digest)}; b=";
        var line = unsigned + B64(key.Sign(Message(unsigned, binding)));
        Parse(line);
        return Encoding.ASCII.GetBytes(line);
    }

    public static byte[] Sign(byte[] digest, PrivateKey key, string domain, string selector, long timestamp, string? source = null) =>
        B.Cat(SignLine(digest, key, domain, selector, timestamp, source), new byte[] { 10 });

    public static bool ValidKey(byte[] key) => key.Length == 32 && Ed25519.ValidKey(key);

    public static bool StrictVerify(byte[] key, byte[] signature, byte[] msg) => Ed25519.StrictVerify(key, signature, msg);

    public static byte[] KeyFromTxt(IReadOnlyList<string> records)
    {
        var candidates = records.Where(s => KeyCandidate.IsMatch(s)).ToList();
        if (candidates.Count != 1) throw new SdppDiscoveryException("Expected exactly one SDPP key record");
        var text = candidates[0];
        if (!text.StartsWith(KeyPrefix, StringComparison.Ordinal)) throw new SdppDiscoveryException("Malformed DNS key record");
        if (text == KeyPrefix) throw new SdppRevokedException("DNS explicitly revokes this selector (empty p=)");
        byte[] key;
        try { key = Decode64(text[KeyPrefix.Length..], 32); }
        catch (SdppFormatException ex) { throw new SdppDiscoveryException("Malformed DNS public key", ex); }
        if (!ValidKey(key)) throw new SdppDiscoveryException("Invalid DNS public key");
        return key;
    }

    public static byte[] KeyFromHttps(byte[] body)
    {
        var text = B.Ends(body, B.A("\r\n")) ? body[..^2] : B.Ends(body, B.A("\n")) ? body[..^1] : body;
        try
        {
            if (text.Any(b => b > 0x7f)) throw new SdppFormatException("not ASCII");
            return Decode64(Encoding.ASCII.GetString(text), 32);
        }
        catch (SdppFormatException ex) { throw new SdppDiscoveryException("Invalid publisher HTTPS public key", ex); }
    }

    public static TimeEvidence CheckTime(CoreRecord record, Func<byte[], byte[], TimestampProof>? validate)
    {
        if (record.Tokens.Length == 0) return new TimeEvidence("absent", 0);
        if (validate is null) return new TimeEvidence("not checked", record.Tokens.Length);
        TimestampProof? best = null;
        foreach (var token in record.Tokens.Distinct())
        {
            TimestampProof proof;
            try { proof = validate(Decode64(token), record.Signature); }
            catch (Exception ex) when (ex is SdppFormatException or SdppEvidenceException) { continue; }
            if (best is null || proof.Time < best.Time) best = proof;
        }
        return best is not null
            ? new TimeEvidence("trusted", record.Tokens.Length, best.Time, best.Authority)
            : new TimeEvidence("untrusted", record.Tokens.Length);
    }

    public static List<byte[]> SplitSidecar(byte[] sidecar)
    {
        if (!(sidecar.Length > 0 && sidecar.Length <= MaxSidecar) || sidecar[^1] != 10)
            throw new SdppFormatException("Invalid detached framing");
        var lines = B.Split(sidecar[..^1], 10);
        if (lines.Count > 32 || !lines.All(l => l.Length <= MaxRecord && l.Length > 0 && l.All(c => c >= 0x20 && c <= 0x7e)))
            throw new SdppFormatException("Invalid detached framing");
        return lines;
    }

    public static CoreReport Verify(byte[] digest, byte[]? sidecar, Func<string, Answer> resolve, Func<string, string, byte[]> confirm,
        Func<byte[], byte[], TimestampProof>? validateTimestamp = null, string binding = "detached")
    {
        var report = new CoreReport();
        if (sidecar is null)
        {
            report.Records.Add(new CoreResult("Unsigned", binding == "detached" ? "No detached signature supplied" : "No embedded signature found"));
            return report;
        }
        List<byte[]> lines;
        try { lines = SplitSidecar(sidecar); }
        catch (SdppFormatException ex)
        {
            report.Records.Add(new CoreResult("Invalid", ex.Message));
            return report;
        }
        var answers = new Dictionary<string, object>();
        var confirmations = new Dictionary<string, object>();
        foreach (var line in lines)
        {
            CoreRecord record;
            try { record = Parse(Encoding.ASCII.GetString(line)); }
            catch (SdppFormatException ex) { report.Records.Add(new CoreResult("Invalid", ex.Message)); continue; }
            catch (SdppUnsupportedException ex) { report.Records.Add(new CoreResult("Unable to verify", ex.Message)); continue; }
            if (!B.Eq(digest, record.Digest))
            {
                report.Records.Add(new CoreResult("Invalid", "Content digest mismatch", record.Domain, record.Selector, record.Timestamp));
                continue;
            }
            if (!StrictVerify(record.PublicKey, record.Signature, Message(record.Unsigned, binding)))
            {
                report.Records.Add(new CoreResult("Invalid", "Signature does not match the enclosed key", record.Domain, record.Selector, record.Timestamp));
                continue;
            }
            var evidence = CheckTime(record, validateTimestamp);
            var name = Owner(record.Domain, record.Selector);
            try
            {
                if (!answers.ContainsKey(name))
                {
                    if (report.KeyLookups >= MaxLookups) throw new SdppDiscoveryException("Lookup limit reached");
                    report.KeyLookups++;
                    try { answers[name] = resolve(name); }
                    catch (SdppDiscoveryException ex) { answers[name] = ex; }
                }
                var answerObj = answers[name];
                if (answerObj is SdppDiscoveryException aerr) throw Rethrow(aerr);
                var answer = (Answer)answerObj;
                if (answer.State != "secure" && answer.State != "insecure")
                    throw new SdppDiscoveryException("DNSSEC state is indeterminate; no publisher lookup");
                var key = KeyFromTxt(answer.Txt);
                if (!B.Eq(key, record.PublicKey)) throw new SdppDiscoveryException("DNS key disagrees with the enclosed key");
                if (answer.State == "secure")
                {
                    report.Records.Add(new CoreResult("Verified (DNSSEC)", "Enclosed key matches DNSSEC-authenticated TXT",
                        record.Domain, record.Selector, record.Timestamp, evidence));
                }
                else
                {
                    if (!confirmations.ContainsKey(name))
                    {
                        report.HttpsLookups++;
                        try { confirmations[name] = confirm(record.Domain, record.Selector); }
                        catch (SdppDiscoveryException ex) { confirmations[name] = ex; }
                    }
                    var pub = confirmations[name];
                    if (pub is SdppDiscoveryException perr) throw Rethrow(perr);
                    if (!B.Eq((byte[])pub, key))
                        throw new SdppDiscoveryException("Publisher HTTPS key disagrees with DNS and the enclosed key");
                    report.Records.Add(new CoreResult("Verified (DNS + HTTPS)", "Enclosed key matches DNS TXT and publisher HTTPS",
                        record.Domain, record.Selector, record.Timestamp, evidence));
                }
            }
            catch (SdppDiscoveryException ex)
            {
                report.Records.Add(new CoreResult(ex is SdppRevokedException ? "Revoked" : "Unable to verify", ex.Message,
                    record.Domain, record.Selector, record.Timestamp, evidence));
            }
        }
        return report;
    }

    private static SdppDiscoveryException Rethrow(SdppDiscoveryException ex) => ex;
}

/// <summary>RFC 3986 URI grammar (port of rfc3986_validator, rule "URI").</summary>
internal static class Rfc3986
{
    private const string Ipv6 =
        @"(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:(?:[0-9A-Fa-f]{1,4}:)?[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:)(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))" +
        @"|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)";

    private const string Authority =
        @"(?:(?:[a-zA-Z0-9_.~\-!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*@)?" +
        @"(?:\[(?:" + Ipv6 + @"|v[0-9A-Fa-f]+\.[a-zA-Z0-9_.~\-!$&'()*+,;=:]+)\]" +
        @"|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)" +
        @"|(?:[a-zA-Z0-9_.~\-!$&'()*+,;=]|%[0-9A-Fa-f]{2})*)" +
        @"(?::[0-9]*)?";

    private const string Pchar = @"(?:[a-zA-Z0-9_.~\-!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})";
    private const string Query = @"(?:[a-zA-Z0-9_.~\-!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*";

    private static readonly Regex Uri = new(
        @"\A[a-zA-Z][a-zA-Z0-9+.-]*:" +
        @"(?://" + Authority + @"(?:/" + Pchar + @"*)*" +
        @"|/(?:" + Pchar + @"+(?:/" + Pchar + @"*)*)?" +
        @"|" + Pchar + @"+(?:/" + Pchar + @"*)*" +
        @"|)" +
        @"(?:\?" + Query + @")?" +
        @"(?:\#" + Query + @")?\n?\z",
        RegexOptions.CultureInvariant);

    public static bool IsUri(string s) => Uri.IsMatch(s);
}
