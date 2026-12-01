using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// The SDPP (Simple Domain Provenance Protocol) library API, version 0.1.0 (see <c>libraries/API.md</c>).
/// Outside the <c>Sdpp</c> namespace, call it as <c>Sdpp.Sdpp.SignFile(...)</c> or add <c>using static Sdpp.Sdpp;</c>.
/// </summary>
public static class Sdpp
{
    /// <summary>Library version.</summary>
    public const string Version = "0.1.0";

    /// <summary>Embedded binding identifiers, in routing order.</summary>
    public static readonly IReadOnlyList<string> SupportedFormats = Embed.Bindings.Select(b => b.Name).ToArray();

    /// <summary>DNS-over-HTTPS resolvers by name (<c>cloudflare</c>, <c>google</c>, <c>quad9</c>).</summary>
    public static readonly IReadOnlyDictionary<string, string> Resolvers = Doh.Resolvers;

    /// <summary>The built-in public RFC 3161 TSA roots (PEM bundle copied from <c>web/public-tsa-roots.ts</c>).</summary>
    public const string PublicTsaRootsPem = PublicTsaRoots.Pem;

    /// <summary>Status: the key was authenticated by DNSSEC.</summary>
    public const string VerifiedDnssec = "Verified (DNSSEC)";
    /// <summary>Status: the DNS key was confirmed over HTTPS on the signing domain.</summary>
    public const string VerifiedDnsHttps = "Verified (DNS + HTTPS)";
    /// <summary>Status: the signature or record is invalid.</summary>
    public const string Invalid = "Invalid";
    /// <summary>Status: DNS explicitly revokes the selector.</summary>
    public const string Revoked = "Revoked";
    /// <summary>Status: the key could not be established or the record uses an unsupported version or profile.</summary>
    public const string UnableToVerify = "Unable to verify";
    /// <summary>Status: no signature was found.</summary>
    public const string Unsigned = "Unsigned";
    /// <summary>All status strings.</summary>
    public static readonly IReadOnlyList<string> Statuses = new[] { VerifiedDnssec, VerifiedDnsHttps, Invalid, Revoked, UnableToVerify, Unsigned };

    /// <summary>PBKDF2 iterations used by <see cref="ExportPrivateKey(PrivateKey, string?)"/>.</summary>
    public const int Pbkdf2Iterations = Keys.Pbkdf2Iterations;

    // --- 1. Keys ---------------------------------------------------------------------------------------------

    /// <summary>A new random Ed25519 private key (32-byte seed).</summary>
    public static PrivateKey GenerateKey() => new(RandomNumberGenerator.GetBytes(32));

    /// <summary>Load a raw 32-byte seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM.</summary>
    public static PrivateKey LoadPrivateKey(byte[] data, string? passphrase = null) =>
        Keys.Load(data, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Load a key file with a binary passphrase.</summary>
    public static PrivateKey LoadPrivateKey(byte[] data, byte[]? passphrase) => Keys.Load(data, passphrase);

    /// <summary>Load PEM key text.</summary>
    public static PrivateKey LoadPrivateKey(string data, string? passphrase = null)
    {
        if (data.Any(c => c > 0x7f)) throw new SdppException("Cannot load private key (wrong passphrase or unsupported key file): key text is not ASCII");
        return LoadPrivateKey(Encoding.ASCII.GetBytes(data), passphrase);
    }

    /// <summary>PKCS#8 PEM; encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC if a passphrase is given.</summary>
    public static string ExportPrivateKey(PrivateKey key, string? passphrase = null) =>
        Keys.Export(key, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Export with a binary passphrase.</summary>
    public static string ExportPrivateKey(PrivateKey key, byte[]? passphrase) => Keys.Export(key, passphrase);

    /// <summary>The raw 32-byte Ed25519 public key.</summary>
    public static byte[] PublicKey(PrivateKey key) => key.PublicKey;

    /// <summary><c>&lt;selector&gt;._sdpp.&lt;domain&gt;</c>, validated like core.owner.</summary>
    public static string DnsName(string domain, string selector) => Core.Owner(domain, selector);

    private static byte[] KeyBytes(byte[] publicKey)
    {
        if (publicKey.Length != 32) throw new SdppException("Expected a 32-byte Ed25519 public key");
        return publicKey;
    }

    /// <summary><c>v=SDPP1; k=ed25519; p=&lt;Base64&gt;</c>.</summary>
    public static string DnsTxtRecord(byte[] publicKey) => Core.KeyPrefix + Core.B64(KeyBytes(publicKey));

    /// <summary><c>v=SDPP1; k=ed25519; p=</c> (full revocation of a selector).</summary>
    public static string RevocationTxtRecord() => Core.KeyPrefix;

    /// <summary><c>https://&lt;domain&gt;/.well-known/sdpp/&lt;selector&gt;.txt</c>.</summary>
    public static string HttpsKeyUrl(string domain, string selector)
    {
        Core.Owner(domain, selector);
        return $"https://{domain}/.well-known/sdpp/{selector}.txt";
    }

    /// <summary>The body to serve at <see cref="HttpsKeyUrl"/>: Base64 key + LF.</summary>
    public static string HttpsKeyFile(byte[] publicKey) => Core.B64(KeyBytes(publicKey)) + "\n";

    // --- 2. Signing ------------------------------------------------------------------------------------------

    private static long When(long? time) => time ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    /// <summary>A detached sidecar (record + LF); <paramref name="existingSidecar"/> lines are kept and the new record appended.</summary>
    public static byte[] SignDetached(byte[] content, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, byte[]? existingSidecar = null)
    {
        var lines = existingSidecar is not null ? Core.SplitSidecar(existingSidecar) : new List<byte[]>();
        var record = Core.Sign(SHA256.HashData(content), key, domain, selector, When(time), source);
        var sidecar = B.Cat(lines.Select(l => B.Cat(l, new byte[] { 10 })).Append(record).ToArray());
        Core.SplitSidecar(sidecar);
        return sidecar;
    }

    /// <summary>The file with the record embedded (appended to any existing embedded payload).</summary>
    public static byte[] SignEmbedded(byte[] data, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, string? filename = null) =>
        Embed.SignEmbedded(data, key, domain, selector, When(time), source, filename);

    /// <summary>Embed when possible (default), otherwise produce a detached sidecar.</summary>
    public static SignResult SignFile(byte[] data, string domain, string selector, PrivateKey key, bool embed = true,
        string? source = null, long? time = null, string? filename = null)
    {
        var when = When(time);
        if (embed)
        {
            try
            {
                var signed = SignEmbedded(data, domain, selector, key, source, when, filename);
                return new SignResult("embedded", DetectFormat(data, filename), signed, null);
            }
            catch (SdppFormatException) { }
        }
        var sidecar = SignDetached(data, domain, selector, key, source, when);
        return new SignResult("detached", null, (byte[])data.Clone(), sidecar);
    }

    /// <summary>Sign every file in a folder that lacks a current signature (same as <c>sdpp sign-folder</c>); returns written paths.</summary>
    public static IReadOnlyList<string> SignFolder(string folder, string domain, string selector, PrivateKey key, bool embed = true) =>
        Folder.Sign(folder, key, domain, selector, embed);

    // --- 3. Inspecting ---------------------------------------------------------------------------------------

    /// <summary>The embedded binding identifier for a file, or null.</summary>
    public static string? DetectFormat(byte[] data, string? filename = null) => Embed.Detect(data, filename)?.Name;

    /// <summary>C and the embedded payload, or null if the file is not a supported container.</summary>
    public static Extracted? ExtractEmbedded(byte[] data, string? filename = null)
    {
        var found = Embed.Extract(data, filename);
        return found is null ? null : new Extracted(found.Binding, found.Content, found.Payload);
    }

    /// <summary>The exact signed bytes C (the file without its SDPP block).</summary>
    public static byte[] StripEmbedded(byte[] data, string? filename = null)
    {
        var found = Embed.Extract(data, filename);
        if (found?.Payload is null) throw new SdppFormatException("No embedded SDPP signature found");
        return found.Content;
    }

    private static readonly Regex SourceField = new(@"; u=([A-Za-z0-9_-]+); bh=", RegexOptions.CultureInvariant);

    /// <summary>Parse one record line with the strict SDPP grammar.</summary>
    public static Record ParseRecord(string line)
    {
        var record = Core.Parse(line);
        var match = SourceField.Match(record.Unsigned);
        string? source = null;
        if (match.Success) source = Encoding.ASCII.GetString(Core.DecodeUrlB64(match.Groups[1].Value));
        return new Record(record.Domain, record.Selector, record.PublicKey, record.Timestamp, record.Digest, record.Signature,
            source, record.Tokens, record.Unsigned);
    }

    /// <summary>Parse one ASCII record line.</summary>
    public static Record ParseRecord(byte[] line)
    {
        if (line.Any(b => b > 0x7f)) throw new SdppFormatException("Record is not ASCII");
        return ParseRecord(Encoding.ASCII.GetString(line));
    }

    /// <summary>The record lines of a detached sidecar (strict framing).</summary>
    public static IReadOnlyList<string> ParseSidecar(byte[] data) =>
        Core.SplitSidecar(data).Select(l => Encoding.ASCII.GetString(l)).ToList();

    // --- 4. Verifying ----------------------------------------------------------------------------------------

    private static (string Binding, byte[] Content, byte[]? Payload) SignedTarget(byte[] data, byte[]? sidecar, string? filename)
    {
        if (sidecar is not null) return ("detached", data, sidecar);
        var found = Embed.Extract(data, filename);
        if (found?.Payload is not null) return (found.Binding, found.Content, found.Payload);
        return ("detached", data, null);
    }

    /// <summary>Check digests and strict Ed25519 signatures without any network access (no domain authorization).</summary>
    public static IReadOnlyList<OfflineResult> VerifyOffline(byte[] data, byte[]? sidecar = null, string? filename = null)
    {
        var (binding, content, payload) = SignedTarget(data, sidecar, filename);
        var results = new List<OfflineResult>();
        if (payload is null) return results;
        var digest = SHA256.HashData(content);
        foreach (var line in Core.SplitSidecar(payload))
        {
            CoreRecord record;
            try { record = Core.Parse(Encoding.ASCII.GetString(line)); }
            catch (Exception ex) when (ex is SdppFormatException or SdppUnsupportedException)
            {
                results.Add(new OfflineResult(null, null, null, false, ex.Message));
                continue;
            }
            if (!B.Eq(record.Digest, digest))
                results.Add(new OfflineResult(record.Domain, record.Selector, record.Timestamp, false, "Content digest mismatch"));
            else if (!Core.StrictVerify(record.PublicKey, record.Signature, Core.Message(record.Unsigned, binding)))
                results.Add(new OfflineResult(record.Domain, record.Selector, record.Timestamp, false, "Signature does not match the enclosed key"));
            else
                results.Add(new OfflineResult(record.Domain, record.Selector, record.Timestamp, true, "Signature verifies with the enclosed key"));
        }
        return results;
    }

    private static string CheckResolver(string name)
    {
        if (!Doh.Resolvers.ContainsKey(name))
            throw new SdppException($"Unknown resolver '{name}'; expected one of {string.Join(", ", Doh.ResolverNames)}");
        return name;
    }

    /// <summary>
    /// The full SDPP verification procedure, like <c>sdpp verify</c>. <paramref name="tsaRoots"/> is null (skip timestamps),
    /// <c>"public"</c>, PEM text/bytes or a <see cref="TsaRoots"/>. <paramref name="lookupTxt"/> and
    /// <paramref name="fetchHttpsKey"/> replace the network (throw <see cref="SdppDiscoveryException"/> to report failure).
    /// </summary>
    public static Report Verify(byte[] data, byte[]? sidecar = null, string? filename = null, string resolver = "cloudflare",
        TsaRoots? tsaRoots = null, Func<string, Answer>? lookupTxt = null, Func<string, string, byte[]>? fetchHttpsKey = null)
    {
        resolver = CheckResolver(resolver);
        var validate = tsaRoots is null ? null : Timestamps.Validator(tsaRoots);
        var resolve = lookupTxt ?? (name => Doh.Lookup(name, resolver));
        var confirm = fetchHttpsKey ?? Doh.PublisherKey;
        var binding = "detached";
        CoreReport report;
        try
        {
            var (b, content, payload) = SignedTarget(data, sidecar, filename);
            binding = b;
            report = Core.Verify(SHA256.HashData(content), payload, resolve, confirm, validate, binding);
        }
        catch (SdppFormatException ex)
        {
            report = new CoreReport();
            report.Records.Add(new CoreResult(ex is SdppUnsupportedProfileException ? UnableToVerify : Invalid, ex.Message));
        }
        var records = report.Records.Select(r => new Result(r.Status, r.Reason, r.Domain, r.Selector, r.Timestamp, r.TimeEvidence)).ToList();
        return new Report(binding, records, report.KeyLookups, report.HttpsLookups);
    }

    /// <summary>DNS-over-HTTPS TXT lookup at <see cref="DnsName"/> with DNSSEC state.</summary>
    public static Answer LookupKey(string domain, string selector, string resolver = "cloudflare") =>
        Doh.Lookup(Core.Owner(domain, selector), CheckResolver(resolver));

    /// <summary>The 32-byte key served at <see cref="HttpsKeyUrl"/> (no redirects, size-bounded).</summary>
    public static byte[] FetchHttpsKey(string domain, string selector) => Doh.PublisherKey(domain, selector);

    /// <summary>True when every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS).</summary>
    public static bool IsVerified(Report report) =>
        report.Records.Count > 0 && report.Records.All(r => r.Status is VerifiedDnssec or VerifiedDnsHttps);

    /// <summary>SDPP's strict Ed25519 check (canonical, non-small-order A and R; S &lt; L) of a raw message (extension).</summary>
    public static bool StrictVerify(byte[] publicKey, byte[] signature, byte[] message) => Core.StrictVerify(publicKey, signature, message);

    // --- 5. RFC 3161 timestamps ------------------------------------------------------------------------------

    internal static int SelectRecord(string spec, int count)
    {
        if (spec == "last") return count - 1;
        var m = Regex.Match(spec, @"\A\s*([+-]?)([0-9]+(?:_[0-9]+)*)\s*\z");
        if (!m.Success || !System.Numerics.BigInteger.TryParse(m.Groups[1].Value + m.Groups[2].Value.Replace("_", ""), out var n))
            throw new SdppException("--record must be a positive integer or 'last'");
        if (n < 1 || n > count) throw new SdppException("--record must identify a line in the supplied signature (starting at 1)");
        return (int)n - 1;
    }

    private static (List<byte[]> Lines, int Index, CoreRecord Parsed, ExtractedRaw? Embedded) TimestampTarget(byte[] target, string record, string? filename)
    {
        ExtractedRaw? embedded = null;
        var bindingName = "detached";
        List<byte[]> lines;
        if (!(filename ?? "").ToLowerInvariant().EndsWith(".sdpp", StringComparison.Ordinal) && Embed.Detect(target, filename) is not null)
        {
            var found = Embed.Extract(target, filename);
            if (found?.Payload is null) throw new SdppException("No embedded SDPP signature found");
            lines = Core.SplitSidecar(found.Payload);
            bindingName = found.Binding;
            embedded = found;
        }
        else lines = Core.SplitSidecar(target);
        var i = SelectRecord(record, lines.Count);
        var parsed = Core.Parse(Encoding.ASCII.GetString(lines[i]));
        if (embedded is not null && !B.Eq(parsed.Digest, SHA256.HashData(embedded.Content)))
            throw new SdppException("Selected record digest does not match embedded file content");
        if (!Core.StrictVerify(parsed.PublicKey, parsed.Signature, Core.Message(parsed.Unsigned, bindingName)))
            throw new SdppException("Selected record has an invalid signature");
        return (lines, i, parsed, embedded);
    }

    /// <summary>A DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes (<paramref name="record"/>: 1-based number or <c>last</c>).</summary>
    public static byte[] TimestampRequest(byte[] target, string record = "1", string? filename = null) =>
        Timestamps.Request(TimestampTarget(target, record, filename).Parsed.Signature);

    /// <summary>A DER RFC 3161 TimeStampReq over the selected (1-based) record.</summary>
    public static byte[] TimestampRequest(byte[] target, int record, string? filename = null) =>
        TimestampRequest(target, record.ToString(System.Globalization.CultureInfo.InvariantCulture), filename);

    /// <summary>POST a TimeStampReq to a TSA and return its TimeStampResp bytes (no redirects).</summary>
    public static byte[] FetchTimestamp(string url, byte[] request, double timeoutSeconds = 30.0)
    {
        if (!url.StartsWith("https://", StringComparison.Ordinal) && !url.StartsWith("http://", StringComparison.Ordinal))
            throw new SdppException("Expected an HTTP(S) TSA URL");
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.All };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
        using var content = new ByteArrayContent(request);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");
        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/timestamp-reply"));
        try
        {
            using var res = client.Send(req, HttpCompletionOption.ResponseHeadersRead);
            if ((int)res.StatusCode != 200) throw new SdppEvidenceException($"TSA returned HTTP {(int)res.StatusCode}");
            using var stream = res.Content.ReadAsStream();
            var body = new MemoryStream();
            var buffer = new byte[8192];
            int n;
            while ((n = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                body.Write(buffer, 0, n);
                if (body.Length > Core.MaxRecord) throw new SdppEvidenceException("TSA response exceeds 32768 bytes");
            }
            return body.ToArray();
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException)
        {
            throw new SdppEvidenceException($"TSA request failed: {ex.Message}", ex);
        }
    }

    /// <summary>Validate a TSA response and append <c>; tst=&lt;token&gt;</c> to the selected record (sidecar or embedded file).</summary>
    public static byte[] TimestampAttach(byte[] target, byte[] request, byte[] response, TsaRoots tsaRoots, string record = "1",
        string? filename = null)
    {
        var (lines, i, parsed, embedded) = TimestampTarget(target, record, filename);
        var token = Timestamps.ResponseToken(response, request, parsed.Signature);
        Timestamps.Validator(tsaRoots)(token, parsed.Signature);
        lines = lines.ToList();
        lines[i] = B.Cat(lines[i], B.A("; tst=" + Core.B64(token)));
        if (lines[i].Length > Core.MaxRecord) throw new SdppException("Timestamp would exceed the 32768-byte record limit");
        Core.Parse(Encoding.ASCII.GetString(lines[i]));
        var payload = B.Cat(B.Join(new byte[] { 10 }, lines), new byte[] { 10 });
        if (embedded is null) return payload;
        var binding = Embed.Detect(target, filename)!;
        var data = Embed.InsertFor(binding, embedded.Content, payload);
        var check = Embed.Extract(data, filename);
        if (check is null || !B.Eq(check.Content, embedded.Content) || !B.Eq(check.Payload, payload))
            throw new SdppException("Timestamped embedded signature did not round-trip");
        return data;
    }

    /// <summary>Validate a TSA response for the selected (1-based) record and attach it.</summary>
    public static byte[] TimestampAttach(byte[] target, byte[] request, byte[] response, TsaRoots tsaRoots, int record,
        string? filename = null) =>
        TimestampAttach(target, request, response, tsaRoots, record.ToString(System.Globalization.CultureInfo.InvariantCulture), filename);

    /// <summary>Validate one RFC 3161 token for one 64-byte SDPP signature against TSA roots.</summary>
    public static TimestampProof VerifyTimestamp(byte[] token, byte[] signature, TsaRoots tsaRoots) =>
        Timestamps.Validator(tsaRoots)(token, signature);

    /// <summary>Parse a PEM bundle of TSA root certificates (error if empty).</summary>
    public static TsaRoots LoadTsaRoots(string pem) => Timestamps.LoadRoots(pem);

    /// <summary>Parse a PEM bundle of TSA root certificates (error if empty).</summary>
    public static TsaRoots LoadTsaRoots(byte[] pem) => TsaRoots.FromPem(pem);
}
