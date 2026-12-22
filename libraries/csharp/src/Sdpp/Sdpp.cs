using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// The SDPP (Simple Domain Provenance Protocol) library API, version 0.3.0 (see <c>libraries/API.md</c>): pure ML-DSA
/// (FIPS 204) signatures and SHA-512. Outside the <c>Sdpp</c> namespace, call it as <c>Sdpp.Sdpp.SignFile(...)</c> or add
/// <c>using static Sdpp.Sdpp;</c>. ML-DSA needs .NET 10 on Windows (CNG) or Linux with OpenSSL 3.5 or later; macOS is not
/// supported (<see cref="SdppPlatformException"/>).
/// </summary>
public static class Sdpp
{
    /// <summary>Library API version.</summary>
    public const string Version = "0.3.0";

    /// <summary>Signature algorithm registry names, default first (<c>mldsa87</c>, <c>mldsa65</c>).</summary>
    public static readonly IReadOnlyList<string> Algorithms = Array.AsReadOnly(Alg.Names.ToArray());

    /// <summary>The default signature algorithm (ML-DSA-87).</summary>
    public const string DefaultAlgorithm = "mldsa87";

    /// <summary>Embedded binding identifiers, in routing order.</summary>
    public static readonly IReadOnlyList<string> SupportedFormats = Array.AsReadOnly(Embed.Bindings.Select(b => b.Name).ToArray());

    /// <summary>DNS-over-HTTPS resolvers by name (<c>cloudflare</c>, <c>google</c>, <c>quad9</c>).</summary>
    public static readonly IReadOnlyDictionary<string, string> Resolvers =
        new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(Doh.Resolvers));

    /// <summary>The default DNS-over-HTTPS resolver.</summary>
    public const string DefaultResolver = "cloudflare";

    /// <summary>The tool-default RFC 3161 TSAs, in order of preference (the protocol names no TSA).</summary>
    public static readonly IReadOnlyList<string> DefaultTsaUrls =
        Array.AsReadOnly(new[] { "http://timestamp.digicert.com", "https://timestamp.sectigo.com" });

    /// <summary>The built-in public RFC 3161 TSA roots (PEM bundle copied from <c>web/public-tsa-roots.ts</c>).</summary>
    public const string PublicTsaRootsPem = PublicTsaRoots.Pem;
    /// <summary>Version of the built-in timestamp trust anchors.</summary>
    public const string PublicTsaRootsVersion = "2026-12-19";

    /// <summary>Selects <see cref="PublicTsaRootsPem"/> where TSA roots are expected.</summary>
    public const string PublicRoots = "public";

    /// <summary>Selects the last record of a sidecar or embedded payload in <see cref="TimestampRequest(byte[], string, string?, bool)"/>.</summary>
    public const string LastRecord = "last";

    /// <summary>Status: the key was authenticated by DNSSEC.</summary>
    public const string VerifiedDnssec = Core.VerifiedDnssec;
    /// <summary>Status: the DNS key record was confirmed by the identical line over HTTPS on the signing domain.</summary>
    public const string VerifiedDnsHttps = Core.VerifiedDnsHttps;
    public const string VerifiedDns = "Verified (DNS, 3 resolvers)";
    public const string VerifiedPublicRecord = "Verified (DNS + public record)";
    /// <summary>Status: the signature, record or file is invalid.</summary>
    public const string Invalid = Core.Invalid;
    /// <summary>Status: the domain explicitly revokes the selector.</summary>
    public const string Revoked = Core.Revoked;
    /// <summary>Status: the key could not be established, or the record uses an unsupported version, algorithm or profile.</summary>
    public const string UnableToVerify = Core.UnableToVerify;
    /// <summary>Status: no signature was found.</summary>
    public const string Unsigned = Core.Unsigned;
    /// <summary>All status strings, in documented order.</summary>
    public static readonly IReadOnlyList<string> Statuses =
        Array.AsReadOnly(new[] { VerifiedDnssec, VerifiedDnsHttps, VerifiedDns, VerifiedPublicRecord, Invalid, Revoked, UnableToVerify, Unsigned });

    /// <summary>PBKDF2 iterations used by <see cref="ExportPrivateKey(PrivateKey, string?)"/>.</summary>
    public const int Pbkdf2Iterations = Keys.Pbkdf2Iterations;

    // --- 1. Keys ---------------------------------------------------------------------------------------------

    /// <summary>A new random private key (<c>mldsa87</c> or <c>mldsa65</c>).</summary>
    public static PrivateKey GenerateKey(string algorithm = DefaultAlgorithm) => Keys.Generate(algorithm);

    /// <summary>
    /// Load a PEM <c>PRIVATE KEY</c> (PKCS#8, RFC 9881 <c>seed</c> or <c>both</c> form) or <c>ENCRYPTED PRIVATE KEY</c>
    /// (PBES2 / PBKDF2 HMAC-SHA256 or HMAC-SHA1 / AES-128/192/256-CBC). The <c>expandedKey</c>-only form is refused.
    /// The passphrase is UTF-8 encoded.
    /// </summary>
    public static PrivateKey LoadPrivateKey(byte[] data, string? passphrase = null) =>
        Keys.Load(data, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Load a key file with a binary passphrase.</summary>
    public static PrivateKey LoadPrivateKey(byte[] data, byte[]? passphrase) => Keys.Load(data, passphrase);

    /// <summary>Load PEM key text.</summary>
    public static PrivateKey LoadPrivateKey(string data, string? passphrase = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Any(c => c > 0x7f))
            throw new SdppFormatException("Cannot load private key (wrong passphrase or unsupported key file): key text is not ASCII");
        return LoadPrivateKey(Encoding.ASCII.GetBytes(data), passphrase);
    }

    /// <summary>
    /// Seed-only PKCS#8 PEM. With a passphrase: <c>ENCRYPTED PRIVATE KEY</c> with PBES2 / PBKDF2-HMAC-SHA256 (16-byte random
    /// salt, 600,000 iterations) / AES-256-CBC (16-byte random IV); the passphrase is UTF-8 encoded.
    /// </summary>
    public static string ExportPrivateKey(PrivateKey key, string? passphrase = null) =>
        ExportPrivateKey(key, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Export with a binary passphrase.</summary>
    public static string ExportPrivateKey(PrivateKey key, byte[]? passphrase)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Keys.Export(key, passphrase);
    }

    /// <summary>The key's algorithm: <c>mldsa65</c> or <c>mldsa87</c>.</summary>
    public static string KeyAlgorithm(PrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.Algorithm;
    }

    /// <summary>The algorithm of a raw public key, from its length: <c>mldsa65</c> (1952 octets) or <c>mldsa87</c> (2592 octets).</summary>
    public static string KeyAlgorithm(byte[] publicKey) => Alg.ForPublicKey(publicKey).Name;

    /// <summary>The raw ML-DSA public key (1952 or 2592 octets).</summary>
    public static byte[] PublicKey(PrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.PublicKey;
    }

    /// <summary><c>Base64(SHA-512(publicKey))</c>, the <c>ph</c> value of the key record (88 characters).</summary>
    public static string KeyFingerprint(byte[] publicKey)
    {
        Alg.ForPublicKey(publicKey);
        return Core.B64(SHA512.HashData(publicKey));
    }

    /// <summary><c>&lt;selector&gt;._sdpp.&lt;domain&gt;</c>, validated like record parsing.</summary>
    public static string DnsName(string domain, string selector) => Core.Owner(domain, selector);

    /// <summary>
    /// The key record <c>v=SDPP1; a=&lt;algorithm&gt;; ph=&lt;KeyFingerprint&gt;</c>, followed by <c>; na=&lt;notAfter&gt;</c>
    /// when <paramref name="notAfter"/> (a Unix time from 0 to 253402300799) is given: the retirement cutoff, after which
    /// only records with a trusted RFC 3161 timestamp before it verify.
    /// </summary>
    public static string DnsTxtRecord(byte[] publicKey, long? notAfter = null) =>
        Core.KeyRecordLine(KeyAlgorithm(publicKey), publicKey, notAfter);

    /// <summary>The revocation key record <c>v=SDPP1; a=&lt;algorithm&gt;; ph=</c>.</summary>
    public static string RevocationTxtRecord(string algorithm = DefaultAlgorithm) => $"v=SDPP1; a={Alg.Require(algorithm).Name}; ph=";

    private static string WellKnown(string domain, string selector, string extension)
    {
        Core.Owner(domain, selector);
        return $"https://{domain}/.well-known/sdpp/{selector}{extension}";
    }

    /// <summary><c>https://&lt;domain&gt;/.well-known/sdpp/&lt;selector&gt;.txt</c>.</summary>
    public static string HttpsKeyUrl(string domain, string selector) => WellKnown(domain, selector, ".txt");

    /// <summary>
    /// The body to serve at <see cref="HttpsKeyUrl"/>: <see cref="DnsTxtRecord"/> (with the same <paramref name="notAfter"/>)
    /// + LF, byte-identical to the DNS line.
    /// </summary>
    public static string HttpsKeyFile(byte[] publicKey, long? notAfter = null) => DnsTxtRecord(publicKey, notAfter) + "\n";

    /// <summary><c>https://&lt;domain&gt;/.well-known/sdpp/&lt;selector&gt;.pub</c>.</summary>
    public static string PublicKeyUrl(string domain, string selector) => WellKnown(domain, selector, ".pub");

    /// <summary>The optional discovery file at <see cref="PublicKeyUrl"/>: <c>Base64(publicKey)</c> + LF. Verifiers never use it.</summary>
    public static string PublicKeyFile(byte[] publicKey)
    {
        Alg.ForPublicKey(publicKey);
        return Core.B64(publicKey) + "\n";
    }

    // --- 2. Signing ------------------------------------------------------------------------------------------

    private static long When(long? time) => time ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    private static void CheckSigning(PrivateKey key, bool deterministic, string? historyPointer)
    {
        if (historyPointer is not null) Core.CheckHistoryPointerValue(historyPointer);
        ArgumentNullException.ThrowIfNull(key);
        if (deterministic) throw new SdppUnsupportedException(Core.DeterministicUnavailable);
    }

    /// <summary>
    /// A detached sidecar (record + LF) over SHA-512 of the exact content bytes, binding <c>detached</c>.
    /// <paramref name="existingSidecar"/> lines are kept and the new record appended (co-signature); an error if the result
    /// would exceed 16 records or 1,048,576 octets. <paramref name="deterministic"/> is an error: .NET signs hedged only.
    /// <paramref name="historyPointer"/> (see <see cref="HistoryPointer"/>) appends the unsigned evidence field
    /// <c>; kh=&lt;value&gt;</c> to the new record; it must be canonical Base64 of 64 octets.
    /// </summary>
    public static byte[] SignDetached(byte[] content, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, bool deterministic = false, byte[]? existingSidecar = null, string? historyPointer = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(content);
        CheckSigning(key, deterministic, historyPointer);
        var lines = existingSidecar is not null ? Core.SplitSidecar(existingSidecar) : new List<byte[]>();
        var record = Core.Sign(SHA512.HashData(content), key, domain, selector, When(time), source, Core.Detached, deterministic,
            historyPointer, witnessPointers);
        var sidecar = B.Cat(Core.JoinLines(lines), record);
        Core.SplitSidecar(sidecar);
        return sidecar;
    }

    /// <summary>
    /// The file with a new record embedded with the format's binding (appended to any existing embedded payload). An error if
    /// the format is unsupported, outside its profile, or the payload does not fit; the input is never modified.
    /// <paramref name="historyPointer"/> appends <c>; kh=&lt;value&gt;</c> to the new record.
    /// </summary>
    public static byte[] SignEmbedded(byte[] data, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, bool deterministic = false, string? filename = null, string? historyPointer = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        CheckSigning(key, deterministic, historyPointer);
        return Embed.SignEmbedded(data, key, domain, selector, When(time), source, filename, deterministic, historyPointer, witnessPointers);
    }

    /// <summary>
    /// Embed when possible (JS/CSS/JSON require explicit <c>embed: true</c>); when the file is not supported, is outside a profile, or the payload does
    /// not fit, produce a detached sidecar instead. <paramref name="historyPointer"/> appends <c>; kh=&lt;value&gt;</c> to
    /// the new record.
    /// </summary>
    public static SignResult SignFile(byte[] data, string domain, string selector, PrivateKey key, bool? embed = null,
        string? source = null, long? time = null, bool deterministic = false, string? filename = null, string? historyPointer = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        CheckSigning(key, deterministic, historyPointer);
        var when = When(time);
        if (embed ?? DetectFormat(data, filename) is not ("js" or "css" or "json"))
        {
            try
            {
                var signed = Embed.SignEmbedded(data, key, domain, selector, when, source, filename, deterministic, historyPointer, witnessPointers);
                return new SignResult("embedded", DetectFormat(data, filename), signed, null);
            }
            catch (SdppUnsupportedContainerException) { }
            catch (SdppUnsupportedProfileException) { }
        }
        var sidecar = SignDetached(data, domain, selector, key, source, when, deterministic, historyPointer: historyPointer, witnessPointers: witnessPointers);
        return new SignResult("detached", null, (byte[])data.Clone(), sidecar);
    }

    /// <summary>
    /// Sign every file in a folder (recursively, in path order) that lacks a current record from <paramref name="domain"/> /
    /// <paramref name="selector"/>, like <c>sdpp sign-folder</c>, and return the written paths (the signed file when embedded
    /// in place, otherwise its <c>.sdpp</c> sidecar). Dot-paths and <c>.sdpp</c> files are skipped, and so is a file whose
    /// embedded block already holds a current record from this signer. A sidecar or embedded record set that is stale or
    /// unparsable is replaced as a whole; otherwise other signers' records are kept. With <paramref name="embed"/>, supported
    /// formats are signed in place and a now-redundant sidecar is deleted; a file whose sidecar holds another signer's current
    /// record (embedding would change the file and invalidate it), whose block is malformed or outside the profile, or whose
    /// payload does not fit is signed in its sidecar instead. <paramref name="warn"/> receives a warning (default: standard
    /// error) only when such a sidecar is written, so a second run is silent. <paramref name="historyPointer"/> appends
    /// <c>; kh=&lt;value&gt;</c> to every new record.
    /// </summary>
    public static IReadOnlyList<string> SignFolder(string folder, string domain, string selector, PrivateKey key, bool? embed = null,
        long? time = null, bool deterministic = false, Action<string>? warn = null, string? historyPointer = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        CheckSigning(key, deterministic, historyPointer);
        return Folder.Sign(folder, key, domain, selector, embed, When(time), deterministic, warn, historyPointer, witnessPointers);
    }

    // --- 3. Inspecting ---------------------------------------------------------------------------------------

    /// <summary>The embedded binding identifier for a file, or null.</summary>
    public static string? DetectFormat(byte[] data, string? filename = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Embed.Detect(data, filename)?.Name;
    }

    /// <summary>C and the embedded payload (null when unsigned), or null if the file is not a supported container.</summary>
    public static Extracted? ExtractEmbedded(byte[] data, string? filename = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var found = Embed.Extract(data, filename);
        return found is null ? null : new Extracted(found.Binding, found.Content, found.Payload);
    }

    /// <summary>The exact signed bytes C (the file without its SDPP block); an error if no embedded signature is present.</summary>
    public static byte[] StripEmbedded(byte[] data, string? filename = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var found = Embed.Extract(data, filename);
        if (found?.Payload is null) throw new SdppFormatException("No embedded SDPP signature found");
        return found.Content;
    }

    /// <summary>
    /// Parse one record line with the strict version 1 grammar and limits. A well-framed future version raises
    /// <see cref="SdppUnsupportedVersionException"/>; a well-formed record with an algorithm this library does not implement
    /// raises <see cref="SdppUnsupportedAlgorithmException"/>; anything else malformed raises <see cref="SdppFormatException"/>.
    /// </summary>
    public static Record ParseRecord(string line) => Core.Parse(line);

    /// <summary>Parse one ASCII record line.</summary>
    public static Record ParseRecord(byte[] line)
    {
        ArgumentNullException.ThrowIfNull(line);
        if (line.Any(b => b > 0x7f)) throw new SdppFormatException("Record is not ASCII");
        return ParseRecord(Encoding.ASCII.GetString(line));
    }

    /// <summary>The record lines of a detached sidecar (strict framing: 1–16 printable-ASCII lines ending in LF, ≤ 1 MiB).</summary>
    public static IReadOnlyList<string> ParseSidecar(byte[] data) =>
        Core.SplitSidecar(data).Select(l => Encoding.ASCII.GetString(l)).ToList();

    // --- 4. Verifying ----------------------------------------------------------------------------------------

    // The binding is `detached` for a sidecar or an unsupported file; a supported format keeps its name even when unsigned.
    private static (string Binding, byte[] Content, byte[]? Payload) SignedTarget(byte[] data, byte[]? sidecar, string? filename)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (sidecar is not null) return (Core.Detached, data, sidecar);
        var found = Embed.Extract(data, filename);
        if (found is null) return (Core.Detached, data, null);
        if (found.Payload is null) return (found.Binding, data, null);
        return (found.Binding, found.Content, found.Payload);
    }

    /// <summary>
    /// Check digests and ML-DSA signatures with the enclosed keys, without network access. Says nothing about domain
    /// authorization. An unsigned file yields an empty list; a malformed sidecar or block is an error.
    /// </summary>
    public static IReadOnlyList<OfflineResult> VerifyOffline(byte[] data, byte[]? sidecar = null, string? filename = null)
    {
        var (binding, content, payload) = SignedTarget(data, sidecar, filename);
        var results = new List<OfflineResult>();
        if (payload is null) return results;
        var lines = Core.SplitSidecar(payload);
        var digest = SHA512.HashData(content);
        foreach (var line in lines)
        {
            Record record;
            try { record = Core.ParseAny(Encoding.ASCII.GetString(line)); }
            catch (Exception ex) when (ex is SdppFormatException or SdppUnsupportedException)
            {
                results.Add(new OfflineResult(null, null, null, null, false, ex.Message));
                continue;
            }
            var valid = false;
            string reason;
            if (Alg.ByName(record.Algorithm) is null) reason = Core.UnsupportedAlgorithm(record.Algorithm).Message;
            else if (!B.Eq(record.Digest, digest)) reason = "Content digest mismatch";
            else if (!Core.SignatureValid(record, binding)) reason = "Signature does not match the enclosed key";
            else
            {
                valid = true;
                reason = $"Signature verifies with the enclosed {record.Algorithm} key";
            }
            results.Add(new OfflineResult(record.Domain, record.Selector, record.Time, record.Algorithm, valid, reason));
        }
        return results;
    }

    private static string CheckResolver(string? name)
    {
        if (string.IsNullOrEmpty(name)) return DefaultResolver;
        if (!Doh.Resolvers.ContainsKey(name))
            throw new SdppException($"Unknown resolver '{name}'; expected one of {string.Join(", ", Doh.ResolverNames)}");
        return name;
    }

    private static IReadOnlySet<string>? CheckPolicy(IEnumerable<string>? names)
    {
        if (names is null) return null;
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            if (Alg.ByName(name) is null)
                throw new SdppException($"Unknown algorithm '{name}'; expected one of {string.Join(", ", Alg.Names)}");
            allowed.Add(name);
        }
        return allowed.Count == 0 ? null : allowed;
    }

    /// <summary>
    /// The full SDPP verification procedure, like <c>sdpp verify</c>: uses <paramref name="sidecar"/> if given, otherwise
    /// the embedded signature, otherwise <c>Unsigned</c>. <paramref name="tsaRoots"/> is null (skip timestamps),
    /// <c>"public"</c> (<see cref="PublicTsaRootsPem"/>), PEM text or bytes, or a <see cref="TsaRoots"/>.
    /// <paramref name="algorithms"/> is the local policy (accepted algorithm names; null or empty accepts both): a refused
    /// record is <c>Unable to verify</c>. <paramref name="lookupTxt"/> and <paramref name="fetchHttpsKey"/> replace the
    /// network; they report a failure by throwing (for example <see cref="SdppDiscoveryException"/>) or returning null.
    /// A key record with an <c>na</c> retirement cutoff authorizes a record only when a direct RFC 3161 token over its
    /// signature validates against <paramref name="tsaRoots"/> and its upper bound (genTime + accuracy) is at or before
    /// <c>na</c>; otherwise, and always without <paramref name="tsaRoots"/>, the result is <c>Unable to verify</c>
    /// ("Key record retired at …"). <see cref="Result.KeyNotAfter"/> carries the live key record's <c>na</c>.
    /// Exceptions are raised only for invalid options; verification failures are statuses.
    /// </summary>
    public static Report Verify(byte[] data, byte[]? sidecar = null, string? filename = null, string resolver = DefaultResolver,
        TsaRoots? tsaRoots = null, IEnumerable<string>? algorithms = null, Func<string, Answer>? lookupTxt = null,
        Func<string, string, byte[]>? fetchHttpsKey = null, WitnessOptions? witness = null, Func<string, string, Answer?>? lookupProvider = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        resolver = CheckResolver(resolver);
        if (lookupProvider != null && lookupTxt != null) throw new SdppException("Choose a single DNS hook");
        witness ??= new WitnessOptions();
        witness.Selection();
        var verifier = new Core.Verifier
        {
            Resolve = lookupTxt ?? (name => Doh.Agreement(name, resolver, lookupProvider)),
            Witness = witness,
            Confirm = fetchHttpsKey,
            Validate = tsaRoots is null ? null : Timestamps.Validator(tsaRoots),
            CheckCutoff = tsaRoots is null ? null : (record, binding, notAfter) => Timestamps.CutoffProblem(record, binding, tsaRoots.Certificates, notAfter),
            Allowed = CheckPolicy(algorithms),
        };
        string binding;
        byte[] content;
        byte[]? payload;
        try { (binding, content, payload) = SignedTarget(data, sidecar, filename); }
        catch (SdppFormatException ex)
        {
            var status = ex is SdppUnsupportedProfileException ? UnableToVerify : Invalid;
            return new Report(DetectedBinding(data, filename), new[] { new Result(status, ex.Message) }, 0, 0);
        }
        var report = verifier.Run(SHA512.HashData(content), payload, binding);
        return report.KeyLookups == 0 ? report : report with
        {
            DnssecValidation = lookupTxt is null && lookupProvider is null ? "resolver" : "caller",
            Resolver = lookupTxt is null && lookupProvider is null ? resolver : null
        };
    }

    // A malformed or out-of-profile embedded block still reports the detected format (`detached` when there is none).
    private static string DetectedBinding(byte[] data, string? filename)
    {
        try { return Embed.Detect(data, filename)?.Name ?? Core.Detached; }
        catch (SdppException) { return Core.Detached; }
    }

    /// <summary>
    /// DNS-over-HTTPS (RFC 8484, DO bit set) TXT lookup at <see cref="DnsName"/>. <c>State</c> is <c>secure</c>,
    /// <c>insecure</c> (only for a proven unsigned delegation) or <c>indeterminate</c>.
    /// </summary>
    public static Answer LookupKey(string domain, string selector, string resolver = DefaultResolver) =>
        Doh.Lookup(Core.Owner(domain, selector), CheckResolver(resolver));

    /// <summary>
    /// GET <see cref="HttpsKeyUrl"/> and return the body: HTTPS only, no credentials, query or referrer, at most 256 octets,
    /// HTTP 200 and <c>text/plain</c>, following at most one redirect allowed by <see cref="RedirectAllowed"/>.
    /// </summary>
    public static byte[] FetchHttpsKey(string domain, string selector) => Doh.FetchHttpsKey(domain, selector);

    /// <summary>
    /// Whether a publisher HTTPS redirect may be followed: status 301, 302, 307 or 308 to
    /// <c>https://&lt;alternate&gt;/.well-known/sdpp/&lt;selector&gt;.txt</c>, where the alternate is <c>www.&lt;domain&gt;</c>, or
    /// <c>&lt;domain&gt;</c> without its leading <c>www.</c> label when at least two labels remain; default port only, no
    /// userinfo, query or fragment. A relative <paramref name="location"/> is resolved against the request URL first.
    /// </summary>
    public static bool RedirectAllowed(string domain, string selector, int status, string? location) =>
        Doh.RedirectAllowed(domain, selector, status, location);

    /// <summary>True when every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS).</summary>
    public static bool IsVerified(Report report) =>
        report is not null && report.Records.Count > 0 && report.Records.All(r => r.Status is VerifiedDnssec or VerifiedDnsHttps or VerifiedDns or VerifiedPublicRecord);

    // --- 5. RFC 3161 timestamps ------------------------------------------------------------------------------

    internal static int SelectRecord(string? spec, int count)
    {
        if (string.IsNullOrEmpty(spec)) spec = "1";
        if (spec == LastRecord) return count - 1;
        var m = Regex.Match(spec, @"\A\s*([+-]?)([0-9]+(?:_[0-9]+)*)\s*\z");
        if (!m.Success || !System.Numerics.BigInteger.TryParse(m.Groups[1].Value + m.Groups[2].Value.Replace("_", ""),
                NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n))
            throw new SdppException("--record must be a positive integer or 'last'");
        if (n < 1 || n > count) throw new SdppException("--record must identify a line in the supplied signature (starting at 1)");
        return (int)n - 1;
    }

    private sealed record TimestampTargetInfo(List<byte[]> Lines, int Index, Record Record, ExtractedRaw? Embedded, Binding? Binding);

    private static TimestampTargetInfo TimestampTarget(byte[] target, string? record, string? filename)
    {
        ArgumentNullException.ThrowIfNull(target);
        ExtractedRaw? embedded = null;
        Binding? binding = null;
        var bindingName = Core.Detached;
        List<byte[]> lines;
        var detected = Embed.Detect(target, filename);
        if (!(filename ?? "").ToLowerInvariant().EndsWith(".sdpp", StringComparison.Ordinal) && detected is not null)
        {
            var found = Embed.Extract(target, filename);
            if (found?.Payload is null) throw new SdppFormatException("No embedded SDPP signature found");
            lines = Core.SplitSidecar(found.Payload);
            bindingName = found.Binding;
            embedded = found;
            binding = detected;
        }
        else lines = Core.SplitSidecar(target);
        var index = SelectRecord(record, lines.Count);
        var parsed = Core.Parse(Encoding.ASCII.GetString(lines[index]));
        if (embedded is not null && !B.Eq(parsed.Digest, SHA512.HashData(embedded.Content)))
            throw new SdppException("Selected record digest does not match embedded file content");
        if (!Core.SignatureValid(parsed, bindingName)) throw new SdppException("Selected record has an invalid signature");
        if (parsed.TimestampTokens.Count >= Core.MaxTokens) throw new SdppException("Selected record already has four timestamps");
        return new TimestampTargetInfo(lines, index, parsed, embedded, binding);
    }

    // The octets a new token covers: the decoded signature, or for a renewal the record's last decoded tst.
    private static byte[] Covered(Record record, bool renew)
    {
        if (!renew) return record.Signature;
        if (record.TimestampTokens.Count == 0) throw new SdppException("Selected record has no timestamp to renew");
        try { return Core.Decode64(record.TimestampTokens[^1]); }
        catch (SdppFormatException ex) { throw new SdppException("Selected record's last timestamp is not canonical Base64", ex); }
    }

    /// <summary>
    /// A DER RFC 3161 TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce, certReq true) for the selected record of a
    /// sidecar or embedded-signature file (<paramref name="record"/>: 1-based number or <c>last</c>), after checking its
    /// digest (embedded) and signature. The imprint covers the decoded signature, or with <paramref name="renew"/> the
    /// record's last decoded <c>tst</c>. An error if the record already has four <c>tst</c> fields.
    /// </summary>
    public static byte[] TimestampRequest(byte[] target, string record = "1", string? filename = null, bool renew = false) =>
        Timestamps.Request(Covered(TimestampTarget(target, record, filename).Record, renew));

    /// <summary>A TimeStampReq for the selected (1-based) record.</summary>
    public static byte[] TimestampRequest(byte[] target, int record, string? filename = null, bool renew = false) =>
        TimestampRequest(target, record.ToString(CultureInfo.InvariantCulture), filename, renew);

    /// <summary>
    /// POST a TimeStampReq to an HTTP(S) TSA URL (<c>application/timestamp-query</c>, no redirects) and return the
    /// TimeStampResp bytes (at most 131,072 octets). It sends only the request.
    /// </summary>
    public static byte[] FetchTimestamp(string url, byte[] request, double timeoutSeconds = 30.0)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(request);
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
            using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            using var res = client.Send(req, HttpCompletionOption.ResponseHeadersRead, timer.Token);
            if ((int)res.StatusCode != 200) throw new SdppEvidenceException($"TSA returned HTTP {(int)res.StatusCode}");
            using var stream = res.Content.ReadAsStream(timer.Token);
            var body = new MemoryStream();
            var buffer = new byte[8192];
            int n;
            while ((n = stream.ReadAsync(buffer, timer.Token).AsTask().GetAwaiter().GetResult()) > 0)
            {
                body.Write(buffer, 0, n);
                if (body.Length > Core.MaxLine) throw new SdppEvidenceException("TSA response exceeds 131072 bytes");
            }
            return body.ToArray();
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException)
        {
            throw new SdppEvidenceException($"TSA request failed: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Check a TSA response against the request (status, nonce, imprint, policy), validate the token against
    /// <paramref name="tsaRoots"/>, append <c>; tst=&lt;token&gt;</c> to the selected record and return the new sidecar or
    /// embedded-signature file. Use the same <paramref name="record"/> and <paramref name="filename"/> as for
    /// <see cref="TimestampRequest(byte[], string, string?, bool)"/>; <paramref name="renew"/> null (default) detects a
    /// renewal request from its imprint. On any error, including a broken limit or a payload that no longer fits the
    /// container, the input is unchanged.
    /// </summary>
    public static byte[] TimestampAttach(byte[] target, byte[] request, byte[] response, TsaRoots tsaRoots, string record = "1",
        string? filename = null, bool? renew = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(tsaRoots);
        var t = TimestampTarget(target, record, filename);
        if (renew is null)
        {
            var imprint = Timestamps.RequestImprint(request);
            renew = !B.Eq(imprint, SHA512.HashData(t.Record.Signature)) && t.Record.TimestampTokens.Count > 0
                    && B.Eq(imprint, SHA512.HashData(Covered(t.Record, true)));
        }
        var covered = Covered(t.Record, renew.Value);
        var token = Timestamps.ResponseToken(response, request, covered);
        Timestamps.Validator(tsaRoots)(token, covered);
        var lines = t.Lines.ToList();
        lines[t.Index] = B.Cat(lines[t.Index], B.A("; tst=" + Core.B64(token)));
        if (lines[t.Index].Length > Core.MaxLine)
            throw new SdppFormatException("Timestamp would exceed the 131072-octet record line limit");
        Core.Parse(Encoding.ASCII.GetString(lines[t.Index]));
        var payload = Core.JoinLines(lines);
        Core.SplitSidecar(payload);
        if (t.Embedded is null) return payload;
        var data = t.Binding!.Insert(t.Embedded.Content, payload);
        var check = Embed.Extract(data, filename);
        if (check is null || !B.Eq(check.Content, t.Embedded.Content) || !B.Eq(check.Payload, payload))
            throw new SdppEmbedException("Timestamped embedded signature did not round-trip");
        return data;
    }

    /// <summary>Validate a TSA response for the selected (1-based) record and attach it.</summary>
    public static byte[] TimestampAttach(byte[] target, byte[] request, byte[] response, TsaRoots tsaRoots, int record,
        string? filename = null, bool? renew = null) =>
        TimestampAttach(target, request, response, tsaRoots, record.ToString(CultureInfo.InvariantCulture), filename, renew);

    /// <summary>
    /// Validate one RFC 3161 token whose imprint must be SHA-512 of <paramref name="target"/> (the decoded signature for a
    /// direct token, the decoded preceding token for a renewal) against TSA roots: imprint, ESS signing-certificate v1/v2,
    /// critical exclusive timeStamping EKU, path valid at genTime, acceptable algorithms. Tokens signed with ML-DSA are not
    /// supported by this library (<see cref="SdppEvidenceException"/>, "unsupported token algorithm").
    /// </summary>
    public static TimestampProof VerifyTimestamp(byte[] token, byte[] target, TsaRoots tsaRoots)
    {
        ArgumentNullException.ThrowIfNull(tsaRoots);
        return Timestamps.Validator(tsaRoots)(token, target);
    }

    /// <summary>Parse a PEM bundle of TSA root certificates (error if empty).</summary>
    public static TsaRoots LoadTsaRoots(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        return Timestamps.LoadRoots(pem);
    }

    /// <summary>Parse a PEM bundle of TSA root certificates (error if empty).</summary>
    public static TsaRoots LoadTsaRoots(byte[] pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        return TsaRoots.FromPem(pem);
    }

    // --- 6. Key history (optional; informational) ------------------------------------------------------------
    // Nothing here changes a verification result: Verify never retrieves a history and ignores kh, and only
    // FetchHistory uses the network. Show history information beside, never instead of, the SDPP status.

    /// <summary><c>https://&lt;domain&gt;/.well-known/sdpp/history/entries.txt</c> (the domain validates like <see cref="DnsName"/>).</summary>
    public static string HistoryUrl(string domain) => KeyHistory.Url(domain);

    /// <summary>
    /// <c>https://&lt;domain&gt;/.well-known/sdpp/history/submitter.pub</c>: the transparency log submitter's public key, one
    /// OpenSSH <c>ssh-ed25519</c> line, optionally preceded by <c>sigsum-policy="&lt;name&gt;"</c>.
    /// </summary>
    public static string HistorySubmitterUrl(string domain) => KeyHistory.SubmitterUrl(domain);

    /// <summary>
    /// <c>https://&lt;domain&gt;/.well-known/sdpp/history/&lt;index&gt;.proof</c>, the log proof of entry <paramref name="index"/>;
    /// <see cref="SdppException"/> unless the index is from 0 to 2047.
    /// </summary>
    public static string HistoryProofUrl(string domain, int index) => KeyHistory.ProofUrl(domain, index);

    /// <summary>
    /// GET <see cref="HistoryUrl"/> under the rules of <see cref="FetchHttpsKey"/> (HTTPS only; no credentials, query or
    /// referrer; HTTP 200 and <c>text/plain</c>; at most one redirect, to the same path on the alternate host that
    /// <see cref="RedirectAllowed"/> accepts), at most 16,777,216 octets within 60 seconds. A failure is
    /// <see cref="SdppDiscoveryException"/>. It contacts the publisher even on the DNSSEC path: call it only after the user
    /// opts in.
    /// </summary>
    public static byte[] FetchHistory(string domain) => Doh.FetchHistory(domain);

    /// <summary>
    /// The <c>entries.txt</c> framing: empty input has no entries; otherwise at most 16,777,216 octets ending in LF, at most
    /// 2,048 lines, each non-empty printable ASCII of at most 131,072 octets (so CRLF is refused). An error is
    /// <see cref="SdppHistoryException"/> <c>malformed</c> with null index.
    /// </summary>
    public static IReadOnlyList<string> SplitHistory(byte[] data) => KeyHistory.Split(data).AsReadOnly();

    /// <inheritdoc cref="SplitHistory(byte[])"/>
    public static IReadOnlyList<string> SplitHistory(string data) => KeyHistory.Split(data).AsReadOnly();

    /// <summary>
    /// One entry on its own: grammar, the entry rules and the proof of possession <c>pb</c>. Every failure is
    /// <see cref="SdppHistoryException"/> <c>malformed</c>.
    /// </summary>
    public static HistoryEntry ParseHistoryEntry(string line) => KeyHistory.ParseEntry(line);

    /// <summary>
    /// The chain rules over a domain's entries, in order: the first failure is the history's only error (entry index and
    /// code) and nothing after it is accepted; unendorsed changes after the first entry are <c>unendorsed</c> warnings. An
    /// invalid <paramref name="domain"/> is an exception, not a finding.
    /// </summary>
    public static HistoryReport VerifyHistory(IEnumerable<string> lines, string domain) => KeyHistory.Verify(lines, domain);

    /// <summary>
    /// <see cref="SplitHistory(byte[])"/> then <see cref="VerifyHistory"/>; a framing error becomes a report with no entries
    /// and one <c>malformed</c> error with null index.
    /// </summary>
    public static HistoryReport ReadHistory(byte[] data, string domain) => KeyHistory.Read(data, domain);

    /// <inheritdoc cref="ReadHistory(byte[], string)"/>
    public static HistoryReport ReadHistory(string data, string domain) => KeyHistory.Read(data, domain);

    /// <summary>
    /// The one line a verifier shows beside, never instead of, the result of a record signed by
    /// <paramref name="selector"/> with <paramref name="publicKey"/> (API.md section 6, "Summary").
    /// </summary>
    public static string HistoryKeySummary(HistoryReport report, string selector, byte[] publicKey) =>
        KeyHistory.Summary(report, selector, publicKey);

    /// <summary>
    /// For monitors: warnings (selector set, null index, sorted by selector) from comparing a valid history with live key
    /// records. <paramref name="dns"/> maps each selector to its single SDPP key record TXT string, or null when there is
    /// none; pass every selector in the history and any seen in signed content (active non-root history keys missing from
    /// the map count as absent). Empty for an invalid history.
    /// </summary>
    public static IReadOnlyList<HistoryFinding> CompareHistoryDns(HistoryReport report, IReadOnlyDictionary<string, string?> dns) =>
        KeyHistory.CompareDns(report, dns).AsReadOnly();

    /// <summary>
    /// Parses each line (<see cref="SdppHistoryException"/> <c>malformed</c> otherwise) and returns the groups of different
    /// entries for the same domain with the same <c>prev</c> (rival first entries have none): groups with more than one
    /// distinct line, in order of first occurrence, each sorted in ASCII order without duplicates. An honest publisher never
    /// produces one.
    /// </summary>
    public static IReadOnlyList<IReadOnlyList<string>> FindHistoryForks(IEnumerable<string> lines) =>
        KeyHistory.Forks(lines).Select(g => (IReadOnlyList<string>)g.AsReadOnly()).ToList().AsReadOnly();

    /// <summary>
    /// Null when <paramref name="current"/> keeps every entry of a previously seen copy <paramref name="pinned"/> (it may
    /// append); otherwise the first index that was rewritten or removed.
    /// </summary>
    public static int? HistoryDivergence(IReadOnlyList<string> pinned, IReadOnlyList<string> current) =>
        KeyHistory.Divergence(pinned, current);

    /// <summary>
    /// SHA-256 of the entry line without its LF: the 32-octet message logged in Sigsum. <see cref="SdppException"/> for an
    /// empty line, a line over 131,072 octets or a character outside printable ASCII; the entry is not otherwise parsed.
    /// </summary>
    public static byte[] HistoryLogMessage(string line) => KeyHistory.LogMessage(line);

    /// <summary>
    /// <c>KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U</c> for <paramref name="role"/> <c>pop</c> (<c>pb</c>) or
    /// <c>endorse</c> (<c>ob</c>), for external signers such as an offline root key; another role is an
    /// <see cref="SdppException"/>.
    /// </summary>
    public static byte[] HistorySigningInput(string role, string unsigned) => KeyHistory.SigningInput(role, unsigned);

    /// <summary>
    /// The <c>kh</c> value for records signed now (the <c>historyPointer</c> signing option): canonical Base64 SHA-512 of
    /// the last line. <see cref="SdppException"/> for an empty history.
    /// </summary>
    public static string HistoryPointer(IReadOnlyList<string> lines) => KeyHistory.Pointer(lines);

    /// <summary>
    /// Where the record's <c>kh</c> places its signing in a valid history of the record's domain: a <c>pointer-found</c>
    /// note at the matching entry <c>j</c>, then <c>pointer-before-added</c> or <c>pointer-after-revoked</c> warnings;
    /// otherwise one <c>pointer-ambiguous</c>, <c>pointer-malformed</c> or <c>pointer-not-found</c> warning. Empty when the
    /// record has no <c>kh</c>, the history is invalid or the domains differ.
    /// </summary>
    public static IReadOnlyList<HistoryFinding> CheckHistoryPointer(HistoryReport report, Record record) =>
        KeyHistory.CheckPointer(report, record).AsReadOnly();

    /// <summary>
    /// The <c>add</c> entry (without LF) that appends <paramref name="key"/> under <paramref name="selector"/> to the valid
    /// history <paramref name="lines"/> (empty to start one). <paramref name="time"/> defaults to now; <paramref name="endorser"/>
    /// is the selector and private key of an active key (without it every entry after the first is an unendorsed change).
    /// Throws <see cref="SdppHistoryException"/> with the rule's code rather than return an entry that breaks a rule.
    /// Signatures are hedged.
    /// </summary>
    public static string HistoryAdd(IEnumerable<string> lines, string domain, string selector, PrivateKey key, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null, bool root = false, long? notAfter = null) =>
        KeyHistory.Add(lines, domain, selector, key, time, endorser, root, notAfter);

    /// <summary>
    /// The <c>retire</c> entry that sets the retirement cutoff <paramref name="notAfter"/> (the key record's <c>na</c>) of an
    /// active key; <c>a</c> and <c>ph</c> come from the history. A key may endorse its own retirement. Unendorsed, the entry is
    /// exactly <c>U</c>.
    /// </summary>
    public static string HistoryRetire(IEnumerable<string> lines, string domain, string selector, long notAfter, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null) =>
        KeyHistory.Retire(lines, domain, selector, notAfter, time, endorser);

    /// <summary>
    /// The <c>revoke</c> entry for an active key. A key may endorse its own revocation; revoke its DNS key record first.
    /// Unendorsed, the entry is exactly <c>U</c>.
    /// </summary>
    public static string HistoryRevoke(IEnumerable<string> lines, string domain, string selector, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null) =>
        KeyHistory.Revoke(lines, domain, selector, time, endorser);
}
