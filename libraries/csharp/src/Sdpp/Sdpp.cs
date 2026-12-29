using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// The SDPP (Simple Domain Provenance Protocol) library API, version 0.4.0-preview.10 (see <c>libraries/API.md</c>): pure ML-DSA
/// (FIPS 204) signatures and SHA-512. Outside the <c>Sdpp</c> namespace, call it as <c>Sdpp.Sdpp.SignFile(...)</c> or add
/// <c>using static Sdpp.Sdpp;</c>. ML-DSA needs .NET 10 on Windows (CNG) or Linux with OpenSSL 3.5 or later; macOS is not
/// supported (<see cref="SdppPlatformException"/>).
/// </summary>
public static class Sdpp
{
    /// <summary>Library API version.</summary>
    public const string Version = "0.4.0-preview.10";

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

    /// <summary>Historical DNSSEC anchors for archival tools, not a substitute for validating the chain.</summary>
    public static readonly IReadOnlyList<DnssecRootAnchor> DnssecRootDs = Array.AsReadOnly<DnssecRootAnchor>(
    [
        new("49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5", 1279152000, 1547164800),
        new("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D", 1485993600, null),
        new("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16", 1721260800, null),
    ]);

    /// <summary>Selects <see cref="PublicTsaRootsPem"/> where TSA roots are expected.</summary>
    public const string PublicRoots = "public";

    /// <summary>Selects the last record of a sidecar or embedded payload in <see cref="TimestampRequest(byte[], string, string?, bool)"/>.</summary>
    public const string LastRecord = "last";

    /// <summary>Status: the key was authenticated by DNSSEC.</summary>
    public const string VerifiedDnssec = Core.VerifiedDnssec;
    /// <summary>Status: the DNS key record was confirmed by the matching labelled HTTPS file on the signing domain.</summary>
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

    /// <summary>PBKDF2 iterations used by <see cref="ExportPrivateKey(PrivateKey, string, string, string?)"/>.</summary>
    public const int Pbkdf2Iterations = Keys.Pbkdf2Iterations;

    /// <summary>The largest private key file, in octets, that <see cref="KeyFileLabel(byte[])"/> and <c>LoadKeyFile</c> read.</summary>
    public const int MaxKeyFile = Keys.MaxKeyFile;

    // --- 1. Keys ---------------------------------------------------------------------------------------------

    /// <summary>A new random private key (<c>mldsa87</c> or <c>mldsa65</c>).</summary>
    public static PrivateKey GenerateKey(string algorithm = DefaultAlgorithm) => Keys.Generate(algorithm);

    /// <summary>
    /// The domain and selector of a private key file, and whether its key is encrypted. Needs no passphrase and does not
    /// check the key itself. The file, at most <see cref="MaxKeyFile"/> octets, must be exactly
    /// <code>
    /// SDPP-Domain: example.org
    /// SDPP-Selector: key1
    ///
    /// -----BEGIN ENCRYPTED PRIVATE KEY-----
    /// ...
    /// -----END ENCRYPTED PRIVATE KEY-----
    /// </code>
    /// or the same with <c>PRIVATE KEY</c>, with LF or CRLF line ends and nothing but line ends after the key. The domain
    /// and selector are checked like <see cref="DnsName"/> and never repaired. Every failure is an
    /// <see cref="SdppFormatException"/>.
    /// </summary>
    public static KeyLabel KeyFileLabel(byte[] data) => Keys.Label(data);

    /// <summary>The label of key file text, encoded as UTF-8 (see <see cref="KeyFileLabel(byte[])"/>).</summary>
    public static KeyLabel KeyFileLabel(string data) => Keys.Label(Utf8(data));

    /// <summary>
    /// Read a labeled private key file: its label like <see cref="KeyFileLabel(byte[])"/>, then its key like
    /// <see cref="LoadPrivateKey(byte[], string?)"/>. Label errors are reported before a missing passphrase. The passphrase
    /// is UTF-8 encoded and ignored for an unencrypted key.
    /// </summary>
    public static KeyFile LoadKeyFile(byte[] data, string? passphrase = null) =>
        Keys.LoadFile(data, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Read a key file with a binary passphrase.</summary>
    public static KeyFile LoadKeyFile(byte[] data, byte[]? passphrase) => Keys.LoadFile(data, passphrase);

    /// <summary>Read key file text, encoded as UTF-8.</summary>
    public static KeyFile LoadKeyFile(string data, string? passphrase = null) => LoadKeyFile(Utf8(data), passphrase);

    private static byte[] Utf8(string data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Encoding.UTF8.GetBytes(data);
    }

    /// <summary>
    /// Load a bare PEM <c>PRIVATE KEY</c> (PKCS#8, RFC 9881 <c>seed</c> or <c>both</c> form) or <c>ENCRYPTED PRIVATE KEY</c>
    /// (PBES2 / PBKDF2 HMAC-SHA256 or HMAC-SHA1 / AES-128/192/256-CBC). The <c>expandedKey</c>-only form is refused.
    /// The passphrase is UTF-8 encoded. It ignores the label of an SDPP key file: <see cref="LoadKeyFile(byte[], string?)"/>
    /// says which domain and selector the key signs for.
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
    /// The private key file for <see cref="LoadKeyFile(byte[], string?)"/>: an <c>SDPP-Domain</c> and an <c>SDPP-Selector</c>
    /// line naming what the key signs for, an empty line, then seed-only PKCS#8 PEM. With a passphrase the key is an
    /// <c>ENCRYPTED PRIVATE KEY</c> with PBES2 / PBKDF2-HMAC-SHA256 (16-byte random salt, 600,000 iterations) / AES-256-CBC
    /// (16-byte random IV); the passphrase is UTF-8 encoded. The domain and selector are checked like <see cref="DnsName"/>.
    /// </summary>
    public static string ExportPrivateKey(PrivateKey key, string domain, string selector, string? passphrase = null) =>
        ExportPrivateKey(key, domain, selector, passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase));

    /// <summary>Export with a binary passphrase.</summary>
    public static string ExportPrivateKey(PrivateKey key, string domain, string selector, byte[]? passphrase)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Keys.ExportFile(key, domain, selector, passphrase);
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
        return Core.B64(Core.KeyDigest(publicKey));
    }

    /// <summary><c>&lt;selector&gt;._sdpp.&lt;domain&gt;</c>, validated like record parsing.</summary>
    public static string DnsName(string domain, string selector) => Core.Owner(domain, selector);

    /// <summary>
    /// The key record <c>v=SDPP1; a=&lt;algorithm&gt;; ph=&lt;KeyFingerprint&gt;</c>, followed by <c>; na=&lt;notAfter&gt;</c>
    /// when <paramref name="notAfter"/> (a Unix time from 0 to 253402300799) is given: the retirement cutoff, after which
    /// only records with a trusted RFC 3161 timestamp before it verify.
    /// </summary>
    public static string DnsTxtRecord(byte[] publicKey, long? notAfter = null) =>
        "v=SDPP1; " + Core.KeyRecordFields(publicKey, notAfter);

    /// <summary>The revocation key record <c>v=SDPP1; a=&lt;algorithm&gt;; ph=</c>.</summary>
    public static string RevocationTxtRecord(string algorithm = DefaultAlgorithm) => $"v=SDPP1; a={Alg.Require(algorithm).Name}; ph=";

    /// <summary>The first 100 bits of a full SHA-512 fingerprint, in grouped lowercase RFC 4648 Base32.</summary>
    public static string KeyFileStem(string ph)
    {
        if (ph is not { Length: 88 }) throw new SdppFormatException("Invalid public key fingerprint");
        var digest = Core.Decode64(ph, 64);
        var stem = new StringBuilder(24);
        for (int bit = 0; bit < 100; bit += 5)
        {
            if (bit > 0 && bit % 20 == 0) stem.Append('-');
            int i = bit / 8;
            int pair = (digest[i] << 8) | digest[i + 1];
            stem.Append("abcdefghijklmnopqrstuvwxyz234567"[(pair >> (11 - bit % 8)) & 31]);
        }
        return stem.ToString();
    }

    /// <summary><c>https://&lt;domain&gt;/.well-known/sdpp/&lt;hash-stem&gt;.json</c>.</summary>
    public static string HttpsKeyUrl(string domain, string selector, string ph)
    {
        Core.Owner(domain, selector);
        return $"https://{domain}/.well-known/sdpp/{KeyFileStem(ph)}.json";
    }

    private static string KeyFileHeader(string domain, string selector, string algorithm)
    {
        Core.Owner(domain, selector);
        return $$"""{"v":"SDPP1","d":"{{domain}}","s":"{{selector}}","a":"{{algorithm}}",""";
    }

    /// <summary>Canonical publisher JSON with an optional retirement cutoff and exactly one LF.</summary>
    public static string HttpsKeyFile(byte[] publicKey, string domain, string selector, long? notAfter = null)
    {
        Core.CheckNotAfter(notAfter);
        var cutoff = notAfter is null ? "" : ",\"na\":" + notAfter.Value.ToString(CultureInfo.InvariantCulture);
        return KeyFileHeader(domain, selector, KeyAlgorithm(publicKey))
            + $"\"p\":\"{Core.B64(publicKey)}\",\"ph\":\"{KeyFingerprint(publicKey)}\"{cutoff}}}\n";
    }

    /// <summary>JSON revocation for the URL derived from the saved original fingerprint.</summary>
    public static string RevocationHttpsKeyFile(string domain, string selector, string originalPh, string algorithm)
    {
        KeyFileStem(originalPh);
        return KeyFileHeader(domain, selector, Alg.Require(algorithm).Name) + "\"ph\":\"\"}\n";
    }

    /// <summary>Alias of <see cref="HttpsKeyUrl"/>.</summary>
    public static string PublicKeyUrl(string domain, string selector, string ph) => HttpsKeyUrl(domain, selector, ph);

    /// <summary>Alias of <see cref="HttpsKeyFile"/> without a retirement cutoff.</summary>
    public static string PublicKeyFile(byte[] publicKey, string domain, string selector) =>
        HttpsKeyFile(publicKey, domain, selector);

    /// <summary>Inspect publisher JSON by content only, without a lookup or an authorization decision.</summary>
    public static PublishedKey InspectKeyFile(byte[] body) => PublishedKey.Parse(body, PublishedKey.Source.Offline);

    /// <summary>Check an active file against the original publisher, full digest and requested filename, not the archive host.</summary>
    public static PublishedKey ValidateKeyFile(byte[] body, string domain, string selector, string algorithm, string ph, string filename)
    {
        var file = InspectKeyFile(body);
        file.Check(domain, selector, algorithm, ph, filename);
        return file;
    }

    /// <summary>Reject conflicting files before publishing a batch, including a shared stem with different full hashes.</summary>
    public static void CheckKeyFiles(IEnumerable<byte[]> bodies)
    {
        var files = new Dictionary<string, PublishedKey>();
        var owners = new Dictionary<string, string>();
        foreach (var body in bodies)
        {
            var file = InspectKeyFile(body);
            file.RequireActive();
            var name = DnsName(file.Domain, file.Selector);
            if (owners.TryGetValue(name, out var existing) && existing != file.Ph)
                throw new SdppDiscoveryException("Selector reuse at " + name);
            owners[name] = file.Ph;
            var target = HttpsKeyUrl(file.Domain, file.Selector, file.Ph);
            if (files.TryGetValue(target, out var prior) && prior != file)
                throw new SdppDiscoveryException("Conflicting key files for " + target);
            files[target] = file;
        }
    }

    // --- 2. Signing ------------------------------------------------------------------------------------------

    private static long When(long? time) => time ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    private static void CheckSigning(PrivateKey key, bool deterministic)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (deterministic) throw new SdppUnsupportedException(Core.DeterministicUnavailable);
    }

    /// <summary>
    /// A detached sidecar (record + LF) over SHA-512 of the exact content bytes, binding <c>detached</c>.
    /// <paramref name="existingSidecar"/> lines are kept and the new record appended (co-signature); an error if the result
    /// would exceed 16 records or 1,048,576 octets. <paramref name="deterministic"/> is an error: .NET signs hedged only.
    /// </summary>
    public static byte[] SignDetached(byte[] content, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, bool deterministic = false, byte[]? existingSidecar = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(content);
        CheckSigning(key, deterministic);
        var lines = existingSidecar is not null ? Core.SplitSidecar(existingSidecar) : new List<byte[]>();
        var record = Core.Sign(SHA512.HashData(content), key, domain, selector, When(time), source, Core.Detached, deterministic,
            witnessPointers);
        var sidecar = B.Cat(Core.JoinLines(lines), record);
        Core.SplitSidecar(sidecar);
        return sidecar;
    }

    /// <summary>
    /// The file with a new record embedded with the format's binding (appended to any existing embedded payload). An error if
    /// the format is unsupported, outside its profile, or the payload does not fit; the input is never modified.
    /// </summary>
    public static byte[] SignEmbedded(byte[] data, string domain, string selector, PrivateKey key, string? source = null,
        long? time = null, bool deterministic = false, string? filename = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        CheckSigning(key, deterministic);
        return Embed.SignEmbedded(data, key, domain, selector, When(time), source, filename, deterministic, witnessPointers);
    }

    /// <summary>
    /// Embed when possible (JS/CSS/JSON require explicit <c>embed: true</c>); when the file is not supported, is outside a profile, or the payload does
    /// not fit, produce a detached sidecar instead.
    /// </summary>
    public static SignResult SignFile(byte[] data, string domain, string selector, PrivateKey key, bool? embed = null,
        string? source = null, long? time = null, bool deterministic = false, string? filename = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        CheckSigning(key, deterministic);
        var when = When(time);
        if (embed ?? DetectFormat(data, filename) is not ("js" or "css" or "json"))
        {
            try
            {
                var signed = Embed.SignEmbedded(data, key, domain, selector, when, source, filename, deterministic, witnessPointers);
                return new SignResult("embedded", DetectFormat(data, filename), signed, null);
            }
            catch (SdppUnsupportedContainerException) { }
            catch (SdppUnsupportedProfileException) { }
        }
        var sidecar = SignDetached(data, domain, selector, key, source, when, deterministic, witnessPointers: witnessPointers);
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
    /// error) only when such a sidecar is written, so a second run is silent.
    /// </summary>
    public static IReadOnlyList<string> SignFolder(string folder, string domain, string selector, PrivateKey key, bool? embed = null,
        long? time = null, bool deterministic = false, Action<string>? warn = null,
        IReadOnlyList<string>? witnessPointers = null)
    {
        CheckSigning(key, deterministic);
        return Folder.Sign(folder, key, domain, selector, embed, When(time), deterministic, warn, witnessPointers);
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
        Func<string, string, string, byte[]>? fetchHttpsKey = null, WitnessOptions? witness = null, Func<string, string, Answer?>? lookupProvider = null)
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
    /// GET <see cref="HttpsKeyUrl"/> and return the body: HTTPS only, no credentials, query or referrer, at most 4096 octets,
    /// HTTP 200 and <c>application/json</c>, following at most one redirect allowed by <see cref="RedirectAllowed"/>.
    /// </summary>
    public static byte[] FetchHttpsKey(string domain, string selector, string ph) => Doh.FetchHttpsKey(domain, selector, ph);

    /// <summary>
    /// Whether a publisher HTTPS redirect may be followed: status 301, 302, 307 or 308 to
    /// <c>https://&lt;alternate&gt;/.well-known/sdpp/&lt;hash-stem&gt;.json</c>, where the alternate is <c>www.&lt;domain&gt;</c>, or
    /// <c>&lt;domain&gt;</c> without its leading <c>www.</c> label when at least two labels remain; default port only, no
    /// userinfo, query or fragment. A relative <paramref name="location"/> is resolved against the request URL first.
    /// </summary>
    public static bool RedirectAllowed(string domain, string selector, string ph, int status, string? location) =>
        Doh.RedirectAllowed(domain, selector, ph, status, location);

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
}
