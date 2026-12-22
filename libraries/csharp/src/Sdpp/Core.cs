using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// A parsed DNS key record <c>v=SDPP1; a=&lt;alg&gt;; ph=&lt;fingerprint&gt;[; na=&lt;unix&gt;]</c>; <c>Ph</c> is null for a
/// revocation, and <c>NotAfter</c> is the <c>na</c> retirement cutoff (null when absent).
/// </summary>
internal sealed record KeyRecord(string Line, string Algorithm, byte[]? Ph, long? NotAfter = null);

/// <summary>Record grammar, signing input, framing and the verification procedure of draft-lavista-sdpp-00.</summary>
internal static class Core
{
    public const int MaxSigned = 65536;
    public const int MaxLine = 131072;
    public const int MaxTokens = 4;
    public const int MaxEvidence = 8;
    public const int MaxDnsEvidence = 1;
    public const int MaxRecords = 16;
    public const int MaxData = 1048576;
    public const int MaxSource = 2048;
    public const int MaxLookups = 16;
    public const int MaxHttpsBody = 256;
    public const long MaxTime = 253402300799;
    public const string Detached = "detached";

    public const string VerifiedDnssec = "Verified (DNSSEC)";
    public const string VerifiedDnsHttps = "Verified (DNS + HTTPS)";
    public const string Invalid = "Invalid";
    public const string Revoked = "Revoked";
    public const string UnableToVerify = "Unable to verify";
    public const string Unsigned = "Unsigned";

    public const string DeterministicUnavailable =
        "Deterministic ML-DSA signing is not available in .NET (System.Security.Cryptography.MLDsa signs hedged only)";

    /// <summary>Why a key record with <c>na</c> fails when no direct RFC 3161 token establishes a time before the cutoff.</summary>
    public const string NoTimestampBeforeCutoff = "verification requires a trusted RFC 3161 timestamp before cutoff";

    private const string B64Text = @"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)";

    private static readonly Regex Label = new(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly Regex NumericTld = new(@"\A(?:[0-9]+|0x[0-9a-f]*)\z", RegexOptions.CultureInvariant);
    private static readonly Regex VersionRe = new(@"\Av=([1-9][0-9]{0,3})(?:; [ -~]+)?\z", RegexOptions.CultureInvariant);
    private static readonly Regex RecordRe = new(
        @"\Av=1; a=([a-z][a-z0-9-]{0,31}); d=([a-z0-9.-]+); s=([a-z0-9-]+); p=(" + B64Text + @"); t=(0|[1-9][0-9]{0,11})" +
        @"(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/]{86}==); b=(" + B64Text + @")\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex KeyRecordRe = new(
        @"\Av=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex EvidenceFieldRe = new(@"\A([a-z][a-z0-9-]{0,15})=([!-:<-~]+)\z", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> SignedNames = new(StringComparer.Ordinal) { "v", "a", "d", "s", "p", "t", "u", "bh", "b" };
    private static readonly Regex BindingRe = new(@"\A[a-z][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant);
    private static readonly Regex StdB64 = new(@"\A[A-Za-z0-9+/]*={0,2}\z", RegexOptions.CultureInvariant);

    public static string B64(byte[] data) => Convert.ToBase64String(data);

    /// <summary>Canonical padded Base64; <paramref name="size"/> null means any length.</summary>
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

    /// <summary>The DNS owner name <c>&lt;selector&gt;._sdpp.&lt;domain&gt;</c> after validating both.</summary>
    public static string Owner(string domain, string selector)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(selector);
        var labels = domain.Split('.');
        var name = $"{selector}._sdpp.{domain}";
        if (labels.Length < 2 || !Label.IsMatch(selector) || !labels.All(Label.IsMatch) || name.Length > 253)
            throw new SdppFormatException("Invalid domain or selector");
        if (NumericTld.IsMatch(labels[^1])) throw new SdppFormatException("Signing domain cannot be a numeric host");
        bool bidiDomain = false, validBidiLabels = true;
        foreach (var label in labels)
        {
            if (label.StartsWith("xn--", StringComparison.Ordinal))
            {
                var (rtl, valid) = Idna.Validate(label.AsSpan(4));
                bidiDomain |= rtl;
                validBidiLabels &= valid;
            }
            else
            {
                if (label.Length >= 4 && label[2] == '-' && label[3] == '-') throw new SdppFormatException("Reserved domain label");
                validBidiLabels &= !char.IsAsciiDigit(label[0]);
            }
        }
        if (bidiDomain && !validBidiLabels) throw new SdppFormatException("Invalid IDNA domain");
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

    /// <summary>Enough of urllib.parse.urlsplit for <see cref="CheckSource"/>: (scheme, netloc, hostname).</summary>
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

    /// <summary>
    /// Parse one record line with the strict version 1 grammar and limits. A record whose algorithm this library does not
    /// implement is returned as parsed (its <c>p</c> and <c>b</c> lengths unchecked); <see cref="Parse"/> rejects it.
    /// </summary>
    public static Record ParseAny(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        if (line.Length > MaxLine) throw new SdppFormatException("Record line exceeds 131072 octets");
        var version = VersionRe.Match(line);
        if (!version.Success) throw new SdppFormatException("Malformed version envelope");
        if (version.Groups[1].Value != "1")
            throw new SdppUnsupportedVersionException("Unsupported SDPP version " + version.Groups[1].Value);
        var (m, evidence) = EvidenceTail(line);
        var signed = m.Value;
        var tokens = evidence.Where(f => f.Key == "tst").Select(f => f.Value).ToArray();
        string alg = m.Groups[1].Value, domain = m.Groups[2].Value, selector = m.Groups[3].Value, p = m.Groups[4].Value;
        string ts = m.Groups[5].Value, bh = m.Groups[7].Value, sig = m.Groups[8].Value;
        Owner(domain, selector);
        var time = long.Parse(ts, NumberStyles.None, CultureInfo.InvariantCulture);
        if (time > MaxTime) throw new SdppFormatException("Timestamp out of range");
        var source = m.Groups[6].Success ? DecodeSource(m.Groups[6].Value) : null;
        var digest = Decode64(bh, 64);
        var publicKey = Decode64(p);
        var signature = Decode64(sig);
        var record = new Record(alg, domain, selector, publicKey, time, digest, signature, source, tokens, signed[..^sig.Length])
        {
            Evidence = evidence,
        };
        var info = Alg.ByName(alg);
        if (info is null) return record;
        if (publicKey.Length != info.PublicKeySize) throw new SdppFormatException("Public key length does not match " + alg);
        if (signature.Length != info.SignatureSize) throw new SdppFormatException("Signature length does not match " + alg);
        return record;
    }

    /// <summary>
    /// The match of the signed part (through the <c>b</c> value) and the unsigned evidence fields after it, as (name, value)
    /// in wire order: the first <c>"; "</c> after <c>"; b="</c> ends the signed part, and the rest is up to eight
    /// <c>name=value</c> fields, at most four <c>tst</c> and one <c>dns</c>. Other names, including <c>kh</c>, are kept but
    /// not interpreted here.
    /// </summary>
    private static (Match Signed, IReadOnlyList<KeyValuePair<string, string>> Evidence) EvidenceTail(string line)
    {
        var marker = line.IndexOf("; b=", StringComparison.Ordinal);
        var tail = marker < 0 ? -1 : line.IndexOf("; ", marker + 4, StringComparison.Ordinal);
        var signed = tail < 0 ? line : line[..tail];
        var fields = tail < 0 ? Array.Empty<string>() : line[(tail + 2)..].Split("; ");
        var m = RecordRe.Match(signed);
        if (!m.Success) throw new SdppFormatException("Malformed SDPP record");
        if (signed.Length > MaxSigned) throw new SdppFormatException("Signed part exceeds 65536 octets");
        if (fields.Length > MaxEvidence) throw new SdppFormatException($"More than {MaxEvidence} evidence fields");
        var evidence = new List<KeyValuePair<string, string>>(fields.Length);
        foreach (var field in fields)
        {
            var f = EvidenceFieldRe.Match(field);
            if (!f.Success || SignedNames.Contains(f.Groups[1].Value)) throw new SdppFormatException("Malformed evidence field");
            evidence.Add(new KeyValuePair<string, string>(f.Groups[1].Value, f.Groups[2].Value));
        }
        if (evidence.Count(f => f.Key == "tst") > MaxTokens) throw new SdppFormatException($"More than {MaxTokens} tst fields");
        if (evidence.Count(f => f.Key == "dns") > MaxDnsEvidence) throw new SdppFormatException("More than one dns field");
        if (evidence.Count(f => f.Key == "wit") > 4) throw new SdppFormatException("More than four wit fields");
        foreach (var p in evidence.Where(f => f.Key == "wit")) KeyWitness.Pointer(p.Value);
        return (m, evidence.AsReadOnly());
    }

    /// <summary><see cref="ParseAny"/>, raising <see cref="SdppUnsupportedAlgorithmException"/> for an algorithm this library lacks.</summary>
    public static Record Parse(string line)
    {
        var record = ParseAny(line);
        if (Alg.ByName(record.Algorithm) is null) throw UnsupportedAlgorithm(record.Algorithm);
        return record;
    }

    public static SdppUnsupportedAlgorithmException UnsupportedAlgorithm(string algorithm) =>
        new("Unsupported signature algorithm " + algorithm, algorithm);

    /// <summary>Strict unpadded base64url (zero trailing bits), at most 2048 ASCII octets, then <see cref="CheckSource"/>.</summary>
    private static string DecodeSource(string url)
    {
        if (url.Length % 4 == 1) throw new SdppFormatException("Invalid source URI encoding");
        var raw = Convert.FromBase64String(url.Replace('-', '+').Replace('_', '/') + new string('=', (4 - url.Length % 4) % 4));
        if (UrlB64NoPad(raw) != url) throw new SdppFormatException("Noncanonical source URI encoding");
        if (raw.Length > MaxSource) throw new SdppFormatException("Source URI exceeds 2048 octets");
        if (raw.Any(b => b > 0x7f)) throw new SdppFormatException("Invalid source URI encoding");
        var source = Encoding.ASCII.GetString(raw);
        CheckSource(source);
        return source;
    }

    /// <summary>I = "SDPP1" || 0x00 || binding || 0x00 || R.</summary>
    public static byte[] SigningInput(string unsigned, string binding)
    {
        if (binding is null || !BindingRe.IsMatch(binding)) throw new SdppException("Invalid binding identifier");
        return B.Cat(B.A("SDPP1\0" + binding + "\0"), Encoding.ASCII.GetBytes(unsigned));
    }

    /// <summary>Pure ML-DSA (empty context) verification of a parsed record for a binding; false for an unknown algorithm.</summary>
    public static bool SignatureValid(Record record, string binding)
    {
        var info = Alg.ByName(record.Algorithm);
        return info is not null && Alg.Verify(info, record.PublicKey, SigningInput(record.Unsigned, binding), record.Signature);
    }

    /// <summary>A <c>kh</c> value: canonical padded Base64 of a 64-octet SHA-512 entry hash.</summary>
    public static string CheckHistoryPointerValue(string? value)
    {
        try
        {
            if (value is not null && Decode64(value, 64).Length == 64) return value;
        }
        catch (SdppFormatException) { }
        throw new SdppException("A key history pointer is the canonical Base64 SHA-512 of a history entry");
    }

    /// <summary>
    /// One signed record line (no line end) over a SHA-512 content digest, followed by the unsigned evidence field
    /// <c>; kh=&lt;historyPointer&gt;</c> when one is given.
    /// </summary>
    public static byte[] SignLine(byte[] digest, PrivateKey key, string domain, string selector, long time, string? source,
        string binding, bool deterministic, string? historyPointer = null, IReadOnlyList<string>? witnessPointers = null)
    {
        if (historyPointer is not null) CheckHistoryPointerValue(historyPointer);
        ArgumentNullException.ThrowIfNull(key);
        if (deterministic) throw new SdppUnsupportedException(DeterministicUnavailable);
        if (digest is null || digest.Length != 64) throw new SdppException("Expected a 64-byte SHA-512 content digest");
        Owner(domain, selector);
        if (time < 0 || time > MaxTime) throw new SdppFormatException("Timestamp out of range");
        var url = "";
        if (!string.IsNullOrEmpty(source))
        {
            if (source.Length > MaxSource) throw new SdppFormatException("Source URI exceeds 2048 octets");
            CheckSource(source);
            url = "; u=" + UrlB64NoPad(Encoding.ASCII.GetBytes(source));
        }
        var unsigned = $"v=1; a={key.Algorithm}; d={domain}; s={selector}; p={B64(key.PublicKey)}; " +
                       $"t={time.ToString(CultureInfo.InvariantCulture)}{url}; bh={B64(digest)}; b=";
        var line = unsigned + B64(key.Sign(SigningInput(unsigned, binding))) + (historyPointer is null ? "" : "; kh=" + historyPointer);
        if (witnessPointers != null) line += string.Concat(witnessPointers.Select(p => "; wit=" + KeyWitness.Pointer(p)));
        var record = Parse(line);
        if (!SignatureValid(record, binding)) throw new SdppException("The new signature does not verify");
        return Encoding.ASCII.GetBytes(line);
    }

    /// <summary><see cref="SignLine"/> + LF.</summary>
    public static byte[] Sign(byte[] digest, PrivateKey key, string domain, string selector, long time, string? source,
        string binding, bool deterministic, string? historyPointer = null, IReadOnlyList<string>? witnessPointers = null) =>
        B.Cat(SignLine(digest, key, domain, selector, time, source, binding, deterministic, historyPointer, witnessPointers), new byte[] { 10 });

    /// <summary>
    /// <c>v=SDPP1; a=&lt;algorithm&gt;; ph=&lt;Base64 SHA-512(publicKey)&gt;[; na=&lt;notAfter&gt;]</c>, or the revocation line when
    /// <paramref name="publicKey"/> is null (a revocation has no <c>na</c>).
    /// </summary>
    public static string KeyRecordLine(string algorithm, byte[]? publicKey, long? notAfter = null)
    {
        var info = Alg.Require(algorithm);
        if (publicKey is null)
        {
            if (notAfter is not null) throw new SdppException("A revocation (empty ph=) has no na retirement cutoff");
            return $"v=SDPP1; a={info.Name}; ph=";
        }
        var line = $"v=SDPP1; a={info.Name}; ph={B64(SHA512.HashData(publicKey))}";
        if (notAfter is null) return line;
        if (notAfter < 0 || notAfter > MaxTime) throw new SdppException($"na is a Unix time from 0 to {MaxTime}");
        return $"{line}; na={notAfter.Value.ToString(CultureInfo.InvariantCulture)}";
    }

    /// <summary>A TXT value that claims to be a key record: <c>v=SDPP1</c> followed by <c>;</c> or the end of the value.</summary>
    public static bool IsKeyCandidate(string? txt) =>
        txt is not null && (txt == "v=SDPP1" || txt.StartsWith("v=SDPP1;", StringComparison.Ordinal));

    /// <summary>The single key record among TXT values (candidate rule: <c>v=SDPP1</c> followed by <c>;</c> or the end).</summary>
    public static KeyRecord ParseKeyRecord(IReadOnlyList<string>? txt)
    {
        var candidates = (txt ?? Array.Empty<string>()).Where(IsKeyCandidate).ToList();
        if (candidates.Count == 0) throw new SdppDiscoveryException("No SDPP key record");
        if (candidates.Count > 1) throw new SdppDiscoveryException($"Expected exactly one SDPP key record; found {candidates.Count}");
        var m = KeyRecordRe.Match(candidates[0]);
        long? notAfter = m.Groups[3].Success ? long.Parse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture) : null;
        if (!m.Success || notAfter > MaxTime) throw new SdppDiscoveryException("Malformed SDPP key record");
        if (!m.Groups[2].Success) return new KeyRecord(candidates[0], m.Groups[1].Value, null);
        byte[] ph;
        try { ph = Decode64(m.Groups[2].Value, 64); }
        catch (SdppFormatException ex) { throw new SdppDiscoveryException("Malformed SDPP key record fingerprint", ex); }
        return new KeyRecord(candidates[0], m.Groups[1].Value, ph, notAfter);
    }

    /// <summary>The publisher HTTPS body is exactly the DNS key record line, optionally followed by one LF or CRLF.</summary>
    public static bool HttpsLineMatches(byte[]? body, string line)
    {
        if (body is null || body.Length > MaxHttpsBody) return false;
        var l = B.A(line);
        return B.Eq(body, l) || B.Eq(body, B.Cat(l, B.A("\n"))) || B.Eq(body, B.Cat(l, B.A("\r\n")));
    }

    /// <summary>Strict detached framing: 1–16 printable-ASCII lines of at most 131072 octets, each ending in LF, ≤ 1 MiB.</summary>
    public static List<byte[]> SplitSidecar(byte[] sidecar)
    {
        ArgumentNullException.ThrowIfNull(sidecar);
        if (sidecar.Length > MaxData) throw new SdppFormatException("SDPP data exceeds 1048576 octets");
        if (sidecar.Length == 0 || sidecar[^1] != 10) throw new SdppFormatException("Invalid detached framing");
        var lines = B.Split(sidecar[..^1], 10);
        if (lines.Count > MaxRecords) throw new SdppFormatException("More than 16 records");
        foreach (var l in lines)
        {
            if (l.Length > MaxLine) throw new SdppFormatException("Record line exceeds 131072 octets");
            if (l.Length == 0 || !Array.TrueForAll(l, c => c >= 0x20 && c <= 0x7e)) throw new SdppFormatException("Invalid detached framing");
        }
        return lines;
    }

    /// <summary>Record lines, each followed by LF.</summary>
    public static byte[] JoinLines(IEnumerable<byte[]> lines) => B.Cat(lines.Select(l => B.Cat(l, new byte[] { 10 })).ToArray());

    private static DateTimeOffset When(TimestampProof p) => p.GenTime == default ? DateTimeOffset.FromUnixTimeSeconds(p.Time) : p.GenTime;

    /// <summary>The <c>tst</c> fields of a record whose signature verified (draft section "Verification of timestamps").</summary>
    internal static byte[]? DirectTarget(Record record, string binding, byte[] imprint)
    {
        var hash = SHA512.HashData(record.Signature);
        if (B.Eq(hash, imprint)) return record.Signature;
        var value = record.Evidence.FirstOrDefault(f => f.Key == "dns").Value;
        if (value is null) return null;
        byte[] dns;
        try { dns = Decode64(value); }
        catch (SdppFormatException) { return null; }
        if (dns.Length > 16_384) return null;
        var joint = B.Cat(Encoding.ASCII.GetBytes("SDPP-DNSSEC1\0"), SHA512.HashData(SigningInput(record.Unsigned, binding)),
            hash, SHA512.HashData(dns));
        return B.Eq(SHA512.HashData(joint), imprint) ? joint : null;
    }

    public static TimeEvidence CheckTime(Record record, string binding, Func<byte[], byte[], TimestampProof>? validate)
    {
        var tokens = record.TimestampTokens;
        var n = tokens.Count;
        if (n == 0) return new TimeEvidence("absent", 0, null, null, null, null, null, Array.Empty<string>());
        if (validate is null) return new TimeEvidence("not checked", n, null, null, null, null, null, Array.Empty<string>());
        var warnings = new List<string>();
        var raws = new byte[]?[n];
        var proofs = new TimestampProof?[n];
        var accepted = new List<TimestampEvidence>();
        var chains = new List<string>();
        TimestampProof? original = null, renewed = null, latest = null;
        for (var i = 0; i < n; i++)
        {
            byte[] raw, imprint;
            try { raw = Decode64(tokens[i]); }
            catch (SdppFormatException) { warnings.Add($"Timestamp {i + 1} is not canonical Base64; ignored"); continue; }
            raws[i] = raw;
            try { imprint = Timestamps.Imprint(raw); }
            catch (SdppException ex) { warnings.Add($"Timestamp {i + 1}: {ex.Message}; ignored"); continue; }
            var target = DirectTarget(record, binding, imprint);
            var renewal = false;
            if (target is null)
            {
                if (i == 0 || raws[i - 1] is null || !B.Eq(imprint, SHA512.HashData(raws[i - 1]!)))
                {
                    warnings.Add($"Timestamp {i + 1} covers neither the signature nor the preceding timestamp; ignored");
                    continue;
                }
                if (proofs[i - 1] is null)
                {
                    warnings.Add($"Timestamp {i + 1} renews timestamp {i}, which did not pass; ignored");
                    continue;
                }
                target = raws[i - 1]!;
                renewal = true;
            }
            TimestampProof proof;
            try { proof = validate(raw, target); }
            catch (SdppException ex) { warnings.Add($"Timestamp {i + 1}: {ex.Message}; ignored"); continue; }
            if (renewal && When(proof) < When(proofs[i - 1]!))
            {
                warnings.Add($"Timestamp {i + 1} renews timestamp {i} but has an earlier time; ignored");
                continue;
            }
            proofs[i] = proof;
            accepted.Add(new TimestampEvidence(i + 1, renewal, proof.Time, proof.Authority, proof.AnchorSha256,
                proof.TrustSource, proof.TrustVersion));
            if (renewal) chains[^1] += $" -> {i + 1}";
            else chains.Add((i + 1).ToString(CultureInfo.InvariantCulture));
            if (renewal)
            {
                if (renewed is null || When(proof) > When(renewed)) renewed = proof;
            }
            else if (original is null || When(proof) < When(original)) original = proof;
            if (latest is null || When(proof) >= When(latest)) latest = proof;
        }
        if (chains.Count > 1)
            warnings.Add("Independent timestamp chains (token numbers): " + string.Join("; ", chains));
        return new TimeEvidence(original is null ? "untrusted" : "trusted", n, original?.Time, original?.Authority,
            renewed?.Time, renewed?.Authority, latest?.NotAfter, warnings)
            { AccuracyMs = original?.AccuracyMs, Proofs = accepted.AsReadOnly() };
    }

    /// <summary>The cached DNS answer and publisher HTTPS body of one owner name.</summary>
    private sealed class Lookup
    {
        public Answer? Answer;
        public string? Error;
        public bool Fetched;
        public byte[]? Body;
        public string? FetchError;
        public WitnessReport? PublicRecord;
    }

    /// <summary>The draft's verification procedure over a framed payload (null: no signature) for content with this SHA-512 digest.</summary>
    internal sealed class Verifier
    {
        public required Func<string, Answer> Resolve { get; init; }
        public WitnessOptions Witness { get; init; } = new();
        public required Func<string, string, byte[]>? Confirm { get; init; }
        public Func<byte[], byte[], TimestampProof>? Validate { get; init; }

        /// <summary>
        /// For a key record with an <c>na</c> retirement cutoff: null when a trusted direct timestamp establishes an upper
        /// bound at or before the cutoff, otherwise why not. Without it, every key record with <c>na</c> fails closed.
        /// </summary>
        public Func<Record, string, long, string?>? CheckCutoff { get; init; }

        /// <summary>Accepted algorithm names; null accepts every supported algorithm.</summary>
        public IReadOnlySet<string>? Allowed { get; init; }

        // Resolver and publisher failures (including test hooks that throw) are lookup errors, never exceptions of verify.
        private static bool HookFailure(Exception ex) => ex is not (OutOfMemoryException or StackOverflowException or AccessViolationException);

        private int _keyLookups;
        private int _httpsLookups;

        public Report Run(byte[] digest, byte[]? payload, string binding)
        {
            var results = new List<Result>();
            if (payload is null)
            {
                results.Add(new Result(Unsigned, binding == Detached ? "No detached signature supplied" : "No embedded signature found"));
                return new Report(binding, results, 0, 0);
            }
            List<byte[]> lines;
            try { lines = SplitSidecar(payload); }
            catch (SdppFormatException ex)
            {
                results.Add(new Result(Invalid, ex.Message));
                return new Report(binding, results, 0, 0);
            }
            var lookups = new Dictionary<string, Lookup>(StringComparer.Ordinal);
            foreach (var line in lines) results.Add(Check(Encoding.ASCII.GetString(line), digest, binding, lookups));
            return new Report(binding, results, _keyLookups, _httpsLookups);
        }

        private Result Check(string line, byte[] digest, string binding, Dictionary<string, Lookup> lookups)
        {
            Record record;
            try { record = ParseAny(line); }
            catch (SdppUnsupportedException ex) { return new Result(UnableToVerify, ex.Message); }
            catch (SdppFormatException ex) { return new Result(Invalid, ex.Message); }
            Result Done(string status, string reason, TimeEvidence? evidence) =>
                new(status, reason, record.Domain, record.Selector, record.Algorithm, record.Time, evidence);
            if (Alg.ByName(record.Algorithm) is null)
                return Done(UnableToVerify, UnsupportedAlgorithm(record.Algorithm).Message, null);
            if (Allowed is not null && !Allowed.Contains(record.Algorithm))
                return Done(UnableToVerify, $"Algorithm {record.Algorithm} is refused by local policy", null);
            if (!B.Eq(digest, record.Digest)) return Done(Invalid, "Content digest mismatch", null);
            if (!SignatureValid(record, binding)) return Done(Invalid, "Signature does not match the enclosed key", null);
            var evidence = CheckTime(record, binding, Validate);
            var name = Owner(record.Domain, record.Selector);
            if (!lookups.TryGetValue(name, out var lookup))
            {
                if (lookups.Count >= MaxLookups)
                    return Done(UnableToVerify, "Lookup limit reached (16 owner names per file)", evidence);
                lookup = new Lookup();
                lookups[name] = lookup;
                _keyLookups++;
                try { lookup.Answer = Resolve(name) ?? throw new SdppDiscoveryException("no answer"); }
                catch (Exception ex) when (HookFailure(ex)) { lookup.Error = ex.Message; }
            }
            lookup.PublicRecord = null;
            var (status, reason, notAfter) = Authorize(record, binding, lookup);
            return Done(status, reason, evidence) with { KeyNotAfter = notAfter,
                PublicRecord = lookup.PublicRecord, Resolvers = lookup.Answer?.Resolvers ?? [] };
        }

        /// <summary>
        /// Null when the key record has no <c>na</c> or a trusted direct timestamp precedes it; otherwise the reason the
        /// retired key record does not authorize the record.
        /// </summary>
        private string? Retired(Record record, string binding, long? notAfter)
        {
            if (notAfter is not { } na) return null;
            var problem = CheckCutoff is null ? NoTimestampBeforeCutoff : CheckCutoff(record, binding, na);
            if (problem is null) return null;
            var when = DateTimeOffset.FromUnixTimeSeconds(na).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
            return $"Key record retired at {when} (na={na.ToString(CultureInfo.InvariantCulture)}); {problem}";
        }

        /// <summary>
        /// The key-record outcomes of the draft's section "Discovery failures and fallback", with the <c>na</c> retirement
        /// cutoff of the key record when it parsed.
        /// </summary>
        private (string Status, string Reason, long? NotAfter) Authorize(Record record, string binding, Lookup lookup)
        {
            if (lookup.Error is not null) return (UnableToVerify, "DNS lookup failed: " + lookup.Error, null);
            var answer = lookup.Answer!;
            var secure = answer.State == "secure";
            if (!secure && answer.State != "insecure") return (UnableToVerify, "DNSSEC state is indeterminate; no publisher lookup", null);
            KeyRecord key;
            try { key = ParseKeyRecord(answer.Txt); }
            catch (SdppDiscoveryException ex) { return (UnableToVerify, ex.Message, null); }
            var (status, reason) = AuthorizeKey(record, binding, lookup, key, secure);
            return (status, reason, key.NotAfter);
        }

        private (string Status, string Reason) AuthorizeKey(Record record, string binding, Lookup lookup, KeyRecord key, bool secure)
        {
            byte[]? Fetch()
            {
                if (!lookup.Fetched)
                {
                    lookup.Fetched = true;
                    _httpsLookups++;
                    try { lookup.Body = Confirm!(record.Domain, record.Selector) ?? throw new SdppDiscoveryException("no body"); }
                    catch (Exception ex) when (HookFailure(ex)) { lookup.FetchError = ex.Message; }
                }
                return lookup.Body;
            }
            if (key.Ph is null)
            {
                if (secure) return (Revoked, "DNSSEC-authenticated key record revokes this selector (empty ph=)");
                return (Revoked, "DNS revokes this selector (empty ph=)");
            }
            if (key.Algorithm != record.Algorithm)
                return (UnableToVerify, $"DNS key record algorithm {key.Algorithm} differs from the record's {record.Algorithm}");
            if (!CryptographicOperations.FixedTimeEquals(key.Ph, SHA512.HashData(record.PublicKey)))
                return (UnableToVerify, "DNS key fingerprint does not match the enclosed key");
            if (!secure && lookup.Answer!.Resolvers.Distinct().Count() < 3)
                return (UnableToVerify, "Fewer than three independent DNS answers; no publisher lookup");
            var retired = Retired(record, binding, key.NotAfter);
            if (retired is not null) return (UnableToVerify, retired);
            if (secure) return (VerifiedDnssec, "Enclosed key matches the DNSSEC-authenticated key record");
            if (Witness.Ids?.Count != 0)
            {
                var result = lookup.PublicRecord = KeyWitness.Check(record, key.Line, Witness);
                if (result.Conflict != null)
                    return (UnableToVerify, $"Newest public record differs from DNS at {DateTimeOffset.FromUnixTimeSeconds(result.Conflict.Value):u}");
                if (result.OnRecordSince != null)
                    return (Sdpp.VerifiedPublicRecord, "Three resolvers agree and dated captures corroborate the key");
            }
            if (Confirm is null) return (Sdpp.VerifiedDns, "Three independent resolvers agree on the key record");
            var body = Fetch();
            if (body is null) return (UnableToVerify, "Publisher HTTPS key file unavailable: " + lookup.FetchError);
            if (!HttpsLineMatches(body, key.Line)) return (UnableToVerify, "Publisher HTTPS line differs from the DNS key record");
            return (VerifiedDnsHttps, "Enclosed key matches the DNS key record and the identical publisher HTTPS line");
        }
    }
}
