using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// The optional key history of draft-lavista-sdpp-00 ("Optional Key History"; API.md section 6): an append-only record of a
/// domain's key changes. Each entry adds, retires or revokes one selector's key; it is signed with ML-DSA (the added key
/// proves possession, <c>pb</c>; an active key of the domain endorses the change, <c>ob</c>) and linked to the previous entry
/// by SHA-512. The history is informational: nothing here changes an SDPP verification result.
/// </summary>
internal static class KeyHistory
{
    public const string EntryVersion = "SDPPKH1";
    public const int MaxEntries = 2048;
    public const int MaxHistory = 16777216;
    public const string HistoryDirectory = "/.well-known/sdpp/history/";
    public const string HistoryPath = HistoryDirectory + "entries.txt";
    public const string Pop = "pop";
    public const string Endorse = "endorse";

    private const string Error = "error";
    private const string Warning = "warning";
    private const string Note = "note";

    private const string HashRe = "[A-Za-z0-9+/]{86}==";
    private const string B64Re = "[A-Za-z0-9+/]+={0,2}";
    private const string TimeRe = "0|[1-9][0-9]{0,11}";
    private const string LdhRe = "[a-z0-9-]+";
    private const string AlgRe = "[a-z][a-z0-9-]{0,31}";

    private static readonly byte[] KiPrefix = "SDPP1-KH\0"u8.ToArray();

    private static readonly Regex EntryRe = new(
        @"\Av=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=(" + LdhRe + "); a=(" + AlgRe + "); ph=(" + HashRe +
        "); t=(" + TimeRe + ")(?:; na=(" + TimeRe + "))?(?:; r=(root))?(?:; prev=(" + HashRe + "))?(?:; es=(" + LdhRe +
        "))?(?:; p=(" + B64Re + "))?(?:; pb=(" + B64Re + "))?(?:; ob=(" + B64Re + @"))?\z",
        RegexOptions.CultureInvariant);

    private static readonly Regex DnsKeyRecordRe = new(
        @"\Av=SDPP1; a=(" + AlgRe + "); ph=(?:(" + HashRe + ")(?:; na=(" + TimeRe + @"))?)?\z", RegexOptions.CultureInvariant);

    private static string N(long value) => value.ToString(CultureInfo.InvariantCulture);

    private static string? Group(Match m, int i) => m.Groups[i].Success ? m.Groups[i].Value : null;

    private static string CheckDomain(string domain)
    {
        Core.Owner(domain, "a");
        return domain;
    }

    private static byte[] Ascii(string text, string what)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Any(c => c > '\x7f')) throw new SdppException(what + " must be ASCII");
        return Encoding.ASCII.GetBytes(text);
    }

    // --- Locations ---------------------------------------------------------------------------------------------------

    public static string Url(string domain) => $"https://{CheckDomain(domain)}{HistoryPath}";

    public static string SubmitterUrl(string domain) => $"https://{CheckDomain(domain)}{HistoryDirectory}submitter.pub";

    public static string ProofUrl(string domain, int index)
    {
        CheckDomain(domain);
        if (index is < 0 or >= MaxEntries) throw new SdppException("Entry index must be an integer from 0 to 2047");
        return $"https://{domain}{HistoryDirectory}{N(index)}.proof";
    }

    // --- Entries -----------------------------------------------------------------------------------------------------

    /// <summary>KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U, for role <c>pop</c> (<c>pb</c>) or <c>endorse</c> (<c>ob</c>).</summary>
    public static byte[] SigningInput(string role, string unsigned)
    {
        if (role is not (Pop or Endorse)) throw new SdppException("The role is pop or endorse");
        return B.Cat(KiPrefix, Encoding.ASCII.GetBytes(role + "\0"), Ascii(unsigned, "U"));
    }

    /// <summary>One entry on its own: grammar, the entry rules and <c>pb</c>. Every failure is <c>malformed</c>.</summary>
    public static HistoryEntry ParseEntry(string line)
    {
        try { return Parse(line); }
        catch (SdppHistoryException) { throw; }
        catch (SdppFormatException ex) { throw new SdppHistoryException(ex.Message, inner: ex); }
    }

    private static HistoryEntry Parse(string line)
    {
        if (line is null || line.Length > Core.MaxLine) throw new SdppHistoryException("Entry missing or longer than 131072 octets");
        var m = EntryRe.Match(line);
        if (!m.Success) throw new SdppHistoryException("Malformed key history entry");
        string ev = m.Groups[1].Value, domain = m.Groups[2].Value, selector = m.Groups[3].Value, algorithm = m.Groups[4].Value;
        string? na = Group(m, 7), root = Group(m, 8), prev = Group(m, 9), es = Group(m, 10), p = Group(m, 11),
            pb = Group(m, 12), ob = Group(m, 13);
        Core.Owner(domain, selector);
        if (es is not null) Core.Owner(domain, es);
        var info = Alg.ByName(algorithm) ?? throw new SdppHistoryException("Unsupported algorithm " + algorithm);
        var when = long.Parse(m.Groups[6].Value, NumberStyles.None, CultureInfo.InvariantCulture);
        long? cutoff = na is null ? null : long.Parse(na, NumberStyles.None, CultureInfo.InvariantCulture);
        if (when > Core.MaxTime || cutoff > Core.MaxTime) throw new SdppHistoryException("Time out of range");
        if ((es is null) != (ob is null)) throw new SdppHistoryException("es and ob must appear together");
        var unsigned = pb is not null ? line[..(m.Groups[12].Index - 5)] : ob is not null ? line[..(m.Groups[13].Index - 5)] : line;
        var fingerprint = Core.Decode64(m.Groups[5].Value, 64);
        byte[]? publicKey = null;
        if (ev == "add")
        {
            if (p is null || pb is null) throw new SdppHistoryException("An add entry needs p and pb");
            if (es == selector) throw new SdppHistoryException("A key cannot endorse its own addition");
            publicKey = Core.Decode64(p, info.PublicKeySize);
            if (!B.Eq(SHA512.HashData(publicKey), fingerprint)) throw new SdppHistoryException("ph is not the SHA-512 of p");
            var proof = Core.Decode64(pb, info.SignatureSize);
            if (!Alg.Verify(info, publicKey, SigningInput(Pop, unsigned), proof))
                throw new SdppHistoryException("The proof of possession (pb) does not verify");
        }
        else if (root is not null || p is not null || pb is not null)
            throw new SdppHistoryException($"A {ev} entry has no r, p or pb");
        else if ((ev == "retire") != (cutoff is not null))
            throw new SdppHistoryException("A retire entry needs na, and a revoke entry has none");
        return new HistoryEntry(line, unsigned, ev, domain, selector, algorithm, fingerprint, when, cutoff, root is not null,
            prev is null ? null : Core.Decode64(prev, 64), es, publicKey, ob is null ? null : Core.Decode64(ob));
    }

    /// <summary>
    /// The entries of <c>entries.txt</c>: printable ASCII lines of at most 131072 octets, each ending in LF, no empty lines,
    /// at most 2048 entries and 16777216 octets. Empty input has no entries.
    /// </summary>
    public static List<string> Split(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length == 0) return new List<string>();
        if (data.Length > MaxHistory) throw new SdppHistoryException("The key history exceeds 16777216 octets");
        if (data[^1] != (byte)'\n') throw new SdppHistoryException("Every key history entry must end in LF");
        if (data.AsSpan().Count((byte)'\n') > MaxEntries) throw new SdppHistoryException("The key history has more than 2048 entries");
        var lines = new List<string>();
        var start = 0;
        for (var i = 0; i < data.Length; i++)
        {
            if (data[i] != (byte)'\n') continue;
            var line = data.AsSpan(start, i - start);
            if (line.Length == 0 || line.Length > Core.MaxLine || line.ContainsAnyExceptInRange((byte)0x20, (byte)0x7e))
                throw new SdppHistoryException("Empty line, line over 131072 octets, or octet outside printable ASCII");
            lines.Add(Encoding.ASCII.GetString(line));
            start = i + 1;
        }
        return lines;
    }

    /// <summary><see cref="Split(byte[])"/> of the ASCII text.</summary>
    public static List<string> Split(string data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Any(c => c > '\x7f')) throw new SdppHistoryException("A key history is printable ASCII");
        return Split(Encoding.ASCII.GetBytes(data));
    }

    // --- Verification ------------------------------------------------------------------------------------------------

    /// <summary>
    /// Check a domain's whole history in order. Checking stops at the first error, whose index and code are reported and
    /// after which nothing is trusted. Unendorsed changes after the first entry are <c>unendorsed</c> warnings.
    /// </summary>
    public static HistoryReport Verify(IEnumerable<string> lines, string domain)
    {
        CheckDomain(domain);
        ArgumentNullException.ThrowIfNull(lines);
        var list = lines.ToList();
        var report = new HistoryReport(domain);
        if (list.Count > MaxEntries)
        {
            report.FindingList.Add(new HistoryFinding(MaxEntries, Error, "malformed", "The key history has more than 2048 entries"));
            return report;
        }
        if (list.Count == 0)
        {
            report.FindingList.Add(new HistoryFinding(null, Error, "empty", "The key history has no entries"));
            return report;
        }
        HistoryEntry? previous = null;
        for (var i = 0; i < list.Count; i++)
        {
            HistoryEntry entry;
            try
            {
                entry = ParseEntry(list[i]);
                Apply(report, i, entry, previous);
            }
            catch (SdppHistoryException ex)
            {
                report.FindingList.Add(new HistoryFinding(i, Error, ex.Code, ex.Message));
                return report;
            }
            report.EntryList.Add(entry);
            previous = entry;
        }
        return report;
    }

    /// <summary><see cref="Split(byte[])"/> and <see cref="Verify"/>; a framing error becomes a <c>malformed</c> error without index.</summary>
    public static HistoryReport Read(byte[] data, string domain) => Read(() => Split(data), domain);

    /// <summary><see cref="Split(string)"/> and <see cref="Verify"/>; a framing error becomes a <c>malformed</c> error without index.</summary>
    public static HistoryReport Read(string data, string domain) => Read(() => Split(data), domain);

    private static HistoryReport Read(Func<List<string>> split, string domain)
    {
        List<string> lines;
        try { lines = split(); }
        catch (SdppHistoryException ex)
        {
            var report = new HistoryReport(CheckDomain(domain));
            report.FindingList.Add(new HistoryFinding(null, Error, "malformed", ex.Message));
            return report;
        }
        return Verify(lines, domain);
    }

    private static void Apply(HistoryReport report, int i, HistoryEntry entry, HistoryEntry? previous)
    {
        if (entry.Domain != report.Domain)
            throw new SdppHistoryException($"The entry is for {entry.Domain}, not {report.Domain}", "wrong-domain");
        if (previous is null)
        {
            if (entry.Event != "add" || entry.Prev is not null || entry.Endorser is not null)
                throw new SdppHistoryException("The first entry must add a key, without prev or an endorsement", "bad-genesis");
            report.FindingList.Add(new HistoryFinding(i, Note, "genesis", $"{entry.Selector} is the first key, trusted on first use"));
        }
        else if (!B.Eq(entry.Prev, previous.Digest))
            throw new SdppHistoryException("prev is not the SHA-512 of the previous entry", "broken-chain");
        else if (entry.Time < previous.Time)
            throw new SdppHistoryException("t is earlier than the previous entry's t", "time-reversal");
        var keys = report.KeyMap;
        if (entry.Endorser is { } es)
        {
            if (!keys.TryGetValue(es, out var endorser) || endorser.Revoked is not null)
                throw new SdppHistoryException($"The endorser {es} is not an active key", "bad-endorser");
            var roots = keys.Values.Where(k => k.Revoked is null && k.Root).Select(k => k.Selector).ToList();
            var ownChange = entry.Event != "add" && es == entry.Selector;
            if (roots.Count > 0 && !endorser.Root && !ownChange)
                throw new SdppHistoryException($"While a root key is active, only a root key ({string.Join(", ", roots)}) endorses",
                    "needs-root");
            if (!Alg.Verify(Alg.Require(endorser.Algorithm), endorser.PublicKey, SigningInput(Endorse, entry.Unsigned), entry.Endorsement!))
                throw new SdppHistoryException($"The endorsement by {es} does not verify", "bad-endorsement");
        }
        else if (previous is not null)
            report.FindingList.Add(new HistoryFinding(i, Warning, "unendorsed",
                $"Unendorsed {entry.Event} of {entry.Selector}: no active key approved it"));
        keys.TryGetValue(entry.Selector, out var key);
        if (entry.Event == "add")
        {
            if (key is not null)
                throw new SdppHistoryException($"The selector {entry.Selector} was already added; selectors are never reused",
                    "reused-selector");
            var anchor = entry.Endorser is null ? i : keys[entry.Endorser].Anchor;
            keys.Add(entry.Selector, new HistoryKey(entry.Selector, entry.Algorithm, entry.KeyFingerprint, entry.PublicKey!, entry.Root,
                i, entry.Endorser, anchor, entry.NotAfter));
            return;
        }
        if (key is null || key.Revoked is not null)
            throw new SdppHistoryException($"{entry.Selector} is not an active key", "not-active");
        if (key.Algorithm != entry.Algorithm || !B.Eq(key.KeyFingerprint, entry.KeyFingerprint))
            throw new SdppHistoryException($"a or ph differs from the key added for {entry.Selector}", "wrong-key");
        if (entry.Event == "retire")
        {
            if (key.NotAfter is not null)
                throw new SdppHistoryException($"{entry.Selector} already has a retirement cutoff", "already-retired");
            keys[entry.Selector] = key with { NotAfter = entry.NotAfter };
        }
        else keys[entry.Selector] = key with { Revoked = i };
    }

    // Epoch arithmetic up to 9999-12-31.
    private static string Date(long when) =>
        DateTimeOffset.FromUnixTimeSeconds(when).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static string Count(int n) => n == 1 ? "1 entry" : N(n) + " entries";

    /// <summary>
    /// The one-line summary a verifier shows beside, never instead of, the SDPP result for a record signed by
    /// <paramref name="selector"/> with <paramref name="publicKey"/>.
    /// </summary>
    public static string Summary(HistoryReport report, string selector, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (report.Error is { } error)
            return $"Key history: INVALID{(error.Index is { } at ? " at entry #" + N(at) : "")} ({error.Code})";
        ArgumentNullException.ThrowIfNull(selector);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (!report.KeyMap.TryGetValue(selector, out var key))
            return $"Key history: WARNING, {selector} is not in the key history of {report.Domain}";
        if (!B.Eq(key.KeyFingerprint, SHA512.HashData(publicKey)))
            return $"Key history: WARNING, this is not the key the history records for {selector}";
        var how = key.Added == 0 ? "first key, trusted on first use"
            : key.Anchor == key.Added ? "WARNING: unendorsed change"
            : key.Anchor != 0 ? $"endorsed by {key.EndorsedBy}, but WARNING: that traces back to the unendorsed entry #{N(key.Anchor)}"
            : $"endorsed by {key.EndorsedBy}";
        var parts = new List<string> { $"Key history: {selector} added {Date(report.EntryList[key.Added].Time)}, {how}" };
        if (key.Root) parts.Add("WARNING: this is a root key, which must not sign content");
        if (key.NotAfter is { } cutoff) parts.Add("retired from " + Date(cutoff));
        if (key.Revoked is { } revoked)
        {
            var revoke = report.EntryList[revoked];
            parts.Add("revoked " + Date(revoke.Time) + (revoke.Endorser is null ? " (WARNING: unendorsed)" : ""));
        }
        var unendorsed = report.FindingList.Count(f => f.Code == "unendorsed");
        parts.Add(Count(report.EntryList.Count) + (unendorsed > 0 ? $", {N(unendorsed)} unendorsed" : ""));
        return string.Join("; ", parts);
    }

    // --- Monitoring --------------------------------------------------------------------------------------------------

    /// <summary>
    /// Warnings from comparing a valid history with live key records: <paramref name="dns"/> maps each selector to its single
    /// SDPP key record TXT string, or null when there is none. Active non-root history keys missing from it count as absent.
    /// Sorted by selector; empty for an invalid history.
    /// </summary>
    public static List<HistoryFinding> CompareDns(HistoryReport report, IReadOnlyDictionary<string, string?> dns)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(dns);
        var found = new List<HistoryFinding>();
        if (!report.Valid) return found;
        void Warn(string selector, string code, string text) => found.Add(new HistoryFinding(null, Warning, code, text, selector));
        var selectors = new SortedSet<string>(dns.Keys, StringComparer.Ordinal);
        foreach (var key in report.KeyMap.Values)
            if (key.Revoked is null && !key.Root) selectors.Add(key.Selector);
        foreach (var selector in selectors)
        {
            dns.TryGetValue(selector, out var txt);
            report.KeyMap.TryGetValue(selector, out var key);
            if (txt is null)
            {
                if (key is not null && key.Revoked is null && !key.Root)
                    Warn(selector, "missing-from-dns", $"{selector} is active in the history but has no key record");
                continue;
            }
            var m = DnsKeyRecordRe.Match(txt);
            var wellFormed = m.Success;
            byte[]? ph = null;
            long? cutoff = null;
            try
            {
                if (wellFormed && m.Groups[2].Success) ph = Core.Decode64(m.Groups[2].Value, 64);
                if (wellFormed && m.Groups[3].Success)
                {
                    cutoff = long.Parse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    wellFormed = cutoff <= Core.MaxTime;
                }
            }
            catch (SdppFormatException) { wellFormed = false; }
            if (!wellFormed)
            {
                Warn(selector, "malformed-dns", $"The key record of {selector} is malformed");
                continue;
            }
            if (key is null)
            {
                if (ph is not null) Warn(selector, "not-in-history", $"DNS publishes a key for {selector}, which the history lacks");
            }
            else if (ph is null)
            {
                if (key.Revoked is null) Warn(selector, "revocation-not-logged", $"{selector} is revoked in DNS but not in the history");
            }
            else if (key.Revoked is not null)
                Warn(selector, "revoked-key-in-dns", $"{selector} is revoked in the history but still published");
            else if (m.Groups[1].Value != key.Algorithm || !B.Eq(ph, key.KeyFingerprint))
                Warn(selector, "dns-key-changed", $"DNS publishes a different key for {selector} than the history");
            else if (key.Root)
                Warn(selector, "root-key-in-dns", $"The root key {selector} is published in DNS; keep it offline");
            else if (cutoff != key.NotAfter)
                Warn(selector, "na-mismatch", $"DNS and the history disagree on the retirement cutoff of {selector}");
        }
        return found;
    }

    /// <summary>
    /// Groups of different entries for the same domain with the same <c>prev</c> (or rival first entries), in order of first
    /// occurrence, each sorted (ordinal) without duplicates. An honest publisher never produces one.
    /// </summary>
    public static List<List<string>> Forks(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var groups = new Dictionary<(string Domain, string? Prev), SortedSet<string>>();
        var order = new List<SortedSet<string>>();
        foreach (var line in lines)
        {
            var entry = ParseEntry(line);
            var id = (entry.Domain, entry.Prev is null ? null : Core.B64(entry.Prev));
            if (!groups.TryGetValue(id, out var group))
            {
                group = new SortedSet<string>(StringComparer.Ordinal);
                groups.Add(id, group);
                order.Add(group);
            }
            group.Add(line);
        }
        return order.Where(g => g.Count > 1).Select(g => g.ToList()).ToList();
    }

    /// <summary>
    /// Null when <paramref name="current"/> keeps every entry of a previously seen copy <paramref name="pinned"/> (it may
    /// append); otherwise the first index that was rewritten or removed.
    /// </summary>
    public static int? Divergence(IReadOnlyList<string> pinned, IReadOnlyList<string> current)
    {
        ArgumentNullException.ThrowIfNull(pinned);
        ArgumentNullException.ThrowIfNull(current);
        for (var i = 0; i < pinned.Count; i++)
            if (i >= current.Count || current[i] != pinned[i]) return i;
        return null;
    }

    /// <summary>The 32 octets recorded in a transparency log for an entry: SHA-256 of the line without its LF.</summary>
    public static byte[] LogMessage(string line)
    {
        if (line is null || line.Length == 0 || line.Length > Core.MaxLine || line.Any(c => c is < ' ' or > '~'))
            throw new SdppException("Expected a key history entry line");
        return SHA256.HashData(Encoding.ASCII.GetBytes(line));
    }

    // --- The kh evidence field ---------------------------------------------------------------------------------------

    /// <summary>The <c>kh</c> value for records signed now: canonical Base64 SHA-512 of the newest entry.</summary>
    public static string Pointer(IReadOnlyList<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        if (lines.Count == 0) throw new SdppException("An empty key history has no newest entry");
        return Core.B64(SHA512.HashData(Ascii(lines[lines.Count - 1], "A key history entry")));
    }

    /// <summary>
    /// Where a record's <c>kh</c> pointer places its signing in a valid history of its domain (API.md
    /// <c>checkHistoryPointer</c>). Empty when the record has no <c>kh</c>, the history is invalid, or the domains differ.
    /// </summary>
    public static List<HistoryFinding> CheckPointer(HistoryReport report, Record record)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(record);
        var values = record.Evidence.Where(f => f.Key == "kh").Select(f => f.Value).ToList();
        var found = new List<HistoryFinding>();
        if (values.Count == 0 || !report.Valid || record.Domain != report.Domain) return found;
        if (values.Count > 1)
        {
            found.Add(new HistoryFinding(null, Warning, "pointer-ambiguous", "The record has more than one kh pointer; all are ignored"));
            return found;
        }
        byte[] digest;
        try { digest = Core.Decode64(values[0], 64); }
        catch (SdppFormatException)
        {
            found.Add(new HistoryFinding(null, Warning, "pointer-malformed", "The kh pointer is not a SHA-512 entry hash"));
            return found;
        }
        var j = report.EntryList.FindIndex(e => B.Eq(e.Digest, digest));
        if (j < 0)
        {
            found.Add(new HistoryFinding(null, Warning, "pointer-not-found",
                "The kh pointer matches no entry: the history was rewritten or the pointer altered"));
            return found;
        }
        found.Add(new HistoryFinding(j, Note, "pointer-found", $"The record claims to have been signed when the history had {Count(j + 1)}"));
        if (report.KeyMap.TryGetValue(record.Selector, out var key))
        {
            if (key.Added > j)
                found.Add(new HistoryFinding(j, Warning, "pointer-before-added", $"{record.Selector} was added after entry #{N(j)}"));
            if (key.Revoked <= j)
                found.Add(new HistoryFinding(j, Warning, "pointer-after-revoked", $"{record.Selector} was revoked at or before entry #{N(j)}"));
        }
        return found;
    }

    // --- Publishing --------------------------------------------------------------------------------------------------

    private static long CheckTime(long? value)
    {
        var when = value ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (when is < 0 or > Core.MaxTime) throw new SdppException("Times are integers from 0 to 253402300799");
        return when;
    }

    private static HistoryReport? Existing(List<string> lines, string domain)
    {
        if (lines.Count == 0)
        {
            CheckDomain(domain);
            return null;
        }
        var report = Verify(lines, domain);
        if (report.Error is { } error)
            throw new SdppHistoryException(
                FormattableString.Invariant($"The existing key history is invalid at entry #{error.Index} ({error.Code}): {error.Text}"),
                error.Code, error.Index);
        return report;
    }

    private static string Finish(List<string> lines, string domain, string unsigned, PrivateKey? key,
        (string Selector, PrivateKey Key)? endorser)
    {
        var line = unsigned;
        if (key is not null) line += "; pb=" + Core.B64(key.Sign(SigningInput(Pop, unsigned)));
        if (endorser is { } by) line += "; ob=" + Core.B64(by.Key.Sign(SigningInput(Endorse, unsigned)));
        var report = Verify([.. lines, line], domain);
        if (report.Error is { } error)
            throw new SdppHistoryException($"The new entry would break the key history ({error.Code}): {error.Text}", error.Code,
                error.Index);
        return line;
    }

    private static List<string> Fields(string ev, string domain, string selector, string algorithm, byte[] fingerprint, long when,
        long? notAfter, bool root, List<string> lines, (string Selector, PrivateKey Key)? endorser)
    {
        var fields = new List<string>
        {
            "v=" + EntryVersion, "e=" + ev, "d=" + domain, "s=" + selector, "a=" + algorithm, "ph=" + Core.B64(fingerprint), "t=" + N(when),
        };
        if (notAfter is not null) fields.Add("na=" + N(CheckTime(notAfter)));
        if (root) fields.Add("r=root");
        if (lines.Count > 0) fields.Add("prev=" + Pointer(lines));
        if (endorser is { } by)
        {
            ArgumentNullException.ThrowIfNull(by.Key, nameof(endorser));
            Core.Owner(domain, by.Selector);
            fields.Add("es=" + by.Selector);
        }
        return fields;
    }

    /// <summary>
    /// The <c>add</c> entry (without LF) that appends <paramref name="key"/> under <paramref name="selector"/> to the valid
    /// history <paramref name="lines"/> (empty to start one).
    /// </summary>
    public static string Add(IEnumerable<string> lines, string domain, string selector, PrivateKey key, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null, bool root = false, long? notAfter = null)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var list = lines.ToList();
        Existing(list, domain);
        Core.Owner(domain, selector);
        ArgumentNullException.ThrowIfNull(key);
        var publicKey = key.PublicKey;
        var fields = Fields("add", domain, selector, key.Algorithm, SHA512.HashData(publicKey), CheckTime(time), notAfter, root, list,
            endorser);
        fields.Add("p=" + Core.B64(publicKey));
        return Finish(list, domain, string.Join("; ", fields), key, endorser);
    }

    private static string Change(string ev, IEnumerable<string> lines, string domain, string selector, long? notAfter, long? time,
        (string Selector, PrivateKey Key)? endorser)
    {
        ArgumentNullException.ThrowIfNull(lines);
        ArgumentNullException.ThrowIfNull(selector);
        var list = lines.ToList();
        var report = Existing(list, domain);
        HistoryKey? key = null;
        report?.KeyMap.TryGetValue(selector, out key);
        if (key is null || key.Revoked is not null)
            throw new SdppHistoryException($"{selector} is not an active key in the history", "not-active", list.Count);
        var fields = Fields(ev, domain, selector, key.Algorithm, key.KeyFingerprint, CheckTime(time), notAfter, false, list, endorser);
        return Finish(list, domain, string.Join("; ", fields), null, endorser);
    }

    /// <summary>The <c>retire</c> entry setting the retirement cutoff <paramref name="notAfter"/> of an active key.</summary>
    public static string Retire(IEnumerable<string> lines, string domain, string selector, long notAfter, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null) =>
        Change("retire", lines, domain, selector, notAfter, time, endorser);

    /// <summary>The <c>revoke</c> entry for an active key.</summary>
    public static string Revoke(IEnumerable<string> lines, string domain, string selector, long? time = null,
        (string Selector, PrivateKey Key)? endorser = null) =>
        Change("revoke", lines, domain, selector, null, time, endorser);
}
