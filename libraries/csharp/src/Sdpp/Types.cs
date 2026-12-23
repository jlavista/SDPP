using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sdpp;

/// <summary>A DNS TXT answer: the TXT strings and the DNSSEC <c>State</c> (<c>secure</c>, <c>insecure</c> or <c>indeterminate</c>).</summary>
public sealed record Answer(IReadOnlyList<string> Txt, string State)
{
    internal string[] Resolvers { get; init; } = [];
}

/// <summary>IANA root DS SHA-256 digest and inclusive RFC 9718 validity interval in Unix seconds.</summary>
public sealed record DnssecRootAnchor(string Digest, long ValidFrom, long? ValidUntil);

/// <summary>An accepted timestamp with its one-based token number and SHA-256 of the trust anchor DER.</summary>
public sealed record TimestampEvidence(int Token, bool Renewal, long Time, string Authority, string AnchorSha256,
    string TrustSource, string? TrustVersion);

/// <summary>
/// RFC 3161 evidence for one record. <c>Status</c> is <c>absent</c>, <c>not checked</c>, <c>untrusted</c> or <c>trusted</c>
/// (at least one direct token passes). <c>TrustedTime</c> is the original time (earliest passing direct token, Unix
/// seconds) issued by <c>Authority</c>; <c>RenewedTime</c> is the latest passing renewal, issued by
/// <c>RenewedAuthority</c>; <c>RenewBefore</c> is the earliest certificate <c>notAfter</c> in the validated path of the
/// latest passing token (advisory); <c>Warnings</c> lists ignored tokens.
/// </summary>
public sealed record TimeEvidence(string Status, int Tokens, long? TrustedTime, string? Authority, long? RenewedTime,
    string? RenewedAuthority, long? RenewBefore, IReadOnlyList<string> Warnings)
{
    public decimal? AccuracyMs { get; init; }
    public IReadOnlyList<TimestampEvidence> Proofs { get; init; } = Array.Empty<TimestampEvidence>();
}

/// <summary>A validated RFC 3161 token: the TSA's genTime (Unix seconds), the TSA signer's subject and the earliest <c>notAfter</c> in its path.</summary>
public sealed record TimestampProof(long Time, string Authority, long NotAfter)
{
    public string AnchorSha256 { get; init; } = "";
    public string TrustSource { get; init; } = "user-supplied";
    public string? TrustVersion { get; init; }
    public decimal? AccuracyMs { get; init; }
    /// <summary>The exact genTime, used to compare a renewal with the token it covers.</summary>
    internal DateTimeOffset GenTime { get; init; }
}

/// <summary>Result of <see cref="Sdpp.SignFile"/>: <c>Mode</c> is <c>embedded</c> or <c>detached</c>.</summary>
public sealed record SignResult(string Mode, string? Format, byte[] File, byte[]? Sidecar);

/// <summary>An embedded-signature container: the binding, the signed bytes C and the SDPP payload (null if unsigned).</summary>
public sealed record Extracted(string Format, byte[] Content, byte[]? Payload);

/// <summary>A parsed SDPP record line. <c>Unsigned</c> is R, the signed text through <c>b=</c>.</summary>
public sealed record Record(string Algorithm, string Domain, string Selector, byte[] PublicKey, long Time, byte[] Digest,
    byte[] Signature, string? Source, IReadOnlyList<string> TimestampTokens, string Unsigned)
{
    /// <summary>
    /// Every unsigned evidence field after <c>b=</c>, as (name, value) in wire order, including <c>tst</c>, <c>dns</c>,
    /// <c>kh</c> and unknown names (kept, otherwise ignored).
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>> Evidence { get; init; } = Array.Empty<KeyValuePair<string, string>>();
}

/// <summary>Offline verification of one record (SHA-512 digest and ML-DSA signature only; no domain authorization).</summary>
public sealed record OfflineResult(string? Domain, string? Selector, long? Time, string? Algorithm, bool Valid, string Reason);

/// <summary>Verification status of one record; <c>Algorithm</c> is null when the record could not be parsed.</summary>
public sealed record Result(string Status, string Reason, string? Domain = null, string? Selector = null, string? Algorithm = null,
    long? Time = null, TimeEvidence? TimeEvidence = null)
{
    /// <summary>The <c>na</c> retirement cutoff (Unix seconds) of the live key record, when one parsed and has <c>na</c>.</summary>
    public long? KeyNotAfter { get; init; }
    public IReadOnlyList<string> Resolvers { get; init; } = [];
    public WitnessReport? PublicRecord { get; init; }
    public IReadOnlyList<Witness> Witnesses => PublicRecord?.Witnesses ?? [];
    public long? FirstSeen => PublicRecord?.FirstSeen;
    public long? OnRecordSince => PublicRecord?.OnRecordSince;
    public long? Threshold => PublicRecord?.Threshold;
    public int? MinWitnesses => PublicRecord?.MinWitnesses;
    public string? Path => Status switch
    {
        Sdpp.VerifiedDnssec => "dnssec", Sdpp.VerifiedDns => "dns", Sdpp.VerifiedPublicRecord => "dns+public-record",
        Sdpp.VerifiedDnsHttps => "dns+https", _ => null
    };
}

/// <summary>
/// Outcome of <see cref="Sdpp.Verify"/>. <c>Binding</c> is <c>detached</c> when a sidecar is given or the file is not a
/// supported format; otherwise it is the file's detected format, also when the file carries no signature or its embedded
/// block is malformed or outside the profile.
/// </summary>
public sealed record Report(string Binding, IReadOnlyList<Result> Records, int KeyLookups, int HttpsLookups)
{
    public string? DnssecValidation { get; init; }
    public string? Resolver { get; init; }

    public VerificationSummary Summary(string? expectedDomain = null)
    {
        if (expectedDomain is not null) Sdpp.DnsName(expectedDomain, "a");
        var states = Records.Select(r => r.Status switch
        {
            Sdpp.VerifiedDnssec or Sdpp.VerifiedDnsHttps or Sdpp.VerifiedDns or Sdpp.VerifiedPublicRecord => "Verified",
            Sdpp.Invalid or Sdpp.Revoked => "Not verified",
            Sdpp.Unsigned => "No signature",
            _ => "Could not check"
        }).ToArray();
        var groups = Records.Select((r, i) => (r.Domain, Index: i)).GroupBy(row => row.Domain)
            .Select(g => new DomainGroup(g.Key, g.Select(row => row.Index).ToArray()))
            .OrderBy(g => g.Records.Min(i => Records[i].Status switch
            {
                Sdpp.VerifiedDnssec or Sdpp.VerifiedDnsHttps or Sdpp.VerifiedDns or Sdpp.VerifiedPublicRecord => 0,
                Sdpp.Revoked => 1,
                Sdpp.Invalid => 2,
                _ => 3
            })).ToArray();
        return new(states, groups, Sdpp.IsVerified(this), expectedDomain is null ? null :
            groups.Any(g => g.Domain == expectedDomain && g.Records.Any(i => states[i] == "Verified")),
            expectedDomain is null ? null : groups.Any(g => g.Domain == expectedDomain),
            Records.Select(r => r.Status).Distinct().Skip(1).Any());
    }
}

public sealed record DomainGroup(string? Domain, IReadOnlyList<int> Records);
public sealed record VerificationSummary(IReadOnlyList<string> States, IReadOnlyList<DomainGroup> Domains,
    bool AllRecordsVerified, bool? ExpectedDomainVerified, bool? ExpectedDomainPresent, bool MixedResults);

/// <summary>
/// RFC 3161 TSA trust anchors. Strings and byte arrays convert implicitly: the string <c>"public"</c> selects the
/// built-in <see cref="Sdpp.PublicTsaRootsPem"/> bundle; any other string or byte array is parsed as a PEM bundle.
/// </summary>
public sealed class TsaRoots
{
    internal TsaRoots(IReadOnlyList<X509Certificate2> certificates, bool builtIn = false)
    {
        Certificates = Array.AsReadOnly(certificates.ToArray());
        BuiltIn = builtIn;
    }

    internal bool BuiltIn { get; }

    /// <summary>The root certificates.</summary>
    public IReadOnlyList<X509Certificate2> Certificates { get; }

    /// <summary>The built-in public TSA roots.</summary>
    public static TsaRoots Public => Timestamps.LoadRoots(PublicTsaRoots.Pem, builtIn: true);

    /// <summary>Parse a PEM bundle (error if empty).</summary>
    public static TsaRoots FromPem(string pem) => Timestamps.LoadRoots(pem);

    /// <summary>Parse a PEM bundle (error if empty).</summary>
    public static TsaRoots FromPem(byte[] pem) => Timestamps.LoadRoots(B.Latin1.GetString(pem));

    /// <summary>Use already-loaded certificates (error if empty).</summary>
    public static TsaRoots FromCertificates(IEnumerable<X509Certificate2> certificates)
    {
        var list = certificates.ToList();
        if (list.Count == 0) throw new SdppException("No TSA trust anchor supplied");
        return new TsaRoots(list);
    }

    /// <summary><c>"public"</c> or a PEM bundle.</summary>
    public static implicit operator TsaRoots(string value) => value == "public" ? Public : FromPem(value);

    /// <summary>A PEM bundle.</summary>
    public static implicit operator TsaRoots(byte[] pem) => FromPem(pem);
}

/// <summary>
/// One parsed key history entry (API.md section 6). <c>Unsigned</c> is U, the line up to <c>; pb=</c>, else up to
/// <c>; ob=</c>, else the whole line; <c>Event</c> is <c>add</c>, <c>retire</c> or <c>revoke</c>; <c>KeyFingerprint</c> is
/// the decoded <c>ph</c>; <c>Prev</c> and <c>Endorsement</c> are the decoded <c>prev</c> and <c>ob</c>; <c>Endorser</c> is
/// <c>es</c>; <c>PublicKey</c> (<c>p</c>) is present on <c>add</c> only.
/// </summary>
public sealed record HistoryEntry(string Line, string Unsigned, string Event, string Domain, string Selector, string Algorithm,
    byte[] KeyFingerprint, long Time, long? NotAfter, bool Root, byte[]? Prev, string? Endorser, byte[]? PublicKey,
    byte[]? Endorsement)
{
    /// <summary>SHA-512 of the exact line: what the next entry's <c>prev</c> and a record's <c>kh</c> commit to.</summary>
    public byte[] Digest => SHA512.HashData(Encoding.ASCII.GetBytes(Line));
}

/// <summary>
/// A selector's key as the key history records it. <c>Added</c> and <c>Revoked</c> are entry indexes; <c>EndorsedBy</c> is
/// the endorser of its <c>add</c>; <c>Anchor</c> is the index of the unendorsed entry its endorsements trace back to (0
/// unless continuity broke); <c>NotAfter</c> is the retirement cutoff from its <c>add</c> or <c>retire</c>.
/// </summary>
public sealed record HistoryKey(string Selector, string Algorithm, byte[] KeyFingerprint, byte[] PublicKey, bool Root, int Added,
    string? EndorsedBy, int Anchor, long? NotAfter = null, int? Revoked = null);

/// <summary>
/// A key history finding: <c>Level</c> is <c>error</c>, <c>warning</c> or <c>note</c>; <c>Index</c> is the entry (or null);
/// <c>Selector</c> is set only by <see cref="Sdpp.CompareHistoryDns"/>. The wording of <c>Text</c> is free; compare
/// <c>Code</c>.
/// </summary>
public sealed record HistoryFinding(int? Index, string Level, string Code, string Text, string? Selector = null);

/// <summary>
/// The result of <see cref="Sdpp.VerifyHistory"/>: the entries accepted before any error, the keys they define (by selector,
/// in order of addition) and the findings, in order. <c>Valid</c> is false when any finding is an error.
/// </summary>
public sealed class HistoryReport
{
    internal HistoryReport(string domain)
    {
        Domain = domain;
        Entries = EntryList.AsReadOnly();
        Keys = new ReadOnlyDictionary<string, HistoryKey>(KeyMap);
        Findings = FindingList.AsReadOnly();
    }

    internal List<HistoryEntry> EntryList { get; } = new();
    internal OrderedDictionary<string, HistoryKey> KeyMap { get; } = new(StringComparer.Ordinal);
    internal List<HistoryFinding> FindingList { get; } = new();

    /// <summary>The domain checked.</summary>
    public string Domain { get; }

    /// <summary>The entries accepted, in order.</summary>
    public IReadOnlyList<HistoryEntry> Entries { get; }

    /// <summary>The keys by selector, in order of addition.</summary>
    public IReadOnlyDictionary<string, HistoryKey> Keys { get; }

    /// <summary>Errors, warnings and notes, in order; at most one error, which ends the check.</summary>
    public IReadOnlyList<HistoryFinding> Findings { get; }

    /// <summary>True when no finding is an error.</summary>
    public bool Valid => Error is null;

    /// <summary>The first error finding, or null.</summary>
    public HistoryFinding? Error => FindingList.FirstOrDefault(f => f.Level == "error");
}
