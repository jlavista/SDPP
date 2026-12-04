using System.Security.Cryptography.X509Certificates;

namespace Sdpp;

/// <summary>A DNS TXT answer: the TXT strings and the DNSSEC <c>State</c> (<c>secure</c>, <c>insecure</c> or <c>indeterminate</c>).</summary>
public sealed record Answer(IReadOnlyList<string> Txt, string State);

/// <summary>
/// RFC 3161 evidence for one record. <c>Status</c> is <c>absent</c>, <c>not checked</c>, <c>untrusted</c> or <c>trusted</c>
/// (at least one direct token passes). <c>TrustedTime</c> is the original time (earliest passing direct token, Unix
/// seconds) issued by <c>Authority</c>; <c>RenewedTime</c> is the latest passing renewal, issued by
/// <c>RenewedAuthority</c>; <c>RenewBefore</c> is the earliest certificate <c>notAfter</c> in the validated path of the
/// latest passing token (advisory); <c>Warnings</c> lists ignored tokens.
/// </summary>
public sealed record TimeEvidence(string Status, int Tokens, long? TrustedTime, string? Authority, long? RenewedTime,
    string? RenewedAuthority, long? RenewBefore, IReadOnlyList<string> Warnings);

/// <summary>A validated RFC 3161 token: the TSA's genTime (Unix seconds), the TSA signer's subject and the earliest <c>notAfter</c> in its path.</summary>
public sealed record TimestampProof(long Time, string Authority, long NotAfter)
{
    /// <summary>The exact genTime, used to compare a renewal with the token it covers.</summary>
    internal DateTimeOffset GenTime { get; init; }
}

/// <summary>Result of <see cref="Sdpp.SignFile"/>: <c>Mode</c> is <c>embedded</c> or <c>detached</c>.</summary>
public sealed record SignResult(string Mode, string? Format, byte[] File, byte[]? Sidecar);

/// <summary>An embedded-signature container: the binding, the signed bytes C and the SDPP payload (null if unsigned).</summary>
public sealed record Extracted(string Format, byte[] Content, byte[]? Payload);

/// <summary>A parsed SDPP record line. <c>Unsigned</c> is R, the signed text through <c>b=</c>.</summary>
public sealed record Record(string Algorithm, string Domain, string Selector, byte[] PublicKey, long Time, byte[] Digest,
    byte[] Signature, string? Source, IReadOnlyList<string> TimestampTokens, string Unsigned);

/// <summary>Offline verification of one record (SHA-512 digest and ML-DSA signature only; no domain authorization).</summary>
public sealed record OfflineResult(string? Domain, string? Selector, long? Time, string? Algorithm, bool Valid, string Reason);

/// <summary>Verification status of one record; <c>Algorithm</c> is null when the record could not be parsed.</summary>
public sealed record Result(string Status, string Reason, string? Domain = null, string? Selector = null, string? Algorithm = null,
    long? Time = null, TimeEvidence? TimeEvidence = null);

/// <summary>
/// Outcome of <see cref="Sdpp.Verify"/>. <c>Binding</c> is <c>detached</c> when a sidecar is given or the file is not a
/// supported format; otherwise it is the file's detected format, also when the file carries no signature or its embedded
/// block is malformed or outside the profile.
/// </summary>
public sealed record Report(string Binding, IReadOnlyList<Result> Records, int KeyLookups, int HttpsLookups);

/// <summary>
/// RFC 3161 TSA trust anchors. Strings and byte arrays convert implicitly: the string <c>"public"</c> selects the
/// built-in <see cref="Sdpp.PublicTsaRootsPem"/> bundle; any other string or byte array is parsed as a PEM bundle.
/// </summary>
public sealed class TsaRoots
{
    internal TsaRoots(IReadOnlyList<X509Certificate2> certificates) => Certificates = certificates;

    /// <summary>The root certificates.</summary>
    public IReadOnlyList<X509Certificate2> Certificates { get; }

    /// <summary>The built-in public TSA roots.</summary>
    public static TsaRoots Public => Timestamps.LoadRoots(PublicTsaRoots.Pem);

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
