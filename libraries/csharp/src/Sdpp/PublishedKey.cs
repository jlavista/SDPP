using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// Internally consistent public file metadata, not evidence of authorization or key ownership.
/// Active JSON records include <c>PublicKeyBase64</c>; <c>Ph</c> is checked against the decoded key.
/// Empty <c>Ph</c> denotes a revocation; its filename and URL are unknown without the prior digest.
/// </summary>
public sealed record PublishedKey(string Domain, string Selector, string Algorithm, string Ph, long? NotAfter,
    string? PublicKeyBase64)
{
    internal enum Source { Offline, Archive, Confirmation }

    public bool Revoked => Ph.Length == 0;
    public string? Filename => Revoked ? null : Sdpp.KeyFileStem(Ph) + ".json";
    public string? Url => Revoked ? null : Sdpp.HttpsKeyUrl(Domain, Selector, Ph);

    private static readonly Regex FilePattern = new(
        """\A\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"([a-z][a-z0-9-]{0,31})",""" +
        """(?:"ph":""|"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?)\}\n\z""",
        RegexOptions.CultureInvariant);

    internal static PublishedKey Parse(byte[] body, Source source)
    {
        const string malformed = "Malformed SDPP public key file";
        if (body is null || body.Length > Core.MaxHttpsBody) throw new SdppFormatException(malformed);
        var m = FilePattern.Match(Encoding.ASCII.GetString(body));
        if (!m.Success) throw new SdppFormatException(malformed);
        var (domain, selector, algorithm) = (m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value);
        var raw = m.Groups[4].Success ? m.Groups[4].Value : null;
        var ph = m.Groups[5].Value;
        long? na = m.Groups[6].Success ? long.Parse(m.Groups[6].Value, CultureInfo.InvariantCulture) : null;
        var alg = Alg.ByName(algorithm);
        if ((alg is null && source != Source.Archive) || na > Core.MaxTime) throw new SdppFormatException(malformed);
        try
        {
            Core.Owner(domain, selector);
            if (raw is not null && Core.B64(Core.KeyDigest(Core.Decode64(raw, alg?.PublicKeySize))) != ph)
                throw new SdppFormatException(malformed);
        }
        catch (SdppFormatException ex) { throw new SdppFormatException(malformed, ex); }
        return new(domain, selector, algorithm, ph, na, raw);
    }

    internal void RequireActive()
    {
        if (Revoked) throw new SdppDiscoveryException("Public key file is a revocation, not an active key");
    }

    internal void Check(string domain, string selector, string algorithm, string ph, string filename)
    {
        Core.Owner(domain, selector);
        Core.Decode64(ph, 64);
        if (Domain != domain) throw new SdppDiscoveryException("Public key file domain mismatch");
        if (Selector != selector) throw new SdppDiscoveryException("Public key file selector mismatch");
        if (Algorithm != algorithm) throw new SdppDiscoveryException("Public key file algorithm mismatch");
        RequireActive();
        if (Ph != ph) throw new SdppDiscoveryException("Public key hash mismatch");
        if (Filename != filename) throw new SdppDiscoveryException("Public key filename mismatch");
    }
}
