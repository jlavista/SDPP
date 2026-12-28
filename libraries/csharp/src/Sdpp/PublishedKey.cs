using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Sdpp;

/// <summary>
/// Internally consistent public file metadata, not evidence of authorization or key ownership.
/// Only a .pub file has <c>PublicKeyBase64</c>; its <c>Ph</c> is computed from the decoded key.
/// Empty <c>Ph</c> denotes a revocation; its filename and URL are unknown without the prior digest.
/// </summary>
public sealed record PublishedKey(string Domain, string Selector, string Algorithm, string Ph, long? NotAfter,
    string? PublicKeyBase64)
{
    internal enum Source { Offline, Archive, Confirmation }

    public bool Revoked => Ph.Length == 0;
    public string? Filename => Revoked ? null : Sdpp.KeyFileStem(Ph) + (PublicKeyBase64 is null ? ".txt" : ".pub");
    public string? Url => Revoked ? null : PublicKeyBase64 is null
        ? Sdpp.HttpsKeyUrl(Domain, Selector, Ph) : Sdpp.PublicKeyUrl(Domain, Selector, Ph);

    private static readonly Regex FilePattern = new(
        @"\Av=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=([a-z][a-z0-9-]{0,31}); " +
        @"(?:ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?|p=([A-Za-z0-9+/=]+))\z",
        RegexOptions.CultureInvariant);

    internal static PublishedKey Parse(byte[] body, Source source)
    {
        const string malformed = "Malformed SDPP public key file";
        if (body is null || body.Length > (source == Source.Offline ? 4096 : Core.MaxHttpsBody)) throw new SdppFormatException(malformed);
        var end = body.Length;
        if (end > 0 && body[end - 1] == '\n')
        {
            end--;
            if (source == Source.Confirmation && end > 0 && body[end - 1] == '\r') end--;
        }
        var m = FilePattern.Match(Encoding.ASCII.GetString(body, 0, end));
        if (!m.Success) throw new SdppFormatException(malformed);
        var (domain, selector, algorithm) = (m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value);
        var ph = m.Groups[4].Value;
        long? na = m.Groups[5].Success ? long.Parse(m.Groups[5].Value, CultureInfo.InvariantCulture) : null;
        var raw = m.Groups[6].Success ? m.Groups[6].Value : null;
        if (raw is null)
        {
            if (body.Length > Core.MaxHttpsBody || na > Core.MaxTime) throw new SdppFormatException(malformed);
        }
        else if (source != Source.Offline) throw new SdppFormatException(malformed);
        try
        {
            Core.Owner(domain, selector);
            if (raw is not null) ph = Sdpp.KeyFingerprint(Core.Decode64(raw, Alg.Require(algorithm).PublicKeySize));
            else if (ph.Length > 0) Core.Decode64(ph, 64);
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
