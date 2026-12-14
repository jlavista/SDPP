namespace Sdpp;

/// <summary>Base class for every error raised by the SDPP library.</summary>
public class SdppException : Exception
{
    public SdppException(string message) : base(message) { }
    public SdppException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>Malformed input: a record, sidecar, key, domain, URI or file structure that SDPP rejects (status <c>Invalid</c>).</summary>
public class SdppFormatException : SdppException
{
    public SdppFormatException(string message) : base(message) { }
    public SdppFormatException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>
/// Something this library cannot do: a well-framed record with a future SDPP version
/// (<see cref="SdppUnsupportedVersionException"/>), a well-formed version 1 record naming an algorithm it does not
/// implement (<see cref="SdppUnsupportedAlgorithmException"/>) — status <c>Unable to verify</c>, never <c>Invalid</c> —
/// or the <c>deterministic</c> signing option, which .NET's hedged-only ML-DSA cannot provide.
/// </summary>
public class SdppUnsupportedException : SdppException
{
    public SdppUnsupportedException(string message) : base(message) { }
    public SdppUnsupportedException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>A well-framed record with a future SDPP version (<c>v=2</c> and later).</summary>
public sealed class SdppUnsupportedVersionException : SdppUnsupportedException
{
    public SdppUnsupportedVersionException(string message) : base(message) { }
}

/// <summary>A well-formed version 1 record whose <c>a=</c> names an algorithm this library does not implement.</summary>
public sealed class SdppUnsupportedAlgorithmException : SdppUnsupportedException
{
    public SdppUnsupportedAlgorithmException(string message, string algorithm) : base(message) => Algorithm = algorithm;

    /// <summary>The record's <c>a=</c> value.</summary>
    public string Algorithm { get; }
}

/// <summary>
/// ML-DSA is not available on this platform (<c>System.Security.Cryptography.MLDsa.IsSupported</c> is false). .NET 10
/// implements ML-DSA with Windows CNG on Windows versions that provide it and with OpenSSL 3.5 or later on Linux;
/// macOS is not supported.
/// </summary>
public sealed class SdppPlatformException : SdppException
{
    public SdppPlatformException(string message) : base(message) { }
}

/// <summary>A file carries an SDPP block that is malformed, duplicated or misplaced (status <c>Invalid</c>).</summary>
public class SdppEmbedException : SdppFormatException
{
    public SdppEmbedException(string message) : base(message) { }
    public SdppEmbedException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>A signed file's content is outside its binding's supported profile (status <c>Unable to verify</c>).</summary>
public sealed class SdppUnsupportedProfileException : SdppEmbedException
{
    public SdppUnsupportedProfileException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>The file is not a supported container, is outside the structural profile for its binding, or the payload does not fit it.</summary>
public sealed class SdppUnsupportedContainerException : SdppFormatException
{
    public SdppUnsupportedContainerException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>
/// A malformed key history entry or history, or a broken chain rule (API.md section 6, <c>HistoryError</c>):
/// <see cref="Code"/> names the rule (<c>malformed</c>, <c>broken-chain</c>, <c>needs-root</c>, ...) and
/// <see cref="Index"/> is the 0-based entry index, or null.
/// </summary>
public sealed class SdppHistoryException : SdppFormatException
{
    public SdppHistoryException(string message, string code = "malformed", int? index = null, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
        Index = index;
    }

    /// <summary>The rule that failed, for example <c>malformed</c>, <c>not-active</c> or <c>bad-genesis</c>.</summary>
    public string Code { get; }

    /// <summary>The 0-based entry index, or null.</summary>
    public int? Index { get; }
}

/// <summary>Key discovery failed (DNS, DoH or publisher HTTPS). Hooks passed to <see cref="Sdpp.Verify"/> throw this to report a failure.</summary>
public class SdppDiscoveryException : SdppException
{
    public SdppDiscoveryException(string message) : base(message) { }
    public SdppDiscoveryException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>RFC 3161 timestamp evidence is malformed, untrusted, uses an unsupported token algorithm or does not match.</summary>
public sealed class SdppEvidenceException : SdppException
{
    public SdppEvidenceException(string message) : base(message) { }
    public SdppEvidenceException(string message, Exception? inner) : base(message, inner) { }
}
