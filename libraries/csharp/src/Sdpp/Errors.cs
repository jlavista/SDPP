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

/// <summary>A well-framed record with a future SDPP version (status <c>Unable to verify</c>).</summary>
public class SdppUnsupportedException : SdppException
{
    public SdppUnsupportedException(string message) : base(message) { }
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

/// <summary>The file is not a supported container, or is outside the structural profile for its binding.</summary>
public sealed class SdppUnsupportedContainerException : SdppFormatException
{
    public SdppUnsupportedContainerException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Key discovery failed (DNS, DoH or publisher HTTPS). Hooks passed to <see cref="Sdpp.Verify"/> throw this to report a failure.</summary>
public class SdppDiscoveryException : SdppException
{
    public SdppDiscoveryException(string message) : base(message) { }
    public SdppDiscoveryException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>DNS explicitly revokes the selector (empty <c>p=</c>).</summary>
public sealed class SdppRevokedException : SdppDiscoveryException
{
    public SdppRevokedException(string message) : base(message) { }
}

/// <summary>RFC 3161 timestamp evidence is malformed, untrusted or does not match.</summary>
public sealed class SdppEvidenceException : SdppException
{
    public SdppEvidenceException(string message) : base(message) { }
    public SdppEvidenceException(string message, Exception? inner) : base(message, inner) { }
}
