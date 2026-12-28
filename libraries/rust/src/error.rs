use std::fmt;

/// Every failure reported by the library. The variant mirrors the exception class used by the
/// Python reference implementation; `Display` prints only the message, like Python's `str(exc)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed record, framing, Base64, domain or source URI (`core.FormatError`).
    Format(String),
    /// A well-framed record with a future SDPP version, or a well-formed record whose signature algorithm this
    /// library does not implement (`core.Unsupported`) — `Unable to verify`.
    Unsupported(String),
    /// A malformed, duplicated or misplaced embedded SDPP block (`embed.EmbedError`) — `Invalid`.
    Embed(String),
    /// The file is not a supported container or is outside its strict profile (`embed.UnsupportedContainer`).
    UnsupportedContainer(String),
    /// A signed file whose content is outside the binding's profile (`embed.UnsupportedProfile`) — `Unable to verify`.
    UnsupportedProfile(String),
    /// Key discovery failed (`core.DiscoveryError`).
    Discovery(String),
    /// A well-formed publisher file names a different signing domain.
    DomainMismatch,
    /// A well-formed publisher file names a different DNS selector.
    SelectorMismatch,
    /// The full public key fingerprint differs, even if the filenames coincide.
    KeyHashMismatch,
    /// The advertised algorithm differs from the expected algorithm.
    KeyAlgorithmMismatch,
    /// The requested basename does not match the digest and file type.
    KeyFilenameMismatch,
    /// DNS explicitly revokes the selector (`core.Revoked`).
    Revoked(String),
    /// Unusable RFC 3161 evidence (`core.EvidenceError`).
    Evidence(String),
    /// A private key could not be loaded or exported.
    Key(String),
    /// An argument is invalid (Python `ValueError`).
    InvalidArgument(String),
    /// A network request failed (outside DNS/HTTPS key discovery).
    Network(String),
    /// A file-system operation failed.
    Io(String),
}

impl Error {
    /// The message, without the variant name.
    pub fn message(&self) -> &str {
        match self {
            Error::DomainMismatch => "Public key file domain mismatch",
            Error::SelectorMismatch => "Public key file selector mismatch",
            Error::KeyHashMismatch => "Public key file hash mismatch (ph)",
            Error::KeyAlgorithmMismatch => "Public key file algorithm mismatch",
            Error::KeyFilenameMismatch => "Public key filename mismatch",
            Error::Format(m)
            | Error::Unsupported(m)
            | Error::Embed(m)
            | Error::UnsupportedContainer(m)
            | Error::UnsupportedProfile(m)
            | Error::Discovery(m)
            | Error::Revoked(m)
            | Error::Evidence(m)
            | Error::Key(m)
            | Error::InvalidArgument(m)
            | Error::Network(m)
            | Error::Io(m) => m,
        }
    }

    /// True for the Python `FormatError` family (format, embed, container and profile errors).
    pub fn is_format(&self) -> bool {
        matches!(
            self,
            Error::Format(_)
                | Error::Embed(_)
                | Error::UnsupportedContainer(_)
                | Error::UnsupportedProfile(_)
        )
    }

    /// True for the Python `DiscoveryError` family (discovery and revocation errors).
    pub fn is_discovery(&self) -> bool {
        matches!(
            self,
            Error::Discovery(_) | Error::Revoked(_) | Error::DomainMismatch | Error::SelectorMismatch
                | Error::KeyHashMismatch | Error::KeyAlgorithmMismatch | Error::KeyFilenameMismatch
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
