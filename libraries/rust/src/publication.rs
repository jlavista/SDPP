//! Self-identifying publisher files. DNS retains its own shorter wire grammar.

use crate::core::{b64, decode64, key_record, owner, KeyRecord, LATEST_TIME, MAX_HTTPS_BODY};
use crate::{keys, Error, Result};
use sha2::{Digest, Sha512};
use std::collections::HashMap;

/// Maximum size of a labeled `.pub` file, including its line end.
pub const MAX_PUBLIC_KEY_FILE: usize = 4096;
const DIRECTORY: &str = "/.well-known/sdpp/";

/// Hash only FIPS 204 `pkEncode` bytes (rho || t1): 1952 for ML-DSA-65, 2592 for ML-DSA-87.
pub(crate) fn key_digest(public: &[u8]) -> [u8; 64] {
    Sha512::digest(public).into()
}

pub(crate) fn decode_ph(ph: &str) -> Result<[u8; 64]> {
    let malformed = || Error::Format("Malformed SHA-512 key fingerprint (ph)".into());
    if ph.len() != 88 {
        return Err(malformed());
    }
    decode64(ph, None).map_err(|_| malformed())?.try_into().map_err(|_| malformed())
}

fn stem(digest: &[u8; 64]) -> String {
    const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(24);
    // Each symbol reads five bits, MSB first. The last stops halfway through byte 13.
    for symbol in 0..20 {
        if symbol != 0 && symbol % 4 == 0 {
            out.push('-');
        }
        let bit = symbol * 5;
        let pair = u16::from_be_bytes([digest[bit / 8], digest[bit / 8 + 1]]);
        out.push(BASE32[((pair >> (11 - bit % 8)) & 31) as usize] as char);
    }
    out
}

/// The first 100 bits of the full, canonical Base64 `ph`, in five lowercase RFC 4648 Base32 groups.
/// A lookup identifier only; never a substitute for the full digest or DNS selector.
pub fn key_file_stem(ph: &str) -> Result<String> {
    Ok(stem(&decode_ph(ph)?))
}

pub(crate) fn https_path(domain: &str, selector: &str, ph: &str) -> Result<String> {
    owner(domain, selector)?;
    Ok(format!("{DIRECTORY}{}.txt", key_file_stem(ph)?))
}

/// `https://<domain>/.well-known/sdpp/<hash-stem>.txt`.
pub fn https_key_url(domain: &str, selector: &str, ph: &str) -> Result<String> {
    Ok(format!("https://{domain}{}", https_path(domain, selector, ph)?))
}

/// `https://<domain>/.well-known/sdpp/<hash-stem>.pub`.
pub fn public_key_url(domain: &str, selector: &str, ph: &str) -> Result<String> {
    owner(domain, selector)?;
    Ok(format!("https://{domain}{DIRECTORY}{}.pub", key_file_stem(ph)?))
}

pub(crate) fn key_fields(algorithm: &str, ph: &str, not_after: Option<u64>) -> Result<String> {
    let fields = format!("a={algorithm}; ph={ph}");
    match not_after {
        None => Ok(fields),
        Some(na) if na <= LATEST_TIME => Ok(format!("{fields}; na={na}")),
        Some(_) => Err(Error::InvalidArgument(format!("na is a Unix time from 0 to {LATEST_TIME}"))),
    }
}

pub(crate) fn https_line(domain: &str, selector: &str, algorithm: &str, ph: &str, na: Option<u64>) -> Result<String> {
    let fields = key_fields(algorithm, ph, na)?;
    Ok(format!("v=SDPP1; d={domain}; s={selector}; {fields}"))
}

/// The labeled fingerprint record at [`https_key_url`], including any retirement cutoff and one LF.
pub fn https_key_file(public: &[u8], domain: &str, selector: &str, not_after: Option<u64>) -> Result<String> {
    owner(domain, selector)?;
    let algorithm = keys::public_algorithm(public)?.name();
    let line = https_line(domain, selector, algorithm, &b64(&key_digest(public)), not_after)?;
    Ok(format!("{line}\n"))
}

/// Label an existing canonical DNS key line for the supplied full fingerprint. For a revocation,
/// `ph` must be the saved original fingerprint; an empty `ph=` cannot determine the publication URL.
pub fn https_record_file(domain: &str, selector: &str, ph: &str, dns_line: &str) -> Result<String> {
    owner(domain, selector)?;
    let digest = decode_ph(ph)?;
    let fields = dns_line.strip_prefix("v=SDPP1; ").ok_or_else(malformed)?;
    let key = parse_hash_fields(dns_line.len(), fields)?;
    if key.fingerprint.is_some_and(|actual| actual != digest) {
        return Err(Error::KeyHashMismatch);
    }
    Ok(format!("v=SDPP1; d={domain}; s={selector}; {fields}\n"))
}

/// The optional labeled raw-key file at [`public_key_url`]. Not a source of authorization.
pub fn public_key_file(public: &[u8], domain: &str, selector: &str) -> Result<String> {
    owner(domain, selector)?;
    let algorithm = keys::public_algorithm(public)?.name();
    Ok(format!("v=SDPP1; d={domain}; s={selector}; a={algorithm}; p={}\n", b64(public)))
}

/// A structurally consistent publisher file, not proof of domain authorization or key ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileInfo {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    /// Full canonical Base64 SHA-512 fingerprint, calculated from `p` for `.pub`. Empty for a revocation.
    pub ph: String,
    pub not_after: Option<u64>,
    /// Present only for `.pub`.
    pub public_key: Option<Vec<u8>>,
    /// Empty for a revocation: the original digest cannot be recovered from the tombstone.
    pub filename: String,
    /// Empty for a revocation.
    pub url: String,
}

fn malformed() -> Error {
    Error::Format("Malformed SDPP public key file".into())
}

fn split_file(body: &[u8], direct_https: bool) -> Result<(&str, &str, &str, &str)> {
    let limit = if direct_https { MAX_HTTPS_BODY } else { MAX_PUBLIC_KEY_FILE };
    if body.len() > limit {
        return Err(malformed());
    }
    let bytes = match body.strip_suffix(b"\n") {
        Some(line) if direct_https => line.strip_suffix(b"\r").unwrap_or(line),
        Some(line) => line,
        None => body,
    };
    let line = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let fields = line.strip_prefix("v=SDPP1; d=").ok_or_else(malformed)?;
    let (domain, rest) = fields.split_once("; s=").ok_or_else(malformed)?;
    let (selector, tail) = rest.split_once("; ").ok_or_else(malformed)?;
    owner(domain, selector).map_err(|_| malformed())?;
    Ok((line, domain, selector, tail))
}

fn parse_hash_fields(size: usize, fields: &str) -> Result<KeyRecord> {
    if size > MAX_HTTPS_BODY {
        return Err(malformed());
    }
    key_record(&[format!("v=SDPP1; {fields}")]).map_err(|_| malformed())
}

/// A labeled revocation is a conflict at an existing URL, never a source of a new filename.
pub(crate) fn capture_line(body: &[u8]) -> Result<&str> {
    let (line, _, _, fields) = split_file(body, false)?;
    parse_hash_fields(body.len(), fields)?;
    Ok(line)
}

/// Read a renamed `.txt` or `.pub` with no terminator or one LF. A revocation retains its labels but
/// has empty `ph`, `filename` and `url`. `Ok` means internal consistency only; no network or trust.
pub fn inspect_key_file(body: &[u8]) -> Result<KeyFileInfo> {
    parse_file(body, false)
}

fn parse_file(body: &[u8], direct_https: bool) -> Result<KeyFileInfo> {
    let (_, domain, selector, fields) = split_file(body, direct_https)?;
    let (algorithm, digest, not_after, public_key, extension) = if let Some((a, p)) = fields.split_once("; p=") {
        if direct_https {
            return Err(malformed());
        }
        let algorithm = a.strip_prefix("a=").ok_or_else(malformed)?;
        let public = decode64(p, None).map_err(|_| malformed())?;
        let actual = keys::public_algorithm(&public).map_err(|_| malformed())?;
        if algorithm != actual.name() {
            return Err(Error::Format("Public key file algorithm mismatch".into()));
        }
        (algorithm.to_string(), Some(key_digest(&public)), None, Some(public), "pub")
    } else {
        let key = parse_hash_fields(body.len(), fields)?;
        keys::algorithm_named(&key.algorithm).map_err(|_| malformed())?;
        (key.algorithm, key.fingerprint, key.not_after, None, "txt")
    };
    let (ph, filename, url) = match digest {
        Some(digest) => {
            let filename = format!("{}.{extension}", stem(&digest));
            let url = format!("https://{domain}{DIRECTORY}{filename}");
            (b64(&digest), filename, url)
        }
        None => (String::new(), String::new(), String::new()),
    };
    Ok(KeyFileInfo {
        domain: domain.into(), selector: selector.into(), algorithm, ph,
        not_after, public_key, filename, url,
    })
}

impl KeyFileInfo {
    /// An empty `ph=` is a revocation marker, not proof of a DNS revocation.
    pub fn revoked(&self) -> bool {
        self.ph.is_empty()
    }

    fn check_labels(&self, domain: &str, selector: &str, algorithm: Option<&str>) -> Result<()> {
        if self.domain != domain {
            return Err(Error::DomainMismatch);
        }
        if self.selector != selector {
            return Err(Error::SelectorMismatch);
        }
        if algorithm.is_some_and(|a| self.algorithm != a) {
            return Err(Error::KeyAlgorithmMismatch);
        }
        Ok(())
    }

    fn check_identity(&self, domain: &str, selector: &str, algorithm: Option<&str>, ph: &str) -> Result<()> {
        self.check_labels(domain, selector, algorithm)?;
        if self.revoked() || self.ph != ph {
            return Err(Error::KeyHashMismatch);
        }
        Ok(())
    }
}

/// Compare a publisher file with independently supplied expectations, including its original filename.
/// For a signature use its algorithm and [`crate::key_fingerprint`] of the enclosed key.
pub fn validate_key_file(
    body: &[u8], domain: &str, selector: &str, algorithm: &str, ph: &str, filename: &str,
) -> Result<KeyFileInfo> {
    owner(domain, selector)?;
    decode_ph(ph)?;
    let info = inspect_key_file(body)?;
    info.check_identity(domain, selector, Some(algorithm), ph)?;
    if info.filename != filename {
        return Err(Error::KeyFilenameMismatch);
    }
    Ok(info)
}

/// The transport constructs the request path from this same validated `ph`.
pub(crate) fn check_https(
    body: &[u8], domain: &str, selector: &str, algorithm: Option<&str>, ph: &str,
) -> Result<KeyFileInfo> {
    let info = parse_file(body, true)?;
    info.check_identity(domain, selector, algorithm, ph)?;
    Ok(info)
}

fn inspect_lookup(
    body: &[u8], domain: &str, selector: &str, algorithm: Option<&str>, ph: &str,
) -> Result<KeyFileInfo> {
    let info = inspect_key_file(body)?;
    if info.public_key.is_some() {
        return Err(malformed());
    }
    if info.revoked() {
        info.check_labels(domain, selector, algorithm)?;
    } else {
        info.check_identity(domain, selector, algorithm, ph)?;
    }
    Ok(info)
}

/// Explicit, independent publisher lookup using the original key or digest. This never consults DNS
/// TXT records, never confers trust, and is not an automatic fallback for verification.
/// A matching labeled tombstone returns [`KeyFileInfo::revoked`] metadata, not an active key.
/// Only a `.txt` record with no terminator or one LF is accepted.
pub fn lookup_https_key(domain: &str, selector: &str, algorithm: Option<&str>, ph: &str) -> Result<KeyFileInfo> {
    if let Some(name) = algorithm {
        keys::algorithm_named(name)?;
    }
    let body = crate::doh::fetch_https_key(domain, selector, ph)?;
    inspect_lookup(&body, domain, selector, algorithm, ph)
}

/// Preflight existing and proposed file bodies together before writing. A domain and stem can name
/// just one selector, algorithm and full digest. Matching `.pub` and `.txt` files can coexist.
pub fn check_key_publications<'a>(files: impl IntoIterator<Item = &'a [u8]>) -> Result<()> {
    let mut seen: HashMap<(String, String), KeyFileInfo> = HashMap::new();
    let mut owners = HashMap::new();
    for body in files {
        let info = inspect_key_file(body)?;
        if info.ph.is_empty() {
            return Err(Error::InvalidArgument("A revocation requires the saved original fingerprint".into()));
        }
        let slot = (info.domain.clone(), key_file_stem(&info.ph)?);
        let name = owner(&info.domain, &info.selector)?;
        if owners.insert(name.clone(), info.ph.clone()).is_some_and(|ph| ph != info.ph) {
            return Err(Error::InvalidArgument(format!("Selector reuse at {name}")));
        }
        if let Some(old) = seen.get(&slot) {
            if old.selector != info.selector || old.algorithm != info.algorithm || old.ph != info.ph
                || (old.public_key.is_none() && info.public_key.is_none() && old.not_after != info.not_after)
            {
                return Err(Error::InvalidArgument(format!("Conflicting key publications for {}/{}", slot.0, slot.1)));
            }
            if info.public_key.is_some() {
                continue;
            }
        }
        seen.insert(slot, info);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_lookup_checks_labels_without_treating_a_marker_as_an_active_key() {
        let ph = b64(&key_digest(b"original"));
        let marker = "v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=";
        let inspect = |body: &str| inspect_lookup(body.as_bytes(), "example.org", "key1", Some("mldsa87"), &ph);
        for ending in ["", "\n"] {
            let body = format!("{marker}{ending}");
            let info = inspect(&body).unwrap();
            assert!(info.revoked() && info.filename.is_empty() && info.url.is_empty());
            assert_eq!(info, inspect_key_file(body.as_bytes()).unwrap());
            assert!(check_https(body.as_bytes(), "example.org", "key1", Some("mldsa87"), &ph).is_err());
            assert_eq!(inspect(&format!("{marker}{ph}{ending}")).unwrap().ph, ph);
        }
        assert_eq!(inspect(&marker.replace("example.org", "example.net")), Err(Error::DomainMismatch));
        assert_eq!(inspect(&marker.replace("key1", "key2")), Err(Error::SelectorMismatch));
        assert_eq!(inspect(&marker.replace("mldsa87", "mldsa65")), Err(Error::KeyAlgorithmMismatch));
        assert_eq!(inspect(&format!("{marker}{}", b64(&key_digest(b"other")))), Err(Error::KeyHashMismatch));
        assert!(inspect(&format!("{marker}\r\n")).is_err());
        assert!(inspect(&format!("{marker}{ph}\r\n")).is_err());
        assert!(check_https(format!("{marker}{ph}\r\n").as_bytes(), "example.org", "key1", None, &ph).is_ok());
    }

    #[test]
    fn archive_conflicts_do_not_require_algorithm_support() {
        let line = "v=SDPP1; d=example.org; s=key1; a=mldsa99; ph=";
        assert_eq!(capture_line(line.as_bytes()).unwrap(), line);
        let active = format!("{line}{}", b64(&key_digest(b"abc")));
        assert_eq!(capture_line(active.as_bytes()).unwrap(), active);
        assert!(capture_line(line.replace("mldsa99", "99").as_bytes()).is_err());
        assert!(inspect_key_file(active.as_bytes()).is_err());
    }

    #[test]
    fn synthetic_encoding_and_reconstruction() {
        let digest = key_digest(b"abc");
        let ph = "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==";
        assert_eq!(b64(&digest), ph);
        assert_eq!(stem(&digest), "3wxt-limt-mf5l-vtcb-one2");
        assert_eq!(key_file_stem(ph).unwrap(), stem(&digest));
        let body = format!("v=SDPP1; d=example.com; s=key1; a=mldsa87; ph={ph}\n");
        let info = inspect_key_file(body.as_bytes()).unwrap();
        assert_eq!(info.filename, "3wxt-limt-mf5l-vtcb-one2.txt");
        assert_eq!(info.selector, "key1");
    }
}
