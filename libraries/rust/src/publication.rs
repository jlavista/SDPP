//! Self-identifying publisher files. DNS retains its own shorter wire grammar.

use crate::core::{b64, decode64, key_record, owner, LATEST_TIME, MAX_HTTPS_BODY};
use crate::{keys, mldsa::Algorithm, Error, Result};
use regex::Regex;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::sync::LazyLock;

/// Maximum size of the publisher JSON, including the terminal LF.
pub const MAX_PUBLIC_KEY_FILE: usize = MAX_HTTPS_BODY;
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
    Ok(format!("{DIRECTORY}{}.json", key_file_stem(ph)?))
}

/// `https://<domain>/.well-known/sdpp/<hash-stem>.json`.
pub fn https_key_url(domain: &str, selector: &str, ph: &str) -> Result<String> {
    Ok(format!("https://{domain}{}", https_path(domain, selector, ph)?))
}

/// Alias of [`https_key_url`].
pub fn public_key_url(domain: &str, selector: &str, ph: &str) -> Result<String> {
    https_key_url(domain, selector, ph)
}

fn cutoff(not_after: Option<u64>, prefix: &str) -> Result<String> {
    match not_after {
        None => Ok(String::new()),
        Some(na) if na <= LATEST_TIME => Ok(format!("{prefix}{na}")),
        Some(_) => Err(Error::InvalidArgument(format!("na is a Unix time from 0 to {LATEST_TIME}"))),
    }
}

pub(crate) fn key_fields(algorithm: &str, ph: &str, not_after: Option<u64>) -> Result<String> {
    Ok(format!("a={algorithm}; ph={ph}{}", cutoff(not_after, "; na=")?))
}

fn header(domain: &str, selector: &str, algorithm: &str) -> Result<String> {
    owner(domain, selector)?;
    Ok(format!(r#"{{"v":"SDPP1","d":"{domain}","s":"{selector}","a":"{algorithm}","#))
}

/// Canonical JSON at [`https_key_url`], including the public key, any retirement cutoff and one LF.
pub fn https_key_file(public: &[u8], domain: &str, selector: &str, not_after: Option<u64>) -> Result<String> {
    let prefix = header(domain, selector, keys::public_algorithm(public)?.name())?;
    let na = cutoff(not_after, ",\"na\":")?;
    Ok(format!("{prefix}\"p\":\"{}\",\"ph\":\"{}\"{na}}}\n", b64(public), b64(&key_digest(public))))
}

/// Convert a canonical DNS revocation into JSON for the saved original fingerprint.
/// Active DNS records lack the public key; use [`https_key_file`] for those.
pub fn https_record_file(domain: &str, selector: &str, ph: &str, dns_line: &str) -> Result<String> {
    let digest = decode_ph(ph)?;
    let key = key_record(&[dns_line.into()]).map_err(|_| malformed())?;
    if let Some(actual) = key.fingerprint {
        if actual != digest {
            return Err(Error::KeyHashMismatch);
        }
        return Err(Error::InvalidArgument("Active JSON requires public key bytes; use https_key_file".into()));
    }
    let prefix = header(domain, selector, keys::algorithm_named(&key.algorithm)?.name())?;
    Ok(format!("{prefix}\"ph\":\"\"}}\n"))
}

/// Alias of [`https_key_file`] without a retirement cutoff.
pub fn public_key_file(public: &[u8], domain: &str, selector: &str) -> Result<String> {
    https_key_file(public, domain, selector, None)
}

/// A structurally consistent publisher file, not proof of domain authorization or key ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileInfo {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    /// Full canonical Base64 SHA-512 fingerprint checked against `p`. Empty for a revocation.
    pub ph: String,
    pub not_after: Option<u64>,
    /// Present for every active key.
    pub public_key: Option<Vec<u8>>,
    /// Empty for a revocation: the original digest cannot be recovered from the tombstone.
    pub filename: String,
    /// Empty for a revocation.
    pub url: String,
}

fn malformed() -> Error {
    Error::Format("Malformed SDPP public key file".into())
}

/// An unknown algorithm or tombstone may conflict at the original URL, never authorize a new key.
pub(crate) fn capture_matches(body: &[u8], expected: &str) -> Result<bool> {
    parse_file(body, true)?;
    Ok(body == expected.as_bytes())
}

/// Read canonical publisher JSON with exactly one LF. A revocation retains its labels but
/// has empty `ph`, `filename` and `url`. `Ok` means internal consistency only; no network or trust.
pub fn inspect_key_file(body: &[u8]) -> Result<KeyFileInfo> {
    parse_file(body, false)
}

fn parse_file(body: &[u8], archive: bool) -> Result<KeyFileInfo> {
    static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(concat!(
        r#"\A\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"([a-z][a-z0-9-]{0,31})","#,
        r#"(?:"ph":""|"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?)\}\n\z"#,
    )).unwrap());
    if body.len() > MAX_HTTPS_BODY {
        return Err(malformed());
    }
    let text = std::str::from_utf8(body).map_err(|_| malformed())?;
    let fields = FILE.captures(text).ok_or_else(malformed)?;
    let (domain, selector, algorithm) = (&fields[1], &fields[2], &fields[3]);
    owner(domain, selector).map_err(|_| malformed())?;
    let alg = Algorithm::from_name(algorithm);
    if alg.is_none() && !archive {
        return Err(malformed());
    }
    let not_after = match fields.get(6) {
        None => None,
        Some(na) => Some(na.as_str().parse::<u64>().ok().filter(|n| *n <= LATEST_TIME).ok_or_else(malformed)?),
    };
    let (public_key, ph, filename, url) = if let Some(raw) = fields.get(4) {
        let public = decode64(raw.as_str(), alg.map(Algorithm::public_key_len)).map_err(|_| malformed())?;
        let digest = key_digest(&public);
        let ph = b64(&digest);
        if ph != fields[5] {
            return Err(malformed());
        }
        let filename = format!("{}.json", stem(&digest));
        let url = format!("https://{domain}{DIRECTORY}{filename}");
        (Some(public), ph, filename, url)
    } else {
        (None, String::new(), String::new(), String::new())
    };
    Ok(KeyFileInfo {
        domain: domain.into(), selector: selector.into(), algorithm: algorithm.into(), ph,
        not_after, public_key, filename, url,
    })
}

impl KeyFileInfo {
    /// An empty `ph` is a revocation marker, not proof of a DNS revocation.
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
    let info = inspect_key_file(body)?;
    info.check_identity(domain, selector, algorithm, ph)?;
    Ok(info)
}

fn inspect_lookup(
    body: &[u8], domain: &str, selector: &str, algorithm: Option<&str>, ph: &str,
) -> Result<KeyFileInfo> {
    let info = inspect_key_file(body)?;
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
/// Only canonical publisher JSON with one LF is accepted.
pub fn lookup_https_key(domain: &str, selector: &str, algorithm: Option<&str>, ph: &str) -> Result<KeyFileInfo> {
    if let Some(name) = algorithm {
        keys::algorithm_named(name)?;
    }
    let body = crate::doh::fetch_https_key(domain, selector, ph)?;
    inspect_lookup(&body, domain, selector, algorithm, ph)
}

/// Preflight existing and proposed file bodies together before writing. A domain and stem can name
/// just one selector, algorithm, key, full digest and cutoff.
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
        if seen.get(&slot).is_some_and(|old| old != &info) {
            return Err(Error::InvalidArgument(format!("Conflicting key publications for {}/{}", slot.0, slot.1)));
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
        let public = [0xfb; 2592];
        let ph = b64(&key_digest(&public));
        let marker = https_record_file("example.org", "key1", &ph, "v=SDPP1; a=mldsa87; ph=").unwrap();
        let active = https_key_file(&public, "example.org", "key1", None).unwrap();
        let inspect = |body: &str| inspect_lookup(body.as_bytes(), "example.org", "key1", Some("mldsa87"), &ph);
        let info = inspect(&marker).unwrap();
        assert!(info.revoked() && info.filename.is_empty() && info.url.is_empty());
        assert_eq!(info, inspect_key_file(marker.as_bytes()).unwrap());
        assert!(check_https(marker.as_bytes(), "example.org", "key1", Some("mldsa87"), &ph).is_err());
        assert_eq!(inspect(&active).unwrap().ph, ph);
        for body in [&marker, &active] {
            for ending in ["", "\r\n", "\n\n"] {
                let bad = body.replace('\n', ending);
                assert!(inspect(&bad).is_err());
                assert!(check_https(bad.as_bytes(), "example.org", "key1", None, &ph).is_err());
            }
        }
        assert!(inspect(&marker.replace('}', ",\"na\":0}")).is_err());
        assert_eq!(inspect(&marker.replace("example.org", "example.net")), Err(Error::DomainMismatch));
        assert_eq!(inspect(&marker.replace("key1", "key2")), Err(Error::SelectorMismatch));
        assert_eq!(inspect(&marker.replace("mldsa87", "mldsa65")), Err(Error::KeyAlgorithmMismatch));
        assert_eq!(inspect(&https_key_file(&[1; 2592], "example.org", "key1", None).unwrap()), Err(Error::KeyHashMismatch));
    }

    #[test]
    fn archive_conflicts_do_not_require_algorithm_support() {
        let marker = "{\"v\":\"SDPP1\",\"d\":\"example.org\",\"s\":\"key1\",\"a\":\"mldsa99\",\"ph\":\"\"}\n";
        let active = marker.replace("\"ph\":\"\"", &format!("\"p\":\"+/8=\",\"ph\":\"{}\"", b64(&key_digest(&[251, 255]))));
        let expected = https_key_file(&[1; 2592], "example.org", "key1", None).unwrap();
        assert!(!capture_matches(marker.as_bytes(), &expected).unwrap());
        assert!(!capture_matches(active.as_bytes(), &expected).unwrap());
        let large = [0; 2952];
        let full = marker.replace("\"ph\":\"\"", &format!("\"p\":\"{}\",\"ph\":\"{}\"", b64(&large), b64(&key_digest(&large))));
        assert_eq!(full.len(), 4096);
        assert!(!capture_matches(full.as_bytes(), &expected).unwrap());
        assert!(capture_matches(full.replace("example.org", "xexample.org").as_bytes(), &expected).is_err());
        for bad in [marker.replace("mldsa99", "99"), active.replace("+/8=", "+/9="), active.replace("+/8=", "AAAA"),
            active.replace("+/8=", ""), active.replace("mldsa99", "mldsa65")] {
            assert!(capture_matches(bad.as_bytes(), &expected).is_err());
        }
        assert!(inspect_key_file(active.as_bytes()).is_err());
    }

    #[test]
    fn synthetic_encoding_and_reconstruction() {
        let digest = key_digest(b"abc");
        let ph = "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==";
        assert_eq!(b64(&digest), ph);
        assert_eq!(stem(&digest), "3wxt-limt-mf5l-vtcb-one2");
        assert_eq!(key_file_stem(ph).unwrap(), stem(&digest));
        assert_eq!(https_key_url("example.com", "key1", ph).unwrap(),
            "https://example.com/.well-known/sdpp/3wxt-limt-mf5l-vtcb-one2.json");
    }
}
