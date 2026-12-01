//! Record grammar, signing, strict Ed25519 verification and the verification procedure
//! (a port of `python/sdpp/core.py`).

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey};
use regex::Regex;
use sha2::{Digest, Sha256, Sha512};

use crate::error::{Error, Result};

pub const MAX_RECORD: usize = 32768;
pub const MAX_SIDECAR: usize = 32 * (MAX_RECORD + 1);
pub const MAX_LOOKUPS: u32 = 8;
pub const KEY_PREFIX: &str = "v=SDPP1; k=ed25519; p=";

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);
const LENIENT_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const URL_NO_PAD: GeneralPurpose =
    GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new().with_encode_padding(false));

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid regex"))
}

/// Standard padded Base64.
pub fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Strict canonical Base64 decoding (`core.decode64`).
pub fn decode64(value: &str, size: Option<usize>) -> Result<Vec<u8>> {
    let raw = LENIENT.decode(value).map_err(|_| Error::Format("Invalid Base64".into()))?;
    if size.is_some_and(|s| raw.len() != s) || b64(&raw) != value {
        return Err(Error::Format("Wrong length or noncanonical Base64".into()));
    }
    Ok(raw)
}

fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// `<selector>._sdpp.<domain>` after validating the domain and selector (`core.owner`).
pub fn owner(domain: &str, selector: &str) -> Result<String> {
    let labels: Vec<&str> = domain.split('.').collect();
    let name = format!("{selector}._sdpp.{domain}");
    if labels.len() < 2
        || !std::iter::once(selector).chain(labels.iter().copied()).all(is_label)
        || name.chars().count() > 253
    {
        return Err(Error::Format("Invalid domain or selector".into()));
    }
    let tld = labels[labels.len() - 1];
    let numeric = tld.bytes().all(|c| c.is_ascii_digit())
        || (tld.starts_with("0x") && tld[2..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    if numeric {
        return Err(Error::Format("Signing domain cannot be a numeric host".into()));
    }
    if labels.iter().any(|s| s.starts_with("xn--")) {
        check_idna(domain)?;
    }
    Ok(name)
}

fn check_idna(domain: &str) -> Result<()> {
    use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
    let uts = Uts46::new();
    let (unicode, decoded) = uts.to_unicode(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Check);
    if decoded.is_err() {
        return Err(Error::Format("Invalid IDNA domain".into()));
    }
    match uts.to_ascii(unicode.as_bytes(), AsciiDenyList::STD3, Hyphens::Check, DnsLength::Verify) {
        Ok(ascii) if ascii == domain => Ok(()),
        Ok(_) => Err(Error::Format("Noncanonical IDNA domain".into())),
        Err(_) => Err(Error::Format("Invalid IDNA domain".into())),
    }
}

fn is_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(c: u8) -> bool {
    matches!(c, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
}

/// True if every byte is allowed by `extra` or is unreserved, a sub-delimiter or a valid `%XX`.
fn rfc3986_chars(s: &[u8], extra: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'%' {
            if i + 2 >= s.len() {
                return false;
            }
            if !(s[i + 1].is_ascii_hexdigit() && s[i + 2].is_ascii_hexdigit()) {
                return false;
            }
            i += 3;
            continue;
        }
        if !(is_unreserved(c) || is_sub_delim(c) || extra.contains(&c)) {
            return false;
        }
        i += 1;
    }
    true
}

fn valid_ip_literal(inner: &str) -> bool {
    if let Some(rest) = inner.strip_prefix(['v', 'V']) {
        let Some(dot) = rest.find('.') else { return false };
        let (hex, tail) = (&rest[..dot], &rest[dot + 1..]);
        return !hex.is_empty()
            && hex.bytes().all(|c| c.is_ascii_hexdigit())
            && !tail.is_empty()
            && tail.bytes().all(|c| is_unreserved(c) || is_sub_delim(c) || c == b':');
    }
    inner.parse::<std::net::Ipv6Addr>().is_ok()
}

fn rfc3986_uri(uri: &str) -> bool {
    let Some(colon) = uri.find(':') else { return false };
    let scheme = uri[..colon].as_bytes();
    if scheme.is_empty()
        || !scheme[0].is_ascii_alphabetic()
        || !scheme.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    {
        return false;
    }
    let mut rest = &uri[colon + 1..];
    let mut fragment = None;
    if let Some(h) = rest.find('#') {
        fragment = Some(&rest[h + 1..]);
        rest = &rest[..h];
    }
    let mut query = None;
    if let Some(q) = rest.find('?') {
        query = Some(&rest[q + 1..]);
        rest = &rest[..q];
    }
    let path;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        let authority = &after[..end];
        path = &after[end..];
        let hostport = match authority.rfind('@') {
            Some(at) => {
                if !rfc3986_chars(authority[..at].as_bytes(), b":") {
                    return false;
                }
                &authority[at + 1..]
            }
            None => authority,
        };
        let port;
        if let Some(inner) = hostport.strip_prefix('[') {
            let Some(close) = inner.find(']') else { return false };
            if !valid_ip_literal(&inner[..close]) {
                return false;
            }
            let tail = &inner[close + 1..];
            if tail.is_empty() {
                port = "";
            } else if let Some(p) = tail.strip_prefix(':') {
                port = p;
            } else {
                return false;
            }
        } else {
            let (host, p) = match hostport.find(':') {
                Some(i) => (&hostport[..i], &hostport[i + 1..]),
                None => (hostport, ""),
            };
            if !rfc3986_chars(host.as_bytes(), b"") {
                return false;
            }
            port = p;
        }
        if !port.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
    } else {
        path = rest;
    }
    rfc3986_chars(path.as_bytes(), b":@/")
        && query.map_or(true, |q| rfc3986_chars(q.as_bytes(), b":@/?"))
        && fragment.map_or(true, |f| rfc3986_chars(f.as_bytes(), b":@/?"))
}

/// Mirrors the relevant parts of Python's `urllib.parse.urlsplit`: (scheme, netloc, hostname).
fn urlsplit(uri: &str) -> Result<(String, String, Option<String>), ()> {
    let mut scheme = String::new();
    let mut url = uri;
    if let Some(i) = uri.find(':') {
        let cand = &uri[..i];
        if i > 0
            && cand.as_bytes()[0].is_ascii_alphabetic()
            && cand.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            scheme = cand.to_ascii_lowercase();
            url = &uri[i + 1..];
        }
    }
    let mut netloc = String::new();
    if let Some(after) = url.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = after[..end].to_string();
        if netloc.contains('[') != netloc.contains(']') {
            return Err(());
        }
        if let Some((_, bracketed)) = netloc.split_once('[') {
            let host = bracketed.split_once(']').map(|x| x.0).unwrap_or(bracketed);
            if let Some(rest) = host.strip_prefix('v') {
                let ok = match rest.split_once('.') {
                    Some((hex, tail)) => !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit()) && !tail.is_empty(),
                    None => false,
                };
                if !ok {
                    return Err(());
                }
            } else if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(());
            }
        }
    }
    let hostinfo = netloc.rsplit_once('@').map(|x| x.1).unwrap_or(&netloc);
    let hostname = match hostinfo.split_once('[') {
        Some((_, bracketed)) => bracketed.split_once(']').map(|x| x.0).unwrap_or(bracketed).to_string(),
        None => hostinfo.split_once(':').map(|x| x.0).unwrap_or(hostinfo).to_string(),
    };
    let hostname = if hostname.is_empty() { None } else { Some(hostname.to_lowercase()) };
    Ok((scheme, netloc, hostname))
}

/// Validates an absolute HTTP(S) source URI without userinfo (`core.check_source`).
pub fn check_source(uri: &str) -> Result<()> {
    let Ok((scheme, netloc, hostname)) = urlsplit(uri) else {
        return Err(Error::Format("Invalid source URI".into()));
    };
    let valid = uri.bytes().all(|c| (b'!'..=b'~').contains(&c))
        && uri.is_ascii()
        && rfc3986_uri(uri)
        && (scheme == "http" || scheme == "https")
        && hostname.is_some()
        && !netloc.contains('@');
    if !valid {
        return Err(Error::Format("Expected an absolute HTTP(S) source URI without userinfo".into()));
    }
    Ok(())
}

/// A parsed SDPP record line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub domain: String,
    pub selector: String,
    /// Raw 32-byte Ed25519 public key (`p=`).
    pub public_key: Vec<u8>,
    /// Signing time in Unix seconds (`t=`).
    pub time: u64,
    /// SHA-256 content digest (`bh=`).
    pub digest: Vec<u8>,
    /// 64-byte Ed25519 signature (`b=`).
    pub signature: Vec<u8>,
    /// Decoded publisher-declared source URI (`u=`), if any.
    pub source: Option<String>,
    /// Base64 RFC 3161 tokens (`tst=`), in order.
    pub timestamp_tokens: Vec<String>,
    /// The signing input text, through `b=`.
    pub unsigned: String,
}

/// Strict record grammar (`core.parse`).
pub fn parse(line: &str) -> Result<Record> {
    static VERSION: OnceLock<Regex> = OnceLock::new();
    static RECORD: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    if line.chars().count() > MAX_RECORD {
        return Err(Error::Format("Record exceeds 32768 octets".into()));
    }
    let version = re(&VERSION, r"\Av=([1-9][0-9]{0,3})(?:; [ -~]+)?\z")
        .captures(line)
        .ok_or_else(|| Error::Format("Malformed version envelope".into()))?;
    if &version[1] != "1" {
        return Err(Error::Unsupported("Unsupported SDPP version".into()));
    }
    let mut parts = line.split("; tst=");
    let signed = parts.next().unwrap_or("");
    let tokens: Vec<String> = parts.map(str::to_string).collect();
    let record = re(
        &RECORD,
        r"\Av=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)\z",
    );
    let token_re = re(&TOKEN, r"\A[!-:<-~]+\z");
    let caps = match record.captures(signed) {
        Some(c) if tokens.iter().all(|t| token_re.is_match(t)) => c,
        _ => return Err(Error::Format("Malformed SDPP record".into())),
    };
    let domain = caps[1].to_string();
    let selector = caps[2].to_string();
    owner(&domain, &selector)?;
    let time: u64 = caps[4].parse().map_err(|_| Error::Format("Timestamp out of range".into()))?;
    if time > 253402300799 {
        return Err(Error::Format("Timestamp out of range".into()));
    }
    let mut source = None;
    if let Some(url) = caps.get(5) {
        let url = url.as_str();
        let raw = LENIENT_URL
            .decode(url)
            .map_err(|_| Error::Format("Invalid source URI encoding".into()))?;
        if URL_NO_PAD.encode(&raw) != url {
            return Err(Error::Format("Noncanonical source URI encoding".into()));
        }
        if !raw.is_ascii() {
            return Err(Error::Format("Invalid source URI encoding".into()));
        }
        let text = String::from_utf8(raw).map_err(|_| Error::Format("Invalid source URI encoding".into()))?;
        check_source(&text)?;
        source = Some(text);
    }
    let public_key = decode64(&caps[3], Some(32))?;
    let digest = decode64(&caps[6], Some(32))?;
    let sig = &caps[7];
    let signature = decode64(sig, Some(64))?;
    Ok(Record {
        domain,
        selector,
        public_key,
        time,
        digest,
        signature,
        source,
        timestamp_tokens: tokens,
        unsigned: signed[..signed.len() - sig.len()].to_string(),
    })
}

/// True if `binding` is a valid binding identifier.
pub fn valid_binding(binding: &str) -> bool {
    static BINDING: OnceLock<Regex> = OnceLock::new();
    re(&BINDING, r"\A[a-z][a-z0-9-]{0,31}\z").is_match(binding)
}

/// The 32-byte Ed25519 message: SHA-256 of `SDPP1\0<binding>\0<unsigned>` (`core.message`).
pub fn message(unsigned: &str, binding: &str) -> Result<[u8; 32]> {
    if !valid_binding(binding) {
        return Err(Error::InvalidArgument("Invalid binding identifier".into()));
    }
    let mut h = Sha256::new();
    h.update(b"SDPP1\0");
    h.update(binding.as_bytes());
    h.update(b"\0");
    h.update(unsigned.as_bytes());
    Ok(h.finalize().into())
}

/// One canonical record line without LF (`core.sign_line`).
pub fn sign_line(
    digest: &[u8],
    key: &SigningKey,
    domain: &str,
    selector: &str,
    timestamp: u64,
    source: Option<&str>,
    binding: &str,
) -> Result<String> {
    owner(domain, selector)?;
    let mut url = String::new();
    if let Some(s) = source {
        check_source(s)?;
        url = format!("; u={}", URL_NO_PAD.encode(s.as_bytes()));
    }
    let p = b64(key.verifying_key().as_bytes());
    let unsigned = format!(
        "v=1; a=ed25519-sha256; d={domain}; s={selector}; p={p}; t={timestamp}{url}; bh={}; b=",
        b64(digest)
    );
    let sig = key.sign(&message(&unsigned, binding)?);
    let line = format!("{unsigned}{}", b64(&sig.to_bytes()));
    parse(&line)?;
    Ok(line)
}

fn canonical_point(point: &[u8]) -> Option<EdwardsPoint> {
    let bytes: [u8; 32] = point.try_into().ok()?;
    let decoded = CompressedEdwardsY(bytes).decompress()?;
    (decoded.compress().to_bytes() == bytes).then_some(decoded)
}

/// Canonical encoding and not of small order (`core.valid_key`).
pub fn valid_key(key: &[u8]) -> bool {
    canonical_point(key).is_some_and(|p| !p.is_small_order())
}

/// Strict Ed25519 verification (`core.strict_verify`): canonical A and R, neither of small order,
/// S < L, and the cofactorless equation.
pub fn strict_verify(key: &[u8], signature: &[u8], msg: &[u8]) -> bool {
    if !valid_key(key) || signature.len() != 64 || !valid_key(&signature[..32]) {
        return false;
    }
    let s_bytes: [u8; 32] = signature[32..].try_into().expect("32 bytes");
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
        return false;
    };
    let a = canonical_point(key).expect("checked");
    let mut h = Sha512::new();
    h.update(&signature[..32]);
    h.update(key);
    h.update(msg);
    let k = Scalar::from_hash(h);
    let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s);
    r.compress().to_bytes() == signature[..32]
}

/// The key in a DNS TXT RRset (`core.key_from_txt`).
pub fn key_from_txt(records: &[String]) -> Result<Vec<u8>> {
    static CAND: OnceLock<Regex> = OnceLock::new();
    let cand = re(&CAND, r"\Av=SDPP1(?:;|\n?\z)");
    let candidates: Vec<&String> = records.iter().filter(|s| cand.is_match(s)).collect();
    if candidates.len() != 1 {
        return Err(Error::Discovery("Expected exactly one SDPP key record".into()));
    }
    let text = candidates[0];
    let Some(rest) = text.strip_prefix(KEY_PREFIX) else {
        return Err(Error::Discovery("Malformed DNS key record".into()));
    };
    if rest.is_empty() {
        return Err(Error::Revoked("DNS explicitly revokes this selector (empty p=)".into()));
    }
    let key = decode64(rest, Some(32)).map_err(|_| Error::Discovery("Malformed DNS public key".into()))?;
    if !valid_key(&key) {
        return Err(Error::Discovery("Invalid DNS public key".into()));
    }
    Ok(key)
}

/// The key in a publisher HTTPS body (`core.key_from_https`).
pub fn key_from_https(body: &[u8]) -> Result<Vec<u8>> {
    let text = if let Some(t) = body.strip_suffix(b"\r\n") {
        t
    } else {
        body.strip_suffix(b"\n").unwrap_or(body)
    };
    let err = || Error::Discovery("Invalid publisher HTTPS public key".into());
    let s = std::str::from_utf8(text).ok().filter(|s| s.is_ascii()).ok_or_else(err)?;
    decode64(s, Some(32)).map_err(|_| err())
}

/// DNSSEC state of a TXT answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsState {
    /// The validating resolver set the AD bit.
    Secure,
    /// A proven unsigned delegation.
    Insecure,
    /// Neither secure nor proven insecure.
    Indeterminate,
}

impl DnsState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsState::Secure => "secure",
            DnsState::Insecure => "insecure",
            DnsState::Indeterminate => "indeterminate",
        }
    }
}

/// A DNS TXT lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub txt: Vec<String>,
    pub state: DnsState,
}

/// Status of the RFC 3161 time evidence of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeStatus {
    Absent,
    NotChecked,
    Untrusted,
    Trusted,
}

impl TimeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimeStatus::Absent => "absent",
            TimeStatus::NotChecked => "not checked",
            TimeStatus::Untrusted => "untrusted",
            TimeStatus::Trusted => "trusted",
        }
    }
}

/// Time evidence of one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeEvidence {
    pub status: TimeStatus,
    /// Number of `tst=` tokens on the record.
    pub tokens: usize,
    /// Earliest trusted genTime (Unix seconds).
    pub trusted_time: Option<i64>,
    /// Subject of the TSA that produced `trusted_time`.
    pub authority: Option<String>,
}

/// Verification status of one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    VerifiedDnssec,
    VerifiedDnsHttps,
    Invalid,
    Revoked,
    UnableToVerify,
    Unsigned,
}

impl Status {
    /// The exact status text (for example `Verified (DNSSEC)`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::VerifiedDnssec => "Verified (DNSSEC)",
            Status::VerifiedDnsHttps => "Verified (DNS + HTTPS)",
            Status::Invalid => "Invalid",
            Status::Revoked => "Revoked",
            Status::UnableToVerify => "Unable to verify",
            Status::Unsigned => "Unsigned",
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Status::VerifiedDnssec | Status::VerifiedDnsHttps)
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The verification result of one record (`core.Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordResult {
    pub status: Status,
    pub reason: String,
    pub domain: Option<String>,
    pub selector: Option<String>,
    pub time: Option<u64>,
    pub time_evidence: Option<TimeEvidence>,
}

impl RecordResult {
    pub(crate) fn bare(status: Status, reason: impl Into<String>) -> Self {
        RecordResult { status, reason: reason.into(), domain: None, selector: None, time: None, time_evidence: None }
    }
}

/// A verification report (`core.Report` plus the binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `detached` or the embedded format's binding identifier.
    pub binding: String,
    pub records: Vec<RecordResult>,
    pub key_lookups: u32,
    pub https_lookups: u32,
}

/// Strict detached framing (`core.split_sidecar`).
pub fn split_sidecar(sidecar: &[u8]) -> Result<Vec<Vec<u8>>> {
    let err = || Error::Format("Invalid detached framing".into());
    if sidecar.is_empty() || sidecar.len() > MAX_SIDECAR || !sidecar.ends_with(b"\n") {
        return Err(err());
    }
    let lines: Vec<Vec<u8>> = sidecar[..sidecar.len() - 1].split(|c| *c == b'\n').map(<[u8]>::to_vec).collect();
    if lines.len() > 32
        || !lines.iter().all(|l| !l.is_empty() && l.len() <= MAX_RECORD && l.iter().all(|c| (b' '..=b'~').contains(c)))
    {
        return Err(err());
    }
    Ok(lines)
}

pub(crate) type Validator<'a> = &'a dyn Fn(&[u8], &[u8]) -> Result<(i64, String)>;

fn check_time(record: &Record, validate: Option<Validator>) -> TimeEvidence {
    let n = record.timestamp_tokens.len();
    if n == 0 {
        return TimeEvidence { status: TimeStatus::Absent, tokens: 0, trusted_time: None, authority: None };
    }
    let Some(validate) = validate else {
        return TimeEvidence { status: TimeStatus::NotChecked, tokens: n, trusted_time: None, authority: None };
    };
    let mut best: Option<(i64, String)> = None;
    let mut seen = std::collections::HashSet::new();
    for token in &record.timestamp_tokens {
        if !seen.insert(token) {
            continue;
        }
        let Ok(raw) = decode64(token, None) else { continue };
        let Ok(proof) = validate(&raw, &record.signature) else { continue };
        if best.as_ref().map_or(true, |b| proof.0 < b.0) {
            best = Some(proof);
        }
    }
    match best {
        Some((t, a)) => TimeEvidence { status: TimeStatus::Trusted, tokens: n, trusted_time: Some(t), authority: Some(a) },
        None => TimeEvidence { status: TimeStatus::Untrusted, tokens: n, trusted_time: None, authority: None },
    }
}

fn discovery(err: Error) -> Error {
    match err {
        Error::Discovery(_) | Error::Revoked(_) => err,
        other => Error::Discovery(other.message().to_string()),
    }
}

/// The verification procedure (`core.verify`).
pub(crate) fn verify_records(
    digest: &[u8],
    sidecar: Option<&[u8]>,
    resolve: &mut dyn FnMut(&str) -> Result<Answer>,
    confirm: &mut dyn FnMut(&str, &str) -> Result<Vec<u8>>,
    validate: Option<Validator>,
    binding: &str,
) -> Report {
    let mut report = Report { binding: binding.to_string(), records: vec![], key_lookups: 0, https_lookups: 0 };
    let Some(sidecar) = sidecar else {
        let reason = if binding == "detached" { "No detached signature supplied" } else { "No embedded signature found" };
        report.records.push(RecordResult::bare(Status::Unsigned, reason));
        return report;
    };
    let lines = match split_sidecar(sidecar) {
        Ok(l) => l,
        Err(e) => {
            report.records.push(RecordResult::bare(Status::Invalid, e.message()));
            return report;
        }
    };
    let mut answers: HashMap<String, Result<Answer>> = HashMap::new();
    let mut confirmations: HashMap<String, Result<Vec<u8>>> = HashMap::new();
    for line in lines {
        let record = match parse(std::str::from_utf8(&line).unwrap_or("")) {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, Error::Unsupported(_)) { Status::UnableToVerify } else { Status::Invalid };
                report.records.push(RecordResult::bare(status, e.message()));
                continue;
            }
        };
        let meta = |status: Status, reason: &str, evidence: Option<TimeEvidence>| RecordResult {
            status,
            reason: reason.to_string(),
            domain: Some(record.domain.clone()),
            selector: Some(record.selector.clone()),
            time: Some(record.time),
            time_evidence: evidence,
        };
        if digest != record.digest.as_slice() {
            report.records.push(meta(Status::Invalid, "Content digest mismatch", None));
            continue;
        }
        let msg = match message(&record.unsigned, binding) {
            Ok(m) => m,
            Err(e) => {
                report.records.push(meta(Status::Invalid, e.message(), None));
                continue;
            }
        };
        if !strict_verify(&record.public_key, &record.signature, &msg) {
            report.records.push(meta(Status::Invalid, "Signature does not match the enclosed key", None));
            continue;
        }
        let evidence = check_time(&record, validate);
        let name = owner(&record.domain, &record.selector).expect("validated by parse");
        let outcome: Result<RecordResult> = (|| {
            if !answers.contains_key(&name) {
                if report.key_lookups >= MAX_LOOKUPS {
                    return Err(Error::Discovery("Lookup limit reached".into()));
                }
                report.key_lookups += 1;
                let answer = resolve(&name).map_err(discovery);
                answers.insert(name.clone(), answer);
            }
            let answer = answers[&name].clone()?;
            if answer.state == DnsState::Indeterminate {
                return Err(Error::Discovery("DNSSEC state is indeterminate; no publisher lookup".into()));
            }
            let key = key_from_txt(&answer.txt)?;
            if key != record.public_key {
                return Err(Error::Discovery("DNS key disagrees with the enclosed key".into()));
            }
            if answer.state == DnsState::Secure {
                return Ok(meta(
                    Status::VerifiedDnssec,
                    "Enclosed key matches DNSSEC-authenticated TXT",
                    Some(evidence.clone()),
                ));
            }
            if !confirmations.contains_key(&name) {
                report.https_lookups += 1;
                let public = confirm(&record.domain, &record.selector).map_err(discovery);
                confirmations.insert(name.clone(), public);
            }
            let public = confirmations[&name].clone()?;
            if public != key {
                return Err(Error::Discovery("Publisher HTTPS key disagrees with DNS and the enclosed key".into()));
            }
            Ok(meta(Status::VerifiedDnsHttps, "Enclosed key matches DNS TXT and publisher HTTPS", Some(evidence.clone())))
        })();
        report.records.push(match outcome {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, Error::Revoked(_)) { Status::Revoked } else { Status::UnableToVerify };
                meta(status, e.message(), Some(evidence.clone()))
            }
        });
    }
    report
}
