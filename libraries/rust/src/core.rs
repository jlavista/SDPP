//! Record grammar, signing input, key records and the verification procedure of draft-lavista-sdpp-00
//! (version 1: pure ML-DSA signatures, SHA-512 digests).

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use regex::Regex;
use sha2::{Digest, Sha512};

use crate::error::{Error, Result};
use crate::keys::PrivateKey;
use crate::mldsa::{self, Algorithm};
use crate::timestamps::ValidatedTimestamp;

/// Octets of the signed part, from `v=` through the end of the `b` value.
pub const MAX_SIGNED: usize = 65_536;
/// Octets of one record line, including every `tst` field and excluding the line end.
pub const MAX_LINE: usize = 131_072;
/// `tst` fields per record.
pub const MAX_TOKENS: usize = 4;
/// Unsigned evidence fields after `b` per record (`tst`, `dns`, `kh` and unknown names together).
pub const MAX_EVIDENCE: usize = 8;
/// `dns` evidence fields per record.
const MAX_DNS_EVIDENCE: usize = 1;
/// Names of the signed fields, which an evidence field may not use.
const SIGNED_NAMES: [&str; 9] = ["v", "a", "d", "s", "p", "t", "u", "bh", "b"];
/// Records per file.
pub const MAX_RECORDS: usize = 16;
/// Octets of SDPP data per file: every record line, its line end and the binding's framing.
pub const MAX_FILE_DATA: usize = 1_048_576;
/// Octets of the decoded `u` value.
pub const MAX_SOURCE: usize = 2_048;
/// Distinct DNS owner names looked up per file.
pub const MAX_LOOKUPS: usize = 16;
/// Octets of a publisher HTTPS key-record response.
pub const MAX_HTTPS_BODY: usize = 256;
/// The largest `t` value (9999-12-31T23:59:59Z).
pub const LATEST_TIME: u64 = 253_402_300_799;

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
    if labels.iter().any(|s| s.get(2..4) == Some("--") && !s.starts_with("xn--")) {
        return Err(Error::Format("Reserved domain label".into()));
    }
    if labels.iter().any(|s| s.starts_with("xn--")) {
        check_idna(domain)?;
    }
    Ok(name)
}

// UTS #46 checks joiners and bidi, but not the pinned repertoire or RFC 5892 CONTEXTO.
fn valid_ulabel(label: &str) -> bool {
    use crate::idna_data::BOUNDARIES;
    static GREEK: OnceLock<Regex> = OnceLock::new();
    static HEBREW: OnceLock<Regex> = OnceLock::new();
    static JAPANESE: OnceLock<Regex> = OnceLock::new();
    let mut arabic = false;
    let mut extended = false;
    for (i, c) in label.char_indices() {
        if BOUNDARIES.partition_point(|&n| n <= c as u32) % 2 == 0 {
            return false;
        }
        let before = &label[..i];
        let after = &label[i + c.len_utf8()..];
        match c as u32 {
            0xb7 if !before.ends_with('l') || !after.starts_with('l') => return false,
            0x375 if !re(&GREEK, r"^\p{Greek}").is_match(after) => return false,
            0x5f3 | 0x5f4 if !re(&HEBREW, r"\p{Hebrew}$").is_match(before) => return false,
            0x30fb if !re(&JAPANESE, r"[\p{Han}\p{Katakana}\p{Hiragana}]").is_match(label) => return false,
            0x660..=0x669 => arabic = true,
            0x6f0..=0x6f9 => extended = true,
            _ => {}
        }
    }
    !arabic || !extended
}

fn check_idna(domain: &str) -> Result<()> {
    use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
    let uts = Uts46::new();
    let (unicode, decoded) = uts.to_unicode(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Check);
    if decoded.is_err() || !unicode.split('.').all(valid_ulabel) {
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

/// Validates an absolute HTTP(S) source URI of at most 2048 octets without userinfo (`core.check_source`).
pub fn check_source(uri: &str) -> Result<()> {
    if uri.len() > MAX_SOURCE {
        return Err(Error::Format("Source URI exceeds 2048 octets".into()));
    }
    let Ok((scheme, netloc, hostname)) = urlsplit(uri) else {
        return Err(Error::Format("Invalid source URI".into()));
    };
    let valid = uri.bytes().all(|c| (b'!'..=b'~').contains(&c))
        && rfc3986_uri(uri)
        && (scheme == "http" || scheme == "https")
        && hostname.is_some()
        && !netloc.contains('@');
    if !valid {
        return Err(Error::Format("Expected an absolute HTTP(S) source URI without userinfo".into()));
    }
    Ok(())
}

/// A parsed SDPP version 1 record line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Signature algorithm (`a=`): `mldsa87` or `mldsa65`.
    pub algorithm: String,
    pub domain: String,
    pub selector: String,
    /// Raw ML-DSA public key (`p=`).
    pub public_key: Vec<u8>,
    /// Publisher-declared signing time in Unix seconds (`t=`).
    pub time: u64,
    /// SHA-512 content digest (`bh=`, 64 octets).
    pub digest: Vec<u8>,
    /// ML-DSA signature (`b=`).
    pub signature: Vec<u8>,
    /// Decoded publisher-declared source URI (`u=`), if any.
    pub source: Option<String>,
    /// Base64 RFC 3161 tokens (`tst=`), in order.
    pub timestamp_tokens: Vec<String>,
    /// The signed part through `; b=` (`R` of the signing input).
    pub unsigned: String,
    /// Every unsigned evidence field after `b`, as `(name, value)` in wire order, including `tst`, `dns`, `kh` and
    /// unknown names.
    pub evidence: Vec<(String, String)>,
}

/// A line matching the version 1 grammar; `known` is `None` for an algorithm this library does not implement.
pub(crate) struct Parsed {
    pub record: Record,
    pub known: Option<Algorithm>,
}

fn malformed(msg: impl Into<String>) -> Error {
    Error::Format(msg.into())
}

fn unsupported_algorithm(name: &str) -> Error {
    Error::Unsupported(format!("Unsupported signature algorithm '{name}'"))
}

/// Canonical Base64 with an exact decoded length when `size` is given.
fn binary_field(value: &str, size: Option<usize>, what: &str) -> Result<Vec<u8>> {
    let raw = decode64(value, None).map_err(|_| malformed(format!("Noncanonical Base64 in {what}")))?;
    match size {
        Some(n) if raw.len() != n => Err(malformed(format!("{what} must decode to {n} octets, not {}", raw.len()))),
        _ => Ok(raw),
    }
}

/// The signed part through the `b` value, and the `; `-separated unsigned evidence fields after it.
fn split_evidence(line: &str) -> (&str, Vec<&str>) {
    let tail = line.find("; b=").and_then(|marker| line[marker + 4..].find("; ").map(|i| marker + 4 + i));
    match tail {
        Some(i) => (&line[..i], line[i + 2..].split("; ").collect()),
        None => (line, vec![]),
    }
}

/// The evidence tail (`core._evidence_tail`): up to eight `name=value` fields, no name of a signed field, at most four
/// each of `tst` and `wit`, and one `dns`. Other names, including `kh`, are kept but not interpreted here.
fn evidence_fields(fields: &[&str]) -> Result<Vec<(String, String)>> {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    if fields.len() > MAX_EVIDENCE {
        return Err(malformed(format!("More than {MAX_EVIDENCE} evidence fields")));
    }
    let field_re = re(&FIELD, r"\A([a-z][a-z0-9-]{0,15})=([!-:<-~]+)\z");
    let mut evidence = Vec::with_capacity(fields.len());
    for field in fields {
        match field_re.captures(field) {
            Some(c) if !SIGNED_NAMES.contains(&&c[1]) => evidence.push((c[1].to_string(), c[2].to_string())),
            _ => return Err(malformed("Malformed evidence field")),
        }
    }
    let count = |name: &str| evidence.iter().filter(|(n, _)| n == name).count();
    if count("tst") > MAX_TOKENS {
        return Err(malformed(format!("More than {MAX_TOKENS} tst fields")));
    }
    if count("dns") > MAX_DNS_EVIDENCE {
        return Err(malformed("More than one dns field"));
    }
    if count("wit") > 4 {
        return Err(malformed("More than four wit fields"));
    }
    for (_, value) in evidence.iter().filter(|(name, _)| name == "wit") {
        crate::witness::pointer(value)?;
    }
    Ok(evidence)
}

/// The version envelope and the version 1 grammar and limits; an unknown algorithm is not an error here.
pub(crate) fn parse_any(line: &str) -> Result<Parsed> {
    static VERSION: OnceLock<Regex> = OnceLock::new();
    static RECORD: OnceLock<Regex> = OnceLock::new();
    if line.len() > MAX_LINE {
        return Err(malformed("Record line exceeds 131072 octets"));
    }
    if !line.bytes().all(|c| (b' '..=b'~').contains(&c)) {
        return Err(malformed("Record line is not printable ASCII"));
    }
    let version = re(&VERSION, r"\Av=([1-9][0-9]{0,3})(?:; [ -~]+)?\z")
        .captures(line)
        .ok_or_else(|| malformed("Malformed version envelope"))?;
    if &version[1] != "1" {
        return Err(Error::Unsupported(format!("Unsupported SDPP version {}", &version[1])));
    }
    let (signed, fields) = split_evidence(line);
    let caps = re(
        &RECORD,
        r"\Av=1; a=([a-z][a-z0-9-]{0,31}); d=([a-z0-9.-]+); s=([a-z0-9-]+); p=([A-Za-z0-9+/]+={0,2}); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/]{86}==); b=([A-Za-z0-9+/]+={0,2})\z",
    )
    .captures(signed)
    .ok_or_else(|| malformed("Malformed SDPP record"))?;
    if signed.len() > MAX_SIGNED {
        return Err(malformed("Signed part exceeds 65536 octets"));
    }
    let evidence = evidence_fields(&fields)?;
    let tokens: Vec<String> = evidence.iter().filter(|(name, _)| name == "tst").map(|(_, v)| v.clone()).collect();
    let domain = caps[2].to_string();
    let selector = caps[3].to_string();
    owner(&domain, &selector)?;
    let time: u64 = caps[5].parse().map_err(|_| malformed("Timestamp out of range"))?;
    if time > LATEST_TIME {
        return Err(malformed("Timestamp out of range"));
    }
    let mut source = None;
    if let Some(url) = caps.get(6) {
        let url = url.as_str();
        let raw = LENIENT_URL.decode(url).map_err(|_| malformed("Invalid source URI encoding"))?;
        if URL_NO_PAD.encode(&raw) != url {
            return Err(malformed("Noncanonical source URI encoding"));
        }
        if raw.len() > MAX_SOURCE {
            return Err(malformed("Source URI exceeds 2048 octets"));
        }
        let text = String::from_utf8(raw).ok().filter(|t| t.is_ascii());
        let text = text.ok_or_else(|| malformed("Invalid source URI encoding"))?;
        check_source(&text)?;
        source = Some(text);
    }
    let digest = binary_field(&caps[7], Some(64), "bh")?;
    let known = Algorithm::from_name(&caps[1]);
    let public_key = binary_field(&caps[4], known.map(Algorithm::public_key_len), "p")?;
    let sig = &caps[8];
    let signature = binary_field(sig, known.map(Algorithm::signature_len), "b")?;
    Ok(Parsed {
        record: Record {
            algorithm: caps[1].to_string(),
            domain,
            selector,
            public_key,
            time,
            digest,
            signature,
            source,
            timestamp_tokens: tokens,
            unsigned: signed[..signed.len() - sig.len()].to_string(),
            evidence,
        },
        known,
    })
}

/// Strict record grammar (`core.parse`): a future version or an algorithm this library does not implement is
/// [`Error::Unsupported`]; anything else malformed is [`Error::Format`].
pub fn parse(line: &str) -> Result<Record> {
    let parsed = parse_any(line)?;
    match parsed.known {
        Some(_) => Ok(parsed.record),
        None => Err(unsupported_algorithm(&parsed.record.algorithm)),
    }
}

/// True if `binding` is a valid binding identifier.
pub fn valid_binding(binding: &str) -> bool {
    static BINDING: OnceLock<Regex> = OnceLock::new();
    re(&BINDING, r"\A[a-z][a-z0-9-]{0,31}\z").is_match(binding)
}

/// The signing input `I = "SDPP1" || 0x00 || binding || 0x00 || R`.
pub fn signing_input(unsigned: &str, binding: &str) -> Result<Vec<u8>> {
    if !valid_binding(binding) {
        return Err(Error::InvalidArgument("Invalid binding identifier".into()));
    }
    let mut input = Vec::with_capacity(7 + binding.len() + unsigned.len());
    input.extend_from_slice(b"SDPP1\0");
    input.extend_from_slice(binding.as_bytes());
    input.push(0);
    input.extend_from_slice(unsigned.as_bytes());
    Ok(input)
}

/// Signing-time parameters shared by every binding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignParams<'a> {
    pub time: u64,
    pub source: Option<&'a str>,
    pub deterministic: bool,
    /// The unsigned `kh` evidence appended after `b` (see [`check_history_pointer_value`]).
    pub history_pointer: Option<&'a str>,
    pub witness_pointers: &'a [String],
}

/// A `kh` value: canonical padded Base64 of a 64-octet SHA-512 entry hash (`core.check_history_pointer_value`).
pub(crate) fn check_history_pointer_value(value: &str) -> Result<()> {
    decode64(value, Some(64))
        .map(|_| ())
        .map_err(|_| Error::InvalidArgument("A key history pointer is the canonical Base64 SHA-512 of a history entry".into()))
}

/// The `R` part of a record (through `; b=`).
pub(crate) fn unsigned_record(digest: &[u8], key: &PrivateKey, domain: &str, selector: &str, params: SignParams) -> Result<String> {
    owner(domain, selector)?;
    if params.time > LATEST_TIME {
        return Err(Error::InvalidArgument(format!("Signing time must be at most {LATEST_TIME}")));
    }
    let mut url = String::new();
    if let Some(s) = params.source {
        check_source(s)?;
        url = format!("; u={}", URL_NO_PAD.encode(s.as_bytes()));
    }
    Ok(format!(
        "v=1; a={}; d={domain}; s={selector}; p={}; t={}{url}; bh={}; b=",
        key.algorithm(),
        b64(key.public_key()),
        params.time,
        b64(digest)
    ))
}

/// One canonical record line without LF (`core.sign_line`), followed by `; kh=<history_pointer>` when one is given.
pub(crate) fn sign_line(
    digest: &[u8],
    key: &PrivateKey,
    domain: &str,
    selector: &str,
    params: SignParams,
    binding: &str,
) -> Result<String> {
    if let Some(pointer) = params.history_pointer {
        check_history_pointer_value(pointer)?;
    }
    let unsigned = unsigned_record(digest, key, domain, selector, params)?;
    let signature = key.sign(&signing_input(&unsigned, binding)?, params.deterministic)?;
    let mut line = format!("{unsigned}{}", b64(&signature));
    if let Some(pointer) = params.history_pointer {
        line.push_str("; kh=");
        line.push_str(pointer);
    }
    if params.witness_pointers.len() > 4 {
        return Err(malformed("More than four wit fields"));
    }
    for pointer in params.witness_pointers {
        crate::witness::pointer(pointer)?;
        line.push_str("; wit=");
        line.push_str(pointer);
    }
    parse(&line)?;
    Ok(line)
}

/// Pure ML-DSA verification of a parsed record for `binding`.
pub(crate) fn verify_signature(algorithm: Algorithm, record: &Record, binding: &str) -> Result<bool> {
    Ok(mldsa::verify(algorithm, &record.public_key, &signing_input(&record.unsigned, binding)?, &record.signature))
}

/// The single key record of a selector (`v=SDPP1; a=<alg>; ph=<fingerprint>[; na=<unix>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    /// The exact TXT value, compared byte for byte with the publisher HTTPS line.
    pub line: String,
    pub algorithm: String,
    /// SHA-512 of the public key; `None` for a revocation (`ph=` empty).
    pub fingerprint: Option<Vec<u8>>,
    /// The retirement cutoff `na` in Unix seconds, if any (never on a revocation).
    pub not_after: Option<u64>,
}

/// A TXT value that begins with `v=SDPP1` followed by `;` or the end of the value.
pub(crate) fn is_candidate(value: &str) -> bool {
    value == "v=SDPP1" || value.starts_with("v=SDPP1;")
}

/// The key record in a TXT RRset: exactly one candidate that matches `key-record`.
pub(crate) fn key_record(txt: &[String]) -> Result<KeyRecord> {
    static KEY: OnceLock<Regex> = OnceLock::new();
    let candidates: Vec<&String> = txt.iter().filter(|s| is_candidate(s)).collect();
    match candidates.len() {
        0 => return Err(Error::Discovery("No SDPP key record for this selector".into())),
        1 => {}
        n => return Err(Error::Discovery(format!("Expected exactly one SDPP key record, found {n}"))),
    }
    let line = candidates[0];
    let malformed_key = || Error::Discovery("Malformed SDPP key record".into());
    let caps = re(
        &KEY,
        r"\Av=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?\z",
    )
    .captures(line)
    .ok_or_else(malformed_key)?;
    let not_after = match caps.get(3) {
        Some(na) => Some(na.as_str().parse::<u64>().ok().filter(|n| *n <= LATEST_TIME).ok_or_else(malformed_key)?),
        None => None,
    };
    let fingerprint = match caps.get(2) {
        None => None,
        Some(ph) => {
            Some(decode64(ph.as_str(), Some(64)).map_err(|_| Error::Discovery("Malformed SDPP key record (ph)".into()))?)
        }
    };
    Ok(KeyRecord { line: line.clone(), algorithm: caps[1].to_string(), fingerprint, not_after })
}

/// `v=SDPP1; a=<algorithm>; ph=<Base64 SHA-512(public)>[; na=<not_after>]` (`core.key_record_line`).
pub(crate) fn key_record_line(algorithm: &str, public: &[u8], not_after: Option<u64>) -> Result<String> {
    let line = format!("v=SDPP1; a={algorithm}; ph={}", b64(&Sha512::digest(public)));
    match not_after {
        None => Ok(line),
        Some(na) if na <= LATEST_TIME => Ok(format!("{line}; na={na}")),
        Some(_) => Err(Error::InvalidArgument(format!("na is a Unix time from 0 to {LATEST_TIME}"))),
    }
}

/// True when `body` is exactly `line`, optionally followed by one LF or CRLF, in at most 256 octets.
pub(crate) fn https_line_matches(body: &[u8], line: &str) -> bool {
    if body.len() > MAX_HTTPS_BODY {
        return false;
    }
    let text = body.strip_suffix(b"\r\n").or_else(|| body.strip_suffix(b"\n")).unwrap_or(body);
    text == line.as_bytes()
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
    /// `trusted` when at least one direct token passes.
    pub status: TimeStatus,
    /// Number of `tst=` fields on the record.
    pub tokens: usize,
    /// Accepted direct tokens and renewals in wire order.
    pub proofs: Vec<crate::timestamps::TimestampEvidence>,
    /// Original time: the earliest genTime of a passing direct token (Unix seconds).
    pub trusted_time: Option<i64>,
    /// Uncertainty of the earliest trusted direct token in microseconds, or None if omitted.
    pub accuracy_us: Option<i64>,
    /// Subject of the TSA that produced `trusted_time`.
    pub authority: Option<String>,
    /// The latest genTime of a passing renewal.
    pub renewed_time: Option<i64>,
    /// Subject of the TSA that produced `renewed_time`.
    pub renewed_authority: Option<String>,
    /// Advisory: the earliest certificate `notAfter` in the validated path of the latest passing token.
    pub renew_before: Option<i64>,
    /// For example a renewal earlier than the token it covers (ignored).
    pub warnings: Vec<String>,
}

impl TimeEvidence {
    fn new(status: TimeStatus, tokens: usize) -> Self {
        TimeEvidence {
            status,
            tokens,
            trusted_time: None,
            proofs: Vec::new(),
            accuracy_us: None,
            authority: None,
            renewed_time: None,
            renewed_authority: None,
            renew_before: None,
            warnings: vec![],
        }
    }
}

/// Verification status of one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    VerifiedDnssec,
    VerifiedDns,
    VerifiedPublicRecord,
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
            Status::VerifiedDns => crate::VERIFIED_DNS,
            Status::VerifiedPublicRecord => crate::VERIFIED_PUBLIC_RECORD,
            Status::VerifiedDnsHttps => "Verified (DNS + HTTPS)",
            Status::Invalid => "Invalid",
            Status::Revoked => "Revoked",
            Status::UnableToVerify => "Unable to verify",
            Status::Unsigned => "Unsigned",
        }
    }

    pub fn is_verified(&self) -> bool {
        self.path().is_some()
    }

    pub fn path(&self) -> Option<&'static str> {
        match self {
            Status::VerifiedDnssec => Some("dnssec"),
            Status::VerifiedDns => Some("dns"),
            Status::VerifiedPublicRecord => Some("dns+public-record"),
            Status::VerifiedDnsHttps => Some("dns+https"),
            _ => None,
        }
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
    /// The record's `a` value; `None` when the line could not be parsed.
    pub algorithm: Option<String>,
    /// The publisher-declared `t`.
    pub time: Option<u64>,
    pub time_evidence: Option<TimeEvidence>,
    /// The key record's `na` retirement cutoff in Unix seconds, when the lookup found a well-formed key record that has
    /// one.
    pub key_not_after: Option<u64>,
    pub resolvers: Vec<String>,
    pub public_record: Option<crate::WitnessReport>,
}

impl RecordResult {
    pub(crate) fn bare(status: Status, reason: impl Into<String>) -> Self {
        RecordResult {
            status,
            reason: reason.into(),
            domain: None,
            selector: None,
            algorithm: None,
            time: None,
            time_evidence: None,
            key_not_after: None,
            resolvers: vec![],
            public_record: None,
        }
    }
}

/// A verification report (`core.Report` plus the binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `detached` when a sidecar is given or the file is not a supported format; otherwise the file's binding
    /// identifier, also when it carries no embedded signature or its block is malformed or outside the profile.
    pub binding: String,
    pub records: Vec<RecordResult>,
    /// Distinct DNS owner names looked up.
    pub key_lookups: u32,
    /// Publisher HTTPS fetches.
    pub https_lookups: u32,
    pub dnssec_validation: Option<&'static str>,
    pub resolver: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DomainGroup<'a> {
    pub domain: Option<&'a str>,
    pub records: Vec<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerificationSummary<'a> {
    pub states: Vec<&'static str>,
    pub domains: Vec<DomainGroup<'a>>,
    pub all_records_verified: bool,
    pub expected_domain_verified: Option<bool>,
    pub expected_domain_present: Option<bool>,
    pub mixed_results: bool,
}

impl Report {
    /// Group zero-based record indices without discarding individual results.
    pub fn summary(&self, expected: Option<&str>) -> Result<VerificationSummary<'_>> {
        if let Some(name) = expected {
            owner(name, "a")?;
        }
        let mut domains: Vec<DomainGroup<'_>> = Vec::new();
        let mut states = Vec::new();
        for (i, r) in self.records.iter().enumerate() {
            states.push(match r.status {
                Status::VerifiedDnssec | Status::VerifiedDnsHttps | Status::VerifiedDns | Status::VerifiedPublicRecord => "Verified",
                Status::Invalid | Status::Revoked => "Not verified",
                Status::Unsigned => "No signature",
                Status::UnableToVerify => "Could not check",
            });
            let domain = r.domain.as_deref();
            if let Some(group) = domains.iter_mut().find(|g| g.domain == domain) {
                group.records.push(i);
            } else {
                domains.push(DomainGroup { domain, records: vec![i] });
            }
        }
        domains.sort_by_key(|g| {
            g.records.iter().map(|&i| match self.records[i].status {
                status if status.is_verified() => 0,
                Status::Revoked => 1,
                Status::Invalid => 2,
                _ => 3,
            }).min()
        });
        Ok(VerificationSummary {
            states,
            domains,
            mixed_results: self.records.windows(2).any(|pair| pair[0].status != pair[1].status),
            expected_domain_present: expected.map(|name| self.records.iter().any(|r| r.domain.as_deref() == Some(name))),
            all_records_verified: crate::is_verified(self),
            expected_domain_verified: expected.map(|name| {
                self.records.iter().any(|r| r.domain.as_deref() == Some(name) && r.status.is_verified())
            }),
        })
    }
}

/// Strict detached framing: 1–16 printable-ASCII lines of at most 131072 octets, each ending in LF, at most
/// 1048576 octets in total (`core.split_sidecar`).
pub fn split_sidecar(sidecar: &[u8]) -> Result<Vec<Vec<u8>>> {
    if sidecar.len() > MAX_FILE_DATA {
        return Err(malformed("SDPP data exceeds 1048576 octets"));
    }
    if sidecar.is_empty() || !sidecar.ends_with(b"\n") {
        return Err(malformed("Invalid detached framing"));
    }
    let lines: Vec<Vec<u8>> = sidecar[..sidecar.len() - 1].split(|c| *c == b'\n').map(<[u8]>::to_vec).collect();
    if lines.len() > MAX_RECORDS {
        return Err(malformed("A file carries at most 16 records"));
    }
    if lines.iter().any(|l| l.len() > MAX_LINE) {
        return Err(malformed("Record line exceeds 131072 octets"));
    }
    if !lines.iter().all(|l| !l.is_empty() && l.iter().all(|c| (b' '..=b'~').contains(c))) {
        return Err(malformed("Invalid detached framing"));
    }
    Ok(lines)
}

/// Validates one token against TSA roots: `(token, target)` where the imprint must be SHA-512 of `target`.
pub(crate) type Validator<'a> = &'a dyn Fn(&[u8], &[u8]) -> Result<ValidatedTimestamp>;

fn direct_target(record: &Record, binding: &str, imprint: &[u8]) -> Option<Vec<u8>> {
    let sig_hash = Sha512::digest(&record.signature);
    if imprint == sig_hash.as_slice() {
        return Some(record.signature.clone());
    }
    let (_, value) = record.evidence.iter().find(|(name, _)| name == "dns")?;
    let dns = decode64(value, None).ok()?;
    if dns.len() > 16_384 {
        return None;
    }
    let mut joint = b"SDPP-DNSSEC1\0".to_vec();
    joint.extend_from_slice(&Sha512::digest(signing_input(&record.unsigned, binding).ok()?));
    joint.extend_from_slice(&sig_hash);
    joint.extend_from_slice(&Sha512::digest(dns));
    (imprint == Sha512::digest(&joint).as_slice()).then_some(joint)
}

fn check_time(record: &Record, binding: &str, validate: Option<Validator>) -> TimeEvidence {
    let n = record.timestamp_tokens.len();
    if n == 0 {
        return TimeEvidence::new(TimeStatus::Absent, 0);
    }
    let Some(validate) = validate else {
        return TimeEvidence::new(TimeStatus::NotChecked, n);
    };
    let mut evidence = TimeEvidence::new(TimeStatus::Untrusted, n);
    let mut decoded: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
    let mut passed: Vec<Option<ValidatedTimestamp>> = Vec::with_capacity(n);
    let mut chains = Vec::<String>::new();
    let mut earliest_direct: Option<(i64, u32)> = None;
    let mut latest_renewal: Option<(i64, u32)> = None;
    let mut latest: Option<ValidatedTimestamp> = None;
    for (i, token) in record.timestamp_tokens.iter().enumerate() {
        let raw = decode64(token, None).ok();
        let mut proof = None;
        let mut renewal = false;
        let imprint = raw.as_deref().and_then(|r| crate::timestamps::imprint(r).ok());
        if let (Some(raw), Some(imprint)) = (raw.as_deref(), imprint) {
            let previous = if i > 0 { decoded[i - 1].as_deref() } else { None };
            if let Some(target) = direct_target(record, binding, &imprint) {
                match validate(raw, &target) {
                    Ok(p) => {
                        chains.push((i + 1).to_string());
                        if earliest_direct.is_none_or(|t| p.gen_time < t) {
                            earliest_direct = Some(p.gen_time);
                            evidence.trusted_time = Some(p.proof.time);
                            evidence.accuracy_us = p.accuracy_us;
                            evidence.authority = Some(p.proof.authority.clone());
                        }
                        proof = Some(p);
                    }
                    Err(e) => note_failure(&mut evidence, i, &e),
                }
            } else if let Some(previous) = previous.filter(|prev| Sha512::digest(prev).as_slice() == imprint) {
                match (validate(raw, previous), &passed[i - 1]) {
                    (Ok(p), Some(covered)) if p.gen_time >= covered.gen_time => {
                        renewal = true;
                        if let Some(chain) = chains.last_mut() {
                            chain.push_str(&format!(" -> {}", i + 1));
                        }
                        if latest_renewal.is_none_or(|t| p.gen_time >= t) {
                            latest_renewal = Some(p.gen_time);
                            evidence.renewed_time = Some(p.proof.time);
                            evidence.renewed_authority = Some(p.proof.authority.clone());
                        }
                        proof = Some(p);
                    }
                    (Ok(_), Some(_)) => evidence.warnings.push(format!(
                        "Timestamp {} renews timestamp {} but has an earlier time; ignored",
                        i + 1,
                        i
                    )),
                    (Ok(_), None) => {}
                    (Err(e), _) => note_failure(&mut evidence, i, &e),
                }
            }
        }
        if let Some(p) = &proof {
            evidence.proofs.push(crate::timestamps::TimestampEvidence {
                token: i + 1,
                renewal,
                time: p.proof.time,
                authority: p.proof.authority.clone(),
                anchor_sha256: p.proof.anchor_sha256.clone(),
                trust_source: p.proof.trust_source,
                trust_version: p.proof.trust_version,
            });
            if latest.as_ref().is_none_or(|l| p.gen_time >= l.gen_time) {
                latest = Some(p.clone());
            }
        }
        decoded.push(raw);
        passed.push(proof);
    }
    if chains.len() > 1 {
        evidence.warnings.push(format!("Independent timestamp chains (token numbers): {}", chains.join("; ")));
    }
    if evidence.trusted_time.is_some() {
        evidence.status = TimeStatus::Trusted;
        evidence.renew_before = latest.map(|l| l.proof.not_after);
    } else {
        evidence.renewed_time = None;
        evidence.renewed_authority = None;
    }
    evidence
}

fn note_failure(evidence: &mut TimeEvidence, index: usize, err: &Error) {
    if err.message().starts_with(crate::timestamps::UNSUPPORTED_TOKEN_ALGORITHM) {
        evidence.warnings.push(format!("tst {}: {}", index + 1, err.message()));
    }
}

/// Why a key record's `na` cutoff fails when no TSA roots are given or no direct token passes.
pub(crate) const NO_TIMESTAMP_BEFORE_CUTOFF: &str = "verification requires a trusted RFC 3161 timestamp before cutoff";

/// `YYYY-MM-DDTHH:MM:SSZ` for Unix seconds up to [`LATEST_TIME`].
pub(crate) fn iso(seconds: u64) -> String {
    let rest = seconds % 86_400;
    let (y, m, d) = crate::der::civil_from_days((seconds / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

/// `None` when a direct token over the signature passes and establishes `T_high <= not_after`, the key record's `na`
/// retirement cutoff; otherwise why not (`timestamps.cutoff_problem`). Renewal tokens, and tokens that omit accuracy,
/// never qualify.
fn cutoff_problem(record: &Record, binding: &str, validate: Option<Validator>, not_after: u64) -> Option<&'static str> {
    let Some(validate) = validate else { return Some(NO_TIMESTAMP_BEFORE_CUTOFF) };
    let cutoff = i128::from(not_after) * 1_000_000;
    let (mut passed, mut exceeded) = (false, false);
    for token in &record.timestamp_tokens {
        let Ok(raw) = decode64(token, None) else { continue };
        let Ok(imprint) = crate::timestamps::imprint(&raw) else { continue };
        let Some(target) = direct_target(record, binding, &imprint) else { continue };
        if validate(&raw, &target).is_err() {
            continue;
        }
        let Ok(upper) = crate::timestamps::upper_bound(&raw) else { continue };
        passed = true;
        if upper.is_some_and(|u| u <= cutoff) {
            return None;
        }
        exceeded |= upper.is_some();
    }
    if !passed {
        Some(NO_TIMESTAMP_BEFORE_CUTOFF)
    } else if exceeded {
        Some("trusted timestamp exceeds retirement cutoff")
    } else {
        Some("the RFC 3161 timestamp omits accuracy (unknown uncertainty)")
    }
}

/// An error unless the key record has no `na` or a trusted timestamp places the signature at or before it.
fn retired(record: &Record, binding: &str, not_after: Option<u64>, validate: Option<Validator>) -> Result<()> {
    let Some(na) = not_after else { return Ok(()) };
    match cutoff_problem(record, binding, validate, na) {
        None => Ok(()),
        Some(problem) => Err(Error::Discovery(format!("Key record retired at {} (na={na}); {problem}", iso(na)))),
    }
}

fn discovery(err: Error) -> Error {
    match err {
        Error::Discovery(_) | Error::Revoked(_) => err,
        other => Error::Discovery(other.message().to_string()),
    }
}

/// Deduplicated DNS and publisher HTTPS lookups for one file.
struct Lookups<'a> {
    options: &'a crate::VerifyOptions,
    answers: HashMap<String, crate::doh::Agreement>,
    confirmations: HashMap<String, Result<Vec<u8>>>,
    key_lookups: u32,
    https_lookups: u32,
}

impl Lookups<'_> {
    fn answer(&mut self, name: &str, result: &mut RecordResult) -> Result<Answer> {
        if !self.answers.contains_key(name) {
            if self.answers.len() >= MAX_LOOKUPS {
                return Err(Error::Discovery("A verifier looks up at most 16 distinct owner names per file".into()));
            }
            self.key_lookups += 1;
            let answer = crate::doh::agreement(name, self.options);
            self.answers.insert(name.to_string(), answer);
        }
        let agreement = &self.answers[name];
        result.resolvers.clone_from(&agreement.resolvers);
        agreement.answer.clone().map_err(discovery)
    }

    fn https(&mut self, name: &str, domain: &str, selector: &str) -> Result<Vec<u8>> {
        if !self.confirmations.contains_key(name) {
            let confirm = self.options.fetch_https_key.as_ref().ok_or_else(|| Error::Discovery("Signature valid; domain not confirmed. Publisher HTTPS is off.".into()))?;
            self.https_lookups += 1;
            let body = confirm(domain, selector).map_err(discovery);
            self.confirmations.insert(name.to_string(), body);
        }
        self.confirmations[name].clone()
    }

    /// The key-record outcome of a record whose digest and signature verified.
    fn authorize(
        &mut self,
        record: &Record,
        validate: Option<Validator>,
        result: &mut RecordResult,
        binding: &str,
    ) -> Result<(Status, String)> {
        let name = owner(&record.domain, &record.selector)?;
        let answer = self.answer(&name, result)?;
        if answer.state == DnsState::Indeterminate {
            return Err(Error::Discovery("DNSSEC status of the key record is indeterminate; no publisher lookup".into()));
        }
        let secure = answer.state == DnsState::Secure;
        let key = key_record(&answer.txt)?;
        result.key_not_after = key.not_after;
        let Some(fingerprint) = &key.fingerprint else {
            if secure {
                return Ok((Status::Revoked, "The DNSSEC-authenticated key record revokes this selector".into()));
            }
            return Ok((Status::Revoked, "DNS revokes this selector (empty ph=)".into()));
        };
        if key.algorithm != record.algorithm {
            return Err(Error::Discovery(format!(
                "Key record algorithm {} differs from the signature algorithm {}",
                key.algorithm, record.algorithm
            )));
        }
        if fingerprint.as_slice() != Sha512::digest(&record.public_key).as_slice() {
            return Err(Error::Discovery("Key record fingerprint (ph) does not match the enclosed key".into()));
        }
        if !secure && result.resolvers.len() < 3 {
            return Err(Error::Discovery("Fewer than three independent DNS answers; no publisher lookup".into()));
        }
        retired(record, binding, key.not_after, validate)?;
        if secure {
            return Ok((Status::VerifiedDnssec, "Enclosed key matches the DNSSEC-authenticated key record".into()));
        }
        if !self.options.witness.ids.is_empty() {
            let report = result.public_record.insert(crate::witness::check(record, &key.line, &self.options.witness)?);
            if let Some(at) = report.conflict {
                return Err(Error::Discovery(format!("Newest public record differs from DNS at {}", iso(at))));
            }
            if report.on_record_since.is_some() {
                return Ok((Status::VerifiedPublicRecord, "Three resolvers agree and dated captures corroborate the key".into()));
            }
        }
        if self.options.fetch_https_key.is_none() {
            return Ok((Status::VerifiedDns, "Three independent resolvers agree on the key record".into()));
        }
        let body = self
            .https(&name, &record.domain, &record.selector)
            .map_err(|e| Error::Discovery(format!("Publisher HTTPS confirmation failed: {}", e.message())))?;
        if !https_line_matches(&body, &key.line) {
            return Err(Error::Discovery("The publisher HTTPS line is not identical to the DNS key record".into()));
        }
        Ok((Status::VerifiedDnsHttps, "Enclosed key matches the DNS key record and the identical publisher HTTPS line".into()))
    }
}

/// The verification procedure (`core.verify`) for the SHA-512 `digest` of `C` and its payload.
pub(crate) fn verify_records(
    digest: &[u8],
    payload: Option<&[u8]>,
    binding: &str,
    policy: Option<&[Algorithm]>,
    validate: Option<Validator>,
    options: &crate::VerifyOptions,
) -> Report {
    let mut report = Report {
        binding: binding.to_string(), records: vec![], key_lookups: 0, https_lookups: 0,
        dnssec_validation: None, resolver: None,
    };
    let Some(payload) = payload else {
        let reason = if binding == "detached" { "No detached signature supplied" } else { "No embedded signature found" };
        report.records.push(RecordResult::bare(Status::Unsigned, reason));
        return report;
    };
    let lines = match split_sidecar(payload) {
        Ok(l) => l,
        Err(e) => {
            report.records.push(RecordResult::bare(Status::Invalid, e.message()));
            return report;
        }
    };
    let mut lookups = Lookups {
        options,
        answers: HashMap::new(),
        confirmations: HashMap::new(),
        key_lookups: 0,
        https_lookups: 0,
    };
    for line in lines {
        let parsed = match parse_any(std::str::from_utf8(&line).unwrap_or("")) {
            Ok(p) => p,
            Err(e) => {
                let status = if matches!(e, Error::Unsupported(_)) { Status::UnableToVerify } else { Status::Invalid };
                report.records.push(RecordResult::bare(status, e.message()));
                continue;
            }
        };
        let record = &parsed.record;
        let meta = |status: Status, reason: String, evidence: Option<TimeEvidence>| RecordResult {
            status,
            reason,
            domain: Some(record.domain.clone()),
            selector: Some(record.selector.clone()),
            algorithm: Some(record.algorithm.clone()),
            time: Some(record.time),
            time_evidence: evidence,
            key_not_after: None,
            resolvers: vec![],
            public_record: None,
        };
        let Some(algorithm) = parsed.known else {
            report.records.push(meta(Status::UnableToVerify, unsupported_algorithm(&record.algorithm).to_string(), None));
            continue;
        };
        if policy.is_some_and(|accepted| !accepted.contains(&algorithm)) {
            let reason = format!("Algorithm {} is refused by local policy", record.algorithm);
            report.records.push(meta(Status::UnableToVerify, reason, None));
            continue;
        }
        if digest != record.digest.as_slice() {
            report.records.push(meta(Status::Invalid, "Content digest mismatch".into(), None));
            continue;
        }
        match verify_signature(algorithm, record, binding) {
            Ok(true) => {}
            Ok(false) => {
                report.records.push(meta(Status::Invalid, "Signature does not match the enclosed key".into(), None));
                continue;
            }
            Err(e) => {
                report.records.push(meta(Status::Invalid, e.message().to_string(), None));
                continue;
            }
        }
        let evidence = check_time(record, binding, validate);
        let mut result = meta(Status::UnableToVerify, String::new(), Some(evidence));
        (result.status, result.reason) = match lookups.authorize(record, validate, &mut result, binding) {
            Ok(outcome) => outcome,
            Err(e) => {
                let status = if matches!(e, Error::Revoked(_)) { Status::Revoked } else { Status::UnableToVerify };
                (status, e.message().to_string())
            }
        };
        report.records.push(result);
    }
    report.key_lookups = lookups.key_lookups;
    report.https_lookups = lookups.https_lookups;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(alg: &str, pk: usize, sig: usize) -> String {
        format!(
            "v=1; a={alg}; d=example.org; s=key1; p={}; t=1795284000; bh={}; b={}",
            b64(&vec![1u8; pk]),
            b64(&[2u8; 64]),
            b64(&vec![3u8; sig])
        )
    }

    #[test]
    fn version_envelopes() {
        for unsupported in ["v=2", "v=9999; future", "v=10; x"] {
            assert!(matches!(parse(unsupported), Err(Error::Unsupported(_))), "{unsupported}");
        }
        for invalid in ["v=0", "v=02", "v=10000", "v=1; ", "v=1", "v=2;", "v=1;x", " v=1", "v=1; a=mldsa87"] {
            assert!(matches!(parse(invalid), Err(Error::Format(_))), "{invalid}");
        }
    }

    #[test]
    fn algorithm_lengths_and_unknown_algorithms() {
        assert_eq!(parse(&line("mldsa87", 2592, 4627)).unwrap().algorithm, "mldsa87");
        assert_eq!(parse(&line("mldsa65", 1952, 3309)).unwrap().algorithm, "mldsa65");
        for (alg, pk, sig) in [("mldsa87", 1952, 4627), ("mldsa87", 2592, 3309), ("mldsa65", 2592, 3309), ("mldsa65", 1952, 4627)] {
            assert!(matches!(parse(&line(alg, pk, sig)), Err(Error::Format(_))), "{alg} {pk} {sig}");
        }
        assert!(matches!(parse(&line("mldsa44", 1312, 2420)), Err(Error::Unsupported(_))));
        assert!(matches!(parse(&line("slh-dsa-x", 32, 7856)), Err(Error::Unsupported(_))));
        for bad in ["MLDSA87", "9mldsa", "ed25519_sha256", "abcdefghijabcdefghijabcdefghijabc"] {
            assert!(matches!(parse(&line(bad, 2592, 4627)), Err(Error::Format(_))), "{bad}");
        }
    }

    #[test]
    fn size_limits() {
        let base = line("mldsa87", 2592, 4627);
        let four = format!("{base}{}", "; tst=AAAA".repeat(4));
        assert_eq!(parse(&four).unwrap().timestamp_tokens.len(), 4);
        assert!(matches!(parse(&format!("{four}; tst=AAAA")), Err(Error::Format(_))));
        let long = format!("{base}; tst={}", "A".repeat(MAX_LINE - base.len() - 6));
        assert_eq!(long.len(), MAX_LINE);
        assert!(parse(&long).is_ok());
        assert!(matches!(parse(&format!("{long}A")), Err(Error::Format(_))));
        let signed = line("future-alg", 30_000, MAX_SIGNED);
        assert!(matches!(parse(&signed), Err(Error::Format(_))));
        assert!(matches!(parse(&line("future-alg", 20_000, 20_000)), Err(Error::Unsupported(_))));
        let source = format!("https://example.org/{}", "a".repeat(MAX_SOURCE - 20));
        assert_eq!(source.len(), MAX_SOURCE);
        assert!(check_source(&source).is_ok());
        assert!(check_source(&format!("{source}a")).is_err());
    }

    #[test]
    fn sidecar_framing() {
        let one = format!("{}\n", line("mldsa87", 2592, 4627));
        assert_eq!(split_sidecar(one.as_bytes()).unwrap().len(), 1);
        assert_eq!(split_sidecar(one.repeat(16).as_bytes()).unwrap().len(), 16);
        assert!(split_sidecar(one.repeat(17).as_bytes()).is_err());
        assert!(split_sidecar(b"").is_err());
        assert!(split_sidecar(b"v=2\r\n").is_err());
        assert!(split_sidecar(b"v=2\n\n").is_err());
        let wide = format!("v=2; {}\n", "x".repeat(MAX_LINE - 5));
        assert!(split_sidecar(wide.as_bytes()).is_ok());
        assert!(split_sidecar(format!("x{wide}").as_bytes()).is_err());
        let big = wide.repeat(8);
        assert!(big.len() > MAX_FILE_DATA && split_sidecar(big.as_bytes()).is_err());
    }

    #[test]
    fn evidence_tail_fields() {
        let base = line("mldsa87", 2592, 4627);
        let record = parse(&format!("{base}; zz=1; kh=AAAA; tst=BBBB")).unwrap();
        let pairs: Vec<(&str, &str)> = record.evidence.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(pairs, [("zz", "1"), ("kh", "AAAA"), ("tst", "BBBB")]);
        assert_eq!(record.timestamp_tokens, ["BBBB"]);
        assert!(base.starts_with(&record.unsigned) && record.unsigned.ends_with("; b="));
        assert!(parse(&base).unwrap().evidence.is_empty());
        assert_eq!(parse(&format!("{base}{}", "; f=1".repeat(8))).unwrap().evidence.len(), 8);
        for (tail, message) in [
            ("; f=1".repeat(9), "More than 8 evidence fields"),
            ("; tst=A".repeat(5), "More than 4 tst fields"),
            ("; dns=A; dns=B".to_string(), "More than one dns field"),
            ("; bh=A".to_string(), "Malformed evidence field"),
            ("; kh=".to_string(), "Malformed evidence field"),
            ("; kh=x; ".to_string(), "Malformed evidence field"),
            (";  kh=x".to_string(), "Malformed evidence field"),
            ("; abcdefghijklmnopq=x".to_string(), "Malformed evidence field"),
            (";kh=x".to_string(), "Malformed SDPP record"),
        ] {
            assert_eq!(parse(&format!("{base}{tail}")), Err(Error::Format(message.into())), "{tail}");
        }
    }

    #[test]
    fn key_record_candidates() {
        let ph = b64(&[9u8; 64]);
        let good = format!("v=SDPP1; a=mldsa87; ph={ph}");
        let txt = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let k = key_record(&txt(&[&good, "v=spf1 -all", "v=SDPP10", "v=SDPP1x"])).unwrap();
        assert_eq!((k.algorithm.as_str(), k.fingerprint.unwrap(), k.not_after), ("mldsa87", vec![9u8; 64], None));
        assert_eq!(key_record(&txt(&["v=SDPP1; a=mldsa65; ph="])).unwrap().fingerprint, None);
        for (na, value) in [("0", 0), ("1795284061", 1_795_284_061), ("253402300799", LATEST_TIME)] {
            assert_eq!(key_record(&txt(&[&format!("{good}; na={na}")])).unwrap().not_after, Some(value), "{na}");
        }
        for bad in [vec![], vec![good.as_str(), "v=SDPP1"], vec!["v=SDPP1"], vec!["v=SDPP1; a=mldsa87; ph=AAAA"]] {
            assert!(key_record(&txt(&bad)).is_err(), "{bad:?}");
        }
        assert!(key_record(&txt(&[&format!("{good} ")])).is_err());
        assert!(key_record(&txt(&[&format!("v=SDPP1; a=mldsa87; ph={}B==", &ph[..85])])).is_err());
        let malformed = Err(Error::Discovery("Malformed SDPP key record".into()));
        for na in ["01", "253402300800", "999999999999", "", "-1", "1 ", "1000000000000"] {
            assert_eq!(key_record(&txt(&[&format!("{good}; na={na}")])), malformed, "{na}");
        }
        assert_eq!(key_record(&txt(&["v=SDPP1; a=mldsa87; ph=; na=1"])), malformed);
        assert_eq!(key_record_line("mldsa65", &[1; 1952], Some(LATEST_TIME)).unwrap().rsplit_once("; ").unwrap().1, "na=253402300799");
        assert!(matches!(key_record_line("mldsa65", &[1; 1952], Some(LATEST_TIME + 1)), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_795_284_061), "2026-11-21T18:01:01Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso(LATEST_TIME), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn https_line_comparison() {
        let l = "v=SDPP1; a=mldsa87; ph=";
        assert!(https_line_matches(l.as_bytes(), l));
        assert!(https_line_matches(format!("{l}\n").as_bytes(), l));
        assert!(https_line_matches(format!("{l}\r\n").as_bytes(), l));
        for bad in [format!("{l}\r"), format!("{l}\n\n"), format!("{l} "), format!("\u{feff}{l}"), format!("{l}\r\n\n")] {
            assert!(!https_line_matches(bad.as_bytes(), l), "{bad:?}");
        }
        let long = "x".repeat(255);
        assert!(https_line_matches(format!("{long}\n").as_bytes(), &long));
        assert!(!https_line_matches(format!("{long}\r\n").as_bytes(), &long));
    }

    #[test]
    fn signing_input_layout() {
        assert_eq!(signing_input("v=1; b=", "detached").unwrap(), b"SDPP1\0detached\0v=1; b=".to_vec());
        assert!(signing_input("x", "Detached").is_err());
        assert!(signing_input("x", &"a".repeat(33)).is_err());
    }
}
