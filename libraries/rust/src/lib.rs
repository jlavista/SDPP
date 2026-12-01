//! # SDPP — Simple Domain Provenance Protocol
//!
//! Sign files offline with an Ed25519 key and verify them against keys published in DNS (DNSSEC) or DNS plus
//! publisher HTTPS. This crate implements the cross-language SDPP library API (`libraries/API.md`) with the same
//! behavior as the Python reference implementation: records are byte-identical for the same inputs.
//!
//! ```no_run
//! let key = sdpp::generate_key();
//! let signed = sdpp::sign_file(b"<html><body>Hi</body></html>", "example.com", "s1", &key,
//!     &sdpp::SignOptions { filename: Some("page.html".into()), ..Default::default() })?;
//! let report = sdpp::verify(&signed.file, &sdpp::VerifyOptions::default())?;
//! println!("{}", report.records[0].status);
//! # Ok::<(), sdpp::Error>(())
//! ```

#![forbid(unsafe_code)]

mod core;
mod der;
mod doh;
mod embed;
mod error;
mod folder;
mod keys;
mod pdf;
mod text_formats;
mod timestamps;

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use crate::core::{Answer, DnsState, Record, RecordResult, Report, Status, TimeEvidence, TimeStatus};
pub use crate::embed::Extracted;
pub use crate::error::{Error, Result};
pub use crate::keys::{PrivateKey, PBKDF2_ITERATIONS};
pub use crate::timestamps::TsaRoots;

/// Library version.
pub const VERSION: &str = "0.1.0";

/// Embedded binding identifiers, in routing order.
pub const SUPPORTED_FORMATS: [&str; 16] =
    ["png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3", "docx", "xlsx", "pptx", "html", "js", "css", "json"];

/// Built-in DNS-over-HTTPS resolvers as (name, URL).
pub const RESOLVERS: [(&str, &str); 3] = doh::RESOLVERS;

/// The built-in public RFC 3161 TSA roots (the bundle used by `verify-file.html`).
pub const PUBLIC_TSA_ROOTS_PEM: &str = include_str!("public_tsa_roots.pem");

/// Maximum octets of one record line.
pub const MAX_RECORD: usize = crate::core::MAX_RECORD;

pub const VERIFIED_DNSSEC: &str = "Verified (DNSSEC)";
pub const VERIFIED_DNS_HTTPS: &str = "Verified (DNS + HTTPS)";
pub const INVALID: &str = "Invalid";
pub const REVOKED: &str = "Revoked";
pub const UNABLE_TO_VERIFY: &str = "Unable to verify";
pub const UNSIGNED: &str = "Unsigned";
/// Every status string, in the order above.
pub const STATUSES: [&str; 6] = [VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED];

// --- Result and option types -------------------------------------------------

/// How a file was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignMode {
    Embedded,
    Detached,
}

impl SignMode {
    /// `embedded` or `detached`.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignMode::Embedded => "embedded",
            SignMode::Detached => "detached",
        }
    }
}

/// The result of [`sign_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignResult {
    pub mode: SignMode,
    /// The binding identifier when embedded.
    pub format: Option<String>,
    /// The signed file (embedded) or the unchanged original (detached).
    pub file: Vec<u8>,
    /// The sidecar bytes when detached.
    pub sidecar: Option<Vec<u8>>,
}

/// The offline check of one record ([`verify_offline`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineResult {
    pub domain: Option<String>,
    pub selector: Option<String>,
    pub time: Option<u64>,
    pub valid: bool,
    pub reason: String,
}

/// A validated RFC 3161 time ([`verify_timestamp`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampProof {
    /// The token's genTime in Unix seconds.
    pub time: i64,
    /// The TSA certificate subject (asn1crypto `human_friendly` form).
    pub authority: String,
}

/// Options for the signing functions.
#[derive(Debug, Clone)]
pub struct SignOptions {
    /// An absolute HTTP(S) URI stored as `u=`.
    pub source: Option<String>,
    /// Signing time in Unix seconds (default: now).
    pub time: Option<u64>,
    /// File name used to route text formats (`.html`, `.js`, `.css`, `.json`).
    pub filename: Option<String>,
    /// [`sign_file`] and [`sign_folder`]: embed when possible (default `true`).
    pub embed: bool,
    /// [`sign_detached`]: an existing sidecar whose lines are kept (co-signature).
    pub existing_sidecar: Option<Vec<u8>>,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions { source: None, time: None, filename: None, embed: true, existing_sidecar: None }
    }
}

/// TSA trust anchors for timestamp validation.
#[derive(Debug, Clone)]
pub enum TsaTrust {
    /// [`PUBLIC_TSA_ROOTS_PEM`].
    Public,
    /// A PEM bundle.
    Pem(Vec<u8>),
    /// Roots from [`load_tsa_roots`].
    Roots(TsaRoots),
}

type LookupHook = Box<dyn Fn(&str) -> Result<Answer>>;
type FetchHook = Box<dyn Fn(&str, &str) -> Result<Vec<u8>>>;

/// Options for [`verify`].
pub struct VerifyOptions {
    /// A detached sidecar; otherwise the embedded signature is used.
    pub sidecar: Option<Vec<u8>>,
    pub filename: Option<String>,
    /// `cloudflare` (default), `google` or `quad9`.
    pub resolver: String,
    /// Validate `tst=` tokens against these roots; `None` skips timestamps (`not checked`).
    pub tsa_roots: Option<TsaTrust>,
    /// Test hook replacing the DoH TXT lookup.
    pub lookup_txt: Option<LookupHook>,
    /// Test hook replacing the publisher HTTPS key fetch.
    pub fetch_https_key: Option<FetchHook>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            sidecar: None,
            filename: None,
            resolver: "cloudflare".into(),
            tsa_roots: None,
            lookup_txt: None,
            fetch_https_key: None,
        }
    }
}

impl std::fmt::Debug for VerifyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyOptions")
            .field("sidecar", &self.sidecar.as_ref().map(Vec::len))
            .field("filename", &self.filename)
            .field("resolver", &self.resolver)
            .field("tsa_roots", &self.tsa_roots)
            .field("lookup_txt", &self.lookup_txt.is_some())
            .field("fetch_https_key", &self.fetch_https_key.is_some())
            .finish()
    }
}

/// Which record of a signature to timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordSelector {
    /// 1-based line number.
    Number(usize),
    Last,
}

/// Options for [`timestamp_request`] and [`timestamp_attach`].
#[derive(Debug, Clone)]
pub struct TimestampOptions {
    /// Default: the first record.
    pub record: RecordSelector,
    pub filename: Option<String>,
}

impl Default for TimestampOptions {
    fn default() -> Self {
        TimestampOptions { record: RecordSelector::Number(1), filename: None }
    }
}

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::InvalidArgument(msg.into()))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// --- 1. Keys -------------------------------------------------------------------

/// A new random Ed25519 private key.
pub fn generate_key() -> PrivateKey {
    keys::generate_key()
}

/// Loads a raw 32-byte seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM.
pub fn load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey> {
    keys::load_private_key(data, passphrase)
}

/// PKCS#8 PEM; encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC if a passphrase is given.
pub fn export_private_key(key: &PrivateKey, passphrase: Option<&str>) -> Result<String> {
    keys::export_private_key(key, passphrase)
}

/// The raw 32-byte Ed25519 public key.
pub fn public_key(key: &PrivateKey) -> [u8; 32] {
    key.public_key()
}

/// `<selector>._sdpp.<domain>`, validated like `core.owner`.
pub fn dns_name(domain: &str, selector: &str) -> Result<String> {
    crate::core::owner(domain, selector)
}

fn key_bytes(public: &[u8]) -> Result<&[u8]> {
    if public.len() != 32 {
        return invalid("Expected a 32-byte Ed25519 public key");
    }
    Ok(public)
}

/// `v=SDPP1; k=ed25519; p=<Base64>`.
pub fn dns_txt_record(public: &[u8]) -> Result<String> {
    Ok(format!("{}{}", crate::core::KEY_PREFIX, crate::core::b64(key_bytes(public)?)))
}

/// `v=SDPP1; k=ed25519; p=` (full revocation of a selector).
pub fn revocation_txt_record() -> String {
    crate::core::KEY_PREFIX.to_string()
}

/// `https://<domain>/.well-known/sdpp/<selector>.txt`.
pub fn https_key_url(domain: &str, selector: &str) -> Result<String> {
    crate::core::owner(domain, selector)?;
    Ok(format!("https://{domain}/.well-known/sdpp/{selector}.txt"))
}

/// The body to serve at [`https_key_url`]: Base64 key + LF.
pub fn https_key_file(public: &[u8]) -> Result<String> {
    Ok(format!("{}\n", crate::core::b64(key_bytes(public)?)))
}

// --- 2. Signing ----------------------------------------------------------------

/// A detached sidecar (record + LF); `existing_sidecar` lines are kept and the new record appended.
pub fn sign_detached(content: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>> {
    let lines = match &options.existing_sidecar {
        Some(s) => crate::core::split_sidecar(s)?,
        None => vec![],
    };
    let line = crate::core::sign_line(
        &Sha256::digest(content),
        &key.0,
        domain,
        selector,
        options.time.unwrap_or_else(now),
        options.source.as_deref(),
        "detached",
    )?;
    let mut sidecar: Vec<u8> = lines.iter().flat_map(|l| l.iter().copied().chain([b'\n'])).collect();
    sidecar.extend_from_slice(line.as_bytes());
    sidecar.push(b'\n');
    crate::core::split_sidecar(&sidecar)?;
    Ok(sidecar)
}

/// The file with the record embedded (appended to any existing embedded payload).
pub fn sign_embedded(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>> {
    embed::sign_embedded(
        data,
        &key.0,
        domain,
        selector,
        options.time.unwrap_or_else(now),
        options.source.as_deref(),
        options.filename.as_deref(),
    )
}

/// Embeds when possible (default), otherwise produces a detached sidecar.
pub fn sign_file(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<SignResult> {
    let options = SignOptions { time: Some(options.time.unwrap_or_else(now)), existing_sidecar: None, ..options.clone() };
    if options.embed {
        match sign_embedded(data, domain, selector, key, &options) {
            Ok(signed) => {
                return Ok(SignResult {
                    mode: SignMode::Embedded,
                    format: detect_format(data, options.filename.as_deref()),
                    file: signed,
                    sidecar: None,
                })
            }
            Err(e) if e.is_format() => {}
            Err(e) => return Err(e),
        }
    }
    let sidecar = sign_detached(data, domain, selector, key, &options)?;
    Ok(SignResult { mode: SignMode::Detached, format: None, file: data.to_vec(), sidecar: Some(sidecar) })
}

/// Signs every file in a folder that lacks a current signature (same as `sdpp sign-folder`); returns written paths.
pub fn sign_folder(folder: impl AsRef<Path>, domain: &str, selector: &str, key: &PrivateKey, embed: bool) -> Result<Vec<PathBuf>> {
    folder::sign_folder(folder.as_ref(), &key.0, domain, selector, embed)
}

// --- 3. Inspecting -------------------------------------------------------------

/// The embedded binding identifier for a file, or `None`.
pub fn detect_format(data: &[u8], filename: Option<&str>) -> Option<String> {
    embed::detect(data, filename).map(|b| b.name().to_string())
}

/// `C` and the embedded payload, or `None` if the file is not a supported container.
pub fn extract_embedded(data: &[u8], filename: Option<&str>) -> Result<Option<Extracted>> {
    embed::extract(data, filename)
}

/// The exact signed bytes `C` (the file without its SDPP block).
pub fn strip_embedded(data: &[u8], filename: Option<&str>) -> Result<Vec<u8>> {
    match embed::extract(data, filename)? {
        Some(found) if found.payload.is_some() => Ok(found.content),
        _ => Err(Error::Format("No embedded SDPP signature found".into())),
    }
}

/// Parses one record line with the strict SDPP grammar.
pub fn parse_record(line: &str) -> Result<Record> {
    crate::core::parse(line)
}

/// The record lines of a detached sidecar (strict framing).
pub fn parse_sidecar(data: &[u8]) -> Result<Vec<String>> {
    Ok(crate::core::split_sidecar(data)?.into_iter().map(|l| String::from_utf8(l).expect("printable ASCII")).collect())
}

// --- 4. Verifying --------------------------------------------------------------

/// (binding, C, payload) as `sdpp verify` selects them.
fn signed_target(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<(String, Vec<u8>, Option<Vec<u8>>)> {
    if let Some(s) = sidecar {
        return Ok(("detached".into(), data.to_vec(), Some(s.to_vec())));
    }
    match embed::extract(data, filename)? {
        Some(found) if found.payload.is_some() => Ok((found.format, found.content, found.payload)),
        _ => Ok(("detached".into(), data.to_vec(), None)),
    }
}

/// Checks digests and strict Ed25519 signatures without network access (no domain authorization).
pub fn verify_offline(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<Vec<OfflineResult>> {
    let (binding, content, payload) = signed_target(data, sidecar, filename)?;
    let Some(payload) = payload else { return Ok(vec![]) };
    let digest = Sha256::digest(&content);
    let mut results = vec![];
    for line in crate::core::split_sidecar(&payload)? {
        let record = match crate::core::parse(std::str::from_utf8(&line).unwrap_or("")) {
            Ok(r) => r,
            Err(e) => {
                results.push(OfflineResult { domain: None, selector: None, time: None, valid: false, reason: e.to_string() });
                continue;
            }
        };
        let result = |valid: bool, reason: &str| OfflineResult {
            domain: Some(record.domain.clone()),
            selector: Some(record.selector.clone()),
            time: Some(record.time),
            valid,
            reason: reason.into(),
        };
        if record.digest != digest.as_slice() {
            results.push(result(false, "Content digest mismatch"));
        } else if !crate::core::strict_verify(&record.public_key, &record.signature, &crate::core::message(&record.unsigned, &binding)?) {
            results.push(result(false, "Signature does not match the enclosed key"));
        } else {
            results.push(result(true, "Signature verifies with the enclosed key"));
        }
    }
    Ok(results)
}

fn roots(trust: &TsaTrust) -> Result<TsaRoots> {
    match trust {
        TsaTrust::Public => load_tsa_roots(PUBLIC_TSA_ROOTS_PEM.as_bytes()),
        TsaTrust::Pem(pem) => load_tsa_roots(pem),
        TsaTrust::Roots(r) if r.certificates().is_empty() => invalid("No TSA trust anchor supplied"),
        TsaTrust::Roots(r) => Ok(r.clone()),
    }
}

fn check_resolver(name: &str) -> Result<&str> {
    if doh::resolver_url(name).is_none() {
        let names: Vec<&str> = RESOLVERS.iter().map(|(n, _)| *n).collect();
        return invalid(format!("Unknown resolver '{name}'; expected one of {}", names.join(", ")));
    }
    Ok(name)
}

/// The full SDPP verification procedure, like `sdpp verify`.
pub fn verify(data: &[u8], options: &VerifyOptions) -> Result<Report> {
    let resolver = check_resolver(&options.resolver)?.to_string();
    let tsa = options.tsa_roots.as_ref().map(roots).transpose()?;
    let validate = |token: &[u8], signature: &[u8]| -> Result<(i64, String)> {
        timestamps::validate(tsa.as_ref().expect("roots"), token, signature)
    };
    let mut resolve = |name: &str| match &options.lookup_txt {
        Some(hook) => hook(name),
        None => doh::lookup(name, &resolver),
    };
    let mut confirm = |domain: &str, selector: &str| match &options.fetch_https_key {
        Some(hook) => hook(domain, selector),
        None => doh::publisher_key(domain, selector),
    };
    match signed_target(data, options.sidecar.as_deref(), options.filename.as_deref()) {
        Ok((binding, content, payload)) => Ok(crate::core::verify_records(
            &Sha256::digest(&content),
            payload.as_deref(),
            &mut resolve,
            &mut confirm,
            tsa.as_ref().map(|_| &validate as crate::core::Validator),
            &binding,
        )),
        Err(e) if e.is_format() => {
            let status = if matches!(e, Error::UnsupportedProfile(_)) { Status::UnableToVerify } else { Status::Invalid };
            Ok(Report {
                binding: "detached".into(),
                records: vec![RecordResult::bare(status, e.message())],
                key_lookups: 0,
                https_lookups: 0,
            })
        }
        Err(e) => Err(e),
    }
}

/// DNS-over-HTTPS TXT lookup at [`dns_name`] with DNSSEC state.
pub fn lookup_key(domain: &str, selector: &str, resolver: &str) -> Result<Answer> {
    let name = crate::core::owner(domain, selector)?;
    doh::lookup(&name, check_resolver(resolver)?)
}

/// The 32-byte key served at [`https_key_url`] (no redirects, size-bounded).
pub fn fetch_https_key(domain: &str, selector: &str) -> Result<Vec<u8>> {
    doh::publisher_key(domain, selector)
}

/// True when every record (at least one) is `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`.
pub fn is_verified(report: &Report) -> bool {
    !report.records.is_empty() && report.records.iter().all(|r| r.status.is_verified())
}

/// SDPP's strict Ed25519 check (canonical, non-small-order A and R; S < L) of a raw message.
pub fn strict_verify(public: &[u8], signature: &[u8], message: &[u8]) -> bool {
    crate::core::strict_verify(public, signature, message)
}

// --- 5. RFC 3161 timestamps ----------------------------------------------------

struct TimestampTarget {
    lines: Vec<Vec<u8>>,
    index: usize,
    record: Record,
    embedded: Option<Extracted>,
}

fn select_record(selector: RecordSelector, count: usize) -> Result<usize> {
    match selector {
        RecordSelector::Last => Ok(count - 1),
        RecordSelector::Number(n) if (1..=count).contains(&n) => Ok(n - 1),
        RecordSelector::Number(_) => invalid("--record must identify a line in the supplied signature (starting at 1)"),
    }
}

fn timestamp_target(target: &[u8], options: &TimestampOptions) -> Result<TimestampTarget> {
    let filename = options.filename.as_deref();
    let sidecar_name = filename.unwrap_or("").to_lowercase().ends_with(".sdpp");
    let (lines, binding, embedded) = if !sidecar_name && embed::detect(target, filename).is_some() {
        match embed::extract(target, filename)? {
            Some(found) if found.payload.is_some() => {
                let lines = crate::core::split_sidecar(found.payload.as_deref().expect("payload"))?;
                (lines, found.format.clone(), Some(found))
            }
            _ => return invalid("No embedded SDPP signature found"),
        }
    } else {
        (crate::core::split_sidecar(target)?, "detached".to_string(), None)
    };
    let index = select_record(options.record, lines.len())?;
    let record = crate::core::parse(std::str::from_utf8(&lines[index]).unwrap_or(""))?;
    if let Some(found) = &embedded {
        if record.digest != Sha256::digest(&found.content).as_slice() {
            return invalid("Selected record digest does not match embedded file content");
        }
    }
    if !crate::core::strict_verify(&record.public_key, &record.signature, &crate::core::message(&record.unsigned, &binding)?) {
        return invalid("Selected record has an invalid signature");
    }
    Ok(TimestampTarget { lines, index, record, embedded })
}

/// A DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes.
pub fn timestamp_request(target: &[u8], options: &TimestampOptions) -> Result<Vec<u8>> {
    let t = timestamp_target(target, options)?;
    timestamps::request(&t.record.signature)
}

/// POSTs a TimeStampReq to a TSA and returns its TimeStampResp bytes (default timeout 30 s).
pub fn fetch_timestamp(url: &str, request: &[u8], timeout: Option<Duration>) -> Result<Vec<u8>> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return invalid("Expected an HTTP(S) TSA URL");
    }
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(timeout.unwrap_or(Duration::from_secs(30))).build();
    let response = match agent
        .post(url)
        .set("Content-Type", "application/timestamp-query")
        .set("Accept", "application/timestamp-reply")
        .send_bytes(request)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(Error::Evidence(format!("TSA returned HTTP {code}"))),
        Err(e) => return Err(Error::Network(e.to_string())),
    };
    if response.status() != 200 {
        return Err(Error::Evidence(format!("TSA returned HTTP {}", response.status())));
    }
    let mut body = vec![];
    std::io::Read::read_to_end(&mut std::io::Read::take(response.into_reader(), MAX_RECORD as u64 + 1), &mut body)
        .map_err(|e| Error::Network(e.to_string()))?;
    if body.len() > MAX_RECORD {
        return Err(Error::Evidence("TSA response exceeds 32768 bytes".into()));
    }
    Ok(body)
}

/// Validates a TSA response and appends `; tst=<token>` to the selected record (sidecar or embedded file).
pub fn timestamp_attach(target: &[u8], request: &[u8], response: &[u8], tsa_roots: &TsaTrust, options: &TimestampOptions) -> Result<Vec<u8>> {
    let TimestampTarget { mut lines, index, record, embedded } = timestamp_target(target, options)?;
    let token = timestamps::response_token(response, request, &record.signature)?;
    timestamps::validate(&roots(tsa_roots)?, &token, &record.signature)?;
    lines[index].extend_from_slice(b"; tst=");
    lines[index].extend_from_slice(crate::core::b64(&token).as_bytes());
    if lines[index].len() > MAX_RECORD {
        return invalid("Timestamp would exceed the 32768-byte record limit");
    }
    crate::core::parse(std::str::from_utf8(&lines[index]).unwrap_or(""))?;
    let mut payload = lines.join(&b'\n');
    payload.push(b'\n');
    let Some(found) = embedded else { return Ok(payload) };
    let filename = options.filename.as_deref();
    let data = embed::insert(target, filename, &found.content, &payload)?;
    match embed::extract(&data, filename)? {
        Some(c) if c.content == found.content && c.payload.as_deref() == Some(&payload[..]) => Ok(data),
        _ => invalid("Timestamped embedded signature did not round-trip"),
    }
}

/// Validates one RFC 3161 token for one 64-byte SDPP signature against TSA roots.
pub fn verify_timestamp(token: &[u8], signature: &[u8], tsa_roots: &TsaTrust) -> Result<TimestampProof> {
    let (time, authority) = timestamps::validate(&roots(tsa_roots)?, token, signature)?;
    Ok(TimestampProof { time, authority })
}

/// Parses a PEM bundle of TSA root certificates (error if empty).
pub fn load_tsa_roots(pem: &[u8]) -> Result<TsaRoots> {
    timestamps::load_roots(pem)
}
