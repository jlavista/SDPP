//! # SDPP — Simple Domain Provenance Protocol
//!
//! Sign files offline with a post-quantum ML-DSA key (FIPS 204; `mldsa87` by default, or `mldsa65`) and verify
//! them using DNSSEC or, for unsigned DNS, three independent resolvers with witness checks on by default. This
//! crate implements version 0.4.0-preview.4 of the cross-language SDPP library API (`libraries/API.md`) and the protocol of
//! `draft-lavista-sdpp-02`; with the `deterministic` option its records are byte-identical to the Go reference.
//!
//! ```no_run
//! let key = sdpp::generate_key(None)?; // mldsa87
//! println!("{} TXT \"{}\"", sdpp::dns_name("example.com", "s1")?, sdpp::dns_txt_record(key.public_key(), None)?);
//! let signed = sdpp::sign_file(b"<html><body>Hi</body></html>", "example.com", "s1", &key,
//!     &sdpp::SignOptions { filename: Some("page.html".into()), ..Default::default() })?;
//! let report = sdpp::verify(&signed.file, &sdpp::VerifyOptions { sidecar: signed.sidecar, filename: Some("page.html".into()), ..Default::default() })?;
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
mod idna_data;
mod keyhistory;
mod keys;
mod mldsa;
mod pdf;
mod text_formats;
mod timestamps;
mod witness;

use sha2::{Digest, Sha512};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::core::{SignParams, b64, owner, sign_line, split_sidecar};
use crate::mldsa::Algorithm;

pub use crate::core::{Answer, DnsState, DomainGroup, Record, RecordResult, Report, Status, TimeEvidence, TimeStatus, VerificationSummary};
pub use crate::embed::Extracted;
pub use crate::error::{Error, Result};
pub use crate::keyhistory::{
    HISTORY_DIRECTORY, HISTORY_ENTRY_VERSION, HistoryEntry, HistoryError, HistoryEvent, HistoryFinding, HistoryKey,
    HistoryLevel, HistoryOptions, HistoryReport, HistoryRole, MAX_HISTORY_ENTRIES, MAX_HISTORY_OCTETS,
    check_history_pointer, compare_history_dns, find_history_forks, history_add, history_divergence, history_key_summary,
    history_pointer, history_retire, history_revoke, history_signing_input,
    history_url, parse_history_entry, read_history, split_history, verify_history,
};
pub use crate::keys::{PBKDF2_ITERATIONS, PrivateKey};
pub use crate::timestamps::{TimestampEvidence, TimestampProof, TsaRoots};
pub use crate::witness::{Observation, Witness, WitnessPolicy, WitnessReport};

/// Library API version (`libraries/API.md`).
pub const VERSION: &str = "0.4.0-preview.4";

/// Signature algorithm registry names, default first.
pub const ALGORITHMS: [&str; 2] = ["mldsa87", "mldsa65"];

/// The algorithm of [`generate_key`] and [`revocation_txt_record`] when none is given.
pub const DEFAULT_ALGORITHM: &str = "mldsa87";

/// Embedded binding identifiers, in routing order.
pub const SUPPORTED_FORMATS: [&str; 16] =
    ["png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3", "docx", "xlsx", "pptx", "html", "js", "css", "json"];

/// Built-in DNS-over-HTTPS resolvers as (name, URL).
pub const RESOLVERS: [(&str, &str); 4] = doh::RESOLVERS;

/// Tool-default RFC 3161 TSAs, in order of preference (the protocol names no TSA).
pub const DEFAULT_TSA_URLS: [&str; 2] = ["http://timestamp.digicert.com", "https://timestamp.sectigo.com"];

/// The built-in public RFC 3161 TSA roots (copied from `web/public-tsa-roots.ts`).
pub const PUBLIC_TSA_ROOTS_PEM: &str = include_str!("public_tsa_roots.pem");
/// Version of the built-in timestamp trust anchors.
pub const PUBLIC_TSA_ROOTS_VERSION: &str = "2026-12-19";

/// IANA root DS SHA-256 digests with inclusive RFC 9718 validity windows in Unix seconds.
/// The third field is `None` when no end date is published. Archival tools must still validate the chain.
pub const DNSSEC_ROOT_DS: [(&str, i64, Option<i64>); 3] = [
    ("49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5", 1279152000, Some(1547164800)),
    ("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D", 1485993600, None),
    ("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16", 1721260800, None),
];

/// Maximum octets of the signed part of a record (from `v=` through the end of the `b` value).
pub const MAX_SIGNED_PART: usize = crate::core::MAX_SIGNED;
/// Maximum octets of one record line, including its `tst` fields.
pub const MAX_RECORD_LINE: usize = crate::core::MAX_LINE;
/// Maximum `tst` fields per record.
pub const MAX_TIMESTAMPS: usize = crate::core::MAX_TOKENS;
/// Maximum unsigned evidence fields after `b` per record (`tst`, `dns`, `kh`, `wit` and unknown names together).
pub const MAX_EVIDENCE_FIELDS: usize = crate::core::MAX_EVIDENCE;
/// Maximum records per file.
pub const MAX_RECORDS: usize = crate::core::MAX_RECORDS;
/// Maximum octets of SDPP data per file (record lines, line ends and the binding's framing).
pub const MAX_SDPP_DATA: usize = crate::core::MAX_FILE_DATA;
/// Maximum octets of a decoded source URI (`u=`).
pub const MAX_SOURCE_URI: usize = crate::core::MAX_SOURCE;
/// Maximum distinct DNS owner names a verifier looks up per file.
pub const MAX_LOOKUPS: usize = crate::core::MAX_LOOKUPS;
/// Maximum octets of the publisher HTTPS key file.
pub const MAX_HTTPS_KEY_FILE: usize = crate::core::MAX_HTTPS_BODY;

pub const VERIFIED_DNSSEC: &str = "Verified (DNSSEC)";
pub const VERIFIED_DNS: &str = "Verified (DNS, 3 resolvers)";
pub const VERIFIED_PUBLIC_RECORD: &str = "Verified (DNS + public record)";
pub const VERIFIED_DNS_HTTPS: &str = "Verified (DNS + HTTPS)";
pub const INVALID: &str = "Invalid";
pub const REVOKED: &str = "Revoked";
pub const UNABLE_TO_VERIFY: &str = "Unable to verify";
pub const UNSIGNED: &str = "Unsigned";
/// Every status string, in the order above.
pub const STATUSES: [&str; 8] = [VERIFIED_DNSSEC, VERIFIED_DNS, VERIFIED_PUBLIC_RECORD, VERIFIED_DNS_HTTPS,
    INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED];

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
    /// The record's `a` value; `None` when the line could not be parsed.
    pub algorithm: Option<String>,
    pub time: Option<u64>,
    /// The digest matches and the ML-DSA signature verifies with the enclosed key.
    pub valid: bool,
    pub reason: String,
}

/// Options for the signing functions.
#[derive(Clone)]
pub struct SignOptions {
    /// An absolute HTTP(S) URI of at most 2,048 octets, stored as `u=`.
    pub source: Option<String>,
    /// Signing time in Unix seconds (default: now).
    pub time: Option<u64>,
    /// FIPS 204 deterministic signing (for test vectors); the default is hedged (randomized).
    pub deterministic: bool,
    /// File name used to route text formats (`.html`, `.js`, `.css`, `.json`).
    pub filename: Option<String>,
    /// [`sign_file`] and [`sign_folder`]: embed when possible (default `true`).
    pub embed: bool,
    /// Opt into embedding JS, CSS and JSON instead of using sidecars.
    pub embed_text: bool,
    /// [`sign_detached`]: an existing sidecar whose lines are kept (co-signature).
    pub existing_sidecar: Option<Vec<u8>>,
    /// [`sign_folder`]: receives each warning; `None` writes `warning: ...` lines to standard error.
    pub warn: Option<WarnHook>,
    /// The signer's [`history_pointer`], appended to every new record as the unsigned evidence field `; kh=<value>`
    /// after `b=`. An error unless it is canonical padded Base64 of 64 octets. It never changes a verification result.
    pub history_pointer: Option<String>,
    /// Up to four unsigned `id:locator` hints per new signature.
    pub witness_pointers: Vec<String>,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions {
            source: None,
            time: None,
            deterministic: false,
            filename: None,
            embed: true,
            embed_text: false,
            existing_sidecar: None,
            warn: None,
            history_pointer: None,
            witness_pointers: vec![],
        }
    }
}

impl std::fmt::Debug for SignOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignOptions")
            .field("source", &self.source)
            .field("time", &self.time)
            .field("deterministic", &self.deterministic)
            .field("filename", &self.filename)
            .field("embed", &self.embed)
            .field("embed_text", &self.embed_text)
            .field("existing_sidecar", &self.existing_sidecar)
            .field("warn", &self.warn.is_some())
            .field("history_pointer", &self.history_pointer)
            .field("witness_pointers", &self.witness_pointers)
            .finish()
    }
}

/// TSA trust anchors for timestamp validation.
#[derive(Debug, Clone)]
pub enum TsaTrust {
    /// [`PUBLIC_TSA_ROOTS_PEM`] (the API's `public`).
    Public,
    /// A PEM bundle.
    Pem(Vec<u8>),
    /// Roots from [`load_tsa_roots`].
    Roots(TsaRoots),
}

type LookupHook = Box<dyn Fn(&str) -> Result<Answer>>;
type ProviderHook = Box<dyn Fn(&str, &str) -> Result<Answer> + Send + Sync>;
type FetchHook = Box<dyn Fn(&str, &str) -> Result<Vec<u8>>>;
type WarnHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// Options for [`verify`].
pub struct VerifyOptions {
    /// A detached sidecar; otherwise the embedded signature is used.
    pub sidecar: Option<Vec<u8>>,
    pub filename: Option<String>,
    /// First operator: `cloudflare` (default), `google`, `quad9` or `dnssb`.
    pub resolver: String,
    /// Validate `tst=` tokens against these roots; `None` skips timestamps (`not checked`).
    pub tsa_roots: Option<TsaTrust>,
    /// Local policy: the accepted algorithm names (`None` or empty accepts both). A refused record is
    /// `Unable to verify` with a reason containing `policy`, and causes no lookup.
    pub algorithms: Option<Vec<String>>,
    /// Test hook replacing the DoH TXT lookup; receives the owner name without a trailing dot.
    pub lookup_txt: Option<LookupHook>,
    /// Owner and operator ID. Only `Error::Network` permits a reserve operator.
    pub lookup_provider: Option<ProviderHook>,
    pub witness: WitnessPolicy,
    /// Opt into publisher contact with `Some(Box::new(sdpp::fetch_https_key))` or another callback.
    pub fetch_https_key: Option<FetchHook>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            sidecar: None,
            filename: None,
            resolver: "cloudflare".into(),
            tsa_roots: None,
            algorithms: None,
            lookup_txt: None,
            lookup_provider: None,
            witness: WitnessPolicy::default(),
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
            .field("algorithms", &self.algorithms)
            .field("lookup_txt", &self.lookup_txt.is_some())
            .field("lookup_provider", &self.lookup_provider.is_some())
            .field("witnesses", &self.witness.ids)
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

/// Options for [`timestamp_request`] and [`timestamp_attach`] (use the same options for both).
#[derive(Debug, Clone)]
pub struct TimestampOptions {
    /// Default: the first record.
    pub record: RecordSelector,
    /// Routes text formats; a name ending in `.sdpp` forces sidecar handling.
    pub filename: Option<String>,
    /// Cover the record's last `tst` (a renewal) instead of its signature.
    pub renew: bool,
}

impl Default for TimestampOptions {
    fn default() -> Self {
        TimestampOptions { record: RecordSelector::Number(1), filename: None, renew: false }
    }
}

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::InvalidArgument(msg.into()))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn params(options: &SignOptions) -> SignParams<'_> {
    SignParams {
        time: options.time.unwrap_or_else(now),
        source: options.source.as_deref(),
        deterministic: options.deterministic,
        history_pointer: options.history_pointer.as_deref(),
        witness_pointers: &options.witness_pointers,
    }
}

fn joined(lines: &[Vec<u8>]) -> Vec<u8> {
    lines.iter().flat_map(|l| l.iter().copied().chain(std::iter::once(b'\n'))).collect()
}

// --- 1. Keys -------------------------------------------------------------------

/// A private key or a raw public key ([`key_algorithm`]).
#[derive(Debug, Clone, Copy)]
pub enum KeyRef<'a> {
    Private(&'a PrivateKey),
    Public(&'a [u8]),
}

impl<'a> From<&'a PrivateKey> for KeyRef<'a> {
    fn from(key: &'a PrivateKey) -> Self {
        KeyRef::Private(key)
    }
}

impl<'a> From<&'a [u8]> for KeyRef<'a> {
    fn from(key: &'a [u8]) -> Self {
        KeyRef::Public(key)
    }
}

impl<'a> From<&'a Vec<u8>> for KeyRef<'a> {
    fn from(key: &'a Vec<u8>) -> Self {
        KeyRef::Public(key)
    }
}

/// A new random key from operating-system randomness; `algorithm` defaults to [`DEFAULT_ALGORITHM`].
pub fn generate_key(algorithm: Option<&str>) -> Result<PrivateKey> {
    keys::generate_key(algorithm)
}

/// Loads a PEM `PRIVATE KEY` (RFC 9881 PKCS#8, seed or both form) or `ENCRYPTED PRIVATE KEY` (PBES2).
pub fn load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey> {
    keys::load_private_key(data, passphrase)
}

/// Seed-only PKCS#8 PEM; encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC if a
/// passphrase is given.
pub fn export_private_key(key: &PrivateKey, passphrase: Option<&str>) -> Result<String> {
    keys::export_private_key(key, passphrase)
}

/// `mldsa65` or `mldsa87`; a public key's algorithm follows from its length.
pub fn key_algorithm<'a>(key: impl Into<KeyRef<'a>>) -> Result<&'static str> {
    match key.into() {
        KeyRef::Private(k) => Ok(k.algorithm()),
        KeyRef::Public(p) => Ok(keys::public_algorithm(p)?.name()),
    }
}

/// The raw ML-DSA public key (1952 or 2592 octets).
pub fn public_key(key: &PrivateKey) -> Vec<u8> {
    key.public_key().to_vec()
}

/// `Base64(SHA-512(publicKey))`, the `ph` value of the key record (88 characters).
pub fn key_fingerprint(public: &[u8]) -> Result<String> {
    keys::public_algorithm(public)?;
    Ok(b64(&Sha512::digest(public)))
}

/// `<selector>._sdpp.<domain>`, validated like record parsing.
pub fn dns_name(domain: &str, selector: &str) -> Result<String> {
    owner(domain, selector)
}

/// The key record `v=SDPP1; a=<algorithm>; ph=<key_fingerprint>`, followed by `; na=<not_after>` when a retirement
/// cutoff is given: verifiers then accept a signature only with a trusted RFC 3161 timestamp that places it at or
/// before `not_after` (Unix seconds, 0 to 253402300799).
pub fn dns_txt_record(public: &[u8], not_after: Option<u64>) -> Result<String> {
    let algorithm = keys::public_algorithm(public)?;
    crate::core::key_record_line(algorithm.name(), public, not_after)
}

/// The revocation record `v=SDPP1; a=<algorithm>; ph=`; `algorithm` defaults to [`DEFAULT_ALGORITHM`].
pub fn revocation_txt_record(algorithm: Option<&str>) -> Result<String> {
    let algorithm = keys::algorithm_named(algorithm.unwrap_or(DEFAULT_ALGORITHM))?;
    Ok(format!("v=SDPP1; a={}; ph=", algorithm.name()))
}

fn well_known(domain: &str, selector: &str, extension: &str) -> Result<String> {
    owner(domain, selector)?;
    Ok(format!("https://{domain}/.well-known/sdpp/{selector}{extension}"))
}

/// `https://<domain>/.well-known/sdpp/<selector>.txt`.
pub fn https_key_url(domain: &str, selector: &str) -> Result<String> {
    well_known(domain, selector, ".txt")
}

/// The body to serve at [`https_key_url`]: [`dns_txt_record`]`(public, not_after)` + LF (byte-identical to the DNS
/// line).
pub fn https_key_file(public: &[u8], not_after: Option<u64>) -> Result<String> {
    Ok(format!("{}\n", dns_txt_record(public, not_after)?))
}

/// `https://<domain>/.well-known/sdpp/<selector>.pub`.
pub fn public_key_url(domain: &str, selector: &str) -> Result<String> {
    well_known(domain, selector, ".pub")
}

/// The optional discovery file at [`public_key_url`]: `Base64(publicKey)` + LF. Verifiers never use it.
pub fn public_key_file(public: &[u8]) -> Result<String> {
    keys::public_algorithm(public)?;
    Ok(format!("{}\n", b64(public)))
}

// --- 2. Signing ----------------------------------------------------------------

/// A detached sidecar (record + LF) over SHA-512 of `content`; `existing_sidecar` lines are kept and the new record
/// appended. An error if the result would exceed 16 records or 1,048,576 octets.
pub fn sign_detached(content: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>> {
    let lines = match &options.existing_sidecar {
        Some(s) => split_sidecar(s)?,
        None => vec![],
    };
    let line = sign_line(&Sha512::digest(content), key, domain, selector, params(options), "detached")?;
    let mut sidecar = joined(&lines);
    sidecar.extend_from_slice(line.as_bytes());
    sidecar.push(b'\n');
    split_sidecar(&sidecar)?;
    Ok(sidecar)
}

/// The file with a new record embedded (appended to any existing embedded payload); the input is never modified.
pub fn sign_embedded(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>> {
    embed::sign_embedded(data, key, domain, selector, params(options), options.filename.as_deref())
}

/// Embeds when possible (default); otherwise (unsupported format, outside a profile, payload does not fit) produces
/// a detached sidecar.
pub fn sign_file(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<SignResult> {
    let options = SignOptions { time: Some(options.time.unwrap_or_else(now)), existing_sidecar: None, ..options.clone() };
    if options.embed && (options.embed_text || !matches!(detect_format(data, options.filename.as_deref()).as_deref(), Some("js" | "css" | "json"))) {
        match sign_embedded(data, domain, selector, key, &options) {
            Ok(signed) => {
                return Ok(SignResult {
                    mode: SignMode::Embedded,
                    format: detect_format(data, options.filename.as_deref()),
                    file: signed,
                    sidecar: None,
                });
            }
            Err(Error::UnsupportedContainer(_) | Error::UnsupportedProfile(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let sidecar = sign_detached(data, domain, selector, key, &options)?;
    Ok(SignResult { mode: SignMode::Detached, format: None, file: data.to_vec(), sidecar: Some(sidecar) })
}

/// Signs every file in a folder that lacks a current record for `domain`/`selector` (like `sdpp sign-folder`) and
/// returns the written paths (signed files and sidecars). Uses `source`, `time`, `deterministic`, `embed`, `warn`
/// and `history_pointer` from `options`.
///
/// Recursive, in path order (case-insensitive on Windows), skipping names that start with `.` and `.sdpp` files. A
/// file whose embedded signature already holds this signer is skipped. With `embed`, a supported file whose block is
/// usable gets the record embedded unless its sidecar holds another signer's current record (embedding would change
/// the file and invalidate it); a sidecar left with only this signer's or stale records is then deleted. Otherwise
/// the record is appended to `<file>.sdpp` unless that already holds this signer. Stale record sets are replaced as a
/// whole. With `embed`, a warning says why a supported file got a sidecar, only when one is written.
pub fn sign_folder(folder: impl AsRef<Path>, domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<PathBuf>> {
    let stderr = |message: &str| eprintln!("warning: {message}");
    let warn: &dyn Fn(&str) = match &options.warn {
        Some(hook) => hook.as_ref(),
        None => &stderr,
    };
    folder::sign_folder(folder.as_ref(), key, domain, selector, params(options), options.embed, options.embed_text, warn)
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

/// Parses one record line with the strict SDPP grammar and limits.
pub fn parse_record(line: &str) -> Result<Record> {
    crate::core::parse(line)
}

/// The record lines of a detached sidecar (strict framing).
pub fn parse_sidecar(data: &[u8]) -> Result<Vec<String>> {
    Ok(split_sidecar(data)?.into_iter().map(|l| String::from_utf8(l).expect("printable ASCII")).collect())
}

// --- 4. Verifying --------------------------------------------------------------

/// (binding, C, payload) as `sdpp verify` selects them: a sidecar is `detached`; otherwise a supported format is its
/// binding identifier, also without an embedded payload (then `C` is the whole file); any other file is `detached`
/// without a payload.
fn signed_target(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<(String, Vec<u8>, Option<Vec<u8>>)> {
    if let Some(s) = sidecar {
        return Ok(("detached".into(), data.to_vec(), Some(s.to_vec())));
    }
    match embed::extract(data, filename)? {
        Some(found) => Ok((found.format, found.content, found.payload)),
        None => Ok(("detached".into(), data.to_vec(), None)),
    }
}

/// Checks digests and ML-DSA signatures with the enclosed keys, without network access. Says nothing about domain
/// authorization; an unsigned file yields an empty list.
pub fn verify_offline(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<Vec<OfflineResult>> {
    let (binding, content, payload) = signed_target(data, sidecar, filename)?;
    let Some(payload) = payload else { return Ok(vec![]) };
    let digest = Sha512::digest(&content);
    let mut results = vec![];
    for line in split_sidecar(&payload)? {
        let parsed = match crate::core::parse_any(std::str::from_utf8(&line).unwrap_or("")) {
            Ok(p) => p,
            Err(e) => {
                results.push(OfflineResult {
                    domain: None,
                    selector: None,
                    algorithm: None,
                    time: None,
                    valid: false,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let record = &parsed.record;
        let result = |valid: bool, reason: String| OfflineResult {
            domain: Some(record.domain.clone()),
            selector: Some(record.selector.clone()),
            algorithm: Some(record.algorithm.clone()),
            time: Some(record.time),
            valid,
            reason,
        };
        let Some(algorithm) = parsed.known else {
            results.push(result(false, format!("Unsupported signature algorithm '{}'", record.algorithm)));
            continue;
        };
        if record.digest != digest.as_slice() {
            results.push(result(false, "Content digest mismatch".into()));
        } else if !crate::core::verify_signature(algorithm, record, &binding)? {
            results.push(result(false, "Signature does not match the enclosed key".into()));
        } else {
            results.push(result(true, format!("Signature verifies with the enclosed {} key", record.algorithm)));
        }
    }
    Ok(results)
}

fn roots(trust: &TsaTrust) -> Result<TsaRoots> {
    match trust {
        TsaTrust::Public => TsaRoots::public(),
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

/// The accepted algorithms of a local policy; `None` accepts every implemented algorithm.
fn check_policy(names: Option<&[String]>) -> Result<Option<Vec<Algorithm>>> {
    let Some(names) = names.filter(|n| !n.is_empty()) else { return Ok(None) };
    names.iter().map(|n| keys::algorithm_named(n)).collect::<Result<Vec<_>>>().map(Some)
}

/// The full SDPP verification procedure, like `sdpp verify`. An error only for invalid options (unknown resolver
/// or algorithm, unusable TSA roots); verification failures are statuses.
pub fn verify(data: &[u8], options: &VerifyOptions) -> Result<Report> {
    let resolver = check_resolver(&options.resolver)?.to_string();
    let policy = check_policy(options.algorithms.as_deref())?;
    let tsa = options.tsa_roots.as_ref().map(roots).transpose()?;
    let validate = |token: &[u8], target: &[u8]| -> Result<timestamps::ValidatedTimestamp> {
        timestamps::validate_precise(tsa.as_ref().expect("roots"), token, target)
    };
    options.witness.validate()?;
    if options.lookup_txt.is_some() && options.lookup_provider.is_some() {
        return invalid("Choose a single DNS hook");
    }
    match signed_target(data, options.sidecar.as_deref(), options.filename.as_deref()) {
        Ok((binding, content, payload)) => {
            let mut report = crate::core::verify_records(
                &Sha512::digest(&content),
                payload.as_deref(),
                &binding,
                policy.as_deref(),
                tsa.as_ref().map(|_| &validate as crate::core::Validator),
                options,
            );
            if report.key_lookups > 0 {
                if options.lookup_txt.is_some() || options.lookup_provider.is_some() {
                    report.dnssec_validation = Some("caller");
                } else {
                    report.dnssec_validation = Some("resolver");
                    report.resolver = Some(resolver);
                }
            }
            Ok(report)
        }
        Err(e) if e.is_format() => {
            let status = if matches!(e, Error::UnsupportedProfile(_)) { Status::UnableToVerify } else { Status::Invalid };
            let format = if options.sidecar.is_some() { None } else { detect_format(data, options.filename.as_deref()) };
            Ok(Report {
                binding: format.unwrap_or_else(|| "detached".into()),
                records: vec![RecordResult::bare(status, e.message())],
                key_lookups: 0,
                https_lookups: 0,
                dnssec_validation: None,
                resolver: None,
            })
        }
        Err(e) => Err(e),
    }
}

/// DNS-over-HTTPS (RFC 8484, DO bit) TXT lookup at [`dns_name`] with DNSSEC state.
pub fn lookup_key(domain: &str, selector: &str, resolver: &str) -> Result<Answer> {
    let name = owner(domain, selector)?;
    doh::lookup(&name, check_resolver(resolver)?)
}

/// GETs [`https_key_url`] and returns the body: HTTPS only, at most 256 octets, HTTP 200 and `text/plain`,
/// following at most one redirect allowed by [`redirect_allowed`].
pub fn fetch_https_key(domain: &str, selector: &str) -> Result<Vec<u8>> {
    doh::fetch_https_key(domain, selector)
}

/// True only for status 301, 302, 307 or 308 to `https://<alternate>/.well-known/sdpp/<selector>.txt`, where the
/// alternate is `www.<domain>` or `<domain>` without its leading `www.` label (at least two labels remaining), on
/// the default port, without userinfo, query or fragment. A relative `location` is resolved against the request URL.
pub fn redirect_allowed(domain: &str, selector: &str, status: u16, location: &str) -> bool {
    doh::redirect_allowed(domain, selector, status, location)
}

/// True when the report has at least one record and every record is `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`.
pub fn is_verified(report: &Report) -> bool {
    !report.records.is_empty() && report.records.iter().all(|r| r.status.is_verified())
}

// --- 5. RFC 3161 timestamps ----------------------------------------------------

struct TimestampTarget {
    lines: Vec<Vec<u8>>,
    index: usize,
    embedded: Option<Extracted>,
    /// The decoded signature, or with `renew` the record's last decoded `tst`.
    covered: Vec<u8>,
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
                let lines = split_sidecar(found.payload.as_deref().expect("payload"))?;
                (lines, found.format.clone(), Some(found))
            }
            _ => return invalid("No embedded SDPP signature found"),
        }
    } else {
        (split_sidecar(target)?, "detached".to_string(), None)
    };
    let index = select_record(options.record, lines.len())?;
    let parsed = crate::core::parse_any(std::str::from_utf8(&lines[index]).unwrap_or(""))?;
    let record = parsed.record;
    let Some(algorithm) = parsed.known else {
        return Err(Error::Unsupported(format!("Unsupported signature algorithm '{}'", record.algorithm)));
    };
    if let Some(found) = &embedded {
        if record.digest != Sha512::digest(&found.content).as_slice() {
            return invalid("Selected record digest does not match embedded file content");
        }
    }
    if !crate::core::verify_signature(algorithm, &record, &binding)? {
        return invalid("Selected record has an invalid signature");
    }
    if record.timestamp_tokens.len() >= MAX_TIMESTAMPS {
        return invalid("Selected record already has four timestamps");
    }
    let covered = if options.renew {
        let Some(last) = record.timestamp_tokens.last() else {
            return invalid("Selected record has no timestamp to renew");
        };
        crate::core::decode64(last, None)
            .map_err(|_| Error::InvalidArgument("Selected record's last timestamp is not canonical Base64".into()))?
    } else {
        record.signature
    };
    Ok(TimestampTarget { lines, index, embedded, covered })
}

/// A DER RFC 3161 TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce, certReq true) for the selected record of
/// a sidecar or embedded-signature file, after checking its digest and signature. The imprint covers the decoded
/// signature, or with `renew` the record's last decoded `tst`. An error if the record already has four `tst` fields.
pub fn timestamp_request(target: &[u8], options: &TimestampOptions) -> Result<Vec<u8>> {
    timestamps::request(&timestamp_target(target, options)?.covered)
}

/// POSTs a TimeStampReq to an HTTP(S) TSA URL (no redirects; default timeout 30 s) and returns the TimeStampResp
/// bytes (at most 131,072 octets). The only signing-side function that uses the network; it sends only the request.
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
    std::io::Read::read_to_end(&mut std::io::Read::take(response.into_reader(), MAX_RECORD_LINE as u64 + 1), &mut body)
        .map_err(|e| Error::Network(e.to_string()))?;
    if body.len() > MAX_RECORD_LINE {
        return Err(Error::Evidence("TSA response exceeds 131072 bytes".into()));
    }
    Ok(body)
}

/// Checks a TSA response against the request (status, nonce, imprint, policy), validates the token against
/// `tsa_roots`, appends `; tst=<token>` to the selected record and returns the new sidecar or embedded-signature
/// file. Use the same options as for [`timestamp_request`]. On any error (including a broken limit or a payload
/// that no longer fits the container) nothing is returned.
pub fn timestamp_attach(
    target: &[u8],
    request: &[u8],
    response: &[u8],
    tsa_roots: &TsaTrust,
    options: &TimestampOptions,
) -> Result<Vec<u8>> {
    let TimestampTarget { mut lines, index, embedded, covered } = timestamp_target(target, options)?;
    let token = timestamps::response_token(response, request, &covered)?;
    timestamps::validate(&roots(tsa_roots)?, &token, &covered)?;
    lines[index].extend_from_slice(b"; tst=");
    lines[index].extend_from_slice(b64(&token).as_bytes());
    if lines[index].len() > MAX_RECORD_LINE {
        return Err(Error::Format("Timestamp would exceed the 131072-octet record line limit".into()));
    }
    crate::core::parse(std::str::from_utf8(&lines[index]).unwrap_or(""))?;
    let payload = joined(&lines);
    split_sidecar(&payload)?;
    let Some(found) = embedded else { return Ok(payload) };
    embed::rewrite(target, options.filename.as_deref(), &found, &payload)
}

/// Validates one RFC 3161 token whose imprint must be SHA-512 of `target` (the decoded signature for a direct token,
/// the decoded preceding token for a renewal) against TSA roots.
pub fn verify_timestamp(token: &[u8], target: &[u8], tsa_roots: &TsaTrust) -> Result<TimestampProof> {
    timestamps::validate(&roots(tsa_roots)?, token, target)
}

/// Parses a PEM bundle of TSA root certificates (error if empty).
pub fn load_tsa_roots(pem: &[u8]) -> Result<TsaRoots> {
    timestamps::load_roots(pem)
}

// --- 6. Key history --------------------------------------------------------------
// The offline functions live in `keyhistory.rs` and are re-exported above; this is the one that uses the network.

/// GETs [`history_url`] under the rules of [`fetch_https_key`] (HTTPS only; no credentials, query or referrer; HTTP
/// 200 and `text/plain`; at most one redirect, to the same path on the alternate host that [`redirect_allowed`]
/// accepts), at most 16,777,216 octets, and returns the body. A failure is an [`Error::Discovery`] (an invalid
/// domain an [`Error::Format`]). It contacts the publisher even on the DNSSEC path, so file verifiers call it only
/// after the user opts in; [`verify`] never does.
pub fn fetch_history(domain: &str) -> Result<Vec<u8>> {
    doh::fetch_history(domain)
}