//! The optional key history of draft-lavista-sdpp-00 ("Optional Key History"; `keyhistory.py`): an append-only record
//! of a domain's key changes.
//!
//! Each entry adds, retires or revokes one selector's key. It is signed with ML-DSA (the added key proves possession,
//! `pb`; an active key of the domain endorses the change, `ob`) and linked to the previous entry by SHA-512. Domains
//! serve the entries at `https://<d>/.well-known/sdpp/history/entries.txt` and record SHA-256 of each entry in a
//! public transparency log, so monitors can detect unexpected key changes and verifiers can show when a key was added
//! and which key endorsed it. The history is informational: nothing here changes an SDPP verification result, and
//! only [`fetch_history`](crate::fetch_history) uses the network.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;
use sha2::{Digest, Sha256, Sha512};

use crate::core::{LATEST_TIME, MAX_LINE, Record, b64, decode64, iso, owner};
use crate::error::{Error, Result};
use crate::keys::PrivateKey;
use crate::mldsa::{self, Algorithm};

/// The entry version (`v=SDPPKH1`).
pub const HISTORY_ENTRY_VERSION: &str = "SDPPKH1";
/// Maximum entries per key history.
pub const MAX_HISTORY_ENTRIES: usize = 2048;
/// Maximum octets of `entries.txt`.
pub const MAX_HISTORY_OCTETS: usize = 16_777_216;
/// The path of the key history files on the domain's web server.
pub const HISTORY_DIRECTORY: &str = "/.well-known/sdpp/history/";

const KI_PREFIX: &[u8] = b"SDPP1-KH\0";
const HASH: &str = "[A-Za-z0-9+/]{86}==";
const BASE64: &str = "[A-Za-z0-9+/]+={0,2}";
const TIME: &str = "0|[1-9][0-9]{0,11}";
const ALGORITHM_NAME: &str = "[a-z][a-z0-9-]{0,31}";

fn entry_grammar() -> &'static Regex {
    static ENTRY: OnceLock<Regex> = OnceLock::new();
    ENTRY.get_or_init(|| {
        let pattern = format!(
            r"\Av=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=([a-z0-9-]+); a=({ALGORITHM_NAME}); ph=({HASH}); t=({TIME})(?:; na=({TIME}))?(?:; r=(root))?(?:; prev=({HASH}))?(?:; es=([a-z0-9-]+))?(?:; p=({BASE64}))?(?:; pb=({BASE64}))?(?:; ob=({BASE64}))?\z"
        );
        Regex::new(&pattern).expect("valid regex")
    })
}

fn key_record_grammar() -> &'static Regex {
    static KEY_RECORD: OnceLock<Regex> = OnceLock::new();
    KEY_RECORD.get_or_init(|| {
        let pattern = format!(r"\Av=SDPP1; a=({ALGORITHM_NAME}); ph=(?:({HASH})(?:; na=({TIME}))?)?\z");
        Regex::new(&pattern).expect("valid regex")
    })
}

// --- Types -----------------------------------------------------------------------------------------------------------

/// A malformed entry or history, or a broken chain rule: a *format* error, carried by [`Error::History`]. `code`
/// names the rule (`malformed`, `broken-chain`, ...) and `index` is the 0-based entry index, or `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryError {
    pub code: String,
    pub index: Option<usize>,
    pub message: String,
}

impl HistoryError {
    fn new(message: impl Into<String>, code: &str, index: Option<usize>) -> Self {
        HistoryError { code: code.to_string(), index, message: message.into() }
    }

    fn malformed(message: impl Into<String>) -> Self {
        HistoryError::new(message, "malformed", None)
    }
}

impl fmt::Display for HistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HistoryError {}

impl From<HistoryError> for Error {
    fn from(err: HistoryError) -> Self {
        Error::History(err)
    }
}

/// A format error from a shared helper (`owner`, `decode64`) as a `malformed` history error.
fn malformed(err: Error) -> HistoryError {
    HistoryError::malformed(err.message())
}

/// What an entry does to its selector's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistoryEvent {
    Add,
    Retire,
    Revoke,
}

impl HistoryEvent {
    /// `add`, `retire` or `revoke`.
    pub fn as_str(self) -> &'static str {
        match self {
            HistoryEvent::Add => "add",
            HistoryEvent::Retire => "retire",
            HistoryEvent::Revoke => "revoke",
        }
    }
}

impl fmt::Display for HistoryEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The level of a [`HistoryFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistoryLevel {
    Error,
    Warning,
    Note,
}

impl HistoryLevel {
    /// `error`, `warning` or `note`.
    pub fn as_str(self) -> &'static str {
        match self {
            HistoryLevel::Error => "error",
            HistoryLevel::Warning => "warning",
            HistoryLevel::Note => "note",
        }
    }
}

impl fmt::Display for HistoryLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The role of an entry signature in [`history_signing_input`]: `pop` (`pb`, the added key's proof of possession) or
/// `endorse` (`ob`, the endorsing key's approval).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistoryRole {
    Pop,
    Endorse,
}

impl HistoryRole {
    /// `pop` or `endorse`.
    pub fn as_str(self) -> &'static str {
        match self {
            HistoryRole::Pop => "pop",
            HistoryRole::Endorse => "endorse",
        }
    }
}

impl fmt::Display for HistoryRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HistoryRole {
    type Err = Error;

    /// `pop` or `endorse`; another role is [`Error::InvalidArgument`].
    fn from_str(role: &str) -> Result<Self> {
        match role {
            "pop" => Ok(HistoryRole::Pop),
            "endorse" => Ok(HistoryRole::Endorse),
            _ => Err(Error::InvalidArgument("The role is pop or endorse".into())),
        }
    }
}

/// One parsed entry. `key_fingerprint` is the decoded `ph`; `public_key` (`p`) is present on `add` only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The exact entry line, without LF.
    pub line: String,
    /// `U`: the line up to (not including) `; pb=`, else up to `; ob=`, else the whole line.
    pub unsigned: String,
    pub event: HistoryEvent,
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    pub key_fingerprint: Vec<u8>,
    /// `t`, in Unix seconds.
    pub time: u64,
    /// `na`, the retirement cutoff in Unix seconds.
    pub not_after: Option<u64>,
    /// `r=root`.
    pub root: bool,
    /// The decoded `prev`.
    pub prev: Option<Vec<u8>>,
    /// `es`, the endorsing selector.
    pub endorser: Option<String>,
    pub public_key: Option<Vec<u8>>,
    /// The decoded `ob`.
    pub endorsement: Option<Vec<u8>>,
}

impl HistoryEntry {
    /// SHA-512 of the exact line: what the next entry's `prev` and a record's `kh` commit to.
    pub fn digest(&self) -> Vec<u8> {
        Sha512::digest(self.line.as_bytes()).to_vec()
    }
}

/// A selector's key as the history records it. `added` and `revoked` are entry indexes; `anchor` is the index of the
/// unendorsed entry its endorsements trace back to (0 unless continuity broke).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryKey {
    pub selector: String,
    pub algorithm: String,
    pub key_fingerprint: Vec<u8>,
    pub public_key: Vec<u8>,
    pub root: bool,
    pub added: usize,
    /// The endorser of its `add`.
    pub endorsed_by: Option<String>,
    pub anchor: usize,
    /// The retirement cutoff from its `add` or `retire`.
    pub not_after: Option<u64>,
    pub revoked: Option<usize>,
}

/// A chain error, warning or note (`index` is the entry, or `None` when it concerns the whole history), or a DNS
/// comparison warning (`selector`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryFinding {
    pub index: Option<usize>,
    pub level: HistoryLevel,
    pub code: String,
    /// Free wording.
    pub text: String,
    /// Set only by [`compare_history_dns`].
    pub selector: Option<String>,
}

impl HistoryFinding {
    fn new(index: Option<usize>, level: HistoryLevel, code: &str, text: impl Into<String>) -> Self {
        HistoryFinding { index, level, code: code.to_string(), text: text.into(), selector: None }
    }
}

/// The result of [`verify_history`]: the entries accepted before any error, the keys they define (in order of
/// addition; selectors are unique) and the findings in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryReport {
    pub domain: String,
    pub entries: Vec<HistoryEntry>,
    pub keys: Vec<HistoryKey>,
    pub findings: Vec<HistoryFinding>,
}

impl HistoryReport {
    fn new(domain: &str) -> Self {
        HistoryReport { domain: domain.to_string(), entries: vec![], keys: vec![], findings: vec![] }
    }

    /// No finding is an error.
    pub fn valid(&self) -> bool {
        self.error().is_none()
    }

    /// The first error finding.
    pub fn error(&self) -> Option<&HistoryFinding> {
        self.findings.iter().find(|f| f.level == HistoryLevel::Error)
    }

    /// The key the history records for `selector`.
    pub fn key(&self, selector: &str) -> Option<&HistoryKey> {
        self.keys.iter().find(|k| k.selector == selector)
    }
}

/// Options for [`history_add`], [`history_retire`] and [`history_revoke`].
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryOptions<'a> {
    /// The entry time `t` in Unix seconds (default: now).
    pub time: Option<u64>,
    /// The selector and private key of an active key that endorses the change (`es` and `ob`). Without it every entry
    /// after the first is an unendorsed change, which verifiers and monitors flag.
    pub endorser: Option<(&'a str, &'a PrivateKey)>,
    /// [`history_add`] only: add a root key (`r=root`), which endorses changes but never signs content.
    pub root: bool,
    /// [`history_add`] only: the retirement cutoff `na` of the added key.
    pub not_after: Option<u64>,
}

// --- Locations -------------------------------------------------------------------------------------------------------

fn check_domain(domain: &str) -> Result<()> {
    owner(domain, "a").map(|_| ())
}

/// `https://<domain>/.well-known/sdpp/history/entries.txt`.
pub fn history_url(domain: &str) -> Result<String> {
    check_domain(domain)?;
    Ok(format!("https://{domain}{HISTORY_DIRECTORY}entries.txt"))
}

/// `https://<domain>/.well-known/sdpp/history/<index>.proof`: the transparency-log proof of entry `index`. An
/// [`Error::InvalidArgument`] unless the index is from 0 to 2047.
pub fn history_proof_url(domain: &str, index: i64) -> Result<String> {
    check_domain(domain)?;
    if !(0..MAX_HISTORY_ENTRIES as i64).contains(&index) {
        return Err(Error::InvalidArgument(format!(
            "Entry index must be an integer from 0 to {}",
            MAX_HISTORY_ENTRIES - 1
        )));
    }
    Ok(format!("https://{domain}{HISTORY_DIRECTORY}{index}.proof"))
}

/// `https://<domain>/.well-known/sdpp/history/submitter.pub`: the log submitter's public key.
pub fn history_submitter_url(domain: &str) -> Result<String> {
    check_domain(domain)?;
    Ok(format!("https://{domain}{HISTORY_DIRECTORY}submitter.pub"))
}

// --- Entries ---------------------------------------------------------------------------------------------------------

/// `KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U`, the input of `pb` (role `pop`) or `ob` (role `endorse`), for
/// external signers such as an offline root key. Parse a role name with [`HistoryRole::from_str`].
pub fn history_signing_input(role: HistoryRole, unsigned: &str) -> Vec<u8> {
    let role = role.as_str().as_bytes();
    let mut input = Vec::with_capacity(KI_PREFIX.len() + role.len() + 1 + unsigned.len());
    input.extend_from_slice(KI_PREFIX);
    input.extend_from_slice(role);
    input.push(0);
    input.extend_from_slice(unsigned.as_bytes());
    input
}

fn verifies(algorithm: Algorithm, public: &[u8], signature: &[u8], message: &[u8]) -> bool {
    public.len() == algorithm.public_key_len()
        && signature.len() == algorithm.signature_len()
        && mldsa::verify(algorithm, public, message, signature)
}

/// One entry, checked on its own: the grammar, the entry rules and the proof of possession `pb`. Every failure is
/// [`Error::History`] with code `malformed`.
pub fn parse_history_entry(line: &str) -> Result<HistoryEntry> {
    Ok(parse_entry(line)?)
}

fn parse_entry(line: &str) -> Result<HistoryEntry, HistoryError> {
    if line.len() > MAX_LINE {
        return Err(HistoryError::malformed("Entry missing or longer than 131072 octets"));
    }
    let Some(m) = entry_grammar().captures(line) else {
        return Err(HistoryError::malformed("Malformed key history entry"));
    };
    let text = |i: usize| m.get(i).map(|g| g.as_str());
    let field = |i: usize| text(i).unwrap_or_default();
    let (event, domain, selector, algorithm, ph, t) = (field(1), field(2), field(3), field(4), field(5), field(6));
    let (na, root, prev, es, p, pb, ob) = (text(7), text(8), text(9), text(10), text(11), text(12), text(13));
    for name in std::iter::once(selector).chain(es) {
        owner(domain, name).map_err(malformed)?;
    }
    let Some(info) = Algorithm::from_name(algorithm) else {
        return Err(HistoryError::malformed(format!("Unsupported algorithm {algorithm}")));
    };
    // At most 12 digits, so these always parse.
    let when: u64 = t.parse().unwrap_or(u64::MAX);
    let cutoff: Option<u64> = na.map(|v| v.parse().unwrap_or(u64::MAX));
    if when > LATEST_TIME || cutoff.is_some_and(|c| c > LATEST_TIME) {
        return Err(HistoryError::malformed("Time out of range"));
    }
    if es.is_none() != ob.is_none() {
        return Err(HistoryError::malformed("es and ob must appear together"));
    }
    let unsigned = match m.get(12).or_else(|| m.get(13)) {
        Some(signature) => &line[..signature.start() - 5],
        None => line,
    };
    let key_fingerprint = decode64(ph, Some(64)).map_err(malformed)?;
    let event = match event {
        "add" => HistoryEvent::Add,
        "retire" => HistoryEvent::Retire,
        _ => HistoryEvent::Revoke,
    };
    let mut public_key = None;
    if event == HistoryEvent::Add {
        let (Some(p), Some(pb)) = (p, pb) else {
            return Err(HistoryError::malformed("An add entry needs p and pb"));
        };
        if es == Some(selector) {
            return Err(HistoryError::malformed("A key cannot endorse its own addition"));
        }
        let public = decode64(p, Some(info.public_key_len())).map_err(malformed)?;
        if Sha512::digest(&public).as_slice() != key_fingerprint.as_slice() {
            return Err(HistoryError::malformed("ph is not the SHA-512 of p"));
        }
        let proof = decode64(pb, Some(info.signature_len())).map_err(malformed)?;
        if !verifies(info, &public, &proof, &history_signing_input(HistoryRole::Pop, unsigned)) {
            return Err(HistoryError::malformed("The proof of possession (pb) does not verify"));
        }
        public_key = Some(public);
    } else if root.is_some() || p.is_some() || pb.is_some() {
        return Err(HistoryError::malformed(format!("A {event} entry has no r, p or pb")));
    } else if (event == HistoryEvent::Retire) != cutoff.is_some() {
        return Err(HistoryError::malformed("A retire entry needs na, and a revoke entry has none"));
    }
    Ok(HistoryEntry {
        line: line.to_string(),
        unsigned: unsigned.to_string(),
        event,
        domain: domain.to_string(),
        selector: selector.to_string(),
        algorithm: algorithm.to_string(),
        key_fingerprint,
        time: when,
        not_after: cutoff,
        root: root.is_some(),
        prev: prev.map(|v| decode64(v, Some(64))).transpose().map_err(malformed)?,
        endorser: es.map(str::to_string),
        public_key,
        endorsement: ob.map(|v| decode64(v, None)).transpose().map_err(malformed)?,
    })
}

fn printable(line: &[u8]) -> bool {
    !line.is_empty() && line.len() <= MAX_LINE && line.iter().all(|c| (b' '..=b'~').contains(c))
}

/// The entries of `entries.txt`: printable ASCII lines of at most 131072 octets, each ending in LF, no empty lines, at
/// most 2048 entries and 16777216 octets (so CRLF is refused). Empty input has no entries. A failure is
/// [`Error::History`] `malformed` with no index.
pub fn split_history(data: &[u8]) -> Result<Vec<String>> {
    Ok(split(data)?)
}

fn split(data: &[u8]) -> Result<Vec<String>, HistoryError> {
    let Some((&last, body)) = data.split_last() else { return Ok(vec![]) };
    if data.len() > MAX_HISTORY_OCTETS {
        return Err(HistoryError::malformed(format!("The key history exceeds {MAX_HISTORY_OCTETS} octets")));
    }
    if last != b'\n' {
        return Err(HistoryError::malformed("Every key history entry must end in LF"));
    }
    if body.iter().filter(|c| **c == b'\n').count() >= MAX_HISTORY_ENTRIES {
        return Err(HistoryError::malformed(format!("The key history has more than {MAX_HISTORY_ENTRIES} entries")));
    }
    let lines: Vec<&[u8]> = body.split(|c| *c == b'\n').collect();
    if !lines.iter().all(|line| printable(line)) {
        return Err(HistoryError::malformed("Empty line, line over 131072 octets, or octet outside printable ASCII"));
    }
    Ok(lines.into_iter().map(|line| String::from_utf8_lossy(line).into_owned()).collect())
}

// --- Verification ----------------------------------------------------------------------------------------------------

/// Checks a domain's whole history in order (the chain rules of `libraries/API.md`). Checking stops at the first
/// error, whose index and code are reported and after which nothing is trusted; unendorsed changes after the first
/// entry are `unendorsed` warnings. An invalid `domain` is an error, not a finding.
pub fn verify_history<S: AsRef<str>>(lines: &[S], domain: &str) -> Result<HistoryReport> {
    check_domain(domain)?;
    let mut report = HistoryReport::new(domain);
    if lines.len() > MAX_HISTORY_ENTRIES {
        let text = format!("The key history has more than {MAX_HISTORY_ENTRIES} entries");
        report.findings.push(HistoryFinding::new(Some(MAX_HISTORY_ENTRIES), HistoryLevel::Error, "malformed", text));
        return Ok(report);
    }
    if lines.is_empty() {
        report.findings.push(HistoryFinding::new(None, HistoryLevel::Error, "empty", "The key history has no entries"));
        return Ok(report);
    }
    for (i, line) in lines.iter().enumerate() {
        match parse_entry(line.as_ref()).and_then(|entry| apply(&mut report, i, &entry).map(|()| entry)) {
            Ok(entry) => report.entries.push(entry),
            Err(err) => {
                report.findings.push(HistoryFinding::new(Some(i), HistoryLevel::Error, &err.code, err.message));
                return Ok(report);
            }
        }
    }
    Ok(report)
}

/// [`split_history`] then [`verify_history`]; a framing error becomes a report with no entries and one `malformed`
/// error without index.
pub fn read_history(data: &[u8], domain: &str) -> Result<HistoryReport> {
    match split(data) {
        Ok(lines) => verify_history(&lines, domain),
        Err(err) => {
            check_domain(domain)?;
            let mut report = HistoryReport::new(domain);
            report.findings.push(HistoryFinding::new(None, HistoryLevel::Error, "malformed", err.message));
            Ok(report)
        }
    }
}

/// Entry `i` against the report so far: an error for the first broken chain rule; findings and keys otherwise.
fn apply(report: &mut HistoryReport, i: usize, entry: &HistoryEntry) -> Result<(), HistoryError> {
    let fail = |message: String, code: &str| Err(HistoryError::new(message, code, None));
    if entry.domain != report.domain {
        return fail(format!("The entry is for {}, not {}", entry.domain, report.domain), "wrong-domain");
    }
    match report.entries.last() {
        None => {
            if entry.event != HistoryEvent::Add || entry.prev.is_some() || entry.endorser.is_some() {
                return fail("The first entry must add a key, without prev or an endorsement".into(), "bad-genesis");
            }
            let text = format!("{} is the first key, trusted on first use", entry.selector);
            report.findings.push(HistoryFinding::new(Some(i), HistoryLevel::Note, "genesis", text));
        }
        Some(previous) => {
            if entry.prev.as_deref() != Some(previous.digest().as_slice()) {
                return fail("prev is not the SHA-512 of the previous entry".into(), "broken-chain");
            }
            if entry.time < previous.time {
                return fail("t is earlier than the previous entry's t".into(), "time-reversal");
            }
        }
    }
    let mut endorser_anchor = None;
    if let Some(es) = &entry.endorser {
        let active = || report.keys.iter().filter(|k| k.revoked.is_none());
        let Some(endorser) = active().find(|k| &k.selector == es) else {
            return fail(format!("The endorser {es} is not an active key"), "bad-endorser");
        };
        let roots: Vec<&str> = active().filter(|k| k.root).map(|k| k.selector.as_str()).collect();
        let own_change = entry.event != HistoryEvent::Add && es == &entry.selector;
        if !roots.is_empty() && !endorser.root && !own_change {
            let text = format!("While a root key is active, only a root key ({}) endorses", roots.join(", "));
            return fail(text, "needs-root");
        }
        let verified = Algorithm::from_name(&endorser.algorithm).is_some_and(|algorithm| {
            let input = history_signing_input(HistoryRole::Endorse, &entry.unsigned);
            verifies(algorithm, &endorser.public_key, entry.endorsement.as_deref().unwrap_or_default(), &input)
        });
        if !verified {
            return fail(format!("The endorsement by {es} does not verify"), "bad-endorsement");
        }
        endorser_anchor = Some(endorser.anchor);
    } else if !report.entries.is_empty() {
        let text = format!("Unendorsed {} of {}: no active key approved it", entry.event, entry.selector);
        report.findings.push(HistoryFinding::new(Some(i), HistoryLevel::Warning, "unendorsed", text));
    }
    let position = report.keys.iter().position(|k| k.selector == entry.selector);
    if entry.event == HistoryEvent::Add {
        if position.is_some() {
            let text = format!("The selector {} was already added; selectors are never reused", entry.selector);
            return fail(text, "reused-selector");
        }
        report.keys.push(HistoryKey {
            selector: entry.selector.clone(),
            algorithm: entry.algorithm.clone(),
            key_fingerprint: entry.key_fingerprint.clone(),
            public_key: entry.public_key.clone().unwrap_or_default(),
            root: entry.root,
            added: i,
            endorsed_by: entry.endorser.clone(),
            anchor: endorser_anchor.unwrap_or(i),
            not_after: entry.not_after,
            revoked: None,
        });
        return Ok(());
    }
    let Some(key) = position.map(|p| &mut report.keys[p]).filter(|k| k.revoked.is_none()) else {
        return fail(format!("{} is not an active key", entry.selector), "not-active");
    };
    if key.algorithm != entry.algorithm || key.key_fingerprint != entry.key_fingerprint {
        return fail(format!("a or ph differs from the key added for {}", entry.selector), "wrong-key");
    }
    if entry.event == HistoryEvent::Retire {
        if key.not_after.is_some() {
            return fail(format!("{} already has a retirement cutoff", entry.selector), "already-retired");
        }
        key.not_after = entry.not_after;
    } else {
        key.revoked = Some(i);
    }
    Ok(())
}

/// `YYYY-MM-DD` (UTC) of Unix seconds.
fn date(seconds: u64) -> String {
    iso(seconds)[..10].to_string()
}

fn count(n: usize) -> String {
    if n == 1 { "1 entry".into() } else { format!("{n} entries") }
}

/// The one line a verifier shows beside, never instead of, the SDPP result of a record signed by `selector` with
/// `public_key` (the exact texts of `libraries/API.md`).
pub fn history_key_summary(report: &HistoryReport, selector: &str, public_key: &[u8]) -> String {
    if let Some(error) = report.error() {
        let at = error.index.map(|i| format!(" at entry #{i}")).unwrap_or_default();
        return format!("Key history: INVALID{at} ({})", error.code);
    }
    let Some(key) = report.key(selector) else {
        return format!("Key history: WARNING, {selector} is not in the key history of {}", report.domain);
    };
    if key.key_fingerprint.as_slice() != Sha512::digest(public_key).as_slice() {
        return format!("Key history: WARNING, this is not the key the history records for {selector}");
    }
    let endorser = key.endorsed_by.as_deref().unwrap_or("None");
    let how = if key.added == 0 {
        "first key, trusted on first use".to_string()
    } else if key.anchor == key.added {
        "WARNING: unendorsed change".to_string()
    } else if key.anchor != 0 {
        format!("endorsed by {endorser}, but WARNING: that traces back to the unendorsed entry #{}", key.anchor)
    } else {
        format!("endorsed by {endorser}")
    };
    let mut parts = vec![format!("Key history: {selector} added {}, {how}", date(report.entries[key.added].time))];
    if key.root {
        parts.push("WARNING: this is a root key, which must not sign content".into());
    }
    if let Some(not_after) = key.not_after {
        parts.push(format!("retired from {}", date(not_after)));
    }
    if let Some(revoked) = key.revoked {
        let revoke = &report.entries[revoked];
        let unendorsed = if revoke.endorser.is_none() { " (WARNING: unendorsed)" } else { "" };
        parts.push(format!("revoked {}{unendorsed}", date(revoke.time)));
    }
    let unendorsed = report.findings.iter().filter(|f| f.code == "unendorsed").count();
    let tail = if unendorsed > 0 { format!(", {unendorsed} unendorsed") } else { String::new() };
    parts.push(count(report.entries.len()) + &tail);
    parts.join("; ")
}

// --- Monitoring ------------------------------------------------------------------------------------------------------

/// Warnings from comparing a valid history with live key records, for monitors: `dns` maps each selector to its single
/// SDPP key record TXT string, or `None` when there is none. Pass every selector in the history and any seen in signed
/// content; active non-root history keys missing from `dns` count as absent. Sorted by selector, with `selector` set
/// and no index; empty for an invalid history.
pub fn compare_history_dns(report: &HistoryReport, dns: &BTreeMap<String, Option<String>>) -> Vec<HistoryFinding> {
    if !report.valid() {
        return vec![];
    }
    let mut found = vec![];
    let mut warn = |selector: &str, code: &str, text: String| {
        let finding = HistoryFinding::new(None, HistoryLevel::Warning, code, text);
        found.push(HistoryFinding { selector: Some(selector.to_string()), ..finding });
    };
    let implied = report.keys.iter().filter(|k| k.revoked.is_none() && !k.root).map(|k| k.selector.as_str());
    let selectors: BTreeSet<&str> = dns.keys().map(String::as_str).chain(implied).collect();
    for selector in selectors {
        let key = report.key(selector);
        let Some(txt) = dns.get(selector).and_then(|txt| txt.as_deref()) else {
            if key.is_some_and(|k| k.revoked.is_none() && !k.root) {
                warn(selector, "missing-from-dns", format!("{selector} is active in the history but has no key record"));
            }
            continue;
        };
        let parsed = key_record_grammar().captures(txt).and_then(|m| {
            let ph = match m.get(2) {
                Some(ph) => Some(decode64(ph.as_str(), Some(64)).ok()?),
                None => None,
            };
            let cutoff = match m.get(3) {
                Some(na) => Some(na.as_str().parse::<u64>().ok().filter(|c| *c <= LATEST_TIME)?),
                None => None,
            };
            Some((m.get(1).map_or("", |a| a.as_str()), ph, cutoff))
        });
        let Some((algorithm, ph, cutoff)) = parsed else {
            warn(selector, "malformed-dns", format!("The key record of {selector} is malformed"));
            continue;
        };
        match (key, ph) {
            (None, Some(_)) => {
                warn(selector, "not-in-history", format!("DNS publishes a key for {selector}, which the history lacks"))
            }
            (None, None) => {}
            (Some(key), None) => {
                if key.revoked.is_none() {
                    warn(selector, "revocation-not-logged", format!("{selector} is revoked in DNS but not in the history"));
                }
            }
            (Some(key), Some(ph)) => {
                if key.revoked.is_some() {
                    warn(selector, "revoked-key-in-dns", format!("{selector} is revoked in the history but still published"));
                } else if algorithm != key.algorithm || ph != key.key_fingerprint {
                    warn(selector, "dns-key-changed", format!("DNS publishes a different key for {selector} than the history"));
                } else if key.root {
                    warn(selector, "root-key-in-dns", format!("The root key {selector} is published in DNS; keep it offline"));
                } else if cutoff != key.not_after {
                    let text = format!("DNS and the history disagree on the retirement cutoff of {selector}");
                    warn(selector, "na-mismatch", text);
                }
            }
        }
    }
    found
}

/// Groups of different entries, gathered from anywhere, for the same domain with the same `prev` (or rival first
/// entries): the groups with more than one distinct line, in order of first occurrence, each sorted in ASCII order. An
/// honest publisher never produces one. A line that does not parse is [`Error::History`] `malformed`.
pub fn find_history_forks<S: AsRef<str>>(lines: &[S]) -> Result<Vec<Vec<String>>> {
    let mut groups: IndexMap<(String, Option<Vec<u8>>), BTreeSet<&str>> = IndexMap::new();
    for line in lines {
        let entry = parse_entry(line.as_ref())?;
        groups.entry((entry.domain, entry.prev)).or_default().insert(line.as_ref());
    }
    Ok(groups
        .into_values()
        .filter(|group| group.len() > 1)
        .map(|group| group.into_iter().map(str::to_string).collect())
        .collect())
}

/// `None` when `current` keeps every entry of a previously seen copy `pinned` (it may append); otherwise the first
/// index that was rewritten or removed.
pub fn history_divergence<A: AsRef<str>, B: AsRef<str>>(pinned: &[A], current: &[B]) -> Option<usize> {
    pinned.iter().enumerate().position(|(i, line)| current.get(i).is_none_or(|c| c.as_ref() != line.as_ref()))
}

/// The 32 octets recorded in a transparency log for an entry: SHA-256 of the line without its LF. An
/// [`Error::InvalidArgument`] for an empty line, a line over 131072 octets or an octet outside printable ASCII; the
/// entry is not otherwise parsed.
pub fn history_log_message(line: &str) -> Result<[u8; 32]> {
    if !printable(line.as_bytes()) {
        return Err(Error::InvalidArgument("Expected a key history entry line".into()));
    }
    let mut message = [0u8; 32];
    message.copy_from_slice(&Sha256::digest(line.as_bytes()));
    Ok(message)
}

// --- The kh evidence field -------------------------------------------------------------------------------------------

/// The `kh` value for records signed now (the `history_pointer` signing option): canonical Base64 SHA-512 of the
/// newest entry. An [`Error::InvalidArgument`] for an empty history.
pub fn history_pointer<S: AsRef<str>>(lines: &[S]) -> Result<String> {
    let Some(newest) = lines.last() else {
        return Err(Error::InvalidArgument("An empty key history has no newest entry".into()));
    };
    Ok(b64(&Sha512::digest(newest.as_ref().as_bytes())))
}

/// Where a record's `kh` pointer places its signing in a valid history of its domain: a `pointer-found` note at entry
/// `j`, with `pointer-before-added` or `pointer-after-revoked` warnings when the signing selector was added after `j`
/// or revoked at or before `j`; otherwise one `pointer-ambiguous`, `pointer-malformed` or `pointer-not-found` warning
/// without index. Empty when the record has no `kh`, the history is invalid or the domains differ.
pub fn check_history_pointer(report: &HistoryReport, record: &Record) -> Vec<HistoryFinding> {
    let values: Vec<&str> = record.evidence.iter().filter(|(name, _)| name == "kh").map(|(_, v)| v.as_str()).collect();
    if values.is_empty() || !report.valid() || record.domain != report.domain {
        return vec![];
    }
    let warning = |code: &str, text: &str| vec![HistoryFinding::new(None, HistoryLevel::Warning, code, text)];
    if values.len() > 1 {
        return warning("pointer-ambiguous", "The record has more than one kh pointer; all are ignored");
    }
    let Ok(digest) = decode64(values[0], Some(64)) else {
        return warning("pointer-malformed", "The kh pointer is not a SHA-512 entry hash");
    };
    let Some(j) = report.entries.iter().position(|entry| entry.digest() == digest) else {
        return warning(
            "pointer-not-found",
            "The kh pointer matches no entry: the history was rewritten or the pointer altered",
        );
    };
    let text = format!("The record claims to have been signed when the history had {}", count(j + 1));
    let mut found = vec![HistoryFinding::new(Some(j), HistoryLevel::Note, "pointer-found", text)];
    if let Some(key) = report.key(&record.selector) {
        if key.added > j {
            let text = format!("{} was added after entry #{j}", record.selector);
            found.push(HistoryFinding::new(Some(j), HistoryLevel::Warning, "pointer-before-added", text));
        }
        if key.revoked.is_some_and(|revoked| revoked <= j) {
            let text = format!("{} was revoked at or before entry #{j}", record.selector);
            found.push(HistoryFinding::new(Some(j), HistoryLevel::Warning, "pointer-after-revoked", text));
        }
    }
    found
}

// --- Publishing ------------------------------------------------------------------------------------------------------

fn entry_time(value: Option<u64>) -> Result<u64> {
    let when = value.unwrap_or_else(crate::now);
    if when > LATEST_TIME {
        return Err(Error::InvalidArgument("Times are integers from 0 to 253402300799".into()));
    }
    Ok(when)
}

/// The report of a valid non-empty `lines`, `None` for an empty one; an invalid history is its error.
fn existing(lines: &[&str], domain: &str) -> Result<Option<HistoryReport>> {
    if lines.is_empty() {
        check_domain(domain)?;
        return Ok(None);
    }
    let report = verify_history(lines, domain)?;
    if let Some(error) = report.error() {
        let at = error.index.map(|i| format!(" at entry #{i}")).unwrap_or_default();
        let message = format!("The existing key history is invalid{at} ({}): {}", error.code, error.text);
        return Err(HistoryError::new(message, &error.code, error.index).into());
    }
    Ok(Some(report))
}

/// The unsigned fields in grammar order, through `es`.
#[allow(clippy::too_many_arguments)]
fn fields(
    event: HistoryEvent,
    domain: &str,
    selector: &str,
    algorithm: &str,
    key_fingerprint: &[u8],
    when: u64,
    not_after: Option<u64>,
    root: bool,
    lines: &[&str],
    endorser: Option<(&str, &PrivateKey)>,
) -> Result<Vec<String>> {
    let mut fields = vec![
        format!("v={HISTORY_ENTRY_VERSION}"),
        format!("e={event}"),
        format!("d={domain}"),
        format!("s={selector}"),
        format!("a={algorithm}"),
        format!("ph={}", b64(key_fingerprint)),
        format!("t={when}"),
    ];
    if let Some(not_after) = not_after {
        fields.push(format!("na={}", entry_time(Some(not_after))?));
    }
    if root {
        fields.push("r=root".into());
    }
    if !lines.is_empty() {
        fields.push(format!("prev={}", history_pointer(lines)?));
    }
    if let Some((es, _)) = endorser {
        owner(domain, es)?;
        fields.push(format!("es={es}"));
    }
    Ok(fields)
}

/// `unsigned` with `pb` (by `key`) and `ob` (by the endorser) appended, unless the result would break the history.
fn finish(
    lines: &[&str],
    domain: &str,
    unsigned: String,
    key: Option<&PrivateKey>,
    endorser: Option<(&str, &PrivateKey)>,
) -> Result<String> {
    let mut line = unsigned.clone();
    if let Some(key) = key {
        line += "; pb=";
        line += &b64(&key.sign(&history_signing_input(HistoryRole::Pop, &unsigned), false)?);
    }
    if let Some((_, endorsing)) = endorser {
        line += "; ob=";
        line += &b64(&endorsing.sign(&history_signing_input(HistoryRole::Endorse, &unsigned), false)?);
    }
    let report = {
        let mut extended = lines.to_vec();
        extended.push(&line);
        verify_history(&extended, domain)?
    };
    if let Some(error) = report.error() {
        let message = format!("The new entry would break the key history ({}): {}", error.code, error.text);
        return Err(HistoryError::new(message, &error.code, error.index).into());
    }
    Ok(line)
}

fn as_strs<S: AsRef<str>>(lines: &[S]) -> Vec<&str> {
    lines.iter().map(AsRef::as_ref).collect()
}

/// The `add` entry (without LF) that appends `key` under `selector` to the valid history `lines` (empty to start one),
/// with options `time`, `endorser`, `root` and `not_after`. Fields are in grammar order, with `prev` =
/// [`history_pointer`]`(lines)` when `lines` is not empty, then `; pb=` and, with an endorser, `; ob=` (hedged
/// signatures). Never returns an entry that breaks a rule: an invalid `lines` is [`Error::History`] with that
/// history's error code and index, and an entry that would break a chain rule is that rule's code (for example
/// `needs-root`, `reused-selector`, or `bad-genesis` for an endorsed first entry).
pub fn history_add<S: AsRef<str>>(
    lines: &[S],
    domain: &str,
    selector: &str,
    key: &PrivateKey,
    options: &HistoryOptions,
) -> Result<String> {
    let lines = as_strs(lines);
    existing(&lines, domain)?;
    owner(domain, selector)?;
    let public = key.public_key();
    let when = entry_time(options.time)?;
    let mut fields = fields(
        HistoryEvent::Add,
        domain,
        selector,
        key.algorithm(),
        &Sha512::digest(public),
        when,
        options.not_after,
        options.root,
        &lines,
        options.endorser,
    )?;
    fields.push(format!("p={}", b64(public)));
    finish(&lines, domain, fields.join("; "), Some(key), options.endorser)
}

fn change<S: AsRef<str>>(
    event: HistoryEvent,
    lines: &[S],
    domain: &str,
    selector: &str,
    not_after: Option<u64>,
    options: &HistoryOptions,
) -> Result<String> {
    if options.root || options.not_after.is_some() {
        return Err(Error::InvalidArgument("The root and not_after options apply only to history_add".into()));
    }
    let lines = as_strs(lines);
    let report = existing(&lines, domain)?;
    let Some(key) = report.as_ref().and_then(|r| r.key(selector)).filter(|k| k.revoked.is_none()) else {
        let message = format!("{selector} is not an active key in the history");
        return Err(HistoryError::new(message, "not-active", Some(lines.len())).into());
    };
    let when = entry_time(options.time)?;
    let fields = fields(
        event,
        domain,
        selector,
        &key.algorithm,
        &key.key_fingerprint,
        when,
        not_after,
        false,
        &lines,
        options.endorser,
    )?;
    finish(&lines, domain, fields.join("; "), None, options.endorser)
}

/// The `retire` entry that sets the retirement cutoff `not_after` (the key record's `na`) of an active key, with
/// options `time` and `endorser`; `a` and `ph` come from the history. The key may endorse its own retirement.
/// Retiring a selector that is not active is [`Error::History`] `not-active` (index `lines.len()`); otherwise errors
/// as for [`history_add`]. An unendorsed `retire` is exactly `U`.
pub fn history_retire<S: AsRef<str>>(
    lines: &[S],
    domain: &str,
    selector: &str,
    not_after: u64,
    options: &HistoryOptions,
) -> Result<String> {
    change(HistoryEvent::Retire, lines, domain, selector, Some(not_after), options)
}

/// The `revoke` entry for an active key, with options `time` and `endorser`. The key may endorse its own revocation;
/// revoke its DNS key record first. Errors as for [`history_retire`]. An unendorsed `revoke` is exactly `U`.
pub fn history_revoke<S: AsRef<str>>(lines: &[S], domain: &str, selector: &str, options: &HistoryOptions) -> Result<String> {
    change(HistoryEvent::Revoke, lines, domain, selector, None, options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names() {
        assert_eq!("pop".parse::<HistoryRole>().unwrap(), HistoryRole::Pop);
        assert_eq!("endorse".parse::<HistoryRole>().unwrap(), HistoryRole::Endorse);
        assert!(matches!("sign".parse::<HistoryRole>(), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn builder_arguments_and_error_variants() {
        let key = PrivateKey::from_seed("mldsa65", &[1; 32]).unwrap();
        let at = |time| HistoryOptions { time: Some(time), ..Default::default() };
        let first = history_add::<&str>(&[], "example.org", "k1", &key, &at(10)).unwrap();
        let lines = [first];
        for options in [
            at(LATEST_TIME + 1),
            HistoryOptions { root: true, ..at(20) },
            HistoryOptions { not_after: Some(30), ..at(20) },
        ] {
            let revoked = history_revoke(&lines, "example.org", "k1", &options);
            assert!(matches!(revoked, Err(Error::InvalidArgument(_))), "{options:?}: {revoked:?}");
        }
        let past_cutoff = history_retire(&lines, "example.org", "k1", LATEST_TIME + 1, &at(20));
        assert!(matches!(past_cutoff, Err(Error::InvalidArgument(_))));
        let reused = history_add(&lines, "example.org", "k1", &key, &at(20)).unwrap_err();
        assert!(reused.is_format());
        assert!(matches!(&reused, Error::History(e) if e.code == "reused-selector" && e.index == Some(1)));
        assert!(matches!(history_add(&lines, "example", "k2", &key, &at(20)), Err(Error::Format(_))));
        assert!(matches!(verify_history(&lines, "-example.org"), Err(Error::Format(_))));
    }
}