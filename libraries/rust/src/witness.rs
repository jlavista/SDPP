//! Key record witnesses. Only dated raw replays from the two URL indexes count.

use crate::{der, https_key_url, now, publication::capture_matches, Error, Record, Result, MAX_HTTPS_KEY_FILE};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

type Get = Box<dyn Fn(&str, usize, Option<u64>) -> Result<Vec<u8>> + Sync + Send>;

const INDEX_BYTES: usize = 65536;
const GZIP_REPLAY_BYTES: usize = 8192;
const MAX_REPLAYS: usize = 8;
const INDEX_ROWS: usize = MAX_REPLAYS + 1;

pub struct WitnessPolicy {
    /// Registered identifiers. An empty selection disables all witness requests.
    pub ids: Vec<String>,
    pub min_witnesses: usize,
    /// Age in seconds below which a public record is `recent`. It never changes the status.
    pub threshold: u64,
    /// Optional transport: URL, byte limit and expected replay time (`None` for an index).
    /// Reject redirects, require HTTP 200 and `application/json` for replays, and return decoded bytes.
    pub get: Option<Get>,
}

impl Default for WitnessPolicy {
    fn default() -> Self {
        Self {
            ids: vec!["ia".into(), "arquivo".into(), "perma".into()],
            min_witnesses: 1,
            threshold: 2592000,
            get: None,
        }
    }
}

impl WitnessPolicy {
    pub(crate) fn validate(&self) -> Result<()> {
        if !(1..=2).contains(&self.min_witnesses)
            || self.ids.iter().any(|id| !matches!(id.as_str(), "ia" | "arquivo" | "perma"))
            || self.ids.iter().collect::<HashSet<_>>().len() != self.ids.len()
        {
            return Err(Error::InvalidArgument("Invalid key record witness policy".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub at: u64,
    pub matches: bool,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub id: String,
    pub observations: Vec<Observation>,
    pub links: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReport {
    pub witnesses: Vec<Witness>,
    pub first_seen: Option<u64>,
    pub on_record_since: Option<u64>,
    /// `on_record_since` is less than `threshold` seconds old. Show a new-key warning with the result.
    pub recent: bool,
    pub conflict: Option<u64>,
    pub threshold: u64,
    pub min_witnesses: usize,
}

fn date(stamp: &str) -> Option<i64> {
    if stamp.len() != 14 || !stamp.bytes().all(|b| b.is_ascii_digit()) || stamp.starts_with("0000") {
        return None;
    }
    der::utc_seconds(stamp[..4].parse().ok()?, &stamp[4..]).ok()
}

pub(crate) fn pointer(value: &str) -> Result<()> {
    static POINTER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A([a-z0-9-]{1,16}):([A-Za-z0-9_.-]{1,128})\z").unwrap());
    static GUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[A-Z0-9]{4}-[A-Z0-9]{4}\z").unwrap());
    if POINTER.captures(value).is_some_and(|p| match &p[1] {
        "ia" | "arquivo" => date(&p[2]).is_some(),
        "perma" => GUID.is_match(&p[2]),
        _ => true,
    }) {
        Ok(())
    } else {
        Err(Error::Format("Invalid witness pointer".into()))
    }
}

impl WitnessReport {
    /// Assess previously validated observations. A mismatch also excludes matches at the same time.
    pub fn assess(witnesses: Vec<Witness>, now: u64, policy: &WitnessPolicy) -> Result<Self> {
        policy.validate()?;
        let indexed = witnesses.iter().filter(|w| matches!(w.id.as_str(), "ia" | "arquivo") && policy.ids.contains(&w.id));
        let boundary = indexed.clone().flat_map(|w| &w.observations)
            .filter(|o| !o.matches && o.at <= now).map(|o| o.at).max();
        let mut first_seen = None;
        let mut matching = HashSet::new();
        for w in indexed {
            for o in &w.observations {
                if o.at > now || boundary.is_some_and(|b| o.at <= b) {
                    continue;
                }
                first_seen = Some(o.at.min(first_seen.unwrap_or(o.at)));
                matching.insert(&w.id);
            }
        }
        let on_record_since = first_seen.filter(|_| matching.len() >= policy.min_witnesses);
        let recent = on_record_since.is_some_and(|at| now - at < policy.threshold);
        Ok(Self {
            witnesses, first_seen, on_record_since, recent, conflict: boundary.filter(|_| first_seen.is_none()),
            threshold: policy.threshold, min_witnesses: policy.min_witnesses,
        })
    }
}

#[derive(Clone)]
struct Entry {
    expires: u64,
    observations: Vec<Observation>,
    note: String,
}

static CACHE: LazyLock<Mutex<HashMap<String, Entry>>> = LazyLock::new(Mutex::default);
static BACKOFF: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Mutex::default);

fn http_date(value: &str) -> Option<u64> {
    Some(httpdate::parse_http_date(value).ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn get(id: &str, url: &str, limit: usize, at: Option<u64>, deadline: Instant) -> Result<Vec<u8>> {
    let clock = now();
    if BACKOFF.lock().unwrap().get(id).is_some_and(|&until| clock < until) {
        return Err(Error::Network("Witness rate limited".into()));
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Error::Network("Witness lookup timed out".into()));
    }
    let response = ureq::AgentBuilder::new().redirects(0).try_proxy_from_env(true).timeout(left).build()
        .get(url).set("Accept-Encoding", "identity").call();
    let response = match response {
        Ok(r) => r,
        Err(ureq::Error::Status(429, r)) => {
            let retry = r.header("Retry-After").unwrap_or("300");
            let until = retry.parse::<u64>().ok().and_then(|s| clock.checked_add(s))
                .or_else(|| http_date(retry)).unwrap_or(clock + 300);
            BACKOFF.lock().unwrap().insert(id.into(), until.max(clock + 60));
            return Err(Error::Network("Witness rate limited".into()));
        }
        Err(e) => return Err(Error::Network(e.to_string())),
    };
    let encoding = response.header("content-encoding").unwrap_or("identity").to_owned();
    if response.status() != 200 || response.all("content-encoding").len() > 1
        || (at.is_none() && !encoding.eq_ignore_ascii_case("identity"))
        || (at.is_some() && !crate::doh::has_media_type(&response, "application/json"))
        || (at.is_some() && response.header("Memento-Datetime").is_some_and(|v| http_date(v) != at))
    {
        return Err(Error::Network("Unusable witness response".into()));
    }
    if at.is_some() {
        return replay_bytes(response.into_reader(), &encoding, deadline);
    }
    let mut body = Vec::new();
    response.into_reader().take(limit as u64 + 1).read_to_end(&mut body)?;
    if Instant::now() > deadline {
        return Err(Error::Network("Witness lookup timed out".into()));
    }
    Ok(body)
}

fn replay_bytes(reader: impl Read, encoding: &str, deadline: Instant) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    if encoding.eq_ignore_ascii_case("gzip") {
        let mut wire = Vec::new();
        reader.take(GZIP_REPLAY_BYTES as u64 + 1).read_to_end(&mut wire)?;
        if wire.len() > GZIP_REPLAY_BYTES || Instant::now() > deadline {
            return Err(Error::Network("Oversized or late gzip replay".into()));
        }
        flate2::read::MultiGzDecoder::new(wire.as_slice()).take(MAX_HTTPS_KEY_FILE as u64 + 1).read_to_end(&mut body)?;
    } else if encoding.eq_ignore_ascii_case("identity") {
        reader.take(MAX_HTTPS_KEY_FILE as u64 + 1).read_to_end(&mut body)?;
    } else {
        return Err(Error::Network("Unsupported replay encoding".into()));
    }
    if body.len() > MAX_HTTPS_KEY_FILE || Instant::now() > deadline {
        return Err(Error::Network("Replay exceeds size or time limit".into()));
    }
    Ok(body)
}

fn dates(ia: bool, target: &str, bytes: &[u8], clock: u64) -> Result<(BTreeMap<u64, String>, bool)> {
    let invalid = || Error::Network("Unexpected witness index".into());
    let mut stamps = BTreeMap::new();
    let mut count = 0;
    let mut add = |stamp: &Value, link: &Value, status: &Value| {
        if link != target || (status != "200" && status.as_u64() != Some(200)) {
            return;
        }
        if let Some(s) = stamp.as_str() {
            if let Some(at) = date(s).and_then(|x| u64::try_from(x).ok()).filter(|&t| t <= clock) {
                stamps.insert(at, s.to_owned());
            }
        }
    };
    if ia {
        let rows: Vec<Value> = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if !rows.is_empty() && rows[0] != serde_json::json!(["timestamp", "original", "statuscode", "digest"]) {
            return Err(invalid());
        }
        count = rows.len().saturating_sub(1);
        for row in rows.iter().skip(1).filter(|r| r.as_array().is_some_and(|a| a.len() == 4)) {
            add(&row[0], &row[1], &row[2]);
        }
    } else {
        for line in std::str::from_utf8(bytes).map_err(|_| invalid())?.lines().filter(|l| !l.trim().is_empty()) {
            count += 1;
            let row: Value = serde_json::from_str(line).map_err(|_| invalid())?;
            add(&row["timestamp"], &row["url"], &row["status"]);
        }
    }
    Ok((stamps, count >= INDEX_ROWS))
}

fn read(id: &str, target: &str, expected: &str, clock: u64, hook: Option<&Get>) -> Entry {
    let key = format!("{id}:{target}:{expected}");
    if hook.is_none() {
        if let Some(hit) = CACHE.lock().unwrap().get(&key).filter(|e| e.expires > clock) {
            return hit.clone();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let fetch = |url: &str, limit: usize, at: Option<u64>| {
        let body = match hook {
            Some(f) => f(url, limit, at)?,
            None => get(id, url, limit, at, deadline)?,
        };
        if body.len() > limit {
            return Err(Error::Network(if at.is_none() {
                format!("Witness index truncated: exceeds {INDEX_BYTES} bytes")
            } else {
                "Oversized witness response".into()
            }));
        }
        Ok(body)
    };
    let encoded: String = url::form_urlencoded::byte_serialize(target.as_bytes()).collect();
    let ia = id == "ia";
    let index = if ia {
        format!("https://web.archive.org/cdx/search/cdx?url={encoded}&output=json&fl=timestamp,original,statuscode,digest&filter=statuscode:200&limit=-{INDEX_ROWS}")
    } else {
        format!("https://arquivo.pt/wayback/cdx?url={encoded}&output=json&fields=timestamp,url,status,digest&filter==status:200&sort=reverse&limit={INDEX_ROWS}")
    };
    let replay = if ia { "https://web.archive.org/web/" } else { "https://arquivo.pt/noFrame/replay/" };
    let mut observations = Vec::new();
    let mut truncated = false;
    let result = fetch(&index, INDEX_BYTES, None).and_then(|index| dates(ia, target, &index, clock)).and_then(|(stamps, hit_limit)| {
        truncated = hit_limit;
        for (at, stamp) in stamps.into_iter().rev().take(MAX_REPLAYS) {
            let url = format!("{replay}{stamp}id_/{target}");
            let body = fetch(&url, MAX_HTTPS_KEY_FILE, Some(at))?;
            if let Ok(matches) = capture_matches(&body, expected) {
                observations.push(Observation { at, url, matches });
            }
        }
        Ok(())
    });
    let expires = clock + if result.is_err() { 300 } else { 86400 };
    let mut note = match result {
        Err(e) => format!("Capture unavailable: {e}"),
        Ok(()) if observations.is_empty() => "No usable capture".into(),
        Ok(()) => String::new(),
    };
    if truncated {
        if !note.is_empty() {
            note.push_str("; ");
        }
        note.push_str("Witness index truncated; older captures may be missing");
    }
    let entry = Entry { expires, observations, note };
    if hook.is_none() {
        let mut cache = CACHE.lock().unwrap();
        if cache.len() >= 256 {
            let oldest = cache.iter().min_by_key(|(_, e)| e.expires).unwrap().0.clone();
            cache.remove(&oldest);
        }
        cache.insert(key, entry.clone());
    }
    entry
}

pub(crate) fn check(record: &Record, ph: &str, line: &str, policy: &WitnessPolicy) -> Result<WitnessReport> {
    let clock = now();
    let target = https_key_url(&record.domain, &record.selector, ph)?;
    let lookup = |name: &String| {
        let id = name.clone();
        if id == "perma" {
            let links = record.evidence.iter().filter(|(n, _)| n == "wit")
                .filter_map(|(_, v)| v.strip_prefix("perma:")).map(|guid| format!("https://perma.cc/{guid}")).collect();
            return Witness { id, observations: vec![], links, note: "Link only; no anonymous raw replay".into() };
        }
        let entry = read(&id, &target, line, clock, policy.get.as_ref());
        Witness { id, observations: entry.observations, links: vec![], note: entry.note }
    };
    let rows = std::thread::scope(|scope| {
        let jobs: Vec<_> = policy.ids.iter().map(|id| scope.spawn(move || lookup(id))).collect();
        jobs.into_iter().map(|job| job.join().expect("witness thread panicked")).collect()
    });
    WitnessReport::assess(rows, clock, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, GzBuilder};
    use std::io::Write;

    #[test]
    fn gzip_replay_preserves_bytes_and_enforces_both_limits() {
        fn gzip(body: &[u8], filename_len: usize) -> Vec<u8> {
            let mut encoder = GzBuilder::new().filename(vec![b'x'; filename_len]).write(Vec::new(), Compression::default());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap()
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let body = crate::https_key_file(&[251; 2592], "example.org", "key1", None).unwrap().into_bytes();
        let wire = gzip(&body, 1);
        assert_eq!(replay_bytes(wire.as_slice(), "gzip", deadline).unwrap(), body);
        assert_eq!(replay_bytes(wire.as_slice(), "identity", deadline).unwrap(), wire);
        assert!(replay_bytes(wire.as_slice(), "gzip, gzip", deadline).is_err());
        assert!(replay_bytes(wire.as_slice(), "gzip", Instant::now() - Duration::from_secs(1)).is_err());
        assert!(replay_bytes(&wire[..wire.len() - 1], "gzip", deadline).is_err());
        assert_eq!(replay_bytes(gzip(&[0; 4096], 1).as_slice(), "gzip", deadline).unwrap().len(), 4096);
        assert!(replay_bytes(gzip(&[0; 4097], 1).as_slice(), "gzip", deadline).is_err());
        let padding = 8192 - wire.len() + 1;
        assert_eq!(replay_bytes(gzip(&body, padding).as_slice(), "GZip", deadline).unwrap(), body);
        assert!(replay_bytes(gzip(&body, padding + 1).as_slice(), "gzip", deadline).is_err());
    }
}
