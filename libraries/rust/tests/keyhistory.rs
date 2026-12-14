//! Key history conformance (libraries/API.md, "Conformance", item 6): `fixtures/sdpp-keyhistory-vectors-00.json`,
//! written by `python/tools/keyhistory_vectors.py`. Each section's entry under `sections` in the fixture defines what
//! is checked; the tests mirror `python/tests/test_conformance_keyhistory.py`.
//!
//! The fixture is read from `$SDPP_REPO/fixtures` (default: the repository two levels above this crate). When it is
//! missing every test is skipped with a message on stderr; set `SDPP_REQUIRE_FIXTURES=1` to make that a failure.
//! Verification uses DNS hooks only: nothing here touches the network or a transparency log.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
use sdpp::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::OnceLock;

const VECTORS: &str = "sdpp-keyhistory-vectors-00.json";

// --- Fixture access ------------------------------------------------------------------

fn repo() -> PathBuf {
    match std::env::var_os("SDPP_REPO") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(".."),
    }
}

/// The parsed fixture, or `None` (skip) when it is missing.
fn vectors() -> Option<&'static Value> {
    static PARSED: OnceLock<Result<Value, String>> = OnceLock::new();
    let parsed = PARSED.get_or_init(|| {
        let path = repo().join("fixtures").join(VECTORS);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
    });
    match parsed {
        Ok(v) => Some(v),
        Err(message) => {
            if std::env::var_os("SDPP_REQUIRE_FIXTURES").is_some_and(|v| !v.is_empty() && v != "0") {
                panic!("{message}");
            }
            eprintln!("skipped: {message}");
            None
        }
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("fixture field '{key}' of {} is not text", v["id"]))
}

fn n(v: &Value, key: &str) -> usize {
    v[key].as_u64().unwrap_or_else(|| panic!("fixture field '{key}' of {} is not a count", v["id"])) as usize
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("expected a list, got {v}"))
}

fn strings(v: &Value) -> Vec<String> {
    list(v).iter().map(|x| x.as_str().expect("text").to_string()).collect()
}

fn b64d(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn item<'a>(v: &'a Value, section: &str, id: &str) -> Option<&'a Value> {
    list(&v[section]).iter().find(|x| x["id"] == id)
}

fn private(v: &Value, id: &str) -> PrivateKey {
    let key = item(v, "keys", id).unwrap_or_else(|| panic!("no key {id}"));
    let seed: [u8; 32] = hex(s(key, "seed_hex")).try_into().expect("32-octet seed");
    PrivateKey::from_seed(s(key, "algorithm"), &seed).unwrap()
}

fn public(v: &Value, id: &str) -> Vec<u8> {
    b64d(s(item(v, "keys", id).unwrap_or_else(|| panic!("no key {id}")), "public_key_base64"))
}

/// The lines of a valid history, or of an invalid case (the first `count` lines of its history, then `append`).
fn lines_of(v: &Value, name: Option<&str>) -> Vec<String> {
    let Some(name) = name else { return vec![] };
    if let Some(history) = item(v, "histories", name) {
        return strings(&history["lines"]);
    }
    let case = item(v, "invalid", name).unwrap_or_else(|| panic!("no history {name}"));
    let mut lines = lines_of(v, case["history"].as_str());
    if let Some(count) = case["count"].as_u64() {
        lines.truncate(count as usize);
    }
    lines.extend(strings(&case["append"]));
    lines
}

/// The first `count` lines of `history`, for a `{history, count}` object.
fn prefix(v: &Value, spec: &Value) -> Vec<String> {
    let mut lines = lines_of(v, spec["history"].as_str());
    if let Some(count) = spec["count"].as_u64() {
        lines.truncate(count as usize);
    }
    lines
}

fn domain_of<'a>(v: &'a Value, name: &str) -> &'a str {
    s(item(v, "histories", name).or_else(|| item(v, "invalid", name)).unwrap_or_else(|| panic!("no history {name}")), "domain")
}

fn report_of(v: &Value, name: &str) -> HistoryReport {
    verify_history(&lines_of(v, Some(name)), domain_of(v, name)).unwrap()
}

fn finding(f: &HistoryFinding) -> Value {
    match &f.selector {
        Some(selector) => json!({"selector": selector, "level": f.level.as_str(), "code": f.code}),
        None => json!({"index": f.index, "level": f.level.as_str(), "code": f.code}),
    }
}

fn findings(found: &[HistoryFinding]) -> Value {
    Value::Array(found.iter().map(finding).collect())
}

fn report_json(report: &HistoryReport) -> Value {
    let entries: Vec<Value> = report
        .entries
        .iter()
        .map(|e| {
            json!({
                "event": e.event.as_str(), "selector": e.selector, "algorithm": e.algorithm, "time": e.time,
                "not_after": e.not_after, "root": e.root, "endorser": e.endorser,
                "digest_base64": STANDARD.encode(e.digest()),
                "log_message_hex": to_hex(&history_log_message(&e.line).unwrap()),
            })
        })
        .collect();
    let keys: Vec<Value> = report
        .keys
        .iter()
        .map(|k| {
            json!({
                "selector": k.selector, "algorithm": k.algorithm,
                "key_fingerprint_base64": STANDARD.encode(&k.key_fingerprint), "root": k.root, "added": k.added,
                "endorsed_by": k.endorsed_by, "anchor": k.anchor, "not_after": k.not_after, "revoked": k.revoked,
            })
        })
        .collect();
    json!({"valid": report.valid(), "entries": entries, "keys": keys, "findings": findings(&report.findings)})
}

fn frame<S: AsRef<str>>(lines: &[S]) -> Vec<u8> {
    lines.iter().flat_map(|line| line.as_ref().bytes().chain(std::iter::once(b'\n'))).collect()
}

/// Verifies the detached record `line` over `content_hex` with `dns` (`[{name, txt}]`) as DNSSEC-secure key records
/// (no answer for other names) and no HTTPS; the single result.
fn verify_status(line: &str, dns: &Value, content_hex: &str, tsa_roots: Option<TsaTrust>) -> RecordResult {
    let txt: HashMap<String, String> =
        list(dns).iter().map(|item| (s(item, "name").to_string(), s(item, "txt").to_string())).collect();
    let fetched = Rc::new(Cell::new(0));
    let counter = fetched.clone();
    let options = VerifyOptions {
        sidecar: Some(format!("{line}\n").into_bytes()),
        tsa_roots,
        lookup_txt: Some(Box::new(move |name: &str| {
            Ok(Answer { txt: txt.get(name).into_iter().cloned().collect(), state: DnsState::Secure })
        })),
        fetch_https_key: Some(Box::new(move |_: &str, _: &str| {
            counter.set(counter.get() + 1);
            Err(Error::Discovery("no HTTPS in these vectors".into()))
        })),
        ..Default::default()
    };
    let report = verify(&hex(content_hex), &options).unwrap();
    assert_eq!(fetched.get(), 0, "{line}");
    assert_eq!(report.records.len(), 1, "{line}");
    report.records.into_iter().next().unwrap()
}

fn mldsa_verifies(algorithm: &str, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    fn check<P: MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(encoded), Ok(signature)) =
            (EncodedVerifyingKey::<P>::try_from(public), Signature::<P>::try_from(signature))
        else {
            return false;
        };
        VerifyingKey::<P>::decode(&encoded).verify_with_context(message, b"", &signature)
    }
    match algorithm {
        "mldsa65" => check::<MlDsa65>(public, message, signature),
        "mldsa87" => check::<MlDsa87>(public, message, signature),
        other => panic!("unexpected algorithm {other}"),
    }
}

// --- Sections ------------------------------------------------------------------------

#[test]
fn keys() {
    let Some(v) = vectors() else { return };
    for item in list(&v["keys"]) {
        let id = s(item, "id");
        let key = private(v, id);
        let loaded = load_private_key(s(item, "private_key_pem").as_bytes(), None).unwrap();
        let public = public(v, id);
        assert_eq!(public_key(&key), public, "{id}");
        assert_eq!(public_key(&loaded), public, "{id}");
        assert_eq!(key_algorithm(&key).unwrap(), s(item, "algorithm"), "{id}");
        assert_eq!(export_private_key(&key, None).unwrap(), s(item, "private_key_pem"), "{id}");
        assert_eq!(key_fingerprint(&public).unwrap(), s(item, "key_fingerprint_base64"), "{id}");
        assert_eq!(dns_txt_record(&public, None).unwrap(), s(item, "dns_txt"), "{id}");
    }
}

#[test]
fn histories() {
    let Some(v) = vectors() else { return };
    for case in list(&v["histories"]) {
        let (id, domain) = (s(case, "id"), s(case, "domain"));
        let lines = strings(&case["lines"]);
        let mut expect = case["expect"].clone();
        let pointer = expect.as_object_mut().unwrap().remove("pointer").unwrap();
        assert_eq!(report_json(&verify_history(&lines, domain).unwrap()), expect, "{id}");
        assert_eq!(report_json(&read_history(&frame(&lines), domain).unwrap()), expect, "{id}");
        assert_eq!(history_pointer(&lines).unwrap(), pointer.as_str().unwrap(), "{id}");
        assert_eq!(split_history(&frame(&lines)).unwrap(), lines, "{id}");
    }
}

#[test]
fn invalid_histories() {
    let Some(v) = vectors() else { return };
    let key1 = public(v, "key1");
    for case in list(&v["invalid"]) {
        let (id, domain) = (s(case, "id"), s(case, "domain"));
        let lines = lines_of(v, Some(id));
        let report = verify_history(&lines, domain).unwrap();
        let expect = &case["expect"];
        let error = report.error().unwrap_or_else(|| panic!("{id}: no error"));
        assert!(!report.valid(), "{id}");
        assert_eq!((json!(error.index), error.code.as_str()), (expect["index"].clone(), s(expect, "code")), "{id}");
        assert_eq!(report.entries.len(), n(expect, "entries"), "{id}");
        assert_eq!(findings(&report.findings), expect["findings"], "{id}");
        assert_eq!(history_key_summary(&report, "key1", &key1), s(case, "expect_summary"), "{id}");
        if !lines.is_empty() {
            assert_eq!(report_json(&read_history(&frame(&lines), domain).unwrap()), report_json(&report), "{id}");
        }
    }
}

#[test]
fn framing() {
    let Some(v) = vectors() else { return };
    let key1 = public(v, "key1");
    for case in list(&v["framing"]) {
        let id = s(case, "id");
        let data = if let Some(data) = case["data_base64"].as_str() {
            b64d(data)
        } else if let Some(history) = case["history"].as_str() {
            frame(&lines_of(v, Some(history)))
        } else {
            let recipe = &case["generate"];
            let mut line = vec![b'x'; n(recipe, "line_length")];
            line.push(b'\n');
            line.repeat(n(recipe, "lines"))
        };
        match case["expect_lines"].as_u64() {
            None => assert!(matches!(split_history(&data), Err(Error::History(e)) if e.code == "malformed"), "{id}"),
            Some(count) => assert_eq!(split_history(&data).unwrap().len() as u64, count, "{id}"),
        }
        let report = read_history(&data, s(v, "domain")).unwrap();
        assert_eq!(findings(&report.findings), case["expect_findings"], "{id}");
        assert_eq!(history_key_summary(&report, "key1", &key1), s(case, "expect_summary"), "{id}");
    }
}

#[test]
fn summaries() {
    let Some(v) = vectors() else { return };
    for case in list(&v["summaries"]) {
        let (history, selector, key) = (s(case, "history"), s(case, "selector"), s(case, "key"));
        let summary = history_key_summary(&report_of(v, history), selector, &public(v, key));
        assert_eq!(summary, s(case, "expect"), "{history}-{selector}-{key}");
    }
}

#[test]
fn dns_comparison() {
    let Some(v) = vectors() else { return };
    for case in list(&v["dns"]) {
        let id = s(case, "id");
        let dns: BTreeMap<String, Option<String>> = list(&case["dns"])
            .iter()
            .map(|item| (s(item, "selector").to_string(), item["txt"].as_str().map(str::to_string)))
            .collect();
        let found = compare_history_dns(&report_of(v, s(case, "history")), &dns);
        assert_eq!(findings(&found), case["expect"], "{id}");
    }
}

#[test]
fn pointers() {
    let Some(v) = vectors() else { return };
    let section = &v["pointers"];
    let digest = Sha512::digest(hex(s(section, "content_hex"))).to_vec();
    for case in list(&section["cases"]) {
        let id = s(case, "id");
        let record = parse_record(s(case, "record")).unwrap_or_else(|e| panic!("{id}: {e}"));
        let found = check_history_pointer(&report_of(v, s(case, "history")), &record);
        assert_eq!(findings(&found), case["expect"], "{id}");
        assert_eq!(record.time, section["record_time"].as_u64().unwrap(), "{id}");
        assert_eq!(record.digest, digest, "{id}");
        let result = verify_status(s(case, "record"), &section["dns"], s(section, "content_hex"), None);
        assert_eq!(result.status.as_str(), s(case, "expect_status"), "{id}: {}", result.reason);
    }
}

#[test]
fn signing_with_a_pointer() {
    let Some(v) = vectors() else { return };
    let key = private(v, "key3");
    let pointer = history_pointer(&lines_of(v, Some("rotation"))).unwrap();
    let options = SignOptions { history_pointer: Some(pointer), ..Default::default() };
    let content = hex(s(&v["pointers"], "content_hex"));
    let sidecar = sign_detached(&content, "example.org", "key3", &key, &options).unwrap();
    let expected = s(&item(v, "histories", "rotation").unwrap()["expect"], "pointer");
    assert!(sidecar.ends_with(format!("; kh={expected}\n").as_bytes()));
    let bad = SignOptions { history_pointer: Some("AAAA".into()), ..Default::default() };
    assert!(matches!(sign_detached(b"x", "example.org", "key3", &key, &bad), Err(Error::InvalidArgument(_))));
}

#[test]
fn divergence() {
    let Some(v) = vectors() else { return };
    for case in list(&v["divergence"]) {
        let (pinned, current) = (prefix(v, &case["pinned"]), prefix(v, &case["current"]));
        assert_eq!(json!(history_divergence(&pinned, &current)), case["expect"], "{}", s(case, "id"));
    }
}

#[test]
fn forks() {
    let Some(v) = vectors() else { return };
    let resolve = |reference: &Value| {
        let (history, index) = reference.as_str().unwrap().split_once(':').unwrap();
        lines_of(v, Some(history))[index.parse::<usize>().unwrap()].clone()
    };
    for case in list(&v["forks"]) {
        let lines: Vec<String> = list(&case["lines"]).iter().map(resolve).collect();
        let expect: Vec<Vec<String>> =
            list(&case["expect"]).iter().map(|group| list(group).iter().map(resolve).collect()).collect();
        assert_eq!(find_history_forks(&lines).unwrap(), expect, "{}", s(case, "id"));
    }
}

#[test]
fn builders() {
    let Some(v) = vectors() else { return };
    let domain = s(v, "domain");
    for case in list(&v["builders"]) {
        let (id, selector, operation) = (s(case, "id"), s(case, "selector"), s(case, "operation"));
        let lines = prefix(v, case);
        let endorser = case["endorser"].as_str().map(|e| (e, private(v, e)));
        let options = HistoryOptions {
            time: case["time"].as_u64(),
            endorser: endorser.as_ref().map(|(e, key)| (*e, key)),
            ..Default::default()
        };
        let result = match operation {
            "add" => {
                let add = HistoryOptions {
                    root: case["root"].as_bool().unwrap_or(false),
                    not_after: case["not_after"].as_u64(),
                    ..options
                };
                history_add(&lines, domain, selector, &private(v, s(case, "key")), &add)
            }
            "retire" => history_retire(&lines, domain, selector, case["not_after"].as_u64().unwrap(), &options),
            "revoke" => history_revoke(&lines, domain, selector, &options),
            other => panic!("{id}: unknown operation {other}"),
        };
        if let Some(code) = case["expect_error"].as_str() {
            match result {
                Err(Error::History(e)) => assert_eq!(e.code, code, "{id}: {}", e.message),
                other => panic!("{id}: expected a {code} history error, got {other:?}"),
            }
            continue;
        }
        let line = result.unwrap_or_else(|e| panic!("{id}: {e}"));
        let unsigned = s(case, "expect_unsigned");
        if operation == "add" {
            assert!(line.starts_with(&format!("{unsigned}; pb=")), "{id}");
            assert_eq!(line.contains("; ob="), endorser.is_some(), "{id}");
        } else if endorser.is_some() {
            assert!(line.starts_with(&format!("{unsigned}; ob=")), "{id}");
        } else {
            assert_eq!(line, unsigned, "{id}");
        }
        assert_eq!(parse_history_entry(&line).unwrap().unsigned, unsigned, "{id}");
        let extended: Vec<&str> = lines.iter().map(String::as_str).chain(std::iter::once(line.as_str())).collect();
        let report = verify_history(&extended, domain).unwrap();
        assert!(report.valid(), "{id}: {:?}", report.error());
        assert_eq!(findings(&report.findings), case["expect_findings"], "{id}");
    }
}

#[test]
fn urls() {
    let Some(v) = vectors() else { return };
    let urls = &v["urls"];
    let domain = s(urls, "domain");
    assert_eq!(history_url(domain).unwrap(), s(urls, "history_url"));
    assert_eq!(history_submitter_url(domain).unwrap(), s(urls, "submitter_url"));
    for proof in list(&urls["proofs"]) {
        assert_eq!(history_proof_url(domain, proof["index"].as_i64().unwrap()).unwrap(), s(proof, "url"));
    }
    for index in list(&urls["invalid_proof_indexes"]) {
        let result = history_proof_url(domain, index.as_i64().unwrap());
        assert!(matches!(result, Err(Error::InvalidArgument(_))), "{index}: {result:?}");
    }
}

#[test]
fn signing_inputs() {
    let Some(v) = vectors() else { return };
    let section = &v["signing_inputs"];
    let line = &lines_of(v, Some(s(section, "history")))[n(section, "index")];
    let entry = parse_history_entry(line).unwrap();
    let unsigned = s(section, "unsigned");
    assert_eq!(entry.unsigned, unsigned);
    let pop = b64d(line.split("; pb=").nth(1).unwrap().split("; ob=").next().unwrap());
    for input in list(&section["inputs"]) {
        let role: HistoryRole = s(input, "role").parse().unwrap();
        let data = hex(s(input, "hex"));
        assert_eq!(history_signing_input(role, unsigned), data, "{role}");
        let (signer, signature) = match role {
            HistoryRole::Pop => (entry.selector.as_str(), pop.clone()),
            HistoryRole::Endorse => (entry.endorser.as_deref().unwrap(), entry.endorsement.clone().unwrap()),
        };
        let key = private(v, signer);
        assert!(mldsa_verifies(key.algorithm(), key.public_key(), &data, &signature), "{role}");
    }
}

#[test]
fn log_message_rejects() {
    let Some(v) = vectors() else { return };
    let mut values = strings(&v["log_message_rejects"]);
    values.push("x".repeat(n(v, "log_message_reject_length")));
    for value in values {
        let result = history_log_message(&value);
        assert!(matches!(result, Err(Error::InvalidArgument(_))), "{:?}", &value[..value.len().min(20)]);
    }
}

#[test]
fn evidence_tail() {
    let Some(v) = vectors() else { return };
    let section = &v["evidence_tail"];
    for case in list(&section["cases"]) {
        let id = s(case, "id");
        let line = format!("{}{}", s(section, "base_record"), s(case, "tail"));
        if s(case, "expect") == "parse" {
            let record = parse_record(&line).unwrap_or_else(|e| panic!("{id}: {e}"));
            let pairs: Vec<Value> = record.evidence.iter().map(|(name, value)| json!([name, value])).collect();
            assert_eq!(Value::Array(pairs), case["evidence"], "{id}");
        } else {
            let error = parse_record(&line).expect_err(id);
            assert!(error.is_format(), "{id}: {error:?}");
        }
        let result = verify_status(&line, &section["dns"], s(section, "content_hex"), None);
        assert_eq!(result.status.as_str(), s(case, "expect_status"), "{id}: {}", result.reason);
    }
}

#[test]
fn key_record_cutoff() {
    let Some(v) = vectors() else { return };
    let section = &v["key_record_cutoff"];
    for case in list(&section["cases"]) {
        let id = s(case, "id");
        let record = s(section, if case["tokens"].as_bool().unwrap() { "record_with_tokens" } else { "record_without_tokens" });
        let dns = json!([{"name": s(section, "dns_owner"), "txt": s(case, "dns_txt")}]);
        let roots = case["tsa_roots"].as_bool().unwrap().then(|| TsaTrust::Pem(s(section, "tsa_root_pem").as_bytes().to_vec()));
        let result = verify_status(record, &dns, s(section, "content_hex"), roots);
        assert_eq!(result.status.as_str(), s(case, "expect"), "{id}: {}", result.reason);
        if let Some(text) = case["expect_reason_contains"].as_str() {
            assert!(result.reason.contains(text), "{id}: {}", result.reason);
        }
    }
}
