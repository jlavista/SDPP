//! Shared evidence framing and retirement cutoff cases, verified without network access.

use sdpp::*;
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::OnceLock;

const VECTORS: &str = "sdpp-evidence-vectors-00.json";

// --- Fixture access ------------------------------------------------------------------

fn repo() -> PathBuf {
    match std::env::var_os("SDPP_REPO") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(".."),
    }
}

fn vectors() -> &'static Value {
    static PARSED: OnceLock<Value> = OnceLock::new();
    PARSED.get_or_init(|| {
        let path = repo().join("fixtures").join(VECTORS);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    })
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("fixture field '{key}' of {} is not text", v["id"]))
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("expected a list, got {v}"))
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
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
        fetch_https_key: Some(Box::new(move |_: &str, _: &str, _: &str| {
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

#[test]
fn evidence_tail() {
    let v = vectors();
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
    let v = vectors();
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
