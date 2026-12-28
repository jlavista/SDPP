//! Conformance tests (libraries/API.md, "Conformance"): the five shared fixtures, opt-in Go and Python
//! interoperability, and an opt-in live check.
//!
//! * Fixtures are read from `$SDPP_REPO/fixtures` (default: the repository two levels above this crate). A fixture
//!   that is missing or predates ML-DSA fails conformance.
//! * Go interoperability runs when `SDPP_GO` names a Go toolchain (`go` executable) that can build
//!   `$SDPP_REPO/libraries/go`; Python interoperability runs when `SDPP_PYTHON` names a Python interpreter with the
//!   dependencies of `$SDPP_REPO/python` installed. With `SDPP_REQUIRE_FIXTURES=1` both must run.
//! * The live check is ignored by default: `cargo test --test conformance -- --ignored`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sdpp::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;

const TEST_VECTORS: &str = "sdpp-test-vectors-01.json";
const KEY_FILES: &str = "sdpp-keyfile-vectors-00.json";
const NEGATIVE: &str = "sdpp-negative-vectors-00.json";
const DNS_CASES: &str = "sdpp-dns-assurance-cases-01.json";
const WITNESSES: &str = "sdpp-witness-cases-02.json";
const TIMESTAMP: &str = "sdpp-timestamp-example-00.json";
const EMBEDDED: &str = "sdpp-embedded-vectors-00.json";
/// The reference vector the other fixtures build on.
const REFERENCE: &str = "mldsa87-detached";

type Lookup = Box<dyn Fn(&str) -> Result<Answer>>;
type Fetch = Box<dyn Fn(&str, &str, &str) -> Result<Vec<u8>>>;
type Calls = Rc<RefCell<Vec<String>>>;

// --- Fixture access ------------------------------------------------------------------

fn repo() -> PathBuf {
    match std::env::var_os("SDPP_REPO") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(".."),
    }
}

/// A conformance run without its protocol fixtures is not a passing run.
fn fixture(name: &str) -> Option<Value> {
    let path = repo().join("fixtures").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(text.contains("mldsa87"), "{} predates ML-DSA", path.display());
    Some(serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("fixture field '{key}' of {} is not text", v["id"]))
}

fn b64d(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

fn b64e(data: &[u8]) -> String {
    STANDARD.encode(data)
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn sidecar_of(line: &str) -> Vec<u8> {
    format!("{line}\n").into_bytes()
}

fn statuses(report: &Report) -> Vec<&'static str> {
    report.records.iter().map(|r| r.status.as_str()).collect()
}

fn describe(report: &Report) -> String {
    report.records.iter().map(|r| format!("{} ({})", r.status, r.reason)).collect::<Vec<_>>().join("; ")
}

/// `expect` as a list of statuses (a fixture may give one status as text).
fn expected(value: &Value) -> Vec<&str> {
    match value {
        Value::String(one) => vec![one.as_str()],
        Value::Array(list) => list.iter().map(|x| x.as_str().unwrap()).collect(),
        other => panic!("unexpected expectation {other}"),
    }
}

fn vector<'a>(tv: &'a Value, id: &str) -> &'a Value {
    tv["vectors"].as_array().unwrap().iter().find(|v| v["id"] == id).unwrap_or_else(|| panic!("no vector {id}"))
}

fn vector_key(v: &Value) -> PrivateKey {
    let seed: [u8; 32] = hex(s(v, "seed_hex")).try_into().expect("32-octet seed");
    PrivateKey::from_seed(s(v, "algorithm"), &seed).unwrap()
}

#[test]
fn witness_timelines_and_pointers() {
    let f = fixture(WITNESSES).unwrap();
    let file = inspect_key_file(s(&f, "https_record").as_bytes()).unwrap();
    assert_eq!(file.url, s(&f, "url"));
    let vectors = fixture(TEST_VECTORS).unwrap();
    let record = s(vector(&vectors, REFERENCE), "record");
    for test in f["pointers"].as_array().unwrap() {
        let mut line = record.to_owned();
        for value in test["values"].as_array().unwrap() {
            line.push_str("; wit=");
            line.push_str(value.as_str().unwrap());
        }
        assert_eq!(parse_record(&line).is_ok(), test["valid"], "{test}");
    }
    for test in f["cases"].as_array().unwrap() {
        let mut rows = vec![];
        for name in test["captures"].as_array().unwrap() {
            let c = &f["captures"][name.as_str().unwrap()];
            if c["url"] != f["url"] || c["status"] != 200 {
                continue;
            }
            let body = s(c, "body");
            if !inspect_key_file(body.as_bytes()).is_ok_and(|file| file.public_key.is_none()) {
                continue;
            }
            rows.push(Witness {
                id: s(c, "id").into(), links: vec![], note: String::new(),
                observations: vec![Observation {
                    at: c["at"].as_u64().unwrap(), url: s(c, "url").into(),
                    matches: body.strip_suffix('\n').unwrap_or(body) == s(&f, "https_record"),
                }],
            });
        }
        let policy = WitnessPolicy { min_witnesses: test["minWitnesses"].as_u64().unwrap() as usize, ..Default::default() };
        let report = WitnessReport::assess(rows, f["now"].as_u64().unwrap(), &policy).unwrap();
        assert_eq!(report.on_record_since, test["onRecordSince"].as_u64(), "{test}");
        assert_eq!(report.recent, test["recent"].as_bool().unwrap(), "{test}");
        assert_eq!(report.conflict.is_some(), test["expected"] == UNABLE_TO_VERIFY, "{test}");
        if test.get("firstSeen").is_some() {
            assert_eq!(report.first_seen, test["firstSeen"].as_u64());
        }
    }
}

#[test]
fn witness_discovery_and_replay() {
    use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
    let f = fixture(WITNESSES).unwrap();
    let vectors = fixture(TEST_VECTORS).unwrap();
    let v = vector(&vectors, REFERENCE);
    let content = hex(s(v, "content_hex"));
    let sidecar = sign_detached(&content, s(v, "domain"), s(v, "selector"), &vector_key(v),
        &SignOptions { witness_pointers: vec!["perma:AB12-CD34".into()], ..Default::default() }).unwrap();
    for test in f["dns"].as_array().unwrap() {
        let states = test["answers"].clone();
        let txt = s(v, "dns_txt").to_string();
        let changed = s(&f, "record").to_string();
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        let options = VerifyOptions {
            sidecar: Some(sidecar.clone()),
            lookup_provider: Some(Box::new(move |_, id| {
                let state = states[RESOLVERS.iter().position(|r| r.0 == id).unwrap()].as_str().unwrap();
                let line = match state {
                    "timeout" => return Err(Error::Network("timeout".into())),
                    "revoked" => "v=SDPP1; a=mldsa87; ph=",
                    "changed" => &changed,
                    _ => &txt,
                };
                let state = match state {
                    "secure" => DnsState::Secure, "indeterminate" => DnsState::Indeterminate, _ => DnsState::Insecure,
                };
                Ok(Answer { txt: vec![line.to_string()], state })
            })),
            witness: WitnessPolicy { get: Some(Box::new(move |_, _, _| {
                flag.store(true, Ordering::SeqCst);
                Err(Error::Network("offline".into()))
            })), ..Default::default() },
            ..Default::default()
        };
        let report = verify(&content, &options).unwrap();
        assert_eq!(statuses(&report), [s(test, "expected")], "{}", describe(&report));
        assert_eq!(called.load(Ordering::SeqCst), test["witness"]);
        assert_eq!(report.https_lookups, 0);
    }
    let txt = s(v, "dns_txt").to_string();
    let body = s(v, "https_body").as_bytes().to_vec();
    let target = s(v, "https_url").to_string();
    let options = VerifyOptions {
        sidecar: Some(sidecar),
        lookup_provider: Some(Box::new(move |_, _| Ok(Answer { txt: vec![txt.clone()], state: DnsState::Insecure }))),
        fetch_https_key: Some(no_https()),
        witness: WitnessPolicy {
            min_witnesses: 2,
            get: Some(Box::new(move |url, limit, at| {
                if at.is_some() {
                    assert_eq!(limit, 512);
                    assert!(url.ends_with(&format!("id_/{target}")));
                    return Ok(body.clone());
                }
                let index = if url.starts_with("https://arquivo.pt/") {
                    s(&f["indexes"], "arquivo").to_string()
                } else {
                    f["indexes"]["ia"].to_string()
                };
                // The witness fixture's synthetic key differs from the signed document vector.
                Ok(index.replace("2026", "2016").replace(s(&f, "url"), &target).into_bytes())
            })),
            ..Default::default()
        },
        ..Default::default()
    };
    let report = verify(&content, &options).unwrap();
    assert_eq!(statuses(&report), [VERIFIED_PUBLIC_RECORD], "{}", describe(&report));
    assert!(is_verified(&report));
    let evidence = report.records[0].public_record.as_ref().unwrap();
    assert_eq!(evidence.witnesses[2].links, ["https://perma.cc/AB12-CD34"]);
}

/// The vector keys, plus the generator's third key (seed 0x40..0x5f) in case a fixture uses it.
fn known_keys(tv: &Value) -> Vec<PrivateKey> {
    let mut keys: Vec<PrivateKey> = tv["vectors"].as_array().unwrap().iter().map(vector_key).collect();
    let seed: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
    keys.push(PrivateKey::from_seed("mldsa87", &seed).unwrap());
    keys
}

// --- Verification hooks --------------------------------------------------------------

fn dns_state(name: &str) -> Option<DnsState> {
    match name {
        "secure" => Some(DnsState::Secure),
        "insecure" => Some(DnsState::Insecure),
        "indeterminate" => Some(DnsState::Indeterminate),
        "error" => None,
        other => panic!("unknown DNS state {other}"),
    }
}

/// A fixture answer; state `error` makes the lookup fail.
fn answer(state: &str, txt: &Value) -> Result<Answer> {
    let Some(state) = dns_state(state) else {
        return Err(Error::Network("DNS lookup failed (fixture state 'error')".into()));
    };
    let txt = txt.as_array().map(|a| a.iter().map(|t| t.as_str().unwrap().to_string()).collect()).unwrap_or_default();
    Ok(Answer { txt, state })
}

/// Answers `txt` as a DNSSEC-secure record for every name and records the names asked.
fn secure(txt: &str, names: &Calls) -> Lookup {
    let (txt, names) = (txt.to_string(), Rc::clone(names));
    Box::new(move |name: &str| {
        names.borrow_mut().push(name.to_string());
        Ok(Answer { txt: vec![txt.clone()], state: DnsState::Secure })
    })
}

fn no_lookup() -> Lookup {
    Box::new(|name: &str| panic!("unexpected DNS lookup of {name}"))
}

fn no_https() -> Fetch {
    Box::new(|domain, selector, _| panic!("unexpected HTTPS key fetch for {domain}/{selector}"))
}

/// The negative-vector `dns` map: owner name → `{state, txt}`; a missing name answers a secure empty RRset.
fn fixture_dns(dns: &Value, names: &Calls) -> Lookup {
    let (dns, names) = (dns.clone(), Rc::clone(names));
    Box::new(move |name: &str| {
        names.borrow_mut().push(name.to_string());
        match dns.get(name) {
            Some(entry) => answer(s(entry, "state"), &entry["txt"]),
            None => Ok(Answer { txt: vec![], state: DnsState::Secure }),
        }
    })
}

/// The negative-vector `https` map: `<domain>/<selector>` → body; a missing entry makes the fetch fail.
fn fixture_https(https: &Value, fetched: &Calls) -> Fetch {
    let (https, fetched) = (https.clone(), Rc::clone(fetched));
    Box::new(move |domain, selector, ph| {
        let key = format!("{domain}/{selector}");
        fetched.borrow_mut().push(https_key_url(domain, selector, ph)?);
        match https.get(key.as_str()).and_then(Value::as_str) {
            Some(body) => Ok(body.as_bytes().to_vec()),
            None => Err(Error::Network(format!("no HTTPS key file for {key}"))),
        }
    })
}

fn calls() -> Calls {
    Rc::new(RefCell::new(vec![]))
}

// --- 1. sdpp-test-vectors-01.json ----------------------------------------------------

#[test]
fn reference_vectors() {
    let Some(tv) = fixture(TEST_VECTORS) else { return };
    let vectors = tv["vectors"].as_array().unwrap();
    vector(&tv, REFERENCE);
    for algorithm in ALGORITHMS {
        assert!(vectors.iter().any(|v| v["algorithm"] == algorithm), "no {algorithm} vector");
    }
    for v in vectors {
        check_vector(v);
    }
}

fn check_vector(v: &Value) {
    let id = s(v, "id");
    let algorithm = s(v, "algorithm");
    let key = vector_key(v);
    let pem = s(v, "private_key_pem");
    let loaded = load_private_key(pem.as_bytes(), None).unwrap();
    let public = b64d(s(v, "public_key_base64"));
    assert_eq!(public_key(&key), public, "{id}: public key from the seed");
    assert_eq!(public_key(&loaded), public, "{id}: public key from private_key_pem");
    assert_eq!((loaded.algorithm(), loaded.seed()), (algorithm, key.seed()), "{id}");
    let label = format!("SDPP-Domain: {}\nSDPP-Selector: {}\n\n", s(v, "domain"), s(v, "selector"));
    let file = export_private_key(&key, s(v, "domain"), s(v, "selector"), None).unwrap();
    assert_eq!(file, label + pem, "{id}: seed-only PKCS#8 export");
    assert_eq!(key_algorithm(&key).unwrap(), algorithm);
    assert_eq!(key_algorithm(&public).unwrap(), algorithm);
    assert_eq!(key_fingerprint(&public).unwrap(), s(v, "key_fingerprint_base64"), "{id}");

    let (domain, selector) = (s(v, "domain"), s(v, "selector"));
    assert_eq!(dns_name(domain, selector).unwrap(), s(v, "dns_owner"), "{id}");
    assert_eq!(dns_txt_record(&public, None).unwrap(), s(v, "dns_txt"), "{id}");
    let ph = s(v, "key_fingerprint_base64");
    assert_eq!(https_key_url(domain, selector, ph).unwrap(), s(v, "https_url"), "{id}");
    assert_eq!(https_key_file(&public, domain, selector, None).unwrap(), s(v, "https_body"), "{id}");
    assert_eq!(public_key_url(domain, selector, ph).unwrap(), s(v, "pub_url"), "{id}");
    assert_eq!(public_key_file(&public, domain, selector).unwrap(), s(v, "pub_body"), "{id}");
    for (body, url) in [("https_body", "https_url"), ("pub_body", "pub_url")] {
        let filename = s(v, url).rsplit('/').next().unwrap();
        let info = validate_key_file(s(v, body).as_bytes(), domain, selector, algorithm, ph, filename).unwrap();
        assert_eq!(info.url, s(v, url), "{id}");
    }

    let content = hex(s(v, "content_hex"));
    assert_eq!(b64e(&Sha512::digest(&content)), s(v, "content_hash_base64"), "{id}");
    let line = s(v, "record");
    let binding = s(v, "binding");
    assert_eq!(binding, "detached", "{id}: the vectors are detached signatures");
    let (time, source) = (v["time"].as_u64().unwrap(), v["source"].as_str());
    let record = parse_record(line).unwrap();
    assert_eq!(
        (record.algorithm.as_str(), record.domain.as_str(), record.selector.as_str(), record.time),
        (algorithm, domain, selector, time),
        "{id}"
    );
    assert_eq!(record.public_key, public, "{id}");
    assert_eq!(record.source.as_deref(), source, "{id}");
    assert_eq!(b64e(&record.digest), s(v, "content_hash_base64"), "{id}");
    assert_eq!(b64e(&record.signature), s(v, "signature_base64"), "{id}");
    assert_eq!(format!("{}{}", record.unsigned, s(v, "signature_base64")), line, "{id}: R runs through '; b='");
    let input = [b"SDPP1\0".as_slice(), binding.as_bytes(), b"\0", record.unsigned.as_bytes()].concat();
    assert_eq!(to_hex(&input), s(v, "signing_input_hex"), "{id}: signing input");
    let offline = verify_offline(&content, Some(&sidecar_of(line)), None).unwrap();
    assert!(offline.len() == 1 && offline[0].valid, "{id}: {offline:?}");

    let options = SignOptions { time: Some(time), source: source.map(String::from), deterministic: true, ..Default::default() };
    let deterministic = sign_detached(&content, domain, selector, &key, &options).unwrap();
    assert_eq!(String::from_utf8(deterministic).unwrap(), format!("{line}\n"), "{id}: deterministic signing");
    let hedged = sign_detached(&content, domain, selector, &key, &SignOptions { deterministic: false, ..options }).unwrap();
    let hedged_line = std::str::from_utf8(&hedged).unwrap().trim_end_matches('\n');
    assert!(hedged_line.starts_with(&record.unsigned), "{id}: hedged record up to b=");
    assert_eq!(hedged_line.len(), line.len(), "{id}");
    assert_ne!(hedged_line, line, "{id}: default signing is hedged (randomized)");
    assert!(verify_offline(&content, Some(&hedged), None).unwrap()[0].valid, "{id}: hedged signature");

    let names = calls();
    let options = VerifyOptions {
        sidecar: Some(sidecar_of(line)),
        lookup_txt: Some(secure(s(v, "dns_txt"), &names)),
        fetch_https_key: Some(no_https()),
        ..Default::default()
    };
    let report = verify(&content, &options).unwrap();
    assert_eq!(statuses(&report), [VERIFIED_DNSSEC], "{id}: {}", describe(&report));
    assert_eq!(*names.borrow(), [s(v, "dns_owner")], "{id}: lookup name");
    let r = &report.records[0];
    assert_eq!(
        (r.algorithm.as_deref(), r.domain.as_deref(), r.selector.as_deref(), r.time),
        (Some(algorithm), Some(domain), Some(selector), Some(time))
    );
    assert!(is_verified(&report));

    let fetched = calls();
    let https = json!({ format!("{domain}/{selector}"): s(v, "https_body") });
    let txt = s(v, "dns_txt").to_owned();
    let options = VerifyOptions {
        sidecar: Some(sidecar_of(line)),
        lookup_provider: Some(Box::new(move |_, _| Ok(Answer { txt: vec![txt.clone()], state: DnsState::Insecure }))),
        witness: WitnessPolicy { ids: vec![], ..Default::default() },
        fetch_https_key: Some(fixture_https(&https, &fetched)),
        ..Default::default()
    };
    let report = verify(&content, &options).unwrap();
    assert_eq!(statuses(&report), [VERIFIED_DNS_HTTPS], "{id}: {}", describe(&report));
    assert_eq!((report.key_lookups, report.https_lookups), (1, 1), "{id}");
    assert_eq!(*fetched.borrow(), [s(v, "https_url")], "{id}");
}

#[test]
fn key_files() {
    let Some(tv) = fixture(TEST_VECTORS) else { return };
    let files = tv["key_files"].as_array().unwrap();
    assert!(files.iter().any(|k| k["expect"] == "load") && files.iter().any(|k| k["expect"] == "reject"));
    for k in files {
        let id = s(k, "id");
        let result = load_private_key(s(k, "pem").as_bytes(), k["passphrase"].as_str());
        match s(k, "expect") {
            "load" => {
                let key = result.unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(key.algorithm(), s(k, "algorithm"), "{id}");
                assert_eq!(to_hex(&key.seed()), s(k, "seed_hex"), "{id}");
            }
            "reject" => assert!(matches!(result, Err(Error::Key(_))), "{id}: {result:?}"),
            other => panic!("{id}: unknown expectation {other}"),
        }
    }
}

#[test]
fn labeled_key_files() {
    let Some(kv) = fixture(KEY_FILES) else { return };
    let cases = kv["cases"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["expect"] == "load") && cases.iter().any(|c| c["expect"] == "reject"));
    for c in cases {
        let (id, data) = (s(c, "id"), s(c, "file").as_bytes());
        let (label, loaded) = (key_file_label(data), load_key_file(data, c["passphrase"].as_str()));
        match s(c, "expect") {
            "load" => {
                let (domain, selector) = (s(c, "domain").to_string(), s(c, "selector").to_string());
                let encrypted = c["encrypted"].as_bool().unwrap();
                let loaded = loaded.unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!((&loaded.domain, &loaded.selector), (&domain, &selector), "{id}");
                assert_eq!(label.unwrap(), KeyLabel { domain, selector, encrypted }, "{id}");
                assert_eq!(loaded.key.algorithm(), s(c, "algorithm"), "{id}");
                assert_eq!(to_hex(&loaded.key.seed()), s(c, "seed_hex"), "{id}");
            }
            "reject" => {
                for error in [label.err(), loaded.err()] {
                    assert!(matches!(&error, Some(Error::Key(m)) if m.contains(s(c, "error_contains"))), "{id}: {error:?}");
                }
            }
            other => panic!("{id}: unknown expectation {other}"),
        }
    }
}

#[test]
fn version_envelopes() {
    let Some(tv) = fixture(TEST_VECTORS) else { return };
    let content = hex(s(vector(&tv, REFERENCE), "content_hex"));
    for e in tv["version_envelopes"].as_array().unwrap() {
        let (line, expect) = (s(e, "record"), s(e, "expect"));
        let options = VerifyOptions {
            sidecar: Some(sidecar_of(line)),
            lookup_txt: Some(no_lookup()),
            fetch_https_key: Some(no_https()),
            ..Default::default()
        };
        let report = verify(&content, &options).unwrap();
        assert_eq!(statuses(&report), [expect], "{line:?}: {}", describe(&report));
        assert_eq!(report.key_lookups, 0, "{line:?}");
        let parsed = parse_record(line);
        if expect == UNABLE_TO_VERIFY {
            assert!(matches!(parsed, Err(Error::Unsupported(_))), "{line:?}: {parsed:?}");
        } else {
            assert!(matches!(parsed, Err(Error::Format(_))), "{line:?}: {parsed:?}");
        }
    }
}

// --- 2. sdpp-negative-vectors-00.json ------------------------------------------------

/// `{"base_record", "lines", "tst_fill"}`: `lines` copies of the record, each followed by `; tst=` and `tst_fill` `A`s
/// (nothing when 0) and LF.
fn generate(recipe: &Value) -> Vec<u8> {
    let mut line = s(recipe, "base_record").to_string();
    let fill = recipe["tst_fill"].as_u64().unwrap() as usize;
    if fill > 0 {
        line.push_str("; tst=");
        line.push_str(&"A".repeat(fill));
    }
    line.push('\n');
    line.repeat(recipe["lines"].as_u64().unwrap() as usize).into_bytes()
}

#[test]
fn negative_vectors() {
    let Some(neg) = fixture(NEGATIVE) else { return };
    let cases = neg["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let id = s(c, "id");
        let sidecar = match (&c["sidecar_base64"], c.get("generate")) {
            (Value::String(text), _) => Some(b64d(text)),
            (_, Some(recipe)) => Some(generate(recipe)),
            _ => None,
        };
        let (names, fetched) = (calls(), calls());
        let options = VerifyOptions {
            sidecar,
            filename: c["filename"].as_str().map(String::from),
            algorithms: c["algorithms"].as_array().map(|a| a.iter().map(|n| n.as_str().unwrap().to_string()).collect()),
            lookup_txt: Some(fixture_dns(&c["dns"], &names)),
            fetch_https_key: Some(fixture_https(&c["https"], &fetched)),
            ..Default::default()
        };
        let report = verify(&b64d(s(c, "content_base64")), &options).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(statuses(&report), expected(&c["expect"]), "{id}: {}", describe(&report));
        if let Some(part) = c["expect_reason_contains"].as_str() {
            let reason = &report.records[0].reason;
            assert!(reason.contains(part), "{id}: reason {reason:?} lacks {part:?}");
        }
        if let Some(n) = c["expect_key_lookups"].as_u64() {
            assert_eq!(u64::from(report.key_lookups), n, "{id}: lookups {:?}", names.borrow());
        }
        let mut distinct = names.borrow().clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), names.borrow().len(), "{id}: an owner name was looked up twice");
        assert_eq!(report.key_lookups as usize, distinct.len(), "{id}");
        assert_eq!(report.https_lookups as usize, fetched.borrow().len(), "{id}");
    }
}

// --- 3. sdpp-dns-assurance-cases-01.json ---------------------------------------------

#[test]
fn dns_assurance_cases() {
    let (Some(tv), Some(dns)) = (fixture(TEST_VECTORS), fixture(DNS_CASES)) else { return };
    let v = vector(&tv, s(&dns, "vector"));
    let owner = s(&dns, "dns_owner");
    let (domain, selector) = (s(v, "domain"), s(v, "selector"));
    assert_eq!(dns_name(domain, selector).unwrap(), owner);
    let cases = dns["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let id = s(c, "id");
        let content = c["content_hex"].as_str().map_or_else(|| hex(s(v, "content_hex")), hex);
        let fetched = calls();
        let expected_owner = owner.to_owned();
        let (state, txt) = (s(c, "dns_state").to_string(), c["dns_txt"].clone());
        let https = match c["https_body"].as_str() {
            Some(body) => json!({ format!("{domain}/{selector}"): body }),
            None => json!({}),
        };
        let options = VerifyOptions {
            sidecar: Some(sidecar_of(s(v, "record"))),
            lookup_provider: Some(Box::new(move |name, _| {
                assert_eq!(name, expected_owner);
                answer(&state, &txt)
            })),
            witness: WitnessPolicy { ids: vec![], ..Default::default() },
            fetch_https_key: Some(fixture_https(&https, &fetched)),
            ..Default::default()
        };
        let report = verify(&content, &options).unwrap();
        assert_eq!(statuses(&report), expected(&c["expect"]), "{id}: {}", describe(&report));
        if let Some(part) = c["expect_reason_contains"].as_str() {
            let reason = &report.records[0].reason;
            assert!(reason.contains(part), "{id}: reason {reason:?} lacks {part:?}");
        }
        if let Some(n) = c["expect_key_lookups"].as_u64() {
            assert_eq!(u64::from(report.key_lookups), n, "{id}: key lookups");
        }
        if let Some(n) = c["expect_https_lookups"].as_u64() {
            assert_eq!(u64::from(report.https_lookups), n, "{id}: HTTPS lookups");
        }
        assert_eq!(report.https_lookups as usize, fetched.borrow().len(), "{id}");
        assert!(fetched.borrow().iter().all(|f| *f == s(v, "https_url")), "{id}");
    }
    let redirects = dns["redirect_cases"].as_array().unwrap();
    assert!(redirects.iter().any(|r| r["expect"] == "follow") && redirects.iter().any(|r| r["expect"] == "reject"));
    for r in redirects {
        let status = u16::try_from(r["status"].as_u64().unwrap()).unwrap();
        let allowed = redirect_allowed(s(r, "domain"), s(r, "selector"), s(r, "ph"), status, s(r, "location"));
        assert_eq!(allowed, s(r, "expect") == "follow", "{r}");
    }
}

// --- 4. sdpp-timestamp-example-00.json -----------------------------------------------

fn time_evidence(content: &[u8], line: &str, roots: &TsaTrust, dns_txt: &str) -> TimeEvidence {
    let options = VerifyOptions {
        sidecar: Some(sidecar_of(line)),
        tsa_roots: Some(roots.clone()),
        lookup_txt: Some(secure(dns_txt, &calls())),
        fetch_https_key: Some(no_https()),
        ..Default::default()
    };
    let report = verify(content, &options).unwrap();
    assert_eq!(statuses(&report), [VERIFIED_DNSSEC], "timestamps never change the status: {}", describe(&report));
    report.records[0].time_evidence.clone().expect("time evidence")
}

/// Compares every field; `warnings` by count only.
fn assert_evidence(got: &TimeEvidence, want: &Value, label: &str) {
    let text = |key: &str| want[key].as_str().filter(|a| !a.is_empty());
    assert_eq!(got.status.as_str(), s(want, "status"), "{label}: status");
    assert_eq!(got.tokens as u64, want["tokens"].as_u64().unwrap(), "{label}: tokens");
    assert_eq!(got.trusted_time, want["trusted_time"].as_i64(), "{label}: trusted_time");
    assert_eq!(got.accuracy_us, want["accuracy_ms"].as_i64().map(|ms| ms * 1000), "{label}: accuracy_us");
    assert_eq!(got.authority.as_deref(), text("authority"), "{label}: authority");
    assert_eq!(got.renewed_time, want["renewed_time"].as_i64(), "{label}: renewed_time");
    assert_eq!(got.renewed_authority.as_deref(), text("renewed_authority"), "{label}: renewed_authority");
    assert_eq!(got.renew_before, want["renew_before"].as_i64(), "{label}: renew_before");
    let proofs = got.proofs.iter().map(|p| json!({
        "token": p.token, "renewal": p.renewal, "time": p.time, "authority": p.authority,
        "anchor_sha256": p.anchor_sha256, "trust_source": p.trust_source, "trust_version": p.trust_version
    })).collect::<Vec<_>>();
    assert_eq!(proofs, want["proofs"].as_array().unwrap().as_slice(), "{label}: proofs");
    let count = want["warnings"].as_array().map_or(0, Vec::len);
    assert_eq!(got.warnings.len(), count, "{label}: warnings {:?}", got.warnings);
}

#[test]
fn timestamp_trust() {
    let f = fixture("sdpp-timestamp-trust-00.json").unwrap();
    let r = parse_record(s(&f, "record")).unwrap();
    let token = b64d(&r.timestamp_tokens[0]);
    for (roots, expected) in [
        (TsaTrust::Public, &f["expected_public"]),
        (TsaTrust::Pem(PUBLIC_TSA_ROOTS_PEM.as_bytes().to_vec()), &f["expected_custom"]),
    ] {
        let p = verify_timestamp(&token, &r.signature, &roots).unwrap();
        assert_eq!(p.authority, s(expected, "authority"));
        assert_eq!(p.anchor_sha256, s(expected, "anchor_sha256"));
        assert_eq!(p.trust_source, s(expected, "trust_source"));
        assert_eq!(p.trust_version, expected["trust_version"].as_str());
    }
    assert!(verify_timestamp(&token, &r.signature, &TsaTrust::Pem(vec![])).is_err());
}

#[test]
fn timestamp_example() {
    let (Some(tv), Some(ts)) = (fixture(TEST_VECTORS), fixture(TIMESTAMP)) else { return };
    let v = vector(&tv, REFERENCE);
    let (content, dns_txt) = (hex(s(v, "content_hex")), s(v, "dns_txt"));
    let signature = parse_record(s(v, "record")).unwrap().signature;
    let root = TsaTrust::Pem(s(&ts, "tsa_root_pem").as_bytes().to_vec());
    let direct = b64d(s(&ts, "direct_token_base64"));
    let renewal = b64d(s(&ts, "renewal_token_base64"));
    let backdated = b64d(s(&ts, "backdated_renewal_token_base64"));
    for (token, target, time) in
        [(&direct, &signature, "direct_time"), (&renewal, &direct, "renewal_time"), (&backdated, &direct, "backdated_renewal_time")]
    {
        let proof = verify_timestamp(token, target, &root).unwrap_or_else(|e| panic!("{time}: {e}"));
        assert_eq!(proof.time, ts[time].as_i64().unwrap(), "{time}");
        assert!(proof.not_after > proof.time, "{time}");
        assert!(verify_timestamp(token, target, &TsaTrust::Public).is_err(), "{time}: accepted without the test root");
    }
    assert!(verify_timestamp(&direct, &direct, &root).is_err(), "imprint over the wrong target");
    assert!(ts["backdated_renewal_time"].as_i64() < ts["direct_time"].as_i64());

    let evidence = time_evidence(&content, s(&ts, "record_with_tokens"), &root, dns_txt);
    assert_evidence(&evidence, &ts["expected_time_evidence"], "record_with_tokens");
    let joint = time_evidence(&content, s(&ts, "record_with_joint_token"), &root, dns_txt);
    assert_eq!(joint.status, TimeStatus::Trusted);
    let tampered = time_evidence(&content, s(&ts, "record_with_tampered_token"), &root, dns_txt);
    assert_eq!(tampered.status, TimeStatus::Untrusted);
    let evidence = time_evidence(&content, s(&ts, "record_with_backdated_renewal"), &root, dns_txt);
    assert_evidence(&evidence, &ts["expected_backdated_time_evidence"], "record_with_backdated_renewal");
    assert_eq!(
        evidence.warnings,
        ts["expected_backdated_time_evidence"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    );
    // Without the test root the same tokens establish no trusted time.
    let evidence = time_evidence(&content, s(&ts, "record_with_tokens"), &TsaTrust::Public, dns_txt);
    assert_eq!((evidence.status, evidence.trusted_time), (TimeStatus::Untrusted, None));

    // ML-DSA-signed tokens (RFC 9882) are verified only by Go: no trusted time here.
    let pq = &ts["pq"];
    let pq_root = TsaTrust::Pem(s(pq, "tsa_root_pem").as_bytes().to_vec());
    let error = verify_timestamp(&b64d(s(pq, "token_base64")), &signature, &pq_root).unwrap_err();
    assert!(error.to_string().to_lowercase().contains("unsupported token algorithm"), "{error}");
    let evidence = time_evidence(&content, s(pq, "record_with_token"), &pq_root, dns_txt);
    assert_eq!((evidence.tokens, evidence.status, evidence.trusted_time), (1, TimeStatus::Untrusted, None));
}

// --- 5. sdpp-embedded-vectors-00.json ------------------------------------------------

fn secure_options(filename: Option<&str>, dns_txt: &str) -> VerifyOptions {
    VerifyOptions {
        filename: filename.map(String::from),
        lookup_txt: Some(secure(dns_txt, &calls())),
        fetch_https_key: Some(no_https()),
        ..Default::default()
    }
}

#[test]
fn embedded_vectors() {
    let (Some(tv), Some(ev)) = (fixture(TEST_VECTORS), fixture(EMBEDDED)) else { return };
    let key = vector_key(vector(&tv, REFERENCE));
    let profiles = ev["profiles"].as_array().unwrap();
    assert!(!profiles.is_empty());
    for c in profiles {
        let id = s(c, "id");
        let data = b64d(s(c, "input_base64"));
        let filename = Some(s(c, "filename"));
        assert_eq!(detect_format(&data, filename).unwrap_or_default(), s(c, "detect"), "{id}");
        let opts = SignOptions { filename: filename.map(String::from), ..Default::default() };
        let result = sign_file(&data, "example.org", "key1", &key, &opts).unwrap();
        assert_eq!(result.mode.as_str(), s(c, "mode"), "{id}");
        let bytes = if result.sidecar.is_some() { result.file } else { strip_embedded(&result.file, filename).unwrap() };
        assert_eq!(bytes, data, "{id}");
    }
    let dns_txt = s(vector(&tv, REFERENCE), "dns_txt");
    let keys = known_keys(&tv);
    let cases = ev["cases"].as_array().unwrap();
    let (negative, positive): (Vec<&Value>, Vec<&Value>) = cases.iter().partition(|c| c.get("expect").is_some());
    let mut bindings: Vec<&str> = positive.iter().map(|c| s(c, "binding")).collect();
    bindings.sort_unstable();
    bindings.dedup();
    let mut formats = SUPPORTED_FORMATS.to_vec();
    formats.sort_unstable();
    assert_eq!(bindings, formats, "one case per supported format");
    assert!(positive.iter().any(|c| c["id"] == "jpeg-multisegment"));
    assert!(!negative.is_empty());
    for c in positive {
        check_embedded_case(c, &keys, dns_txt);
    }
    for c in negative {
        let id = s(c, "id");
        let filename = c["filename"].as_str();
        let signed = b64d(s(c, "signed_base64"));
        let report = verify(&signed, &secure_options(filename, dns_txt)).unwrap();
        // A file-level failure is one result, and the report keeps the detected format.
        assert_eq!(statuses(&report), expected(&c["expect"]), "{id}: {}", describe(&report));
        assert_eq!(report.binding, s(c, "binding"), "{id}");
        assert!(verify_offline(&signed, None, filename).is_err_and(|e| e.is_format()), "{id}: verify_offline");
    }
}

fn check_embedded_case(c: &Value, keys: &[PrivateKey], dns_txt: &str) {
    let id = s(c, "id");
    let binding = s(c, "binding");
    let filename = c["filename"].as_str();
    let unsigned = b64d(s(c, "unsigned_base64"));
    let signed = b64d(s(c, "signed_base64"));
    let records: Vec<&str> = c["records"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
    let payload: Vec<u8> = records.iter().flat_map(|r| sidecar_of(r)).collect();
    assert_eq!(b64e(&Sha512::digest(&unsigned)), s(c, "content_sha512_base64"), "{id}");
    assert_eq!(detect_format(&signed, filename).as_deref(), Some(binding), "{id}");
    assert_eq!(detect_format(&unsigned, filename).as_deref(), Some(binding), "{id}: unsigned");
    let found = extract_embedded(&signed, filename).unwrap().unwrap();
    assert_eq!(found.format, binding, "{id}");
    assert!(found.content == unsigned, "{id}: extracted C differs from unsigned_base64");
    assert!(found.payload.as_deref() == Some(payload.as_slice()), "{id}: payload differs from records");
    assert!(strip_embedded(&signed, filename).unwrap() == unsigned, "{id}: strip");
    assert_eq!(extract_embedded(&unsigned, filename).unwrap().and_then(|e| e.payload), None, "{id}");

    let offline = verify_offline(&signed, None, filename).unwrap();
    assert!(offline.len() == records.len() && offline.iter().all(|r| r.valid), "{id}: {offline:?}");
    let report = verify(&signed, &secure_options(filename, dns_txt)).unwrap();
    assert_eq!(report.binding, binding, "{id}");
    assert_eq!(statuses(&report), vec![VERIFIED_DNSSEC; records.len()], "{id}: {}", describe(&report));

    let mut data = unsigned.clone();
    for line in &records {
        let r = parse_record(line).unwrap();
        let Some(key) = keys.iter().find(|k| k.public_key() == r.public_key.as_slice()) else {
            eprintln!("{id}: a record key is not among the vector keys; byte-for-byte re-signing skipped");
            data.clear();
            break;
        };
        let options = SignOptions {
            time: Some(r.time),
            source: r.source.clone(),
            deterministic: true,
            filename: filename.map(String::from),
            ..Default::default()
        };
        data = sign_embedded(&data, &r.domain, &r.selector, key, &options).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
    if !data.is_empty() {
        assert!(data == signed, "{id}: deterministic re-signing gives {} octets, expected {}", data.len(), signed.len());
    }
    flip_one_octet_of_c(id, &signed, &unsigned, &payload, filename, dns_txt);
}

/// Flips one octet that belongs to `C` and expects every record to be Invalid. A flip that keeps the SDPP block intact
/// (a digest mismatch) is preferred; formats that checksum every structure (PNG chunk CRCs) give a container error.
fn flip_one_octet_of_c(id: &str, signed: &[u8], unsigned: &[u8], payload: &[u8], filename: Option<&str>, dns_txt: &str) {
    let prefix = signed.iter().zip(unsigned).take_while(|(a, b)| a == b).count();
    let suffix = signed.iter().rev().zip(unsigned.iter().rev()).take_while(|(a, b)| a == b).count();
    let start = signed.len() - suffix;
    let candidates = (1..32).map(|i| prefix * i / 32).chain((1..32).map(|i| start + suffix * i / 32));
    let mut fallback = None;
    let mut chosen = None;
    for position in candidates.filter(|p| *p < signed.len()) {
        let mut flipped = signed.to_vec();
        flipped[position] ^= 0x01;
        match extract_embedded(&flipped, filename) {
            Ok(Some(found)) if found.payload.as_deref() == Some(payload) && found.content != unsigned => {
                chosen = Some((position, flipped));
                break;
            }
            Err(_) if fallback.is_none() => fallback = Some((position, flipped)),
            _ => {}
        }
    }
    let Some((position, flipped)) = chosen.or(fallback) else {
        panic!("{id}: no octet of C could be flipped");
    };
    let report = verify(&flipped, &secure_options(filename, dns_txt)).unwrap();
    assert!(
        !report.records.is_empty() && report.records.iter().all(|r| r.status == Status::Invalid),
        "{id}: octet {position} flipped: {}",
        describe(&report)
    );
}

#[test]
fn office_payload_limit() {
    let (Some(tv), Some(ev)) = (fixture(TEST_VECTORS), fixture(EMBEDDED)) else { return };
    let v = vector(&tv, REFERENCE);
    let key = vector_key(v);
    let options = SignOptions { time: v["time"].as_u64(), deterministic: true, ..Default::default() };
    for binding in ["docx", "xlsx", "pptx"] {
        let case = ev["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["binding"] == binding && c.get("expect").is_none())
            .unwrap_or_else(|| panic!("no {binding} case"));
        let mut data = b64d(s(case, "unsigned_base64"));
        let mut signed = 0;
        let error = loop {
            match sign_embedded(&data, "example.org", "key1", &key, &options) {
                Ok(next) => {
                    data = next;
                    signed += 1;
                    assert!(signed < 16, "{binding}: the 65,535-octet ZIP comment limit was never reached");
                }
                Err(e) => break e,
            }
        };
        // Six ML-DSA-87 records (9,781 octets each with LF) fit in a ZIP comment; a seventh does not.
        assert_eq!(signed, 6, "{binding}: {error}");
        assert!(error.is_format(), "{binding}: {error:?}");
        let result = sign_file(&data, "example.org", "key1", &key, &options).unwrap();
        assert_eq!((result.mode, result.format.as_deref()), (SignMode::Detached, None), "{binding}");
        assert!(result.file == data, "{binding}: the input is returned unchanged");
        let offline = verify_offline(&result.file, result.sidecar.as_deref(), None).unwrap();
        assert!(offline.len() == 1 && offline[0].valid, "{binding}: {offline:?}");
    }
}

// --- 6. Interoperability with Go and Python ------------------------------------------

const INTEROP_TIME: u64 = 1795284000;
const INTEROP_DOMAIN: &str = "interop.example.org";
const INTEROP_SOURCE: &str = "https://interop.example.org/files/sample";

struct Sample {
    data: Vec<u8>,
    name: Option<String>,
}

/// One unsigned input per binding (from the embedded fixture, or the inputs in `fixtures/embedded` plus small text
/// files), a plain text file (detached) and a sniffed HTML document without a name.
fn samples() -> Vec<Sample> {
    let mut out = vec![];
    let embedded = repo().join("fixtures").join(EMBEDDED);
    let fixture = std::fs::read_to_string(&embedded).ok().filter(|t| t.contains("mldsa87"));
    if let Some(text) = fixture {
        let ev: Value = serde_json::from_str(&text).unwrap();
        let mut seen = vec![];
        for c in ev["cases"].as_array().unwrap().iter().filter(|c| c.get("expect").is_none()) {
            if !seen.contains(&c["binding"]) {
                seen.push(c["binding"].clone());
                out.push(Sample { data: b64d(s(c, "unsigned_base64")), name: c["filename"].as_str().map(String::from) });
            }
        }
    } else {
        for ext in ["png", "jpg", "gif", "webp", "mp3", "mp4", "mov", "webm"] {
            let name = format!("sample.{ext}");
            let data = std::fs::read(repo().join("fixtures").join("embedded").join(&name)).unwrap();
            out.push(Sample { data, name: Some(name) });
        }
        for (name, text) in [
            ("page.html", "<!doctype html>\n<html><head><title>SDPP</title></head><body><p>Hello</p></body></html>\n"),
            ("app.js", "console.log(\"Hello, SDPP!\");\n"),
            ("site.css", "body { color: #333; }\n"),
            ("data.json", "{\"hello\": \"SDPP\"}\n"),
        ] {
            out.push(Sample { data: text.as_bytes().to_vec(), name: Some(name.into()) });
        }
    }
    out.push(Sample { data: b"Plain text gets a detached signature.\n".to_vec(), name: Some("notes.txt".into()) });
    out.push(Sample { data: b"<!doctype html><html><body>sniffed</body></html>".to_vec(), name: None });
    out
}

/// A file to sign or verify: data, file name, detached sidecar.
type InteropFile = (Vec<u8>, Option<String>, Option<Vec<u8>>);

fn files_json(files: &[InteropFile]) -> Value {
    Value::Array(
        files
            .iter()
            .map(|(data, name, sidecar)| json!({"data": b64e(data), "name": name, "sidecar": sidecar.as_ref().map(|s| b64e(s))}))
            .collect(),
    )
}

/// Runs a helper that reads one JSON request on stdin and writes one JSON reply on stdout.
fn run_json(command: &mut Command, input: &Value) -> Value {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "interoperability helper failed: {}", out.status);
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Two keys: `i1` (ML-DSA-87) signs everything, `i2` (ML-DSA-65) co-signs.
fn interop_keys() -> [(PrivateKey, &'static str); 2] {
    let seed: [u8; 32] = std::array::from_fn(|i| 0xa0 + i as u8);
    let other: [u8; 32] = std::array::from_fn(|i| 0xc0 + i as u8);
    [(PrivateKey::from_seed("mldsa87", &seed).unwrap(), "i1"), (PrivateKey::from_seed("mldsa65", &other).unwrap(), "i2")]
}

fn interop_txt(keys: &[(PrivateKey, &str)]) -> Value {
    let mut map = serde_json::Map::new();
    for (key, selector) in keys {
        let line = dns_txt_record(&public_key(key), None).unwrap();
        map.insert(dns_name(INTEROP_DOMAIN, selector).unwrap(), Value::String(line));
    }
    Value::Object(map)
}

fn interop_lookup(txt: &Value) -> Lookup {
    let txt = txt.clone();
    Box::new(move |name: &str| {
        Ok(Answer { txt: txt.get(name).and_then(Value::as_str).map(String::from).into_iter().collect(), state: DnsState::Secure })
    })
}

fn sign_options(name: &Option<String>, deterministic: bool) -> SignOptions {
    SignOptions {
        time: Some(INTEROP_TIME),
        source: Some(INTEROP_SOURCE.into()),
        deterministic,
        filename: name.clone(),
        ..Default::default()
    }
}

/// Rust signs every sample (hedged), co-signs with the second key, and checks that `other` verifies each file.
fn rust_signs_other_verifies(language: &str, keys: &[(PrivateKey, &str)], other: impl Fn(&Value) -> Value) {
    let mut files = vec![];
    for sample in samples() {
        let first = sign_file(&sample.data, INTEROP_DOMAIN, keys[0].1, &keys[0].0, &sign_options(&sample.name, false)).unwrap();
        let options = sign_options(&sample.name, false);
        let (file, sidecar) = match first.mode {
            SignMode::Embedded => (sign_embedded(&first.file, INTEROP_DOMAIN, keys[1].1, &keys[1].0, &options).unwrap(), None),
            SignMode::Detached => {
                let options = SignOptions { existing_sidecar: first.sidecar.clone(), ..options };
                (first.file.clone(), Some(sign_detached(&sample.data, INTEROP_DOMAIN, keys[1].1, &keys[1].0, &options).unwrap()))
            }
        };
        files.push((file, sample.name.clone(), sidecar));
    }
    let reply = other(&json!({"op": "verify", "txt": interop_txt(keys), "files": files_json(&files)}));
    for ((_, name, _), got) in files.iter().zip(reply.as_array().unwrap()) {
        let got_statuses: Vec<&str> = got["statuses"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        assert_eq!(got_statuses, [VERIFIED_DNSSEC; 2], "{language} verifying {name:?}");
        assert_eq!(got["offline"], json!([true, true]), "{language} offline check of {name:?}");
    }
}

/// `other` signs every sample with the first key; Rust verifies each file. With `deterministic`, Rust's own
/// deterministic signature must be byte-identical; otherwise everything but the signatures must match.
fn other_signs_rust_verifies(language: &str, keys: &[(PrivateKey, &str)], deterministic: bool, other: impl Fn(&Value) -> Value) {
    let samples = samples();
    let files: Vec<_> = samples.iter().map(|s| (s.data.clone(), s.name.clone(), None)).collect();
    let request = json!({
        "op": "sign", "key": export_private_key(&keys[0].0, INTEROP_DOMAIN, keys[0].1, None).unwrap(), "time": INTEROP_TIME,
        "source": INTEROP_SOURCE, "files": files_json(&files),
    });
    let reply = other(&request);
    let txt = interop_txt(keys);
    for (sample, got) in samples.iter().zip(reply.as_array().unwrap()) {
        let name = &sample.name;
        let file = b64d(s(got, "file"));
        let sidecar = got["sidecar"].as_str().map(b64d);
        let mine = sign_file(&sample.data, INTEROP_DOMAIN, keys[0].1, &keys[0].0, &sign_options(name, deterministic)).unwrap();
        assert_eq!(mine.mode.as_str(), s(got, "mode"), "{language} {name:?}: mode");
        assert_eq!(mine.format.as_deref(), got["format"].as_str().filter(|f| !f.is_empty()), "{language} {name:?}: format");
        if deterministic {
            assert!(mine.file == file, "{language} {name:?}: deterministic file bytes differ");
            assert_eq!(mine.sidecar, sidecar, "{language} {name:?}: deterministic sidecar differs");
        } else {
            assert_eq!(mine.file.len(), file.len(), "{language} {name:?}: file length");
            let unsigned_parts = |data: &[u8], sidecar: Option<&[u8]>| -> Vec<String> {
                let payload = match sidecar {
                    Some(s) => s.to_vec(),
                    None => extract_embedded(data, name.as_deref()).unwrap().unwrap().payload.unwrap(),
                };
                parse_sidecar(&payload).unwrap().iter().map(|l| parse_record(l).unwrap().unsigned).collect()
            };
            assert_eq!(
                unsigned_parts(&mine.file, mine.sidecar.as_deref()),
                unsigned_parts(&file, sidecar.as_deref()),
                "{language} {name:?}: records up to b="
            );
        }
        let options = VerifyOptions {
            sidecar,
            filename: name.clone(),
            lookup_txt: Some(interop_lookup(&txt)),
            fetch_https_key: Some(no_https()),
            ..Default::default()
        };
        let report = verify(&file, &options).unwrap();
        assert_eq!(statuses(&report), [VERIFIED_DNSSEC], "{language} {name:?}: {}", describe(&report));
    }
}

/// Encrypted key files written by either side load on the other.
fn keys_interoperate(language: &str, keys: &[(PrivateKey, &str)], other: impl Fn(&Value) -> Value) {
    let file = export_private_key(&keys[0].0, INTEROP_DOMAIN, keys[0].1, Some("rust interop passphrase")).unwrap();
    let reply = other(&json!({"op": "keys", "key": file, "pass": "rust interop passphrase"}));
    assert_eq!((s(&reply, "domain"), s(&reply, "selector")), (INTEROP_DOMAIN, keys[0].1), "{language} loading a Rust key file");
    assert_eq!(b64d(s(&reply, "public")), public_key(&keys[0].0), "{language} loading a Rust key file");
    let theirs = load_key_file(s(&reply, "export").as_bytes(), Some(s(&reply, "pass"))).unwrap();
    assert_eq!((theirs.domain.as_str(), theirs.selector.as_str()), ("other.example", "k65"), "loading a {language} key file");
    assert_eq!(public_key(&theirs.key), b64d(s(&reply, "other_public")), "loading a {language} key file");
    assert_eq!(theirs.key.algorithm(), "mldsa65");
}

const GO_MAIN: &str = r#"package main

import (
	"encoding/json"
	"errors"
	"os"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

type file struct {
	Data    []byte `json:"data"`
	Name    string `json:"name"`
	Sidecar []byte `json:"sidecar"`
}

type request struct {
	Op     string            `json:"op"`
	Key    string            `json:"key"`
	Pass   string            `json:"pass"`
	Time   int64             `json:"time"`
	Source string            `json:"source"`
	TXT    map[string]string `json:"txt"`
	Files  []file            `json:"files"`
}

func check(err error) {
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
}

func main() {
	var req request
	check(json.NewDecoder(os.Stdin).Decode(&req))
	var out any
	switch req.Op {
	case "sign":
		k, err := sdpp.LoadKeyFile([]byte(req.Key), nil)
		check(err)
		results := []map[string]any{}
		for _, f := range req.Files {
			r, err := sdpp.SignFile(f.Data, k.Domain, k.Selector, k.Key, &sdpp.SignOptions{
				Source: req.Source, Time: sdpp.Int64(req.Time), Deterministic: true, Filename: f.Name})
			check(err)
			results = append(results, map[string]any{"mode": r.Mode, "format": r.Format, "file": r.File, "sidecar": r.Sidecar})
		}
		out = results
	case "verify":
		results := []map[string]any{}
		for _, f := range req.Files {
			report, err := sdpp.Verify(f.Data, &sdpp.VerifyOptions{
				Sidecar: f.Sidecar, Filename: f.Name,
				LookupTXT: func(name string) (sdpp.Answer, error) {
					txt := []string{}
					if line, ok := req.TXT[name]; ok {
						txt = append(txt, line)
					}
					return sdpp.Answer{TXT: txt, State: "secure"}, nil
				},
				FetchHTTPSKey: func(domain, selector, ph string) ([]byte, error) {
					return nil, errors.New("no HTTPS in interoperability tests")
				},
			})
			check(err)
			offline, err := sdpp.VerifyOffline(f.Data, f.Sidecar, f.Name)
			check(err)
			statuses, valid := []string{}, []bool{}
			for _, r := range report.Records {
				statuses = append(statuses, r.Status)
			}
			for _, r := range offline {
				valid = append(valid, r.Valid)
			}
			results = append(results, map[string]any{"binding": report.Binding, "statuses": statuses, "offline": valid})
		}
		out = results
	case "keys":
		k, err := sdpp.LoadKeyFile([]byte(req.Key), []byte(req.Pass))
		check(err)
		other, err := sdpp.GenerateKey("mldsa65")
		check(err)
		pass := "go interop passphrase"
		exported, err := sdpp.ExportPrivateKey(other, "other.example", "k65", []byte(pass))
		check(err)
		out = map[string]any{"domain": k.Domain, "selector": k.Selector, "public": sdpp.PublicKey(k.Key), "other_public": sdpp.PublicKey(other), "export": exported, "pass": pass}
	default:
		check(errors.New("unknown op " + req.Op))
	}
	check(json.NewEncoder(os.Stdout).Encode(out))
}
"#;

/// An absolute path in the form Go accepts in a `replace` directive.
fn plain_path(path: &Path) -> String {
    let full = std::fs::canonicalize(path).unwrap().to_string_lossy().into_owned();
    full.strip_prefix(r"\\?\").unwrap_or(&full).replace('\\', "/")
}

/// An executable for the interoperability tests. A missing one skips the test, or fails it with SDPP_REQUIRE_FIXTURES=1.
fn interop_tool(variable: &str) -> Option<std::ffi::OsString> {
    let tool = std::env::var_os(variable).filter(|v| !v.is_empty());
    if tool.is_none() {
        assert!(std::env::var_os("SDPP_REQUIRE_FIXTURES").is_none_or(|v| v != "1"), "interoperability is required: set {variable}");
        eprintln!("skipped: set {variable} to test interoperability");
    }
    tool
}

#[test]
fn go_interoperability() {
    let Some(go) = interop_tool("SDPP_GO") else { return };
    let library = repo().join("libraries").join("go");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sdpp-go-interop");
    std::fs::create_dir_all(&dir).unwrap();
    let module = format!(
        "module sdppinterop\n\ngo 1.27\n\nrequire github.com/jlavista/SDPP/libraries/go v0.0.0-00010101000000-000000000000\n\n\
         replace github.com/jlavista/SDPP/libraries/go => {}\n",
        plain_path(&library)
    );
    std::fs::write(dir.join("go.mod"), module).unwrap();
    std::fs::copy(library.join("go.sum"), dir.join("go.sum")).unwrap();
    std::fs::write(dir.join("main.go"), GO_MAIN).unwrap();
    let build = Command::new(&go).args(["build", "-o", "interop.exe", "."]).current_dir(&dir).env("GOFLAGS", "-mod=mod").status().unwrap();
    assert!(build.success(), "building the Go helper failed");
    let helper = dir.join("interop.exe");
    let go_helper = |request: &Value| run_json(Command::new(&helper).current_dir(&dir), request);
    let keys = interop_keys();
    keys_interoperate("Go", &keys, go_helper);
    other_signs_rust_verifies("Go", &keys, true, go_helper);
    rust_signs_other_verifies("Go", &keys, go_helper);
}

const PY_HELPER: &str = r#"
import base64, json, sys
import sdpp

def unb64(value):
    return None if value is None else base64.b64decode(value)

def b64(value):
    return None if value is None else base64.b64encode(value).decode()

def no_https(domain, selector, ph):
    raise sdpp.DiscoveryError("no HTTPS in interoperability tests")

req = json.load(sys.stdin)
if req["op"] == "sign":
    k = sdpp.load_key_file(req["key"])
    out = []
    for f in req["files"]:
        r = sdpp.sign_file(unb64(f["data"]), k.domain, k.selector, k.key, time=req["time"],
                           source=req["source"], filename=f["name"])
        out.append({"mode": r.mode, "format": r.format, "file": b64(r.file), "sidecar": b64(r.sidecar)})
elif req["op"] == "verify":
    txt = req["txt"]
    lookup = lambda name: sdpp.Answer(tuple([txt[name]] if name in txt else []), "secure")
    out = []
    for f in req["files"]:
        data, sidecar = unb64(f["data"]), unb64(f["sidecar"])
        report = sdpp.verify(data, sidecar=sidecar, filename=f["name"], lookup_txt=lookup, fetch_https_key=no_https)
        offline = sdpp.verify_offline(data, sidecar=sidecar, filename=f["name"])
        out.append({"binding": report.binding, "statuses": [r.status for r in report.records],
                    "offline": [r.valid for r in offline]})
elif req["op"] == "keys":
    k = sdpp.load_key_file(req["key"], req["pass"])
    other = sdpp.generate_key("mldsa65")
    passphrase = "python interop passphrase"
    out = {"domain": k.domain, "selector": k.selector, "public": b64(sdpp.public_key(k.key)),
           "other_public": b64(sdpp.public_key(other)),
           "export": sdpp.export_private_key(other, "other.example", "k65", passphrase), "pass": passphrase}
else:
    raise SystemExit("unknown op " + req["op"])
print(json.dumps(out))
"#;

fn python_helper(exe: &std::ffi::OsStr, request: &Value) -> Value {
    let python = repo().join("python");
    let path = std::env::join_paths([python.clone(), python.join("tests")]).unwrap();
    run_json(Command::new(exe).args(["-c", PY_HELPER]).env("PYTHONPATH", path), request)
}

#[test]
fn python_interoperability() {
    let Some(exe) = interop_tool("SDPP_PYTHON") else { return };
    let py = |request: &Value| python_helper(&exe, request);
    let keys = interop_keys();
    keys_interoperate("Python", &keys, py);
    // The Python cryptography backend signs only hedged.
    other_signs_rust_verifies("Python", &keys, false, py);
    rust_signs_other_verifies("Python", &keys, py);
}

/// The Python test TSA (`python/tests/tsa_helper.py`) as one long-running process: `issue_chain()` creates fresh keys,
/// so a token and its renewal must come from the same process.
const PY_TSA: &str = r#"
import base64, json, sys
from tsa_helper import issue_chain
root, reply = issue_chain()
print(json.dumps({"root": root.decode()}), flush=True)
for line in sys.stdin:
    q = json.loads(line)
    token = reply(base64.b64decode(q["request"]), epoch=q["time"])
    print(json.dumps({"reply": base64.b64encode(token).decode()}), flush=True)
"#;

struct PythonTsa {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    output: std::io::BufReader<std::process::ChildStdout>,
    root: String,
}

impl PythonTsa {
    fn start(exe: &std::ffi::OsStr) -> PythonTsa {
        let python = repo().join("python");
        let path = std::env::join_paths([python.clone(), python.join("tests")]).unwrap();
        let mut child = Command::new(exe)
            .args(["-c", PY_TSA])
            .env("PYTHONPATH", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut tsa = PythonTsa { child, input, output, root: String::new() };
        tsa.root = s(&tsa.next(), "root").to_string();
        tsa
    }

    fn next(&mut self) -> Value {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut self.output, &mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("Python TSA helper: {e}: {line:?}"))
    }

    /// A TimeStampResp for `request` with the given genTime.
    fn stamp(&mut self, request: &[u8], time: u64) -> Vec<u8> {
        let line = format!("{}\n", json!({"request": b64e(request), "time": time}));
        self.input.as_mut().unwrap().write_all(line.as_bytes()).unwrap();
        b64d(s(&self.next(), "reply"))
    }
}

impl Drop for PythonTsa {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.wait();
    }
}

/// Direct token, renewal and backdated renewal from the Python test TSA, attached with `timestamp_attach` and
/// evaluated by `verify`.
#[test]
fn python_tsa_timestamps() {
    let Some(exe) = interop_tool("SDPP_PYTHON") else { return };
    let keys = interop_keys();
    let (key, selector) = (&keys[0].0, keys[0].1);
    let content = b"Timestamped content\n".to_vec();
    let options = SignOptions { time: Some(INTEROP_TIME), ..Default::default() };
    let sidecar = sign_detached(&content, INTEROP_DOMAIN, selector, key, &options).unwrap();
    let txt = interop_txt(&keys[..1]);
    let mut tsa = PythonTsa::start(&exe);
    let roots = TsaTrust::Pem(tsa.root.as_bytes().to_vec());
    let evidence = |sidecar: &[u8]| -> TimeEvidence {
        let options = VerifyOptions {
            sidecar: Some(sidecar.to_vec()),
            tsa_roots: Some(roots.clone()),
            lookup_txt: Some(interop_lookup(&txt)),
            fetch_https_key: Some(no_https()),
            ..Default::default()
        };
        let report = verify(&content, &options).unwrap();
        assert_eq!(statuses(&report), [VERIFIED_DNSSEC], "{}", describe(&report));
        report.records[0].time_evidence.clone().unwrap()
    };
    // The helper's genTime; its timestamp signer certificate expires 2026-12-15T00:00:00Z.
    let direct_time = 1795284060;
    let leaf_not_after = 1797292800;

    let direct = TimestampOptions::default();
    let request = timestamp_request(&sidecar, &direct).unwrap();
    let response = tsa.stamp(&request, direct_time);
    assert!(timestamp_attach(&sidecar, &request, &response, &TsaTrust::Public, &direct).is_err(), "untrusted test root");
    assert!(timestamp_attach(&sidecar, &timestamp_request(&sidecar, &direct).unwrap(), &response, &roots, &direct).is_err(), "nonce");
    let stamped = timestamp_attach(&sidecar, &request, &response, &roots, &direct).unwrap();
    let got = evidence(&stamped);
    assert_eq!((got.status, got.tokens, got.trusted_time), (TimeStatus::Trusted, 1, Some(direct_time as i64)));
    assert_eq!((got.renew_before, got.renewed_time, got.warnings.len()), (Some(leaf_not_after), None, 0), "{got:?}");
    assert!(got.authority.as_deref().is_some_and(|a| a.contains("SDPP TEST ONLY")), "{got:?}");

    let renew = TimestampOptions { renew: true, ..Default::default() };
    assert!(timestamp_request(&sidecar, &renew).is_err(), "nothing to renew");
    let request = timestamp_request(&stamped, &renew).unwrap();
    let response = tsa.stamp(&request, direct_time + 3600);
    assert!(timestamp_attach(&stamped, &request, &response, &roots, &direct).is_err(), "a renewal is not over the signature");
    let renewed = timestamp_attach(&stamped, &request, &response, &roots, &renew).unwrap();
    let got = evidence(&renewed);
    assert_eq!((got.status, got.tokens), (TimeStatus::Trusted, 2));
    assert_eq!((got.trusted_time, got.renewed_time), (Some(direct_time as i64), Some(direct_time as i64 + 3600)));
    assert!(got.renewed_authority.is_some() && got.warnings.is_empty(), "{got:?}");

    // A renewal earlier than the token it covers is ignored with a warning (never Invalid).
    let request = timestamp_request(&stamped, &renew).unwrap();
    let response = tsa.stamp(&request, direct_time - 3600);
    let backdated = timestamp_attach(&stamped, &request, &response, &roots, &renew).unwrap();
    let got = evidence(&backdated);
    assert_eq!((got.status, got.tokens, got.trusted_time), (TimeStatus::Trusted, 2, Some(direct_time as i64)));
    assert_eq!((got.renewed_time, got.renewed_authority.as_deref(), got.warnings.len()), (None, None, 1), "{got:?}");

    // Four tokens at most.
    let mut chain = renewed;
    for i in 0..2 {
        let request = timestamp_request(&chain, &renew).unwrap();
        let response = tsa.stamp(&request, direct_time + 7200 + 3600 * i);
        chain = timestamp_attach(&chain, &request, &response, &roots, &renew).unwrap();
    }
    assert_eq!(evidence(&chain).tokens, MAX_TIMESTAMPS);
    assert!(timestamp_request(&chain, &renew).is_err(), "a fifth token");
}
// --- 7. Live --------------------------------------------------------------------------

fn get(url: &str) -> Vec<u8> {
    let mut body = vec![];
    std::io::Read::read_to_end(&mut ureq::get(url).call().unwrap().into_reader(), &mut body).unwrap();
    body
}

#[test]
#[ignore = "network: run with `cargo test --test conformance -- --ignored`"]
fn live_sdpp_net_dispatch() {
    let content = get("https://sdpp.net/examples/dispatch.txt");
    let sidecar = get("https://sdpp.net/examples/dispatch.txt.sdpp");
    let record = parse_sidecar(&sidecar).unwrap().iter().filter_map(|line| parse_record(line).ok())
        .find(|r| r.domain == "sdpp.net" && r.selector == "pq1").unwrap();
    let report = verify(&content, &VerifyOptions { sidecar: Some(sidecar), ..Default::default() }).unwrap();
    let pq1 = report.records.iter().find(|r| r.domain.as_deref() == Some("sdpp.net") && r.selector.as_deref() == Some("pq1"));
    assert_eq!(pq1.map(|r| r.status), Some(Status::VerifiedDnssec), "{}", describe(&report));
    assert!(is_verified(&report), "{}", describe(&report));
    let ph = key_fingerprint(&record.public_key).unwrap();
    let info = lookup_https_key("sdpp.net", "pq1", Some(&record.algorithm), &ph).unwrap();
    assert_eq!(info.ph, ph);
}
