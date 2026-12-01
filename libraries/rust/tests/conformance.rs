//! Conformance tests (libraries/API.md): fixtures, Python interoperability and the live check.
//!
//! Fixtures are read from `$SDPP_REPO/fixtures` (default: the repository two levels above this crate).
//! Python interop runs when `SDPP_PYTHON` names a Python interpreter that has the reference package's
//! dependencies installed; the reference package itself is loaded from `$SDPP_REPO/python`.
//! The live check is `#[ignore]`d: run it with `cargo test -- --ignored`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sdpp::*;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const T: u64 = 1795284000;
const NAMES: [(&str, &str); 4] = [("html", "page.html"), ("js", "app.js"), ("css", "site.css"), ("json", "data.json")];

fn repo() -> PathBuf {
    match std::env::var_os("SDPP_REPO") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(".."),
    }
}

fn fixture(name: &str) -> Value {
    let path = repo().join("fixtures").join(name);
    serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap()
}

fn b64d(s: &str) -> Vec<u8> {
    STANDARD.decode(s).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Positive {
    content: Vec<u8>,
    sidecar: Vec<u8>,
    key: PrivateKey,
    p: Value,
}

fn positive() -> Positive {
    let v = fixture("sdpp-test-vectors-00.json");
    let p = v["positive"].clone();
    Positive {
        content: hex(p["content_hex"].as_str().unwrap()),
        sidecar: format!("{}\n", p["record"].as_str().unwrap()).into_bytes(),
        key: load_private_key(&hex(p["seed_hex"].as_str().unwrap()), None).unwrap(),
        p,
    }
}

fn secure_txt(txt: &str) -> Option<Box<dyn Fn(&str) -> Result<Answer>>> {
    let txt = txt.to_string();
    Some(Box::new(move |_| Ok(Answer { txt: vec![txt.clone()], state: DnsState::Secure })))
}

fn no_network() -> Option<Box<dyn Fn(&str) -> Result<Answer>>> {
    Some(Box::new(|_| panic!("Unexpected network access")))
}

fn no_https() -> Option<Box<dyn Fn(&str, &str) -> Result<Vec<u8>>>> {
    Some(Box::new(|_, _| panic!("Unexpected publisher contact")))
}

fn embedded_cases() -> Vec<Value> {
    fixture("sdpp-embedded-vectors-00.json")["cases"].as_array().unwrap().clone()
}

fn name_for(binding: &str) -> Option<String> {
    NAMES.iter().find(|(b, _)| *b == binding).map(|(_, n)| n.to_string())
}

fn sign_opts(time: u64, filename: Option<String>) -> SignOptions {
    SignOptions { time: Some(time), filename, ..Default::default() }
}

// --- 1. Keys ---------------------------------------------------------------------

const PYTHON_KEYGEN_PEM: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAXbcclG6UheG021HdO
bCIeAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQZznL7hmTfiSAA1HI
3BbQ9ARAm5DEGISb0p3opw0VeHFYxdmWME/6fwabHhWqqfM7IONkbPIr3yCOUzO7
XwbyJ9tNM4STk5op06FjRAaX1OdyRQ==
-----END ENCRYPTED PRIVATE KEY-----
";

const EC_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZCFjS5bIALqHi+Ce
KPWRpSAkTPnXiWqqfMZh2FgQ9AuhRANCAAQW1FziWuyJILIbJ1LGU3wtVfkvd0Pq
HYGQ4hvRzkfJc/YkB/SGJZn+mzyJHu/jUiGvWkPa8E5D73UP7j2UMRfE
-----END PRIVATE KEY-----
";

#[test]
fn keys_and_dns_helpers() {
    let v = positive();
    let p = &v.p;
    let public = public_key(&v.key);
    assert_eq!(STANDARD.encode(public), p["public_key_base64"]);
    assert_eq!(format!("{}.", dns_name("example.org", "key1").unwrap()), p["dns_owner"]);
    assert_eq!(dns_txt_record(&public).unwrap(), p["dns_txt"]);
    assert_eq!(revocation_txt_record(), "v=SDPP1; k=ed25519; p=");
    assert_eq!(https_key_url("example.org", "key1").unwrap(), p["https_url"]);
    assert_eq!(https_key_file(&public).unwrap(), p["https_body"]);
    for (d, s) in [("example", "key1"), ("Example.org", "key1"), ("example.123", "k"), ("example.org", "_k")] {
        assert!(matches!(dns_name(d, s), Err(Error::Format(_))), "{d} {s}");
    }
    assert!(dns_txt_record(&[0u8; 31]).is_err());

    let plain = export_private_key(&v.key, None).unwrap();
    assert!(plain.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(public_key(&load_private_key(plain.as_bytes(), None).unwrap()), public);
    let locked = export_private_key(&v.key, Some("correct horse")).unwrap();
    assert!(locked.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    assert_eq!(public_key(&load_private_key(locked.as_bytes(), Some("correct horse")).unwrap()), public);
    for pass in [None, Some("wrong")] {
        assert!(load_private_key(locked.as_bytes(), pass).is_err());
    }
    assert_eq!(public_key(&load_private_key(PYTHON_KEYGEN_PEM.as_bytes(), Some("pw")).unwrap()), public);
    assert!(load_private_key(EC_PEM.as_bytes(), None).is_err());
    assert_eq!(public_key(&generate_key()).len(), 32);
}

// --- Conformance 1 and 2: vectors and strict Ed25519 -----------------------------

#[test]
fn positive_vector_and_strict_ed25519() {
    let v = positive();
    let p = &v.p;
    assert_eq!(sign_detached(&v.content, "example.org", "key1", &v.key, &sign_opts(T, None)).unwrap(), v.sidecar);
    let record = parse_record(p["record"].as_str().unwrap()).unwrap();
    assert_eq!(
        (record.domain.as_str(), record.selector.as_str(), record.time, record.source.clone(), record.timestamp_tokens.len()),
        ("example.org", "key1", T, None, 0)
    );
    assert_eq!(STANDARD.encode(&record.signature), p["signature_base64"]);
    let input = hex(p["signature_input_hex"].as_str().unwrap());
    assert_eq!(record.unsigned.as_bytes(), &input[b"SDPP1\0detached\0".len()..]);
    assert!(verify_offline(&v.content, Some(&v.sidecar), None).unwrap()[0].valid);

    let vectors = fixture("sdpp-test-vectors-00.json");
    for t in vectors["strict_ed25519_negative_tests"].as_array().unwrap() {
        let ok = strict_verify(
            &b64d(t["public_key_base64"].as_str().unwrap()),
            &b64d(t["signature_base64"].as_str().unwrap()),
            &hex(t["message_hex"].as_str().unwrap()),
        );
        assert!(!ok, "{}", t["id"]);
    }
    for t in fixture("ed25519-boundaries.json")["tests"].as_array().unwrap() {
        let ok = strict_verify(
            &hex(t["key"].as_str().unwrap()),
            &hex(t["sig"].as_str().unwrap()),
            t["msg"].as_str().unwrap().as_bytes(),
        );
        assert_eq!(ok, t["accept"].as_bool().unwrap(), "{}", t["name"]);
    }
}

#[test]
fn version_envelopes() {
    let v = positive();
    for case in fixture("sdpp-test-vectors-00.json")["version_envelopes"].as_array().unwrap() {
        let line = case["record"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let err = parse_record(line).unwrap_err();
        if expected == "Unable to verify" {
            assert!(matches!(err, Error::Unsupported(_)), "{line}");
        } else {
            assert!(matches!(err, Error::Format(_)), "{line}");
        }
        let options = VerifyOptions {
            sidecar: Some(format!("{line}\n").into_bytes()),
            lookup_txt: no_network(),
            fetch_https_key: no_https(),
            ..Default::default()
        };
        assert_eq!(verify(&v.content, &options).unwrap().records[0].status.as_str(), expected, "{line}");
    }
}

#[test]
fn protocol_negative_cases() {
    let v = positive();
    let dns_txt = v.p["dns_txt"].as_str().unwrap().to_string();
    let status = |content: &[u8], sidecar: Option<&[u8]>, lookup: Option<Box<dyn Fn(&str) -> Result<Answer>>>, filename: Option<&str>, tsa: Option<TsaTrust>| {
        let options = VerifyOptions {
            sidecar: sidecar.map(<[u8]>::to_vec),
            filename: filename.map(str::to_string),
            lookup_txt: lookup,
            fetch_https_key: no_https(),
            tsa_roots: tsa,
            ..Default::default()
        };
        verify(content, &options).unwrap().records.remove(0)
    };
    let mut changed = v.content.clone();
    changed.push(b'x');
    assert_eq!(status(&changed, Some(&v.sidecar), no_network(), None, None).status, Status::Invalid);
    let text = String::from_utf8(v.sidecar.clone()).unwrap();
    let moved = text.replace("t=1795284000", "t=1795284001");
    assert_eq!(
        status(&v.content, Some(moved.as_bytes()), no_network(), None, None).reason,
        "Signature does not match the enclosed key"
    );
    let noncanonical = text.replace(
        "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
        "p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh=",
    );
    assert_eq!(status(&v.content, Some(noncanonical.as_bytes()), no_network(), None, None).status, Status::Invalid);
    let empty: Option<Box<dyn Fn(&str) -> Result<Answer>>> =
        Some(Box::new(|_| Ok(Answer { txt: vec![], state: DnsState::Secure })));
    assert_eq!(status(&v.content, Some(&v.sidecar), empty, None, None).status, Status::UnableToVerify);
    let revoked: Option<Box<dyn Fn(&str) -> Result<Answer>>> =
        Some(Box::new(|_| Ok(Answer { txt: vec![revocation_txt_record()], state: DnsState::Insecure })));
    assert_eq!(status(&v.content, Some(&v.sidecar), revoked, None, None).status, Status::Revoked);

    let stamp = fixture("sdpp-timestamp-example-00.json");
    let stamped = format!("{}; tst={}\n", v.p["record"].as_str().unwrap(), stamp["token_base64"].as_str().unwrap());
    let r = status(&v.content, Some(stamped.as_bytes()), secure_txt(&dns_txt), None, Some(TsaTrust::Public));
    assert_eq!((r.status, r.time_evidence.unwrap().status), (Status::VerifiedDnssec, TimeStatus::Untrusted));
    let unsigned = verify(&v.content, &VerifyOptions::default()).unwrap();
    assert_eq!(unsigned.records[0].status, Status::Unsigned);
    assert_eq!(unsigned.records[0].status.as_str(), UNSIGNED);
    assert!(!is_verified(&unsigned));

    // A detached record moved into a PDF block does not verify with the pdf binding.
    let cases = embedded_cases();
    let pdf = cases.iter().find(|c| c["binding"] == "pdf").unwrap();
    let (u, s) = (b64d(pdf["unsigned_base64"].as_str().unwrap()), b64d(pdf["signed_base64"].as_str().unwrap()));
    let detached = sign_detached(&u, "example.org", "key1", &v.key, &sign_opts(T, None)).unwrap();
    let rec = pdf["record"].as_str().unwrap().as_bytes();
    let at = s.windows(rec.len()).position(|w| w == rec).unwrap();
    let forged = [&s[..at], &detached[..detached.len() - 1], &s[at + rec.len()..]].concat();
    assert_ne!(forged, s);
    assert_eq!(status(&forged, None, no_network(), None, None).reason, "Signature does not match the enclosed key");
    // A misplaced block is Invalid, not Unsigned.
    let html = cases.iter().find(|c| c["binding"] == "html").unwrap();
    let mut broken = b64d(html["signed_base64"].as_str().unwrap());
    broken.extend_from_slice(b"<p>after</p>\n");
    assert_eq!(status(&broken, None, no_network(), Some("page.html"), None).status, Status::Invalid);
}

// --- Conformance 3: DNS assurance cases ------------------------------------------

#[test]
fn dns_assurance_cases() {
    let v = positive();
    let public = public_key(&v.key).to_vec();
    let other = public_key(&PrivateKey::from_seed(&[1u8; 32])).to_vec();
    let good_txt = v.p["dns_txt"].as_str().unwrap().to_string();
    for case in fixture("sdpp-dns-assurance-cases-00.json")["cases"].as_array().unwrap().clone() {
        let id = case["id"].as_str().unwrap().to_string();
        let (c1, c2) = (case.clone(), case.clone());
        let (other1, other2, good, public) = (other.clone(), other.clone(), good_txt.clone(), public.clone());
        let resolve = move |_: &str| -> Result<Answer> {
            let state = c1["dnssec_status"].as_str();
            if c1["resolver_trusted"] == json!(false)
                || c1["transport"] == "https-authentication-failed"
                || matches!(state, Some("bogus" | "resolver-error"))
            {
                return Err(Error::Discovery("Simulated discovery failure".into()));
            }
            let txt = match c1["key_record"].as_str() {
                Some("different") => vec![dns_txt_record(&other1).unwrap()],
                Some("p=") => vec![revocation_txt_record()],
                Some("invalid-base64") => vec!["v=SDPP1; k=ed25519; p=!".to_string()],
                Some("missing") => vec![],
                Some("two-sdpp-candidates") => vec![good.clone(), good.clone()],
                _ => vec![good.clone()],
            };
            let state = match state {
                Some("secure") => DnsState::Secure,
                Some("insecure") => DnsState::Insecure,
                _ => DnsState::Indeterminate,
            };
            Ok(Answer { txt, state })
        };
        let confirm = move |_: &str, _: &str| -> Result<Vec<u8>> {
            match c2["https_key"].as_str() {
                None => panic!("Unexpected publisher contact"),
                Some("unavailable") => Err(Error::Discovery("Simulated HTTPS failure".into())),
                Some("match") => Ok(public.clone()),
                Some(_) => Ok(other2.clone()),
            }
        };
        let mut content = v.content.clone();
        if case["digest"] == "mismatch" {
            content.push(b'!');
        }
        let options = VerifyOptions {
            sidecar: Some(v.sidecar.clone()),
            lookup_txt: Some(Box::new(resolve)),
            fetch_https_key: Some(Box::new(confirm)),
            ..Default::default()
        };
        let report = verify(&content, &options).unwrap();
        let expected = case["expect"].as_str().unwrap().split(';').next().unwrap();
        assert_eq!(report.records[0].status.as_str(), expected, "{id}");
        if case["digest"] == "mismatch" {
            assert_eq!(report.key_lookups, 0);
        }
    }
}

// --- Conformance 4: RFC 3161 example ---------------------------------------------

#[test]
fn published_timestamp_example() {
    let v = positive();
    let stamp = fixture("sdpp-timestamp-example-00.json");
    let token = b64d(stamp["token_base64"].as_str().unwrap());
    let signature = b64d(v.p["signature_base64"].as_str().unwrap());
    let root = TsaTrust::Pem(stamp["tsa_root_pem"].as_str().unwrap().as_bytes().to_vec());
    let proof = verify_timestamp(&token, &signature, &root).unwrap();
    assert_eq!(proof.time, stamp["trusted_time"].as_i64().unwrap());
    assert!(proof.authority.contains("SDPP TEST ONLY"), "{}", proof.authority);
    assert_eq!(proof.authority, "Common Name: SDPP TEST ONLY timestamp signer");
    assert!(matches!(verify_timestamp(&token, &signature, &TsaTrust::Public), Err(Error::Evidence(_))));
    let mut other_sig = signature.clone();
    other_sig[0] ^= 1;
    assert!(matches!(verify_timestamp(&token, &other_sig, &root), Err(Error::Evidence(_))));
    let mut bad_token = token.clone();
    let n = bad_token.len();
    bad_token[n - 10] ^= 1;
    assert!(matches!(verify_timestamp(&bad_token, &signature, &root), Err(Error::Evidence(_))));
    assert!(load_tsa_roots(b"").is_err());
    assert_eq!(load_tsa_roots(PUBLIC_TSA_ROOTS_PEM.as_bytes()).unwrap().certificates().len(), 16);

    let stamped = format!("{}; tst={}\n", v.p["record"].as_str().unwrap(), stamp["token_base64"].as_str().unwrap());
    let options = VerifyOptions {
        sidecar: Some(stamped.clone().into_bytes()),
        tsa_roots: Some(root),
        lookup_txt: secure_txt(v.p["dns_txt"].as_str().unwrap()),
        ..Default::default()
    };
    let evidence = verify(&v.content, &options).unwrap().records[0].time_evidence.clone().unwrap();
    assert_eq!((evidence.status, evidence.trusted_time), (TimeStatus::Trusted, stamp["trusted_time"].as_i64()));
    assert_eq!(evidence.status.as_str(), "trusted");
    let record = parse_record(stamped.trim_end()).unwrap();
    assert_eq!(record.timestamp_tokens, vec![stamp["token_base64"].as_str().unwrap().to_string()]);
    // Not checked without roots.
    let options = VerifyOptions { tsa_roots: None, sidecar: Some(stamped.into_bytes()), lookup_txt: secure_txt(v.p["dns_txt"].as_str().unwrap()), ..Default::default() };
    assert_eq!(verify(&v.content, &options).unwrap().records[0].time_evidence.as_ref().unwrap().status, TimeStatus::NotChecked);
}

#[test]
fn timestamp_request_shape() {
    let v = positive();
    let query = timestamp_request(&v.sidecar, &TimestampOptions::default()).unwrap();
    let signature = b64d(v.p["signature_base64"].as_str().unwrap());
    use sha2::Digest;
    let imprint = sha2::Sha256::digest(&signature);
    let prefix = [&[0x30u8][..], &[query[1]], &hex("0201013031300d060960864801650304020105000420"), &imprint[..]].concat();
    assert!(query.starts_with(&prefix));
    assert!(query.ends_with(&[0x01, 0x01, 0xff]));
    assert_ne!(query, timestamp_request(&v.sidecar, &TimestampOptions::default()).unwrap(), "random nonce");
    let bad = String::from_utf8(v.sidecar.clone()).unwrap().replace("t=1795284000", "t=1795284001");
    assert!(timestamp_request(bad.as_bytes(), &TimestampOptions::default()).is_err());
    let two = TimestampOptions { record: RecordSelector::Number(2), filename: None };
    assert!(timestamp_request(&v.sidecar, &two).is_err());
    assert!(fetch_timestamp("ftp://tsa.example", &query, None).is_err());
}

// --- Conformance 5: embedded vectors ----------------------------------------------

fn flip_offset(binding: &str, u: &[u8], s: &[u8]) -> usize {
    match binding {
        "png" => 40,
        "jpeg" => s.len() - 40,
        "webp" | "gif" => 24,
        "pdf" => 200,
        "mov" | "mp4" => u.len() - 40,
        "webm" => 80,
        "mp3" => 600,
        "docx" | "xlsx" | "pptx" => 100,
        "html" => 60,
        "js" => 20,
        "css" => 15,
        "json" => 12,
        _ => unreachable!(),
    }
}

#[test]
fn all_embedded_vectors() {
    let v = positive();
    let cases = embedded_cases();
    let bindings: Vec<&str> = cases.iter().map(|c| c["binding"].as_str().unwrap()).collect();
    assert_eq!(SUPPORTED_FORMATS.to_vec(), bindings);
    let dns_txt = v.p["dns_txt"].as_str().unwrap();
    for case in &cases {
        let binding = case["binding"].as_str().unwrap();
        let (unsigned, signed) = (b64d(case["unsigned_base64"].as_str().unwrap()), b64d(case["signed_base64"].as_str().unwrap()));
        let found = extract_embedded(&signed, None).unwrap().unwrap();
        assert_eq!(found.format, binding);
        assert!(found.content == unsigned, "{binding} content");
        assert_eq!(found.payload, Some(format!("{}\n", case["record"].as_str().unwrap()).into_bytes()), "{binding}");
        assert_eq!(detect_format(&signed, None).as_deref(), Some(binding));
        assert!(strip_embedded(&signed, None).unwrap() == unsigned, "{binding} strip");
        let options = VerifyOptions { lookup_txt: secure_txt(dns_txt), ..Default::default() };
        let report = verify(&signed, &options).unwrap();
        assert_eq!(report.binding, binding);
        assert_eq!(report.records[0].status, Status::VerifiedDnssec, "{binding}: {}", report.records[0].reason);
        assert!(verify_offline(&signed, None, None).unwrap()[0].valid, "{binding}");
        let opts = sign_opts(T, name_for(binding));
        assert!(sign_embedded(&unsigned, "example.org", "key1", &v.key, &opts).unwrap() == signed, "{binding} re-sign");
        let result = sign_file(&unsigned, "example.org", "key1", &v.key, &opts).unwrap();
        assert_eq!((result.mode, result.format.as_deref(), result.sidecar.is_none()), (SignMode::Embedded, Some(binding), true));
        assert!(result.file == signed);
        let mut flipped = signed.clone();
        flipped[flip_offset(binding, &unsigned, &signed)] ^= 1;
        let report = verify(&flipped, &VerifyOptions { lookup_txt: secure_txt(dns_txt), ..Default::default() }).unwrap();
        assert_eq!(report.records[0].status, Status::Invalid, "{binding} flipped: {}", report.records[0].reason);
    }
}

#[test]
fn sign_file_falls_back_and_other_files() {
    let v = positive();
    assert_eq!(extract_embedded(b"plain text", None).unwrap(), None);
    assert_eq!(detect_format(b"plain text", Some("notes.txt")), None);
    assert!(matches!(strip_embedded(b"plain text", None), Err(Error::Format(_))));
    let result = sign_file(b"plain text", "example.org", "key1", &v.key, &sign_opts(T, None)).unwrap();
    assert_eq!((result.mode.as_str(), result.format.clone(), result.file.as_slice()), ("detached", None, &b"plain text"[..]));
    assert!(verify_offline(&result.file, result.sidecar.as_deref(), None).unwrap()[0].valid);
    let options = SignOptions {
        existing_sidecar: result.sidecar.clone(),
        source: Some("https://example.com/notes.txt".into()),
        ..Default::default()
    };
    let cosigned = sign_detached(b"plain text", "example.com", "k2", &generate_key(), &options).unwrap();
    let lines = parse_sidecar(&cosigned).unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(parse_record(&lines[1]).unwrap().source.as_deref(), Some("https://example.com/notes.txt"));
    let png = b64d(embedded_cases()[0]["unsigned_base64"].as_str().unwrap());
    let opts = SignOptions { embed: false, time: Some(T), ..Default::default() };
    assert_eq!(sign_file(&png, "example.org", "key1", &v.key, &opts).unwrap().mode, SignMode::Detached);
}

#[test]
fn sign_folder_signs_once() {
    let v = positive();
    let dns_txt = v.p["dns_txt"].as_str().unwrap();
    let png = b64d(embedded_cases()[0]["unsigned_base64"].as_str().unwrap());
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sdpp-sign-folder");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub").join("image.png"), &png).unwrap();
    std::fs::write(root.join("notes.txt"), b"hello").unwrap();
    std::fs::write(root.join(".hidden"), b"skip").unwrap();
    let written = sign_folder(&root, "example.org", "key1", &v.key, true).unwrap();
    let mut names: Vec<String> = written.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["image.png", "notes.txt.sdpp"]);
    assert!(sign_folder(&root, "example.org", "key1", &v.key, true).unwrap().is_empty());
    let image = std::fs::read(root.join("sub").join("image.png")).unwrap();
    assert!(is_verified(&verify(&image, &VerifyOptions { lookup_txt: secure_txt(dns_txt), ..Default::default() }).unwrap()));
    let options = VerifyOptions {
        sidecar: Some(std::fs::read(root.join("notes.txt.sdpp")).unwrap()),
        lookup_txt: secure_txt(dns_txt),
        ..Default::default()
    };
    assert!(is_verified(&verify(b"hello", &options).unwrap()));
    // Changed content gets a fresh signature that replaces the stale one.
    std::fs::write(root.join("notes.txt"), b"hello again").unwrap();
    assert_eq!(sign_folder(&root, "example.org", "key1", &v.key, true).unwrap().len(), 1);
    assert_eq!(parse_sidecar(&std::fs::read(root.join("notes.txt.sdpp")).unwrap()).unwrap().len(), 1);
    assert!(sign_folder(root.join("notes.txt"), "example.org", "key1", &v.key, true).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn constants() {
    assert_eq!(VERSION, "0.1.0");
    assert_eq!(RESOLVERS[0], ("cloudflare", "https://cloudflare-dns.com/dns-query"));
    assert_eq!(
        STATUSES,
        ["Verified (DNSSEC)", "Verified (DNS + HTTPS)", "Invalid", "Revoked", "Unable to verify", "Unsigned"]
    );
    let bad = VerifyOptions { resolver: "nope".into(), ..Default::default() };
    assert!(matches!(verify(b"x", &bad), Err(Error::InvalidArgument(_))));
}

// --- Conformance 6: Python interoperability ---------------------------------------

/// Runs `script` with the reference package; `input` is passed as JSON on stdin and JSON is read from stdout.
fn python(script: &str, input: &Value) -> Option<Value> {
    let Some(exe) = std::env::var_os("SDPP_PYTHON") else {
        eprintln!("SDPP_PYTHON not set; skipping Python interoperability");
        return None;
    };
    let repo = repo();
    let path = std::env::join_paths([repo.join("python"), repo.join("python").join("tests")]).unwrap();
    let mut child = Command::new(exe)
        .arg("-c")
        .arg(script)
        .env("PYTHONPATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start Python");
    child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "Python failed");
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

const PY_SIGN: &str = r#"
import base64, json, sys, sdpp
req = json.load(sys.stdin)
key = sdpp.load_private_key(bytes.fromhex(req["seed"]))
out = []
for f in req["files"]:
    r = sdpp.sign_file(base64.b64decode(f["data"]), req["domain"], req["selector"], key, time=req["time"],
                       filename=f["name"], source=req.get("source"))
    out.append({"mode": r.mode, "format": r.format, "file": base64.b64encode(r.file).decode(),
                "sidecar": base64.b64encode(r.sidecar).decode() if r.sidecar else None})
print(json.dumps(out))
"#;

const PY_VERIFY: &str = r#"
import base64, json, sys, sdpp
req = json.load(sys.stdin)
answer = sdpp.Answer((req["txt"],), "secure")
out = []
for f in req["files"]:
    sidecar = base64.b64decode(f["sidecar"]) if f["sidecar"] else None
    data = base64.b64decode(f["data"])
    report = sdpp.verify(data, sidecar=sidecar, filename=f["name"], lookup_txt=lambda n: answer)
    offline = sdpp.verify_offline(data, sidecar=sidecar, filename=f["name"])
    out.append({"binding": report.binding, "statuses": [r.status for r in report.records],
                "offline": [r.valid for r in offline]})
print(json.dumps(out))
"#;

const PY_KEYS: &str = r#"
import json, sys, sdpp
req = json.load(sys.stdin)
plain = sdpp.load_private_key(req["plain"])
locked = sdpp.load_private_key(req["locked"], "correct horse")
mine = sdpp.generate_key()
print(json.dumps({"plain": sdpp.public_key(plain).hex(), "locked": sdpp.public_key(locked).hex(),
                  "export": sdpp.export_private_key(mine, "py pass"), "public": sdpp.public_key(mine).hex()}))
"#;

const PY_TSA: &str = r#"
import base64, json, sys
from timestamp_fixture import GEN_TIME, issue_chain
req = json.load(sys.stdin)
root, reply = issue_chain()
print(json.dumps({"root": root.decode(), "gen_time": GEN_TIME,
                  "replies": [base64.b64encode(reply(base64.b64decode(q))).decode() for q in req["queries"]]}))
"#;

fn sample_files() -> Vec<(Vec<u8>, Option<String>)> {
    let mut files: Vec<(Vec<u8>, Option<String>)> = embedded_cases()
        .iter()
        .map(|c| (b64d(c["unsigned_base64"].as_str().unwrap()), name_for(c["binding"].as_str().unwrap())))
        .collect();
    files.push((b"plain text for a sidecar\n".to_vec(), Some("notes.txt".into())));
    files.push((b"<!doctype html><html><body>sniffed</body></html>".to_vec(), None));
    files.push((vec![0u8, 1, 2, 3, 255], None));
    files
}

#[test]
fn python_signs_rust_verifies_identically() {
    let files = sample_files();
    let seed = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
    let request = json!({
        "seed": seed, "domain": "interop.example.com", "selector": "py1", "time": 1800000000u64,
        "source": "https://interop.example.com/x",
        "files": files.iter().map(|(d, n)| json!({"data": STANDARD.encode(d), "name": n})).collect::<Vec<_>>(),
    });
    let Some(out) = python(PY_SIGN, &request) else { return };
    let key = load_private_key(&hex(seed), None).unwrap();
    let txt = dns_txt_record(&public_key(&key)).unwrap();
    for ((data, name), py) in files.iter().zip(out.as_array().unwrap()) {
        let py_file = b64d(py["file"].as_str().unwrap());
        let py_sidecar = py["sidecar"].as_str().map(b64d);
        let options = SignOptions {
            time: Some(1800000000),
            filename: name.clone(),
            source: Some("https://interop.example.com/x".into()),
            ..Default::default()
        };
        let mine = sign_file(data, "interop.example.com", "py1", &key, &options).unwrap();
        assert_eq!(mine.mode.as_str(), py["mode"].as_str().unwrap(), "{name:?}");
        assert_eq!(mine.format.as_deref(), py["format"].as_str());
        assert!(mine.file == py_file, "{name:?}: file bytes differ");
        assert_eq!(mine.sidecar, py_sidecar, "{name:?}");
        let options = VerifyOptions {
            sidecar: py_sidecar,
            filename: name.clone(),
            lookup_txt: secure_txt(&txt),
            ..Default::default()
        };
        let report = verify(&py_file, &options).unwrap();
        assert!(is_verified(&report), "{name:?}: {:?}", report.records);
    }
}

#[test]
fn rust_signs_python_verifies() {
    let key = generate_key();
    let txt = dns_txt_record(&public_key(&key)).unwrap();
    let mut files = vec![];
    for (data, name) in sample_files() {
        let options = SignOptions { filename: name.clone(), ..Default::default() };
        let first = sign_file(&data, "rust.example.net", "r1", &key, &options).unwrap();
        // Co-sign embedded files to exercise multi-record payloads.
        let file = if first.mode == SignMode::Embedded {
            sign_embedded(&first.file, "rust.example.net", "r1", &key, &options).unwrap()
        } else {
            first.file.clone()
        };
        files.push(json!({"data": STANDARD.encode(&file), "name": name,
                          "sidecar": first.sidecar.as_ref().map(|s| STANDARD.encode(s)), "mode": first.mode.as_str()}));
    }
    let Some(out) = python(PY_VERIFY, &json!({"txt": txt, "files": files})) else { return };
    for (f, py) in files.iter().zip(out.as_array().unwrap()) {
        let statuses: Vec<&str> = py["statuses"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        let expected = if f["mode"] == "embedded" { 2 } else { 1 };
        assert_eq!(statuses, vec!["Verified (DNSSEC)"; expected], "{f:?}");
        assert!(py["offline"].as_array().unwrap().iter().all(|v| v == true));
    }
}

#[test]
fn private_keys_interoperate_with_python() {
    let key = generate_key();
    let request = json!({
        "plain": export_private_key(&key, None).unwrap(),
        "locked": export_private_key(&key, Some("correct horse")).unwrap(),
    });
    let Some(out) = python(PY_KEYS, &request) else { return };
    let public: String = public_key(&key).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(out["plain"], public.as_str());
    assert_eq!(out["locked"], public.as_str());
    let theirs = load_private_key(out["export"].as_str().unwrap().as_bytes(), Some("py pass")).unwrap();
    let theirs_hex: String = public_key(&theirs).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(out["public"], theirs_hex.as_str());
}

#[test]
fn timestamp_attach_with_python_tsa() {
    let v = positive();
    let dns_txt = v.p["dns_txt"].as_str().unwrap().to_string();
    let png = embedded_cases().into_iter().find(|c| c["binding"] == "png").unwrap();
    let signed_png = b64d(png["signed_base64"].as_str().unwrap());
    let cosigned = sign_embedded(&signed_png, "example.com", "k2", &generate_key(), &sign_opts(T, None)).unwrap();
    let last = TimestampOptions { record: RecordSelector::Last, filename: None };
    let targets = [v.sidecar.clone(), signed_png, cosigned];
    let queries: Vec<Vec<u8>> = targets.iter().map(|t| timestamp_request(t, &last).unwrap()).collect();
    let request = json!({"queries": queries.iter().map(|q| STANDARD.encode(q)).collect::<Vec<_>>()});
    let Some(out) = python(PY_TSA, &request) else { return };
    let root = TsaTrust::Pem(out["root"].as_str().unwrap().as_bytes().to_vec());
    let gen_time = out["gen_time"].as_i64().unwrap();
    for (i, target) in targets.iter().enumerate() {
        let reply = b64d(out["replies"][i].as_str().unwrap());
        // A response for another request is rejected.
        let other = &queries[(i + 1) % queries.len()];
        assert!(timestamp_attach(target, other, &reply, &root, &last).is_err());
        assert!(timestamp_attach(target, &queries[i], &reply, &TsaTrust::Public, &last).is_err());
        let stamped = timestamp_attach(target, &queries[i], &reply, &root, &last).unwrap();
        let is_sidecar = i == 0;
        let txt = dns_txt.clone();
        let options = VerifyOptions {
            sidecar: is_sidecar.then(|| stamped.clone()),
            tsa_roots: Some(root.clone()),
            lookup_txt: Some(Box::new(move |name| {
                Ok(Answer {
                    txt: if name.ends_with("example.org") { vec![txt.clone()] } else { vec![] },
                    state: DnsState::Secure,
                })
            })),
            ..Default::default()
        };
        let content = if is_sidecar { v.content.clone() } else { stamped.clone() };
        let report = verify(&content, &options).unwrap();
        let evidence = report.records.last().unwrap().time_evidence.clone().unwrap();
        assert_eq!((evidence.status, evidence.trusted_time), (TimeStatus::Trusted, Some(gen_time)), "target {i}");
        assert!(evidence.authority.unwrap().contains("SDPP TEST ONLY timestamp signer"));
        if !is_sidecar {
            assert!(strip_embedded(&stamped, None).unwrap() == b64d(png["unsigned_base64"].as_str().unwrap()));
        }
    }
}

// --- Conformance 7: live ----------------------------------------------------------

fn get(url: &str) -> Vec<u8> {
    let mut body = vec![];
    std::io::Read::read_to_end(&mut ureq::get(url).call().unwrap().into_reader(), &mut body).unwrap();
    body
}

#[test]
#[ignore = "network: run with `cargo test -- --ignored`"]
fn live_sdpp_net_dispatch() {
    let content = get("https://sdpp.net/examples/dispatch.txt");
    let sidecar = get("https://sdpp.net/examples/dispatch.txt.sdpp");
    let report = verify(&content, &VerifyOptions { sidecar: Some(sidecar), ..Default::default() }).unwrap();
    let got: Vec<(&str, Option<&str>, Option<&str>)> =
        report.records.iter().map(|r| (r.status.as_str(), r.domain.as_deref(), r.selector.as_deref())).collect();
    assert_eq!(got, vec![("Verified (DNS + HTTPS)", Some("sdpp.net"), Some("demo1"))], "{:?}", report.records);
    assert_eq!(lookup_key("sdpp.net", "demo1", "cloudflare").unwrap().state, DnsState::Insecure);
    assert_eq!(fetch_https_key("sdpp.net", "demo1").unwrap().len(), 32);
}
