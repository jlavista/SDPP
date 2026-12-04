//! Focused tests of the public API (libraries/API.md sections 1-5) that need neither the shared fixtures nor the
//! network: every DNS and publisher HTTPS answer comes from the `verify` hooks.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use sdpp::*;
use sha2::{Digest, Sha256, Sha512};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

const T: u64 = 1_767_225_600;
const CONTENT: &[u8] = b"Dispatch from example.org\n";

type Lookup = Option<Box<dyn Fn(&str) -> Result<Answer>>>;
type Fetch = Option<Box<dyn Fn(&str, &str) -> Result<Vec<u8>>>>;

fn key(algorithm: &str, fill: u8) -> PrivateKey {
    PrivateKey::from_seed(algorithm, &[fill; 32]).unwrap()
}

fn at(time: u64) -> SignOptions {
    SignOptions { time: Some(time), ..Default::default() }
}

fn dns(state: DnsState, txt: &[&str]) -> Lookup {
    let txt: Vec<String> = txt.iter().map(|s| s.to_string()).collect();
    Some(Box::new(move |_| Ok(Answer { txt: txt.clone(), state })))
}

fn no_dns() -> Lookup {
    Some(Box::new(|name| panic!("unexpected DNS lookup of {name}")))
}

/// A publisher HTTPS hook that returns `body`, or fails when it is `None`.
fn https(body: Option<Vec<u8>>) -> Fetch {
    Some(Box::new(move |_, _| body.clone().ok_or_else(|| Error::Network("HTTP 404".into()))))
}

fn no_https() -> Fetch {
    Some(Box::new(|domain, selector| panic!("unexpected publisher contact for {domain}/{selector}")))
}

fn verify_sidecar(content: &[u8], sidecar: &[u8], lookup_txt: Lookup, fetch_https_key: Fetch) -> Report {
    let options = VerifyOptions { sidecar: Some(sidecar.to_vec()), lookup_txt, fetch_https_key, ..Default::default() };
    verify(content, &options).unwrap()
}

fn statuses(report: &Report) -> Vec<Status> {
    report.records.iter().map(|r| r.status).collect()
}

fn first_line(sidecar: &[u8]) -> String {
    parse_sidecar(sidecar).unwrap().remove(0)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// SOI, APP0 (JFIF), DQT, SOS, scan data, EOI.
fn jpeg() -> Vec<u8> {
    let mut d = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
    d.extend_from_slice(b"\xff\xdb\x00\x43\x00");
    d.extend_from_slice(&[1u8; 64]);
    d.extend_from_slice(b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x12\x34\x56\xff\xd9");
    d
}

/// A 1x1 greyscale PNG: signature, IHDR, IDAT, IEND.
fn png() -> Vec<u8> {
    let chunk = |kind: &[u8], body: &[u8]| {
        let crc = crc32fast::hash(&[kind, body].concat());
        [&(body.len() as u32).to_be_bytes()[..], kind, body, &crc.to_be_bytes()].concat()
    };
    [
        &b"\x89PNG\r\n\x1a\n"[..],
        &chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]),
        &chunk(b"IDAT", &[0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]),
        &chunk(b"IEND", b""),
    ]
    .concat()
}

/// The number of SDPP APP15 segments before the first scan.
fn app15_segments(data: &[u8]) -> usize {
    let (mut pos, mut count) = (2, 0);
    while data[pos + 1] != 0xDA {
        if data[pos + 1] == 0xEF && data[pos + 4..].starts_with(b"SDPP\0") {
            count += 1;
        }
        pos += 2 + u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
    }
    count
}

#[test]
fn publishing_helpers_for_both_algorithms() {
    for (alg, public_len) in [("mldsa87", 2592), ("mldsa65", 1952)] {
        let k = key(alg, 7);
        let public = public_key(&k);
        assert_eq!(public.len(), public_len);
        assert_eq!((key_algorithm(&k).unwrap(), key_algorithm(&public).unwrap()), (alg, alg));
        let ph = STANDARD.encode(Sha512::digest(&public));
        assert_eq!((key_fingerprint(&public).unwrap(), ph.len()), (ph.clone(), 88));
        let txt = format!("v=SDPP1; a={alg}; ph={ph}");
        assert_eq!(dns_txt_record(&public).unwrap(), txt);
        assert_eq!(https_key_file(&public).unwrap(), format!("{txt}\n"));
        assert_eq!(public_key_file(&public).unwrap(), format!("{}\n", STANDARD.encode(&public)));
        assert_eq!(revocation_txt_record(Some(alg)).unwrap(), format!("v=SDPP1; a={alg}; ph="));
        let fresh = generate_key(Some(alg)).unwrap();
        assert_eq!(fresh.algorithm(), alg);
        assert_ne!(fresh.seed(), generate_key(Some(alg)).unwrap().seed());
        assert_eq!(public_key(&PrivateKey::from_seed(alg, &fresh.seed()).unwrap()), public_key(&fresh));
    }
    assert_eq!(generate_key(None).unwrap().algorithm(), "mldsa87");
    assert_eq!(revocation_txt_record(None).unwrap(), "v=SDPP1; a=mldsa87; ph=");
    assert_eq!(dns_name("example.org", "key1").unwrap(), "key1._sdpp.example.org");
    assert_eq!(https_key_url("example.org", "key1").unwrap(), "https://example.org/.well-known/sdpp/key1.txt");
    assert_eq!(public_key_url("example.org", "key1").unwrap(), "https://example.org/.well-known/sdpp/key1.pub");
    for bad in ["ed25519", "MLDSA87", "mldsa44", ""] {
        assert!(matches!(generate_key(Some(bad)), Err(Error::InvalidArgument(_))), "{bad}");
        assert!(revocation_txt_record(Some(bad)).is_err(), "{bad}");
        assert!(PrivateKey::from_seed(bad, &[0; 32]).is_err(), "{bad}");
    }
    for len in [0, 32, 1951, 1953, 2591, 2593] {
        let raw = vec![0u8; len];
        assert!(key_algorithm(&raw).is_err(), "{len}");
        assert!(key_fingerprint(&raw).is_err(), "{len}");
        assert!(dns_txt_record(&raw).is_err(), "{len}");
        assert!(https_key_file(&raw).is_err(), "{len}");
        assert!(public_key_file(&raw).is_err(), "{len}");
    }
    for (d, s) in [("example", "key1"), ("Example.org", "key1"), ("example.123", "k"), ("example.org", "_k"), ("example.org", "a.b")] {
        assert!(matches!(dns_name(d, s), Err(Error::Format(_))), "{d} {s}");
        assert!(https_key_url(d, s).is_err() && public_key_url(d, s).is_err(), "{d} {s}");
    }
}

#[test]
fn private_key_files() {
    let k = key("mldsa65", 9);
    let plain = export_private_key(&k, None).unwrap();
    assert!(plain.starts_with("-----BEGIN PRIVATE KEY-----\n") && plain.ends_with("-----END PRIVATE KEY-----\n"));
    assert_eq!(load_private_key(plain.as_bytes(), None).unwrap().seed(), k.seed());
    let encrypted = export_private_key(&k, Some("correct horse")).unwrap();
    let again = export_private_key(&k, Some("correct horse")).unwrap();
    assert_ne!(encrypted, again, "random salt and IV");
    let body: String = encrypted.lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(encrypted.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    let der = STANDARD.decode(body).unwrap();
    assert_eq!(PBKDF2_ITERATIONS, 600_000);
    assert!(contains(&der, b"\x02\x03\x09\x27\xc0"), "600,000 PBKDF2 iterations");
    assert!(contains(&der, b"\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09"), "hmacWithSHA256");
    assert!(contains(&der, b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a"), "aes256-CBC");
    assert!(contains(&der, b"\x04\x10"), "16-octet salt and IV");
    for pem in [&encrypted, &again] {
        assert_eq!(load_private_key(pem.as_bytes(), Some("correct horse")).unwrap().seed(), k.seed());
        assert!(matches!(load_private_key(pem.as_bytes(), Some("wrong")), Err(Error::Key(_))));
        assert!(matches!(load_private_key(pem.as_bytes(), None), Err(Error::Key(_))));
    }
    assert!(matches!(export_private_key(&k, Some("")), Err(Error::InvalidArgument(_))));
    for bad in [&b""[..], b"not a key", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"] {
        assert!(matches!(load_private_key(bad, None), Err(Error::Key(_))), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn hedged_and_deterministic_signatures() {
    for (alg, public_len, signature_len) in [("mldsa87", 2592, 4627), ("mldsa65", 1952, 3309)] {
        let k = key(alg, 1);
        let deterministic = SignOptions { deterministic: true, ..at(T) };
        let a = sign_detached(CONTENT, "example.org", "key1", &k, &deterministic).unwrap();
        assert_eq!(a, sign_detached(CONTENT, "example.org", "key1", &k, &deterministic).unwrap(), "{alg}");
        let h1 = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
        let h2 = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
        assert!(h1 != h2 && h1 != a, "{alg}: hedged signatures are randomized");
        let lines: Vec<String> = [&a, &h1, &h2].iter().map(|s| first_line(s)).collect();
        let unsigned = |line: &str| line[..line.find("; b=").unwrap() + 4].to_string();
        assert!(lines[0].starts_with(&format!("v=1; a={alg}; d=example.org; s=key1; p=")));
        for (line, sidecar) in lines.iter().zip([&a, &h1, &h2]) {
            assert_eq!(unsigned(line), unsigned(&lines[0]), "{alg}: identical up to b=");
            let r = parse_record(line).unwrap();
            assert_eq!((r.algorithm.as_str(), r.public_key.len(), r.signature.len()), (alg, public_len, signature_len));
            assert_eq!((r.domain.as_str(), r.selector.as_str(), r.time, r.source.as_deref()), ("example.org", "key1", T, None));
            assert_eq!((r.digest, r.unsigned), (Sha512::digest(CONTENT).to_vec(), unsigned(line)));
            let offline = verify_offline(CONTENT, Some(sidecar.as_slice()), None).unwrap();
            assert_eq!(offline.len(), 1);
            assert!(offline[0].valid, "{alg}: {}", offline[0].reason);
            assert_eq!((offline[0].algorithm.as_deref(), offline[0].time), (Some(alg), Some(T)));
            assert!(!verify_offline(b"other content", Some(sidecar.as_slice()), None).unwrap()[0].valid);
        }
    }
}

#[test]
fn source_uri_limits() {
    let k = key("mldsa65", 2);
    let base = "https://example.org/";
    let longest = format!("{base}{}", "a".repeat(MAX_SOURCE_URI - base.len()));
    let options = SignOptions { source: Some(longest.clone()), ..at(T) };
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &options).unwrap();
    let line = first_line(&sidecar);
    assert_eq!(parse_record(&line).unwrap().source.as_deref(), Some(longest.as_str()));
    assert!(verify_offline(CONTENT, Some(sidecar.as_slice()), None).unwrap()[0].valid);
    let too_long = format!("{longest}a");
    for bad in [too_long.as_str(), "ftp://example.org/x", "https://user@example.org/", "/relative", "https://exa mple.org/"] {
        let options = SignOptions { source: Some(bad.into()), ..at(T) };
        assert!(sign_detached(CONTENT, "example.org", "key1", &k, &options).is_err(), "{bad}");
    }
    let stretched = line.replace(
        &format!("; u={};", URL_SAFE_NO_PAD.encode(&longest)),
        &format!("; u={};", URL_SAFE_NO_PAD.encode(&too_long)),
    );
    assert_ne!(stretched, line);
    assert!(matches!(parse_record(&stretched), Err(Error::Format(_))));
}

#[test]
fn key_record_outcomes() {
    use DnsState::{Indeterminate, Insecure, Secure};
    use Status::{Invalid, Revoked, UnableToVerify, Unsigned, VerifiedDnsHttps, VerifiedDnssec};
    let k = key("mldsa87", 3);
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let (txt, other, revoked, revoked65) = (
        dns_txt_record(&public_key(&k)).unwrap(),
        dns_txt_record(&public_key(&key("mldsa87", 4))).unwrap(),
        revocation_txt_record(Some("mldsa87")).unwrap(),
        revocation_txt_record(Some("mldsa65")).unwrap(),
    );
    let (wrong_alg, squeezed) = (txt.replace("a=mldsa87", "a=mldsa65"), txt.replace("; ", ";"));
    let old = format!("v=SDPP1; k=ed25519; p={}", STANDARD.encode([9u8; 32]));
    let (txt, other, revoked, revoked65) = (txt.as_str(), other.as_str(), revoked.as_str(), revoked65.as_str());
    let body = |line: &str, eol: &str| Some(Some(format!("{line}{eol}").into_bytes()));
    // HTTPS: `None` = must not be contacted, `Some(None)` = fails, `Some(Some(body))`.
    type Case<'a> = (&'a str, DnsState, Vec<&'a str>, Option<Option<Vec<u8>>>, Status, &'a str);
    let cases: Vec<Case> = vec![
        ("dnssec", Secure, vec![txt], None, VerifiedDnssec, ""),
        ("dnssec beside other TXT", Secure, vec!["v=spf1 -all", txt, "v=SDPP1x"], None, VerifiedDnssec, ""),
        ("https LF", Insecure, vec![txt], body(txt, "\n"), VerifiedDnsHttps, ""),
        ("https CRLF", Insecure, vec![txt], body(txt, "\r\n"), VerifiedDnsHttps, ""),
        ("https without EOL", Insecure, vec![txt], body(txt, ""), VerifiedDnsHttps, ""),
        ("https two LF", Insecure, vec![txt], body(txt, "\n\n"), UnableToVerify, "HTTPS"),
        ("https CR", Insecure, vec![txt], body(txt, "\r"), UnableToVerify, "HTTPS"),
        ("https trailing space", Insecure, vec![txt], body(txt, " \n"), UnableToVerify, "HTTPS"),
        ("https other key", Insecure, vec![txt], body(other, "\n"), UnableToVerify, "HTTPS"),
        ("https missing", Insecure, vec![txt], Some(None), UnableToVerify, "HTTPS"),
        ("revoked dnssec", Secure, vec![revoked], None, Revoked, ""),
        ("revoked dnssec, a not compared", Secure, vec![revoked65], None, Revoked, ""),
        ("revoked confirmed", Insecure, vec![revoked], body(revoked, "\n"), Revoked, ""),
        ("revoked unconfirmed", Insecure, vec![revoked], Some(None), UnableToVerify, "revocation not confirmed"),
        ("revoked https differs", Insecure, vec![revoked], body(txt, "\n"), UnableToVerify, "revocation not confirmed"),
        ("a differs", Secure, vec![wrong_alg.as_str()], None, UnableToVerify, "algorithm"),
        ("a differs, insecure", Insecure, vec![wrong_alg.as_str()], None, UnableToVerify, "algorithm"),
        ("ph differs", Secure, vec![other], None, UnableToVerify, "ph"),
        ("ph differs, insecure", Insecure, vec![other], None, UnableToVerify, "ph"),
        ("no TXT", Secure, vec![], None, UnableToVerify, ""),
        ("no candidate", Secure, vec!["v=spf1 -all", "v=SDPP10; a=mldsa87; ph="], None, UnableToVerify, ""),
        ("two candidates", Secure, vec![txt, txt], None, UnableToVerify, ""),
        ("bare v=SDPP1 is a candidate", Secure, vec![txt, "v=SDPP1"], None, UnableToVerify, ""),
        ("malformed ph", Secure, vec!["v=SDPP1; a=mldsa87; ph=AAAA"], None, UnableToVerify, "Malformed"),
        ("malformed spacing", Secure, vec![squeezed.as_str()], None, UnableToVerify, "Malformed"),
        ("old Ed25519 key record", Secure, vec![old.as_str()], None, UnableToVerify, "Malformed"),
        ("indeterminate", Indeterminate, vec![txt], None, UnableToVerify, "indeterminate"),
    ];
    for (name, state, values, https_body, expected, reason) in cases {
        let contacted = https_body.is_some();
        let fetch = match https_body {
            None => no_https(),
            Some(b) => https(b),
        };
        let report = verify_sidecar(CONTENT, &sidecar, dns(state, &values), fetch);
        let r = &report.records[0];
        assert_eq!(r.status, expected, "{name}: {}", r.reason);
        assert!(r.reason.contains(reason), "{name}: {}", r.reason);
        assert_eq!((report.key_lookups, report.https_lookups), (1, contacted as u32), "{name}");
        assert_eq!(is_verified(&report), expected.is_verified(), "{name}");
        assert_eq!((r.domain.as_deref(), r.selector.as_deref(), r.algorithm.as_deref()), (Some("example.org"), Some("key1"), Some("mldsa87")));
    }
    let failing: Lookup = Some(Box::new(|_| Err(Error::Network("resolver unreachable".into()))));
    let report = verify_sidecar(CONTENT, &sidecar, failing, no_https());
    assert_eq!((statuses(&report), report.key_lookups), (vec![UnableToVerify], 1));

    // Digest and signature failures are Invalid before any lookup.
    let report = verify_sidecar(b"tampered", &sidecar, no_dns(), no_https());
    assert_eq!((statuses(&report), report.key_lookups), (vec![Invalid], 0));
    let record = parse_record(&first_line(&sidecar)).unwrap();
    let mut signature = record.signature.clone();
    signature[100] ^= 1;
    let forged = format!("{}{}\n", record.unsigned, STANDARD.encode(&signature));
    let report = verify_sidecar(CONTENT, forged.as_bytes(), no_dns(), no_https());
    assert_eq!((statuses(&report), report.key_lookups), (vec![Invalid], 0));
    let options = VerifyOptions { lookup_txt: no_dns(), fetch_https_key: no_https(), ..Default::default() };
    let report = verify(CONTENT, &options).unwrap();
    assert_eq!(statuses(&report), [Unsigned]);
    assert!(!is_verified(&report));
}

#[test]
fn unsigned_files_report_their_binding() {
    let check = |data: &[u8], filename: Option<&str>, binding: &str, reason: &str| {
        let options = VerifyOptions {
            filename: filename.map(String::from),
            lookup_txt: no_dns(),
            fetch_https_key: no_https(),
            ..Default::default()
        };
        let report = verify(data, &options).unwrap();
        assert_eq!(
            (report.binding.as_str(), statuses(&report), report.records[0].reason.as_str(), report.key_lookups),
            (binding, vec![Status::Unsigned], reason, 0),
            "{filename:?}"
        );
        assert!(verify_offline(data, None, filename).unwrap().is_empty(), "{filename:?}");
    };
    // A supported format without an SDPP block keeps its binding.
    check(&jpeg(), None, "jpeg", "No embedded signature found");
    check(b"{\"title\": \"Dispatch\"}\n", Some("dispatch.json"), "json", "No embedded signature found");
    // Any other file without a sidecar is detached.
    let bin = [0u8, 1, 2, 3, 0xfe, 0xff];
    check(&bin, Some("data.bin"), "detached", "No detached signature supplied");
    check(&bin, None, "detached", "No detached signature supplied");
    // A sidecar is always detached, also for a supported format.
    let k = key("mldsa65", 12);
    let sidecar = sign_detached(&jpeg(), "example.org", "key1", &k, &at(T)).unwrap();
    let txt = dns_txt_record(&public_key(&k)).unwrap();
    let report = verify_sidecar(&jpeg(), &sidecar, dns(DnsState::Secure, &[&txt]), no_https());
    assert_eq!((report.binding.as_str(), statuses(&report)), ("detached", vec![Status::VerifiedDnssec]));
}

#[test]
fn local_algorithm_policy() {
    let k = key("mldsa65", 5);
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let txt = dns_txt_record(&public_key(&k)).unwrap();
    let run = |algorithms: Option<Vec<&str>>, lookup_txt: Lookup| {
        let options = VerifyOptions {
            sidecar: Some(sidecar.clone()),
            algorithms: algorithms.map(|a| a.into_iter().map(String::from).collect()),
            lookup_txt,
            fetch_https_key: no_https(),
            ..Default::default()
        };
        verify(CONTENT, &options)
    };
    let refused = run(Some(vec!["mldsa87"]), no_dns()).unwrap();
    let r = &refused.records[0];
    assert_eq!((r.status, r.algorithm.as_deref(), refused.key_lookups), (Status::UnableToVerify, Some("mldsa65"), 0));
    assert!(r.reason.contains("policy"), "{}", r.reason);
    for accepted in [None, Some(vec![]), Some(vec!["mldsa65"]), Some(vec!["mldsa87", "mldsa65"])] {
        let report = run(accepted.clone(), dns(DnsState::Secure, &[&txt])).unwrap();
        assert_eq!(statuses(&report), [Status::VerifiedDnssec], "{accepted:?}");
    }
    for bad in ["ed25519", "MLDSA65", ""] {
        assert!(matches!(run(Some(vec![bad]), no_dns()), Err(Error::InvalidArgument(_))), "{bad}");
    }
}

#[test]
fn unknown_algorithms_versions_and_old_records() {
    let k = key("mldsa87", 6);
    let line = first_line(&sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap());
    let digest = STANDARD.encode(Sha512::digest(CONTENT));
    let (p32, b64) = (STANDARD.encode([1u8; 32]), STANDARD.encode([2u8; 64]));
    // Ed25519 is not an SDPP signature algorithm (it remains only for DNSSEC algorithm 15).
    let ed25519 = format!("v=1; a=ed25519; d=example.org; s=key1; p={p32}; t={T}; bh={digest}; b={b64}");
    for (future, alg) in [(line.replacen("; a=mldsa87;", "; a=future-sig-2;", 1), "future-sig-2"), (ed25519, "ed25519")] {
        assert!(matches!(parse_record(&future), Err(Error::Unsupported(_))), "{alg}");
        let sidecar = format!("{future}\n");
        let report = verify_sidecar(CONTENT, sidecar.as_bytes(), no_dns(), no_https());
        let r = &report.records[0];
        assert_eq!(
            (r.status, r.algorithm.as_deref(), r.domain.as_deref(), r.selector.as_deref(), r.time),
            (Status::UnableToVerify, Some(alg), Some("example.org"), Some("key1"), Some(T))
        );
        assert_eq!(report.key_lookups, 0, "{alg}");
        let offline = verify_offline(CONTENT, Some(sidecar.as_bytes()), None).unwrap();
        assert_eq!((offline[0].valid, offline[0].algorithm.as_deref()), (false, Some(alg)));
    }
    // An unknown algorithm keeps only the generic b64text rule for p and b.
    let short = format!("v=1; a=future-sig-2; d=example.org; s=key1; p=AAAA; t={T}; bh={digest}; b=AAAA");
    assert!(matches!(parse_record(&short), Err(Error::Unsupported(_))));
    assert!(matches!(parse_record("v=2; anything goes"), Err(Error::Unsupported(_))));
    let report = verify_sidecar(CONTENT, b"v=9999; x\n", no_dns(), no_https());
    assert_eq!((statuses(&report), report.records[0].algorithm.clone()), (vec![Status::UnableToVerify], None));

    let old_ed25519 =
        format!("v=1; d=example.org; s=key1; p={p32}; t={T}; bh={}; b={b64}", STANDARD.encode(Sha256::digest(CONTENT)));
    let malformed = [
        old_ed25519,
        line.replacen("; a=mldsa87; ", "; ", 1),
        line.replacen("; a=mldsa87;", "; a=ML-DSA-87;", 1),
        line.replacen("; a=mldsa87;", "; a=9sig;", 1),
        line.replacen("; a=mldsa87;", &format!("; a={};", "a".repeat(33)), 1),
        line.replacen("; a=mldsa87;", "; a=mldsa65;", 1),
        line.replacen("v=1;", "v=01;", 1),
        line.replacen(&format!("; bh={digest};"), &format!("; bh={};", STANDARD.encode(Sha256::digest(CONTENT))), 1),
        format!("{line}; tst=a;b"),
        format!("{line}{}", "; tst=AAAA".repeat(5)),
    ];
    for bad in malformed {
        assert!(matches!(parse_record(&bad), Err(Error::Format(_))), "{}", &bad[..30]);
        let report = verify_sidecar(CONTENT, format!("{bad}\n").as_bytes(), no_dns(), no_https());
        assert_eq!(statuses(&report), [Status::Invalid], "{}", &bad[..30]);
    }
}

#[test]
fn cosignatures_share_lookups_and_respect_limits() {
    let (k, other) = (key("mldsa65", 8), key("mldsa87", 9));
    let mut sidecar: Option<Vec<u8>> = None;
    for (signer, domain, selector) in [(&k, "example.org", "key1"), (&k, "example.org", "key1"), (&other, "example.net", "k2"), (&k, "example.org", "key1")] {
        let options = SignOptions { existing_sidecar: sidecar.take(), ..at(T) };
        sidecar = Some(sign_detached(CONTENT, domain, selector, signer, &options).unwrap());
    }
    let sidecar = sidecar.unwrap();
    assert_eq!(parse_sidecar(&sidecar).unwrap().len(), 4);
    let (txt_k, txt_other) = (dns_txt_record(&public_key(&k)).unwrap(), dns_txt_record(&public_key(&other)).unwrap());
    let seen = Rc::new(RefCell::new(vec![]));
    let (log, a, b) = (seen.clone(), txt_k.clone(), txt_other.clone());
    let lookup: Lookup = Some(Box::new(move |name: &str| {
        log.borrow_mut().push(name.to_string());
        let txt = if name == "key1._sdpp.example.org" { a.clone() } else { b.clone() };
        Ok(Answer { txt: vec![txt], state: DnsState::Insecure })
    }));
    let fetch: Fetch = Some(Box::new(move |domain, _| {
        Ok(format!("{}\n", if domain == "example.org" { &txt_k } else { &txt_other }).into_bytes())
    }));
    let report = verify_sidecar(CONTENT, &sidecar, lookup, fetch);
    assert_eq!(statuses(&report), [Status::VerifiedDnsHttps; 4]);
    assert_eq!((report.key_lookups, report.https_lookups), (2, 2));
    assert_eq!(*seen.borrow(), ["key1._sdpp.example.org", "k2._sdpp.example.net"]);

    let mut full = sidecar;
    while parse_sidecar(&full).unwrap().len() < MAX_RECORDS {
        full = sign_detached(CONTENT, "example.org", "key1", &k, &SignOptions { existing_sidecar: Some(full), ..at(T) }).unwrap();
    }
    let options = SignOptions { existing_sidecar: Some(full.clone()), ..at(T) };
    assert!(sign_detached(CONTENT, "example.org", "key1", &k, &options).is_err());
    let line = first_line(&full);
    let seventeen = format!("{full}{line}\n", full = String::from_utf8(full).unwrap());
    let report = verify_sidecar(CONTENT, seventeen.as_bytes(), no_dns(), no_https());
    assert_eq!(report.records.len(), 1, "one file-level result");
    let r = &report.records[0];
    assert_eq!((r.status, &r.domain, &r.algorithm, r.time, &r.time_evidence), (Status::Invalid, &None, &None, None, &None));
}

#[test]
fn timestamps_never_change_the_status() {
    let k = key("mldsa87", 15);
    let line = first_line(&sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap());
    let txt = dns_txt_record(&public_key(&k)).unwrap();
    for (sidecar, roots, status, tokens) in [
        (format!("{line}\n"), None, TimeStatus::Absent, 0),
        (format!("{line}\n"), Some(TsaTrust::Public), TimeStatus::Absent, 0),
        (format!("{line}; tst=AAAA\n"), None, TimeStatus::NotChecked, 1),
        (format!("{line}; tst=AAAA; tst=not-base64!\n"), Some(TsaTrust::Public), TimeStatus::Untrusted, 2),
    ] {
        let options = VerifyOptions {
            sidecar: Some(sidecar.into_bytes()),
            tsa_roots: roots,
            lookup_txt: dns(DnsState::Secure, &[&txt]),
            ..Default::default()
        };
        let report = verify(CONTENT, &options).unwrap();
        let r = &report.records[0];
        assert_eq!(r.status, Status::VerifiedDnssec, "{}", r.reason);
        let e = r.time_evidence.as_ref().unwrap();
        assert_eq!((e.status, e.tokens, e.trusted_time, e.renewed_time, e.renew_before), (status, tokens, None, None, None));
    }
}

#[test]
fn timestamp_requests() {
    let k = key("mldsa87", 12);
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let line = first_line(&sidecar);
    let record = parse_record(&line).unwrap();
    let sha512 = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    let request = timestamp_request(&sidecar, &TimestampOptions::default()).unwrap();
    assert!(request.starts_with(&[0x30]) && contains(&request, &sha512));
    assert!(contains(&request, &Sha512::digest(&record.signature)));
    assert_ne!(request, timestamp_request(&sidecar, &TimestampOptions::default()).unwrap(), "random nonce");
    let renew = TimestampOptions { renew: true, record: RecordSelector::Last, ..Default::default() };
    let stamped = format!("{line}; tst=AAAA; tst=AQID\n");
    assert!(contains(&timestamp_request(stamped.as_bytes(), &renew).unwrap(), &Sha512::digest([1u8, 2, 3])));
    let image = sign_embedded(&jpeg(), "example.org", "key1", &k, &at(T)).unwrap();
    let embedded = parse_record(&first_line(&extract_embedded(&image, None).unwrap().unwrap().payload.unwrap())).unwrap();
    let request = timestamp_request(&image, &TimestampOptions::default()).unwrap();
    assert!(contains(&request, &Sha512::digest(&embedded.signature)));

    let mut signature = record.signature.clone();
    signature[0] ^= 1;
    let forged = format!("{}{}\n", record.unsigned, STANDARD.encode(&signature));
    let four = format!("{line}{}\n", "; tst=AAAA".repeat(4));
    let unsigned_image = jpeg();
    let number = |n| TimestampOptions { record: RecordSelector::Number(n), ..Default::default() };
    let cases: [(&[u8], TimestampOptions); 6] = [
        (&sidecar, renew.clone()),
        (four.as_bytes(), TimestampOptions::default()),
        (&sidecar, number(2)),
        (&sidecar, number(0)),
        (forged.as_bytes(), TimestampOptions::default()),
        (&unsigned_image, TimestampOptions::default()),
    ];
    for (i, (target, options)) in cases.iter().enumerate() {
        assert!(timestamp_request(target, options).is_err(), "case {i}");
    }
    let garbage = timestamp_attach(&sidecar, &request, b"\x30\x03\x02\x01\x02", &TsaTrust::Public, &TimestampOptions::default());
    assert!(garbage.is_err());
}

#[test]
fn jpeg_cosignatures_span_app15_segments() {
    let k = key("mldsa87", 10);
    let txt = dns_txt_record(&public_key(&k)).unwrap();
    let original = jpeg();
    let mut file = original.clone();
    let mut segments = vec![];
    for i in 0..7 {
        file = sign_embedded(&file, "example.org", "key1", &k, &at(T + i)).unwrap();
        segments.push(app15_segments(&file));
    }
    assert_eq!(segments, [1, 1, 1, 1, 1, 1, 2]);
    let found = extract_embedded(&file, None).unwrap().unwrap();
    assert_eq!((found.format.as_str(), found.content == original), ("jpeg", true));
    assert_eq!(parse_sidecar(found.payload.as_ref().unwrap()).unwrap().len(), 7);
    assert!(strip_embedded(&file, None).unwrap() == original);
    let options = VerifyOptions { lookup_txt: dns(DnsState::Secure, &[&txt]), fetch_https_key: no_https(), ..Default::default() };
    let report = verify(&file, &options).unwrap();
    assert_eq!((report.binding.as_str(), statuses(&report), report.key_lookups), ("jpeg", vec![Status::VerifiedDnssec; 7], 1));
    assert!(verify_offline(&file, None, None).unwrap().iter().all(|r| r.valid));
    // The binding is signed: the same records do not verify as a detached sidecar over C.
    let detached = verify_offline(&found.content, found.payload.as_deref(), None).unwrap();
    assert!(detached.iter().all(|r| !r.valid && r.reason.contains("Signature")));
    let mut flipped = file.clone();
    let n = flipped.len();
    flipped[n - 4] ^= 1;
    let options = VerifyOptions { lookup_txt: no_dns(), ..Default::default() };
    assert_eq!(statuses(&verify(&flipped, &options).unwrap()), [Status::Invalid; 7]);
}

#[test]
fn sign_file_modes() {
    let k = key("mldsa65", 11);
    let plain = sign_file(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    assert_eq!((plain.mode, plain.format.as_deref(), plain.file.as_slice()), (SignMode::Detached, None, CONTENT));
    assert!(verify_offline(CONTENT, plain.sidecar.as_deref(), None).unwrap()[0].valid);
    let image = sign_file(&jpeg(), "example.org", "key1", &k, &at(T)).unwrap();
    assert_eq!((image.mode, image.format.as_deref(), image.sidecar.is_none()), (SignMode::Embedded, Some("jpeg"), true));
    assert!(verify_offline(&image.file, None, None).unwrap()[0].valid);
    let off = SignOptions { embed: false, ..at(T) };
    assert_eq!(sign_file(&jpeg(), "example.org", "key1", &k, &off).unwrap().mode, SignMode::Detached);
    let truncated = &jpeg()[..30];
    assert!(matches!(sign_embedded(truncated, "example.org", "key1", &k, &at(T)), Err(Error::UnsupportedContainer(_))));
    assert_eq!(sign_file(truncated, "example.org", "key1", &k, &at(T)).unwrap().mode, SignMode::Detached);
    assert!(matches!(sign_embedded(CONTENT, "example.org", "key1", &k, &at(T)), Err(Error::UnsupportedContainer(_))));
    assert!(matches!(sign_file(CONTENT, "Example.org", "key1", &k, &at(T)), Err(Error::Format(_))));
    assert!(sign_file(CONTENT, "example.org", "key1", &k, &at(253_402_300_800)).is_err());
}

#[test]
fn sign_folder_signs_each_file_once() {
    let (k, other) = (key("mldsa65", 13), key("mldsa87", 14));
    let txt = dns_txt_record(&public_key(&k)).unwrap();
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sdpp-api-sign-folder");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join("sub").join("photo.jpg"), jpeg()).unwrap();
    std::fs::write(root.join("notes.txt"), CONTENT).unwrap();
    std::fs::write(root.join(".hidden"), b"skip").unwrap();
    std::fs::write(root.join(".git").join("config"), b"skip").unwrap();
    let names = |written: Vec<PathBuf>| {
        let mut n: Vec<String> = written.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        n.sort();
        n
    };
    assert_eq!(names(sign_folder(&root, "example.org", "key1", &k, &at(T)).unwrap()), ["notes.txt.sdpp", "photo.jpg"]);
    assert!(sign_folder(&root, "example.org", "key1", &k, &at(T)).unwrap().is_empty());
    assert!(!root.join(".hidden.sdpp").exists() && !root.join(".git").join("config.sdpp").exists());
    let photo = std::fs::read(root.join("sub").join("photo.jpg")).unwrap();
    let options = VerifyOptions { lookup_txt: dns(DnsState::Secure, &[&txt]), ..Default::default() };
    assert!(is_verified(&verify(&photo, &options).unwrap()));
    assert_eq!(sign_folder(&root, "example.net", "k2", &other, &at(T)).unwrap().len(), 2);
    assert_eq!(parse_sidecar(&std::fs::read(root.join("notes.txt.sdpp")).unwrap()).unwrap().len(), 2);
    let photo = std::fs::read(root.join("sub").join("photo.jpg")).unwrap();
    assert_eq!(verify_offline(&photo, None, None).unwrap().len(), 2);
    std::fs::write(root.join("notes.txt"), b"changed").unwrap();
    assert_eq!(names(sign_folder(&root, "example.org", "key1", &k, &at(T)).unwrap()), ["notes.txt.sdpp"]);
    let sidecar = std::fs::read(root.join("notes.txt.sdpp")).unwrap();
    assert_eq!(parse_sidecar(&sidecar).unwrap().len(), 1, "stale records are dropped");
    assert!(verify_offline(b"changed", Some(sidecar.as_slice()), None).unwrap()[0].valid);
    let detached = SignOptions { embed: false, ..at(T) };
    std::fs::write(root.join("sub").join("second.jpg"), jpeg()).unwrap();
    // Without embedding, a file whose embedded signature holds this signer is skipped; the others get a sidecar.
    assert_eq!(names(sign_folder(&root, "example.org", "key1", &k, &detached).unwrap()), ["second.jpg.sdpp"]);
    assert!(std::fs::read(root.join("sub").join("second.jpg")).unwrap() == jpeg());
    assert!(sign_folder(root.join("notes.txt"), "example.org", "key1", &k, &at(T)).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

/// The key of the `mldsa87-detached` reference vector.
fn vector_key() -> PrivateKey {
    PrivateKey::from_seed("mldsa87", &std::array::from_fn(|i| i as u8)).unwrap()
}

/// An empty folder below the integration-test scratch directory.
fn scratch(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// `sign_folder` at time `T`, returning the written paths and the warnings.
fn sign_folder_warnings(root: &Path, domain: &str, selector: &str, embed: bool) -> (Vec<PathBuf>, Vec<String>) {
    let warnings = Arc::new(Mutex::new(vec![]));
    let sink = Arc::clone(&warnings);
    let warn = move |message: &str| sink.lock().unwrap().push(message.to_string());
    let options = SignOptions { embed, warn: Some(Arc::new(warn)), ..at(T) };
    let written = sign_folder(root, domain, selector, &vector_key(), &options).unwrap();
    let warnings = warnings.lock().unwrap().clone();
    (written, warnings)
}

#[test]
fn sign_folder_cosigns_in_another_signers_sidecar() {
    let root = scratch("sdpp-api-folder-cosigner");
    let (image, sidecar) = (root.join("a.png"), root.join("a.png.sdpp"));
    std::fs::write(&image, png()).unwrap();
    let other = sign_detached(&png(), "other.example", "k", &vector_key(), &at(T)).unwrap();
    std::fs::write(&sidecar, &other).unwrap();
    // Embedding would change the file and invalidate other.example's record: the new record joins the sidecar.
    let (written, warnings) = sign_folder_warnings(&root, "example.org", "key1", true);
    assert_eq!(written, std::slice::from_ref(&sidecar));
    assert!(std::fs::read(&image).unwrap() == png(), "the PNG is unchanged");
    let lines = std::fs::read(&sidecar).unwrap();
    let records = parse_sidecar(&lines).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0], first_line(&other));
    assert!(records[1].contains("; d=example.org; s=key1; "), "{}", records[1]);
    assert!(verify_offline(&png(), Some(&lines), None).unwrap().iter().all(|r| r.valid));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("a.png.sdpp") && warnings[0].contains("other signers"), "{warnings:?}");
    // A second run writes nothing and says nothing.
    assert_eq!(sign_folder_warnings(&root, "example.org", "key1", true), (vec![], vec![]));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sign_folder_without_embedding_skips_an_embedded_signer() {
    let root = scratch("sdpp-api-folder-detached-skip");
    let signed = sign_embedded(&png(), "example.org", "key1", &vector_key(), &at(T)).unwrap();
    std::fs::write(root.join("b.png"), &signed).unwrap();
    assert_eq!(sign_folder_warnings(&root, "example.org", "key1", false), (vec![], vec![]));
    assert!(!root.join("b.png.sdpp").exists());
    assert!(std::fs::read(root.join("b.png")).unwrap() == signed);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sign_folder_moves_its_own_sidecar_record_into_the_file() {
    let root = scratch("sdpp-api-folder-move");
    let (image, sidecar) = (root.join("c.png"), root.join("c.png.sdpp"));
    std::fs::write(&image, png()).unwrap();
    std::fs::write(&sidecar, sign_detached(&png(), "example.org", "key1", &vector_key(), &at(T)).unwrap()).unwrap();
    assert_eq!(sign_folder_warnings(&root, "example.org", "key1", true), (vec![image.clone()], vec![]));
    assert!(!sidecar.exists());
    let offline = verify_offline(&std::fs::read(&image).unwrap(), None, None).unwrap();
    assert!(offline.len() == 1 && offline[0].valid && offline[0].domain.as_deref() == Some("example.org"), "{offline:?}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn invalid_options_are_errors() {
    let bad = VerifyOptions { resolver: "nope".into(), ..Default::default() };
    assert!(matches!(verify(CONTENT, &bad), Err(Error::InvalidArgument(_))));
    let bad = VerifyOptions { tsa_roots: Some(TsaTrust::Pem(b"not a PEM bundle".to_vec())), ..Default::default() };
    assert!(verify(CONTENT, &bad).is_err());
    assert!(load_tsa_roots(b"").is_err());
    let roots = load_tsa_roots(PUBLIC_TSA_ROOTS_PEM.as_bytes()).unwrap();
    for name in [&b"DigiCert Trusted Root G4"[..], b"USERTrust RSA Certification Authority"] {
        assert!(roots.certificates().iter().any(|c| contains(c, name)), "{}", String::from_utf8_lossy(name));
    }
    assert!(fetch_timestamp("ftp://timestamp.example", b"", None).is_err());
}
