//! Focused tests of the public API (libraries/API.md sections 1-5) that need neither the shared fixtures nor the
//! network: every DNS and publisher HTTPS answer comes from the `verify` hooks.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use sdpp::*;
use sha2::{Digest, Sha256, Sha512};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const T: u64 = 1_767_225_600;
const CONTENT: &[u8] = b"Dispatch from example.org\n";

type Lookup = Option<Box<dyn Fn(&str) -> Result<Answer>>>;
type Fetch = Option<Box<dyn Fn(&str, &str, &str) -> Result<Vec<u8>>>>;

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
    Some(Box::new(move |_, _, _| body.clone().ok_or_else(|| Error::Network("HTTP 404".into()))))
}

fn no_https() -> Fetch {
    Some(Box::new(|domain, selector, _| panic!("unexpected publisher contact for {domain}/{selector}")))
}

fn verify_sidecar(content: &[u8], sidecar: &[u8], lookup_txt: Lookup, fetch_https_key: Fetch) -> Report {
    let options = VerifyOptions { sidecar: Some(sidecar.to_vec()), lookup_txt, fetch_https_key, ..Default::default() };
    verify(content, &options).unwrap()
}

fn verify_answers(sidecar: &[u8], state: DnsState, values: &[&str], fetch_https_key: Fetch) -> Report {
    let txt: Vec<String> = values.iter().map(|s| s.to_string()).collect();
    let options = VerifyOptions {
        sidecar: Some(sidecar.to_vec()),
        lookup_provider: Some(Box::new(move |_, _| Ok(Answer { txt: txt.clone(), state }))),
        witness: WitnessPolicy { ids: vec![], ..Default::default() },
        fetch_https_key,
        ..Default::default()
    };
    verify(CONTENT, &options).unwrap()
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
        assert_eq!(dns_txt_record(&public, None).unwrap(), txt);
        let p = STANDARD.encode(&public);
        let json = format!(r#"{{"v":"SDPP1","d":"example.org","s":"key1","a":"{alg}","p":"{p}","ph":"{ph}"}}"#) + "\n";
        assert_eq!(https_key_file(&public, "example.org", "key1", None).unwrap(), json);
        let raw = public_key_file(&public, "example.org", "key1").unwrap();
        assert_eq!(raw, json);
        assert_eq!(inspect_key_file(raw.as_bytes()).unwrap().public_key.as_deref(), Some(public.as_slice()));
        assert_eq!(revocation_txt_record(Some(alg)).unwrap(), format!("v=SDPP1; a={alg}; ph="));
        let fresh = generate_key(Some(alg)).unwrap();
        assert_eq!(fresh.algorithm(), alg);
        assert_ne!(fresh.seed(), generate_key(Some(alg)).unwrap().seed());
        assert_eq!(public_key(&PrivateKey::from_seed(alg, &fresh.seed()).unwrap()), public_key(&fresh));
    }
    assert_eq!(generate_key(None).unwrap().algorithm(), "mldsa87");
    assert_eq!(revocation_txt_record(None).unwrap(), "v=SDPP1; a=mldsa87; ph=");
    assert_eq!(dns_name("example.org", "key1").unwrap(), "key1._sdpp.example.org");
    let ph = key_fingerprint(vector_key().public_key()).unwrap();
    assert_eq!(https_key_url("example.org", "key1", &ph).unwrap(), "https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.json");
    assert_eq!(public_key_url("example.org", "key1", &ph), https_key_url("example.org", "key1", &ph));
    for bad in ["ed25519", "MLDSA87", "mldsa44", ""] {
        assert!(matches!(generate_key(Some(bad)), Err(Error::InvalidArgument(_))), "{bad}");
        assert!(revocation_txt_record(Some(bad)).is_err(), "{bad}");
        assert!(PrivateKey::from_seed(bad, &[0; 32]).is_err(), "{bad}");
    }
    for len in [0, 32, 1951, 1953, 2591, 2593] {
        let raw = vec![0u8; len];
        assert!(key_algorithm(&raw).is_err(), "{len}");
        assert!(key_fingerprint(&raw).is_err(), "{len}");
        assert!(dns_txt_record(&raw, None).is_err(), "{len}");
        assert!(https_key_file(&raw, "example.org", "key1", None).is_err(), "{len}");
        assert!(public_key_file(&raw, "example.org", "key1").is_err(), "{len}");
    }
    for (d, s) in [("example", "key1"), ("Example.org", "key1"), ("example.123", "k"), ("example.org", "_k"), ("example.org", "a.b")] {
        assert!(matches!(dns_name(d, s), Err(Error::Format(_))), "{d} {s}");
        assert!(https_key_url(d, s, &ph).is_err() && public_key_url(d, s, &ph).is_err(), "{d} {s}");
        assert!(https_key_file(vector_key().public_key(), d, s, None).is_err());
        assert!(public_key_file(vector_key().public_key(), d, s).is_err());
    }
}

#[test]
fn private_key_files() {
    let k = key("mldsa65", 9);
    let label = "SDPP-Domain: example.org\nSDPP-Selector: key1\n\n";
    let plain = export_private_key(&k, "example.org", "key1", None).unwrap();
    assert!(plain.starts_with(&format!("{label}-----BEGIN PRIVATE KEY-----\n")) && plain.ends_with("-----END PRIVATE KEY-----\n"));
    assert_eq!(load_key_file(plain.as_bytes(), None).unwrap().key.seed(), k.seed());
    let encrypted = export_private_key(&k, "example.org", "key1", Some("correct horse")).unwrap();
    let again = export_private_key(&k, "example.org", "key1", Some("correct horse")).unwrap();
    assert_ne!(encrypted, again, "random salt and IV");
    let body: String = encrypted[label.len()..].lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(encrypted.starts_with(&format!("{label}-----BEGIN ENCRYPTED PRIVATE KEY-----\n")));
    let der = STANDARD.decode(body).unwrap();
    assert_eq!(PBKDF2_ITERATIONS, 600_000);
    assert!(contains(&der, b"\x02\x03\x09\x27\xc0"), "600,000 PBKDF2 iterations");
    assert!(contains(&der, b"\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09"), "hmacWithSHA256");
    assert!(contains(&der, b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a"), "aes256-CBC");
    assert!(contains(&der, b"\x04\x10"), "16-octet salt and IV");
    for file in [&encrypted, &again] {
        let loaded = load_key_file(file.as_bytes(), Some("correct horse")).unwrap();
        assert_eq!((loaded.domain.as_str(), loaded.selector.as_str(), loaded.key.seed()), ("example.org", "key1", k.seed()));
        assert!(key_file_label(file.as_bytes()).unwrap().encrypted);
        assert!(matches!(load_key_file(file.as_bytes(), Some("wrong")), Err(Error::Key(_))));
        assert!(matches!(load_key_file(file.as_bytes(), None), Err(Error::Key(_))));
    }
    assert!(matches!(export_private_key(&k, "example.org", "key1", Some("")), Err(Error::InvalidArgument(_))));
    for (domain, selector) in [("", "key1"), ("example.org", ""), ("Example.org", "key1"), ("example.org\nX", "key1")] {
        assert!(matches!(export_private_key(&k, domain, selector, None), Err(Error::Format(_))), "{domain} {selector}");
    }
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
fn renamed_public_files_recover_identity_but_not_authorization() {
    let k = vector_key();
    let (d, s) = ("example.org", "key1");
    let ph = "Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==";
    let json = https_key_file(k.public_key(), d, s, None).unwrap();
    let root = scratch("sdpp-renamed-public-records");
    let download = root.join("download");
    for body in [&json, &https_key_file(k.public_key(), d, s, Some(0)).unwrap()] {
        let filename = "gh7q-lenc-mzts-7hep-z4d3.json";
        let original = root.join(filename);
        std::fs::write(&original, body.as_bytes()).unwrap();
        std::fs::rename(&original, &download).unwrap();
        let bytes = std::fs::read(&download).unwrap();
        std::fs::remove_file(&download).unwrap();
        let info = inspect_key_file(&bytes).unwrap();
        let line = body.strip_suffix('\n').unwrap();
        for ending in ["", "\r", "\r\n", "\n\n", "\n\r\n"] {
            let bad = format!("{line}{ending}");
            assert!(inspect_key_file(bad.as_bytes()).is_err());
            assert!(validate_key_file(bad.as_bytes(), d, s, k.algorithm(), ph, filename).is_err());
        }
        assert_eq!(info.filename, filename);
        assert_eq!(info.url, format!("https://example.org/.well-known/sdpp/{filename}"));
        assert_eq!((info.domain.as_str(), info.selector.as_str(), info.ph.as_str()), (d, s, ph));
        assert_eq!(info, validate_key_file(&bytes, d, s, k.algorithm(), ph, filename).unwrap());
        assert!(!is_verified(&verify_sidecar(CONTENT, &bytes, no_dns(), no_https())));
        assert_eq!(validate_key_file(&bytes, d, s, k.algorithm(), ph, "download"), Err(Error::KeyFilenameMismatch));
        for tag in [r#""d":"example.org","#, r#""s":"key1","#, r#""a":"mldsa87","#, r#""v":"SDPP1","#] {
            assert_eq!(bytes.windows(tag.len()).filter(|w| *w == tag.as_bytes()).count(), 1);
            for replacement in ["".into(), tag.repeat(2), format!("{}:\"\",", tag.split_once(':').unwrap().0)] {
                let bad = body.replace(tag, &replacement);
                assert!(validate_key_file(bad.as_bytes(), d, s, k.algorithm(), ph, filename).is_err(), "{tag}");
            }
        }
        for domain in ["", "org", "Example.org", "example.org.", "*.example.org", "https://example.org",
            "example.org:443", "example.org/path", "a..org", "xn--.org"] {
            assert!(inspect_key_file(body.replace(d, domain).as_bytes()).is_err(), "{domain}");
        }
        for selector in ["", "-key1", "_k", "k.1", "Key1", "a/"] {
            assert!(inspect_key_file(body.replace("key1", selector).as_bytes()).is_err());
        }
    }
    std::fs::remove_dir_all(root).unwrap();
    let p = STANDARD.encode(k.public_key());
    for bad in [p.clone(), json.replace(&p, ""), json.replace("mldsa87", "mldsa65"), json.replace(&p, &format!("{p}=")),
        json.replace('}', &format!(",\"ph\":\"{ph}\"}}")), json.replace('}', ",\"na\":\"1\"}"),
        json.replace('}', ",\"na\":01}"), json.replace('}', ",\"na\":253402300800}"),
        json.replace('}', ",\"na\":1,\"na\":1}")] {
        assert!(inspect_key_file(bad.as_bytes()).is_err());
    }
}

#[test]
fn filename_boundary_and_publication_conflicts() {
    let k = vector_key();
    let ph = key_fingerprint(k.public_key()).unwrap();
    let mut digest = STANDARD.decode(&ph).unwrap();
    let stem = key_file_stem(&ph).unwrap();
    let filename = format!("{stem}.json");
    let site = "sub.example.org";
    let txt = https_key_file(k.public_key(), site, "key1", None).unwrap();
    let pubkey = public_key_file(k.public_key(), site, "key1").unwrap();
    let alias = https_key_file(k.public_key(), site, "key2", None).unwrap();
    let parent = https_key_file(k.public_key(), "example.org", "key1", None).unwrap();
    let check = |body: &str| validate_key_file(body.as_bytes(), site, "key1", "mldsa87", &ph, &filename);
    assert_eq!(check(&parent), Err(Error::DomainMismatch));
    assert_eq!(check(&alias), Err(Error::SelectorMismatch));
    assert_eq!(check(&https_key_file(&[1; 1952], site, "key1", None).unwrap()), Err(Error::KeyAlgorithmMismatch));
    assert!(check(&txt.replace("mldsa87", "unregistered")).unwrap_err().is_format());
    check_key_publications([txt.as_bytes(), parent.as_bytes(), pubkey.as_bytes()]).unwrap();
    assert!(check_key_publications([txt.as_bytes(), alias.as_bytes()]).is_err());
    let retired = https_key_file(k.public_key(), site, "key1", Some(T)).unwrap();
    assert!(check_key_publications([txt.as_bytes(), retired.as_bytes()]).is_err());

    digest[12] ^= 0x08; // Bit 101 is not in the lookup name.
    let collision = STANDARD.encode(&digest);
    let altered = txt.replace(&ph, &collision);
    assert_eq!(key_file_stem(&collision).unwrap(), stem);
    assert!(check(&altered).unwrap_err().is_format());
    assert_eq!(validate_key_file(txt.as_bytes(), site, "key1", "mldsa87", &collision, &filename), Err(Error::KeyHashMismatch));
    assert!(check_key_publications([txt.as_bytes(), altered.as_bytes()]).is_err());
    digest[12] ^= 0x18; // Restore bit 101, flip bit 100.
    let changed = STANDARD.encode(&digest);
    assert_ne!(key_file_stem(&changed).unwrap(), stem);
    assert!(inspect_key_file(txt.replace(&ph, &changed).as_bytes()).is_err());
    for bad in [String::new(), ph[..86].to_string(), format!("{}B==", &ph[..85]), ph.replace('+', "-"),
        STANDARD.encode([0u8; 63]), STANDARD.encode([0u8; 65]), format!("{ph}\n")] {
        assert!(key_file_stem(&bad).is_err());
        assert!(https_key_url(site, "key1", &bad).is_err());
        let body = txt.replace(&ph, &bad);
        assert!(check(&body).is_err());
        assert!(inspect_key_file(body.as_bytes()).is_err());
    }
}

#[test]
fn old_signature_locates_its_own_key_but_cannot_bypass_dns() {
    let (old, current) = (vector_key(), key("mldsa87", 25));
    let (domain, selector) = ("example.org", "key1");
    let sidecar = sign_detached(CONTENT, domain, selector, &old, &at(T)).unwrap();
    let signature = parse_record(&first_line(&sidecar)).unwrap();
    let ph = key_fingerprint(&signature.public_key).unwrap();
    let current_ph = key_fingerprint(current.public_key()).unwrap();
    let old_url = https_key_url(&signature.domain, &signature.selector, &ph).unwrap();
    let current_url = https_key_url(domain, selector, &current_ph).unwrap();
    assert_ne!(old_url, current_url);
    let old_body = https_key_file(old.public_key(), domain, selector, None).unwrap();
    let cutoff_body = https_key_file(old.public_key(), domain, selector, Some(T)).unwrap();
    assert_eq!(inspect_key_file(cutoff_body.as_bytes()).unwrap().url, old_url);
    let current_body = https_key_file(current.public_key(), domain, selector, None).unwrap();
    assert!(check_key_publications([old_body.as_bytes(), current_body.as_bytes()]).is_err());
    let fresh = https_key_file(current.public_key(), domain, "key2", None).unwrap();
    check_key_publications([old_body.as_bytes(), fresh.as_bytes()]).unwrap();
    let unavailable: Lookup = Some(Box::new(|_| Err(Error::Network("offline".into()))));
    let report = verify_sidecar(CONTENT, &sidecar, unavailable, no_https());
    assert_eq!(statuses(&report), [Status::UnableToVerify]);
    let archive = [(old_url.clone(), old_body), (current_url, current_body)];
    let (_, file) = archive.iter().find(|(url, _)| *url == old_url).unwrap();
    validate_key_file(file.as_bytes(), domain, selector, &signature.algorithm, &ph, old_url.rsplit('/').next().unwrap()).unwrap();
    let current_txt = dns_txt_record(current.public_key(), None).unwrap();
    assert_eq!(https_record_file(domain, selector, &ph, &current_txt), Err(Error::KeyHashMismatch));
    assert!(matches!(https_record_file(domain, selector, &current_ph, &current_txt), Err(Error::InvalidArgument(_))));
    let report = verify_answers(&sidecar, DnsState::Insecure, &[&current_txt], no_https());
    assert_eq!(statuses(&report), [Status::UnableToVerify]);
    let revoked = revocation_txt_record(None).unwrap();
    let tombstone = https_record_file(domain, selector, &ph, &revoked).unwrap();
    assert_eq!(tombstone, "{\"v\":\"SDPP1\",\"d\":\"example.org\",\"s\":\"key1\",\"a\":\"mldsa87\",\"ph\":\"\"}\n");
    let info = inspect_key_file(tombstone.as_bytes()).unwrap();
    assert!(inspect_key_file(tombstone.strip_suffix('\n').unwrap().as_bytes()).is_err());
    assert_eq!((info.domain.as_str(), info.selector.as_str(), info.algorithm.as_str()), (domain, selector, "mldsa87"));
    assert!(info.ph.is_empty() && info.filename.is_empty() && info.url.is_empty());
    assert!(info.not_after.is_none() && info.public_key.is_none());
    assert!(inspect_key_file(tombstone.replace('\n', "\r\n").as_bytes()).is_err());
    let filename = old_url.rsplit('/').next().unwrap();
    assert_eq!(validate_key_file(tombstone.as_bytes(), domain, selector, "mldsa87", &ph, filename), Err(Error::KeyHashMismatch));
    assert!(check_key_publications([tombstone.as_bytes()]).is_err());
    let active = dns_txt_record(old.public_key(), None).unwrap();
    let report = verify_answers(&sidecar, DnsState::Insecure, &[&active], https(Some(tombstone.into_bytes())));
    assert_eq!(statuses(&report), [Status::UnableToVerify]);
    assert!(https_record_file(domain, selector, "", &revoked).is_err());
    assert!(lookup_https_key(domain, selector, Some("mldsa87"), "").is_err());
    let report = verify_answers(&sidecar, DnsState::Secure, &[&revoked], no_https());
    assert_eq!(statuses(&report), [Status::Revoked]);
}

#[test]
fn publication_checks_are_scoped_to_the_original_owner() {
    let signer = vector_key();
    let mut sidecar = None;
    for (domain, selector) in [("example.org", "key1"), ("example.net", "key1"), ("example.org", "key2")] {
        let opts = SignOptions { existing_sidecar: sidecar, ..at(T) };
        sidecar = Some(sign_detached(CONTENT, domain, selector, &signer, &opts).unwrap());
    }
    let txt = dns_txt_record(signer.public_key(), None).unwrap();
    let file = https_key_file(signer.public_key(), "example.org", "key1", None).unwrap();
    let report = verify_answers(&sidecar.unwrap(), DnsState::Insecure, &[&txt], https(Some(file.into_bytes())));
    assert_eq!((report.key_lookups, report.https_lookups), (3, 3));
    assert_eq!(statuses(&report), [Status::VerifiedDnsHttps, Status::UnableToVerify, Status::UnableToVerify]);
    assert!(report.records[1].reason.contains("domain mismatch"));
    assert!(report.records[2].reason.contains("selector mismatch"));
}

#[test]
fn witness_conflicts_require_well_formed_captures_at_the_exact_url() {
    let signer = vector_key();
    let (domain, selector) = ("example.org", "key1");
    let sidecar = sign_detached(CONTENT, domain, selector, &signer, &at(T)).unwrap();
    let txt = dns_txt_record(signer.public_key(), None).unwrap();
    let file = https_key_file(signer.public_key(), domain, selector, None).unwrap();
    let ph = key_fingerprint(signer.public_key()).unwrap();
    let target = https_key_url(domain, selector, &ph).unwrap();
    let check = |original: String, body: String| {
        let dns = txt.clone();
        let options = VerifyOptions {
            sidecar: Some(sidecar.clone()),
            lookup_provider: Some(Box::new(move |_, _| Ok(Answer { txt: vec![dns.clone()], state: DnsState::Insecure }))),
            witness: WitnessPolicy {
                ids: vec!["ia".into()],
                get: Some(Box::new(move |url, _, at| {
                    if at.is_some() {
                        assert!(url.ends_with(&format!("id_/{original}")));
                        return Ok(body.as_bytes().to_vec());
                    }
                    let index = serde_json::json!([
                        ["timestamp", "original", "statuscode", "digest"],
                        ["20161201000000", original, "200", "-"]
                    ]);
                    Ok(index.to_string().into_bytes())
                })),
                ..Default::default()
            },
            ..Default::default()
        };
        let report = verify(CONTENT, &options).unwrap();
        assert_eq!(report.https_lookups, 0);
        report.records[0].status
    };
    assert_eq!(check(target.clone(), file.clone()), Status::VerifiedPublicRecord);
    let marker = https_record_file(domain, selector, &ph, &revocation_txt_record(None).unwrap()).unwrap();
    for different in [file.replace(domain, "sub.example.org"), file.replace("key1", "key2"),
        https_key_file(&[1; 1952], domain, selector, None).unwrap(), https_key_file(&[2; 2592], domain, selector, None).unwrap(),
        file.replace("mldsa87", "future-1"), marker.replace("mldsa87", "future-1"), marker,
        file.replace('}', ",\"na\":0}")] {
        assert_eq!(check(target.clone(), different), Status::UnableToVerify);
    }
    for malformed in [txt.clone(), file.replace("\"d\":\"example.org\",", ""), file.replace("key1", "key1\",\"s\":\"key1"),
        file.replace(&ph, "bad"), file.replace('\n', "\r\n"), file.trim_end().into(), file.replace(&ph, ""),
        file.replace("mldsa87", "mldsa65"), file.replace(&ph, &STANDARD.encode([4; 64])), "x".repeat(4097)] {
        assert_eq!(check(target.clone(), malformed), Status::VerifiedDns);
    }
    assert_eq!(check(target.replace(".json", ".txt"), file.clone()), Status::VerifiedDns);
    assert_eq!(check(target.replace(domain, "www.example.org"), file), Status::VerifiedDns);
}

#[test]
fn archive_window_is_newest_first_and_reports_truncation() {
    let signer = vector_key();
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &signer, &at(T)).unwrap();
    let ph = key_fingerprint(signer.public_key()).unwrap();
    let target = https_key_url("example.org", "key1", &ph).unwrap();
    let days = [1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 10, 10, 11, 12, 33];
    for id in ["ia", "arquivo"] {
        for (rows, size) in [(8, 65536), (9, 0), (days.len(), 0), (8, 65537)] {
            let mut data = Vec::new();
            for day in &days[..rows] {
                let stamp = format!("201601{day:02}000000");
                let url = if *day == 11 { format!("{target}?other") } else { target.clone() };
                let status = if *day == 12 { "404" } else { "200" };
                data.push(if id == "ia" {
                    serde_json::json!([stamp, url, status, "-"])
                } else {
                    serde_json::json!({"timestamp": stamp, "url": url, "status": status, "digest": "-"})
                });
            }
            let mut index = if id == "ia" {
                data.insert(0, serde_json::json!(["timestamp", "original", "statuscode", "digest"]));
                serde_json::to_vec(&data).unwrap()
            } else {
                data.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n").into_bytes()
            };
            if size != 0 { index.resize(size, b' '); }
            let txt = dns_txt_record(signer.public_key(), None).unwrap();
            let body = https_key_file(signer.public_key(), "example.org", "key1", None).unwrap();
            let marker = https_record_file("example.org", "key1", &ph, &revocation_txt_record(None).unwrap()).unwrap();
            let options = VerifyOptions {
                sidecar: Some(sidecar.clone()),
                lookup_provider: Some(Box::new(move |_, _| Ok(Answer { txt: vec![txt.clone()], state: DnsState::Insecure }))),
                witness: WitnessPolicy {
                    ids: vec![id.into()],
                    get: Some(Box::new(move |url, limit, at| {
                        if at.is_none() {
                            assert_eq!(limit, 65536);
                            assert!(url.ends_with(if id == "ia" { "&limit=-9" } else { "&sort=reverse&limit=9" }));
                            return Ok(index.clone());
                        }
                        assert_eq!(limit, 4096);
                        assert!(size <= 65536);
                        let line = if url.contains("20160110000000id_/") { &marker } else { &body };
                        Ok(line.as_bytes().to_vec())
                    })),
                    ..Default::default()
                },
                ..Default::default()
            };
            let report = verify(CONTENT, &options).unwrap();
            let result = &report.records[0];
            let witness = &result.public_record.as_ref().unwrap().witnesses[0];
            assert_eq!(witness.note.contains("truncated"), rows >= 9 || size > 65536);
            if size > 65536 {
                assert!(witness.observations.is_empty());
                assert_eq!(result.status, Status::VerifiedDns);
                continue;
            }
            let newest = if rows == days.len() { 10 } else { 8 };
            assert_eq!(witness.observations.len(), 8);
            for (i, obs) in witness.observations.iter().enumerate() {
                assert!(obs.url.ends_with(&format!("201601{:02}000000id_/{target}", newest - i)));
            }
            assert_eq!(result.status, if newest == 10 { Status::UnableToVerify } else { Status::VerifiedPublicRecord });
        }
    }
}

#[test]
fn secure_secondaries_cannot_replace_an_unavailable_primary() {
    let signer = vector_key();
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &signer, &at(T)).unwrap();
    for reserve in ["same", "timeout", "changed", "insecure", "revoked"] {
        let txt = dns_txt_record(signer.public_key(), None).unwrap();
        let options = VerifyOptions {
            sidecar: Some(sidecar.clone()),
            resolver: "google".into(),
            lookup_provider: Some(Box::new(move |_, id| {
                let mode = if id == "dnssb" { reserve } else { "same" };
                if id == "google" || mode == "timeout" { return Err(Error::Network("timeout".into())); }
                let line = match mode {
                    "revoked" => revocation_txt_record(None).unwrap(),
                    "changed" => format!("{txt}; na=123"),
                    _ => txt.clone(),
                };
                let state = if mode == "insecure" { DnsState::Insecure } else { DnsState::Secure };
                Ok(Answer { txt: vec![line], state })
            })),
            witness: WitnessPolicy { get: Some(Box::new(|_, _, _| panic!("witness lookup"))), ..Default::default() },
            fetch_https_key: no_https(),
            ..Default::default()
        };
        let report = verify(CONTENT, &options).unwrap();
        let record = &report.records[0];
        assert_eq!(record.status, if reserve == "revoked" { Status::Revoked } else { Status::UnableToVerify });
        assert_eq!(record.reason.contains("Primary resolver google unavailable"), matches!(reserve, "same" | "timeout"));
        assert_eq!(record.resolvers, if reserve == "timeout" {
            vec!["cloudflare", "quad9"]
        } else {
            vec!["cloudflare", "quad9", "dnssb"]
        });
        assert!(record.public_record.is_none());
        assert_eq!(report.https_lookups, 0);
    }
}

#[test]
fn key_record_outcomes() {
    use DnsState::{Indeterminate, Insecure, Secure};
    use Status::{Invalid, Revoked, UnableToVerify, Unsigned, VerifiedDnsHttps, VerifiedDnssec};
    let k = key("mldsa87", 3);
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let (txt, other, revoked, revoked65) = (
        dns_txt_record(&public_key(&k), None).unwrap(),
        dns_txt_record(&public_key(&key("mldsa87", 4)), None).unwrap(),
        revocation_txt_record(Some("mldsa87")).unwrap(),
        revocation_txt_record(Some("mldsa65")).unwrap(),
    );
    let (wrong_alg, squeezed) = (txt.replace("a=mldsa87", "a=mldsa65"), txt.replace("; ", ";"));
    let old = format!("v=SDPP1; k=ed25519; p={}", STANDARD.encode([9u8; 32]));
    let (txt, other, revoked, revoked65) = (txt.as_str(), other.as_str(), revoked.as_str(), revoked65.as_str());
    let json = https_key_file(k.public_key(), "example.org", "key1", None).unwrap();
    let other_json = https_key_file(key("mldsa87", 4).public_key(), "example.org", "key1", None).unwrap();
    let other_alg = https_key_file(key("mldsa65", 4).public_key(), "example.org", "key1", None).unwrap();
    let cutoff = https_key_file(k.public_key(), "example.org", "key1", Some(1)).unwrap();
    let body = |eol: &str| Some(Some(json.replace('\n', eol).into_bytes()));
    // HTTPS: `None` = must not be contacted, `Some(None)` = fails, `Some(Some(body))`.
    type Case<'a> = (&'a str, DnsState, Vec<&'a str>, Option<Option<Vec<u8>>>, Status, &'a str);
    let cases: Vec<Case> = vec![
        ("dnssec", Secure, vec![txt], None, VerifiedDnssec, ""),
        ("dnssec beside other TXT", Secure, vec!["v=spf1 -all", txt, "v=SDPP1x"], None, VerifiedDnssec, ""),
        ("https LF", Insecure, vec![txt], body("\n"), VerifiedDnsHttps, ""),
        ("https CRLF", Insecure, vec![txt], body("\r\n"), UnableToVerify, "HTTPS"),
        ("https without EOL", Insecure, vec![txt], body(""), UnableToVerify, "HTTPS"),
        ("https two LF", Insecure, vec![txt], body("\n\n"), UnableToVerify, "HTTPS"),
        ("https LF then CRLF", Insecure, vec![txt], body("\n\r\n"), UnableToVerify, "HTTPS"),
        ("https CR", Insecure, vec![txt], body("\r"), UnableToVerify, "HTTPS"),
        ("https trailing space", Insecure, vec![txt], body(" \n"), UnableToVerify, "HTTPS"),
        ("https other key", Insecure, vec![txt], Some(Some(other_json.into_bytes())), UnableToVerify, "hash mismatch"),
        ("https DNS line", Insecure, vec![txt], Some(Some(txt.as_bytes().to_vec())), UnableToVerify, "Malformed"),
        ("https algorithm", Insecure, vec![txt], Some(Some(other_alg.into_bytes())), UnableToVerify, "algorithm mismatch"),
        ("https cutoff", Insecure, vec![txt], Some(Some(cutoff.into_bytes())), UnableToVerify, "cutoff mismatch"),
        ("https missing", Insecure, vec![txt], Some(None), UnableToVerify, "HTTPS"),
        ("revoked dnssec", Secure, vec![revoked], None, Revoked, ""),
        ("revoked dnssec, a not compared", Secure, vec![revoked65], None, Revoked, ""),
        ("classified revocation", Insecure, vec![revoked], None, Revoked, ""),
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
        let report = verify_answers(&sidecar, state, &values, fetch);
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
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
    let report = verify_sidecar(&jpeg(), &sidecar, dns(DnsState::Secure, &[&txt]), no_https());
    assert_eq!((report.binding.as_str(), statuses(&report)), ("detached", vec![Status::VerifiedDnssec]));
}

#[test]
fn local_algorithm_policy() {
    let k = key("mldsa65", 5);
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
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
    let (txt_k, txt_other) = (dns_txt_record(&public_key(&k), None).unwrap(), dns_txt_record(&public_key(&other), None).unwrap());
    let seen = Arc::new(Mutex::new(vec![]));
    let (log, a, b) = (seen.clone(), txt_k.clone(), txt_other.clone());
    let lookup = move |name: &str, provider: &str| {
        log.lock().unwrap().push((name.to_string(), provider.to_string()));
        let txt = if name == "key1._sdpp.example.org" { a.clone() } else { b.clone() };
        Ok(Answer { txt: vec![txt], state: DnsState::Insecure })
    };
    let (public_k, public_other) = (public_key(&k), public_key(&other));
    let fetch: Fetch = Some(Box::new(move |domain, selector, ph| {
        let public = if domain == "example.org" { &public_k } else { &public_other };
        assert_eq!(ph, key_fingerprint(public).unwrap());
        Ok(https_key_file(public, domain, selector, None)?.into_bytes())
    }));
    let report = verify(CONTENT, &VerifyOptions {
        sidecar: Some(sidecar.clone()),
        lookup_provider: Some(Box::new(lookup)),
        witness: WitnessPolicy { ids: vec![], ..Default::default() },
        fetch_https_key: fetch,
        ..Default::default()
    }).unwrap();
    assert_eq!(statuses(&report), [Status::VerifiedDnsHttps; 4]);
    assert_eq!((report.key_lookups, report.https_lookups), (2, 2));
    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls.iter().collect::<std::collections::HashSet<_>>().len(), 6);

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
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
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
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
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
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |name: &str| root.join(name).metadata().unwrap().permissions().mode();
        assert_eq!(mode("notes.txt.sdpp"), mode("notes.txt"));
    }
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

fn minimal_pdf() -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let off1 = out.len();
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let off2 = out.len();
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
    let xref_off = out.len();
    out.extend_from_slice(
        format!("xref\n0 3\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n").as_bytes(),
    );
    out.extend_from_slice(b"trailer\n<< /Size 3 /Root 1 0 R >>\n");
    out.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
    out
}

#[test]
fn https_key_file_requires_one_lf() {
    let k = key("mldsa65", 21);
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();

    let file = https_key_file(k.public_key(), "example.org", "key1", None).unwrap();
    let line = file.strip_suffix('\n').unwrap();
    let rep = verify_answers(&sidecar, DnsState::Insecure, &[&txt], https(Some(file.as_bytes().to_vec())));
    assert_eq!(statuses(&rep), [Status::VerifiedDnsHttps], "{rep:?}");
    for ending in ["", "\r\n", "\r", "\n\n"] {
        let rep = verify_answers(&sidecar, DnsState::Insecure, &[&txt], https(Some(format!("{line}{ending}").into_bytes())));
        assert_eq!(statuses(&rep), [Status::UnableToVerify], "{rep:?}");
    }
}

#[test]
fn pdf_duplicate_sdpp_begin_is_invalid_and_sign_file_propagates_embed_error() {
    let k = key("mldsa65", 22);
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
    let signed_pdf = sign_embedded(&minimal_pdf(), "example.org", "key1", &k, &at(T)).unwrap();
    let opts = VerifyOptions { lookup_txt: dns(DnsState::Secure, &[&txt]), ..Default::default() };
    assert!(is_verified(&verify(&signed_pdf, &opts).unwrap()));

    // Insert a second %SDPP-BEGIN ... %SDPP-END block right before the trailing one (before startxref),
    // so pdf_split strips the trailing block and still finds %SDPP-BEGIN\n in the remaining body.
    let startxref_pos = signed_pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    let begin_pos = signed_pdf[..startxref_pos].windows(12).rposition(|w| w == b"%SDPP-BEGIN\n").unwrap();
    let block = signed_pdf[begin_pos..startxref_pos].to_vec();
    let mut dup_pdf = Vec::with_capacity(signed_pdf.len() + block.len());
    dup_pdf.extend_from_slice(&signed_pdf[..begin_pos]);
    dup_pdf.extend_from_slice(&block);
    dup_pdf.extend_from_slice(&signed_pdf[begin_pos..]);

    let rep = verify(&dup_pdf, &opts).unwrap();
    assert_eq!(statuses(&rep), [Status::Invalid], "duplicate %SDPP-BEGIN must produce Invalid, not UnableToVerify: {rep:?}");
    assert!(matches!(sign_embedded(&dup_pdf, "example.org", "key1", &k, &at(T)), Err(Error::Embed(_))));
    assert!(
        matches!(sign_file(&dup_pdf, "example.org", "key1", &k, &at(T)), Err(Error::Embed(_))),
        "sign_file must propagate EmbedError instead of silently falling back to detached"
    );

    // Malformed embedded PNG block (duplicate SDPP chunk) also propagates Error::Embed from sign_file.
    let mut bad_png = sign_embedded(&png(), "example.org", "key1", &k, &at(T)).unwrap();
    let iend_pos = bad_png.len() - 12;
    let body = b"SDPP\0v=SDPP1\n";
    let crc = crc32fast::hash(&[&b"tEXt"[..], body].concat());
    let extra_chunk = [&(body.len() as u32).to_be_bytes()[..], b"tEXt", body, &crc.to_be_bytes()].concat();
    bad_png.splice(iend_pos..iend_pos, extra_chunk);
    assert!(matches!(sign_file(&bad_png, "example.org", "key1", &k, &at(T)), Err(Error::Embed(_))));

    // Unsupported PDF profile (duplicate dictionary key) still falls back cleanly to detached in sign_file.
    let mut dup_dict_pdf = b"%PDF-1.7\n".to_vec();
    let off1 = dup_dict_pdf.len();
    dup_dict_pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Pages 2 0 R >>\nendobj\n");
    let off2 = dup_dict_pdf.len();
    dup_dict_pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
    let xref_off = dup_dict_pdf.len();
    dup_dict_pdf.extend_from_slice(
        format!("xref\n0 3\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n").as_bytes(),
    );
    dup_dict_pdf.extend_from_slice(format!("trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n").as_bytes());
    assert!(matches!(sign_embedded(&dup_dict_pdf, "example.org", "key1", &k, &at(T)), Err(Error::UnsupportedContainer(_))));
    assert_eq!(sign_file(&dup_dict_pdf, "example.org", "key1", &k, &at(T)).unwrap().mode, SignMode::Detached);
}

#[test]
fn sign_folder_skips_symlinks_and_junctions() {
    let root = scratch("sdpp-api-folder-symlinks");
    let outside = scratch("sdpp-api-folder-symlinks-outside");
    let outside_file = outside.join("secret.txt");
    let outside_sidecar_target = outside.join("do-not-touch.txt");
    std::fs::write(&outside_file, b"outside secret").unwrap();
    std::fs::write(&outside_sidecar_target, b"original sentinel").unwrap();

    let inside_dir_link = root.join("linked-dir");
    let regular_file = root.join("real.txt");
    std::fs::write(&regular_file, CONTENT).unwrap();

    // Create a directory link (symlink on Unix, NTFS junction on Windows — works without admin).
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &inside_dir_link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&inside_dir_link)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }

    // Create file & sidecar symlinks when OS privileges permit (always on Unix; best-effort on Windows).
    let file_link = root.join("linked.txt");
    let sidecar_target_file = root.join("has-symlink-sidecar.txt");
    std::fs::write(&sidecar_target_file, CONTENT).unwrap();
    let symlink_sidecar = root.join("has-symlink-sidecar.txt.sdpp");
    #[cfg(unix)]
    let file_symlinks_created = {
        std::os::unix::fs::symlink(&outside_file, &file_link).unwrap();
        std::os::unix::fs::symlink(&outside_sidecar_target, &symlink_sidecar).unwrap();
        true
    };
    #[cfg(windows)]
    let file_symlinks_created = {
        let a = std::os::windows::fs::symlink_file(&outside_file, &file_link).is_ok();
        let b = std::os::windows::fs::symlink_file(&outside_sidecar_target, &symlink_sidecar).is_ok();
        a && b
    };

    let (written, _warnings) = sign_folder_warnings(&root, "example.org", "key1", true);
    assert!(written.contains(&root.join("real.txt.sdpp")), "{written:?}");
    assert!(!outside.join("secret.txt.sdpp").exists(), "must never traverse into linked directory");
    assert!(!root.join("linked.txt.sdpp").exists(), "must never sign symlinked file");
    if file_symlinks_created {
        assert!(!written.contains(&symlink_sidecar), "must never write through symlinked sidecar");
        assert_eq!(std::fs::read(&outside_sidecar_target).unwrap(), b"original sentinel");
    }

    // Clean up junction safely before remove_dir_all.
    let _ = std::fs::remove_dir(&inside_dir_link);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn sign_folder_does_not_skip_forged_or_other_key_same_selector_record() {
    let root = scratch("sdpp-api-folder-forged");
    let real_key = vector_key();
    let attacker_key = key("mldsa87", 99);

    // Case 1: Sidecar with same (domain, selector, pub_key) but forged (corrupted) ML-DSA signature.
    let f1 = root.join("forged-sig.txt");
    let f1_sidecar = root.join("forged-sig.txt.sdpp");
    std::fs::write(&f1, CONTENT).unwrap();
    let legit = first_line(&sign_detached(CONTENT, "example.org", "key1", &real_key, &at(T)).unwrap());
    let (prefix, sig) = legit.split_once("; b=").unwrap();
    let mut bad_sig = sig.as_bytes().to_vec();
    bad_sig[0] = if bad_sig[0] == b'A' { b'B' } else { b'A' };
    let forged_line = format!("{prefix}; b={}\n", std::str::from_utf8(&bad_sig).unwrap());
    std::fs::write(&f1_sidecar, &forged_line).unwrap();

    // Case 2: Sidecar validly signed by a DIFFERENT key claiming the same (domain, selector).
    let f2 = root.join("other-key.txt");
    let f2_sidecar = root.join("other-key.txt.sdpp");
    std::fs::write(&f2, CONTENT).unwrap();
    let other_key_sidecar = sign_detached(CONTENT, "example.org", "key1", &attacker_key, &at(T)).unwrap();
    std::fs::write(&f2_sidecar, &other_key_sidecar).unwrap();

    // Case 3: Embedded PNG validly signed by a DIFFERENT key claiming the same (domain, selector).
    let f3 = root.join("other-key.png");
    let other_key_png = sign_embedded(&png(), "example.org", "key1", &attacker_key, &at(T)).unwrap();
    std::fs::write(&f3, &other_key_png).unwrap();

    let (written, _) = sign_folder_warnings(&root, "example.org", "key1", true);
    assert!(written.contains(&f1_sidecar), "forged signature must be replaced, not skipped: {written:?}");
    assert!(written.contains(&f2_sidecar), "different-key same-selector sidecar must not be skipped: {written:?}");
    assert!(written.contains(&f3), "different-key same-selector embedded PNG must not be skipped: {written:?}");

    let real_txt = dns_txt_record(&public_key(&real_key), None).unwrap();

    // Forged record in f1_sidecar was dropped (stale) and replaced with valid record under real_key.
    let s1 = std::fs::read(&f1_sidecar).unwrap();
    let r1 = verify_offline(CONTENT, Some(s1.as_slice()), None).unwrap();
    assert_eq!(r1.len(), 1);
    assert!(r1[0].valid);
    let rep1 = verify_sidecar(CONTENT, &s1, dns(DnsState::Secure, &[&real_txt]), no_https());
    assert_eq!(statuses(&rep1), [Status::VerifiedDnssec]);

    // f2_sidecar preserved the valid other-key record and appended real_key's valid record.
    let s2 = std::fs::read(&f2_sidecar).unwrap();
    let r2 = verify_offline(CONTENT, Some(s2.as_slice()), None).unwrap();
    assert_eq!(r2.len(), 2);
    assert!(r2.iter().all(|r| r.valid));
    let rep2 = verify_sidecar(CONTENT, &s2, dns(DnsState::Secure, &[&real_txt]), no_https());
    assert_eq!(statuses(&rep2), [Status::UnableToVerify, Status::VerifiedDnssec]);

    // f3 embedded PNG preserved the valid other-key record and appended real_key's valid record.
    let b3 = std::fs::read(&f3).unwrap();
    let r3 = verify_offline(&b3, None, None).unwrap();
    assert_eq!(r3.len(), 2);
    assert!(r3.iter().all(|r| r.valid));
    let rep3 = verify(&b3, &VerifyOptions { lookup_txt: dns(DnsState::Secure, &[&real_txt]), ..Default::default() }).unwrap();
    assert_eq!(statuses(&rep3), [Status::UnableToVerify, Status::VerifiedDnssec]);

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn every_signing_function_appends_the_witness_pointer() {
    let k = key("mldsa65", 21);
    let txt = dns_txt_record(&public_key(&k), None).unwrap();
    let pointer = "ia:20261121120000".to_string();
    let tail = format!("; wit={pointer}");
    let with = SignOptions { witness_pointers: vec![pointer.clone()], ..at(T) };
    let secure = |sidecar: Option<Vec<u8>>| VerifyOptions {
        sidecar,
        lookup_txt: dns(DnsState::Secure, &[&txt]),
        fetch_https_key: no_https(),
        ..Default::default()
    };
    let embedded_line = |file: &[u8]| first_line(&extract_embedded(file, None).unwrap().unwrap().payload.unwrap());

    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &with).unwrap();
    let line = first_line(&sidecar);
    assert!(line.ends_with(&tail), "{line}");
    assert_eq!(parse_record(&line).unwrap().evidence, [("wit".to_string(), pointer.clone())]);
    assert!(is_verified(&verify(CONTENT, &secure(Some(sidecar))).unwrap()));

    let image = sign_embedded(&png(), "example.org", "key1", &k, &with).unwrap();
    assert!(embedded_line(&image).ends_with(&tail));
    assert!(is_verified(&verify(&image, &secure(None)).unwrap()));

    let embedded = sign_file(&jpeg(), "example.org", "key1", &k, &with).unwrap();
    assert_eq!(embedded.mode, SignMode::Embedded);
    assert!(embedded_line(&embedded.file).ends_with(&tail));
    assert!(is_verified(&verify(&embedded.file, &secure(None)).unwrap()));
    let detached = sign_file(CONTENT, "example.org", "key1", &k, &with).unwrap();
    assert_eq!(detached.mode, SignMode::Detached);
    assert!(first_line(detached.sidecar.as_deref().unwrap()).ends_with(&tail));

    let root = scratch("sdpp-api-witness-pointer");
    std::fs::write(root.join("a.png"), png()).unwrap();
    std::fs::write(root.join("notes.txt"), CONTENT).unwrap();
    assert_eq!(sign_folder(&root, "example.org", "key1", &k, &with).unwrap().len(), 2);
    let signed = std::fs::read(root.join("a.png")).unwrap();
    assert!(embedded_line(&signed).ends_with(&tail));
    assert!(is_verified(&verify(&signed, &secure(None)).unwrap()));
    assert!(first_line(&std::fs::read(root.join("notes.txt.sdpp")).unwrap()).ends_with(&tail));
    std::fs::remove_dir_all(&root).unwrap();

    let untouched = scratch("sdpp-api-witness-pointer-refused");
    std::fs::write(untouched.join("notes.txt"), CONTENT).unwrap();
    let bad_pointers = [String::new(), "perma:abc".to_string(), format!("{pointer} "), format!("{pointer}; s=key2")];
    let refused = |result: Result<()>| matches!(result, Err(Error::Format(_)));
    for bad in bad_pointers {
        let options = SignOptions { witness_pointers: vec![bad.clone()], ..at(T) };
        assert!(refused(sign_detached(CONTENT, "example.org", "key1", &k, &options).map(drop)), "{bad}");
        assert!(refused(sign_embedded(&png(), "example.org", "key1", &k, &options).map(drop)), "{bad}");
        assert!(refused(sign_file(&jpeg(), "example.org", "key1", &k, &options).map(drop)), "{bad}");
        assert!(refused(sign_file(CONTENT, "example.org", "key1", &k, &options).map(drop)), "{bad}");
        assert!(refused(sign_folder(&untouched, "example.org", "key1", &k, &options).map(drop)), "{bad}");
    }
    assert_eq!(std::fs::read_dir(&untouched).unwrap().count(), 1, "nothing written");
    std::fs::remove_dir_all(&untouched).unwrap();
}

#[test]
fn key_records_with_a_retirement_cutoff() {
    let k = key("mldsa87", 22);
    let public = public_key(&k);
    let plain = dns_txt_record(&public, None).unwrap();
    for na in [0, T, 253_402_300_799] {
        let txt = dns_txt_record(&public, Some(na)).unwrap();
        assert_eq!(txt, format!("{plain}; na={na}"));
        let json = https_key_file(&public, "example.org", "key1", Some(na)).unwrap();
        assert!(json.ends_with(&format!(",\"na\":{na}}}\n")));
        assert_eq!(inspect_key_file(json.as_bytes()).unwrap().not_after, Some(na));
    }
    assert!(matches!(dns_txt_record(&public, Some(253_402_300_800)), Err(Error::InvalidArgument(_))));
    assert!(matches!(https_key_file(&public, "example.org", "key1", Some(u64::MAX)), Err(Error::InvalidArgument(_))));
    assert!(dns_txt_record(&[0u8; 32], Some(T)).is_err());

    // On both authorization paths a key record with na needs a trusted timestamp at or before it (the shared vectors
    // cover the timestamps); without one the record is Unable to verify, and the result reports the cutoff.
    let na = T + 60;
    let txt = dns_txt_record(&public, Some(na)).unwrap();
    let body = https_key_file(&public, "example.org", "key1", Some(na)).unwrap().into_bytes();
    let sidecar = sign_detached(CONTENT, "example.org", "key1", &k, &at(T)).unwrap();
    let reason = format!(
        "Key record retired at 2026-01-01T00:01:00Z (na={na}); \
         verification requires a trusted RFC 3161 timestamp before cutoff"
    );
    for state in [DnsState::Secure, DnsState::Insecure] {
        let report = verify_answers(&sidecar, state, &[&txt], no_https());
        let result = &report.records[0];
        assert_eq!((result.status, result.reason.as_str()), (Status::UnableToVerify, reason.as_str()));
        assert_eq!(result.key_not_after, Some(na));
    }
    let plain_body = https_key_file(&public, "example.org", "key1", None).unwrap().into_bytes();
    let report = verify_answers(&sidecar, DnsState::Insecure, &[&plain], https(Some(plain_body)));
    assert_eq!((report.records[0].status, report.records[0].key_not_after), (Status::VerifiedDnsHttps, None));
    let single = verify_sidecar(CONTENT, &sidecar, dns(DnsState::Insecure, &[&txt]), https(Some(body)));
    assert_eq!((single.records[0].status, single.https_lookups), (Status::UnableToVerify, 0));
}