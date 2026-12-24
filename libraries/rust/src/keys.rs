//! ML-DSA private keys (a parameter set plus the 32-byte FIPS 204 seed `ξ`) in PKCS#8 PEM per RFC 9881,
//! optionally PBES2-encrypted, and the labeled key files that hold them.

use std::sync::LazyLock;

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::core::{b64, owner};
use crate::der;
use crate::error::{Error, Result};
use crate::mldsa::{self, Algorithm};

const PBES2_OID: &str = "1.2.840.113549.1.5.13";
const PBKDF2_OID: &str = "1.2.840.113549.1.5.12";
const HMAC_SHA1_OID: &str = "1.2.840.113549.2.7";
const HMAC_SHA256_OID: &str = "1.2.840.113549.2.9";
const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
/// Maximum size of a private key file in octets.
pub const MAX_KEY_FILE: usize = 16_384;
/// PBKDF2 iterations used by [`export_private_key`](crate::export_private_key).
pub const PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u64 = 10_000_000;

/// An ML-DSA private key: the algorithm (`mldsa87` or `mldsa65`) and the 32-byte seed (FIPS 204 `ξ`).
#[derive(Clone)]
pub struct PrivateKey {
    algorithm: Algorithm,
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}

impl PrivateKey {
    /// The key generated from a 32-byte seed for `algorithm` (`mldsa87` or `mldsa65`).
    pub fn from_seed(algorithm: &str, seed: &[u8; 32]) -> Result<Self> {
        Ok(PrivateKey::new(algorithm_named(algorithm)?, seed))
    }

    pub(crate) fn new(algorithm: Algorithm, seed: &[u8; 32]) -> Self {
        PrivateKey { algorithm, seed: Zeroizing::new(*seed), public: mldsa::public_key(algorithm, seed) }
    }

    /// `mldsa87` or `mldsa65`.
    pub fn algorithm(&self) -> &'static str {
        self.algorithm.name()
    }

    /// The 32-byte seed (FIPS 204 `ξ`).
    pub fn seed(&self) -> [u8; 32] {
        *self.seed
    }

    /// The raw public key (1952 octets for `mldsa65`, 2592 for `mldsa87`).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Pure ML-DSA signature of `message` with an empty context: hedged unless `deterministic`.
    pub(crate) fn sign(&self, message: &[u8], deterministic: bool) -> Result<Vec<u8>> {
        mldsa::sign(self.algorithm, &self.seed, message, deterministic)
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({}, ph={})", self.algorithm.name(), b64(&Sha512::digest(&self.public)))
    }
}

/// What a private key file says about itself while it is still locked. The label is not authenticated; only the
/// published key record proves that a key belongs to a domain and selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLabel {
    pub domain: String,
    pub selector: String,
    pub encrypted: bool,
}

/// An unlocked private key file: the key and the domain and selector it signs for.
#[derive(Clone, Debug)]
pub struct KeyFile {
    pub domain: String,
    pub selector: String,
    pub key: PrivateKey,
}

/// The algorithm for a registry name accepted by this library.
pub(crate) fn algorithm_named(name: &str) -> Result<Algorithm> {
    Algorithm::from_name(name).ok_or_else(|| {
        Error::InvalidArgument(format!("Unknown algorithm '{name}'; expected one of mldsa87, mldsa65"))
    })
}

/// The algorithm of a raw ML-DSA public key, from its length.
pub(crate) fn public_algorithm(public: &[u8]) -> Result<Algorithm> {
    Algorithm::from_public_key_len(public.len()).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "Expected a raw ML-DSA public key (1952 octets for mldsa65 or 2592 for mldsa87), got {} octets",
            public.len()
        ))
    })
}

/// A new key from operating-system randomness.
pub fn generate_key(algorithm: Option<&str>) -> Result<PrivateKey> {
    let algorithm = algorithm_named(algorithm.unwrap_or(crate::DEFAULT_ALGORITHM))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    mldsa::random(&mut seed[..])?;
    Ok(PrivateKey::new(algorithm, &seed))
}

fn secret(passphrase: &str) -> Result<&[u8]> {
    if passphrase.is_empty() {
        return Err(Error::InvalidArgument("Passphrase must be nonempty".into()));
    }
    Ok(passphrase.as_bytes())
}

fn cannot(detail: &str) -> Error {
    Error::Key(format!("Cannot load private key (wrong passphrase or unsupported key file): {detail}"))
}

fn malformed() -> Error {
    cannot("Could not deserialize key data")
}

fn pem_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = start + text[start..].find(&end)?;
    let body: String = text[start..stop].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = b64(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("ascii")).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// The label of a key file and its PEM block, without decoding the block.
fn parse_key_file(data: &[u8]) -> Result<(KeyLabel, Zeroizing<String>)> {
    static LABEL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n").expect("valid regex")
    });
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+",
            r"-----END ((?:ENCRYPTED )?PRIVATE KEY)-----\n*\z"
        ))
        .expect("valid regex")
    });
    if data.len() > MAX_KEY_FILE {
        return Err(Error::Key(format!("The key file is larger than {MAX_KEY_FILE} octets")));
    }
    // One character per octet, so that a byte order mark or other text never disappears, and CRLF as LF. The capacity
    // fits every octet as two UTF-8 octets, so the text is never reallocated and leaves no copy behind.
    let mut text = Zeroizing::new(String::with_capacity(2 * data.len()));
    for (i, &b) in data.iter().enumerate() {
        if !(b == b'\r' && data.get(i + 1) == Some(&b'\n')) {
            text.push(char::from(b));
        }
    }
    let label = LABEL.captures(&text).ok_or_else(|| {
        Error::Key(
            "The key file must begin with the lines \"SDPP-Domain: <domain>\" and \"SDPP-Selector: <selector>\", then an \
             empty line. They say what the key signs for"
                .into(),
        )
    })?;
    let (domain, selector) = (label[1].to_string(), label[2].to_string());
    owner(&domain, &selector)
        .map_err(|e| Error::Key(format!("The key file names an invalid domain or selector: {}", e.message())))?;
    let pem = &text[label[0].len()..];
    let block = BLOCK.captures(pem).filter(|b| b[1] == b[2]).ok_or_else(|| {
        Error::Key(
            "After its SDPP-Domain and SDPP-Selector lines, the key file must contain one PEM private key and nothing else"
                .into(),
        )
    })?;
    Ok((KeyLabel { domain, selector, encrypted: &block[1] != "PRIVATE KEY" }, Zeroizing::new(pem.to_string())))
}

/// The label of a private key file (see [`crate::key_file_label`]).
pub fn key_file_label(data: &[u8]) -> Result<KeyLabel> {
    Ok(parse_key_file(data)?.0)
}

/// A labeled private key file (see [`crate::load_key_file`]).
pub fn load_key_file(data: &[u8], passphrase: Option<&str>) -> Result<KeyFile> {
    let (KeyLabel { domain, selector, .. }, pem) = parse_key_file(data)?;
    Ok(KeyFile { domain, selector, key: load_private_key(pem.as_bytes(), passphrase)? })
}

/// Loads a PKCS#8 PEM (`PRIVATE KEY`, RFC 9881 `seed` or `both` form) or a PBES2-encrypted PKCS#8 PEM
/// (`ENCRYPTED PRIVATE KEY`) holding an ML-DSA-65 or ML-DSA-87 key.
pub fn load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey> {
    let text = std::str::from_utf8(data).map_err(|_| malformed())?;
    let der = if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        let Some(passphrase) = passphrase else {
            return Err(Error::Key("This private key is encrypted; a passphrase is required".into()));
        };
        let secret = secret(passphrase)?;
        let der = pem_block(text, "ENCRYPTED PRIVATE KEY").ok_or_else(malformed)?;
        Zeroizing::new(decrypt(&der, secret)?)
    } else if text.contains("-----BEGIN PRIVATE KEY-----") {
        Zeroizing::new(pem_block(text, "PRIVATE KEY").ok_or_else(malformed)?)
    } else {
        return Err(cannot("Expected a PEM PRIVATE KEY or ENCRYPTED PRIVATE KEY"));
    };
    pkcs8_key(&der)
}

/// Parses an RFC 9881 OneAsymmetricKey.
fn pkcs8_key(der: &[u8]) -> Result<PrivateKey> {
    let info = der::parse_tag(der, der::SEQUENCE).map_err(|_| malformed())?;
    let fields = info.children().map_err(|_| malformed())?;
    if fields.len() < 3 {
        return Err(malformed());
    }
    if fields[0].uint().map_err(|_| malformed())? > 1 {
        return Err(malformed());
    }
    let alg = fields[1].expect(der::SEQUENCE).and_then(|t| t.children()).map_err(|_| malformed())?;
    if alg.is_empty() {
        return Err(malformed());
    }
    let Some(algorithm) = Algorithm::from_oid(&alg[0].oid().map_err(|_| malformed())?) else {
        return Err(Error::Key("Expected an ML-DSA-65 or ML-DSA-87 private key".into()));
    };
    if alg.len() != 1 {
        return Err(malformed());
    }
    let inner = fields[2].expect(der::OCTET_STRING).map_err(|_| malformed())?;
    let choice = der::parse(inner.value).map_err(|_| malformed())?;
    let seed: [u8; 32] = match choice.tag {
        // seed [0] IMPLICIT OCTET STRING (SIZE (32))
        0x80 => choice.value.try_into().map_err(|_| malformed())?,
        der::OCTET_STRING => {
            return Err(Error::Key(
                "Expanded-only ML-DSA private keys are not supported; export the key with its seed".into(),
            ));
        }
        der::SEQUENCE => {
            let both = choice.children().map_err(|_| malformed())?;
            let [seed, expanded] = both.as_slice() else { return Err(malformed()) };
            let seed: [u8; 32] =
                seed.expect(der::OCTET_STRING).map_err(|_| malformed())?.value.try_into().map_err(|_| malformed())?;
            let expanded = expanded.expect(der::OCTET_STRING).map_err(|_| malformed())?.value;
            if *Zeroizing::new(mldsa::expanded_key(algorithm, &seed)) != expanded {
                return Err(cannot("The expanded private key does not match the seed"));
            }
            seed
        }
        _ => return Err(malformed()),
    };
    let key = PrivateKey::new(algorithm, &seed);
    let mut rest = &fields[3..];
    if rest.first().is_some_and(|t| t.tag == 0xa0) {
        rest = &rest[1..];
    }
    if let Some(public) = rest.first() {
        if public.tag != 0x81 || public.value.first() != Some(&0) {
            return Err(malformed());
        }
        if public.value[1..] != key.public[..] {
            return Err(cannot("Public key does not match the private key"));
        }
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        return Err(malformed());
    }
    Ok(key)
}

fn decrypt(der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    let bad = malformed;
    let info = der::parse_tag(der, der::SEQUENCE).map_err(|_| bad())?;
    let fields = info.children().map_err(|_| bad())?;
    let [alg, data] = fields.as_slice() else { return Err(bad()) };
    let ciphertext = data.expect(der::OCTET_STRING).map_err(|_| bad())?.value;
    let alg = alg.children().map_err(|_| bad())?;
    let unsupported = || cannot("Unsupported key encryption");
    if alg.len() != 2 || alg[0].oid().map_err(|_| bad())? != PBES2_OID {
        return Err(unsupported());
    }
    let params = alg[1].expect(der::SEQUENCE).and_then(|t| t.children()).map_err(|_| bad())?;
    let [kdf, scheme] = params.as_slice() else { return Err(bad()) };
    let kdf = kdf.children().map_err(|_| bad())?;
    if kdf.len() != 2 || kdf[0].oid().map_err(|_| bad())? != PBKDF2_OID {
        return Err(unsupported());
    }
    let kdf = kdf[1].expect(der::SEQUENCE).and_then(|t| t.children()).map_err(|_| bad())?;
    if kdf.len() < 2 {
        return Err(bad());
    }
    let salt = kdf[0].expect(der::OCTET_STRING).map_err(|_| unsupported())?.value;
    let iterations = kdf[1].uint().map_err(|_| bad())?;
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(unsupported());
    }
    let mut key_length = None;
    let mut prf = HMAC_SHA1_OID.to_string();
    let mut i = 2;
    if kdf.get(i).is_some_and(|t| t.tag == der::INTEGER) {
        key_length = Some(kdf[i].uint().map_err(|_| bad())?);
        i += 1;
    }
    if let Some(p) = kdf.get(i) {
        let p = p.expect(der::SEQUENCE).and_then(|t| t.children()).map_err(|_| bad())?;
        if p.is_empty() || p.len() > 2 || (p.len() == 2 && p[1].tag != der::NULL) {
            return Err(bad());
        }
        prf = p[0].oid().map_err(|_| bad())?;
        i += 1;
    }
    if i != kdf.len() {
        return Err(bad());
    }
    let scheme = scheme.children().map_err(|_| bad())?;
    if scheme.len() != 2 {
        return Err(bad());
    }
    let cipher = scheme[0].oid().map_err(|_| bad())?;
    let key_size = match cipher.as_str() {
        AES128_CBC => 16,
        AES192_CBC => 24,
        AES256_CBC => 32,
        _ => return Err(unsupported()),
    };
    if key_length.is_some_and(|k| k != key_size as u64) {
        return Err(bad());
    }
    let iv: [u8; 16] = scheme[1].expect(der::OCTET_STRING).map_err(|_| bad())?.value.try_into().map_err(|_| bad())?;
    let mut key = Zeroizing::new(vec![0u8; key_size]);
    let rounds = iterations as u32;
    match prf.as_str() {
        HMAC_SHA1_OID => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(passphrase, salt, rounds, &mut key),
        HMAC_SHA256_OID => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(passphrase, salt, rounds, &mut key),
        _ => return Err(unsupported()),
    }
    let wrong = || cannot("Bad decrypt. Incorrect password?");
    let plain = match key_size {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv)
            .map_err(|_| bad())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(&key, &iv)
            .map_err(|_| bad())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .map_err(|_| bad())?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext),
    };
    plain.map_err(|_| wrong())
}

/// The seed-only RFC 9881 PKCS#8 encoding.
fn pkcs8_der(key: &PrivateKey) -> Zeroizing<Vec<u8>> {
    let last = match key.algorithm {
        Algorithm::Mldsa65 => 0x12,
        Algorithm::Mldsa87 => 0x13,
    };
    let mut der = vec![
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last, 0x04,
        0x22, 0x80, 0x20,
    ];
    der.extend_from_slice(&key.seed[..]);
    Zeroizing::new(der)
}

/// A labeled key file (see [`crate::export_private_key`]).
pub fn export_private_key(key: &PrivateKey, domain: &str, selector: &str, passphrase: Option<&str>) -> Result<String> {
    owner(domain, selector)?;
    Ok(format!("SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n{}", export_pem(key, passphrase)?))
}

/// Seed-only PKCS#8 PEM, or with a passphrase PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) /
/// AES-256-CBC (16-byte IV).
fn export_pem(key: &PrivateKey, passphrase: Option<&str>) -> Result<String> {
    let der = pkcs8_der(key);
    let Some(passphrase) = passphrase else {
        return Ok(pem("PRIVATE KEY", &der));
    };
    let secret = secret(passphrase)?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    mldsa::random(&mut salt)?;
    mldsa::random(&mut iv)?;
    let mut aes_key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(secret, &salt, PBKDF2_ITERATIONS, &mut aes_key[..]);
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(&aes_key[..], &iv)
        .expect("key and IV sizes")
        .encrypt_padded_vec_mut::<Pkcs7>(&der);
    let kdf = der::seq(&[
        &der::encode_oid(PBKDF2_OID),
        &der::seq(&[
            &der::tlv(der::OCTET_STRING, &salt),
            &der::uint(&PBKDF2_ITERATIONS.to_be_bytes()),
            &der::seq(&[&der::encode_oid(HMAC_SHA256_OID), &der::tlv(der::NULL, &[])]),
        ]),
    ]);
    let scheme = der::seq(&[&der::encode_oid(AES256_CBC), &der::tlv(der::OCTET_STRING, &iv)]);
    let info = der::seq(&[
        &der::seq(&[&der::encode_oid(PBES2_OID), &der::seq(&[&kdf, &scheme])]),
        &der::tlv(der::OCTET_STRING, &ciphertext),
    ]);
    Ok(pem("ENCRYPTED PRIVATE KEY", &info))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn pem_of(der: &[u8]) -> String {
        pem("PRIVATE KEY", der)
    }

    const SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn seed_form_round_trips_for_both_algorithms() {
        let seed: [u8; 32] = hex(SEED).try_into().unwrap();
        for (name, last) in [("mldsa65", 0x12), ("mldsa87", 0x13)] {
            let key = PrivateKey::from_seed(name, &seed).unwrap();
            let text = export_pem(&key, None).unwrap();
            let der = pem_block(&text, "PRIVATE KEY").unwrap();
            assert_eq!(der.len(), 54);
            assert_eq!(der[17], last);
            assert_eq!(&der[22..], &seed);
            let loaded = load_private_key(text.as_bytes(), None).unwrap();
            assert_eq!(loaded.algorithm(), name);
            assert_eq!(loaded.seed(), seed);
            assert_eq!(loaded.public_key(), key.public_key());
        }
    }

    #[test]
    fn both_form_requires_the_matching_expanded_key() {
        let seed: [u8; 32] = hex(SEED).try_into().unwrap();
        let algorithm = Algorithm::Mldsa65;
        let expanded = mldsa::expanded_key(algorithm, &seed);
        assert_eq!(expanded.len(), 4032);
        let wrap = |expanded: &[u8]| {
            let both = der::seq(&[&der::tlv(der::OCTET_STRING, &seed), &der::tlv(der::OCTET_STRING, expanded)]);
            der::seq(&[
                &der::uint(&[0]),
                &der::seq(&[&der::encode_oid(algorithm.oid())]),
                &der::tlv(der::OCTET_STRING, &both),
            ])
        };
        let good = load_private_key(pem_of(&wrap(&expanded)).as_bytes(), None).unwrap();
        assert_eq!(good.seed(), seed);
        let mut bad = expanded.clone();
        bad[200] ^= 1;
        assert!(load_private_key(pem_of(&wrap(&bad)).as_bytes(), None).is_err());
        let expanded_only = der::seq(&[
            &der::uint(&[0]),
            &der::seq(&[&der::encode_oid(algorithm.oid())]),
            &der::tlv(der::OCTET_STRING, &der::tlv(der::OCTET_STRING, &expanded)),
        ]);
        let err = load_private_key(pem_of(&expanded_only).as_bytes(), None).unwrap_err();
        assert!(err.message().contains("Expanded-only"), "{err}");
    }

    #[test]
    fn other_algorithms_and_garbage_are_refused() {
        let ed25519 = hex("302e020100300506032b657004220420000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let err = load_private_key(pem_of(&ed25519).as_bytes(), None).unwrap_err();
        assert!(err.message().contains("ML-DSA"), "{err}");
        assert!(load_private_key(b"not a key", None).is_err());
        assert!(load_private_key(&[7u8; 32], None).is_err());
    }

    #[test]
    fn encrypted_export_round_trips() {
        let key = generate_key(Some("mldsa65")).unwrap();
        let text = export_private_key(&key, "example.org", "key1", Some("correct horse")).unwrap();
        assert!(text.starts_with("SDPP-Domain: example.org\nSDPP-Selector: key1\n\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        let loaded = load_key_file(text.as_bytes(), Some("correct horse")).unwrap();
        assert_eq!((loaded.domain.as_str(), loaded.selector.as_str()), ("example.org", "key1"));
        assert_eq!(loaded.key.seed(), key.seed());
        assert_eq!(loaded.key.algorithm(), "mldsa65");
        assert!(load_key_file(text.as_bytes(), Some("wrong")).is_err());
        assert!(load_key_file(text.as_bytes(), None).is_err());
        assert!(export_private_key(&key, "example.org", "key1", Some("")).is_err());
    }

    #[test]
    fn generate_defaults_to_mldsa87_and_rejects_unknown_names() {
        let key = generate_key(None).unwrap();
        assert_eq!(key.algorithm(), "mldsa87");
        assert_eq!(key.public_key().len(), 2592);
        assert!(generate_key(Some("ed25519")).is_err());
        assert!(PrivateKey::from_seed("mldsa44", &[0; 32]).is_err());
    }
}
