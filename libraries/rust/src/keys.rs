//! Ed25519 private keys: raw seeds and PKCS#8 PEM, optionally PBES2-encrypted.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};

use crate::core::b64;
use crate::der;
use crate::error::{Error, Result};

const ED25519_OID: &str = "1.3.101.112";
const PBES2_OID: &str = "1.2.840.113549.1.5.13";
const PBKDF2_OID: &str = "1.2.840.113549.1.5.12";
const HMAC_SHA1_OID: &str = "1.2.840.113549.2.7";
const HMAC_SHA256_OID: &str = "1.2.840.113549.2.9";
const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
/// PBKDF2 iterations used by [`export_private_key`].
pub const PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u64 = 10_000_000;

/// An Ed25519 private key (32-byte seed).
#[derive(Clone)]
pub struct PrivateKey(pub(crate) SigningKey);

impl PrivateKey {
    /// The key from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        PrivateKey(SigningKey::from_bytes(seed))
    }

    /// The 32-byte seed.
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The raw 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey(public={})", b64(&self.public_key()))
    }
}

/// A new random Ed25519 private key.
pub fn generate_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    PrivateKey::from_seed(&seed)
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

/// Loads a raw 32-byte `.seed`, an unencrypted PKCS#8 PEM (`PRIVATE KEY`) or a PBES2-encrypted PKCS#8 PEM
/// (`ENCRYPTED PRIVATE KEY`).
pub fn load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey> {
    if data.len() == 32 && !data.starts_with(b"-----") {
        return Ok(PrivateKey::from_seed(data.try_into().expect("32 bytes")));
    }
    let encrypted = data.windows(37).any(|w| w == b"-----BEGIN ENCRYPTED PRIVATE KEY-----");
    let text = std::str::from_utf8(data).map_err(|_| cannot("Could not deserialize key data"))?;
    let der = if encrypted {
        let Some(passphrase) = passphrase else {
            return Err(Error::Key("This private key is encrypted; a passphrase is required".into()));
        };
        let secret = secret(passphrase)?;
        let der = pem_block(text, "ENCRYPTED PRIVATE KEY").ok_or_else(|| cannot("Could not deserialize key data"))?;
        decrypt(&der, secret)?
    } else {
        pem_block(text, "PRIVATE KEY").ok_or_else(|| cannot("Could not deserialize key data"))?
    };
    pkcs8_seed(&der).map(|seed| PrivateKey::from_seed(&seed))
}

fn pkcs8_seed(der: &[u8]) -> Result<[u8; 32]> {
    let bad = || cannot("Could not deserialize key data");
    let info = der::parse_tag(der, der::SEQUENCE).map_err(|_| bad())?;
    let fields = info.children().map_err(|_| bad())?;
    if fields.len() < 3 {
        return Err(bad());
    }
    let version = fields[0].uint().map_err(|_| bad())?;
    if version > 1 {
        return Err(bad());
    }
    let alg = fields[1].expect(der::SEQUENCE).and_then(|t| t.children()).map_err(|_| bad())?;
    if alg.is_empty() {
        return Err(bad());
    }
    if alg[0].oid().map_err(|_| bad())? != ED25519_OID {
        return Err(Error::Key("Expected an Ed25519 private key".into()));
    }
    if alg.len() != 1 {
        return Err(bad());
    }
    let inner = fields[2].expect(der::OCTET_STRING).map_err(|_| bad())?;
    let seed = der::parse_tag(inner.value, der::OCTET_STRING).map_err(|_| bad())?;
    let seed: [u8; 32] = seed.value.try_into().map_err(|_| bad())?;
    let mut rest = &fields[3..];
    if rest.first().is_some_and(|t| t.tag == 0xa0) {
        rest = &rest[1..];
    }
    if let Some(public) = rest.first() {
        if public.tag != 0x81 || public.value.first() != Some(&0) {
            return Err(bad());
        }
        if public.value[1..] != SigningKey::from_bytes(&seed).verifying_key().to_bytes() {
            return Err(cannot("Public key does not match the private key"));
        }
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(seed)
}

fn decrypt(der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    let bad = || cannot("Could not deserialize key data");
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
    let mut key = vec![0u8; key_size];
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

fn pkcs8_der(key: &PrivateKey) -> Vec<u8> {
    let mut der = hex16("302e020100300506032b657004220420");
    der.extend_from_slice(&key.seed());
    der
}

fn hex16(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// Unencrypted PKCS#8 PEM, or PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC with a passphrase.
pub fn export_private_key(key: &PrivateKey, passphrase: Option<&str>) -> Result<String> {
    let der = pkcs8_der(key);
    let Some(passphrase) = passphrase else {
        return Ok(pem("PRIVATE KEY", &der));
    };
    let secret = secret(passphrase)?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let mut aes_key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(secret, &salt, PBKDF2_ITERATIONS, &mut aes_key);
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(&aes_key, &iv)
        .expect("key and IV sizes")
        .encrypt_padded_vec_mut::<Pkcs7>(&der);
    let kdf = der::seq(&[
        &der::encode_oid(PBKDF2_OID),
        &der::seq(&[
            &der::tlv(der::OCTET_STRING, &salt),
            &der::uint(&PBKDF2_ITERATIONS.to_be_bytes()),
            &der::seq(&[&der::encode_oid(HMAC_SHA256_OID)]),
        ]),
    ]);
    let scheme = der::seq(&[&der::encode_oid(AES256_CBC), &der::tlv(der::OCTET_STRING, &iv)]);
    let info = der::seq(&[
        &der::seq(&[&der::encode_oid(PBES2_OID), &der::seq(&[&kdf, &scheme])]),
        &der::tlv(der::OCTET_STRING, &ciphertext),
    ]);
    Ok(pem("ENCRYPTED PRIVATE KEY", &info))
}
