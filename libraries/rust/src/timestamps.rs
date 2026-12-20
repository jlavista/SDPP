//! Offline RFC 3161 operations (a port of `python/sdpp/timestamps.py` and `web/timestamps.ts`).
//! Only caller-supplied TSA roots confer trust.

use std::sync::OnceLock;

use crate::core::MAX_LINE;
use crate::der::{self, Tlv};
use crate::error::{Error, Result};
use regex::Regex;
use sha2::{Digest, Sha256, Sha384, Sha512};

const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const SHA512_OID: &str = "2.16.840.1.101.3.4.2.3";
const ML_DSA_OIDS: [&str; 3] = ["2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"];

/// The start of the reason for a token signed with ML-DSA (RFC 9882), which this library does not verify yet.
pub(crate) const UNSUPPORTED_TOKEN_ALGORITHM: &str = "Unsupported token algorithm";
const ESS_V1: &str = "1.2.840.113549.1.9.16.2.12";
const ESS_V2: &str = "1.2.840.113549.1.9.16.2.47";
const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
const ANY_EKU: &str = "2.5.29.37.0";

fn ev<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Evidence(msg.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_digest_oid(oid: &str) -> Option<Hash> {
        match oid {
            "1.3.14.3.2.26" => Some(Hash::Sha1),
            "2.16.840.1.101.3.4.2.1" => Some(Hash::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(Hash::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(Hash::Sha512),
            _ => None,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => sha1::Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigKind {
    RsaPkcs1,
    RsaPss(usize),
    Ecdsa,
}

fn parse_sha2_alg_id(t: &Tlv) -> Option<Hash> {
    if t.tag != der::SEQUENCE {
        return None;
    }
    let parts = t.children().ok()?;
    if parts.is_empty() || parts.len() > 2 {
        return None;
    }
    if parts.len() == 2 && (parts[1].tag != der::NULL || !parts[1].value.is_empty()) {
        return None;
    }
    let h = Hash::from_digest_oid(&parts[0].oid().ok()?)?;
    (h != Hash::Sha1).then_some(h)
}

/// Parses RSASSA-PSS-params strictly: SHA-2 hash, MGF1 with matching SHA-2 hash, positive salt length, trailerField=1.
fn parse_pss_params(seq: &Tlv) -> Option<(Hash, usize)> {
    if seq.tag != der::SEQUENCE {
        return None;
    }
    let fields = seq.children().ok()?;
    let mut last_tag: u8 = 0;
    let mut hash: Option<Hash> = None;
    let mut mgf_hash: Option<Hash> = None;
    let mut salt_len: usize = 20;
    for f in fields {
        if f.tag <= last_tag {
            return None;
        }
        last_tag = f.tag;
        match f.tag {
            0xA0 => {
                let inner = der::parse(f.value).ok()?;
                hash = Some(parse_sha2_alg_id(&inner)?);
            }
            0xA1 => {
                let mgf = der::parse_tag(f.value, der::SEQUENCE).ok()?;
                let mp = mgf.children().ok()?;
                if mp.len() != 2 || mp[0].oid().ok()?.as_str() != MGF1 {
                    return None;
                }
                mgf_hash = Some(parse_sha2_alg_id(&mp[1])?);
            }
            0xA2 => {
                let t = der::parse(f.value).ok()?;
                if t.tag != der::INTEGER {
                    return None;
                }
                let s = t.uint().ok()?;
                if s == 0 || s > 65536 {
                    return None;
                }
                salt_len = s as usize;
            }
            0xA3 => {
                let t = der::parse(f.value).ok()?;
                if t.tag != der::INTEGER || t.uint().ok()? != 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let h = hash?;
    if mgf_hash != Some(h) {
        return None;
    }
    Some((h, salt_len))
}

/// (signature scheme, hash) of an AlgorithmIdentifier TLV.
fn parse_sig_algorithm(alg: &Tlv) -> Option<(SigKind, Option<Hash>)> {
    if alg.tag != der::SEQUENCE {
        return None;
    }
    let parts = alg.children().ok()?;
    if parts.is_empty() || parts.len() > 2 {
        return None;
    }
    let oid = parts[0].oid().ok()?;
    if oid == RSA_PSS {
        let params = parts.get(1)?;
        let (h, salt_len) = parse_pss_params(params)?;
        return Some((SigKind::RsaPss(salt_len), Some(h)));
    }
    Some(match oid.as_str() {
        RSA_ENCRYPTION => (SigKind::RsaPkcs1, None),
        "1.2.840.113549.1.1.5" => (SigKind::RsaPkcs1, Some(Hash::Sha1)),
        "1.2.840.113549.1.1.11" => (SigKind::RsaPkcs1, Some(Hash::Sha256)),
        "1.2.840.113549.1.1.12" => (SigKind::RsaPkcs1, Some(Hash::Sha384)),
        "1.2.840.113549.1.1.13" => (SigKind::RsaPkcs1, Some(Hash::Sha512)),
        "1.2.840.10045.4.1" => (SigKind::Ecdsa, Some(Hash::Sha1)),
        "1.2.840.10045.4.3.2" => (SigKind::Ecdsa, Some(Hash::Sha256)),
        "1.2.840.10045.4.3.3" => (SigKind::Ecdsa, Some(Hash::Sha384)),
        "1.2.840.10045.4.3.4" => (SigKind::Ecdsa, Some(Hash::Sha512)),
        _ => return None,
    })
}

fn bit_string<'a>(t: &Tlv<'a>) -> Result<&'a [u8]> {
    if t.tag != der::BIT_STRING || t.value.is_empty() || t.value[0] > 7 {
        return ev("Invalid or trailing ASN.1 data");
    }
    Ok(&t.value[1..])
}

fn alg_oid(t: &Tlv) -> Result<String> {
    let parts = t.children()?;
    if t.tag != der::SEQUENCE || parts.is_empty() || parts.len() > 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    parts[0].oid()
}

/// Verifies `sig` over `msg` with a SubjectPublicKeyInfo; `hash` is the digest algorithm.
fn verify_with_spki(spki: &Tlv, kind: SigKind, hash: Hash, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(parts) = spki.children() else { return false };
    if parts.len() != 2 {
        return false;
    }
    let Ok(alg) = parts[0].children() else { return false };
    let Some(Ok(key_oid)) = alg.first().map(Tlv::oid) else { return false };
    let Ok(key) = bit_string(&parts[1]) else { return false };
    let digest = hash.digest(msg);
    match (kind, key_oid.as_str()) {
        (SigKind::RsaPkcs1, RSA_ENCRYPTION) => {
            let Some((n, e)) = rsa_parts(key) else { return false };
            let Ok(pk) = rsa::RsaPublicKey::new_with_max_size(
                rsa::BigUint::from_bytes_be(&n),
                rsa::BigUint::from_bytes_be(&e),
                16384,
            ) else {
                return false;
            };
            let scheme = match hash {
                Hash::Sha1 => rsa::Pkcs1v15Sign::new::<sha1::Sha1>(),
                Hash::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
            };
            pk.verify(scheme, &digest, sig).is_ok()
        }
        (SigKind::RsaPss(salt_len), RSA_ENCRYPTION | RSA_PSS) => {
            if key_oid == RSA_PSS {
                if let Some(params) = alg.get(1) {
                    let Some((kh, ks)) = parse_pss_params(params) else { return false };
                    if kh != hash || salt_len < ks {
                        return false;
                    }
                }
            }
            let Some((n, e)) = rsa_parts(key) else { return false };
            let Ok(pk) = rsa::RsaPublicKey::new_with_max_size(
                rsa::BigUint::from_bytes_be(&n),
                rsa::BigUint::from_bytes_be(&e),
                16384,
            ) else {
                return false;
            };
            let scheme = match hash {
                Hash::Sha256 => rsa::Pss::new_with_salt::<Sha256>(salt_len),
                Hash::Sha384 => rsa::Pss::new_with_salt::<Sha384>(salt_len),
                Hash::Sha512 => rsa::Pss::new_with_salt::<Sha512>(salt_len),
                Hash::Sha1 => return false,
            };
            pk.verify(scheme, &digest, sig).is_ok()
        }
        (SigKind::Ecdsa, EC_PUBLIC_KEY) => {
            let Some(Ok(curve)) = alg.get(1).map(Tlv::oid) else { return false };
            verify_ecdsa(&curve, key, &digest, sig)
        }
        _ => false,
    }
}

pub(crate) fn rsa_parts(key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let seq = der::parse_tag(key, der::SEQUENCE).ok()?;
    let parts = seq.children().ok()?;
    if parts.len() != 2 || parts[0].tag != der::INTEGER || parts[1].tag != der::INTEGER {
        return None;
    }
    let n = der::integer_bytes(parts[0].value).ok()?;
    let e = der::integer_bytes(parts[1].value).ok()?;
    if n[0] & 0x80 != 0 || e[0] & 0x80 != 0 {
        return None;
    }
    Some((n.to_vec(), e.to_vec()))
}

fn verify_ecdsa(curve: &str, point: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use ecdsa::signature::hazmat::PrehashVerifier;
    match curve {
        "1.2.840.10045.3.1.7" => {
            let (Ok(k), Ok(s)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(point), p256::ecdsa::Signature::from_der(sig))
            else {
                return false;
            };
            k.verify_prehash(digest, &s).is_ok()
        }
        "1.3.132.0.34" => {
            let (Ok(k), Ok(s)) = (p384::ecdsa::VerifyingKey::from_sec1_bytes(point), p384::ecdsa::Signature::from_der(sig))
            else {
                return false;
            };
            k.verify_prehash(digest, &s).is_ok()
        }
        "1.3.132.0.35" => {
            let (Ok(k), Ok(s)) = (p521::ecdsa::VerifyingKey::from_sec1_bytes(point), p521::ecdsa::Signature::from_der(sig))
            else {
                return false;
            };
            k.verify_prehash(digest, &s).is_ok()
        }
        _ => false,
    }
}

// --- Certificates ------------------------------------------------------------

#[derive(Debug, Clone)]
struct Extension<'a> {
    oid: String,
    critical: bool,
    value: &'a [u8],
}

#[derive(Debug, Clone)]
struct Cert<'a> {
    raw: &'a [u8],
    tbs: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    subject_value: &'a [u8],
    not_before: (i64, u32),
    not_after: (i64, u32),
    spki: Tlv<'a>,
    sig_alg: String,
    sig_alg_tlv: Tlv<'a>,
    signature: &'a [u8],
    extensions: Vec<Extension<'a>>,
}

impl<'a> Cert<'a> {
    fn parse(raw: &'a [u8]) -> Result<Cert<'a>> {
        let top = der::parse_tag(raw, der::SEQUENCE)?;
        let parts = top.children()?;
        if parts.len() != 3 || parts[0].tag != der::SEQUENCE {
            return ev("Invalid or trailing ASN.1 data");
        }
        let sig_alg_tlv = parts[1];
        let sig_alg = alg_oid(&sig_alg_tlv)?;
        let signature = bit_string(&parts[2])?;
        let mut f = parts[0].children()?.into_iter().peekable();
        if f.peek().is_some_and(|t| t.tag == 0xA0) {
            f.next();
        }
        let mut next = || f.next().ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()));
        let serial_t = next()?.expect(der::INTEGER)?;
        let serial = der::integer_bytes(serial_t.value)?;
        let tbs_alg = next()?.expect(der::SEQUENCE)?;
        if tbs_alg.raw != sig_alg_tlv.raw {
            return ev("Certificate signatureAlgorithm does not match tbsCertificate.signature");
        }
        let issuer = next()?.expect(der::SEQUENCE)?;
        let validity = next()?.expect(der::SEQUENCE)?.children()?;
        if validity.len() != 2 {
            return ev("Invalid or trailing ASN.1 data");
        }
        let subject = next()?.expect(der::SEQUENCE)?;
        let spki = next()?.expect(der::SEQUENCE)?;
        let mut extensions = vec![];
        for t in f {
            if t.tag == 0xA3 {
                let list = der::parse_tag(t.value, der::SEQUENCE)?;
                for ext in list.children()? {
                    let e = ext.expect(der::SEQUENCE)?.children()?;
                    let (oid, critical, value) = match e.len() {
                        2 => (e[0].oid()?, false, e[1].expect(der::OCTET_STRING)?.value),
                        3 => (e[0].oid()?, e[1].boolean()?, e[2].expect(der::OCTET_STRING)?.value),
                        _ => return ev("Invalid or trailing ASN.1 data"),
                    };
                    extensions.push(Extension { oid, critical, value });
                }
            }
        }
        Ok(Cert {
            raw,
            tbs: parts[0].raw,
            serial,
            issuer: issuer.raw,
            subject: subject.raw,
            subject_value: subject.value,
            not_before: der::time(&validity[0])?,
            not_after: der::time(&validity[1])?,
            spki,
            sig_alg,
            sig_alg_tlv,
            signature,
            extensions,
        })
    }

    fn ext(&self, oid: &str) -> Option<&Extension<'a>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    fn valid_at(&self, t: (i64, u32)) -> bool {
        self.not_before <= t && t <= self.not_after
    }

    /// Whether `self` signed `child` (with a SHA-2 signature algorithm).
    fn signed(&self, child: &Cert) -> bool {
        if child.issuer != self.subject {
            return false;
        }
        match parse_sig_algorithm(&child.sig_alg_tlv) {
            Some((kind, Some(hash))) if hash != Hash::Sha1 => {
                verify_with_spki(&self.spki, kind, hash, child.tbs, child.signature)
            }
            _ => false,
        }
    }

    fn strong_key(&self) -> bool {
        let Ok(parts) = self.spki.children() else { return false };
        let Some(Ok(alg)) = parts.first().map(Tlv::children) else { return false };
        let Some(Ok(oid)) = alg.first().map(Tlv::oid) else { return false };
        match oid.as_str() {
            EC_PUBLIC_KEY => matches!(
                alg.get(1).map(Tlv::oid),
                Some(Ok(c)) if ["1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"].contains(&c.as_str())
            ),
            RSA_ENCRYPTION | RSA_PSS => {
                let Some(Ok(key)) = parts.get(1).map(bit_string) else { return false };
                let Some((n, _)) = rsa_parts(key) else { return false };
                let n: Vec<u8> = n.into_iter().skip_while(|b| *b == 0).collect();
                !n.is_empty() && (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize) >= 2048
            }
            _ => false,
        }
    }

    fn is_ca(&self) -> (bool, Option<u64>) {
        let Some(bc) = self.ext("2.5.29.19") else { return (false, None) };
        let Ok(seq) = der::parse_tag(bc.value, der::SEQUENCE) else { return (false, None) };
        let Ok(parts) = seq.children() else { return (false, None) };
        let ca = parts.first().and_then(|t| t.boolean().ok()).unwrap_or(false);
        let len = parts.iter().find(|t| t.tag == der::INTEGER).and_then(|t| t.uint().ok());
        (ca, len)
    }

    /// The first key-usage byte, if the extension is present.
    fn key_usage(&self) -> Option<Option<u8>> {
        let ku = self.ext("2.5.29.15")?;
        let Ok(t) = der::parse(ku.value) else { return Some(None) };
        Some(bit_string(&t).ok().map(|b| b.first().copied().unwrap_or(0)))
    }

    /// If an intermediate CA carries extKeyUsage (critical or non-critical), every instance must permit timeStamping.
    fn intermediate_eku_ok(&self) -> bool {
        for ext in self.extensions.iter().filter(|e| e.oid == "2.5.29.37") {
            let Ok(seq) = der::parse_tag(ext.value, der::SEQUENCE) else { return false };
            let Ok(oids) = seq.children() else { return false };
            let mut allowed = false;
            for t in oids {
                let Ok(oid) = t.oid() else { return false };
                if oid == EKU_TIME_STAMPING || oid == ANY_EKU {
                    allowed = true;
                }
            }
            if !allowed {
                return false;
            }
        }
        true
    }
}

const KNOWN_EXTENSIONS: [&str; 12] = [
    "2.5.29.14",
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.18",
    "2.5.29.19",
    "2.5.29.31",
    "2.5.29.32",
    "2.5.29.35",
    "2.5.29.37",
    "2.5.29.46",
    "1.3.6.1.5.5.7.1.1",
    "1.3.6.1.5.5.7.1.11",
];

/// Parsed TSA trust anchors (DER certificates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaRoots {
    certs: Vec<Vec<u8>>,
    built_in: bool,
}

impl TsaRoots {
    pub(crate) fn public() -> Result<Self> {
        let mut roots = load_roots(crate::PUBLIC_TSA_ROOTS_PEM.as_bytes())?;
        roots.built_in = true;
        Ok(roots)
    }

    /// The DER encodings of the root certificates.
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certs
    }
}

/// Parses a PEM bundle of TSA root certificates (error if empty).
pub fn load_roots(pem: &[u8]) -> Result<TsaRoots> {
    let empty = || Error::InvalidArgument("Supply at least one independently trusted TSA CA certificate in PEM format".into());
    let text = std::str::from_utf8(pem).map_err(|_| empty())?;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = vec![];
    let mut rest = text;
    while let Some(i) = rest.find(BEGIN) {
        let body = &rest[i + BEGIN.len()..];
        let Some(j) = body.find(END) else {
            return Err(Error::InvalidArgument("Unable to load PEM file: missing END CERTIFICATE".into()));
        };
        let b64: String = body[..j].chars().filter(|c| !c.is_whitespace()).collect();
        use base64::Engine;
        let der_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| Error::InvalidArgument("Unable to load PEM file: invalid Base64".into()))?;
        Cert::parse(&der_bytes).map_err(|e| Error::InvalidArgument(format!("Unable to load certificate: {e}")))?;
        certs.push(der_bytes);
        rest = &body[j + END.len()..];
    }
    if certs.is_empty() {
        return Err(empty());
    }
    Ok(TsaRoots { certs, built_in: false })
}

/// A DER RFC 3161 TimeStampReq for `target` (SHA-512 imprint, random 128-bit nonce, certReq true).
pub fn request(target: &[u8]) -> Result<Vec<u8>> {
    if target.is_empty() {
        return Err(Error::InvalidArgument("Nothing to timestamp".into()));
    }
    let mut nonce = [0u8; 16];
    crate::mldsa::random(&mut nonce)?;
    Ok(request_with_nonce(target, &nonce))
}

pub(crate) fn request_with_nonce(target: &[u8], nonce: &[u8]) -> Vec<u8> {
    let alg = der::seq(&[&der::encode_oid(SHA512_OID), &[der::NULL, 0]]);
    let imprint = der::seq(&[&alg, &der::tlv(der::OCTET_STRING, &Sha512::digest(target))]);
    der::seq(&[&[2, 1, 1], &imprint, &der::uint(nonce), &[der::BOOLEAN, 1, 0xff]])
}

/// The SHA-512 message imprint of a token (an error for anything but a version 1 TSTInfo with a SHA-512 imprint).
pub(crate) fn imprint(raw: &[u8]) -> Result<Vec<u8>> {
    Ok(parse_token(raw)?.info.imprint.to_vec())
}

struct Info<'a> {
    imprint: &'a [u8],
    gen_time: (i64, u32),
    /// The `genTime` content octets, for the full-precision upper bound.
    gen_raw: &'a [u8],
    accuracy: Option<Tlv<'a>>,
    policy: &'a [u8],
    nonce: Option<&'a [u8]>,
    tsa: Option<Tlv<'a>>,
}

struct Token<'a> {
    certificates: Vec<&'a [u8]>,
    signer: Tlv<'a>,
    signer_count: usize,
    econtent: &'a [u8],
    info: Info<'a>,
}

fn parse_token(raw: &[u8]) -> Result<Token<'_>> {
    let ci = der::parse_tag(raw, der::SEQUENCE)?.children()?;
    if ci.len() != 2 || ci[0].oid()? != SIGNED_DATA || ci[1].tag != 0xA0 {
        return ev("Expected a CMS SignedData timestamp token");
    }
    let sd = der::parse_tag(ci[1].value, der::SEQUENCE)?.children()?;
    if sd.len() < 4 {
        return ev("Invalid or trailing ASN.1 data");
    }
    sd[0].uint()?;
    sd[1].expect(der::SET)?;
    let enc = sd[2].expect(der::SEQUENCE)?.children()?;
    let content_type = enc.first().map(Tlv::oid).transpose()?;
    let econtent = match enc.get(1) {
        Some(t) if t.tag == 0xA0 => Some(der::parse_tag(t.value, der::OCTET_STRING)?.value),
        _ => None,
    };
    if content_type.as_deref() != Some(TST_INFO) || econtent.map_or(true, <[u8]>::is_empty) || enc.len() > 2 {
        return ev("Token does not contain TSTInfo");
    }
    let econtent = econtent.expect("checked");
    let mut certificates = vec![];
    let mut signer_infos = None;
    for t in &sd[3..] {
        match t.tag {
            0xA0 => {
                for c in t.children()? {
                    if c.tag == der::SEQUENCE {
                        certificates.push(c.raw);
                    }
                }
            }
            0xA1 => {}
            der::SET if signer_infos.is_none() => signer_infos = Some(t.children()?),
            _ => return ev("Invalid or trailing ASN.1 data"),
        }
    }
    let signers = signer_infos.ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()))?;
    let Some(signer) = signers.first().copied() else {
        return ev("Exactly one SignerInfo is required");
    };
    let info = parse_info(econtent)?;
    Ok(Token { certificates, signer, signer_count: signers.len(), econtent, info })
}

fn parse_info(econtent: &[u8]) -> Result<Info<'_>> {
    let f = der::parse_tag(econtent, der::SEQUENCE)?.children()?;
    if f.len() < 5 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let version = f[0].uint()?;
    f[1].oid()?;
    let mi = f[2].expect(der::SEQUENCE)?.children()?;
    if mi.len() != 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let hash_alg = alg_oid(&mi[0])?;
    let imprint = mi[1].expect(der::OCTET_STRING)?.value;
    der::integer_bytes(f[3].expect(der::INTEGER)?.value)?;
    let gen = f[4].expect(der::GENERALIZED_TIME)?;
    let gen_time = der::time(&gen)?;
    let mut accuracy = None;
    let mut nonce = None;
    let mut tsa = None;
    let mut critical = false;
    let mut stage = 0;
    for t in &f[5..] {
        let order = match t.tag {
            der::SEQUENCE => 1,
            der::BOOLEAN => 2,
            der::INTEGER => 3,
            0xA0 => 4,
            0xA1 => 5,
            _ => return ev("Invalid or trailing ASN.1 data"),
        };
        if order <= stage {
            return ev("Invalid or trailing ASN.1 data");
        }
        stage = order;
        match order {
            1 => accuracy = Some(*t),
            2 => {
                t.boolean()?;
            }
            3 => nonce = Some(der::integer_bytes(t.value)?),
            4 => tsa = Some(der::parse(t.value)?),
            5 => {
                for ext in t.children()? {
                    let e = ext.expect(der::SEQUENCE)?.children()?;
                    if e.len() == 3 && e[1].boolean()? {
                        critical = true;
                    }
                }
            }
            _ => {}
        }
    }
    if version != 1 || hash_alg != SHA512_OID {
        return ev("Expected version 1 TSTInfo with a SHA-512 imprint");
    }
    if critical {
        return ev("Unsupported critical TSTInfo extension");
    }
    Ok(Info { imprint, gen_time, gen_raw: gen.value, accuracy, policy: f[1].raw, nonce, tsa })
}

/// The largest upper bound, 9999-12-31T23:59:59.999999Z, in Unix microseconds.
const LATEST_MICROS: i128 = 253_402_300_799_999_999;

/// `T_high` = `genTime` + accuracy in Unix microseconds at full precision (fractions finer than a microsecond round
/// up), or `None` when the token omits accuracy (`timestamps._upper_bound`).
pub(crate) fn upper_bound(raw: &[u8]) -> Result<Option<i128>> {
    info_upper_bound(&parse_token(raw)?.info)
}

fn info_upper_bound(info: &Info) -> Result<Option<i128>> {
    Ok(time_bounds(info)?.map(|(upper, _)| upper))
}

fn time_bounds(info: &Info) -> Result<Option<(i128, i64)>> {
    static GEN_TIME_FORM: OnceLock<Regex> = OnceLock::new();
    let Some(accuracy) = info.accuracy else { return Ok(None) };
    // seconds INTEGER, millis [0] INTEGER (1..999), micros [1] INTEGER (1..999), each optional, in this order.
    let mut parts = [0i128; 3];
    let mut next = 0;
    for t in accuracy.children()? {
        let index = match t.tag {
            der::INTEGER => 0,
            0x80 => 1,
            0x81 => 2,
            _ => return ev("Invalid TSTInfo accuracy"),
        };
        if index < next {
            return ev("Invalid TSTInfo accuracy");
        }
        next = index + 1;
        let value = i128::from(Tlv { tag: der::INTEGER, ..t }.uint()?);
        if index > 0 && !(1..=999).contains(&value) {
            return ev("Invalid TSTInfo accuracy");
        }
        parts[index] = value;
    }
    let form = GEN_TIME_FORM.get_or_init(|| Regex::new(r"\A[0-9]{14}(?:\.([0-9]*[1-9]))?Z\z").expect("valid regex"));
    let text = std::str::from_utf8(info.gen_raw).unwrap_or("");
    let Some(caps) = form.captures(text) else {
        return ev("genTime is not in the RFC 3161 form YYYYMMDDhhmmss[.f]Z");
    };
    let fraction = caps.get(1).map_or("", |m| m.as_str());
    let (head, rest) = fraction.split_at(fraction.len().min(6));
    let micros: i128 = format!("{head:0<6}").parse().map_err(|_| Error::Evidence("Unusable genTime".into()))?;
    let exact = i128::from(info.gen_time.0) * 1_000_000 + micros + i128::from(rest.bytes().any(|c| c != b'0'));
    let upper = exact + parts[0] * 1_000_000 + parts[1] * 1_000 + parts[2];
    if upper > LATEST_MICROS {
        return ev("Unusable genTime or accuracy: out of range");
    }
    Ok(Some((upper, (upper - exact) as i64)))
}

struct Attr<'a> {
    oid: String,
    values: Vec<Tlv<'a>>,
}

/// A validated RFC 3161 token (`verifyTimestamp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampProof {
    /// `genTime` in Unix seconds.
    pub time: i64,
    /// The TSA certificate subject.
    pub authority: String,
    /// The earliest certificate `notAfter` in the validated path, in Unix seconds.
    pub not_after: i64,
    /// SHA-256 of the accepted path's trust anchor DER, in lowercase hex.
    pub anchor_sha256: String,
    pub trust_source: &'static str,
    pub trust_version: Option<&'static str>,
}

/// An accepted timestamp with its one-based token number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampEvidence {
    pub token: usize,
    pub renewal: bool,
    pub time: i64,
    pub authority: String,
    pub anchor_sha256: String,
    pub trust_source: &'static str,
    pub trust_version: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedTimestamp {
    pub proof: TimestampProof,
    pub gen_time: (i64, u32),
    pub accuracy_us: Option<i64>,
}

/// Validates one token with sub-second `genTime` preserved for renewal monotonicity checks.
pub(crate) fn validate_precise(roots: &TsaRoots, raw: &[u8], target: &[u8]) -> Result<ValidatedTimestamp> {
    validate_inner(roots, raw, target).map_err(|e| match e {
        Error::Evidence(m) if m == "Invalid or trailing ASN.1 data" => {
            Error::Evidence(format!("Unusable RFC 3161 evidence: {m}"))
        }
        e => e,
    })
}

/// Validates one token whose imprint must be SHA-512 of `target` (the decoded signature for a direct token, the
/// decoded preceding token for a renewal).
pub fn validate(roots: &TsaRoots, raw: &[u8], target: &[u8]) -> Result<TimestampProof> {
    validate_precise(roots, raw, target).map(|v| v.proof)
}

fn is_ml_dsa_key(spki: &Tlv) -> bool {
    let Ok(parts) = spki.children() else { return false };
    let Some(Ok(alg)) = parts.first().map(Tlv::children) else { return false };
    matches!(alg.first().map(Tlv::oid), Some(Ok(oid)) if ML_DSA_OIDS.contains(&oid.as_str()))
}

fn unsupported_token() -> Error {
    Error::Evidence(format!("{UNSUPPORTED_TOKEN_ALGORITHM} (ML-DSA, RFC 9882): no trusted time"))
}

fn validate_inner(roots: &TsaRoots, raw: &[u8], target: &[u8]) -> Result<ValidatedTimestamp> {
    if raw.is_empty() || raw.len() > MAX_LINE || target.is_empty() {
        return ev("Unexpected token or target size");
    }
    let token = parse_token(raw)?;
    let info = &token.info;
    if info.imprint != Sha512::digest(target).as_slice() {
        return ev("Timestamp imprint does not match the SDPP signature or the preceding token");
    }
    if token.signer_count != 1 {
        return ev("Unusable RFC 3161 evidence: exactly one SignerInfo is required");
    }

    // SignerInfo
    let si = token.signer.expect(der::SEQUENCE)?.children()?;
    if si.len() < 5 {
        return ev("Invalid or trailing ASN.1 data");
    }
    si[0].uint()?;
    let sid = si[1];
    let digest_alg = alg_oid(&si[2])?;
    let Some(attrs_t) = si.get(3).filter(|t| t.tag == 0xA0).copied() else {
        return ev("Unusable RFC 3161 evidence: missing signed attributes");
    };
    let sig_alg_tlv = si[4];
    let sig_alg = alg_oid(&sig_alg_tlv)?;
    if ML_DSA_OIDS.contains(&sig_alg.as_str()) {
        return Err(unsupported_token());
    }
    let sig_value = si.get(5).ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()))?.expect(der::OCTET_STRING)?.value;
    let mut attrs = vec![];
    for a in attrs_t.children()? {
        let p = a.expect(der::SEQUENCE)?.children()?;
        if p.len() != 2 {
            return ev("Invalid or trailing ASN.1 data");
        }
        attrs.push(Attr { oid: p[0].oid()?, values: p[1].expect(der::SET)?.children()? });
    }
    let ess: Vec<&Attr> = attrs.iter().filter(|a| a.oid == ESS_V1 || a.oid == ESS_V2).collect();
    let distinct: std::collections::HashSet<&str> = ess.iter().map(|a| a.oid.as_str()).collect();
    if ess.is_empty() || distinct.len() != ess.len() {
        return ev("Missing or repeated signing-certificate attribute");
    }
    let moment = info.gen_time;

    // CMS signature, signer certificate and path (pyhanko's validate_tst_signed_data).
    let untrusted = || Error::Evidence("TSA signature or certification path did not validate".into());
    let certs: Vec<Cert> = token.certificates.iter().filter_map(|c| Cert::parse(c).ok()).collect();
    let root_certs: Vec<Cert> = roots.certs.iter().filter_map(|c| Cert::parse(c).ok()).collect();
    let leaf = find_signer(&sid, &certs, &root_certs).ok_or_else(untrusted)?;
    if is_ml_dsa_key(&leaf.spki) {
        return Err(unsupported_token());
    }
    let hash = Hash::from_digest_oid(&digest_alg).filter(|h| *h != Hash::Sha1).ok_or_else(untrusted)?;
    let kind = match parse_sig_algorithm(&sig_alg_tlv) {
        Some((kind, None)) => kind,
        Some((kind, Some(h))) if h == hash => kind,
        _ => return Err(untrusted()),
    };
    let unique = |oid: &str| -> Option<&Tlv> {
        let m: Vec<&Attr> = attrs.iter().filter(|a| a.oid == oid).collect();
        (m.len() == 1 && m[0].values.len() == 1).then(|| &m[0].values[0])
    };
    let content_type_ok = unique(CONTENT_TYPE).is_some_and(|t| t.oid().ok().as_deref() == Some(TST_INFO));
    let digest_ok = unique(MESSAGE_DIGEST)
        .is_some_and(|t| t.tag == der::OCTET_STRING && t.value == hash.digest(token.econtent).as_slice());
    let mut signed_attrs = attrs_t.raw.to_vec();
    signed_attrs[0] = der::SET;
    if !content_type_ok || !digest_ok || !verify_with_spki(&leaf.spki, kind, hash, &signed_attrs, sig_value) {
        return Err(untrusted());
    }
    let path = build_path(&leaf, &certs, &root_certs, moment).ok_or_else(|| {
        let ml_dsa = certs.iter().chain(&root_certs).any(|c| ML_DSA_OIDS.contains(&c.sig_alg.as_str()) || is_ml_dsa_key(&c.spki));
        if ml_dsa { unsupported_token() } else { untrusted() }
    })?;

    // SDPP's additional TSA checks.
    let eku_ok = leaf.ext("2.5.29.37").is_some_and(|e| {
        e.critical
            && der::parse_tag(e.value, der::SEQUENCE)
                .and_then(|s| s.children())
                .is_ok_and(|p| p.len() == 1 && p[0].oid().ok().as_deref() == Some(EKU_TIME_STAMPING))
    });
    if !eku_ok {
        return ev("TSA signer must have critical, exclusive timestamp-signing EKU");
    }
    if let Some(usage) = leaf.key_usage() {
        if usage.map_or(true, |b| b & 0xC0 == 0) {
            return ev("TSA key usage does not permit signing");
        }
    }
    if let Some(name) = &info.tsa {
        if !tsa_name_matches(name, &leaf) {
            return ev("TSA name does not identify signer");
        }
    }
    if path.iter().any(|c| !c.valid_at(moment)) {
        return ev("TSA certificate path not valid at genTime");
    }
    for attr in &ess {
        if attr.values.len() != 1 {
            return ev("Invalid signing-certificate attribute");
        }
        let ids = ess_ids(&attr.values[0], attr.oid == ESS_V2)?;
        let ok = !ids.is_empty()
            && ess_matches(&ids[0], &leaf)
            && ids[1..].iter().all(|id| path.iter().any(|c| ess_matches(id, c)));
        if !ok {
            return ev("Signing-certificate identifier does not match TSA path");
        }
    }
    let not_after = path.iter().map(|c| c.not_after.0).min().unwrap_or(leaf.not_after.0);
    let anchor = path.last().ok_or_else(untrusted)?;
    Ok(ValidatedTimestamp {
        proof: TimestampProof {
            time: moment.0,
            authority: human_friendly(leaf.subject_value)?,
            not_after,
            anchor_sha256: format!("{:x}", Sha256::digest(anchor.raw)),
            trust_source: if roots.built_in { "built-in" } else { "user-supplied" },
            trust_version: roots.built_in.then_some(crate::PUBLIC_TSA_ROOTS_VERSION),
        },
        gen_time: moment,
        accuracy_us: time_bounds(info)?.map(|(_, us)| us),
    })
}

fn find_signer<'a>(sid: &Tlv, certs: &[Cert<'a>], roots: &[Cert<'a>]) -> Option<Cert<'a>> {
    let all = certs.iter().chain(roots.iter());
    if sid.tag == der::SEQUENCE {
        let p = sid.children().ok()?;
        if p.len() != 2 || p[1].tag != der::INTEGER {
            return None;
        }
        let serial = der::integer_bytes(p[1].value).ok()?;
        all.into_iter().find(|c| c.issuer == p[0].raw && c.serial == serial).cloned()
    } else if sid.tag == 0x80 {
        all.into_iter()
            .find(|c| {
                c.ext("2.5.29.14").is_some_and(|e| der::parse_tag(e.value, der::OCTET_STRING).is_ok_and(|k| k.value == sid.value))
            })
            .cloned()
    } else {
        None
    }
}

fn unknown_critical(c: &Cert) -> bool {
    c.extensions.iter().any(|e| e.critical && !KNOWN_EXTENSIONS.contains(&e.oid.as_str()))
}

/// Builds and validates a path from `leaf` to one of `roots` at `moment` (root last).
fn build_path<'a>(leaf: &Cert<'a>, pool: &[Cert<'a>], roots: &[Cert<'a>], moment: (i64, u32)) -> Option<Vec<Cert<'a>>> {
    fn walk<'a>(
        path: &mut Vec<Cert<'a>>,
        pool: &[Cert<'a>],
        roots: &[Cert<'a>],
        moment: (i64, u32),
        remaining: &mut usize,
    ) -> Option<Vec<Cert<'a>>> {
        let cur = path.last().expect("non-empty").clone();
        if roots.iter().any(|r| r.raw == cur.raw) {
            return finish(path);
        }
        if path.len() > 10 || unknown_critical(&cur) || !cur.valid_at(moment) {
            return None;
        }
        if path.len() > 1 {
            let (ca, _) = cur.is_ca();
            if !ca
                || cur.key_usage().is_some_and(|u| u.map_or(true, |b| b & 0x04 == 0))
                || !cur.intermediate_eku_ok()
            {
                return None;
            }
        }
        for r in roots {
            *remaining = remaining.checked_sub(1)?;
            if r.signed(&cur) {
                path.push(r.clone());
                if let Some(p) = finish(path) {
                    return Some(p);
                }
                path.pop();
            }
        }
        for c in pool {
            *remaining = remaining.checked_sub(1)?;
            if path.iter().any(|p| p.raw == c.raw) || !c.signed(&cur) {
                continue;
            }
            path.push(c.clone());
            if let Some(p) = walk(path, pool, roots, moment, remaining) {
                return Some(p);
            }
            path.pop();
        }
        None
    }
    fn finish<'a>(path: &[Cert<'a>]) -> Option<Vec<Cert<'a>>> {
        if path.iter().any(unknown_critical) {
            return None;
        }
        // pathLenConstraint: the number of intermediates below each CA.
        let n = path.len();
        for (i, c) in path.iter().enumerate().skip(1) {
            if let (_, Some(max)) = c.is_ca() {
                let below = i.saturating_sub(1) as u64;
                if i < n - 1 && below > max {
                    return None;
                }
            }
        }
        path.iter().all(Cert::strong_key).then(|| path.to_vec())
    }
    let mut path = vec![leaf.clone()];
    let mut remaining = 512;
    walk(&mut path, pool, roots, moment, &mut remaining)
}

fn tsa_name_matches(name: &Tlv, leaf: &Cert) -> bool {
    if name.tag == 0xA4 && der::parse(name.value).is_ok_and(|n| n.raw == leaf.subject) {
        return true;
    }
    let Some(san) = leaf.ext("2.5.29.17") else { return false };
    let Ok(list) = der::parse_tag(san.value, der::SEQUENCE).and_then(|s| s.children()) else { return false };
    list.iter().any(|g| g.raw == name.raw)
}

struct EssId<'a> {
    hash: Option<Hash>,
    cert_hash: &'a [u8],
    issuer_serial: Option<(Vec<Tlv<'a>>, &'a [u8])>,
}

fn ess_ids<'a>(value: &Tlv<'a>, v2: bool) -> Result<Vec<EssId<'a>>> {
    let fields = value.expect(der::SEQUENCE)?.children()?;
    if fields.is_empty() || fields.len() > 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let mut out = vec![];
    for r in fields[0].expect(der::SEQUENCE)?.children()? {
        let mut parts = r.expect(der::SEQUENCE)?.children()?.into_iter().peekable();
        let mut hash = Some(if v2 { Hash::Sha256 } else { Hash::Sha1 });
        if v2 && parts.peek().is_some_and(|t| t.tag == der::SEQUENCE) {
            let alg = parts.next().expect("peeked");
            hash = Hash::from_digest_oid(&alg_oid(&alg)?);
        }
        let cert_hash = parts.next().ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()))?.expect(der::OCTET_STRING)?.value;
        let issuer_serial = match parts.next() {
            Some(is) => {
                let p = is.expect(der::SEQUENCE)?.children()?;
                if p.len() < 2 || p[1].tag != der::INTEGER {
                    return ev("Invalid or trailing ASN.1 data");
                }
                Some((p[0].expect(der::SEQUENCE)?.children()?, der::integer_bytes(p[1].value)?))
            }
            None => None,
        };
        if parts.next().is_some() {
            return ev("Invalid or trailing ASN.1 data");
        }
        out.push(EssId { hash, cert_hash, issuer_serial });
    }
    Ok(out)
}

fn ess_matches(id: &EssId, cert: &Cert) -> bool {
    let Some(hash) = id.hash else { return false };
    if hash.digest(cert.raw) != id.cert_hash {
        return false;
    }
    match &id.issuer_serial {
        None => true,
        Some((names, serial)) => {
            *serial == cert.serial
                && names.iter().any(|n| n.tag == 0xA4 && der::parse(n.value).is_ok_and(|x| x.raw == cert.issuer))
        }
    }
}

// --- Name display (asn1crypto's Name.human_friendly) ------------------------

fn attribute_label(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "Common Name",
        "2.5.4.4" => "Surname",
        "2.5.4.5" => "Serial Number",
        "2.5.4.6" => "Country",
        "2.5.4.7" => "Locality",
        "2.5.4.8" => "State/Province",
        "2.5.4.9" => "Street Address",
        "2.5.4.10" => "Organization",
        "2.5.4.11" => "Organizational Unit",
        "2.5.4.12" => "Title",
        "2.5.4.15" => "Business Category",
        "2.5.4.17" => "Postal Code",
        "2.5.4.20" => "Telephone Number",
        "2.5.4.41" => "Name",
        "2.5.4.42" => "Given Name",
        "2.5.4.43" => "Initials",
        "2.5.4.44" => "Generation Qualifier",
        "2.5.4.45" => "Unique Identifier",
        "2.5.4.46" => "DN Qualifier",
        "2.5.4.65" => "Pseudonym",
        "2.5.4.97" => "Organization Identifier",
        "2.23.133.2.1" => "TPM Manufacturer",
        "2.23.133.2.2" => "TPM Model",
        "2.23.133.2.3" => "TPM Version",
        "2.23.133.2.4" => "Platform Manufacturer",
        "2.23.133.2.5" => "Platform Model",
        "2.23.133.2.6" => "Platform Version",
        "1.2.840.113549.1.9.1" => "Email Address",
        "1.3.6.1.4.1.311.60.2.1.1" => "Incorporation Locality",
        "1.3.6.1.4.1.311.60.2.1.2" => "Incorporation State/Province",
        "1.3.6.1.4.1.311.60.2.1.3" => "Incorporation Country",
        "0.9.2342.19200300.100.1.1" => "User ID",
        "0.9.2342.19200300.100.1.25" => "Domain Component",
        "0.2.262.1.10.7.20" => "Name Distinguisher",
        other => return other.to_string(),
    }
    .to_string()
}

fn string_value(t: &Tlv) -> String {
    let v = t.value;
    match t.tag {
        0x0C | 0x13 | 0x16 | 0x1A | 0x12 => String::from_utf8_lossy(v).into_owned(),
        0x14 => v.iter().map(|&b| b as char).collect(),
        0x1E => char::decode_utf16(v.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .map(|r| r.unwrap_or('\u{fffd}'))
            .collect(),
        0x1C => v
            .chunks(4)
            .map(|c| {
                let mut b = [0u8; 4];
                b[..c.len()].copy_from_slice(c);
                char::from_u32(u32::from_be_bytes(b)).unwrap_or('\u{fffd}')
            })
            .collect(),
        _ => v.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// asn1crypto `Name.human_friendly` for the DER contents of a Name.
pub(crate) fn human_friendly(name_value: &[u8]) -> Result<String> {
    let mut keys: Vec<String> = vec![];
    let mut values: Vec<Vec<String>> = vec![];
    let mut last = None;
    for rdn in der::children(name_value)? {
        for atv in rdn.expect(der::SET)?.children()? {
            let p = atv.expect(der::SEQUENCE)?.children()?;
            if p.len() != 2 {
                return ev("Invalid or trailing ASN.1 data");
            }
            let label = attribute_label(&p[0].oid()?);
            let value = string_value(&p[1]);
            last = Some(label.clone());
            match keys.iter().position(|k| *k == label) {
                Some(i) => values[i].push(value),
                None => {
                    keys.push(label);
                    values.push(vec![value]);
                }
            }
        }
    }
    let mut to_join: Vec<String> = keys
        .iter()
        .zip(&values)
        .map(|(k, v)| format!("{k}: {}", v.iter().rev().cloned().collect::<Vec<_>>().join(", ")))
        .collect();
    if last.as_deref() == Some("Country") {
        to_join.reverse();
    }
    let sep = if to_join.iter().any(|e| e.contains(',')) { "; " } else { ", " };
    to_join.reverse();
    Ok(to_join.join(sep))
}

/// Checks a TimeStampResp against its request and `target` and returns the token DER.
pub fn response_token(response: &[u8], query: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    response_token_inner(response, query, target).map_err(|e| Error::Evidence(format!("Invalid timestamp exchange: {}", e.message())))
}

fn response_token_inner(response: &[u8], query: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let req = der::parse_tag(query, der::SEQUENCE)?.children()?;
    if req.len() < 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let req_version = req[0].uint()?;
    let mi = req[1].expect(der::SEQUENCE)?.children()?;
    if mi.len() != 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let req_hash_alg = alg_oid(&mi[0])?;
    let req_imprint = mi[1].expect(der::OCTET_STRING)?.value;
    let (mut req_policy, mut req_nonce, mut cert_req) = (None, None, false);
    for t in &req[2..] {
        match t.tag {
            der::OID => req_policy = Some(t.raw),
            der::INTEGER => req_nonce = Some(der::integer_bytes(t.value)?),
            der::BOOLEAN => cert_req = t.boolean()?,
            0xA0 => {}
            _ => return ev("Invalid or trailing ASN.1 data"),
        }
    }
    let resp = der::parse_tag(response, der::SEQUENCE)?.children()?;
    let status = resp.first().ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()))?.expect(der::SEQUENCE)?.children()?;
    let code = status.first().ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()))?.uint()?;
    if code > 1 {
        return ev("The authority did not grant the timestamp request");
    }
    let Some(token) = resp.get(1) else {
        return ev("The response does not contain a timestamp token");
    };
    if resp.len() > 2 {
        return ev("Invalid or trailing ASN.1 data");
    }
    let parsed = parse_token(token.raw)?;
    let info = &parsed.info;
    let same_nonce = req_nonce.is_some() && req_nonce == info.nonce;
    if req_version != 1
        || !cert_req
        || !same_nonce
        || req_hash_alg != SHA512_OID
        || req_imprint != Sha512::digest(target).as_slice()
        || req_policy.is_some_and(|p| p != info.policy)
    {
        return ev("Timestamp request, response nonce, policy or selected signature does not match");
    }
    Ok(token.raw.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature as P256Sig, SigningKey as P256Key, signature::Signer as _};
    use rsa::rand_core::{CryptoRng, RngCore};
    use rsa::traits::{PublicKeyParts, SignatureScheme};
    use rsa::{Pss, RsaPrivateKey};

    struct SysRng;
    impl RngCore for SysRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            getrandom::fill(dest).unwrap();
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rsa::rand_core::Error> {
            getrandom::fill(dest).map_err(|_| rsa::rand_core::Error::from(std::num::NonZeroU32::new(1).unwrap()))
        }
    }
    impl CryptoRng for SysRng {}

    const ECDSA_SHA256_OID: &str = "1.2.840.10045.4.3.2";
    const EC_PUBKEY_OID: &str = "1.2.840.10045.2.1";
    const P256_OID: &str = "1.2.840.10045.3.1.7";
    const RSA_PUBKEY_OID: &str = "1.2.840.113549.1.1.1";
    const RSASSA_PSS_OID: &str = "1.2.840.113549.1.1.10";
    const MGF1_OID: &str = "1.2.840.113549.1.1.8";
    const SHA1_OID: &str = "1.3.14.3.2.26";
    const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384_OID: &str = "2.16.840.1.101.3.4.2.2";
    const CONTENT_TYPE_ATTR_OID: &str = "1.2.840.113549.1.9.3";
    const MESSAGE_DIGEST_ATTR_OID: &str = "1.2.840.113549.1.9.4";
    const SIGNING_CERT_V2_OID: &str = "1.2.840.113549.1.9.16.2.47";

    fn check_token(root: Vec<u8>, tok: &[u8], target: &[u8]) -> Result<ValidatedTimestamp> {
        validate_precise(&TsaRoots { certs: vec![root], built_in: false }, tok, target)
    }

    enum Key {
        P256(P256Key),
        RsaPss256(RsaPrivateKey),
    }

    impl Key {
        fn p256(seed: u8) -> Self {
            let mut raw = [0u8; 32];
            raw[31] = seed;
            Self::P256(P256Key::from_slice(&raw).unwrap())
        }

        fn spki(&self) -> Vec<u8> {
            match self {
                Self::P256(sk) => {
                    let point = sk.verifying_key().to_encoded_point(false);
                    let alg = der::seq(&[&der::encode_oid(EC_PUBKEY_OID), &der::encode_oid(P256_OID)]);
                    let mut bs = vec![0u8];
                    bs.extend_from_slice(point.as_bytes());
                    der::seq(&[&alg, &der::tlv(der::BIT_STRING, &bs)])
                }
                Self::RsaPss256(sk) => {
                    let pubk = sk.to_public_key();
                    let alg = der::seq(&[&der::encode_oid(RSA_PUBKEY_OID), &der::tlv(der::NULL, &[])]);
                    let rsa_pub = der::seq(&[&der::uint(&pubk.n().to_bytes_be()), &der::uint(&pubk.e().to_bytes_be())]);
                    let mut bs = vec![0u8];
                    bs.extend_from_slice(&rsa_pub);
                    der::seq(&[&alg, &der::tlv(der::BIT_STRING, &bs)])
                }
            }
        }

        fn sig_alg(&self) -> Vec<u8> {
            match self {
                Self::P256(_) => der::seq(&[&der::encode_oid(ECDSA_SHA256_OID)]),
                Self::RsaPss256(_) => pss_alg_id(SHA256_OID, SHA256_OID, Some(32), None),
            }
        }

        fn sign(&self, data: &[u8]) -> Vec<u8> {
            match self {
                Self::P256(sk) => {
                    let sig: P256Sig = sk.sign(data);
                    sig.to_der().as_bytes().to_vec()
                }
                Self::RsaPss256(sk) => {
                    let digest = Sha256::digest(data);
                    Pss::new_with_salt::<Sha256>(32).sign(Some(&mut SysRng), sk, &digest).unwrap()
                }
            }
        }
    }

    fn alg_id_null(oid: &str) -> Vec<u8> {
        der::seq(&[&der::encode_oid(oid), &der::tlv(der::NULL, &[])])
    }

    fn pss_alg_id(hash_oid: &str, mgf_hash_oid: &str, salt_len: Option<u8>, trailer: Option<u8>) -> Vec<u8> {
        let mut fields = vec![
            der::tlv(0xA0, &alg_id_null(hash_oid)),
            der::tlv(0xA1, &der::seq(&[&der::encode_oid(MGF1_OID), &alg_id_null(mgf_hash_oid)])),
        ];
        if let Some(s) = salt_len {
            fields.push(der::tlv(0xA2, &der::uint(&[s])));
        }
        if let Some(t) = trailer {
            fields.push(der::tlv(0xA3, &der::uint(&[t])));
        }
        let params = der::tlv(der::SEQUENCE, &fields.concat());
        der::seq(&[&der::encode_oid(RSASSA_PSS_OID), &params])
    }

    fn name(cn: &str) -> Vec<u8> {
        let atv = der::seq(&[&der::encode_oid("2.5.4.3"), &der::tlv(0x0C, cn.as_bytes())]);
        der::seq(&[&der::tlv(der::SET, &atv)])
    }

    fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let oid_b = der::encode_oid(oid);
        let oct = der::tlv(der::OCTET_STRING, value);
        if critical {
            der::seq(&[&oid_b, &der::tlv(der::BOOLEAN, &[0xFF]), &oct])
        } else {
            der::seq(&[&oid_b, &oct])
        }
    }

    fn ext_basic_constraints(ca: bool) -> Vec<u8> {
        let body = if ca { der::seq(&[&der::tlv(der::BOOLEAN, &[0xFF])]) } else { der::seq(&[]) };
        ext("2.5.29.19", true, &body)
    }

    fn ext_key_usage(byte0: u8, unused: u8) -> Vec<u8> {
        ext("2.5.29.15", true, &der::tlv(der::BIT_STRING, &[unused, byte0]))
    }

    fn ext_eku(oids: &[&str], critical: bool) -> Vec<u8> {
        let items: Vec<Vec<u8>> = oids.iter().map(|o| der::encode_oid(o)).collect();
        let body = der::tlv(der::SEQUENCE, &items.concat());
        ext("2.5.29.37", critical, &body)
    }

    fn make_cert(
        serial: u8,
        subject: &str,
        issuer: &str,
        subject_key: &Key,
        issuer_key: &Key,
        extensions: &[Vec<u8>],
        tbs_sig_alg_override: Option<&[u8]>,
        outer_sig_alg_override: Option<&[u8]>,
    ) -> Vec<u8> {
        let version = der::tlv(0xA0, &der::uint(&[2])); // v3
        let serial_b = der::uint(&[serial]);
        let default_alg = issuer_key.sig_alg();
        let tbs_alg = tbs_sig_alg_override.unwrap_or(&default_alg);
        let outer_alg = outer_sig_alg_override.unwrap_or(&default_alg);
        let validity = der::seq(&[
            &der::tlv(der::GENERALIZED_TIME, b"20250101000000Z"),
            &der::tlv(der::GENERALIZED_TIME, b"20300101000000Z"),
        ]);
        let exts = der::tlv(0xA3, &der::tlv(der::SEQUENCE, &extensions.concat()));
        let tbs = der::seq(&[
            &version,
            &serial_b,
            tbs_alg,
            &name(issuer),
            &validity,
            &name(subject),
            &subject_key.spki(),
            &exts,
        ]);
        let sig = issuer_key.sign(&tbs);
        let mut sig_bits = vec![0u8];
        sig_bits.extend_from_slice(&sig);
        der::seq(&[&tbs, outer_alg, &der::tlv(der::BIT_STRING, &sig_bits)])
    }

    /// Builds a valid RFC 3161 ContentInfo TimeStampToken signed by `tsa_key` with `gen_time` (GeneralizedTime ASCII).
    fn make_token(
        target: &[u8],
        gen_time: &[u8],
        tsa_key: &Key,
        tsa_serial: u8,
        tsa_issuer: &str,
        certs: &[Vec<u8>],
        cms_digest_oid_override: Option<&str>,
        cms_sig_alg_override: Option<&[u8]>,
        cms_sig_override: Option<&[u8]>,
    ) -> Vec<u8> {
        let mi = der::seq(&[&alg_id_null(SHA512_OID), &der::tlv(der::OCTET_STRING, &Sha512::digest(target))]);
        let tst_info = der::seq(&[
            &der::uint(&[1]),
            &der::encode_oid("1.2.3.4.5"),
            &mi,
            &der::uint(&[42]),
            &der::tlv(der::GENERALIZED_TIME, gen_time),
        ]);
        let encap = der::seq(&[
            &der::encode_oid(TST_INFO),
            &der::tlv(0xA0, &der::tlv(der::OCTET_STRING, &tst_info)),
        ]);

        let digest_oid = cms_digest_oid_override.unwrap_or(SHA256_OID);
        let content_hash = match digest_oid {
            SHA256_OID => Sha256::digest(&tst_info).to_vec(),
            SHA384_OID => Sha384::digest(&tst_info).to_vec(),
            SHA512_OID => Sha512::digest(&tst_info).to_vec(),
            _ => Sha256::digest(&tst_info).to_vec(),
        };
        let attr_ct = der::seq(&[
            &der::encode_oid(CONTENT_TYPE_ATTR_OID),
            &der::tlv(der::SET, &der::encode_oid(TST_INFO)),
        ]);
        let attr_md = der::seq(&[
            &der::encode_oid(MESSAGE_DIGEST_ATTR_OID),
            &der::tlv(der::SET, &der::tlv(der::OCTET_STRING, &content_hash)),
        ]);
        let cert_hash = Sha256::digest(&certs[0]);
        let ess_cert_v2 = der::seq(&[&der::tlv(der::OCTET_STRING, &cert_hash)]);
        let signing_cert_v2 = der::seq(&[&der::seq(&[&ess_cert_v2])]);
        let attr_sc = der::seq(&[
            &der::encode_oid(SIGNING_CERT_V2_OID),
            &der::tlv(der::SET, &signing_cert_v2),
        ]);
        let mut attrs = vec![attr_ct, attr_md, attr_sc];
        attrs.sort();
        let attrs_body = attrs.concat();
        let signed_attrs_for_sig = der::tlv(der::SET, &attrs_body);
        let signed_attrs_tagged = der::tlv(0xA0, &attrs_body);

        let default_sig_alg = tsa_key.sig_alg();
        let sig_alg = cms_sig_alg_override.unwrap_or(&default_sig_alg);
        let sig = cms_sig_override.map(|s| s.to_vec()).unwrap_or_else(|| tsa_key.sign(&signed_attrs_for_sig));

        let sid = der::seq(&[&name(tsa_issuer), &der::uint(&[tsa_serial])]);
        let signer_info = der::seq(&[
            &der::uint(&[1]),
            &sid,
            &alg_id_null(digest_oid),
            &signed_attrs_tagged,
            sig_alg,
            &der::tlv(der::OCTET_STRING, &sig),
        ]);

        let digest_algs = der::tlv(der::SET, &alg_id_null(digest_oid));
        let certs_tagged = der::tlv(0xA0, &certs.concat());
        let signer_infos = der::tlv(der::SET, &signer_info);
        let signed_data = der::seq(&[
            &der::uint(&[3]),
            &digest_algs,
            &encap,
            &certs_tagged,
            &signer_infos,
        ]);
        der::seq(&[&der::encode_oid(SIGNED_DATA), &der::tlv(0xA0, &signed_data)])
    }

    fn build_three_tier_chain(
        root_extra: &[Vec<u8>],
        inter_extra: &[Vec<u8>],
        tsa_tbs_alg_override: Option<&[u8]>,
        tsa_outer_alg_override: Option<&[u8]>,
    ) -> (Vec<u8>, Vec<Vec<u8>>, Key) {
        let root_key = Key::p256(1);
        let inter_key = Key::p256(2);
        let tsa_key = Key::p256(3);

        let mut root_exts = vec![ext_basic_constraints(true), ext_key_usage(0x04, 2)];
        root_exts.extend_from_slice(root_extra);
        let root = make_cert(1, "Test Root CA", "Test Root CA", &root_key, &root_key, &root_exts, None, None);

        let mut inter_exts = vec![ext_basic_constraints(true), ext_key_usage(0x04, 2)];
        inter_exts.extend_from_slice(inter_extra);
        let inter = make_cert(2, "Test Inter CA", "Test Root CA", &inter_key, &root_key, &inter_exts, None, None);

        let tsa_exts = vec![
            ext_basic_constraints(false),
            ext_key_usage(0x80, 7),
            ext_eku(&[EKU_TIME_STAMPING], true),
        ];
        let tsa = make_cert(
            3,
            "Test TSA",
            "Test Inter CA",
            &tsa_key,
            &inter_key,
            &tsa_exts,
            tsa_tbs_alg_override,
            tsa_outer_alg_override,
        );
        (root, vec![tsa, inter], tsa_key)
    }

    #[test]
    fn critical_unenforced_constraint_extensions_are_rejected() {
        let target = b"hello timestamp";
        let gen_time = b"20260601120000Z";

        // Baseline valid 3-tier chain succeeds.
        let (root, certs, tsa_key) = build_three_tier_chain(&[], &[], None, None);
        let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
        check_token(root, &tok, target).unwrap();

        // Unenforced constraint OIDs marked critical MUST be rejected on both intermediate and root.
        let constraint_oids = [
            ("nameConstraints", "2.5.29.30"),
            ("policyMappings", "2.5.29.33"),
            ("policyConstraints", "2.5.29.36"),
            ("inhibitAnyPolicy", "2.5.29.54"),
        ];
        for (label, oid) in constraint_oids {
            let crit_ext = ext(oid, true, &der::seq(&[]));
            let (root, certs, tsa_key) = build_three_tier_chain(&[], std::slice::from_ref(&crit_ext), None, None);
            let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
            assert!(
                check_token(root, &tok, target).is_err(),
                "critical {label} on intermediate CA must be rejected"
            );

            let (root, certs, tsa_key) = build_three_tier_chain(std::slice::from_ref(&crit_ext), &[], None, None);
            let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
            assert!(
                check_token(root, &tok, target).is_err(),
                "critical {label} on trust anchor must be rejected"
            );
        }

        // Non-critical nameConstraints does not fail unknown-critical check.
        let non_crit = ext("2.5.29.30", false, &der::seq(&[]));
        let (root, certs, tsa_key) = build_three_tier_chain(&[], &[non_crit], None, None);
        let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
        check_token(root, &tok, target).unwrap();
    }

    #[test]
    fn intermediate_ca_eku_must_permit_timestamping() {
        let target = b"hello timestamp";
        let gen_time = b"20260601120000Z";
        const EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

        // Intermediate EKU without id-kp-timeStamping rejected whether critical or non-critical.
        for critical in [false, true] {
            let bad_eku = ext_eku(&[EKU_SERVER_AUTH], critical);
            let (root, certs, tsa_key) = build_three_tier_chain(&[], &[bad_eku], None, None);
            let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
            assert!(
                check_token(root, &tok, target).is_err(),
                "intermediate EKU serverAuth (critical={critical}) must be rejected"
            );
        }

        // Intermediate EKU with id-kp-timeStamping or anyExtendedKeyUsage is accepted.
        for eku_oid in [EKU_TIME_STAMPING, ANY_EKU] {
            let good_eku = ext_eku(&[eku_oid], true);
            let (root, certs, tsa_key) = build_three_tier_chain(&[], &[good_eku], None, None);
            let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
            check_token(root, &tok, target).unwrap();
        }
    }

    #[test]
    fn mismatched_tbs_and_outer_signature_algorithm_is_rejected() {
        let target = b"hello timestamp";
        let gen_time = b"20260601120000Z";
        let ecdsa_sha384 = der::seq(&[&der::encode_oid("1.2.840.10045.4.3.3")]);
        // Outer signatureAlgorithm matches actual P-256 SHA-256 signature, but tbsCertificate.signature claims SHA-384.
        let (root, certs, tsa_key) = build_three_tier_chain(&[], &[], Some(&ecdsa_sha384), None);
        let tok = make_token(target, gen_time, &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
        assert!(check_token(root, &tok, target).is_err());
    }

    #[test]
    fn rsassa_pss_verification_and_parameter_checks() {
        let target = b"pss target";
        let gen_time = b"20260601120000Z";
        let rsa_root = Key::RsaPss256(RsaPrivateKey::new(&mut SysRng, 2048).unwrap());
        let rsa_tsa = Key::RsaPss256(RsaPrivateKey::new(&mut SysRng, 2048).unwrap());

        let root_exts = vec![ext_basic_constraints(true), ext_key_usage(0x04, 2)];
        let root = make_cert(1, "PSS Root", "PSS Root", &rsa_root, &rsa_root, &root_exts, None, None);
        let tsa_exts = vec![
            ext_basic_constraints(false),
            ext_key_usage(0x80, 7),
            ext_eku(&[EKU_TIME_STAMPING], true),
        ];
        let tsa = make_cert(2, "PSS TSA", "PSS Root", &rsa_tsa, &rsa_root, &tsa_exts, None, None);

        // Valid RSASSA-PSS certificate chain AND RSASSA-PSS CMS SignerInfo succeeds.
        let tok = make_token(target, gen_time, &rsa_tsa, 2, "PSS Root", &[tsa.clone()], None, None, None);
        check_token(root.clone(), &tok, target).unwrap();

        // Negative RSASSA-PSS parameter checks:
        // 1) SHA-1 PSS hash rejected.
        let sha1_pss = pss_alg_id(SHA1_OID, SHA1_OID, Some(20), None);
        assert!(parse_sig_algorithm(&der::parse(&sha1_pss).unwrap()).is_none());
        // 2) MGF1 hash mismatch (SHA-256 hash + MGF1-SHA-384) rejected.
        let mgf_mismatch = pss_alg_id(SHA256_OID, SHA384_OID, Some(32), None);
        assert!(parse_sig_algorithm(&der::parse(&mgf_mismatch).unwrap()).is_none());
        // 3) Zero saltLength rejected.
        let zero_salt = pss_alg_id(SHA256_OID, SHA256_OID, Some(0), None);
        assert!(parse_sig_algorithm(&der::parse(&zero_salt).unwrap()).is_none());
        // 4) Non-1 trailerField rejected.
        let bad_trailer = pss_alg_id(SHA256_OID, SHA256_OID, Some(32), Some(2));
        assert!(parse_sig_algorithm(&der::parse(&bad_trailer).unwrap()).is_none());
        // 5) Missing parameters (would default to SHA-1) rejected.
        let bare_pss = der::seq(&[&der::encode_oid(RSASSA_PSS_OID)]);
        assert!(parse_sig_algorithm(&der::parse(&bare_pss).unwrap()).is_none());
        // 6) CMS SignerInfo digestAlgorithm (SHA-384) != RSASSA-PSS hashAlgorithm (SHA-256) rejected.
        let bad_cms_digest = make_token(
            target,
            gen_time,
            &rsa_tsa,
            2,
            "PSS Root",
            &[tsa],
            Some(SHA384_OID),
            None,
            None,
        );
        assert!(check_token(root, &bad_cms_digest, target).is_err());
    }

    #[test]
    fn upper_bound_adds_accuracy_at_full_precision() {
        let tst_info = |gen: &str, accuracy: Option<Vec<u8>>| {
            let mi = der::seq(&[&alg_id_null(SHA512_OID), &der::tlv(der::OCTET_STRING, &[0; 64])]);
            let mut parts =
                vec![der::uint(&[1]), der::encode_oid("1.2.3.4.5"), mi, der::uint(&[42]), der::tlv(der::GENERALIZED_TIME, gen.as_bytes())];
            parts.extend(accuracy);
            der::seq(&parts.iter().map(Vec::as_slice).collect::<Vec<_>>())
        };
        let bound = |gen: &str, accuracy: Option<Vec<u8>>| info_upper_bound(&parse_info(&tst_info(gen, accuracy)).unwrap());
        let base = 1_795_284_060i128 * 1_000_000;
        assert_eq!(bound("20261121180100Z", None).unwrap(), None);
        assert_eq!(bound("20261121180100Z", Some(der::seq(&[]))).unwrap(), Some(base));
        assert_eq!(bound("20261121180100Z", Some(der::seq(&[&der::uint(&[1])]))).unwrap(), Some(base + 1_000_000));
        let all = der::seq(&[&der::uint(&[2]), &der::tlv(0x80, &[0x01, 0xF4]), &der::tlv(0x81, &[7])]);
        assert_eq!(bound("20261121180100.25Z", Some(all)).unwrap(), Some(base + 250_000 + 2_500_000 + 7));
        assert_eq!(bound("20261121180100.0000001Z", Some(der::seq(&[]))).unwrap(), Some(base + 1));
        assert_eq!(bound("20261121180100.1234561Z", Some(der::seq(&[]))).unwrap(), Some(base + 123_457));
        let one_second = der::seq(&[&der::uint(&[1])]);
        assert_eq!(bound("99991231235958Z", Some(one_second.clone())).unwrap(), Some(253_402_300_799_000_000));
        assert!(bound("99991231235959Z", Some(one_second)).is_err());
        for bad in [
            der::seq(&[&der::tlv(0x80, &[0])]),
            der::seq(&[&der::tlv(0x80, &[0x03, 0xE8])]),
            der::seq(&[&der::tlv(0x81, &[1]), &der::tlv(0x80, &[1])]),
            der::seq(&[&der::uint(&[1]), &der::uint(&[1])]),
            der::seq(&[&der::tlv(der::INTEGER, &[0xFF])]),
            der::seq(&[&der::tlv(0x82, &[1])]),
        ] {
            assert!(bound("20261121180100Z", Some(bad.clone())).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn subsecond_gentime_renewal_monotonicity_and_warning_text() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let (root, certs, tsa_key) = build_three_tier_chain(&[], &[], None, None);
        let sk = crate::PrivateKey::from_seed("mldsa65", &[5u8; 32]).unwrap();
        let pub_bytes = crate::public_key(&sk);
        let txt = crate::dns_txt_record(&pub_bytes, None).unwrap();
        let content = b"sub-second timestamp renewal test\n";

        let base_sidecar = crate::sign_detached(
            content,
            "example.org",
            "key1",
            &sk,
            &crate::SignOptions { time: Some(1_767_225_600), ..Default::default() },
        )
        .unwrap();
        let base_line = crate::parse_sidecar(&base_sidecar).unwrap().remove(0);
        let sig_bytes = crate::parse_record(&base_line).unwrap().signature;

        // First timestamp covers the ML-DSA signature at 2026-06-01T12:00:00.5Z.
        let ts1 = make_token(&sig_bytes, b"20260601120000.5Z", &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
        // Second timestamp renews ts1 at 2026-06-01T12:00:00.2Z (same integer second, earlier fractional second!).
        let ts2_earlier = make_token(&ts1, b"20260601120000.2Z", &tsa_key, 3, "Test Inter CA", &certs, None, None, None);
        // Third timestamp renews ts1 at 2026-06-01T12:00:00.8Z (same integer second, later fractional second!).
        let ts2_later = make_token(&ts1, b"20260601120000.8Z", &tsa_key, 3, "Test Inter CA", &certs, None, None, None);

        let run_verify = |ts_second: &[u8]| {
            let line = format!("{base_line}; tst={}; tst={}\n", STANDARD.encode(&ts1), STANDARD.encode(ts_second));
            let txt_clone = txt.clone();
            let opts = crate::VerifyOptions {
                sidecar: Some(line.into_bytes()),
                tsa_roots: Some(crate::TsaTrust::Roots(TsaRoots { certs: vec![root.clone()], built_in: false })),
                lookup_txt: Some(Box::new(move |_| {
                    Ok(crate::Answer { txt: vec![txt_clone.clone()], state: crate::DnsState::Secure })
                })),
                ..Default::default()
            };
            crate::verify(content, &opts).unwrap()
        };

        // Earlier sub-second renewal (.2Z < .5Z) MUST be ignored with the exact fixture warning string.
        let report_earlier = run_verify(&ts2_earlier);
        let ev_earlier = report_earlier.records[0].time_evidence.as_ref().unwrap();
        assert_eq!(ev_earlier.trusted_time, Some(1_780_315_200));
        assert_eq!(ev_earlier.renewed_time, None);
        assert_eq!(
            ev_earlier.warnings,
            vec!["Timestamp 2 renews timestamp 1 but has an earlier time; ignored".to_string()]
        );

        // Later sub-second renewal (.8Z >= .5Z) MUST be accepted, reporting integer second 1_780_315_200.
        let report_later = run_verify(&ts2_later);
        let ev_later = report_later.records[0].time_evidence.as_ref().unwrap();
        assert_eq!(ev_later.trusted_time, Some(1_780_315_200));
        assert_eq!(ev_later.renewed_time, Some(1_780_315_200));
        assert!(ev_later.warnings.is_empty(), "{:?}", ev_later.warnings);
    }
}
