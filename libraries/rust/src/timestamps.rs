//! Offline RFC 3161 operations (a port of `python/sdpp/timestamps.py` and `web/timestamps.ts`).
//! Only caller-supplied TSA roots confer trust.

use crate::core::MAX_LINE;
use crate::der::{self, Tlv};
use crate::error::{Error, Result};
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
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";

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

/// (key type, hash) of a signature algorithm OID.
fn signature_algorithm(oid: &str) -> Option<(&'static str, Option<Hash>)> {
    Some(match oid {
        RSA_ENCRYPTION => ("rsa", None),
        "1.2.840.113549.1.1.5" => ("rsa", Some(Hash::Sha1)),
        "1.2.840.113549.1.1.11" => ("rsa", Some(Hash::Sha256)),
        "1.2.840.113549.1.1.12" => ("rsa", Some(Hash::Sha384)),
        "1.2.840.113549.1.1.13" => ("rsa", Some(Hash::Sha512)),
        "1.2.840.10045.4.1" => ("ec", Some(Hash::Sha1)),
        "1.2.840.10045.4.3.2" => ("ec", Some(Hash::Sha256)),
        "1.2.840.10045.4.3.3" => ("ec", Some(Hash::Sha384)),
        "1.2.840.10045.4.3.4" => ("ec", Some(Hash::Sha512)),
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
fn verify_with_spki(spki: &Tlv, kind: &str, hash: Hash, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(parts) = spki.children() else { return false };
    if parts.len() != 2 {
        return false;
    }
    let Ok(alg) = parts[0].children() else { return false };
    let Some(Ok(key_oid)) = alg.first().map(Tlv::oid) else { return false };
    let Ok(key) = bit_string(&parts[1]) else { return false };
    let digest = hash.digest(msg);
    match (kind, key_oid.as_str()) {
        ("rsa", RSA_ENCRYPTION) => {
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
        ("ec", EC_PUBLIC_KEY) => {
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
        let sig_alg = alg_oid(&parts[1])?;
        let signature = bit_string(&parts[2])?;
        let mut f = parts[0].children()?.into_iter().peekable();
        if f.peek().is_some_and(|t| t.tag == 0xA0) {
            f.next();
        }
        let mut next = || f.next().ok_or_else(|| Error::Evidence("Invalid or trailing ASN.1 data".into()));
        let serial_t = next()?.expect(der::INTEGER)?;
        let serial = der::integer_bytes(serial_t.value)?;
        let _alg = next()?.expect(der::SEQUENCE)?;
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
        match signature_algorithm(&child.sig_alg) {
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
            RSA_ENCRYPTION => {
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
}

const KNOWN_EXTENSIONS: [&str; 16] = [
    "2.5.29.14",
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.18",
    "2.5.29.19",
    "2.5.29.30",
    "2.5.29.31",
    "2.5.29.32",
    "2.5.29.33",
    "2.5.29.35",
    "2.5.29.36",
    "2.5.29.37",
    "2.5.29.46",
    "2.5.29.54",
    "1.3.6.1.5.5.7.1.1",
    "1.3.6.1.5.5.7.1.11",
];

/// Parsed TSA trust anchors (DER certificates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaRoots {
    certs: Vec<Vec<u8>>,
}

impl TsaRoots {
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
    Ok(TsaRoots { certs })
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
    let gen_time = der::time(&f[4].expect(der::GENERALIZED_TIME)?)?;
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
    Ok(Info { imprint, gen_time, policy: f[1].raw, nonce, tsa })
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
}

/// Validates one token whose imprint must be SHA-512 of `target` (the decoded signature for a direct token, the
/// decoded preceding token for a renewal).
pub fn validate(roots: &TsaRoots, raw: &[u8], target: &[u8]) -> Result<TimestampProof> {
    validate_inner(roots, raw, target).map_err(|e| match e {
        Error::Evidence(m) if m == "Invalid or trailing ASN.1 data" => {
            Error::Evidence(format!("Unusable RFC 3161 evidence: {m}"))
        }
        e => e,
    })
}

fn is_ml_dsa_key(spki: &Tlv) -> bool {
    let Ok(parts) = spki.children() else { return false };
    let Some(Ok(alg)) = parts.first().map(Tlv::children) else { return false };
    matches!(alg.first().map(Tlv::oid), Some(Ok(oid)) if ML_DSA_OIDS.contains(&oid.as_str()))
}

fn unsupported_token() -> Error {
    Error::Evidence(format!("{UNSUPPORTED_TOKEN_ALGORITHM} (ML-DSA, RFC 9882): no trusted time"))
}

fn validate_inner(roots: &TsaRoots, raw: &[u8], target: &[u8]) -> Result<TimestampProof> {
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
    let sig_alg = alg_oid(&si[4])?;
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
    let kind = match signature_algorithm(&sig_alg) {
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
    Ok(TimestampProof { time: moment.0, authority: human_friendly(leaf.subject_value)?, not_after })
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
            if !ca || cur.key_usage().is_some_and(|u| u.map_or(true, |b| b & 0x04 == 0)) {
                return None;
            }
        }
        for r in roots {
            if r.signed(&cur) {
                path.push(r.clone());
                if let Some(p) = finish(path) {
                    return Some(p);
                }
                path.pop();
            }
        }
        for c in pool {
            if path.iter().any(|p| p.raw == c.raw) || !c.signed(&cur) {
                continue;
            }
            path.push(c.clone());
            if let Some(p) = walk(path, pool, roots, moment) {
                return Some(p);
            }
            path.pop();
        }
        None
    }
    fn finish<'a>(path: &[Cert<'a>]) -> Option<Vec<Cert<'a>>> {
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
    walk(&mut path, pool, roots, moment)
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
