//! Pure ML-DSA (FIPS 204) with an empty context string, over the RustCrypto `ml-dsa` crate.

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature, VerifyingKey};

use crate::error::{Error, Result};

/// A registered SDPP signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Mldsa65,
    Mldsa87,
}

impl Algorithm {
    /// The registry name (`mldsa65` or `mldsa87`).
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Mldsa65 => "mldsa65",
            Algorithm::Mldsa87 => "mldsa87",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mldsa65" => Some(Algorithm::Mldsa65),
            "mldsa87" => Some(Algorithm::Mldsa87),
            _ => None,
        }
    }

    /// The algorithm whose raw public key has `len` octets.
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        [Algorithm::Mldsa65, Algorithm::Mldsa87].into_iter().find(|a| a.public_key_len() == len)
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Algorithm::Mldsa65 => 1952,
            Algorithm::Mldsa87 => 2592,
        }
    }

    pub fn signature_len(self) -> usize {
        match self {
            Algorithm::Mldsa65 => 3309,
            Algorithm::Mldsa87 => 4627,
        }
    }

    /// The PKCS#8 / X.509 algorithm OID (RFC 9881).
    pub fn oid(self) -> &'static str {
        match self {
            Algorithm::Mldsa65 => "2.16.840.1.101.3.4.3.18",
            Algorithm::Mldsa87 => "2.16.840.1.101.3.4.3.19",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        [Algorithm::Mldsa65, Algorithm::Mldsa87].into_iter().find(|a| a.oid() == oid)
    }
}

fn seed_of(seed: &[u8; 32]) -> Seed {
    Seed::from(*seed)
}

fn public_p<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(&seed_of(seed)).verifying_key().encode().to_vec()
}

#[allow(deprecated)]
fn expanded_p<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(&seed_of(seed)).to_expanded().to_vec()
}

fn sign_p<P: MlDsaParams>(seed: &[u8; 32], message: &[u8], deterministic: bool) -> Result<Vec<u8>> {
    let key = ExpandedSigningKey::<P>::from_seed(&seed_of(seed));
    let signature = if deterministic {
        key.sign_deterministic(message, b"")
    } else {
        key.sign_randomized(message, b"", &mut getrandom::SysRng)
    };
    signature.map(|s| s.encode().to_vec()).map_err(|_| Error::Key("ML-DSA signing failed".into()))
}

fn verify_p<P: MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(encoded), Ok(signature)) = (EncodedVerifyingKey::<P>::try_from(public), Signature::<P>::try_from(signature))
    else {
        return false;
    };
    VerifyingKey::<P>::decode(&encoded).verify_with_context(message, b"", &signature)
}

/// The raw public key (FIPS 204 `pk`) of the key generated from `seed` (`ξ`).
pub fn public_key(algorithm: Algorithm, seed: &[u8; 32]) -> Vec<u8> {
    match algorithm {
        Algorithm::Mldsa65 => public_p::<MlDsa65>(seed),
        Algorithm::Mldsa87 => public_p::<MlDsa87>(seed),
    }
}

/// The FIPS 204 expanded private key (`skEncode`) of the key generated from `seed`.
pub fn expanded_key(algorithm: Algorithm, seed: &[u8; 32]) -> Vec<u8> {
    match algorithm {
        Algorithm::Mldsa65 => expanded_p::<MlDsa65>(seed),
        Algorithm::Mldsa87 => expanded_p::<MlDsa87>(seed),
    }
}

/// Pure ML-DSA.Sign with an empty context: hedged (OS randomness) unless `deterministic`.
pub fn sign(algorithm: Algorithm, seed: &[u8; 32], message: &[u8], deterministic: bool) -> Result<Vec<u8>> {
    match algorithm {
        Algorithm::Mldsa65 => sign_p::<MlDsa65>(seed, message, deterministic),
        Algorithm::Mldsa87 => sign_p::<MlDsa87>(seed, message, deterministic),
    }
}

/// Pure ML-DSA.Verify with an empty context; wrong lengths and malformed encodings are rejections.
pub fn verify(algorithm: Algorithm, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match algorithm {
        Algorithm::Mldsa65 => verify_p::<MlDsa65>(public, message, signature),
        Algorithm::Mldsa87 => verify_p::<MlDsa87>(public, message, signature),
    }
}

/// Fills `buf` from the operating system's random number generator.
pub fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Key(format!("Operating system random number generator failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// RFC 9881 Appendix C seed, and SHA-512 of the RFC public keys and of the Go/noble deterministic signatures of
    /// one SDPP signing input (the cross-language ML-DSA gate).
    #[test]
    fn known_answers() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let message = b"SDPP1\0detached\0v=1; a=mldsa87; d=example.com; s=pq1; p=AAAA; t=1767225600; bh=AAAA; b=";
        for (algorithm, pk_hash, sig_hash) in [
            (
                Algorithm::Mldsa65,
                "8186cdc54ea990cf735ced474bf04b6dd2b9d0a6add8aef83aa9af12c62d26396901bf65729a8e6c05183fb46776c2c135e48001465af8209eb1c7348a5635a2",
                "720b4495d442584a7f82b1998667d441e7aa9247bd92f5c75ecceb17f94970b7980744810384772c09b1583ab11ad1100623f4b45bb4763a282c0f0ff46a4427",
            ),
            (
                Algorithm::Mldsa87,
                "31ff0591a266672f9c8fcf07bab8a4377486e42592fb0788d6daa32e676568a917f4306035281ab54fd71a6f38fa245ee38f2e7848dd355ccba8c4a2c7645eca",
                "251da404bed95262a607da9eca7381b83c4de8de686cbb3b1d0f3c73a2fef88fa2197ac04839756e1327fd107ba914918504eed50024ded5d0a72f8e2313eb0e",
            ),
        ] {
            let public = public_key(algorithm, &seed);
            assert_eq!(public.len(), algorithm.public_key_len());
            assert_eq!(hex(&Sha512::digest(&public)), pk_hash, "{algorithm:?} public key");
            let deterministic = sign(algorithm, &seed, message, true).unwrap();
            assert_eq!(hex(&Sha512::digest(&deterministic)), sig_hash, "{algorithm:?} deterministic signature");
            assert!(verify(algorithm, &public, message, &deterministic));
            let hedged = [sign(algorithm, &seed, message, false).unwrap(), sign(algorithm, &seed, message, false).unwrap()];
            assert_ne!(hedged[0], hedged[1], "hedged signing must be randomized");
            assert!(hedged.iter().all(|s| s.len() == algorithm.signature_len() && verify(algorithm, &public, message, s)));
            assert!(!verify(algorithm, &public, &message[1..], &deterministic));
            assert!(!verify(algorithm, &public[1..], message, &deterministic));
            assert!(!verify(algorithm, &public, message, &deterministic[1..]));
        }
        let other = public_key(Algorithm::Mldsa65, &seed);
        let sig87 = sign(Algorithm::Mldsa87, &seed, message, true).unwrap();
        assert!(!verify(Algorithm::Mldsa65, &other, message, &sig87));
    }
}