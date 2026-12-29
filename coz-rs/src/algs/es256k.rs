//! Built-in Coz 1.0 `ES256k` signing algorithm (secp256k1 ECDSA with SHA-256).
//!
//! Under Coz 1.0, `cad` is the message signed by the algorithm, so `ES256k`
//! hashes `cad` with `SHA-256` before ECDSA signing and verification. Signing
//! is deterministic (RFC 6979) and signatures use fixed-width 64-byte `R || S`
//! encoding with mandatory low-S canonicalization (`S <= floor(n / 2)`).

use alloc::format;
use alloc::vec::Vec;

use k256::elliptic_curve::Generate;
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, HashAlgorithm, SigAlg, SigningAlgorithm};
use crate::algs::hash::Sha256;
use crate::error::{Error, Result};

const PUB_SIZE: usize = SigAlg::Es256k.params().pub_size;
const SEC1_UNCOMPRESSED_LEN: usize = 1 + PUB_SIZE;
const _: () = assert!(PUB_SIZE == 64);

/// ES256k: ECDSA over secp256k1 with SHA-256 (Coz 1.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ES256k;

fn parse_signing_key(prv: &[u8]) -> Result<k256::ecdsa::SigningKey> {
    if prv.len() != ES256k::PARAMS.prv_size {
        return Err(Error::InvalidKey(format!(
            "{}: expected {}-byte prv, got {}",
            ES256k::PARAMS.name,
            ES256k::PARAMS.prv_size,
            prv.len()
        )));
    }
    k256::ecdsa::SigningKey::from_slice(prv)
        .map_err(|_| Error::InvalidKey(format!("{}: invalid private scalar", ES256k::PARAMS.name)))
}

fn parse_verifying_key(pub_key: &[u8]) -> Result<k256::ecdsa::VerifyingKey> {
    if pub_key.len() != PUB_SIZE {
        return Err(Error::InvalidKey(format!(
            "{}: expected {}-byte pub, got {}",
            ES256k::PARAMS.name,
            PUB_SIZE,
            pub_key.len()
        )));
    }
    let mut sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(pub_key);
    k256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
        Error::InvalidKey(format!(
            "{}: public key is not a valid curve point",
            ES256k::PARAMS.name
        ))
    })
}

fn encode_public_key(vk: &k256::ecdsa::VerifyingKey) -> Result<Vec<u8>> {
    let point = vk.to_sec1_point(false);
    let pub_bytes = point
        .as_bytes()
        .get(1..)
        .filter(|bytes| bytes.len() == PUB_SIZE)
        .ok_or_else(|| {
            Error::InvalidKey(format!(
                "{}: unexpected uncompressed SEC1 point encoding",
                ES256k::PARAMS.name
            ))
        })?
        .to_vec();
    Ok(pub_bytes)
}

impl SigningAlgorithm for ES256k {
    const PARAMS: AlgParams = SigAlg::Es256k.params();

    type Hash = Sha256;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let sk = k256::ecdsa::SigningKey::generate_from_rng(rng);
        let raw_prv = Zeroizing::new(sk.to_bytes());
        let mut prv = Zeroizing::new(Vec::with_capacity(Self::PARAMS.prv_size));
        prv.extend_from_slice(&raw_prv);
        let vk = k256::ecdsa::VerifyingKey::from(&sk);
        let pub_bytes = encode_public_key(&vk)?;
        Ok((prv, pub_bytes))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        let sk = parse_signing_key(prv)?;
        let vk = k256::ecdsa::VerifyingKey::from(&sk);
        encode_public_key(&vk)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        let _ = parse_verifying_key(pub_key)?;
        Ok(())
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        let _ = parse_signing_key(prv)?;
        Ok(())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        use k256::ecdsa::signature::hazmat::PrehashSigner;

        let sk = parse_signing_key(prv)?;
        // Coz 1.0: `cad` is the message, so ECDSA signs H(`cad`).
        let hashed = <Self::Hash as HashAlgorithm>::hash(cad);
        let sig: k256::ecdsa::Signature = sk
            .sign_prehash(&hashed)
            .map_err(|_| Error::InvalidKey(format!("{}: signing failed", Self::PARAMS.name)))?;
        // Normalize to canonical low-S (`S <= floor(n / 2)`).
        Ok(sig.normalize_s().to_bytes().to_vec())
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;

        if pub_key.len() != Self::PARAMS.pub_size || sig.len() != Self::PARAMS.sig_size {
            return false;
        }
        let Ok(sig) = k256::ecdsa::Signature::from_slice(sig) else {
            return false;
        };
        // Coz 1.0 rejects high-S signatures (`S > floor(n / 2)`).
        if sig.normalize_s() != sig {
            return false;
        }
        let Ok(vk) = parse_verifying_key(pub_key) else {
            return false;
        };
        // Coz 1.0: `cad` is the message, so ECDSA verifies over H(`cad`).
        let hashed = <Self::Hash as HashAlgorithm>::hash(cad);
        vk.verify_prehash(&hashed, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use rand_core::{TryCryptoRng, TryRng};

    use super::*;
    use crate::ErrorCode;

    struct FixedRng(u8);

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
            for byte in dst {
                self.0 = self.0.wrapping_add(1);
                *byte = if self.0 == 0 { 1 } else { self.0 };
            }
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    #[test]
    fn round_trip_deterministic_and_low_s() {
        let mut rng = FixedRng(7);
        let (prv, pub_k) = ES256k::generate(&mut rng).unwrap();
        assert_eq!(prv.len(), 32);
        assert_eq!(pub_k.len(), 64);
        assert_eq!(ES256k::derive_public(&prv).unwrap(), pub_k);
        assert!(ES256k::check_public(&pub_k).is_ok());
        assert!(ES256k::check_private(&prv).is_ok());

        let cad = Sha256::hash(br#"{"alg":"ES256k"}"#);
        let sig1 = ES256k::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        let sig2 = ES256k::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        assert_eq!(sig1.len(), 64);
        assert_eq!(sig1, sig2, "RFC 6979 signing must be deterministic");
        assert!(ES256k::verify(&pub_k, &cad, &sig1));

        // High-S twin must be rejected.
        let parsed = k256::ecdsa::Signature::from_slice(&sig1).unwrap();
        let (r, s) = parsed.split_scalars();
        let high_s = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())
            .unwrap()
            .to_bytes()
            .to_vec();
        assert_ne!(high_s, sig1);
        assert!(!ES256k::verify(&pub_k, &cad, &high_s));

        // Empty message signs and verifies cleanly.
        let empty_sig = ES256k::sign_with_rng(&prv, b"", &mut rng).unwrap();
        assert!(ES256k::verify(&pub_k, b"", &empty_sig));

        // Zero private/public keys rejected with ErrorCode::Key.
        assert_eq!(
            ES256k::check_private(&[0u8; 32]).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            ES256k::derive_public(&[0u8; 32]).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            ES256k::check_public(&[0u8; 64]).unwrap_err().code(),
            ErrorCode::Key
        );
    }
}
