//! Built-in Coz 1.0 `MLDSA65-Ed25519` post-quantum composite signing algorithm
//! (RFC 10073 `id-MLDSA65-Ed25519-SHA512`).
//!
//! Combines pure FIPS 204 ML-DSA-65 and ZIP-215 Ed25519 over the RFC 10073
//! message representative `M' = PREFIX || LABEL || 0x00 || SHA-512(cad)` with
//! an empty application context:
//!
//! - `pub` (1984 bytes): `ML-DSA-65 pub (1952 B) || Ed25519 pub (32 B)`
//! - `prv` (64 bytes): `ML-DSA-65 seed (32 B) || Ed25519 seed (32 B)`
//! - `sig` (3373 bytes): `ML-DSA-65 sig (3309 B) || Ed25519 sig (64 B)`
//!
//! Signing uses FIPS 204 hedged signing by default (drawing randomness from the
//! caller-provided [`CryptoRng`], fully `#![no_std]`-compatible). For
//! reproducible known-answer tests, [`Mldsa65Ed25519::sign_deterministic`]
//! exposes FIPS 204 deterministic signing with the same RFC 10073 label.
//!
//! Verification checks both halves independently over `M'` (short-circuiting on
//! the cheaper Ed25519 half first) and succeeds only if both halves verify.

use alloc::format;
use alloc::vec::Vec;

use digest::Digest;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature, VerifyingKey};
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, SigAlg, SigningAlgorithm};
use crate::algs::ed25519::Ed25519;
use crate::algs::hash::Sha512;
use crate::error::{Error, Result};

/// Byte size of the ML-DSA-65 public key component.
const MLDSA_PUB_SIZE: usize = 1952;
/// Byte size of the ML-DSA-65 seed (private key component).
const MLDSA_PRV_SIZE: usize = 32;
/// Byte size of the ML-DSA-65 signature component.
const MLDSA_SIG_SIZE: usize = 3309;
/// Byte size of the Ed25519 seed (private key component).
const ED25519_PRV_SIZE: usize = 32;

/// RFC 10073 composite signature domain separation prefix (32 bytes).
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for `id-MLDSA65-Ed25519-SHA512` (30 bytes), also passed as
/// the FIPS 204 ML-DSA-65 context string.
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Byte length of the RFC 10073 message representative `M'` with an empty
/// application context: `32 + 30 + 1 + 64 = 127`.
const MESSAGE_LEN: usize = PREFIX.len() + LABEL.len() + 1 + 64;

/// Compute the 127-byte RFC 10073 message representative `M'` for `cad` with an
/// empty application context: `PREFIX || LABEL || 0x00 || SHA-512(cad)`.
fn mldsa_message(cad: &[u8]) -> [u8; MESSAGE_LEN] {
    let ph = sha2::Sha512::digest(cad);
    let mut m = [0u8; MESSAGE_LEN];
    let mut offset = 0;
    m[offset..offset + PREFIX.len()].copy_from_slice(PREFIX);
    offset += PREFIX.len();
    m[offset..offset + LABEL.len()].copy_from_slice(LABEL);
    offset += LABEL.len();
    m[offset] = 0; // len(ctx) = 0
    offset += 1;
    m[offset..].copy_from_slice(&ph);
    m
}

/// Extract the 32-byte ML-DSA-65 seed from a validated 64-byte composite `prv`.
fn mldsa_seed_from_prv(prv: &[u8]) -> Result<Zeroizing<Seed>> {
    if prv.len() != Mldsa65Ed25519::PARAMS.prv_size {
        return Err(Error::InvalidKey(format!(
            "{}: expected {}-byte prv, got {}",
            Mldsa65Ed25519::PARAMS.name,
            Mldsa65Ed25519::PARAMS.prv_size,
            prv.len()
        )));
    }
    let mut seed = Zeroizing::new(Seed::default());
    seed.copy_from_slice(&prv[..MLDSA_PRV_SIZE]);
    Ok(seed)
}

/// `MLDSA65-Ed25519`: RFC 10073 `id-MLDSA65-Ed25519-SHA512` post-quantum
/// composite signing algorithm (FIPS 204 ML-DSA-65 + ZIP-215 Ed25519).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mldsa65Ed25519;

impl Mldsa65Ed25519 {
    /// Sign canonical digest `cad` deterministically using FIPS 204
    /// deterministic ML-DSA-65 (with context `COMPSIG-MLDSA65-Ed25519-SHA512`)
    /// and pure RFC 8032 Ed25519 over the RFC 10073 message representative `M'`.
    ///
    /// Prefer [`SigningAlgorithm::sign_with_rng`] (or [`SigningAlgorithm::sign`])
    /// in production; FIPS 204 hedged signing provides side-channel resistance.
    /// This deterministic helper exists for reproducible conformance and
    /// known-answer verification against RFC 10073 Appendix E.
    pub fn sign_deterministic(prv: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        let ml_seed = mldsa_seed_from_prv(prv)?;
        let m_prime = mldsa_message(cad);

        let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&ml_seed);
        let pq_sig = esk
            .sign_deterministic(&m_prime, LABEL)
            .map_err(|_| Error::InvalidKey(format!("{}: signing failed", Self::PARAMS.name)))?;
        let ed_sk = Zeroizing::new(
            ed25519_zebra::SigningKey::try_from(&prv[MLDSA_PRV_SIZE..]).map_err(|_| {
                Error::InvalidKey(format!("{}: invalid Ed25519 seed", Self::PARAMS.name))
            })?,
        );
        let ed_sig = ed_sk.sign(&m_prime);

        let mut sig = Vec::with_capacity(Self::PARAMS.sig_size);
        sig.extend_from_slice(pq_sig.encode().as_slice());
        sig.extend_from_slice(&ed_sig.to_bytes());
        Ok(sig)
    }
}

impl SigningAlgorithm for Mldsa65Ed25519 {
    const PARAMS: AlgParams = SigAlg::Mldsa65Ed25519.params();

    type Hash = Sha512;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut ml_seed = Zeroizing::new(Seed::default());
        rng.fill_bytes(ml_seed.as_mut_slice());
        let mut ed_seed = Zeroizing::new([0u8; ED25519_PRV_SIZE]);
        rng.fill_bytes(&mut *ed_seed);

        let ml_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_pub = ml_sk.as_ref().encode();

        let ed_sk = Zeroizing::new(ed25519_zebra::SigningKey::from_bytes(&ed_seed));
        let ed_vk = ed_sk.verification_key();

        let mut prv = Vec::with_capacity(Self::PARAMS.prv_size);
        prv.extend_from_slice(ml_seed.as_slice());
        prv.extend_from_slice(&*ed_seed);

        let mut pub_key = Vec::with_capacity(Self::PARAMS.pub_size);
        pub_key.extend_from_slice(ml_pub.as_slice());
        pub_key.extend_from_slice(ed_vk.as_ref());

        Ok((prv, pub_key))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        let ml_seed = mldsa_seed_from_prv(prv)?;
        let ml_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_pub = ml_sk.as_ref().encode();
        let ed_pub = Ed25519::derive_public(&prv[MLDSA_PRV_SIZE..])?;

        let mut pub_key = Vec::with_capacity(Self::PARAMS.pub_size);
        pub_key.extend_from_slice(ml_pub.as_slice());
        pub_key.extend_from_slice(&ed_pub);
        Ok(pub_key)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        // Matches Go `Coz_1.0.0` (`Cyphrme/Coz/mldsa.go`), where `mldsaAlg`
        // intentionally does not implement `PubChecker`: `Thumbprint` and
        // `Consistent` enforce only the 1984-byte length, while malformed keys
        // fail signature verification (`false`).
        if pub_key.len() != Self::PARAMS.pub_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte pub, got {}",
                Self::PARAMS.name,
                Self::PARAMS.pub_size,
                pub_key.len()
            )));
        }
        Ok(())
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        if prv.len() != Self::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                Self::PARAMS.name,
                Self::PARAMS.prv_size,
                prv.len()
            )));
        }
        Ok(())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        let ml_seed = mldsa_seed_from_prv(prv)?;
        let m_prime = mldsa_message(cad);

        // FIPS 204 hedged signing with RFC 10073 context `LABEL`.
        let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&ml_seed);
        let pq_sig = esk
            .sign_randomized(&m_prime, LABEL, rng)
            .map_err(|_| Error::InvalidKey(format!("{}: signing failed", Self::PARAMS.name)))?;
        let ed_sig = Ed25519::sign_with_rng(&prv[MLDSA_PRV_SIZE..], &m_prime, rng)?;

        let mut sig = Vec::with_capacity(Self::PARAMS.sig_size);
        sig.extend_from_slice(pq_sig.encode().as_slice());
        sig.extend_from_slice(&ed_sig);
        Ok(sig)
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        if pub_key.len() != Self::PARAMS.pub_size || sig.len() != Self::PARAMS.sig_size {
            return false;
        }
        let m_prime = mldsa_message(cad);

        // Check Ed25519 first since it is cheaper, short-circuiting invalid sigs early.
        if !Ed25519::verify(&pub_key[MLDSA_PUB_SIZE..], &m_prime, &sig[MLDSA_SIG_SIZE..]) {
            return false;
        }

        let Ok(vk_enc) = <&EncodedVerifyingKey<MlDsa65>>::try_from(&pub_key[..MLDSA_PUB_SIZE])
        else {
            return false;
        };
        let vk = VerifyingKey::<MlDsa65>::decode(vk_enc);
        let Ok(ml_sig) = Signature::<MlDsa65>::try_from(&sig[..MLDSA_SIG_SIZE]) else {
            return false;
        };
        vk.verify_with_context(&m_prime, LABEL, &ml_sig)
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use rand_core::{TryCryptoRng, TryRng};

    use super::*;
    use crate::ErrorCode;

    struct CounterRng(u64);

    impl TryRng for CounterRng {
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
            for chunk in dst.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let word = (z ^ (z >> 31)).to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for CounterRng {}

    #[test]
    fn no_std_generate_hedged_sign_and_verify() {
        let mut rng = CounterRng(1);
        let (prv, pub_key) = Mldsa65Ed25519::generate(&mut rng).unwrap();
        assert_eq!(prv.len(), 64);
        assert_eq!(pub_key.len(), 1984);
        assert_eq!(Mldsa65Ed25519::derive_public(&prv).unwrap(), pub_key);
        assert!(Mldsa65Ed25519::check_public(&pub_key).is_ok());
        assert!(Mldsa65Ed25519::check_private(&prv).is_ok());

        let cad = b"example canonical digest bytes";
        let sig_a = Mldsa65Ed25519::sign_with_rng(&prv, cad, &mut rng).unwrap();
        let sig_b = Mldsa65Ed25519::sign_with_rng(&prv, cad, &mut rng).unwrap();
        assert_eq!(sig_a.len(), 3373);
        assert_eq!(sig_b.len(), 3373);

        // Hedged ML-DSA halves differ; deterministic Ed25519 halves match.
        assert_ne!(&sig_a[..MLDSA_SIG_SIZE], &sig_b[..MLDSA_SIG_SIZE]);
        assert_eq!(&sig_a[MLDSA_SIG_SIZE..], &sig_b[MLDSA_SIG_SIZE..]);
        assert!(Mldsa65Ed25519::verify(&pub_key, cad, &sig_a));
        assert!(Mldsa65Ed25519::verify(&pub_key, cad, &sig_b));

        // Deterministic helper reproduces identical signatures across calls.
        let det_a = Mldsa65Ed25519::sign_deterministic(&prv, cad).unwrap();
        let det_b = Mldsa65Ed25519::sign_deterministic(&prv, cad).unwrap();
        assert_eq!(det_a, det_b);
        assert_eq!(&det_a[MLDSA_SIG_SIZE..], &sig_a[MLDSA_SIG_SIZE..]);
        assert!(Mldsa65Ed25519::verify(&pub_key, cad, &det_a));

        // Wrong key lengths return ErrorCode::Key.
        assert_eq!(
            Mldsa65Ed25519::check_public(&pub_key[..1983])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::check_private(&prv[..63])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::derive_public(&prv[..63])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::sign_deterministic(&prv[..63], cad)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }
}
