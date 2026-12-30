//! Built-in Coz 1.0 `Ed25519` and `Ed25519ph` signing algorithms (ZIP-215
//! verification).
//!
//! Both algorithms share Curve25519 key generation/derivation (32-byte seed
//! `prv`, 32-byte compressed Edwards `pub`) and follow Coz 1.0 / ZIP-215
//! verification rules:
//! - Cofactored verification equation `[8]R = [8]([S]B - [k]A)`
//! - Rejects `S >= L`
//! - Accepts `S = 0`, low-order `A` and `R`, and non-canonical point encodings
//!   for `A` and `R`
//! - Matches Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), where `ed25519Alg`
//!   enforces only the 32-byte length in `check_public` and rejects off-curve
//!   public keys during signature verification (`verify` returns `false`)
//! - `Ed25519ph` uses RFC 8032 `Ed25519ph` with an empty context (`ctx = ""`)
//!   and `cad` as the message (`PH(M) = SHA-512(cad)`)

use alloc::format;
use alloc::vec::Vec;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use digest::Digest;
use ed25519_dalek::Signer as _;
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, SigAlg, SigningAlgorithm};
use crate::algs::hash::Sha512;
use crate::error::{Error, Result};

/// RFC 8032 §5.1 `dom2` domain-separation prefix for `Ed25519ph`.
const ED25519_DOM2_PREFIX: &[u8] = b"SigEd25519 no Ed25519 collisions";

/// Generate a fresh 32-byte Curve25519 seed `prv` and 32-byte `pub`.
fn generate_keypair<R: Rng + CryptoRng>(rng: &mut R) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let mut prv = Zeroizing::new(Vec::with_capacity(32));
    prv.extend_from_slice(seed.as_slice());
    (prv, vk.to_bytes().to_vec())
}

/// Derive the 32-byte Curve25519 public key from a 32-byte seed `prv`.
fn derive_public_from_seed(alg_name: &str, prv: &[u8]) -> Result<Vec<u8>> {
    let seed = seed_from_slice(alg_name, prv)?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    Ok(sk.verifying_key().to_bytes().to_vec())
}

/// Copy a 32-byte private seed into a [`Zeroizing`] array or return
/// [`Error::InvalidKey`].
fn seed_from_slice(alg_name: &str, prv: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    check_key_len(alg_name, "prv", 32, prv.len())?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(prv);
    Ok(seed)
}

/// Validate exact byte length for a Curve25519 key component.
fn check_key_len(alg_name: &str, field: &str, expected: usize, got: usize) -> Result<()> {
    if got != expected {
        return Err(Error::InvalidKey(format!(
            "{alg_name}: expected {expected}-byte {field}, got {got}"
        )));
    }
    Ok(())
}

/// Ed25519: pure EdDSA over Curve25519 with SHA-512 and ZIP-215 verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519;

impl SigningAlgorithm for Ed25519 {
    const PARAMS: AlgParams = SigAlg::Ed25519.params();

    type Hash = Sha512;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok(generate_keypair(rng))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        derive_public_from_seed(Self::PARAMS.name, prv)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        // Matches Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), where `ed25519Alg`
        // intentionally does not implement `PubChecker`: `Thumbprint` and
        // `Consistent` enforce only the 32-byte length, while off-curve bytes
        // fail signature verification (`Ok(false)` / `invalid`).
        check_key_len(
            Self::PARAMS.name,
            "pub",
            Self::PARAMS.pub_size,
            pub_key.len(),
        )
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        check_key_len(Self::PARAMS.name, "prv", Self::PARAMS.prv_size, prv.len())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        let seed = seed_from_slice(Self::PARAMS.name, prv)?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let sig = sk.try_sign(cad).map_err(|e| {
            Error::InvalidKey(format!("{}: signing failed: {e}", Self::PARAMS.name))
        })?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        if pub_key.len() != Self::PARAMS.pub_size || sig.len() != Self::PARAMS.sig_size {
            return false;
        }
        let Ok(vk) = ed25519_zebra::VerificationKey::try_from(pub_key) else {
            return false;
        };
        let Ok(sig) = ed25519_zebra::Signature::from_slice(sig) else {
            return false;
        };
        vk.verify(&sig, cad).is_ok()
    }
}

/// Ed25519ph: RFC 8032 prehashed EdDSA over Curve25519 with SHA-512, empty
/// context, and ZIP-215 cofactored verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519ph;

impl SigningAlgorithm for Ed25519ph {
    const PARAMS: AlgParams = SigAlg::Ed25519ph.params();

    type Hash = Sha512;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok(generate_keypair(rng))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        derive_public_from_seed(Self::PARAMS.name, prv)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        // Matches Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), where `ed25519Alg`
        // enforces only the 32-byte length in `check_public` and rejects
        // off-curve public keys during signature verification (`verify` returns
        // `false`).
        check_key_len(
            Self::PARAMS.name,
            "pub",
            Self::PARAMS.pub_size,
            pub_key.len(),
        )
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        check_key_len(Self::PARAMS.name, "prv", Self::PARAMS.prv_size, prv.len())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        let seed = seed_from_slice(Self::PARAMS.name, prv)?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let prehashed = sha2::Sha512::new_with_prefix(cad);
        // Empty context (`None` -> `ctx = b""`, `phflag = 1`, `len(ctx) = 0`)
        // per `Coz/registry.md` and `Coz/ed25519.go`.
        let sig = sk.sign_prehashed(prehashed, None).map_err(|e| {
            Error::InvalidKey(format!("{}: signing failed: {e}", Self::PARAMS.name))
        })?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        if pub_key.len() != Self::PARAMS.pub_size || sig.len() != Self::PARAMS.sig_size {
            return false;
        }
        let Ok(pub_bytes): core::result::Result<[u8; 32], _> = pub_key.try_into() else {
            return false;
        };
        let Ok(r_bytes): core::result::Result<[u8; 32], _> = sig[..32].try_into() else {
            return false;
        };
        let Ok(s_bytes): core::result::Result<[u8; 32], _> = sig[32..].try_into() else {
            return false;
        };

        // `CompressedEdwardsY::decompress` accepts non-canonical encodings
        // (`y >= p` reduced mod `p`, sign bit on `x = 0`) and low-order points,
        // as required by ZIP-215.
        let Some(a_point) = CompressedEdwardsY(pub_bytes).decompress() else {
            return false;
        };
        let Some(r_point) = CompressedEdwardsY(r_bytes).decompress() else {
            return false;
        };

        // Reject `S >= L` to prevent signature malleability; accept `S = 0`.
        let Some(s_scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return false;
        };

        // `k = SHA-512(dom2(1, "") || R || A || PH(cad)) mod L` where
        // `PH(cad) = SHA-512(cad)`.
        let ph = sha2::Sha512::digest(cad);
        let h = sha2::Sha512::new()
            .chain_update(ED25519_DOM2_PREFIX)
            .chain_update([1u8, 0u8]) // phflag = 1, empty context (len = 0)
            .chain_update(r_bytes)
            .chain_update(pub_bytes)
            .chain_update(ph);
        let k_scalar = Scalar::from_hash(h);

        // Cofactored ZIP-215 check: `[8]R = [8]([S]B - [k]A)`, equivalently
        // `[8](([S]B - [k]A) - R) == O`.
        let diff =
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&k_scalar, &(-a_point), &s_scalar)
                - r_point;
        diff.mul_by_cofactor().is_identity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use crate::alg::HashAlgorithm;
    use crate::b64;

    #[test]
    fn zip215_vectors_match_coz_1_0() {
        let cad = Sha512::hash(br#"{"alg":"Ed25519"}"#);

        let pub_normal = b64::decode("snSQwF-LIx4WR6CQE04_buClPUt-CzPl24zI6CKDgYY").unwrap();
        let pub_id = b64::decode("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let pub_id_nc = b64::decode("7v_______________________________________38").unwrap();

        assert!(Ed25519::check_public(&pub_normal).is_ok());
        assert!(Ed25519::check_public(&pub_id).is_ok());
        assert!(Ed25519::check_public(&pub_id_nc).is_ok());

        // Off-curve 32-byte encoding (y = 2) passes check_public (matching Go
        // `Coz_1.0.0`) and is rejected during signature verification.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(Ed25519::check_public(&off_curve).is_ok());
        assert!(!Ed25519::verify(&off_curve, &cad, &[0u8; 64]));

        // Wrong-length public keys fail check_public with ErrorCode::Key.
        assert_eq!(
            Ed25519::check_public(&[0u8; 31]).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Ed25519::check_public(&[0u8; 33]).unwrap_err().code(),
            ErrorCode::Key
        );

        let sig_valid = b64::decode(
            "i2k9YvEdunWHPeGTEmKGH62JpDsViacHpCqFLHhkGzNoIpywxxr6Qhj-xsKFsEU1e-sAdfK8k7lbIreFgd1LAw",
        )
        .unwrap();
        let sig_s_plus_l = b64::decode(
            "i2k9YvEdunWHPeGTEmKGH62JpDsViacHpCqFLHhkGzNV9pEN4n0Mm-6avmVkqiRKe-sAdfK8k7lbIreFgd1LEw",
        )
        .unwrap();
        let sig_low_order = b64::decode(
            "7P_______________________________________38AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_s_zero = b64::decode(
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_nc_r = b64::decode(
            "7v_______________________________________38AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_s_eq_l = b64::decode(
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADt0_VcGmMSWNac96Le-d4UAAAAAAAAAAAAAAAAAAAAEA",
        )
        .unwrap();

        assert!(Ed25519::verify(&pub_normal, &cad, &sig_valid));
        assert!(!Ed25519::verify(&pub_normal, &cad, &sig_s_plus_l));
        assert!(Ed25519::verify(&pub_id, &cad, &sig_low_order));
        assert!(Ed25519::verify(&pub_id, &cad, &sig_s_zero));
        assert!(Ed25519::verify(&pub_id_nc, &cad, &sig_s_zero));
        assert!(Ed25519::verify(&pub_id, &cad, &sig_nc_r));
        assert!(!Ed25519::verify(&pub_id, &cad, &sig_s_eq_l));
    }

    #[test]
    fn ed25519ph_zip215_vectors_match_coz_1_0() {
        let cad = Sha512::hash(br#"{"alg":"Ed25519ph"}"#);

        let pub_id = b64::decode("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let pub_id_nc = b64::decode("7v_______________________________________38").unwrap();

        assert!(Ed25519ph::check_public(&pub_id).is_ok());
        assert!(Ed25519ph::check_public(&pub_id_nc).is_ok());

        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(Ed25519ph::check_public(&off_curve).is_ok());
        assert!(!Ed25519ph::verify(&off_curve, &cad, &[0u8; 64]));

        let sig_low_order = b64::decode(
            "7P_______________________________________38AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_s_zero = b64::decode(
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_nc_r = b64::decode(
            "7v_______________________________________38AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let sig_s_eq_l = b64::decode(
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADt0_VcGmMSWNac96Le-d4UAAAAAAAAAAAAAAAAAAAAEA",
        )
        .unwrap();

        assert!(Ed25519ph::verify(&pub_id, &cad, &sig_low_order));
        assert!(Ed25519ph::verify(&pub_id, &cad, &sig_s_zero));
        assert!(Ed25519ph::verify(&pub_id_nc, &cad, &sig_s_zero));
        assert!(Ed25519ph::verify(&pub_id, &cad, &sig_nc_r));
        assert!(!Ed25519ph::verify(&pub_id, &cad, &sig_s_eq_l));
    }
}
