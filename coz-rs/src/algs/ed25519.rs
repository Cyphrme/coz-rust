//! Built-in Coz 1.0 Ed25519 signing algorithm (ZIP-215 verification).
//!
//! Verification follows Coz 1.0 / ZIP-215:
//! - Cofactored verification equation `[8]R = [8]([S]B - [k]A)`
//! - Rejects `S >= L`
//! - Accepts `S = 0`, low-order `A` and `R`, and non-canonical point encodings
//!   for `A` and `R`
//! - Matches Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), where `ed25519Alg`
//!   enforces only the 32-byte length in `check_public` and rejects off-curve
//!   public keys during signature verification (`verify` returns `false`)

use alloc::format;
use alloc::vec::Vec;

use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, SigAlg, SigningAlgorithm};
use crate::algs::hash::Sha512;
use crate::error::{Error, Result};

/// Ed25519: pure EdDSA over Curve25519 with SHA-512 and ZIP-215 verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519;

impl SigningAlgorithm for Ed25519 {
    const PARAMS: AlgParams = SigAlg::Ed25519.params();

    type Hash = Sha512;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        let sk = ed25519_zebra::SigningKey::from(*seed);
        let vk = sk.verification_key();
        Ok((seed.to_vec(), vk.as_ref().to_vec()))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        if prv.len() != Self::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                Self::PARAMS.name,
                Self::PARAMS.prv_size,
                prv.len()
            )));
        }
        let sk = ed25519_zebra::SigningKey::try_from(prv)
            .map_err(|_| Error::InvalidKey(format!("{}: invalid seed", Self::PARAMS.name)))?;
        Ok(sk.verification_key().as_ref().to_vec())
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        // Matches Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), where `ed25519Alg`
        // intentionally does not implement `PubChecker`: `Thumbprint` and
        // `Consistent` enforce only the 32-byte length, while off-curve bytes
        // fail signature verification (`Ok(false)` / `invalid`).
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

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        if prv.len() != Self::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                Self::PARAMS.name,
                Self::PARAMS.prv_size,
                prv.len()
            )));
        }
        let sk = ed25519_zebra::SigningKey::try_from(prv)
            .map_err(|_| Error::InvalidKey(format!("{}: invalid seed", Self::PARAMS.name)))?;
        Ok(sk.sign(cad).to_bytes().to_vec())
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
}
