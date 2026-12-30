//! Built-in Coz 1.0 `BLS12-381` minimal-signature-size BLS signing algorithm.
//!
//! Conforms to the Coz 1.0 specification and `Cyphrme/Coz`:
//! - **Ciphersuite:** basic (`NUL`) minimal-signature-size BLS over BLS12-381
//!   with DST `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`.
//! - **Serialization (ZCash compressed):**
//!   - `prv`: 32-byte big-endian scalar `d` strictly in `[1, r - 1]`
//!   - `pub`: 96-byte compressed G2 point
//!   - `sig`: 48-byte compressed G1 point
//! - **Message:** raw `cad` (not pre-hashed by Coz; BLS hashes `cad` to G1
//!   internally via `XMD:SHA-256_SSWU_RO_NUL_`).
//! - **Validation:** rejects `prv == 0` or `prv >= r`, and rejects `pub` or
//!   `sig` that is uncompressed, has coordinates `>= p`, is off-curve, is the
//!   point at infinity, or is outside the prime-order `r` subgroup.

use alloc::format;
use alloc::vec::Vec;

use blst::BLST_ERROR;
use blst::min_sig::{PublicKey, SecretKey, Signature};
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, SigAlg, SigningAlgorithm};
use crate::algs::hash::Sha256;
use crate::error::{Error, Result};

/// Domain separation tag for Coz 1.0 `BLS12-381` (basic minimal-signature-size
/// ciphersuite from `draft-irtf-cfrg-bls-signature`).
pub const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

/// ZCash compressed point flag (MSB of the first serialized byte).
const COMPRESSED_FLAG: u8 = 0x80;

/// BLS12-381 prime subgroup order `r` in big-endian byte order:
/// `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`.
const BLS12_381_R: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Return `true` iff big-endian 32-byte `prv` represents an integer strictly
/// in `[1, r - 1]`.
///
/// Uses branchless byte scans over all 32 bytes so scalar range checks do not
/// short-circuit on secret bytes.
fn is_scalar_in_range(prv: &[u8; 32]) -> bool {
    let mut or_acc = 0u8;
    for &b in prv {
        or_acc |= b;
    }

    // 256-bit unsigned subtraction `prv - BLS12_381_R`: borrow-out is 1 iff `prv < r`.
    let mut borrow = 0u16;
    let mut i = 32;
    while i > 0 {
        i -= 1;
        let diff = (prv[i] as u16)
            .wrapping_sub(BLS12_381_R[i] as u16)
            .wrapping_sub(borrow);
        borrow = (diff >> 15) & 1;
    }

    or_acc != 0 && borrow == 1
}

/// Parse and validate a 32-byte big-endian BLS12-381 private scalar in `[1, r - 1]`.
fn parse_secret_key(prv: &[u8]) -> Result<SecretKey> {
    let Ok(prv_arr) = <&[u8; 32]>::try_from(prv) else {
        return Err(Error::InvalidKey(format!(
            "{}: expected {}-byte prv, got {}",
            Bls12_381::PARAMS.name,
            Bls12_381::PARAMS.prv_size,
            prv.len()
        )));
    };
    // Explicitly enforce `1 <= d < r` independently of `blst::min_sig::SecretKey::from_bytes`.
    if !is_scalar_in_range(prv_arr) {
        return Err(Error::InvalidKey(format!(
            "{}: prv scalar must be in [1, r - 1]",
            Bls12_381::PARAMS.name
        )));
    }
    SecretKey::from_bytes(prv_arr).map_err(|_| {
        Error::InvalidKey(format!(
            "{}: prv scalar must be in [1, r - 1]",
            Bls12_381::PARAMS.name
        ))
    })
}

/// Parse and validate a 96-byte compressed BLS12-381 G2 public key.
///
/// Rejects wrong length, uncompressed encodings, coordinates `>= p`, off-curve
/// points, the point at infinity, and points outside the prime-order `r`
/// subgroup.
fn parse_public_key(pub_key: &[u8]) -> Result<PublicKey> {
    if pub_key.len() != Bls12_381::PARAMS.pub_size {
        return Err(Error::InvalidKey(format!(
            "{}: expected {}-byte pub, got {}",
            Bls12_381::PARAMS.name,
            Bls12_381::PARAMS.pub_size,
            pub_key.len()
        )));
    }
    if (pub_key[0] & COMPRESSED_FLAG) == 0 {
        return Err(Error::InvalidKey(format!(
            "{}: pub must use compressed G2 encoding",
            Bls12_381::PARAMS.name
        )));
    }
    let pk = PublicKey::uncompress(pub_key).map_err(|_| {
        Error::InvalidKey(format!(
            "{}: pub is not a valid compressed G2 point",
            Bls12_381::PARAMS.name
        ))
    })?;
    pk.validate().map_err(|_| {
        Error::InvalidKey(format!(
            "{}: pub must be a non-identity point in the G2 prime-order subgroup",
            Bls12_381::PARAMS.name
        ))
    })?;
    Ok(pk)
}

/// Parse and validate a 48-byte compressed BLS12-381 G1 signature.
///
/// Rejects wrong length, uncompressed encodings, coordinates `>= p`, off-curve
/// points, the point at infinity, and points outside the prime-order `r`
/// subgroup.
fn parse_signature(sig: &[u8]) -> Option<Signature> {
    if sig.len() != Bls12_381::PARAMS.sig_size || (sig[0] & COMPRESSED_FLAG) == 0 {
        return None;
    }
    let parsed = Signature::uncompress(sig).ok()?;
    // Enforce both `!is_infinity` (`sig_infcheck = true`) and G1 subgroup membership.
    parsed.validate(true).ok()?;
    Some(parsed)
}

/// `BLS12-381`: minimal-signature-size BLS signatures over BLS12-381 (Coz 1.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bls12_381;

impl SigningAlgorithm for Bls12_381 {
    const PARAMS: AlgParams = SigAlg::Bls12_381.params();

    type Hash = Sha256;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let mut ikm = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *ikm);
        let sk = SecretKey::key_gen(&*ikm, &[]).map_err(|_| {
            Error::InvalidKey(format!("{}: key generation failed", Self::PARAMS.name))
        })?;
        let prv_arr = Zeroizing::new(sk.to_bytes());
        if !is_scalar_in_range(&prv_arr) {
            return Err(Error::InvalidKey(format!(
                "{}: generated scalar out of range",
                Self::PARAMS.name
            )));
        }
        let mut prv = Zeroizing::new(Vec::with_capacity(Self::PARAMS.prv_size));
        prv.extend_from_slice(prv_arr.as_slice());
        let pub_bytes = sk.sk_to_pk().to_bytes();
        Ok((prv, pub_bytes.to_vec()))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        let sk = parse_secret_key(prv)?;
        Ok(sk.sk_to_pk().to_bytes().to_vec())
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        parse_public_key(pub_key).map(|_| ())
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        parse_secret_key(prv).map(|_| ())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        let sk = parse_secret_key(prv)?;
        Ok(sk.sign(cad, BLS_DST, &[]).to_bytes().to_vec())
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = parse_public_key(pub_key) else {
            return false;
        };
        let Some(parsed_sig) = parse_signature(sig) else {
            return false;
        };
        // Enforce both G1 subgroup check (`true`) and G2 public-key validation (`true`).
        parsed_sig.verify(true, cad, BLS_DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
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
    fn scalar_range_boundaries() {
        assert!(!is_scalar_in_range(&[0u8; 32]));
        assert!(!is_scalar_in_range(&BLS12_381_R));

        let mut r_plus_1 = BLS12_381_R;
        r_plus_1[31] = 0x02;
        assert!(!is_scalar_in_range(&r_plus_1));
        assert!(!is_scalar_in_range(&[0xffu8; 32]));

        let mut one = [0u8; 32];
        one[31] = 0x01;
        assert!(is_scalar_in_range(&one));

        let mut r_minus_1 = BLS12_381_R;
        r_minus_1[31] = 0x00;
        assert!(is_scalar_in_range(&r_minus_1));

        // High byte < r[0] with remaining bytes 0xff must be < r.
        let mut high_lt = [0xffu8; 32];
        high_lt[0] = BLS12_381_R[0] - 1;
        assert!(is_scalar_in_range(&high_lt));

        // High byte > r[0] with remaining bytes 0x00 must be >= r.
        let mut high_gt = [0x00u8; 32];
        high_gt[0] = BLS12_381_R[0] + 1;
        assert!(!is_scalar_in_range(&high_gt));
    }

    #[test]
    fn generate_sign_verify_round_trip_no_std() {
        let mut rng = FixedRng(17);
        let (prv, pub_k) = Bls12_381::generate(&mut rng).unwrap();
        assert_eq!(prv.len(), 32);
        assert_eq!(pub_k.len(), 96);
        assert_eq!(Bls12_381::derive_public(&prv).unwrap(), pub_k);
        assert!(Bls12_381::check_private(&prv).is_ok());
        assert!(Bls12_381::check_public(&pub_k).is_ok());

        let cad = [0xabu8; 32];
        let sig1 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        let sig2 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        assert_eq!(sig1.len(), 48);
        assert_eq!(sig1, sig2, "BLS signing must be deterministic");
        assert!(Bls12_381::verify(&pub_k, &cad, &sig1));

        let mut bad_cad = cad;
        bad_cad[0] ^= 1;
        assert!(!Bls12_381::verify(&pub_k, &bad_cad, &sig1));

        assert_eq!(
            Bls12_381::check_private(&[0u8; 32]).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Bls12_381::check_private(&BLS12_381_R).unwrap_err().code(),
            ErrorCode::Key
        );
    }
}
