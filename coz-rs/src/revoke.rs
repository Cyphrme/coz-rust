//! Coz 1.0 key revocation constants and helpers.
//!
//! Keys are self-revoked by signing a payload containing `rvk` (`1..=2^53 - 1`).
//! Revoke payloads are bounded by [`RVK_MAX_SIZE`] (`2048` bytes by default) to
//! prevent denial-of-service attacks. Classical keys whose `pub` is at most
//! [`REVOKE_PUB_MAX`] (`132` bytes, matching `ES512`) embed `"pub"` in `pay`;
//! larger post-quantum keys omit `"pub"` from `pay` and attach a public-only
//! [`Key`](crate::Key) in `coz.key` via [`Key::revoke_with_key`](crate::Key::revoke_with_key)
//! or [`SigningKey::revoke_with_key`].

use rand_core::{CryptoRng, Rng};

#[cfg(feature = "std")]
use crate::alg::FallibleSysRng;
use crate::alg::SigningAlgorithm;
use crate::coz::{Coz, DEFAULT_MAX_RVK_SIZE, Pay};
use crate::error::{Error, Result};
use crate::key::SigningKey;
use crate::timestamp::{MAX_SAFE_TIMESTAMP, Timestamp};

/// Maximum allowed payload size in bytes for revoke messages (default `2048`).
///
/// Mirrors [`DEFAULT_MAX_RVK_SIZE`] (`MaxRvkSize` in `Cyphrme/Coz`).
pub const RVK_MAX_SIZE: usize = DEFAULT_MAX_RVK_SIZE;

/// Maximum public key size in bytes embedded directly inside a revoke `pay`
/// (`132` bytes — `ES512`'s public key size, the largest classical key).
///
/// Keys with larger public keys (such as `MLDSA65-Ed25519`) omit `"pub"` from
/// `pay` and instead carry the public-only key in `coz.key`.
pub const REVOKE_PUB_MAX: usize = 132;

/// Self-revoke `key` at optional timestamp `now` (defaults to current UTC time
/// when `None`, requiring the `std` feature), returning a signed revoke [`Coz`]
/// and marking `key` as revoked atomically on success.
#[cfg(feature = "std")]
pub fn revoke<A: SigningAlgorithm>(key: &mut SigningKey<A>, now: Option<i64>) -> Result<Coz> {
    let ts = match now {
        Some(t) => Timestamp::new(t)?,
        None => Timestamp::now()?,
    };
    let mut rng = FallibleSysRng::new();
    let prev_rvk = key.rvk();
    let res = key.revoke_with_rng(ts, &mut rng);
    if let Err(err) = rng.check() {
        key.restore_rvk(prev_rvk);
        return Err(err);
    }
    res
}

/// `#![no_std]` self-revocation helper using an explicit `now` timestamp and
/// [`CryptoRng`].
pub fn revoke_with_rng<A: SigningAlgorithm, R: Rng + CryptoRng>(
    key: &mut SigningKey<A>,
    now: Timestamp,
    rng: &mut R,
) -> Result<Coz> {
    key.revoke_with_rng(now, rng)
}

/// Validate that a revoke payload does not exceed [`RVK_MAX_SIZE`] bytes.
pub fn validate_revoke_size(pay: &Pay, size: usize) -> Result<()> {
    if pay.is_revoke() && RVK_MAX_SIZE > 0 && size > RVK_MAX_SIZE {
        return Err(Error::RevokeTooLarge {
            size,
            max: RVK_MAX_SIZE,
        });
    }
    Ok(())
}

/// Check if an integer timestamp represents an active revocation
/// (`1..=MAX_SAFE_TIMESTAMP`).
#[must_use]
pub const fn is_valid_rvk(rvk: i64) -> bool {
    rvk > 0 && (rvk as u64) <= MAX_SAFE_TIMESTAMP
}

#[cfg(all(test, feature = "std", feature = "ecdsa"))]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use crate::algs::ecdsa::ES256;

    #[test]
    fn revoke_creates_valid_coz_and_marks_key_revoked() {
        let mut key = SigningKey::<ES256>::generate().unwrap();
        let coz = revoke(&mut key, Some(1_623_132_000)).unwrap();

        assert!(key.is_revoked());
        assert_eq!(key.rvk(), Some(Timestamp::new(1_623_132_000).unwrap()));
        assert!(key.verifying_key().verify_coz(&coz).unwrap());

        let pay = Pay::from_json_bytes(coz.pay.as_deref().unwrap()).unwrap();
        assert_eq!(pay.now, Some(1_623_132_000));
        assert_eq!(pay.rvk, Some(1_623_132_000));
        assert!(pay.is_revoke());
        assert!(pay.has_custom("pub"));
    }

    #[test]
    fn revoke_with_current_time() {
        let mut key = SigningKey::<ES256>::generate().unwrap();
        let coz = revoke(&mut key, None).unwrap();

        assert!(key.verifying_key().verify_coz(&coz).unwrap());
        let pay = Pay::from_json_bytes(coz.pay.as_deref().unwrap()).unwrap();
        assert!(pay.now.unwrap() > 0);
        assert!(pay.is_revoke());
    }

    #[test]
    fn revoke_invalid_timestamp_leaves_key_active() {
        let mut key = SigningKey::<ES256>::generate().unwrap();

        assert_eq!(
            revoke(&mut key, Some(0)).unwrap_err().code(),
            ErrorCode::Timestamp
        );
        assert_eq!(
            revoke(&mut key, Some(-1)).unwrap_err().code(),
            ErrorCode::Timestamp
        );
        assert!(!key.is_revoked());
    }

    #[test]
    fn validate_revoke_size_bounds() {
        let mut pay = Pay::new();
        pay.rvk = Some(1_623_132_000);
        assert!(validate_revoke_size(&pay, 100).is_ok());
        assert!(validate_revoke_size(&pay, RVK_MAX_SIZE).is_ok());
        assert_eq!(
            validate_revoke_size(&pay, RVK_MAX_SIZE + 1)
                .unwrap_err()
                .code(),
            ErrorCode::RevokeSize
        );

        let non_rvk = Pay::new();
        assert!(validate_revoke_size(&non_rvk, 10_000).is_ok());
    }

    #[test]
    fn is_valid_rvk_values() {
        let max_safe = MAX_SAFE_TIMESTAMP as i64;
        assert!(!is_valid_rvk(0));
        assert!(!is_valid_rvk(-1));
        assert!(is_valid_rvk(1));
        assert!(is_valid_rvk(1_623_132_000));
        assert!(is_valid_rvk(max_safe));
        assert!(!is_valid_rvk(max_safe + 1));
    }
}
