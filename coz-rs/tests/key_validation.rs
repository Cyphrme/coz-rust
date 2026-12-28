//! Public key validation rules matching Go `Coz_1.0.0`:
//! - ECDSA keys (`ES256`, `ES384`, `ES512`) must be the exact length and a valid
//!   point on the curve in `Key::thumbprint` / `Key::consistent` (`ErrorCode::Key`).
//! - Ed25519 enforces only the 32-byte length in `Key::thumbprint` / `Key::consistent`
//!   (matching `Cyphrme/Coz/ed25519.go`), while off-curve 32-byte encodings (such as
//!   `y = 2`) fail verification with `Ok(false)` (`invalid`). Low-order and
//!   non-canonical Ed25519 points verify per ZIP-215 / issue #16.

use coz_rs::{Coz, ErrorCode, Key, NonEmptyB64, Registry};
use proptest::prelude::*;

const ALGS: [&str; 4] = ["ES256", "ES384", "ES512", "Ed25519"];

fn generated(alg: &str) -> Vec<u8> {
    let reg = Registry::standard();
    Key::generate(alg, &reg)
        .expect("a supported algorithm")
        .pub_key
        .expect("asymmetric pub")
}

fn check_tmb(alg: &str, pub_bytes: &[u8]) -> coz_rs::Result<coz_rs::Thumbprint> {
    let reg = Registry::standard();
    let key = Key {
        alg: Some(alg.into()),
        pub_key: Some(pub_bytes.to_vec()),
        ..Key::default()
    };
    key.thumbprint(&reg)
}

/// Accepts first, so the refusals cannot pass because every key is refused.
#[test]
fn a_generated_key_is_accepted_and_its_malformed_variants_are_refused() {
    for alg in ALGS {
        let bytes = generated(alg);
        assert!(
            check_tmb(alg, &bytes).is_ok(),
            "{alg}: a generated key was refused"
        );
        let mut longer = bytes.clone();
        longer.push(0x5a);
        let shorter = bytes[..bytes.len() - 1].to_vec();
        let mut bad_keys = vec![("one byte more", longer), ("one byte fewer", shorter)];
        // All-zero is a valid Ed25519 point (y = 0, order 4), not a valid ECDSA one.
        if alg != "Ed25519" {
            bad_keys.push(("all zero", vec![0u8; bytes.len()]));
        }
        for (what, bad) in bad_keys {
            assert_eq!(
                check_tmb(alg, &bad).unwrap_err().code(),
                ErrorCode::Key,
                "{alg}: a key of {what} was accepted"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn a_right_length_key_off_the_curve_is_refused(
        alg in prop::sample::select(vec!["ES256", "ES384", "ES512"]),
        at in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let mut bytes = generated(alg);
        let i = at.index(bytes.len());
        bytes[i] ^= flip;
        prop_assert_eq!(check_tmb(alg, &bytes).unwrap_err().code(), ErrorCode::Key);
    }
}

/// The eight small-order points of Edwards25519 in canonical encoding.
fn small_order_points() -> Vec<Vec<u8>> {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    };
    [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ]
    .iter()
    .map(|h| hex(h))
    .collect()
}

#[test]
fn every_small_order_ed25519_point_is_accepted() {
    for p in small_order_points() {
        assert!(
            check_tmb("Ed25519", &p).is_ok(),
            "small-order point {p:02x?} refused"
        );
    }
}

#[test]
fn non_canonical_ed25519_encodings_are_accepted() {
    // y = p + 1 (0xee ff.. 7f), the identity's non-canonical form.
    let mut nc = vec![0xffu8; 32];
    nc[0] = 0xee;
    nc[31] = 0x7f;
    assert!(check_tmb("Ed25519", &nc).is_ok());
    // x-sign bit set on a y whose x is zero.
    let mut neg_id = vec![0u8; 32];
    neg_id[0] = 1;
    neg_id[31] = 0x80;
    assert!(check_tmb("Ed25519", &neg_id).is_ok());
}

/// Matching Go `Coz_1.0.0` (`Cyphrme/Coz/ed25519.go`), an off-curve 32-byte
/// Ed25519 encoding (such as `y = 2`) passes `Key::thumbprint` (length check
/// only) and is rejected during `Key::verify_coz` with `Ok(false)` (`invalid`),
/// while wrong-length Ed25519 public keys fail with `ErrorCode::Key`.
#[test]
fn an_ed25519_encoding_off_the_curve_fails_verification_not_thumbprint() {
    let reg = Registry::standard();
    let mut y2 = vec![0u8; 32];
    y2[0] = 2;
    assert!(check_tmb("Ed25519", &y2).is_ok());

    let key = Key {
        alg: Some("Ed25519".into()),
        pub_key: Some(y2),
        ..Key::default()
    };
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    let coz = Coz {
        pay: Some(br#"{"alg":"Ed25519","now":1}"#.to_vec()),
        sig: Some(NonEmptyB64::new(sig).unwrap()),
        ..Coz::default()
    };
    assert!(!key.verify_coz(&coz, &reg).unwrap());

    assert_eq!(
        check_tmb("Ed25519", &[0u8; 31]).unwrap_err().code(),
        ErrorCode::Key
    );
    assert_eq!(
        check_tmb("Ed25519", &[0u8; 33]).unwrap_err().code(),
        ErrorCode::Key
    );
}

/// Coz issue #16 accepts low-order A and R: under the identity key,
/// R = identity and S = 0 verifies every message.
#[test]
fn identity_key_with_identity_r_verifies_per_issue_16() {
    let reg = Registry::standard();
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    let mut id = vec![0u8; 32];
    id[0] = 1;
    let key = Key {
        alg: Some("Ed25519".into()),
        pub_key: Some(id),
        ..Key::default()
    };
    let coz = Coz {
        pay: Some(br#"{"alg":"Ed25519","now":1}"#.to_vec()),
        sig: Some(NonEmptyB64::new(sig).unwrap()),
        ..Coz::default()
    };
    assert!(key.verify_coz(&coz, &reg).unwrap());
}

/// Verify cannot succeed for a key construction would refuse.
#[test]
fn verify_coz_refuses_wrong_length_keys() {
    let reg = Registry::standard();
    for alg in ALGS {
        let mut bytes = generated(alg);
        bytes.push(0);
        let key = Key {
            alg: Some(alg.into()),
            pub_key: Some(bytes),
            ..Key::default()
        };
        let coz = Coz {
            pay: Some(format!(r#"{{"alg":"{alg}"}}"#).into_bytes()),
            sig: Some(NonEmptyB64::new(vec![0u8; 64]).unwrap()),
            ..Coz::default()
        };
        assert_eq!(
            key.verify_coz(&coz, &reg).unwrap_err().code(),
            ErrorCode::Key
        );
    }
}
