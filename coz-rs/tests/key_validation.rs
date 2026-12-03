//! A public key is validated where it is built from `(alg, pub)`: the bytes
//! must be a key of the algorithm (right length, a point on the curve), and
//! `verify_json` can never succeed under a key the construction refuses.
//! Per Coz issue #16, Ed25519 low-order and non-canonical points are keys.

use coz_rs::{Alg, compute_thumbprint_for_alg, verify_json};
use proptest::prelude::*;

const ALGS: [&str; 4] = ["ES256", "ES384", "ES512", "Ed25519"];

fn generated(alg: &str) -> Vec<u8> {
    Alg::from_str(alg)
        .expect("a supported algorithm")
        .generate_keypair()
        .pub_bytes
}

/// Accepts first, so the refusals cannot pass because every key is refused.
#[test]

fn a_generated_key_is_accepted_and_its_malformed_variants_are_refused() {
    for alg in ALGS {
        let bytes = generated(alg);
        assert!(
            compute_thumbprint_for_alg(alg, &bytes).is_some(),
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
            assert!(
                compute_thumbprint_for_alg(alg, &bad).is_none(),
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
        prop_assert!(compute_thumbprint_for_alg(alg, &bytes).is_none());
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
            compute_thumbprint_for_alg("Ed25519", &p).is_some(),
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
    assert!(compute_thumbprint_for_alg("Ed25519", &nc).is_some());
    // x-sign bit set on a y whose x is zero.
    let mut neg_id = vec![0u8; 32];
    neg_id[0] = 1;
    neg_id[31] = 0x80;
    assert!(compute_thumbprint_for_alg("Ed25519", &neg_id).is_some());
}

/// Bytes that decode to no curve point are not an Ed25519 key. y = 2 has no
/// x on the curve.
#[test]
fn an_ed25519_encoding_off_the_curve_is_refused() {
    let mut y2 = vec![0u8; 32];
    y2[0] = 2;
    assert!(compute_thumbprint_for_alg("Ed25519", &y2).is_none());
}

/// Coz issue #16 accepts low-order A and R: under the identity key,
/// R = identity and S = 0 verifies every message.
#[test]
fn identity_key_with_identity_r_verifies_per_issue_16() {
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    let mut id = vec![0u8; 32];
    id[0] = 1;
    let pay = br#"{"alg":"Ed25519","now":1}"#;
    assert_eq!(verify_json(pay, &sig, "Ed25519", &id), Some(true));
}

/// Verify cannot succeed for a key construction would refuse.
#[test]
fn verify_json_refuses_wrong_length_keys() {
    for alg in ALGS {
        let mut bytes = generated(alg);
        bytes.push(0);
        assert_ne!(
            verify_json(br#"{"alg":"x"}"#, &[0u8; 96], alg, &bytes),
            Some(true)
        );
    }
}
