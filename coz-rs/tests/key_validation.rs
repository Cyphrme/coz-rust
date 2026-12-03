//! A public key is validated where it is built from `(alg, pub)`: the bytes
//! must be a key of the algorithm (right length, a point on the curve, not a
//! small-order point), and `verify_json` can never succeed under a key the
//! construction refuses.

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
#[ignore = "RED(public-key-validation): compute_thumbprint_for_alg hashes any bytes"]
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
        let zeroed = vec![0u8; bytes.len()];
        for (what, bad) in [
            ("one byte more", longer),
            ("one byte fewer", shorter),
            ("all zero", zeroed),
        ] {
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
    #[ignore = "RED(public-key-validation): right-length bytes off the curve get a thumbprint"]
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
#[ignore = "RED(public-key-validation): small-order Ed25519 keys are accepted"]
fn every_small_order_ed25519_point_is_refused() {
    for p in small_order_points() {
        assert!(
            compute_thumbprint_for_alg("Ed25519", &p).is_none(),
            "small-order point {p:02x?} accepted"
        );
    }
}

#[test]
#[ignore = "RED(public-key-validation): non-canonical Ed25519 encodings are accepted"]
fn a_non_canonical_ed25519_encoding_is_refused() {
    // y + p for the canonical y of a real key is not possible for all y, so
    // use the identity's non-canonical form: y = p + 1 (0xee ff.. 7f).
    let mut nc = vec![0xffu8; 32];
    nc[0] = 0xee;
    nc[31] = 0x7f;
    assert!(compute_thumbprint_for_alg("Ed25519", &nc).is_none());
    // High bit (x sign) set on a y whose x is zero is non-canonical.
    let mut neg_id = vec![0u8; 32];
    neg_id[0] = 1;
    neg_id[31] = 0x80;
    assert!(compute_thumbprint_for_alg("Ed25519", &neg_id).is_none());
}

/// Under the identity key, R = identity and S = 0 verifies every message
/// under non-strict Ed25519 verification.
#[test]
#[ignore = "RED(forged-signature-verifies): verify_json accepts a forgery under a small-order key"]
fn a_signature_no_key_made_does_not_verify_under_a_small_order_key() {
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    let mut id = vec![0u8; 32];
    id[0] = 1;
    for now in 0..64 {
        let pay = format!(r#"{{"alg":"Ed25519","now":{now}}}"#);
        assert_ne!(
            verify_json(pay.as_bytes(), &sig, "Ed25519", &id),
            Some(true),
            "forged signature verified"
        );
    }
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
