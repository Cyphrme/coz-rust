#![cfg(feature = "ed25519")]

//! Coz 1.0 `Ed25519ph` conformance, RFC 8032 §7.3, ZIP-215 edge-case, and
//! property-based test suite.
//!
//! Uses a local [`Registry`] with [`Ed25519ph`] registered so tests remain
//! independent of `Registry::standard()` wiring.

use std::collections::BTreeMap;
use std::convert::Infallible;

use coz_rs::algs::ed25519::{Ed25519, Ed25519ph};
use coz_rs::algs::hash::Sha512;
use coz_rs::{
    AlgUse, Coz, Curve, ErrorCode, FamAlg, GenAlg, HashAlgorithm, Key, NonEmptyB64, Pay, Registry,
    SigAlg, SigningAlgorithm, SigningKey, Timestamp, VerifyingKey, b64,
};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use proptest::prelude::*;
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::Digest as _;
use zeroize::Zeroizing;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

/// Ed25519 prime-order subgroup order `L` in little-endian bytes:
/// `L = 2^252 + 27742317777372353535851937790883648493`.
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// All 8 canonical encodings of Curve25519 8-torsion (small-order) points.
const SMALL_ORDER_POINTS_HEX: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000", // order 1 (identity)
    "0000000000000000000000000000000000000000000000000000000000000000", // order 4
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (0, -1)
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
    "0000000000000000000000000000000000000000000000000000000000000080", // order 4
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
];

/// Non-canonical Curve25519 small-order point encodings accepted under ZIP-215:
/// `y >= p` (reduced mod `p`) and sign bit set when `x = 0`.
const NON_CANONICAL_POINTS_HEX: [&str; 4] = [
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // identity, y = p + 1
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 4, y = p
    "0100000000000000000000000000000000000000000000000000000000000080", // identity, x = 0, sign=1
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // order 2, x = 0, sign=1
];

/// Deterministic SplitMix64 RNG for `#![no_std]`-compatible test signing and
/// key generation (never for production cryptography).
struct DetTestRng(u64);

impl DetTestRng {
    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl TryRng for DetTestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DetTestRng {}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex string must have even length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Add the subgroup order `L` to a canonical 32-byte little-endian scalar `S < L`.
/// Since `S < L < 2^253`, `S + L < 2^254` never overflows 256 bits.
fn add_l_le(s: &[u8]) -> [u8; 32] {
    assert_eq!(s.len(), 32);
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s[i]) + u16::from(ED25519_L[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must not overflow 256 bits for S < L");
    out
}

/// Compute the RFC 8032 `Ed25519ph` challenge scalar
/// `k = SHA-512(dom2(1, "") || R || A || SHA-512(cad)) mod L` over the exact
/// raw wire bytes `r_bytes` and `a_bytes`.
fn ed25519ph_challenge(r_bytes: &[u8; 32], a_bytes: &[u8; 32], cad: &[u8]) -> Scalar {
    let ph = sha2::Sha512::digest(cad);
    let h = sha2::Sha512::new()
        .chain_update(b"SigEd25519 no Ed25519 collisions")
        .chain_update([1u8, 0u8])
        .chain_update(r_bytes)
        .chain_update(a_bytes)
        .chain_update(ph);
    Scalar::from_hash(h)
}

/// Build a local [`Registry`] with `Ed25519` and `Ed25519ph` (plus `SHA-512`)
/// registered.
fn local_registry() -> Registry {
    let mut reg = Registry::new();
    reg.register_hash::<Sha512>().unwrap();
    reg.register_sig::<Ed25519>().unwrap();
    reg.register_sig::<Ed25519ph>().unwrap();
    reg
}

#[derive(Debug, Deserialize)]
struct VectorsFixture {
    keys: BTreeMap<String, Box<RawValue>>,
    cases: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
struct VectorCase {
    name: String,
    op: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    coz: String,
    want: String,
    #[serde(default)]
    code: String,
}

#[test]
fn ed25519ph_params_match_registry_spec() {
    let p = Ed25519ph::PARAMS;
    assert_eq!(p, SigAlg::Ed25519ph.params());
    assert_eq!(p.name, "Ed25519ph");
    assert_eq!(p.genus, GenAlg::EdDsa);
    assert_eq!(p.family, FamAlg::Ec);
    assert_eq!(p.use_kind, AlgUse::Sig);
    assert_eq!(p.curve, Some(Curve::Curve25519));
    assert_eq!(p.hash, "SHA-512");
    assert_eq!(p.hash_size, 64);
    assert_eq!(p.pub_size, 32);
    assert_eq!(p.prv_size, 32);
    assert_eq!(p.sig_size, 64);
}

/// RFC 8032 §7.3 `"abc"` vector (mirrors `Cyphrme/Coz/ed25519_test.go:TestEd25519ph`):
/// Coz passes `cad` directly as the Ed25519ph message `M` with an empty context.
#[test]
fn rfc8032_section_7_3_abc_vector() {
    let reg = local_registry();
    let mut rng = DetTestRng(1);

    let prv = unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
    let pub_key = unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let want_sig = unhex(
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41\
         31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
    );
    let digest = b"abc";

    // Public key derivation matches RFC 8032 vector byte-for-byte.
    assert_eq!(Ed25519ph::derive_public(&prv).unwrap(), pub_key);

    // Direct SigningAlgorithm sign + verify.
    let sig_direct = Ed25519ph::sign_with_rng(&prv, digest, &mut rng).unwrap();
    assert_eq!(sig_direct, want_sig);
    assert!(Ed25519ph::verify(&pub_key, digest, &want_sig));

    // Typed SigningKey<Ed25519ph> / VerifyingKey<Ed25519ph>.
    let sk = SigningKey::<Ed25519ph>::from_bytes(prv.clone()).unwrap();
    assert_eq!(sk.verifying_key().public_key_bytes(), pub_key.as_slice());
    let sig_typed = sk.sign_with_rng(digest, &mut rng).unwrap();
    assert_eq!(sig_typed, want_sig);
    assert!(sk.verifying_key().verify(digest, &want_sig));

    // Wire Key + Registry.
    let key = Key {
        alg: Some("Ed25519ph".into()),
        pub_key: Some(pub_key.clone()),
        prv: Some(Zeroizing::new(prv.clone())),
        ..Key::default()
    };
    let sig_wire = key.sign_with_rng(digest, &reg, &mut rng).unwrap();
    assert_eq!(sig_wire, want_sig);
    assert!(key.verify(digest, &want_sig, &reg));

    // Malleable S + L form of the RFC 8032 signature must be rejected.
    let mut malleable = want_sig.clone();
    let s_plus_l = add_l_le(&want_sig[32..]);
    malleable[32..].copy_from_slice(&s_plus_l);
    assert!(!Ed25519ph::verify(&pub_key, digest, &malleable));
    assert!(!key.verify(digest, &malleable, &reg));

    // Cross-algorithm rejection on the exact same key and digest.
    let plain = Key {
        alg: Some("Ed25519".into()),
        pub_key: Some(pub_key),
        prv: Some(Zeroizing::new(prv)),
        ..Key::default()
    };
    let sig_plain = plain.sign_with_rng(digest, &reg, &mut rng).unwrap();
    assert_ne!(sig_plain, want_sig);
    assert!(plain.verify(digest, &sig_plain, &reg));
    assert!(!plain.verify(digest, &want_sig, &reg));
    assert!(!key.verify(digest, &sig_plain, &reg));
}

/// Executes all 5 `ed25519ph*` conformance cases from `tests/fixtures/vectors.json`
/// through `Key::from_json_bytes` -> `Coz::from_json_bytes` -> `Key::verify_coz`.
#[test]
fn vectors_json_ed25519ph_cases() {
    let reg = local_registry();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mut matched = 0usize;
    for case in &fixture.cases {
        if !case.name.starts_with("ed25519ph") {
            continue;
        }
        assert_eq!(case.op, "verify", "unexpected op for {}", case.name);
        let raw_key = fixture
            .keys
            .get(&case.key)
            .unwrap_or_else(|| panic!("missing key {} for {}", case.key, case.name));
        let key = Key::from_json_bytes(raw_key.get().as_bytes(), &reg)
            .unwrap_or_else(|e| panic!("{}: Key::from_json_bytes failed: {e}", case.name));
        let coz = Coz::from_json_bytes(case.coz.as_bytes(), &reg)
            .unwrap_or_else(|e| panic!("{}: Coz::from_json_bytes failed: {e}", case.name));

        let got = key
            .verify_coz(&coz, &reg)
            .unwrap_or_else(|e| panic!("{}: verify_coz returned unexpected err: {e}", case.name));
        let want = match case.want.as_str() {
            "valid" => true,
            "invalid" => false,
            other => panic!("{}: unexpected want={other} code={}", case.name, case.code),
        };
        assert_eq!(got, want, "vector `{}` mismatch", case.name);
        matched += 1;
    }

    assert_eq!(
        matched, 5,
        "expected exactly 5 ed25519ph cases in vectors.json"
    );
}

/// Verifies all ZIP-215 edge cases on `Ed25519ph`:
/// - All 8 small-order points as `A` and `R` (all 64 combinations) with `S = 0` accepted
/// - `S = L`, `S = L + 1`, `S = 0xff..ff`, and `S + L` rejected
/// - Non-canonical `A` and `R` (`y >= p` and negative zero sign bit) accepted
/// - Off-curve `A` passes `check_public`/`Key::from_json_bytes` and returns `Ok(false)`
///   from `Key::verify_coz` (not `Err(KEY)`)
/// - Off-curve `R` and wrong-length `sig` return `Ok(false)`; wrong-length `pub` returns `Err(KEY)`
#[test]
fn zip215_edge_cases_and_malleability() {
    let reg = local_registry();
    let mut rng = DetTestRng(42);

    // 1. All 8 small-order points (A, R) with S = 0 are accepted; with S = L rejected.
    let small_order_pts: Vec<Vec<u8>> = SMALL_ORDER_POINTS_HEX.iter().map(|h| unhex(h)).collect();
    let msg_coz_pay = br#"{"alg":"Ed25519ph","msg":"zip215-small-order"}"#;

    for (ai, a_bytes) in small_order_pts.iter().enumerate() {
        let key_json = format!(r#"{{"alg":"Ed25519ph","pub":"{}"}}"#, b64::encode(a_bytes));
        let key = Key::from_json_bytes(key_json.as_bytes(), &reg).unwrap();
        // Thumbprint computation succeeds for every 32-byte pub key.
        assert!(key.thumbprint(&reg).is_ok());

        for (ri, r_bytes) in small_order_pts.iter().enumerate() {
            // S = 0 -> [8]R = O = [8]([0]B - [k]A) holds.
            let mut sig_s0 = [0u8; 64];
            sig_s0[..32].copy_from_slice(r_bytes);
            let coz_s0 = Coz {
                pay: Some(msg_coz_pay.to_vec()),
                sig: Some(NonEmptyB64::new(sig_s0.to_vec()).unwrap()),
                ..Coz::default()
            };
            assert!(
                key.verify_coz(&coz_s0, &reg).unwrap(),
                "small-order A[{ai}], R[{ri}], S=0 must verify"
            );

            // S = L -> rejected by canonical S < L check.
            let mut sig_sl = [0u8; 64];
            sig_sl[..32].copy_from_slice(r_bytes);
            sig_sl[32..].copy_from_slice(&ED25519_L);
            let coz_sl = Coz {
                pay: Some(msg_coz_pay.to_vec()),
                sig: Some(NonEmptyB64::new(sig_sl.to_vec()).unwrap()),
                ..Coz::default()
            };
            assert!(
                !key.verify_coz(&coz_sl, &reg).unwrap(),
                "small-order A[{ai}], R[{ri}], S=L must be rejected"
            );
        }
    }

    // 2. Non-canonical encodings of A and R are accepted with S = 0, rejected with S = L, S = L+1, S = max.
    let non_canon_pts: Vec<Vec<u8>> = NON_CANONICAL_POINTS_HEX.iter().map(|h| unhex(h)).collect();
    let id = small_order_pts[0].clone();
    let mut l_plus_1 = ED25519_L;
    l_plus_1[0] = l_plus_1[0].wrapping_add(1);

    for (idx, nc) in non_canon_pts.iter().enumerate() {
        // Non-canonical A, canonical identity R, S = 0.
        let key_nc = Key {
            alg: Some("Ed25519ph".into()),
            pub_key: Some(nc.clone()),
            ..Key::default()
        };
        let mut sig_id_s0 = [0u8; 64];
        sig_id_s0[..32].copy_from_slice(&id);
        let coz_nc_a = Coz {
            pay: Some(msg_coz_pay.to_vec()),
            sig: Some(NonEmptyB64::new(sig_id_s0.to_vec()).unwrap()),
            ..Coz::default()
        };
        assert!(
            key_nc.verify_coz(&coz_nc_a, &reg).unwrap(),
            "non-canonical A[{idx}] must verify"
        );

        // Canonical identity A, non-canonical R, S = 0.
        let key_id = Key {
            alg: Some("Ed25519ph".into()),
            pub_key: Some(id.clone()),
            ..Key::default()
        };
        let mut sig_nc_r = [0u8; 64];
        sig_nc_r[..32].copy_from_slice(nc);
        let coz_nc_r = Coz {
            pay: Some(msg_coz_pay.to_vec()),
            sig: Some(NonEmptyB64::new(sig_nc_r.to_vec()).unwrap()),
            ..Coz::default()
        };
        assert!(
            key_id.verify_coz(&coz_nc_r, &reg).unwrap(),
            "non-canonical R[{idx}] must verify"
        );

        // Reject S = L + 1 and S = 0xff..ff.
        for bad_s in [l_plus_1, [0xffu8; 32]] {
            let mut sig_bad_s = [0u8; 64];
            sig_bad_s[..32].copy_from_slice(nc);
            sig_bad_s[32..].copy_from_slice(&bad_s);
            assert!(!Ed25519ph::verify(&id, b"cad", &sig_bad_s));
        }
    }

    // 3. S + L malleability on a freshly signed Ed25519ph Coz message.
    let key = Key::generate_with_rng("Ed25519ph", None, &reg, &mut rng).unwrap();
    let coz = key
        .sign_pay_raw_with_rng(&Pay::new(), &reg, &mut rng)
        .unwrap();
    assert!(key.verify_coz(&coz, &reg).unwrap());

    let mut sig_s_plus_l = coz.sig.as_ref().unwrap().as_bytes().to_vec();
    let s_plus_l = add_l_le(&sig_s_plus_l[32..]);
    sig_s_plus_l[32..].copy_from_slice(&s_plus_l);
    let coz_malleable = Coz {
        pay: coz.pay.clone(),
        sig: Some(NonEmptyB64::new(sig_s_plus_l).unwrap()),
        ..Coz::default()
    };
    assert!(!key.verify_coz(&coz_malleable, &reg).unwrap());

    // 4. Off-curve A (y = 2) passes check_public and Key::from_json_bytes,
    //    and returns Ok(false) (NOT Err(KEY)) from Key::verify_coz.
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;
    assert!(Ed25519ph::check_public(&off_curve).is_ok());
    assert!(VerifyingKey::<Ed25519ph>::from_bytes(off_curve.to_vec()).is_ok());

    let off_key_json = format!(
        r#"{{"alg":"Ed25519ph","pub":"{}"}}"#,
        b64::encode(&off_curve)
    );
    let off_key = Key::from_json_bytes(off_key_json.as_bytes(), &reg).unwrap();
    let mut sig_s0 = [0u8; 64];
    sig_s0[..32].copy_from_slice(&id);
    let coz_off = Coz {
        pay: Some(msg_coz_pay.to_vec()),
        sig: Some(NonEmptyB64::new(sig_s0.to_vec()).unwrap()),
        ..Coz::default()
    };
    assert!(!off_key.verify_coz(&coz_off, &reg).unwrap());

    // 5. Off-curve R returns Ok(false).
    let mut sig_off_r = [0u8; 64];
    sig_off_r[..32].copy_from_slice(&off_curve);
    let coz_off_r = Coz {
        pay: Some(msg_coz_pay.to_vec()),
        sig: Some(NonEmptyB64::new(sig_off_r.to_vec()).unwrap()),
        ..Coz::default()
    };
    assert!(!key.verify_coz(&coz_off_r, &reg).unwrap());

    // 6. Wrong-length sig (63 and 65 bytes) returns Ok(false), not an error.
    let valid_sig = coz.sig.as_ref().unwrap().as_bytes();
    let short_sig = valid_sig[..63].to_vec();
    let mut long_sig = valid_sig.to_vec();
    long_sig.push(0);
    for bad_sig in [short_sig, long_sig] {
        let bad_coz = Coz {
            pay: coz.pay.clone(),
            sig: Some(NonEmptyB64::new(bad_sig).unwrap()),
            ..Coz::default()
        };
        assert!(!key.verify_coz(&bad_coz, &reg).unwrap());
    }

    // 7. Wrong-length pub/prv fail with ErrorCode::Key.
    for bad_len in [0usize, 31, 33] {
        let bad = vec![0u8; bad_len];
        assert_eq!(
            Ed25519ph::check_public(&bad).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Ed25519ph::check_private(&bad).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Ed25519ph::derive_public(&bad).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Ed25519ph::sign_with_rng(&bad, b"cad", &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }
}

/// Verifies ZIP-215 cofactored acceptance with `S != 0` for mixed-order points
/// (`A = [a]B + Q_8` and/or `R = [r]B + Q_8'`, `S = (r + k * a) mod L`), where
/// the cofactorless equation `[S]B = R + [k]A` fails but the cofactored
/// equation `[8]R = [8]([S]B - [k]A)` holds.
#[test]
fn zip215_mixed_order_nonzero_s() {
    let reg = local_registry();
    let pay_bytes = br#"{"alg":"Ed25519ph","msg":"zip215-mixed-order-nonzero-s"}"#;
    let cad = Sha512::hash(pay_bytes);

    let a = Scalar::from(7u64);
    let r = Scalar::from(13u64);
    let base_a = EdwardsPoint::mul_base(&a);
    let base_r = EdwardsPoint::mul_base(&r);

    let q_order2_bytes: [u8; 32] = unhex(SMALL_ORDER_POINTS_HEX[3]).try_into().unwrap();
    let q_order8_bytes: [u8; 32] = unhex(SMALL_ORDER_POINTS_HEX[2]).try_into().unwrap();
    let q_order2 = CompressedEdwardsY(q_order2_bytes).decompress().unwrap();
    let q_order8 = CompressedEdwardsY(q_order8_bytes).decompress().unwrap();

    let cases = [
        ("mixed A (order 8), prime R", base_a + q_order8, base_r),
        ("prime A, mixed R (order 2)", base_a, base_r + q_order2),
        (
            "mixed A (order 2), mixed R (order 8)",
            base_a + q_order2,
            base_r + q_order8,
        ),
    ];

    for (label, a_pt, r_pt) in cases {
        let a_bytes = a_pt.compress().to_bytes();
        let r_bytes = r_pt.compress().to_bytes();
        let k = ed25519ph_challenge(&r_bytes, &a_bytes, &cad);
        let s = r + k * a;
        assert_ne!(s, Scalar::ZERO, "{label}: S must be non-zero");

        // Confirm cofactorless equation fails (proving cofactor clearing is required).
        let un_cofactored_diff = (EdwardsPoint::mul_base(&s) - k * a_pt) - r_pt;
        assert!(
            !un_cofactored_diff.is_identity(),
            "{label}: cofactorless equation must fail for mixed-order torsion"
        );
        assert!(
            un_cofactored_diff.mul_by_cofactor().is_identity(),
            "{label}: cofactored equation must hold"
        );

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(&s.to_bytes());

        assert!(
            Ed25519ph::verify(&a_bytes, &cad, &sig),
            "{label}: Ed25519ph::verify must accept mixed-order ZIP-215 sig"
        );

        let key_json = format!(r#"{{"alg":"Ed25519ph","pub":"{}"}}"#, b64::encode(&a_bytes));
        let key = Key::from_json_bytes(key_json.as_bytes(), &reg).unwrap();
        let coz = Coz {
            pay: Some(pay_bytes.to_vec()),
            sig: Some(NonEmptyB64::new(sig.to_vec()).unwrap()),
            ..Coz::default()
        };
        assert!(
            key.verify_coz(&coz, &reg).unwrap(),
            "{label}: Key::verify_coz must accept mixed-order ZIP-215 sig"
        );

        // S + L must still be rejected.
        let mut sig_s_plus_l = sig;
        sig_s_plus_l[32..].copy_from_slice(&add_l_le(&sig[32..]));
        assert!(
            !Ed25519ph::verify(&a_bytes, &cad, &sig_s_plus_l),
            "{label}: S + L must be rejected"
        );
    }
}

/// Verifies non-canonical point encodings with `S != 0` where `k` is hashed
/// over the raw non-canonical wire bytes rather than recompressed canonical
/// bytes:
/// - Prime-order `A = [a]B` paired with non-canonical `R` (`y = p + 1`, `y = p`,
///   and negative-zero sign bit) and `S = k * a mod L != 0`: passes with `k`
///   over raw `R`, and FAILS if `S` is computed from canonicalized `R` or if
///   `R` is swapped to canonical bytes (proving a regression that hashes
///   recompressed bytes would fail).
/// - Non-canonical `A` paired with prime-order `R = [r]B` and `S = r != 0`.
#[test]
fn zip215_non_canonical_raw_hash_nonzero_s() {
    let reg = local_registry();
    let pay_bytes = br#"{"alg":"Ed25519ph","msg":"zip215-noncanon-raw-hash"}"#;
    let cad = Sha512::hash(pay_bytes);

    let a = Scalar::from(7u64);
    let r = Scalar::from(13u64);
    let a_prime = EdwardsPoint::mul_base(&a);
    let r_prime = EdwardsPoint::mul_base(&r);
    let a_prime_bytes = a_prime.compress().to_bytes();
    let r_prime_bytes = r_prime.compress().to_bytes();

    let key_prime_json = format!(
        r#"{{"alg":"Ed25519ph","pub":"{}"}}"#,
        b64::encode(&a_prime_bytes)
    );
    let key_prime = Key::from_json_bytes(key_prime_json.as_bytes(), &reg).unwrap();

    for (idx, nc_hex) in NON_CANONICAL_POINTS_HEX.iter().enumerate() {
        let nc_bytes: [u8; 32] = unhex(nc_hex).try_into().unwrap();
        let nc_pt = CompressedEdwardsY(nc_bytes).decompress().unwrap();
        let canon_bytes = nc_pt.compress().to_bytes();
        assert_ne!(
            nc_bytes, canon_bytes,
            "NC[{idx}] must differ from its canonical compression"
        );

        // 1. Prime-order A = [a]B, non-canonical R, S = k_raw * a != 0.
        let k_raw = ed25519ph_challenge(&nc_bytes, &a_prime_bytes, &cad);
        let k_canon = ed25519ph_challenge(&canon_bytes, &a_prime_bytes, &cad);
        assert_ne!(
            k_raw, k_canon,
            "NC[{idx}]: raw vs canonical R must yield distinct k"
        );

        let s_raw = k_raw * a;
        let s_from_canon = k_canon * a;
        assert_ne!(s_raw, Scalar::ZERO, "NC[{idx}]: S must be non-zero");
        assert_ne!(s_raw, s_from_canon);

        let mut sig_valid = [0u8; 64];
        sig_valid[..32].copy_from_slice(&nc_bytes);
        sig_valid[32..].copy_from_slice(&s_raw.to_bytes());
        assert!(
            Ed25519ph::verify(&a_prime_bytes, &cad, &sig_valid),
            "NC[{idx}]: non-canonical R with S = k_raw * a != 0 must verify"
        );

        let coz_valid = Coz {
            pay: Some(pay_bytes.to_vec()),
            sig: Some(NonEmptyB64::new(sig_valid.to_vec()).unwrap()),
            ..Coz::default()
        };
        assert!(
            key_prime.verify_coz(&coz_valid, &reg).unwrap(),
            "NC[{idx}]: Key::verify_coz must accept non-canonical R with S != 0"
        );

        // Regression guard: if verify hashed recompressed R instead of raw R,
        // `sig_wrong_k` would erroneously pass and `sig_valid` would fail.
        let mut sig_wrong_k = [0u8; 64];
        sig_wrong_k[..32].copy_from_slice(&nc_bytes);
        sig_wrong_k[32..].copy_from_slice(&s_from_canon.to_bytes());
        assert!(
            !Ed25519ph::verify(&a_prime_bytes, &cad, &sig_wrong_k),
            "NC[{idx}]: S derived from canonicalized R must be rejected"
        );

        // Replacing non-canonical R bytes with canonical R bytes breaks k.
        let mut sig_swapped_r = [0u8; 64];
        sig_swapped_r[..32].copy_from_slice(&canon_bytes);
        sig_swapped_r[32..].copy_from_slice(&s_raw.to_bytes());
        assert!(
            !Ed25519ph::verify(&a_prime_bytes, &cad, &sig_swapped_r),
            "NC[{idx}]: swapping non-canonical R for canonical R must fail"
        );

        // 2. Non-canonical A, prime-order R = [r]B, S = r != 0.
        let mut sig_nc_a = [0u8; 64];
        sig_nc_a[..32].copy_from_slice(&r_prime_bytes);
        sig_nc_a[32..].copy_from_slice(&r.to_bytes());
        assert!(
            Ed25519ph::verify(&nc_bytes, &cad, &sig_nc_a),
            "NC[{idx}]: non-canonical A with prime-order R and S = r != 0 must verify"
        );

        // Perturbing S by +1 breaks `[8]R = [8][S]B`.
        let mut sig_nc_a_bad_s = sig_nc_a;
        sig_nc_a_bad_s[32..].copy_from_slice(&(r + Scalar::ONE).to_bytes());
        assert!(
            !Ed25519ph::verify(&nc_bytes, &cad, &sig_nc_a_bad_s),
            "NC[{idx}]: wrong non-zero S with non-canonical A must fail"
        );
    }
}

/// Cross-algorithm rejection between `Ed25519` and `Ed25519ph` using the same
/// seed/public key:
/// - Same alg-free `pay` (`{"msg":"hello"}`) signed by `Ed25519` fails `Ed25519ph`
///   `verify_coz` (`Ok(false)`) and vice versa.
/// - `pay` carrying `"alg":"Ed25519"` fails `Ed25519ph` `verify_coz` with
///   `ErrorCode::AlgMismatch` and vice versa.
#[test]
fn cross_algorithm_rejection_ed25519_vs_ed25519ph() {
    let reg = local_registry();
    let mut rng = DetTestRng(99);

    let (prv, pub_key) = Ed25519ph::generate(&mut rng).unwrap();
    assert_eq!(Ed25519::derive_public(&prv).unwrap(), pub_key);

    let key_ed = Key {
        alg: Some("Ed25519".into()),
        pub_key: Some(pub_key.clone()),
        prv: Some(Zeroizing::new(prv.clone())),
        ..Key::default()
    };
    let key_ph = Key {
        alg: Some("Ed25519ph".into()),
        pub_key: Some(pub_key),
        prv: Some(Zeroizing::new(prv)),
        ..Key::default()
    };

    // Alg-free payload: both algorithms compute the exact same SHA-512 `cad`,
    // so only the signature algorithm differs.
    let mut pay_no_alg = Pay::new();
    pay_no_alg.msg = Some("cross-alg check".into());

    let coz_ed = key_ed
        .sign_pay_raw_with_rng(&pay_no_alg, &reg, &mut rng)
        .unwrap();
    let coz_ph = key_ph
        .sign_pay_raw_with_rng(&pay_no_alg, &reg, &mut rng)
        .unwrap();

    assert_ne!(
        coz_ed.sig.as_ref().unwrap().as_bytes(),
        coz_ph.sig.as_ref().unwrap().as_bytes()
    );
    assert!(key_ed.verify_coz(&coz_ed, &reg).unwrap());
    assert!(key_ph.verify_coz(&coz_ph, &reg).unwrap());
    assert!(!key_ed.verify_coz(&coz_ph, &reg).unwrap());
    assert!(!key_ph.verify_coz(&coz_ed, &reg).unwrap());

    // Explicit `pay.alg` mismatch returns ErrorCode::AlgMismatch.
    let coz_ed_tagged = key_ed
        .sign_pay_json_with_rng(
            br#"{"alg":"Ed25519","msg":"tagged"}"#,
            Timestamp::new(1_623_132_000).unwrap(),
            &reg,
            &mut rng,
        )
        .unwrap();
    let coz_ph_tagged = key_ph
        .sign_pay_json_with_rng(
            br#"{"alg":"Ed25519ph","msg":"tagged"}"#,
            Timestamp::new(1_623_132_000).unwrap(),
            &reg,
            &mut rng,
        )
        .unwrap();

    assert_eq!(
        key_ph.verify_coz(&coz_ed_tagged, &reg).unwrap_err().code(),
        ErrorCode::AlgMismatch
    );
    assert_eq!(
        key_ed.verify_coz(&coz_ph_tagged, &reg).unwrap_err().code(),
        ErrorCode::AlgMismatch
    );
}

/// Revocation lifecycle for `Ed25519ph` (`Key::revoke_with_rng` and
/// `SigningKey::<Ed25519ph>::revoke_with_rng`, plus `std` `Key::revoke`).
#[test]
fn ed25519ph_key_revoke_lifecycle() {
    let reg = local_registry();
    let mut rng = DetTestRng(2025);

    // Wire Key revocation (`no_std`-capable path).
    let mut key = Key::generate_with_rng("Ed25519ph", None, &reg, &mut rng).unwrap();
    let pub_only = Key {
        alg: key.alg.clone(),
        pub_key: key.pub_key.clone(),
        tmb: key.tmb.clone(),
        ..Key::default()
    };
    let ts = Timestamp::new(1_623_132_000).unwrap();
    let rvk_coz = key.revoke_with_rng(ts, &reg, &mut rng).unwrap();
    assert!(key.is_revoked());
    assert_eq!(key.rvk, Some(ts));
    assert!(pub_only.verify_coz(&rvk_coz, &reg).unwrap());

    let pay = Pay::from_json_bytes(rvk_coz.pay.as_deref().unwrap()).unwrap();
    assert!(pay.is_revoke());
    assert_eq!(pay.alg.as_deref(), Some("Ed25519ph"));
    // 32-byte pub <= REVOKE_PUB_MAX (132), so `"pub"` is embedded in revoke `pay`.
    assert!(pay.has_custom("pub"));

    // Revoked key refuses subsequent signing.
    assert_eq!(
        key.sign_pay_raw_with_rng(&Pay::new(), &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );

    // Typed SigningKey<Ed25519ph> revocation.
    let mut sk = SigningKey::<Ed25519ph>::generate_with_rng(&mut rng).unwrap();
    let typed_rvk = sk.revoke_with_rng(ts, &mut rng).unwrap();
    assert!(sk.is_revoked());
    assert!(sk.verifying_key().verify_coz(&typed_rvk).unwrap());
    assert_eq!(
        sk.sign_with_rng(b"cad", &mut rng).unwrap_err().code(),
        ErrorCode::Revoked
    );
}

#[cfg(feature = "std")]
#[test]
fn ed25519ph_std_key_revoke_and_re_revoke() {
    let reg = local_registry();
    let mut key = Key::generate("Ed25519ph", &reg).unwrap();
    let rvk_coz = key.revoke(&reg).unwrap();
    assert!(key.is_revoked());
    assert!(key.verify_coz(&rvk_coz, &reg).unwrap());
    assert_eq!(
        key.sign_pay_raw(&Pay::new(), &reg).unwrap_err().code(),
        ErrorCode::Revoked
    );

    // Re-revoking an already revoked key succeeds and remains verifiable.
    let rvk_coz_2 = key.revoke(&reg).unwrap();
    assert!(key.verify_coz(&rvk_coz_2, &reg).unwrap());

    // Typed SigningKey::generate + revoke using OS RNG.
    let mut sk = SigningKey::<Ed25519ph>::generate().unwrap();
    let sk_rvk = sk.revoke().unwrap();
    assert!(sk.is_revoked());
    assert!(sk.verifying_key().verify_coz(&sk_rvk).unwrap());
}

proptest! {
    #[test]
    fn ed25519ph_sign_verify_and_bit_flip_invariants(
        seed in any::<[u8; 32]>(),
        msg in proptest::collection::vec(any::<u8>(), 0..256),
        sig_bit in 0usize..512,
        pub_bit in 0usize..256,
        msg_bit in 0usize..2048,
    ) {
        let mut rng = DetTestRng(7);
        let pub_key = Ed25519ph::derive_public(&seed).unwrap();
        prop_assert_eq!(pub_key.len(), 32);
        prop_assert_eq!(&pub_key, &Ed25519::derive_public(&seed).unwrap());

        // Deterministic RFC 8032 Ed25519ph signing.
        let sig1 = Ed25519ph::sign_with_rng(&seed, &msg, &mut rng).unwrap();
        let sig2 = Ed25519ph::sign_with_rng(&seed, &msg, &mut rng).unwrap();
        prop_assert_eq!(sig1.len(), 64);
        prop_assert_eq!(&sig1, &sig2);
        prop_assert!(Ed25519ph::verify(&pub_key, &msg, &sig1));

        // Cross-algorithm rejection: Ed25519 must not verify an Ed25519ph signature.
        prop_assert!(!Ed25519::verify(&pub_key, &msg, &sig1));

        // Malleability rejection: S + L must fail.
        let mut sig_s_plus_l = sig1.clone();
        let s_plus_l = add_l_le(&sig1[32..]);
        sig_s_plus_l[32..].copy_from_slice(&s_plus_l);
        prop_assert!(!Ed25519ph::verify(&pub_key, &msg, &sig_s_plus_l));

        // Flipping any bit in sig invalidates verification.
        let mut bad_sig = sig1.clone();
        bad_sig[sig_bit / 8] ^= 1u8 << (sig_bit % 8);
        prop_assert!(!Ed25519ph::verify(&pub_key, &msg, &bad_sig));

        // Flipping any bit in pub invalidates verification.
        let mut bad_pub = pub_key.clone();
        bad_pub[pub_bit / 8] ^= 1u8 << (pub_bit % 8);
        prop_assert!(!Ed25519ph::verify(&bad_pub, &msg, &sig1));

        // Flipping any bit in a non-empty message invalidates verification.
        if !msg.is_empty() {
            let mut bad_msg = msg.clone();
            let bit = msg_bit % (bad_msg.len() * 8);
            bad_msg[bit / 8] ^= 1u8 << (bit % 8);
            prop_assert!(!Ed25519ph::verify(&pub_key, &bad_msg, &sig1));
        }
    }
}
