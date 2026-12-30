#![cfg(feature = "bls12-381")]

//! Coz 1.0 `BLS12-381` conformance vectors, boundary rejection tests,
//! revocation lifecycle, and property tests.

use std::collections::BTreeMap;
use std::convert::Infallible;

use blst::BLST_ERROR;
use coz_rs::algs::bls12_381::{BLS_DST, Bls12_381};
use coz_rs::algs::hash::Sha256;
use coz_rs::{
    Coz, Curve, ErrorCode, FamAlg, GenAlg, HashAlgorithm, Key, Pay, REVOKE_PUB_MAX, Registry,
    SigningAlgorithm, SigningKey, Timestamp, VerifyingKey, b64,
};
use proptest::prelude::*;
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use serde_json::value::RawValue;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

/// `SHA-256("abc")`, the message for the `@noble/curves` known-answer vectors
/// in `Cyphrme/Coz/bls_test.go`.
const BLS_CAD_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// Compressed G2 point on the curve but outside the order-`r` subgroup
/// (from `Cyphrme/Coz/bls_test.go`).
const BLS_OFF_PUB_HEX: &str = "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Compressed G1 point on the curve but outside the order-`r` subgroup
/// (from `Cyphrme/Coz/bls_test.go`).
const BLS_OFF_SIG_HEX: &str = "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";

/// BLS12-381 prime subgroup order `r`.
const BLS_ORDER_R_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

/// Deterministic CSPRNG adapter for reproducible tests (works with or without `std`).
struct SeedRng {
    state: [u8; 32],
    counter: u64,
}

impl SeedRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            state: seed,
            counter: 0,
        }
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let mut offset = 0;
        while offset < dst.len() {
            let mut input = [0u8; 40];
            input[..32].copy_from_slice(&self.state);
            input[32..].copy_from_slice(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = Sha256::hash(&input);
            let take = (dst.len() - offset).min(block.len());
            dst[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

fn bls_registry() -> Registry {
    let mut reg = Registry::new();
    reg.register_hash::<Sha256>().unwrap();
    reg.register_sig::<Bls12_381>().unwrap();
    reg
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex string must have even length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn flip_byte(bytes: &[u8], index: usize, mask: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[index] ^= mask;
    out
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
    #[serde(default)]
    coz_b64ut: String,
    want: String,
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct KeyAlgHeader {
    #[serde(default)]
    alg: Option<String>,
}

#[test]
fn params_and_dst_match_registry_md() {
    let p = Bls12_381::PARAMS;
    assert_eq!(p.name, "BLS12-381");
    assert_eq!(p.genus, GenAlg::Bls);
    assert_eq!(p.family, FamAlg::Ec);
    assert_eq!(p.curve, Some(Curve::Bls12_381));
    assert_eq!(p.hash, "SHA-256");
    assert_eq!(p.hash_size, 32);
    assert_eq!(p.hash_size_b64, 43);
    assert_eq!(p.pub_size, 96);
    assert_eq!(p.pub_size_b64, 128);
    assert_eq!(p.prv_size, 32);
    assert_eq!(p.prv_size_b64, 43);
    assert_eq!(p.sig_size, 48);
    assert_eq!(p.sig_size_b64, 64);
    assert!(!p.is_symmetric);
    assert_eq!(BLS_DST, b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_");
}

/// Exact `@noble/curves` known-answer vectors from `Cyphrme/Coz/bls_test.go`.
/// `prv = 1` derives the BLS12-381 G2 generator as `pub`.
#[test]
fn noble_curves_known_answer_vectors() {
    let cad = hex_decode(BLS_CAD_HEX);
    assert_eq!(cad, Sha256::hash(b"abc"));

    let vectors = [
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            "b0881769cc5439bdf31f1f837e3b9ada3ca64899e339ed2418efb879d55a709a178b190ea768ee553048a3a74792904e",
        ),
        (
            "56e2b88bd5d23f39f80a707926989a6399454513d7a1c67e700cd2f094b1902e",
            "aba965a52a8741e2b7c97ea05cc9de997497fa717a572db3cb220fe67b5b296690bef96d5fb0e1c2a58d5cac4240079206aa93b2d66e9744ed5edec80719f80bed73d4f26f9b63fee98d80df65b675ea82c5091a627189f4a599918ec5562356",
            "a6d48733ba670f535d90576bf744d66a8e1a27ee43f0b1da90ecbc4fc063422b07a0468076499af65621066b59e8ed69",
        ),
    ];

    let mut rng1 = SeedRng::new([1u8; 32]);
    let mut rng2 = SeedRng::new([2u8; 32]);

    for (prv_hex, pub_hex, sig_hex) in vectors {
        let prv = hex_decode(prv_hex);
        let expected_pub = hex_decode(pub_hex);
        let expected_sig = hex_decode(sig_hex);

        assert!(Bls12_381::check_private(&prv).is_ok());
        assert!(Bls12_381::check_public(&expected_pub).is_ok());
        assert_eq!(Bls12_381::derive_public(&prv).unwrap(), expected_pub);

        let sig1 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng1).unwrap();
        let sig2 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng2).unwrap();
        assert_eq!(sig1, expected_sig, "signature mismatch for prv {prv_hex}");
        assert_eq!(sig1, sig2, "BLS12-381 signing must be deterministic");

        assert!(Bls12_381::verify(&expected_pub, &cad, &expected_sig));

        // Verify BLS signs raw `cad` (NOT `Sha256(cad)`).
        let double_hashed = Sha256::hash(&cad);
        assert!(!Bls12_381::verify(
            &expected_pub,
            &double_hashed,
            &expected_sig
        ));
    }
}

/// Execute all 7 `bls*` conformance cases from `tests/fixtures/vectors.json`
/// through `Key::from_json_bytes` -> `Coz::from_json_bytes` -> `Key::verify_coz`.
#[test]
fn vectors_json_bls_conformance() {
    let reg = bls_registry();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mut bls_cases = Vec::new();
    for case in &fixture.cases {
        let Some(raw_key) = fixture.keys.get(&case.key) else {
            continue;
        };
        let header: KeyAlgHeader = serde_json::from_str(raw_key.get()).unwrap();
        if header.alg.as_deref() == Some("BLS12-381") {
            bls_cases.push((case, raw_key));
        }
    }

    let expected_names = [
        "bls",
        "bls tampered",
        "bls sig identity",
        "bls sig off-subgroup",
        "bls sig short",
        "bls pub identity",
        "bls pub off-subgroup",
    ];
    let actual_names: Vec<&str> = bls_cases.iter().map(|(c, _)| c.name.as_str()).collect();
    assert_eq!(actual_names, expected_names);

    for (case, raw_key) in bls_cases {
        assert_eq!(case.op, "verify");
        let raw_coz = if !case.coz_b64ut.is_empty() {
            b64::decode(&case.coz_b64ut).unwrap()
        } else {
            case.coz.as_bytes().to_vec()
        };

        let outcome: (String, String) = match Coz::from_json_bytes(&raw_coz, &reg) {
            Err(e) => ("error".into(), e.code().as_str().into()),
            Ok(cz) => match Key::from_json_bytes(raw_key.get().as_bytes(), &reg) {
                Err(e) => ("error".into(), e.code().as_str().into()),
                Ok(key) => match key.verify_coz(&cz, &reg) {
                    Ok(true) => ("valid".into(), String::new()),
                    Ok(false) => ("invalid".into(), String::new()),
                    Err(e) => ("error".into(), e.code().as_str().into()),
                },
            },
        };

        assert_eq!(
            outcome,
            (case.want.clone(), case.code.clone()),
            "vectors.json case `{}` failed",
            case.name
        );
    }
}

/// Private key scalar boundary tests:
/// - `0`, `r`, `r + 1`, `0xff * 32`, 31B, 33B rejected with `ErrorCode::Key`.
/// - `1` and `r - 1` accepted and round-trip sign/verify cleanly.
#[test]
fn private_key_scalar_boundaries() {
    let cad = hex_decode(BLS_CAD_HEX);
    let mut rng = SeedRng::new([9u8; 32]);

    let r = hex_decode(BLS_ORDER_R_HEX);
    let mut r_plus_1 = r.clone();
    r_plus_1[31] = 0x02;
    let mut r_minus_1 = r.clone();
    r_minus_1[31] = 0x00;

    let mut one = vec![0u8; 32];
    one[31] = 0x01;

    let mut long_prv = one.clone();
    long_prv.push(0);

    let invalid_prvs: [(&str, Vec<u8>); 6] = [
        ("prv 0", vec![0u8; 32]),
        ("prv r", r),
        ("prv r + 1", r_plus_1),
        ("prv 2^256 - 1", vec![0xffu8; 32]),
        ("prv 31 B", one[..31].to_vec()),
        ("prv 33 B", long_prv),
    ];

    for (label, bad_prv) in invalid_prvs {
        assert_eq!(
            Bls12_381::check_private(&bad_prv).unwrap_err().code(),
            ErrorCode::Key,
            "{label}: check_private must fail with KEY"
        );
        assert_eq!(
            Bls12_381::derive_public(&bad_prv).unwrap_err().code(),
            ErrorCode::Key,
            "{label}: derive_public must fail with KEY"
        );
        assert_eq!(
            Bls12_381::sign_with_rng(&bad_prv, &cad, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "{label}: sign_with_rng must fail with KEY"
        );
        assert_eq!(
            SigningKey::<Bls12_381>::from_bytes(bad_prv.as_slice())
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "{label}: SigningKey::from_bytes must fail with KEY"
        );
    }

    // Valid extremes: `1` and `r - 1`.
    let pub_one = Bls12_381::derive_public(&one).unwrap();
    let pub_r_minus_1 = Bls12_381::derive_public(&r_minus_1).unwrap();
    assert_ne!(pub_one, pub_r_minus_1);

    for (label, valid_prv, expected_pub) in [
        ("prv 1", &one, &pub_one),
        ("prv r - 1", &r_minus_1, &pub_r_minus_1),
    ] {
        assert!(Bls12_381::check_private(valid_prv).is_ok(), "{label}");
        assert!(Bls12_381::check_public(expected_pub).is_ok(), "{label}");
        let sk = SigningKey::<Bls12_381>::from_bytes(valid_prv.as_slice()).expect(label);
        assert_eq!(
            sk.verifying_key().public_key_bytes(),
            expected_pub.as_slice()
        );
        let sig = sk.sign_with_rng(&cad, &mut rng).expect(label);
        assert!(sk.verifying_key().verify(&cad, &sig), "{label}");
    }

    // Signature under `1` must not verify under `r - 1`.
    let sig_one = Bls12_381::sign_with_rng(&one, &cad, &mut rng).unwrap();
    assert!(!Bls12_381::verify(&pub_r_minus_1, &cad, &sig_one));
}

/// Public key and signature rejection tests matching and extending
/// `Cyphrme/Coz/bls_test.go:TestBLSReject`.
#[test]
fn public_key_and_signature_rejections() {
    let reg = bls_registry();
    let mut rng = SeedRng::new([42u8; 32]);
    let (prv, pub_k) = Bls12_381::generate(&mut rng).unwrap();
    let cad = hex_decode(BLS_CAD_HEX);
    let sig = Bls12_381::sign_with_rng(&prv, &cad, &mut rng).unwrap();
    assert!(Bls12_381::verify(&pub_k, &cad, &sig));

    let ident = |n: usize| {
        let mut v = vec![0u8; n];
        v[0] = 0xc0;
        v
    };
    let ge_p = |n: usize| {
        let mut v = vec![0xffu8; n];
        v[0] = 0x9f;
        v
    };

    // Construct a guaranteed off-curve compressed G2 point (`x < p`, not on E2)
    // and verify `blst` itself classifies it as `BLST_POINT_NOT_ON_CURVE`.
    let off_curve_pub = (0u8..=255)
        .map(|x_low| {
            let mut v = vec![0u8; 96];
            v[0] = 0x80;
            v[95] = x_low;
            v
        })
        .find(|cand| {
            blst::min_sig::PublicKey::uncompress(cand) == Err(BLST_ERROR::BLST_POINT_NOT_ON_CURVE)
        })
        .expect("must find an off-curve compressed G2 point");

    // Construct a guaranteed off-curve compressed G1 point (`x < p`, not on E1).
    let off_curve_sig = (0u8..=255)
        .map(|x_low| {
            let mut v = vec![0u8; 48];
            v[0] = 0x80;
            v[47] = x_low;
            v
        })
        .find(|cand| {
            blst::min_sig::Signature::uncompress(cand) == Err(BLST_ERROR::BLST_POINT_NOT_ON_CURVE)
        })
        .expect("must find an off-curve compressed G1 point");

    let mut long_pub = pub_k.clone();
    long_pub.push(0);
    let mut ident_pub_nonzero = ident(96);
    ident_pub_nonzero[95] = 1;
    let mut ident_pub_sign_bit = ident(96);
    ident_pub_sign_bit[0] = 0xe0;

    let bad_pubs: [(&str, Vec<u8>); 9] = [
        ("pub 95 B", pub_k[..95].to_vec()),
        ("pub 97 B", long_pub),
        ("pub identity", ident(96)),
        ("pub identity nonzero", ident_pub_nonzero),
        ("pub identity sign bit", ident_pub_sign_bit),
        ("pub off subgroup", hex_decode(BLS_OFF_PUB_HEX)),
        ("pub no compressed flag", flip_byte(&pub_k, 0, 0x80)),
        ("pub x >= p", ge_p(96)),
        ("pub off curve", off_curve_pub),
    ];

    for (label, bad_pub) in bad_pubs {
        assert_eq!(
            Bls12_381::check_public(&bad_pub).unwrap_err().code(),
            ErrorCode::Key,
            "{label}: check_public must fail with KEY"
        );
        assert_eq!(
            VerifyingKey::<Bls12_381>::from_bytes(bad_pub.as_slice())
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "{label}: VerifyingKey::from_bytes must fail with KEY"
        );
        assert!(
            !Bls12_381::verify(&bad_pub, &cad, &sig),
            "{label}: verify must return false"
        );

        let key = Key {
            alg: Some("BLS12-381".into()),
            pub_key: Some(bad_pub.clone()),
            ..Key::default()
        };
        assert_eq!(
            key.thumbprint(&reg).unwrap_err().code(),
            ErrorCode::Key,
            "{label}: Thumbprint must fail with KEY"
        );

        let key_json = format!(r#"{{"alg":"BLS12-381","pub":"{}"}}"#, b64::encode(&bad_pub));
        assert_eq!(
            Key::from_json_bytes(key_json.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "{label}: Key::from_json_bytes must fail with KEY"
        );
    }

    let mut long_sig = sig.clone();
    long_sig.push(0);
    let mut ident_sig_nonzero = ident(48);
    ident_sig_nonzero[47] = 1;
    let mut ident_sig_sign_bit = ident(48);
    ident_sig_sign_bit[0] = 0xe0;

    let bad_sigs: [(&str, Vec<u8>); 10] = [
        ("sig 47 B", sig[..47].to_vec()),
        ("sig 49 B", long_sig),
        ("sig identity", ident(48)),
        ("sig identity nonzero", ident_sig_nonzero),
        ("sig identity sign bit", ident_sig_sign_bit),
        ("sig off subgroup", hex_decode(BLS_OFF_SIG_HEX)),
        ("sig no compressed flag", flip_byte(&sig, 0, 0x80)),
        ("sig x >= p", ge_p(48)),
        ("sig off curve", off_curve_sig),
        ("sig bit flipped", flip_byte(&sig, 20, 1)),
    ];

    let wire_key = Key {
        alg: Some("BLS12-381".into()),
        pub_key: Some(pub_k.clone()),
        ..Key::default()
    };

    for (label, bad_sig) in bad_sigs {
        assert!(
            !Bls12_381::verify(&pub_k, &cad, &bad_sig),
            "{label}: Bls12_381::verify must return false"
        );
        assert!(
            !wire_key.verify(&cad, &bad_sig, &reg),
            "{label}: Key::verify must return false"
        );
    }
}

/// Deterministic signing and `Key::revoke` lifecycle (works both with and
/// without `std` via `*_with_rng`, plus `std` convenience methods when enabled).
#[test]
fn deterministic_signing_and_revoke_lifecycle() {
    let reg = bls_registry();
    let mut rng = SeedRng::new([77u8; 32]);

    // BLS12-381 pub is 96 bytes <= REVOKE_PUB_MAX (132), so revoke embeds `pub` in `pay`.
    const {
        assert!(Bls12_381::PARAMS.pub_size <= REVOKE_PUB_MAX);
    }

    let mut key = Key::generate_with_rng("BLS12-381", None, &reg, &mut rng).unwrap();
    let pub_key = key.pub_key.clone().unwrap();
    assert_eq!(pub_key.len(), 96);

    let mut pay = Pay::new();
    pay.msg = Some("BLS12-381 deterministic test".into());
    pay.now = Some(1_623_132_000);

    let coz1 = key.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();
    let coz2 = key.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();
    assert_eq!(coz1.sig, coz2.sig, "BLS12-381 Coz signing is deterministic");
    assert!(key.verify_coz(&coz1, &reg).unwrap());

    // Self-revoke using an explicit timestamp.
    let rvk_ts = Timestamp::new(1_700_000_000).unwrap();
    let rvk_coz = key.revoke_with_rng(rvk_ts, &reg, &mut rng).unwrap();
    assert!(key.is_revoked());
    assert_eq!(key.rvk, Some(rvk_ts));
    assert!(key.verify_coz(&rvk_coz, &reg).unwrap());

    // Revocation payload must embed `pub` directly (96B <= 132B).
    let rvk_pay = std::str::from_utf8(rvk_coz.pay.as_deref().unwrap()).unwrap();
    assert!(rvk_pay.contains("\"pub\":"));
    assert!(rvk_pay.contains("\"rvk\":1700000000"));

    // Signing payloads or envelopes after revocation fails with ErrorCode::Revoked.
    assert_eq!(
        key.sign_pay_raw_with_rng(&pay, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );
    let mut coz_to_sign = pay.to_coz().unwrap();
    assert_eq!(
        key.sign_coz_with_rng(&mut coz_to_sign, rvk_ts, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );

    // Re-revoking an already revoked key succeeds and updates `rvk`.
    let rvk_ts2 = Timestamp::new(1_700_000_123).unwrap();
    let rvk_coz2 = key.revoke_with_rng(rvk_ts2, &reg, &mut rng).unwrap();
    assert_eq!(key.rvk, Some(rvk_ts2));
    assert!(key.verify_coz(&rvk_coz2, &reg).unwrap());
}

#[cfg(feature = "std")]
#[test]
fn std_key_generate_sign_and_revoke() {
    let reg = bls_registry();
    let mut key = Key::generate("BLS12-381", &reg).unwrap();
    let coz = key
        .sign_pay_json(br#"{"alg":"BLS12-381","msg":"hello"}"#, &reg)
        .unwrap();
    assert!(key.verify_coz(&coz, &reg).unwrap());

    let rvk_coz = key.revoke(&reg).unwrap();
    assert!(key.is_revoked());
    assert!(key.verify_coz(&rvk_coz, &reg).unwrap());
    assert_eq!(
        key.sign_pay_json(br#"{"alg":"BLS12-381","msg":"after-revoke"}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );

    // Typed SigningKey<Bls12_381> convenience API.
    let mut sk = SigningKey::<Bls12_381>::generate().unwrap();
    let sig = sk.sign(b"typed-cad").unwrap();
    assert!(sk.verifying_key().verify(b"typed-cad", &sig));
    let typed_rvk = sk.revoke().unwrap();
    assert!(sk.is_revoked());
    assert!(sk.verifying_key().verify_coz(&typed_rvk).unwrap());
    assert_eq!(sk.sign(b"nope").unwrap_err().code(), ErrorCode::Revoked);
}

#[test]
fn mutant_killers_and_adversarial_point_boundaries() {
    // 1. Scalar d = 5 produces a valid compressed G2 pub whose first byte is
    //    exactly 0x80 (COMPRESSED_FLAG only, zero sort/infinity/coord bits),
    //    catching `==` vs `!=` and `&` vs `|` mutations on COMPRESSED_FLAG.
    let mut d5 = [0u8; 32];
    d5[31] = 5;
    let pub_d5 = Bls12_381::derive_public(&d5).unwrap();
    assert_eq!(pub_d5[0], 0x80, "d = 5 G2 pub[0] must be exact 0x80");
    assert!(Bls12_381::check_public(&pub_d5).is_ok());
    let mut rng = SeedRng::new([0x55u8; 32]);
    let sig_d5 = Bls12_381::sign_with_rng(&d5, b"d5-boundary", &mut rng).unwrap();
    assert!(Bls12_381::verify(&pub_d5, b"d5-boundary", &sig_d5));

    // 2. Empty slices must be rejected cleanly without indexing sig[0]/pub[0]
    //    (kills `||` -> `&&` mutant in `parse_signature`).
    assert_eq!(
        Bls12_381::check_public(&[]).unwrap_err().code(),
        ErrorCode::Key
    );
    assert!(!Bls12_381::verify(&[], b"d5-boundary", &sig_d5));
    assert!(!Bls12_381::verify(&pub_d5, b"d5-boundary", &[]));

    // 3. G2 point with x_c1 = 0 < p and x_c0 = p (non-canonical modulus in low limb).
    let fp_modulus: [u8; 48] = [
        0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac,
        0xd7, 0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0,
        0xf6, 0x24, 0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff,
        0xff, 0xaa, 0xab,
    ];
    let mut g2_xc0_eq_p = [0u8; 96];
    g2_xc0_eq_p[0] = 0x80; // compressed, x_c1 = 0 < p
    g2_xc0_eq_p[48..96].copy_from_slice(&fp_modulus);
    assert_eq!(
        Bls12_381::check_public(&g2_xc0_eq_p).unwrap_err().code(),
        ErrorCode::Key
    );
    assert!(!Bls12_381::verify(&g2_xc0_eq_p, b"d5-boundary", &sig_d5));

    // 4. G1 order-3 cofactor points (0, +2) and (0, -2) on y^2 = x^3 + 4:
    //    on-curve and non-infinity, but outside prime-order-r subgroup.
    let mut g1_order3_pos = [0u8; 48];
    g1_order3_pos[0] = 0x80;
    let mut g1_order3_neg = [0u8; 48];
    g1_order3_neg[0] = 0xa0;
    assert!(!Bls12_381::verify(&pub_d5, b"d5-boundary", &g1_order3_pos));
    assert!(!Bls12_381::verify(&pub_d5, b"d5-boundary", &g1_order3_neg));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_sign_verify_and_bit_flip_invariants(
        seed in any::<[u8; 32]>(),
        other_seed in any::<[u8; 32]>(),
        cad in proptest::collection::vec(any::<u8>(), 0..128),
        sig_byte_idx in 0usize..48,
        sig_bit_idx in 0u8..8,
    ) {
        let mut rng = SeedRng::new(seed);
        let (prv, pub_k) = Bls12_381::generate(&mut rng).unwrap();
        prop_assert_eq!(prv.len(), 32);
        prop_assert_eq!(pub_k.len(), 96);
        prop_assert_eq!(Bls12_381::derive_public(&prv).unwrap(), pub_k.clone());
        prop_assert!(Bls12_381::check_private(&prv).is_ok());
        prop_assert!(Bls12_381::check_public(&pub_k).is_ok());

        let sig1 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        let sig2 = Bls12_381::sign_with_rng(&prv, &cad, &mut rng).unwrap();
        prop_assert_eq!(sig1.len(), 48);
        prop_assert_eq!(&sig1, &sig2);
        prop_assert!(Bls12_381::verify(&pub_k, &cad, &sig1));

        // Flipping any single bit in `sig` must invalidate verification.
        let mut flipped_sig = sig1.clone();
        flipped_sig[sig_byte_idx] ^= 1u8 << sig_bit_idx;
        prop_assert!(!Bls12_381::verify(&pub_k, &cad, &flipped_sig));

        // Tampering with `cad` must invalidate verification.
        let mut tampered_cad = cad.clone();
        tampered_cad.push(0x01);
        prop_assert!(!Bls12_381::verify(&pub_k, &tampered_cad, &sig1));

        // Verifying under a distinct key must fail.
        if other_seed != seed {
            let mut other_rng = SeedRng::new(other_seed);
            let (_, other_pub) = Bls12_381::generate(&mut other_rng).unwrap();
            if other_pub != pub_k {
                prop_assert!(!Bls12_381::verify(&other_pub, &cad, &sig1));
            }
        }
    }
}
