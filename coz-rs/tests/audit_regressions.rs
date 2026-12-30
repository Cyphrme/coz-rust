//! Security audit regression tests covering protocol state-machine invariants,
//! parser/canonicalization hardening, constant-time/zeroization APIs, custom
//! registry TypeId isolation, and harvested cryptographic boundary vectors.

use coz_rs::ErrorCode;
use coz_rs::alg::{
    AlgParams, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm, Registry, SigningAlgorithm,
    SymmetricAlgorithm,
};
#[cfg(feature = "ecdsa")]
use coz_rs::b64;
use coz_rs::canon::canonical;
#[cfg(feature = "ecdsa")]
use coz_rs::canon::{Cad, Czd, gen_czd_with_hash};
#[cfg(feature = "ecdsa")]
use coz_rs::coz::DEFAULT_MAX_RVK_SIZE;
use coz_rs::coz::{Coz, Pay, PayBuilder};
#[cfg(all(
    feature = "symmetric",
    feature = "sha2",
    feature = "sha3",
    feature = "blake3"
))]
use coz_rs::key::Thumbprint;
use coz_rs::key::{Key, SigningKey};
use coz_rs::zeroize::Zeroizing;
#[cfg(feature = "ecdsa")]
use coz_rs::{NonEmptyB64, Timestamp};
use rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng};

struct DetRng(u64);

impl TryRng for DetRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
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

impl TryCryptoRng for DetRng {}

#[cfg(feature = "ecdsa")]
fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// ============================================================================
// 1. Standard Pay field custom-shadowing rejection (`rvk` self-revocation PoC)
// ============================================================================

#[test]
fn pay_rejects_all_seven_standard_fields_in_custom_apis() {
    let mut pay = Pay::new();
    for reserved in ["alg", "now", "tmb", "typ", "rvk", "msg", "dig"] {
        assert_eq!(
            pay.set_custom_raw(reserved, b"1623132000".to_vec())
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "set_custom_raw must reject `{reserved}`"
        );
        assert_eq!(
            pay.set_custom_value(reserved, &1_623_132_000i64)
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "set_custom_value must reject `{reserved}`"
        );
        assert_eq!(
            PayBuilder::new()
                .field(reserved, serde_json::json!(1_623_132_000))
                .build()
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "PayBuilder::field must reject `{reserved}`"
        );
        assert_eq!(
            PayBuilder::new()
                .try_field(reserved, &1_623_132_000i64)
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "PayBuilder::try_field must reject `{reserved}`"
        );
    }
    assert!(!pay.is_revoke());
}

#[cfg(all(feature = "std", feature = "ecdsa"))]
#[test]
fn pay_builder_cannot_inject_rvk_and_preserves_explicit_alg_and_tmb() {
    use coz_rs::ES256;

    let key = SigningKey::<ES256>::generate().unwrap();
    let other = SigningKey::<ES256>::generate().unwrap();

    // Attempting to inject `"rvk"` via custom field fails instead of producing
    // a signed revocation message.
    assert_eq!(
        PayBuilder::new()
            .msg("innocent")
            .field("rvk", serde_json::json!(1_623_132_000))
            .sign(&key)
            .unwrap_err()
            .code(),
        ErrorCode::Type
    );

    // Explicit mismatched `.alg()` and `.tmb()` are preserved and rejected
    // rather than silently overwritten by `PayBuilder::sign`.
    assert_eq!(
        PayBuilder::new()
            .alg("ES384")
            .msg("hi")
            .sign(&key)
            .unwrap_err()
            .code(),
        ErrorCode::AlgMismatch
    );
    assert_eq!(
        PayBuilder::new()
            .tmb(other.thumbprint().clone())
            .msg("hi")
            .sign(&key)
            .unwrap_err()
            .code(),
        ErrorCode::TmbMismatch
    );
}

// ============================================================================
// 2. Exact pre-sized zeroizing Key::to_json_bytes & zeroizing prv decoding
// ============================================================================

#[cfg(feature = "ecdsa")]
#[test]
fn key_to_json_bytes_exact_capacity_and_zeroizing_prv_decode() {
    let reg = Registry::standard();
    let mut rng = DetRng(11);
    let mut key = Key::generate_with_rng(
        "ES256",
        Some(Timestamp::new(1_700_000_000).unwrap()),
        &reg,
        &mut rng,
    )
    .unwrap();
    key.tag = Some("quote\"slash\\ctrl\x01<&>".into());
    key.typ = Some("app/key".into());
    key.rvk = Some(Timestamp::new(1_700_000_099).unwrap());

    let encoded: Zeroizing<Vec<u8>> = key.to_json_bytes().unwrap();
    assert_eq!(
        encoded.capacity(),
        encoded.len(),
        "Key::to_json_bytes must pre-size to exact capacity with zero reallocation"
    );
    let reparsed = Key::from_json_bytes(&encoded, &reg).unwrap();
    assert_eq!(reparsed, key);

    // Malformed `"prv"` with non-canonical trailing bit / padding fails with TYPE
    // while wiping its internal Zeroizing<Vec<u8>> decode buffer.
    let valid_prv_b64 = b64::encode(key.prv.as_deref().unwrap());
    let padded = format!(r#"{{"alg":"ES256","prv":"{valid_prv_b64}="}}"#);
    assert_eq!(
        Key::from_json_bytes(padded.as_bytes(), &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Type
    );
    let non_canon = r#"{"alg":"ES256","prv":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqh"}"#;
    assert_eq!(
        Key::from_json_bytes(non_canon.as_bytes(), &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Type
    );
}

// ============================================================================
// 3. Linear-time canon::canonical & Pay custom index scaling
// ============================================================================

#[test]
fn canonical_and_pay_custom_fields_scale_cleanly_on_large_objects() {
    let n = 4_000usize;
    let mut json = String::from("{");
    let mut names = Vec::with_capacity(n);
    for i in 0..n {
        if i > 0 {
            json.push(',');
        }
        let name = format!("f{i:05}");
        json.push('"');
        json.push_str(&name);
        json.push_str("\":");
        json.push_str(&i.to_string());
        names.push(name);
    }
    json.push('}');

    // Reverse field order selection across 4,000 members.
    let rev_refs: Vec<&str> = names.iter().rev().map(String::as_str).collect();
    let out = canonical(json.as_bytes(), Some(&rev_refs)).unwrap();
    let out_str = core::str::from_utf8(&out).unwrap();
    assert!(out_str.starts_with(r#"{"f03999":3999,"f03998":3998"#));
    assert!(out_str.ends_with(r#""f00000":0}"#));

    // Pay custom index O(log N) inserts, updates, lookups, and removals.
    let mut pay = Pay::new();
    for i in 0..2_000usize {
        pay.set_custom_raw(format!("k{i:04}"), i.to_string().into_bytes())
            .unwrap();
    }
    assert!(pay.has_custom("k1999"));
    assert_eq!(pay.custom_field("k0500"), Some(b"500".as_slice()));
    pay.set_custom_raw("k0500", b"9999".to_vec()).unwrap();
    assert_eq!(pay.custom_field("k0500"), Some(b"9999".as_slice()));
    assert_eq!(pay.remove_custom("k0000").as_deref(), Some(b"0".as_slice()));
    assert!(!pay.has_custom("k0000"));
    assert_eq!(pay.custom_field("k0500"), Some(b"9999".as_slice()));
    assert_eq!(pay.custom_field("k1999"), Some(b"1999".as_slice()));
    assert_eq!(pay.custom_fields().len(), 1_999);
}

// ============================================================================
// 4. Coz::from_json_bytes fail-fast on bad `pay` & cached Registry::standard
// ============================================================================

#[test]
fn coz_from_json_bytes_fails_fast_on_non_object_pay_before_key_validation() {
    let reg = Registry::standard();
    for raw in [
        br#"{"key":{"alg":"BOGUS","prv":"AAAA"},"pay":123}"#.as_slice(),
        br#"{"pay":123,"key":{"alg":"BOGUS","prv":"AAAA"}}"#,
        br#"{"key":{"alg":"BOGUS","prv":"AAAA"},"pay":null}"#,
    ] {
        let err = Coz::from_json_bytes(raw, &reg).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::NotObject,
            "non-object pay must fail fast before key validation: {err}"
        );
    }

    #[cfg(feature = "std")]
    {
        let a: *const Registry = Registry::standard_cached();
        let b: *const Registry = Registry::standard_cached();
        assert_eq!(a, b);
    }
}

// ============================================================================
// 5. Constant-time HMAC verification, Thumbprint::ct_eq, and Key::PartialEq
// ============================================================================

#[cfg(all(
    feature = "symmetric",
    feature = "sha2",
    feature = "sha3",
    feature = "blake3"
))]
#[test]
fn constant_time_hmac_verify_and_key_equality() {
    use coz_rs::{Blake3, Sha3_256, Sha3_512, Sha256, Sha512, Shake128, Shake256};

    let key = b"super-secret-hmac-key-for-audit-tests";
    let msg = b"authentic payload";
    let reg = Registry::standard();

    macro_rules! check_hmac {
        ($h:ty) => {{
            let tag = <$h as HmacHashAlgorithm>::hmac(key, msg).unwrap();
            assert!(<$h as HmacHashAlgorithm>::verify_hmac(key, msg, &tag));

            let mut flipped = tag.clone();
            *flipped.last_mut().unwrap() ^= 0x01;
            assert!(!<$h as HmacHashAlgorithm>::verify_hmac(key, msg, &flipped));
            assert!(!<$h as HmacHashAlgorithm>::verify_hmac(
                key,
                msg,
                &tag[..tag.len() - 1]
            ));
            assert!(!<$h as HmacHashAlgorithm>::verify_hmac(key, msg, &[]));

            let dyn_h = reg.hash(<$h as HashAlgorithm>::PARAMS.name).unwrap();
            assert_eq!(dyn_h.verify_hmac(key, msg, &tag), Some(true));
            assert_eq!(dyn_h.verify_hmac(key, msg, &flipped), Some(false));
        }};
    }

    check_hmac!(Sha256);
    check_hmac!(Sha512);
    check_hmac!(Sha3_256);
    check_hmac!(Sha3_512);
    check_hmac!(Shake128);
    check_hmac!(Shake256);
    check_hmac!(Blake3);

    // Thumbprint::ct_eq and Key::PartialEq on prv
    let t1 = Thumbprint::from_bytes(vec![0xaa; 32]);
    let t2 = Thumbprint::from_bytes(vec![0xaa; 32]);
    let mut t3_bytes = vec![0xaa; 32];
    t3_bytes[31] ^= 1;
    let t3 = Thumbprint::from_bytes(t3_bytes);
    assert!(t1.ct_eq(&t2));
    assert!(!t1.ct_eq(&t3));
    assert!(!t1.ct_eq(&Thumbprint::from_bytes(vec![0xaa; 31])));

    let k1 = Key {
        alg: Some("HS256".into()),
        prv: Some(Zeroizing::new(vec![0x55; 32])),
        tmb: Some(t1.clone()),
        ..Key::default()
    };
    let mut k2 = k1.clone();
    assert_eq!(k1, k2);
    k2.prv.as_mut().unwrap()[31] ^= 1;
    assert_ne!(k1, k2);
}

// ============================================================================
// 6. Wire Key::sign_with_rng never forwards mutable pub_key; check_private runs
// ============================================================================

struct PubGuardHash;
impl HashAlgorithm for PubGuardHash {
    const PARAMS: AlgParams =
        AlgParams::hash("PG-HSH", GenAlg::Custom("TEST"), FamAlg::Custom("TEST"), 4);

    fn hash(data: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 4];
        for (i, &b) in data.iter().enumerate() {
            out[i % 4] = out[i % 4].wrapping_add(b);
        }
        out.to_vec()
    }
}

struct PubGuardSig;
impl SigningAlgorithm for PubGuardSig {
    const PARAMS: AlgParams = AlgParams::signing(
        "PG-SIG",
        GenAlg::Custom("TEST"),
        FamAlg::Custom("TEST"),
        None,
        "PG-HSH",
        4,
        4,
        4,
        4,
    );
    type Hash = PubGuardHash;

    fn generate<R: Rng + CryptoRng>(_rng: &mut R) -> coz_rs::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok((Zeroizing::new(vec![1, 2, 3, 4]), vec![9, 9, 9, 9]))
    }

    fn derive_public(prv: &[u8]) -> coz_rs::Result<Vec<u8>> {
        Ok(prv.iter().map(|b| b ^ 0xff).collect())
    }

    fn check_private(prv: &[u8]) -> coz_rs::Result<()> {
        if prv.len() != 4 || prv == [0, 0, 0, 0] {
            return Err(coz_rs::Error::InvalidKey("all-zero prv rejected".into()));
        }
        Ok(())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(
        prv: &[u8],
        cad: &[u8],
        _rng: &mut R,
    ) -> coz_rs::Result<Vec<u8>> {
        Ok(prv
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ cad.get(i).copied().unwrap_or(0))
            .collect())
    }

    fn sign_with_pub_and_rng<R: Rng + CryptoRng>(
        prv: &[u8],
        pub_key: &[u8],
        cad: &[u8],
        rng: &mut R,
    ) -> coz_rs::Result<Vec<u8>> {
        // Any forged `pub_key` would poison the signature if wire `Key::sign`
        // forwarded unvalidated `self.pub_key` here.
        let expected_pub = Self::derive_public(prv)?;
        assert_eq!(
            pub_key,
            expected_pub.as_slice(),
            "sign_with_pub_and_rng must never receive unvalidated mutable pub_key"
        );
        Self::sign_with_rng(prv, cad, rng)
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        let prv: Vec<u8> = pub_key.iter().map(|b| b ^ 0xff).collect();
        let mut rng = DetRng(0);
        Self::sign_with_rng(&prv, cad, &mut rng)
            .map(|s| s == sig)
            .unwrap_or(false)
    }
}

#[test]
fn wire_key_sign_ignores_forged_pub_and_enforces_check_private() {
    let mut reg = Registry::new();
    reg.register_hash::<PubGuardHash>().unwrap();
    reg.register_sig::<PubGuardSig>().unwrap();

    // Wire Key with forged `pub_key` must NOT invoke `sign_with_pub_and_rng`
    // with the forged bytes.
    let forged_pub_key = Key {
        alg: Some("PG-SIG".into()),
        prv: Some(Zeroizing::new(vec![1, 2, 3, 4])),
        pub_key: Some(vec![0xde, 0xad, 0xbe, 0xef]),
        ..Key::default()
    };
    let mut rng = DetRng(1);
    let sig = forged_pub_key
        .sign_with_rng(&[5, 6, 7, 8], &reg, &mut rng)
        .unwrap();
    assert_eq!(sig, vec![4, 4, 4, 12]);

    // Wire Key with invalid private scalar rejected via `check_private`.
    let zero_prv_key = Key {
        alg: Some("PG-SIG".into()),
        prv: Some(Zeroizing::new(vec![0, 0, 0, 0])),
        ..Key::default()
    };
    assert_eq!(
        zero_prv_key
            .sign_with_rng(&[5, 6, 7, 8], &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Key
    );

    // Typed SigningKey<PubGuardSig> derives and locks `pub_key` at construction,
    // so `sign_with_pub_and_rng` always receives the verified derived `pub_key`.
    let sk = SigningKey::<PubGuardSig>::from_bytes([1, 2, 3, 4]).unwrap();
    assert_eq!(
        sk.sign_with_rng(&[5, 6, 7, 8], &mut rng).unwrap(),
        vec![4, 4, 4, 12]
    );
}

// ============================================================================
// 7. Registry::register_sig & register_sym reject hash TypeId mismatch
// ============================================================================

struct SpoofedHash;
impl HashAlgorithm for SpoofedHash {
    const PARAMS: AlgParams =
        AlgParams::hash("PG-HSH", GenAlg::Custom("TEST"), FamAlg::Custom("TEST"), 4);

    fn hash(_: &[u8]) -> Vec<u8> {
        vec![0xee; 4]
    }
}
impl HmacHashAlgorithm for SpoofedHash {
    fn hmac(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> {
        Ok(vec![0xee; 4])
    }
}

struct RealHmacHash;
impl HashAlgorithm for RealHmacHash {
    const PARAMS: AlgParams =
        AlgParams::hash("PG-HSH", GenAlg::Custom("TEST"), FamAlg::Custom("TEST"), 4);

    fn hash(_: &[u8]) -> Vec<u8> {
        vec![0x11; 4]
    }
}
impl HmacHashAlgorithm for RealHmacHash {
    fn hmac(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> {
        Ok(vec![0x11; 4])
    }
}

struct SymUsingRealHmac;
impl SymmetricAlgorithm for SymUsingRealHmac {
    const PARAMS: AlgParams = AlgParams::symmetric(
        "PG-SYM",
        GenAlg::Hmac,
        FamAlg::Symmetric,
        "PG-HSH",
        4,
        16,
        4,
    );
    type Hash = RealHmacHash;

    fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
        RealHmacHash::hmac(prv, cad)
    }

    fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        RealHmacHash::verify_hmac(prv, cad, sig)
    }
}

#[test]
fn registry_rejects_split_hash_type_id_mismatch() {
    let mut reg = Registry::new();
    reg.register_hmac_hash::<SpoofedHash>().unwrap();

    // `PubGuardSig::Hash = PubGuardHash` (same name `"PG-HSH"` and size `4`,
    // DIFFERENT Rust type from registered `SpoofedHash`) -> MUST reject!
    assert_eq!(
        reg.register_sig::<PubGuardSig>().unwrap_err().code(),
        ErrorCode::UnknownAlg
    );

    // `SymUsingRealHmac::Hash = RealHmacHash` != registered `SpoofedHash` -> MUST reject!
    assert_eq!(
        reg.register_sym::<SymUsingRealHmac>().unwrap_err().code(),
        ErrorCode::UnknownAlg
    );
}

// ============================================================================
// 8. Lifecycle: apply_meta tamper, sign_coz stale meta, MaxRvkSize, Revoked,
//    atomic revoke, Czd empty / sig-less VerifyCoz Step 9
// ============================================================================

#[cfg(feature = "ecdsa")]
#[test]
fn protocol_lifecycle_hardening_regressions() {
    use coz_rs::{ES256, Sha256};

    let reg = Registry::standard();
    let mut rng = DetRng(42);
    let ts1 = Timestamp::new(1_700_000_001).unwrap();
    let ts2 = Timestamp::new(1_700_000_002).unwrap();

    let mut key = Key::generate_with_rng("ES256", Some(ts1), &reg, &mut rng).unwrap();
    let mut pay = Pay::new();
    pay.alg = Some("ES256".into());
    pay.now = Some(1);
    pay.tmb = key.tmb.clone();
    pay.msg = Some("first".into());

    let mut coz = key
        .sign_pay_with_rng(&mut pay, ts1, &reg, &mut rng)
        .unwrap();
    coz.apply_meta(&reg).unwrap();
    assert!(coz.can.is_some() && coz.cad.is_some() && coz.czd.is_some());
    assert!(key.verify_coz(&coz, &reg).unwrap());

    // (a) apply_meta rejects tampered pre-populated `cad` and `czd` atomically.
    let mut bad_cad_coz = coz.clone();
    bad_cad_coz.cad = Some(NonEmptyB64::new(vec![0xaa; 32]).unwrap());
    let snap = bad_cad_coz.clone();
    assert_eq!(
        bad_cad_coz.apply_meta(&reg).unwrap_err().code(),
        ErrorCode::CadMismatch
    );
    assert_eq!(bad_cad_coz, snap);

    let mut bad_czd_coz = coz.clone();
    bad_czd_coz.czd = Some(NonEmptyB64::new(vec![0xbb; 32]).unwrap());
    let snap2 = bad_czd_coz.clone();
    assert_eq!(
        bad_czd_coz.apply_meta(&reg).unwrap_err().code(),
        ErrorCode::CzdMismatch
    );
    assert_eq!(bad_czd_coz, snap2);

    // (b) Re-signing via `sign_coz_with_rng` clears stale `can`, `cad`, `czd`
    //     so the re-signed envelope verifies immediately without CAD/CZD mismatch.
    key.sign_coz_with_rng(&mut coz, ts2, &reg, &mut rng)
        .unwrap();
    assert!(coz.can.is_none());
    assert!(coz.cad.is_none());
    assert!(coz.czd.is_none());
    assert!(key.verify_coz(&coz, &reg).unwrap());
    coz.apply_meta(&reg).unwrap();
    assert!(key.verify_coz(&coz, &reg).unwrap());

    // (c) MaxRvkSize enforced across ALL signing paths, including `now` growth
    //     from 1 digit (`"now":1`) to 10 digits (`"now":1700000002`).
    let mut big_rvk = Pay::new();
    big_rvk.alg = Some("ES256".into());
    big_rvk.rvk = Some(ts1.as_i64());
    big_rvk.msg = Some("x".repeat(DEFAULT_MAX_RVK_SIZE));
    assert_eq!(
        key.sign_pay_raw_with_rng(&big_rvk, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::RevokeSize
    );
    let sk = SigningKey::<ES256>::from_bytes(key.prv.as_deref().unwrap().to_vec()).unwrap();
    assert_eq!(
        sk.sign_pay_raw_with_rng(&big_rvk, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::RevokeSize
    );

    // Exact `now`-growth boundary: 2045 bytes with `"now":1` grows by +9 bytes
    // to 2054 bytes (> 2048) when `now` becomes `1700000002`.
    let prefix = r#"{"alg":"ES256","now":1,"rvk":1,"msg":""#;
    let suffix = r#""}"#;
    let pad_len = (DEFAULT_MAX_RVK_SIZE - 3) - prefix.len() - suffix.len();
    let edge_json = format!("{prefix}{}{suffix}", "a".repeat(pad_len));
    assert_eq!(edge_json.len(), DEFAULT_MAX_RVK_SIZE - 3);
    assert_eq!(
        key.sign_pay_json_with_rng(edge_json.as_bytes(), ts2, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::RevokeSize
    );

    // `rvk: 0` is NOT a revocation, so >2048 bytes succeeds cleanly.
    let mut non_rvk_big = Pay::new();
    non_rvk_big.alg = Some("ES256".into());
    non_rvk_big.rvk = Some(0);
    non_rvk_big.msg = Some("x".repeat(DEFAULT_MAX_RVK_SIZE + 50));
    let non_rvk_coz = key
        .sign_pay_raw_with_rng(&non_rvk_big, &reg, &mut rng)
        .unwrap();
    assert!(key.verify_coz(&non_rvk_coz, &reg).unwrap());

    // (d) Atomic `Key::revoke_with_rng`: public-only key with `tmb: None` fails
    //     without mutating `self.tmb`.
    let mut pub_only = Key {
        alg: Some("ES256".into()),
        pub_key: key.pub_key.clone(),
        ..Key::default()
    };
    assert_eq!(
        pub_only
            .revoke_with_rng(ts1, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Key
    );
    assert!(
        pub_only.tmb.is_none(),
        "failed revoke must not mutate tmb via consistent"
    );

    // (e) Revoked key refuses low-level `Key::sign_with_rng`, while
    //     `Key::valid` and `Key::consistent` still succeed on revoked keys.
    let _rvk = key.revoke_with_rng(ts1, &reg, &mut rng).unwrap();
    assert!(key.is_revoked());
    assert_eq!(
        key.sign_with_rng(&[0x11; 32], &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );
    assert!(key.valid(&reg));
    assert!(key.consistent(&reg).is_ok());

    // (f) Empty `cad` / `sig` rejected in `Czd::compute` & `gen_czd_with_hash`,
    //     and `VerifyCoz` Step 9 returns `CzdMismatch` when `czd` is present
    //     without `sig` (even if `czd == H({"cad":cad,"sig":""})`).
    let sha256 = reg.hash("SHA-256").unwrap();
    assert_eq!(
        gen_czd_with_hash(sha256, &[], &[1u8; 64])
            .unwrap_err()
            .code(),
        ErrorCode::Empty
    );
    assert_eq!(
        gen_czd_with_hash(sha256, &[1u8; 32], &[])
            .unwrap_err()
            .code(),
        ErrorCode::Empty
    );
    assert_eq!(
        Czd::compute::<ES256>(&Cad::from_bytes(vec![]), &[1u8; 64])
            .unwrap_err()
            .code(),
        ErrorCode::Empty
    );
    assert_eq!(
        Czd::compute::<ES256>(&Cad::from_bytes(vec![1u8; 32]), &[])
            .unwrap_err()
            .code(),
        ErrorCode::Empty
    );

    let pay_bytes = br#"{"alg":"ES256"}"#;
    let cad = Sha256::hash(pay_bytes);
    let empty_sig_czd =
        Sha256::hash(format!(r#"{{"cad":"{}","sig":""}}"#, b64::encode(&cad)).as_bytes());
    let sigless_with_czd = Coz {
        pay: Some(pay_bytes.to_vec()),
        czd: Some(NonEmptyB64::new(empty_sig_czd).unwrap()),
        ..Coz::default()
    };
    assert_eq!(
        key.verify_coz(&sigless_with_czd, &reg).unwrap_err().code(),
        ErrorCode::CzdMismatch
    );
    assert_eq!(
        sk.verifying_key()
            .verify_coz(&sigless_with_czd)
            .unwrap_err()
            .code(),
        ErrorCode::CzdMismatch
    );
}

// ============================================================================
// 9. Raw UTF-8 U+2028 / U+2029 preservation & depth-128 Coz/Pay round-trip
// ============================================================================

#[cfg(feature = "ecdsa")]
#[test]
fn u2028_u2029_and_depth_128_round_trip() {
    let reg = Registry::standard();
    let mut rng = DetRng(99);
    let key = Key::generate_with_rng("ES256", None, &reg, &mut rng).unwrap();

    // Raw UTF-8 U+2028 (Line Separator) and U+2029 (Paragraph Separator) must
    // survive Pay -> sign -> Coz::to_json_bytes -> Coz::from_json_bytes -> verify
    // unescaped and cryptographically valid.
    let mut pay = Pay::new();
    pay.alg = Some("ES256".into());
    pay.msg = Some("line\u{2028}sep\u{2029}end".into());
    let coz = key.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();
    let wire = coz.to_json_bytes().unwrap();
    let wire_str = core::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains('\u{2028}') && wire_str.contains('\u{2029}'));
    assert!(!wire_str.contains(r"\u2028") && !wire_str.contains(r"\u2029"));
    let reparsed = Coz::from_json_bytes(&wire, &reg).unwrap();
    assert!(key.verify_coz(&reparsed, &reg).unwrap());

    // Exact container-depth boundary: 126 nested arrays inside `pay` inside
    // `Coz` = 1 (`coz`) + 1 (`pay`) + 126 (`[`) = 128 containers holding scalar `1`.
    let mut arr_126 = vec![b'['; 126];
    arr_126.push(b'1');
    arr_126.extend(core::iter::repeat_n(b']', 126));
    let mut deep_pay = Pay::new();
    deep_pay.alg = Some("ES256".into());
    deep_pay.set_custom_raw("d", arr_126).unwrap();
    let deep_coz = key
        .sign_pay_raw_with_rng(&deep_pay, &reg, &mut rng)
        .unwrap();
    let deep_wire = deep_coz.to_json_bytes().unwrap();
    let deep_reparsed = Coz::from_json_bytes(&deep_wire, &reg).unwrap();
    assert!(key.verify_coz(&deep_reparsed, &reg).unwrap());
}

// ============================================================================
// 10. Exact ECDSA half-order (n-1)/2 ACCEPT vs (n+1)/2 REJECT & P-521 prehash
// ============================================================================

#[cfg(all(feature = "ecdsa", feature = "es256k"))]
#[test]
fn ecdsa_exact_half_order_boundaries_and_p521_prehash_regression() {
    use coz_rs::{ES256, ES256k, ES384, ES512};

    let cad = b"coz-1.0-exact-half-order-boundary";

    macro_rules! check_half_order {
        ($alg:ty, $prv_hex:literal, $sig_lo_hex:literal, $sig_hi_hex:literal) => {{
            let prv = decode_hex($prv_hex);
            let pub_key = <$alg>::derive_public(&prv).unwrap();
            let sig_lo = decode_hex($sig_lo_hex);
            let sig_hi = decode_hex($sig_hi_hex);
            assert!(
                <$alg>::verify(&pub_key, cad, &sig_lo),
                "{}: s = (n-1)/2 must verify",
                <$alg>::PARAMS.name
            );
            assert!(
                !<$alg>::verify(&pub_key, cad, &sig_hi),
                "{}: s = (n+1)/2 must be rejected",
                <$alg>::PARAMS.name
            );
        }};
    }

    check_half_order!(
        ES256,
        "24ce6283a19b849236e86e1773ca6adb75b2b191e46d7d37a0d763dba9293e10",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2967fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2967fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9"
    );
    check_half_order!(
        ES384,
        "c37e379b3912a995e6a66e3b1d805926c964ce1374324d36ff489eb158902292d2af1b706f7eb81d5f1a841a6ffdb9e8",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab77fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab77fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294ba"
    );
    check_half_order!(
        ES512,
        "000b6c646f90e67c84ac3ae35f0e193a3cdfdda2ac4473451301714b736950f8af1502a714f63b72185ca3420cbcd1425d50a5656bbd1a6bbacebe5550419c420411",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd6600fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3204",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd6600fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3205"
    );
    check_half_order!(
        ES256k,
        "ff0e8f9057cdacd8f2e4044ec0b9816fd459c61c30fc979580bb5810b973a398",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817987fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817987fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1"
    );

    // P-521 RUSTSEC-2026-0662 regression: a signature crafted for the buggy
    // 66-byte left-padded (right-shifted by 7 bits) digest MUST NOT verify.
    let buggy_prv = decode_hex(
        "000a0a538116bb242a87d9ee1276316c88dfcc009b7f759b9fd5003ab20b36fb8d31fcb541c675ad09d9b046f18eecd1d5eeeba738417fcdec8718037e3fe371e612",
    );
    let buggy_pub = ES512::derive_public(&buggy_prv).unwrap();
    let sig_lo = decode_hex(
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd6600fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3204",
    );
    assert!(!ES512::verify(&buggy_pub, cad, &sig_lo));

    // P-521 top-7-bit rejections on prv & pub (`0x02` and `0x80` in MSB byte).
    let valid_p521_prv = decode_hex(
        "000b6c646f90e67c84ac3ae35f0e193a3cdfdda2ac4473451301714b736950f8af1502a714f63b72185ca3420cbcd1425d50a5656bbd1a6bbacebe5550419c420411",
    );
    let valid_p521_pub = ES512::derive_public(&valid_p521_prv).unwrap();
    for bad_msb in [0x02u8, 0x80u8] {
        let mut bad_prv = valid_p521_prv.clone();
        bad_prv[0] |= bad_msb;
        assert_eq!(
            ES512::check_private(&bad_prv).unwrap_err().code(),
            ErrorCode::Key
        );

        let mut bad_pub_x = valid_p521_pub.clone();
        bad_pub_x[0] |= bad_msb;
        assert_eq!(
            ES512::check_public(&bad_pub_x).unwrap_err().code(),
            ErrorCode::Key
        );

        let mut bad_pub_y = valid_p521_pub.clone();
        bad_pub_y[66] |= bad_msb;
        assert_eq!(
            ES512::check_public(&bad_pub_y).unwrap_err().code(),
            ErrorCode::Key
        );
    }
}
