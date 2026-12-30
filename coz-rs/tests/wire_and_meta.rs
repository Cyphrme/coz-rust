//! Coz 1.0 wire JSON, `Pay`, `Coz`, `Meta`, and field-validation tests.
//!
//! Covers:
//! - Every cell of `Coz/docs/field_validation.md` with exact [`ErrorCode`]
//! - Every `op == "meta"` case in `tests/fixtures/vectors.json`
//! - All `Pay` round-trip mutation ordering cases (`TestPayMarshalMutated`, Go PR #196)
//! - Raw value preservation (`1e2`, `1.0`, `12345678901234567890`, `\u0041`, `<>&`)
//! - Wrapped `{"coz":{"pay":...}}` rejection (Go PR #72) & case sensitivity
//! - `DEFAULT_MAX_RVK_SIZE` (`2048` B) boundary enforcement
//! - Escaped duplicates, nested/array duplicates, lone surrogates, invalid UTF-8, trailing data
//! - `proptest` properties for `canonical` idempotency, `Pay` order stability, and no-panic fuzzing

use coz_rs::alg::{AlgParams, FamAlg, GenAlg, HashAlgorithm, Registry, SigAlg, SigningAlgorithm};
use coz_rs::canon::{canon, canonical, check_json_value, check_unique_members};
use coz_rs::coz::{Coz, DEFAULT_MAX_RVK_SIZE, Pay, PayBuilder};
use coz_rs::{ErrorCode, NonEmptyB64, b64};
use proptest::prelude::*;
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

const GOLDEN_TMB: &str = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";
const GOLDEN_CAD: &str = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU";
const GOLDEN_SIG: &str =
    "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA";
const GOLDEN_CZD: &str = "pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI";
const GOLDEN_PAY: &str = r#"{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}"#;
const VALID_SIG: &str =
    "-zddb8ldjbYOBZLql5Q1EVC4ORZGAbqAMFGFq1rpDk9ohsVQMTO1fLciqu9mnqtzpwvCj0ta9yIRFdk-a14nAQ";

// ============================================================================
// Self-contained FIPS 180-4 SHA-256 test hash for Registry (works in no-default-features)
// ============================================================================

struct TestSha256;

impl TestSha256 {
    fn digest(data: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];

        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];

        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in msg.chunks_exact(64) {
            let mut w = [0u32; 64];
            for (i, word) in chunk.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }

            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }

        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl HashAlgorithm for TestSha256 {
    const PARAMS: AlgParams = AlgParams::hash("SHA-256", GenAlg::Sha2, FamAlg::Sha, 32);

    fn hash(data: &[u8]) -> Vec<u8> {
        Self::digest(data).to_vec()
    }
}

struct CustomTestHash;

impl HashAlgorithm for CustomTestHash {
    const PARAMS: AlgParams = AlgParams::hash(
        "TEST-HSH",
        GenAlg::Custom("TEST"),
        FamAlg::Custom("TEST"),
        4,
    );

    fn hash(data: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 4];
        for (i, &b) in data.iter().enumerate() {
            out[i % 4] = out[i % 4].wrapping_add(b);
        }
        out.to_vec()
    }
}

struct TestEs256;

impl SigningAlgorithm for TestEs256 {
    const PARAMS: AlgParams = SigAlg::Es256.params();

    type Hash = TestSha256;

    fn generate<R: rand_core::Rng + rand_core::CryptoRng>(
        _rng: &mut R,
    ) -> coz_rs::Result<(zeroize::Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok((zeroize::Zeroizing::new(vec![0u8; 32]), vec![0u8; 64]))
    }

    fn derive_public(_prv: &[u8]) -> coz_rs::Result<Vec<u8>> {
        Ok(vec![0u8; 64])
    }

    fn sign_with_rng<R: rand_core::Rng + rand_core::CryptoRng>(
        _prv: &[u8],
        _cad: &[u8],
        _rng: &mut R,
    ) -> coz_rs::Result<Vec<u8>> {
        Ok(vec![0u8; 64])
    }

    fn verify(_pub_key: &[u8], _cad: &[u8], _sig: &[u8]) -> bool {
        false
    }
}

fn test_registry() -> Registry {
    let mut reg = Registry::new();
    reg.register_hash::<TestSha256>().unwrap();
    reg.register_hash::<CustomTestHash>().unwrap();
    reg.register_sig::<TestEs256>().unwrap();
    reg
}

// ============================================================================
// 1. Complete `Coz/docs/field_validation.md` matrix (all 22 rows x 4 columns)
// ============================================================================

#[test]
fn field_validation_matrix_coz_top_level() {
    let reg = test_registry();

    // Row: coz
    // empty -> ok
    assert_eq!(Coz::from_json_bytes(b"{}", &reg).unwrap(), Coz::default());
    // wrong type -> NOT_OBJECT
    for bad in [b"[]".as_slice(), b"1", b"\"x\"", b"true", b"false"] {
        assert_eq!(
            Coz::from_json_bytes(bad, &reg).unwrap_err().code(),
            ErrorCode::NotObject,
            "coz wrong type: {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    // null -> NOT_OBJECT
    assert_eq!(
        Coz::from_json_bytes(b"null", &reg).unwrap_err().code(),
        ErrorCode::NotObject
    );
    assert_eq!(
        Coz::from_json_bytes(b" null ", &reg).unwrap_err().code(),
        ErrorCode::NotObject
    );

    // Row: pay
    // empty -> ok on wire
    let c = Coz::from_json_bytes(b"{\"pay\":{}}", &reg).unwrap();
    assert_eq!(c.pay.as_deref(), Some(b"{}".as_slice()));
    // missing -> MISSING_PAY on meta
    let no_pay =
        Coz::from_json_bytes(format!(r#"{{"sig":"{VALID_SIG}"}}"#).as_bytes(), &reg).unwrap();
    assert_eq!(no_pay.meta(&reg).unwrap_err().code(), ErrorCode::MissingPay);
    // wrong type -> NOT_OBJECT
    for bad in [
        r#"{"pay":"x"}"#,
        r#"{"pay":5}"#,
        r#"{"pay":[]}"#,
        r#"{"pay":true}"#,
    ] {
        assert_eq!(
            Coz::from_json_bytes(bad.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::NotObject,
            "pay wrong type: {bad}"
        );
    }
    // null -> NOT_OBJECT
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":null}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::NotObject
    );

    // Row: key
    // empty -> ok
    let c = Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"},"key":{}}"#, &reg).unwrap();
    assert_eq!(c.key, Some(coz_rs::Key::default()));
    // missing -> ok
    let c = Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"}}"#, &reg).unwrap();
    assert!(c.key.is_none());
    // wrong type -> NOT_OBJECT
    for bad in [
        r#"{"pay":{},"key":5}"#,
        r#"{"pay":{},"key":[]}"#,
        r#"{"pay":{},"key":"x"}"#,
        r#"{"pay":{},"key":true}"#,
    ] {
        assert_eq!(
            Coz::from_json_bytes(bad.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::NotObject,
            "key wrong type: {bad}"
        );
    }
    // null -> TYPE
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{},"key":null}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Type
    );

    // Row: can
    // empty -> ok
    let c = Coz::from_json_bytes(br#"{"pay":{},"can":[]}"#, &reg).unwrap();
    assert_eq!(c.can, Some(vec![]));
    // missing -> ok
    assert!(
        Coz::from_json_bytes(br#"{"pay":{}}"#, &reg)
            .unwrap()
            .can
            .is_none()
    );
    // wrong type -> TYPE
    for bad in [
        r#"{"pay":{},"can":"x"}"#,
        r#"{"pay":{},"can":5}"#,
        r#"{"pay":{},"can":{}}"#,
        r#"{"pay":{},"can":true}"#,
        r#"{"pay":{},"can":["a",5]}"#,
        r#"{"pay":{},"can":["a",null]}"#,
    ] {
        assert_eq!(
            Coz::from_json_bytes(bad.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "can wrong type: {bad}"
        );
    }
    // null -> TYPE
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{},"can":null}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Type
    );

    // Rows: cad, sig, czd
    for field in ["cad", "sig", "czd"] {
        // empty -> EMPTY
        let empty = format!(r#"{{"pay":{{}},"{field}":""}}"#);
        assert_eq!(
            Coz::from_json_bytes(empty.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Empty,
            "{field} empty"
        );
        // missing -> ok (on wire & meta)
        let missing = Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"}}"#, &reg).unwrap();
        assert!(missing.meta(&reg).is_ok());
        // wrong type & invalid b64ut -> TYPE
        for bad_val in ["5", "true", "[]", "{}", r#""!""#, r#""hOl""#, r#""AA=""#] {
            let s = format!(r#"{{"pay":{{}},"{field}":{bad_val}}}"#);
            assert_eq!(
                Coz::from_json_bytes(s.as_bytes(), &reg).unwrap_err().code(),
                ErrorCode::Type,
                "{field} wrong type: {s}"
            );
        }
        // null -> TYPE
        let null = format!(r#"{{"pay":{{}},"{field}":null}}"#);
        assert_eq!(
            Coz::from_json_bytes(null.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Type,
            "{field} null"
        );
    }
}

#[test]
fn field_validation_matrix_pay_fields() {
    // Empty input to Pay -> MISSING_PAY
    assert_eq!(
        Pay::from_json_bytes(b"").unwrap_err().code(),
        ErrorCode::MissingPay
    );
    // Non-object to Pay -> NOT_OBJECT
    for bad in [b"null".as_slice(), b"[]", b"1", b"\"x\"", b"true"] {
        assert_eq!(
            Pay::from_json_bytes(bad).unwrap_err().code(),
            ErrorCode::NotObject
        );
    }

    // pay.alg: empty -> EMPTY, missing -> ok, wrong type -> TYPE, null -> TYPE
    assert_eq!(
        Pay::from_json_bytes(br#"{"alg":""}"#).unwrap_err().code(),
        ErrorCode::Empty
    );
    assert!(Pay::from_json_bytes(b"{}").unwrap().alg.is_none());
    for bad in [
        r#"{"alg":5}"#,
        r#"{"alg":true}"#,
        r#"{"alg":[]}"#,
        r#"{"alg":{}}"#,
        r#"{"alg":null}"#,
    ] {
        assert_eq!(
            Pay::from_json_bytes(bad.as_bytes()).unwrap_err().code(),
            ErrorCode::Type,
            "pay.alg: {bad}"
        );
    }
    // pay.alg does NOT require registered alg during Pay::from_json_bytes
    assert_eq!(
        Pay::from_json_bytes(br#"{"alg":"UNREGISTERED"}"#)
            .unwrap()
            .alg
            .as_deref(),
        Some("UNREGISTERED")
    );

    // pay.now & pay.rvk: empty/wrong type/null/non-canonical -> TIMESTAMP, missing -> ok
    for field in ["now", "rvk"] {
        assert!(Pay::from_json_bytes(b"{}").is_ok());
        assert!(Pay::from_json_bytes(format!(r#"{{"{field}":0}}"#).as_bytes()).is_ok());
        assert!(
            Pay::from_json_bytes(format!(r#"{{"{field}":9007199254740991}}"#).as_bytes()).is_ok()
        );
        for bad_val in [
            r#""""#,
            r#""1""#,
            "-0",
            "-1",
            "1.0",
            "1.5",
            "1e2",
            "9007199254740992",
            "null",
            "true",
            "[]",
            "{}",
        ] {
            let s = format!(r#"{{"{field}":{bad_val}}}"#);
            assert_eq!(
                Pay::from_json_bytes(s.as_bytes()).unwrap_err().code(),
                ErrorCode::Timestamp,
                "pay.{field}: {s}"
            );
        }
    }

    // pay.tmb & pay.dig: empty -> EMPTY, missing -> ok, wrong type/bad b64ut/null -> TYPE
    for field in ["tmb", "dig"] {
        let empty = format!(r#"{{"{field}":""}}"#);
        assert_eq!(
            Pay::from_json_bytes(empty.as_bytes()).unwrap_err().code(),
            ErrorCode::Empty,
            "pay.{field} empty"
        );
        assert!(Pay::from_json_bytes(b"{}").is_ok());
        for bad_val in [
            "5",
            "true",
            "[]",
            "{}",
            "null",
            r#""x""#,
            r#""hOl""#,
            r#""U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqh""#,
            r#""SHA-256:YBG8cU5hkhPdyEJDhRB0Qk90NZuU0B34dnMQbkFMtBI""#,
        ] {
            let s = format!(r#"{{"{field}":{bad_val}}}"#);
            assert_eq!(
                Pay::from_json_bytes(s.as_bytes()).unwrap_err().code(),
                ErrorCode::Type,
                "pay.{field}: {s}"
            );
        }
    }

    // pay.typ & pay.msg: empty "" -> ok (Some("")), missing -> ok (None), wrong type/null -> TYPE
    for field in ["typ", "msg"] {
        let p_empty = Pay::from_json_bytes(format!(r#"{{"{field}":""}}"#).as_bytes()).unwrap();
        let p_missing = Pay::from_json_bytes(b"{}").unwrap();
        if field == "typ" {
            assert_eq!(p_empty.typ.as_deref(), Some(""));
            assert_eq!(p_missing.typ, None);
        } else {
            assert_eq!(p_empty.msg.as_deref(), Some(""));
            assert_eq!(p_missing.msg, None);
        }
        for bad_val in ["5", "true", "[]", "{}", "null"] {
            let s = format!(r#"{{"{field}":{bad_val}}}"#);
            assert_eq!(
                Pay::from_json_bytes(s.as_bytes()).unwrap_err().code(),
                ErrorCode::Type,
                "pay.{field}: {s}"
            );
        }
    }
}

#[test]
fn field_validation_matrix_embedded_key_fields() {
    let reg = test_registry();

    // key.alg: empty -> EMPTY, missing -> ok, wrong type/null -> TYPE
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{},"key":{"alg":""}}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Empty
    );
    assert!(Coz::from_json_bytes(br#"{"pay":{},"key":{}}"#, &reg).is_ok());
    // Embedded key with unknown alg fails at unmarshal time with UNKNOWN_ALG.
    assert_eq!(
        Coz::from_json_bytes(
            format!(r#"{{"pay":{{}},"key":{{"alg":"BOGUS","tmb":"{GOLDEN_TMB}"}}}}"#).as_bytes(),
            &reg
        )
        .unwrap_err()
        .code(),
        ErrorCode::UnknownAlg
    );
    // Embedded key with known alg but no pub/tmb/prv fails Consistent with KEY.
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{},"key":{"alg":"ES256","tag":"<&>"}}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Key
    );
    for bad_val in ["5", "true", "[]", "{}", "null"] {
        let s = format!(r#"{{"pay":{{}},"key":{{"alg":{bad_val}}}}}"#);
        assert_eq!(
            Coz::from_json_bytes(s.as_bytes(), &reg).unwrap_err().code(),
            ErrorCode::Type,
            "key.alg: {s}"
        );
    }

    // key.now & key.rvk: empty/wrong type/null -> TIMESTAMP, missing -> ok
    for field in ["now", "rvk"] {
        assert!(
            Coz::from_json_bytes(
                format!(r#"{{"pay":{{}},"key":{{"{field}":0}}}}"#).as_bytes(),
                &reg
            )
            .is_ok()
        );
        for bad_val in [
            r#""""#,
            r#""x""#,
            "-0",
            "-1",
            "1.0",
            "1e2",
            "9007199254740992",
            "null",
            "true",
            "[]",
            "{}",
        ] {
            let s = format!(r#"{{"pay":{{}},"key":{{"{field}":{bad_val}}}}}"#);
            assert_eq!(
                Coz::from_json_bytes(s.as_bytes(), &reg).unwrap_err().code(),
                ErrorCode::Timestamp,
                "key.{field}: {s}"
            );
        }
    }

    // key.pub, key.prv, key.tmb: empty -> EMPTY, missing -> ok, wrong type/bad b64ut/null -> TYPE
    for field in ["pub", "prv", "tmb"] {
        let empty = format!(r#"{{"pay":{{}},"key":{{"{field}":""}}}}"#);
        assert_eq!(
            Coz::from_json_bytes(empty.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Empty,
            "key.{field} empty"
        );
        for bad_val in ["5", "true", "[]", "{}", "null", r#""!""#, r#""hOl""#] {
            let s = format!(r#"{{"pay":{{}},"key":{{"{field}":{bad_val}}}}}"#);
            assert_eq!(
                Coz::from_json_bytes(s.as_bytes(), &reg).unwrap_err().code(),
                ErrorCode::Type,
                "key.{field}: {s}"
            );
        }
    }

    // key.tag & key.typ: empty "" -> ok, missing -> ok, wrong type/null -> TYPE
    for field in ["tag", "typ"] {
        let empty = format!(r#"{{"pay":{{}},"key":{{"{field}":""}}}}"#);
        assert!(
            Coz::from_json_bytes(empty.as_bytes(), &reg).is_ok(),
            "key.{field} empty should be ok"
        );
        for bad_val in ["5", "true", "[]", "{}", "null"] {
            let s = format!(r#"{{"pay":{{}},"key":{{"{field}":{bad_val}}}}}"#);
            assert_eq!(
                Coz::from_json_bytes(s.as_bytes(), &reg).unwrap_err().code(),
                ErrorCode::Type,
                "key.{field}: {s}"
            );
        }
    }
}

// ============================================================================
// 2. All `op == "meta"` cases from `tests/fixtures/vectors.json`
// ============================================================================

#[derive(Debug, Deserialize)]
struct VectorsFixture {
    cases: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
struct VectorCase {
    name: String,
    op: String,
    #[serde(default)]
    coz: String,
    #[serde(default)]
    coz_b64ut: String,
    want: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    absent: Vec<String>,
}

#[test]
fn vectors_json_all_meta_cases_pass() {
    let reg = test_registry();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let meta_cases: Vec<&VectorCase> = fixture.cases.iter().filter(|c| c.op == "meta").collect();
    assert!(
        meta_cases.len() >= 11,
        "expected at least 11 meta cases in vectors.json, found {}",
        meta_cases.len()
    );

    for case in meta_cases {
        let raw = if !case.coz_b64ut.is_empty() {
            b64::decode(&case.coz_b64ut).expect("fixture coz_b64ut must decode")
        } else {
            case.coz.as_bytes().to_vec()
        };

        let result = Coz::from_json_bytes(&raw, &reg).and_then(|mut coz| {
            coz.apply_meta(&reg)?;
            Ok(coz)
        });

        match case.want.as_str() {
            "ok" => {
                let coz = result.unwrap_or_else(|e| {
                    panic!(
                        "meta case `{}` expected ok, got error {e} ({})",
                        case.name,
                        e.code()
                    )
                });
                let mut absent = Vec::new();
                if coz.czd.is_none() {
                    absent.push(String::from("czd"));
                }
                if coz.key.is_none() {
                    absent.push(String::from("key"));
                }
                if coz.sig.is_none() {
                    absent.push(String::from("sig"));
                }
                assert_eq!(
                    absent, case.absent,
                    "meta case `{}` absent mismatch",
                    case.name
                );
            },
            "error" => {
                let err = result.unwrap_err();
                assert_eq!(
                    err.code().as_str(),
                    case.code,
                    "meta case `{}` error code mismatch: got {} ({err}), want {}",
                    case.name,
                    err.code(),
                    case.code
                );
            },
            other => panic!("unexpected want `{other}` in case `{}`", case.name),
        }
    }
}

#[test]
fn golden_meta_matches_go_digests() {
    let reg = test_registry();
    let golden_coz = format!(r#"{{"pay":{GOLDEN_PAY},"sig":"{GOLDEN_SIG}"}}"#);
    let mut coz = Coz::from_json_bytes(golden_coz.as_bytes(), &reg).unwrap();
    let parsed = coz.apply_meta(&reg).unwrap();

    assert_eq!(
        coz.can.as_deref(),
        Some(
            &[
                "msg".into(),
                "alg".into(),
                "now".into(),
                "tmb".into(),
                "typ".into()
            ][..]
        )
    );
    assert_eq!(coz.cad.as_ref().unwrap().encode(), GOLDEN_CAD);
    assert_eq!(coz.czd.as_ref().unwrap().encode(), GOLDEN_CZD);
    assert!(coz.key.is_none());
    assert_eq!(parsed.alg.as_deref(), Some("ES256"));
    assert_eq!(parsed.now, Some(1_623_132_000));
    assert_eq!(parsed.typ.as_deref(), Some("cyphr.me/msg/create"));
}

#[test]
fn meta_with_alg_hash_alg_and_error_cases() {
    let reg = test_registry();

    // Contextual pay without `alg`, supplied via alg_override (signing alg & hash alg).
    let no_alg_coz = Coz::from_json_bytes(
        format!(r#"{{"pay":{{"msg":"hi"}},"sig":"{VALID_SIG}"}}"#).as_bytes(),
        &reg,
    )
    .unwrap();
    assert_eq!(
        no_alg_coz.meta(&reg).unwrap_err().code(),
        ErrorCode::UnknownAlg
    );
    let m_sig = no_alg_coz.meta_with_alg(&reg, Some("ES256")).unwrap();
    let m_hash = no_alg_coz.meta_with_alg(&reg, Some("SHA-256")).unwrap();
    assert_eq!(m_sig.cad, m_hash.cad);
    assert_eq!(m_sig.czd, m_hash.czd);

    // Custom registered hash algorithm directly in MetaWithAlg.
    let m_custom = no_alg_coz.meta_with_alg(&reg, Some("TEST-HSH")).unwrap();
    assert_eq!(m_custom.cad.as_bytes().len(), 4);
    assert_eq!(m_custom.czd.unwrap().as_bytes().len(), 4);

    // Mismatched pay.alg vs alg_override -> ALG_MISMATCH.
    let with_alg = Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"}}"#, &reg).unwrap();
    assert_eq!(
        with_alg
            .meta_with_alg(&reg, Some("ES384"))
            .unwrap_err()
            .code(),
        ErrorCode::AlgMismatch
    );
    assert!(with_alg.meta_with_alg(&reg, Some("ES256")).is_ok());

    // Unknown alg -> UNKNOWN_ALG.
    assert_eq!(
        no_alg_coz
            .meta_with_alg(&reg, Some("BOGUS"))
            .unwrap_err()
            .code(),
        ErrorCode::UnknownAlg
    );

    // apply_meta rejects pre-populated tampered `czd` (including when `sig` is absent)
    // atomically without mutating `self`, and preserves `key` when `czd` is unset.
    let mut tampered = Coz::from_json_bytes(
        br#"{"pay":{"alg":"ES256"},"key":{"tag":"keep"},"czd":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        &reg,
    )
    .unwrap();
    let before = tampered.clone();
    assert_eq!(
        tampered.apply_meta(&reg).unwrap_err().code(),
        ErrorCode::CzdMismatch
    );
    assert_eq!(tampered, before);

    let mut unsigned =
        Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"},"key":{"tag":"keep"}}"#, &reg).unwrap();
    unsigned.apply_meta(&reg).unwrap();
    assert!(unsigned.czd.is_none());
    assert!(unsigned.cad.is_some());
    assert_eq!(
        unsigned.key.as_ref().and_then(|k| k.tag.as_deref()),
        Some("keep")
    );

    // Full Coz serialization round-trip preserves canonical Coz field order and unescaped HTML.
    let full_in = format!(
        r#"{{"pay":{GOLDEN_PAY},"key":{{"alg":"ES256","tag":"<&>","tmb":"{GOLDEN_TMB}"}},"sig":"{GOLDEN_SIG}"}}"#
    );
    let mut full = Coz::from_json_bytes(full_in.as_bytes(), &reg).unwrap();
    full.apply_meta(&reg).unwrap();
    let encoded = full.to_json_bytes().unwrap();
    let encoded_str = String::from_utf8(encoded.clone()).unwrap();
    assert!(encoded_str.contains(r#""tag":"<&>""#));
    assert_eq!(
        canon(&encoded).unwrap(),
        vec!["pay", "key", "can", "cad", "sig", "czd"]
    );
    let reparsed = Coz::from_json_bytes(&encoded, &reg).unwrap();
    assert_eq!(reparsed, full);
    assert_eq!(reparsed.to_json_bytes().unwrap(), encoded);

    // JSON pointer formatting on nested errors (e.g. `/can/1: must be a string`)
    let err = Coz::from_json_bytes(br#"{"pay":{},"can":["a",5]}"#, &reg).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Type);
    assert!(
        err.to_string().contains("/can/1: must be a string"),
        "unexpected error text: {err}"
    );
}

// ============================================================================
// 2b. Rework regression tests: Registry allowlist, serde Pay, extra/raw_custom, Coz::sign
// ============================================================================

#[test]
fn registry_is_strict_allowlist_for_meta() {
    let reg = test_registry();

    // `SHA-256` and `ES256` are registered, but `BLS12-381` and `ES256k` are NOT —
    // even though their partner hash is `SHA-256`, `meta` MUST reject them with UNKNOWN_ALG.
    for unreg_alg in ["BLS12-381", "ES256k"] {
        let coz = Coz::from_json_bytes(
            format!(r#"{{"pay":{{"alg":"{unreg_alg}"}}}}"#).as_bytes(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            coz.meta(&reg).unwrap_err().code(),
            ErrorCode::UnknownAlg,
            "unregistered {unreg_alg} via pay.alg must fail"
        );
        let no_alg = Coz::from_json_bytes(br#"{"pay":{}}"#, &reg).unwrap();
        assert_eq!(
            no_alg
                .meta_with_alg(&reg, Some(unreg_alg))
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg,
            "unregistered {unreg_alg} via alg_override must fail"
        );
    }

    // An empty registry rejects even ES256 and SHA-256.
    let empty = Registry::new();
    let es256 = Coz::from_json_bytes(br#"{"pay":{"alg":"ES256"}}"#, &empty).unwrap();
    assert_eq!(
        es256.meta(&empty).unwrap_err().code(),
        ErrorCode::UnknownAlg
    );
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{}}"#, &empty)
            .unwrap()
            .meta_with_alg(&empty, Some("SHA-256"))
            .unwrap_err()
            .code(),
        ErrorCode::UnknownAlg
    );
}

#[test]
fn pay_serde_round_trip_matches_wire_bytes_and_strict_validation() {
    let raw = r#"{"z":1,"alg":"ES256","n":12345678901234567890,"f":1.0,"e":1e2,"s":"<&>\u0041","m":{"b":1,"a":2}}"#;
    let pay: Pay = serde_json::from_str(raw).unwrap();
    assert_eq!(
        pay.can(),
        Some(
            &[
                "z".into(),
                "alg".into(),
                "n".into(),
                "f".into(),
                "e".into(),
                "s".into(),
                "m".into()
            ][..]
        )
    );
    assert_eq!(
        pay.custom_field("n"),
        Some(b"12345678901234567890".as_slice())
    );

    // serde_json::to_string / to_vec must match to_json_bytes() byte-for-byte
    let via_to_string = serde_json::to_string(&pay).unwrap();
    let via_to_vec = serde_json::to_vec(&pay).unwrap();
    let via_to_json = pay.to_json_bytes().unwrap();
    assert_eq!(via_to_string, raw);
    assert_eq!(via_to_vec, via_to_json);

    // serde_json::to_value must also include raw_custom fields
    let val = serde_json::to_value(&pay).unwrap();
    assert_eq!(val.get("z"), Some(&serde_json::json!(1)));
    assert_eq!(val.get("alg"), Some(&serde_json::json!("ES256")));

    // Mutated Pay serializes via serde_json in PR #196 order
    let mut mutated = pay;
    mutated.msg = Some("hi <&>".into());
    assert_eq!(
        serde_json::to_string(&mutated).unwrap(),
        format!(
            r#"{{"z":1,"alg":"ES256","n":12345678901234567890,"f":1.0,"e":1e2,"s":"<&>\u0041","m":{{"b":1,"a":2}},"msg":"hi <&>"}}"#
        )
    );

    // Strict Coz 1.0 rejections through serde_json::from_str::<Pay>
    let oversized_rvk = String::from_utf8(build_pay_of_exact_len(1, 2049)).unwrap();
    for bad in [
        r#"null"#,
        r#"[]"#,
        r#"5"#,
        r#"{"alg":null}"#,
        r#"{"alg":""}"#,
        r#"{"now":null}"#,
        r#"{"now":-0}"#,
        r#"{"now":1.0}"#,
        r#"{"now":1e2}"#,
        r#"{"now":9007199254740992}"#,
        r#"{"rvk":null}"#,
        r#"{"tmb":null}"#,
        r#"{"tmb":""}"#,
        r#"{"tmb":"hOl"}"#,
        r#"{"typ":null}"#,
        r#"{"msg":null}"#,
        r#"{"dig":null}"#,
        r#"{"dig":""}"#,
        r#"{"dig":"x"}"#,
        r#"{"alg":"ES256","\u0061lg":"ES384"}"#,
        r#"{"a":{"b":1,"b":2}}"#,
        oversized_rvk.as_str(),
    ] {
        assert!(
            serde_json::from_str::<Pay>(bad).is_err(),
            "serde_json::from_str::<Pay> must reject {bad}"
        );
    }
}

#[test]
fn pay_custom_fields_preserve_order_and_update_cleanly() {
    // Updating an existing custom field via `set_custom_raw` replaces it in
    // place without causing a duplicate error and preserves insertion order
    // identically in both `std` and `#![no_std]`.
    let mut pay = Pay::new();
    pay.alg = Some("ES256".into());
    pay.set_custom_value("z", &1).unwrap();
    pay.set_custom_value("a", &"first").unwrap();
    assert!(pay.has_custom("z"));
    assert_eq!(pay.custom_field("z"), Some(b"1".as_slice()));
    assert_eq!(pay.custom_field("a"), Some(br#""first""#.as_slice()));

    pay.set_custom_raw("z", b"2".to_vec()).unwrap();
    assert!(pay.has_custom("z"));
    assert_eq!(pay.custom_field("z"), Some(b"2".as_slice()));
    assert_eq!(
        pay.to_json_bytes().unwrap(),
        br#"{"alg":"ES256","z":2,"a":"first"}"#
    );
    assert_eq!(
        serde_json::to_string(&pay).unwrap(),
        r#"{"alg":"ES256","z":2,"a":"first"}"#
    );

    // PayBuilder::field populates raw_custom so custom_field / has_custom agree
    let mut built = PayBuilder::new()
        .alg("ES256")
        .field("x", serde_json::json!({"a": 1}))
        .build()
        .unwrap();
    assert!(built.has_custom("x"));
    assert_eq!(built.custom_field("x"), Some(br#"{"a":1}"#.as_slice()));
    built.set_custom_raw("x", b"99".to_vec()).unwrap();
    assert_eq!(built.to_json_bytes().unwrap(), br#"{"alg":"ES256","x":99}"#);

    // remove_custom and clear_custom keep has_custom and custom_field in sync
    assert_eq!(built.remove_custom("x").as_deref(), Some(b"99".as_slice()));
    assert!(!built.has_custom("x"));
    assert_eq!(built.custom_field("x"), None);
    assert_eq!(built.to_json_bytes().unwrap(), br#"{"alg":"ES256"}"#);

    pay.clear_custom();
    assert!(pay.custom_fields().is_empty());
    assert_eq!(pay.to_json_bytes().unwrap(), br#"{"alg":"ES256"}"#);
}

#[cfg(all(feature = "std", feature = "ecdsa"))]
#[test]
fn coz_sign_preserves_raw_custom_and_can_order() {
    use coz_rs::{ES256, SigningKey, canonical_hash};

    let reg = Registry::standard();
    let key = SigningKey::<ES256>::generate().unwrap();
    let input =
        br#"{"z":1,"alg":"ES256","n":12345678901234567890,"f":1.0,"e":1e2,"s":"<&>\u0041"}"#;
    let pay = Pay::from_json_bytes(input).unwrap();
    let expected_cad = canonical_hash::<ES256>(input, None).unwrap();

    let signed = key.sign_pay_raw(&pay).unwrap();
    assert!(key.verifying_key().verify_coz(&signed).unwrap());
    let meta = signed.meta(&reg).unwrap();
    assert_eq!(meta.cad, expected_cad);

    let serialized = serde_json::to_string(&signed).unwrap();
    assert!(serialized.contains(r#""z":1"#));
    assert!(serialized.contains(r#""n":12345678901234567890"#));
}

// ============================================================================
// 3. `Pay` round-trip mutation ordering (PR #196) & raw value preservation
// ============================================================================

#[test]
fn pay_marshal_mutated_pr196_cases() {
    let dig = TestSha256::digest(b"payload").to_vec();
    let dig_b64 = b64::encode(&dig);
    let tmb_bytes = NonEmptyB64::decode(GOLDEN_TMB).unwrap().into_bytes();

    // 1. Add standard fields: kept fields stay in input order; new ones append in
    //    Pay struct order (`alg`, `now`, `tmb`, `typ`, `rvk`, `msg`, `dig`).
    {
        let mut p = Pay::from_json_bytes(br#"{"msg":"hi","alg":"ES256"}"#).unwrap();
        p.now = Some(1_623_132_000);
        p.tmb = Some(coz_rs::Thumbprint::from_bytes(tmb_bytes.clone()));
        p.typ = Some("t".into());
        p.rvk = Some(1_623_132_001);
        p.dig = Some(dig.clone());

        let want = format!(
            r#"{{"msg":"hi","alg":"ES256","now":1623132000,"tmb":"{GOLDEN_TMB}","typ":"t","rvk":1623132001,"dig":"{dig_b64}"}}"#
        );
        let got = String::from_utf8(p.to_json_bytes().unwrap()).unwrap();
        assert_eq!(got, want);
        // Round-trip stability
        let p2 = Pay::from_json_bytes(got.as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(p2.to_json_bytes().unwrap()).unwrap(),
            want
        );
    }

    // 2. Add standard fields to custom-only pay
    {
        let mut p = Pay::from_json_bytes(br#"{"z":1,"a":2}"#).unwrap();
        p.alg = Some("ES256".into());
        p.msg = Some("hi".into());
        let want = r#"{"z":1,"a":2,"alg":"ES256","msg":"hi"}"#;
        let got = String::from_utf8(p.to_json_bytes().unwrap()).unwrap();
        assert_eq!(got, want);
        let p2 = Pay::from_json_bytes(got.as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(p2.to_json_bytes().unwrap()).unwrap(),
            want
        );
    }

    // 3. Clear and add standard field
    {
        let mut p = Pay::from_json_bytes(br#"{"msg":"hi","alg":"ES256","z":1}"#).unwrap();
        p.msg = None;
        p.typ = Some("t".into());
        let want = r#"{"alg":"ES256","z":1,"typ":"t"}"#;
        assert_eq!(String::from_utf8(p.to_json_bytes().unwrap()).unwrap(), want);
    }

    // 4. Clear all fields -> "{}"
    {
        let mut p = Pay::from_json_bytes(br#"{"msg":"hi","alg":"ES256"}"#).unwrap();
        p.msg = None;
        p.alg = None;
        assert_eq!(p.to_json_bytes().unwrap(), b"{}");
    }

    // 5. Delete and add custom fields: deleted drops out, kept stays in `can` order,
    //    newly added custom fields append in insertion order.
    {
        let mut p = Pay::from_json_bytes(br#"{"z":1,"alg":"ES256","m":2}"#).unwrap();
        assert_eq!(p.remove_custom("z").as_deref(), Some(b"1".as_slice()));
        p.set_custom_raw("a", b"4".to_vec()).unwrap();
        p.set_custom_raw("b", b"3".to_vec()).unwrap();
        let want = r#"{"alg":"ES256","m":2,"a":4,"b":3}"#;
        assert_eq!(String::from_utf8(p.to_json_bytes().unwrap()).unwrap(), want);
    }

    // 6. Replace custom fields keeping `can` position ("note") and appending new fields in order
    {
        let mut p = Pay::from_json_bytes(br#"{"note":"old","msg":"hi","alg":"ES256"}"#).unwrap();
        p.clear_custom();
        p.set_custom_raw("second", br#""2""#.to_vec()).unwrap();
        p.set_custom_raw("first", br#""1""#.to_vec()).unwrap();
        p.set_custom_raw("note", br#""new""#.to_vec()).unwrap();
        let want = r#"{"note":"new","msg":"hi","alg":"ES256","second":"2","first":"1"}"#;
        assert_eq!(String::from_utf8(p.to_json_bytes().unwrap()).unwrap(), want);
    }

    // 7. Standard Coz `pay` fields cannot be shadowed via custom fields even
    //    when the typed field is `None` (prevents `"rvk"` injection and policy bypass).
    {
        let mut p = Pay::from_json_bytes(br#"{"alg":"ES256","a":1}"#).unwrap();
        p.alg = None;
        for reserved in ["alg", "now", "tmb", "typ", "rvk", "msg", "dig"] {
            assert_eq!(
                p.set_custom_raw(reserved, br#""x""#.to_vec())
                    .unwrap_err()
                    .code(),
                ErrorCode::Type,
                "standard field `{reserved}` must be rejected as custom"
            );
        }
    }

    // 8. Clear custom fields only
    {
        let mut p = Pay::from_json_bytes(br#"{"a":1,"alg":"ES256"}"#).unwrap();
        p.clear_custom();
        assert_eq!(p.to_json_bytes().unwrap(), br#"{"alg":"ES256"}"#);
    }

    // 9. Explicit JSON null in custom field
    {
        let mut p = Pay::from_json_bytes(br#"{"alg":"ES256","a":1}"#).unwrap();
        p.set_custom_raw("b", b"null".to_vec()).unwrap();
        assert_eq!(
            p.to_json_bytes().unwrap(),
            br#"{"alg":"ES256","a":1,"b":null}"#
        );
    }

    // 10. Attempting to shadow a populated standard field fails immediately with TYPE
    {
        let mut p = Pay::from_json_bytes(br#"{"alg":"ES256","a":1}"#).unwrap();
        assert_eq!(
            p.set_custom_raw("alg", br#""ES384""#.to_vec())
                .unwrap_err()
                .code(),
            ErrorCode::Type
        );
    }
}

#[test]
fn pay_preserves_raw_values_and_unescaped_html() {
    // Raw value preservation on round-trip even when updating `now` (Go TestCanonicalRaw & TestCompactPay)
    let input = br#"{"alg":"ES256","now":1,"n":12345678901234567890,"f":1.0,"e":1e2,"s":"<&>\u0041","z":{"b":1,"a":2}}"#;
    let mut p = Pay::from_json_bytes(input).unwrap();
    p.now = Some(1_623_132_000);
    let out = String::from_utf8(p.to_json_bytes().unwrap()).unwrap();
    assert_eq!(
        out,
        r#"{"alg":"ES256","now":1623132000,"n":12345678901234567890,"f":1.0,"e":1e2,"s":"<&>\u0041","z":{"b":1,"a":2}}"#
    );

    // Standard string fields emit `<`, `>`, `&` literally (never \u003c / \u003e / \u0026)
    let mut p_html = Pay::new();
    p_html.alg = Some("ES256".into());
    p_html.typ = Some("<&>".into());
    p_html.msg = Some("a < b & c > d".into());
    assert_eq!(
        String::from_utf8(p_html.to_json_bytes().unwrap()).unwrap(),
        r#"{"alg":"ES256","typ":"<&>","msg":"a < b & c > d"}"#
    );
}

// ============================================================================
// 4. Go PR #72 (wrapped coz) & case sensitivity
// ============================================================================

#[test]
fn wrapped_coz_rejected_as_missing_pay_and_case_sensitive() {
    let reg = test_registry();

    // PR #72: `{"coz":{"pay":...}}` unmarshals with `pay == None` and fails `meta` with MISSING_PAY
    let wrapped = Coz::from_json_bytes(br#"{"coz":{"pay":{"alg":"ES256"}}}"#, &reg).unwrap();
    assert!(wrapped.pay.is_none());
    assert_eq!(
        wrapped.meta(&reg).unwrap_err().code(),
        ErrorCode::MissingPay
    );
    assert_eq!(
        wrapped
            .meta_with_alg(&reg, Some("ES256"))
            .unwrap_err()
            .code(),
        ErrorCode::MissingPay
    );

    // Case sensitivity on Coz top-level fields
    let wrong_case = Coz::from_json_bytes(br#"{"Pay":{"alg":"ES256"},"SIG":"AA"}"#, &reg).unwrap();
    assert!(wrong_case.pay.is_none());
    assert!(wrong_case.sig.is_none());
    assert_eq!(
        wrong_case.meta(&reg).unwrap_err().code(),
        ErrorCode::MissingPay
    );

    // Case sensitivity on Pay fields
    let p1 = Pay::from_json_bytes(br#"{"alg":"ES256","ALG":"ES384"}"#).unwrap();
    assert_eq!(p1.alg.as_deref(), Some("ES256"));
    assert_eq!(p1.custom_field("ALG"), Some(br#""ES384""#.as_slice()));

    let p2 = Pay::from_json_bytes(br#"{"Alg":"ES256"}"#).unwrap();
    assert_eq!(p2.alg, None);
    let cz2 = Coz::from_json_bytes(br#"{"pay":{"Alg":"ES256"},"sig":"AA"}"#, &reg).unwrap();
    assert_eq!(cz2.meta(&reg).unwrap_err().code(), ErrorCode::UnknownAlg);
}

// ============================================================================
// 5. `REVOKE_SIZE` (`2048` B) boundary tests
// ============================================================================

fn build_pay_of_exact_len(rvk: u64, target_len: usize) -> Vec<u8> {
    let prefix = format!(r#"{{"alg":"ES256","rvk":{rvk},"pad":""#);
    let suffix = r#""}"#;
    let pad_len = target_len
        .checked_sub(prefix.len() + suffix.len())
        .expect("target_len too small");
    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(prefix.as_bytes());
    out.extend(core::iter::repeat_n(b'a', pad_len));
    out.extend_from_slice(suffix.as_bytes());
    assert_eq!(out.len(), target_len);
    out
}

#[test]
fn revoke_size_boundary_exact() {
    let reg = test_registry();
    assert_eq!(DEFAULT_MAX_RVK_SIZE, 2048);

    // 2048 with rvk > 0 -> accepted
    let pay_2048 = build_pay_of_exact_len(1_623_132_000, 2048);
    assert!(Pay::from_json_bytes(&pay_2048).is_ok());

    // 2049 with rvk > 0 -> REVOKE_SIZE
    let pay_2049 = build_pay_of_exact_len(1_623_132_000, 2049);
    assert_eq!(
        Pay::from_json_bytes(&pay_2049).unwrap_err().code(),
        ErrorCode::RevokeSize
    );

    // 2049 with rvk > 0 and max_rvk_size = 0 (disabled) -> accepted
    assert!(Pay::from_json_bytes_with_max_rvk(&pay_2049, 0).is_ok());

    // 2049 with rvk == 0 (not a revoke) -> accepted
    let pay_2049_zero = build_pay_of_exact_len(0, 2049);
    assert!(Pay::from_json_bytes(&pay_2049_zero).is_ok());

    // Via Coz.meta(): raw pay length (including whitespace inside pay) is enforced
    let mut padded_pay = Vec::from(br#"{"alg":"ES256","rvk":1,"x":"#.as_slice());
    let spaces = 2049 - padded_pay.len() - 2; // `1}`
    padded_pay.extend(core::iter::repeat_n(b' ', spaces));
    padded_pay.extend_from_slice(b"1}");
    assert_eq!(padded_pay.len(), 2049);

    let mut coz_bytes = Vec::from(br#"{"pay":"#.as_slice());
    coz_bytes.extend_from_slice(&padded_pay);
    coz_bytes.push(b'}');

    let wire = Coz::from_json_bytes(&coz_bytes, &reg).unwrap();
    assert_eq!(wire.meta(&reg).unwrap_err().code(), ErrorCode::RevokeSize);
}

// ============================================================================
// 6. Strict JSON: escaped duplicates, nested/array duplicates, surrogates, UTF-8, trailing
// ============================================================================

#[test]
fn strict_json_rejections_across_all_entry_points() {
    let reg = test_registry();

    let cases: &[(&str, &[u8], ErrorCode)] = &[
        (
            "duplicate",
            br#"{"alg":"ES256","alg":"ES384"}"#,
            ErrorCode::Duplicate,
        ),
        (
            "duplicate escaped",
            br#"{"alg":"ES256","\u0061lg":"ES384"}"#,
            ErrorCode::Duplicate,
        ),
        (
            "duplicate surrogate pair vs utf8",
            "{\"\\ud83d\\ude00\":1,\"😀\":2}".as_bytes(),
            ErrorCode::Duplicate,
        ),
        (
            "duplicate nested",
            br#"{"a":{"b":1,"b":2}}"#,
            ErrorCode::Duplicate,
        ),
        (
            "duplicate in array",
            br#"{"a":[1,{"b":1,"b":2}]}"#,
            ErrorCode::Duplicate,
        ),
        ("invalid utf8 value", b"{\"a\":\"\xff\"}", ErrorCode::Json),
        ("invalid utf8 key", b"{\"\xff\":1}", ErrorCode::Json),
        ("lone high surrogate", br#"{"a":"\ud800"}"#, ErrorCode::Json),
        ("lone low surrogate", br#"{"a":"\udfff"}"#, ErrorCode::Json),
        (
            "high surrogate + non-surrogate",
            br#"{"a":"\ud800\u0041"}"#,
            ErrorCode::Json,
        ),
        ("trailing data", br#"{"a":1} {"b":2}"#, ErrorCode::Json),
    ];

    for &(name, raw, want_code) in cases {
        assert_eq!(
            Pay::from_json_bytes(raw).unwrap_err().code(),
            want_code,
            "Pay::from_json_bytes({name})"
        );
        assert_eq!(
            Coz::from_json_bytes(raw, &reg).unwrap_err().code(),
            want_code,
            "Coz::from_json_bytes({name})"
        );
        assert_eq!(canon(raw).unwrap_err().code(), want_code, "canon({name})");
        assert_eq!(
            canonical(raw, None).unwrap_err().code(),
            want_code,
            "canonical(None, {name})"
        );
        assert_eq!(
            canonical(raw, Some(&["a"])).unwrap_err().code(),
            want_code,
            "canonical(Some, {name})"
        );
        assert_eq!(
            check_unique_members(raw).unwrap_err().code(),
            want_code,
            "check_unique_members({name})"
        );
        assert_eq!(
            check_json_value(raw).unwrap_err().code(),
            want_code,
            "check_json_value({name})"
        );

        // Also test via Coz with raw `pay` passed directly to `meta()`
        let wire_manual = Coz {
            pay: Some(raw.to_vec()),
            ..Coz::default()
        };
        assert_eq!(
            wire_manual.meta(&reg).unwrap_err().code(),
            want_code,
            "Coz::meta({name})"
        );

        // And wrapped as `{"pay": <raw>}` for all cases except top-level trailing data
        if name != "trailing data" {
            let mut wrapped = Vec::from(br#"{"pay":"#.as_slice());
            wrapped.extend_from_slice(raw);
            wrapped.push(b'}');
            assert_eq!(
                Coz::from_json_bytes(&wrapped, &reg).unwrap_err().code(),
                want_code,
                "Coz wrapped pay ({name})"
            );
        }
    }
}

// ============================================================================
// 7. Property-based tests (`proptest`)
// ============================================================================

fn json_key_strategy() -> impl Strategy<Value = String> {
    prop::string::string_regex("[a-z][a-z0-9_]{0,6}")
        .unwrap()
        .prop_filter("non-standard custom key", |k| {
            !matches!(
                k.as_str(),
                "alg" | "now" | "tmb" | "typ" | "rvk" | "msg" | "dig"
            )
        })
}

fn json_scalar_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        (-10_000i64..10_000i64).prop_map(|n| n.to_string()),
        Just("1.0".to_string()),
        Just("1e2".to_string()),
        Just("12345678901234567890".to_string()),
        Just("true".to_string()),
        Just("false".to_string()),
        Just("null".to_string()),
        prop::string::string_regex("[a-zA-Z0-9 <&>]{0,12}")
            .unwrap()
            .prop_map(|s| format!("\"{s}\"")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// `canonical` is strictly idempotent for both `None` and `Some(fields)`.
    #[test]
    fn canonical_is_idempotent(
        entries in prop::collection::btree_map(json_key_strategy(), json_scalar_strategy(), 0..8),
        ws in prop::sample::select(vec!["", " ", "\n\t "]),
    ) {
        let mut raw = String::from("{");
        let keys: Vec<String> = entries.keys().cloned().collect();
        for (i, (k, v)) in entries.iter().enumerate() {
            if i > 0 {
                raw.push_str(ws);
                raw.push(',');
            }
            raw.push_str(ws);
            raw.push('"');
            raw.push_str(k);
            raw.push('"');
            raw.push_str(ws);
            raw.push(':');
            raw.push_str(ws);
            raw.push_str(v);
        }
        raw.push_str(ws);
        raw.push('}');

        let once = canonical(raw.as_bytes(), None).unwrap();
        let twice = canonical(&once, None).unwrap();
        prop_assert_eq!(&once, &twice);

        let rev_refs: Vec<&str> = keys.iter().rev().map(String::as_str).collect();
        let once_sel = canonical(raw.as_bytes(), Some(&rev_refs)).unwrap();
        let twice_sel = canonical(&once_sel, Some(&rev_refs)).unwrap();
        prop_assert_eq!(&once_sel, &twice_sel);
        prop_assert_eq!(canon(&once_sel).unwrap(), rev_refs);
    }

    /// `Pay` round-trip preserves exact input field order and appends added fields cleanly.
    #[test]
    fn pay_round_trip_preserves_order_and_appends_new_fields(
        pairs in prop::collection::vec((json_key_strategy(), json_scalar_strategy()), 1..6),
        added_msg in prop::string::string_regex("[a-zA-Z0-9 <&>]{0,10}").unwrap(),
    ) {
        // Deduplicate keys while keeping arbitrary generated order.
        let mut seen = std::collections::BTreeSet::new();
        let unique: Vec<(String, String)> = pairs
            .into_iter()
            .filter(|(k, _)| seen.insert(k.clone()))
            .collect();

        let mut raw = String::from("{");
        for (i, (k, v)) in unique.iter().enumerate() {
            if i > 0 {
                raw.push(',');
            }
            raw.push('"');
            raw.push_str(k);
            raw.push_str("\":");
            raw.push_str(v);
        }
        raw.push('}');

        let mut pay = Pay::from_json_bytes(raw.as_bytes()).unwrap();
        let orig_order: Vec<String> = unique.iter().map(|(k, _)| k.clone()).collect();
        prop_assert_eq!(pay.can(), Some(orig_order.as_slice()));

        // Unmutated round-trip matches compacted input byte-for-byte.
        let round_tripped = pay.to_json_bytes().unwrap();
        prop_assert_eq!(round_tripped.as_slice(), raw.as_bytes());

        // Adding `msg` appends it after all original fields.
        pay.msg = Some(added_msg);
        let mutated = pay.to_json_bytes().unwrap();
        let mut expected_order = orig_order;
        expected_order.push(String::from("msg"));
        prop_assert_eq!(canon(&mutated).unwrap(), expected_order);

        // Re-parsing and re-serializing mutated output is stable.
        let pay2 = Pay::from_json_bytes(&mutated).unwrap();
        prop_assert_eq!(pay2.to_json_bytes().unwrap(), mutated);
    }

    /// Random bytes never panic in `Coz::from_json_bytes`, `Pay::from_json_bytes`,
    /// `canon`, or `canonical`, and any accepted wire value round-trips stably.
    #[test]
    fn random_bytes_never_panic_and_accepted_values_are_stable(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let reg = test_registry();
        if let Ok(coz) = Coz::from_json_bytes(&bytes, &reg) {
            let out1 = coz.to_json_bytes().unwrap();
            let coz2 = Coz::from_json_bytes(&out1, &reg).unwrap();
            let out2 = coz2.to_json_bytes().unwrap();
            prop_assert_eq!(out1, out2);
        }
        if let Ok(pay) = Pay::from_json_bytes(&bytes) {
            let out1 = pay.to_json_bytes().unwrap();
            let pay2 = Pay::from_json_bytes(&out1).unwrap();
            let out2 = pay2.to_json_bytes().unwrap();
            prop_assert_eq!(out1, out2);
        }
        let _ = canon(&bytes);
        let _ = canonical(&bytes, None);
    }
}
