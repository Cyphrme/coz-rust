//! Coz 1.0 conformance harness backed by the verbatim `Cyphrme/Coz` fixtures
//! (`tests/fixtures/errors.json` and `tests/fixtures/vectors.json`), plus
//! Go `key_test.go` key lifecycle regression tests.
//!
//! - `errors_json_matches_error_code_enum` verifies all 16 canonical error
//!   codes and descriptions match `errors.json` in exact order.
//! - `timestamp_and_b64_conformance` checks strict `Timestamp`, `B64`, and
//!   `NonEmptyB64` validation rules and round-trip invariants.
//! - `vectors_json_schema_and_codes_valid` validates that `vectors.json` parses
//!   cleanly and every referenced error code exists in [`ErrorCode`].
//! - `vectors_json_conformance` executes every enabled case in `vectors.json`
//!   through [`Registry::standard()`], skipping only permanently deferred
//!   algorithms (`Ed448`, `Ed448ph`) and algorithms whose Cargo feature is
//!   disabled, and asserting exact pass counts.

use std::collections::BTreeMap;

use coz_rs::{B64, ErrorCode, MAX_SAFE_TIMESTAMP, NonEmptyB64, Timestamp, b64};
use proptest::prelude::*;
use serde::Deserialize;
use serde_json::value::RawValue;

const ERRORS_JSON: &str = include_str!("fixtures/errors.json");
const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

/// Algorithms intentionally deferred from the initial Coz 1.0 Rust scope.
#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
const DEFERRED_ALGS: &[&str] = &["Ed448", "Ed448ph"];

#[derive(Debug, Deserialize)]
struct ErrorsFixture {
    codes: Vec<ErrorEntry>,
}

#[derive(Debug, Deserialize)]
struct ErrorEntry {
    code: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct VectorsFixture {
    keys: BTreeMap<String, Box<RawValue>>,
    cases: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(all(feature = "ecdsa", feature = "ed25519")), allow(dead_code))]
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
    #[serde(default)]
    absent: Vec<String>,
}

/// Outcome produced by running one conformance vector case.
#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
#[derive(Debug, PartialEq, Eq)]
struct CaseOutcome {
    want: String,
    code: String,
    absent: Vec<String>,
}

#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
#[derive(Deserialize)]
struct KeyAlgHeader {
    #[serde(default)]
    alg: Option<String>,
}

#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
fn key_alg(case: &VectorCase, keys: &BTreeMap<String, Box<RawValue>>) -> Option<String> {
    let raw = keys.get(&case.key)?;
    serde_json::from_str::<KeyAlgHeader>(raw.get())
        .ok()
        .and_then(|h| h.alg)
}

#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
fn is_deferred_case(case: &VectorCase, keys: &BTreeMap<String, Box<RawValue>>) -> bool {
    key_alg(case, keys)
        .as_deref()
        .is_some_and(|alg| DEFERRED_ALGS.contains(&alg))
}

#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
fn is_feature_disabled_case(case: &VectorCase, keys: &BTreeMap<String, Box<RawValue>>) -> bool {
    match key_alg(case, keys).as_deref() {
        Some("ES256" | "ES384" | "ES512") => cfg!(not(feature = "ecdsa")),
        Some("ES256k") => cfg!(not(feature = "es256k")),
        Some("Ed25519" | "Ed25519ph") => cfg!(not(feature = "ed25519")),
        Some("BLS12-381") => cfg!(not(feature = "bls12-381")),
        Some("MLDSA65-Ed25519") => cfg!(not(feature = "mldsa")),
        _ => false,
    }
}

/// Execute a single conformance vector case against `coz-rs`, mirroring
/// `Cyphrme/Coz/coz_test.go:vecRun`.
#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
fn run_case(
    case: &VectorCase,
    keys: &BTreeMap<String, Box<RawValue>>,
    reg: &coz_rs::Registry,
) -> CaseOutcome {
    let raw = if !case.coz_b64ut.is_empty() {
        b64::decode(&case.coz_b64ut).expect("fixture coz_b64ut must decode")
    } else {
        case.coz.as_bytes().to_vec()
    };

    let mut cz = match coz_rs::Coz::from_json_bytes(&raw, reg) {
        Ok(c) => c,
        Err(e) => {
            return CaseOutcome {
                want: String::from("error"),
                code: String::from(e.code().as_str()),
                absent: Vec::new(),
            };
        },
    };

    if case.op == "meta" {
        if let Err(e) = cz.apply_meta(reg) {
            return CaseOutcome {
                want: String::from("error"),
                code: String::from(e.code().as_str()),
                absent: Vec::new(),
            };
        }
        let mut absent = Vec::new();
        if cz.czd.is_none() {
            absent.push(String::from("czd"));
        }
        if cz.key.is_none() {
            absent.push(String::from("key"));
        }
        if cz.sig.is_none() {
            absent.push(String::from("sig"));
        }
        return CaseOutcome {
            want: String::from("ok"),
            code: String::new(),
            absent,
        };
    }

    let raw_key = keys
        .get(&case.key)
        .expect("verify case key must exist in fixture");
    let key = match coz_rs::Key::from_json_bytes(raw_key.get().as_bytes(), reg) {
        Ok(k) => k,
        Err(e) => {
            return CaseOutcome {
                want: String::from("error"),
                code: String::from(e.code().as_str()),
                absent: Vec::new(),
            };
        },
    };

    match key.verify_coz(&cz, reg) {
        Ok(true) => CaseOutcome {
            want: String::from("valid"),
            code: String::new(),
            absent: Vec::new(),
        },
        Ok(false) => CaseOutcome {
            want: String::from("invalid"),
            code: String::new(),
            absent: Vec::new(),
        },
        Err(e) => CaseOutcome {
            want: String::from("error"),
            code: String::from(e.code().as_str()),
            absent: Vec::new(),
        },
    }
}

/// Run all non-deferred, feature-enabled cases in `tests/fixtures/vectors.json`,
/// returning `(passed, feature_skipped, deferred, failures)`.
#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
fn run_vectors() -> (usize, usize, usize, Vec<String>) {
    let reg = coz_rs::Registry::standard();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mut passed = 0usize;
    let mut feature_skipped = 0usize;
    let mut deferred = 0usize;
    let mut failures = Vec::new();

    for case in &fixture.cases {
        if is_deferred_case(case, &fixture.keys) {
            deferred += 1;
            continue;
        }
        if is_feature_disabled_case(case, &fixture.keys) {
            feature_skipped += 1;
            continue;
        }
        let got = run_case(case, &fixture.keys, &reg);
        if got.want == case.want && got.code == case.code && got.absent == case.absent {
            passed += 1;
        } else {
            failures.push(format!(
                "{} {}: got (want={}, code={}, absent={:?}), want (want={}, code={}, absent={:?})",
                case.op,
                case.name,
                got.want,
                got.code,
                got.absent,
                case.want,
                case.code,
                case.absent
            ));
        }
    }

    (passed, feature_skipped, deferred, failures)
}

#[test]
fn errors_json_matches_error_code_enum() {
    let fixture: ErrorsFixture = serde_json::from_str(ERRORS_JSON).expect("errors.json must parse");
    assert_eq!(
        fixture.codes.len(),
        ErrorCode::ALL.len(),
        "ErrorCode::ALL count must match errors.json"
    );

    for (idx, (entry, &expected)) in fixture.codes.iter().zip(ErrorCode::ALL.iter()).enumerate() {
        assert_eq!(
            entry.code,
            expected.as_str(),
            "error code mismatch at index {idx}"
        );
        assert_eq!(
            entry.message,
            expected.message(),
            "error message mismatch for {}",
            entry.code
        );
        let parsed: ErrorCode = entry
            .code
            .parse()
            .expect("errors.json code must parse as ErrorCode");
        assert_eq!(parsed, expected);
    }
}

#[test]
fn vectors_json_schema_and_codes_valid() {
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");
    assert!(!fixture.keys.is_empty());
    assert!(!fixture.cases.is_empty());

    for case in &fixture.cases {
        assert!(
            matches!(case.op.as_str(), "verify" | "meta"),
            "unexpected op {} in case {}",
            case.op,
            case.name
        );
        assert!(
            matches!(case.want.as_str(), "valid" | "invalid" | "ok" | "error"),
            "unexpected want {} in case {}",
            case.want,
            case.name
        );
        if case.want == "error" {
            let parsed: ErrorCode = case.code.parse().unwrap_or_else(|e| {
                panic!("case {} has invalid code {}: {e}", case.name, case.code)
            });
            assert_eq!(parsed.as_str(), case.code);
        }
        if !case.coz_b64ut.is_empty() {
            assert!(
                b64::decode(&case.coz_b64ut).is_ok(),
                "case {} has invalid coz_b64ut",
                case.name
            );
        }
    }
}

#[test]
fn timestamp_and_b64_conformance() {
    // Timestamp canonical bounds
    assert_eq!(Timestamp::parse_json_bytes(b"0").unwrap(), Timestamp::ZERO);
    assert_eq!(
        Timestamp::parse_json_bytes(b"9007199254740991").unwrap(),
        Timestamp::MAX
    );
    assert!(!Timestamp::ZERO.is_revoke());
    assert!(Timestamp::new(1).unwrap().is_revoke());

    for bad_ts in [
        "-0",
        "-1",
        "1.0",
        "1.5",
        "1e2",
        "01",
        "+1",
        "9007199254740992",
        "null",
        r#""1623132000""#,
        "{}",
        "[]",
    ] {
        let err = Timestamp::parse_json_bytes(bad_ts.as_bytes()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timestamp, "bad_ts={bad_ts}");
        assert!(
            serde_json::from_str::<Timestamp>(bad_ts).is_err(),
            "serde_json must reject timestamp {bad_ts}"
        );
    }

    // B64 allows empty; NonEmptyB64 rejects empty with ErrorCode::Empty.
    assert!(B64::decode("").unwrap().is_empty());
    assert_eq!(B64::decode_json_bytes(br#""""#).unwrap().len(), 0);
    assert_eq!(
        NonEmptyB64::decode("").unwrap_err().code(),
        ErrorCode::Empty
    );
    assert_eq!(
        NonEmptyB64::decode_json_bytes(br#""""#).unwrap_err().code(),
        ErrorCode::Empty
    );

    // Non-string JSON tokens fail with ErrorCode::Type for both B64 and NonEmptyB64.
    for non_str in ["null", "5", "true", "false", "{}", "[]"] {
        assert_eq!(
            B64::decode_json_bytes(non_str.as_bytes())
                .unwrap_err()
                .code(),
            ErrorCode::Type
        );
        assert_eq!(
            NonEmptyB64::decode_json_bytes(non_str.as_bytes())
                .unwrap_err()
                .code(),
            ErrorCode::Type
        );
    }

    // Non-canonical trailing bits, padding, CR/LF, and standard alphabet fail with ErrorCode::Type.
    for bad_b64 in [
        "x",
        "AP8=",
        "AA==",
        "+/+/",
        "hOl",
        "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqh",
        "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoB",
        "AA\n",
        "AA\r",
        "A\r\nA",
    ] {
        assert_eq!(
            B64::decode(bad_b64).unwrap_err().code(),
            ErrorCode::Type,
            "bad_b64={bad_b64:?}"
        );
        assert_eq!(
            NonEmptyB64::decode(bad_b64).unwrap_err().code(),
            ErrorCode::Type,
            "bad_b64={bad_b64:?}"
        );
    }
}

proptest! {
    #[test]
    fn timestamp_round_trip_property(secs in 0u64..=MAX_SAFE_TIMESTAMP) {
        let ts = Timestamp::from_u64(secs).unwrap();
        let json = serde_json::to_string(&ts).unwrap();
        prop_assert_eq!(Timestamp::parse_json_bytes(json.as_bytes()).unwrap(), ts);
        let de: Timestamp = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(de, ts);
    }

    #[test]
    fn b64_round_trip_property(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let b = B64::new(bytes.clone());
        let encoded = b.encode();
        prop_assert_eq!(encoded.len(), b64::encoded_len(bytes.len()));
        prop_assert!(!encoded.contains('='));
        prop_assert!(!encoded.contains('+'));
        prop_assert!(!encoded.contains('/'));
        prop_assert_eq!(B64::decode(&encoded).unwrap(), b);
        if bytes.is_empty() {
            prop_assert_eq!(NonEmptyB64::decode(&encoded).unwrap_err().code(), ErrorCode::Empty);
        } else {
            let ne = NonEmptyB64::decode(&encoded).unwrap();
            prop_assert_eq!(ne.as_bytes(), bytes.as_slice());
        }
    }
}

#[cfg(all(feature = "ecdsa", feature = "ed25519"))]
#[test]
fn vectors_json_conformance() {
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");
    let (passed, feature_skipped, deferred, failures) = run_vectors();
    assert!(
        failures.is_empty(),
        "Coz 1.0 conformance: {passed} passed, {feature_skipped} feature-skipped, {deferred} deferred, {} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Pin exact counts so cases can never be silently skipped.
    // Total 119 cases = 113 non-deferred (75 ES256 + 7 Ed25519 + 5 Ed25519ph +
    //                   8 MLDSA65-Ed25519 + 7 BLS12-381 + 11 Meta)
    //                 + 6 deferred (4 Ed448 + 2 Ed448ph).
    assert_eq!(fixture.cases.len(), passed + feature_skipped + deferred);
    assert_eq!(deferred, 6, "unexpected deferred vector count");

    #[cfg(all(feature = "bls12-381", feature = "mldsa"))]
    {
        assert_eq!(feature_skipped, 0, "unexpected feature-skipped count");
        assert_eq!(passed, 113, "unexpected passing vector count");
    }

    #[cfg(all(not(feature = "bls12-381"), feature = "mldsa"))]
    {
        assert_eq!(feature_skipped, 7, "unexpected feature-skipped count");
        assert_eq!(passed, 106, "unexpected passing vector count");
    }
}

// ============================================================================
// Coz 1.0 Key Lifecycle Regression Tests (mirroring `Cyphrme/Coz/key_test.go`)
// ============================================================================

#[cfg(all(feature = "std", feature = "ecdsa", feature = "ed25519"))]
mod key_lifecycle {
    use coz_rs::{
        AlgParams, Coz, ES256, ErrorCode, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm, Key,
        Pay, REVOKE_PUB_MAX, Registry, SigningAlgorithm, SigningKey, SymmetricAlgorithm,
        Thumbprint, Timestamp, b64,
    };
    use zeroize::Zeroizing;

    const GOLDEN_PUB: &str =
        "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g";
    const GOLDEN_PRV: &str = "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA";
    const GOLDEN_TMB: &str = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";

    fn golden_key(reg: &Registry) -> Key {
        let json = format!(
            r#"{{"alg":"ES256","prv":"{GOLDEN_PRV}","pub":"{GOLDEN_PUB}","tmb":"{GOLDEN_TMB}","tag":"golden"}}"#
        );
        Key::from_json_bytes(json.as_bytes(), reg).unwrap()
    }

    /// Mirrors `TestVerifyCozHandBuiltKeyTmb` across every implemented signing alg.
    #[test]
    fn verify_coz_hand_built_key_tmb() {
        let reg = Registry::standard();
        for alg in ["ES256", "ES384", "ES512", "Ed25519"] {
            let a = Key::generate(alg, &reg).unwrap();
            let v = Key::generate(alg, &reg).unwrap();

            let a_tmb = a.tmb.as_ref().unwrap().to_b64();
            let v_tmb = v.tmb.as_ref().unwrap().to_b64();

            // Key labeled with V's `tmb` signs a `pay` claiming V's `tmb`.
            let mut signer = a.clone();
            signer.tmb = v.tmb.clone();

            let cz_a = a
                .sign_pay_json(
                    format!(r#"{{"alg":"{alg}","msg":"hi","tmb":"{a_tmb}"}}"#).as_bytes(),
                    &reg,
                )
                .unwrap();
            let cz_v = signer
                .sign_pay_json(
                    format!(r#"{{"alg":"{alg}","msg":"hi","tmb":"{v_tmb}"}}"#).as_bytes(),
                    &reg,
                )
                .unwrap();
            let cz_n = a
                .sign_pay_json(format!(r#"{{"alg":"{alg}","msg":"hi"}}"#).as_bytes(), &reg)
                .unwrap();

            let short_pub =
                a.pub_key.as_ref().unwrap()[..a.pub_key.as_ref().unwrap().len() - 1].to_vec();

            let cases: &[(&str, Key, &Coz, Result<bool, ErrorCode>)] = &[
                (
                    "honest key",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        tmb: a.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_a,
                    Ok(true),
                ),
                (
                    "A pub with V tmb, pay tmb V",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        tmb: v.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_v,
                    Err(ErrorCode::TmbMismatch),
                ),
                (
                    "A pub with V tmb, pay tmb A",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        tmb: v.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_a,
                    Err(ErrorCode::TmbMismatch),
                ),
                (
                    "pub only, pay tmb A",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        ..Key::default()
                    },
                    &cz_a,
                    Ok(true),
                ),
                (
                    "pub only, pay tmb V",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        ..Key::default()
                    },
                    &cz_v,
                    Err(ErrorCode::TmbMismatch),
                ),
                (
                    "pub only, no pay tmb",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        ..Key::default()
                    },
                    &cz_n,
                    Ok(true),
                ),
                (
                    "honest key, no pay tmb",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: a.pub_key.clone(),
                        tmb: a.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_n,
                    Ok(true),
                ),
                (
                    "other key",
                    Key {
                        alg: v.alg.clone(),
                        pub_key: v.pub_key.clone(),
                        tmb: v.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_a,
                    Err(ErrorCode::TmbMismatch),
                ),
                (
                    "short pub",
                    Key {
                        alg: a.alg.clone(),
                        pub_key: Some(short_pub),
                        ..Key::default()
                    },
                    &cz_a,
                    Err(ErrorCode::Key),
                ),
                (
                    "empty pub",
                    Key {
                        alg: a.alg.clone(),
                        tmb: a.tmb.clone(),
                        ..Key::default()
                    },
                    &cz_a,
                    Err(ErrorCode::Key),
                ),
            ];

            for (name, key, cz, want) in cases {
                let got = key.verify_coz(cz, &reg).map_err(|e| e.code());
                assert_eq!(got, *want, "{alg} / {name}");
            }
        }
    }

    /// Mirrors `TestSignPayUnsetTmb` (Go PR #191): hand-built key without `tmb`
    /// derives `tmb` from `pub` when checking `pay.tmb`.
    #[test]
    fn sign_pay_unset_tmb_pr191() {
        let reg = Registry::standard();
        let gk = golden_key(&reg);
        let hand = Key {
            alg: gk.alg.clone(),
            prv: gk.prv.clone(),
            pub_key: gk.pub_key.clone(),
            ..Key::default()
        };

        let mut good_pay = Pay::new();
        good_pay.tmb = gk.tmb.clone();
        let coz = hand.sign_pay_raw(&good_pay, &reg).unwrap();
        assert!(gk.verify_coz(&coz, &reg).unwrap());

        let mut bad_pay = Pay::new();
        bad_pay.tmb = Some(Thumbprint::from_bytes(b"bad".to_vec()));
        assert_eq!(
            hand.sign_pay_raw(&bad_pay, &reg).unwrap_err().code(),
            ErrorCode::TmbMismatch
        );
    }

    /// Mirrors `TestKeyStateOnError` and `TestKeyUnmarshalTopLevelNull`:
    /// failed unmarshal, consistent, and revoke leave the receiver unchanged;
    /// re-revoking an already revoked key succeeds and updates `rvk`.
    #[test]
    fn key_state_on_error_and_re_revoke() {
        let reg = Registry::standard();
        let gk = golden_key(&reg);
        let zero_prv_b64 = b64::encode(&[0u8; 32]);

        // Top-level null returns NOT_OBJECT and leaves receiver untouched.
        for null_input in [b"null".as_slice(), b" null "] {
            let mut k = Key {
                tag: Some("keep".into()),
                ..Key::default()
            };
            let err = k.unmarshal_into(null_input, &reg).unwrap_err();
            assert_eq!(err.code(), ErrorCode::NotObject);
            assert_eq!(k.tag.as_deref(), Some("keep"));
        }

        // Unmarshal into existing key leaves it unchanged when Consistent fails.
        let mut k = gk.clone();
        let bad_json = format!(r#"{{"alg":"ES256","pub":"{GOLDEN_PUB}","prv":"{zero_prv_b64}"}}"#);
        assert_eq!(
            k.unmarshal_into(bad_json.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::KeyInconsistent
        );
        assert_eq!(k.tag.as_deref(), Some("golden"));
        assert_eq!(k.prv, gk.prv);

        // Consistent on invalid `prv` (zero scalar) keeps `pub` and blames `prv`.
        let mut k = gk.clone();
        k.prv = Some(Zeroizing::new(vec![0u8; 32]));
        let err = k.consistent(&reg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KeyInconsistent);
        assert!(err.to_string().contains("invalid prv"), "err={err}");
        assert_eq!(k.pub_key, gk.pub_key);

        // Consistent on mismatched `prv` keeps `pub` and `tmb`.
        let mut k = gk.clone();
        let mut bad_d = gk.prv.as_deref().unwrap().clone();
        bad_d[0] ^= 1;
        k.prv = Some(Zeroizing::new(bad_d));
        assert_eq!(
            k.consistent(&reg).unwrap_err().code(),
            ErrorCode::KeyInconsistent
        );
        assert_eq!(k.pub_key, gk.pub_key);
        assert_eq!(k.tmb, gk.tmb);

        // Consistent on mismatched `tmb` keeps original bad `tmb`.
        let mut k = gk.clone();
        let mut bad_tmb = gk.tmb.as_ref().unwrap().as_bytes().to_vec();
        bad_tmb[0] ^= 1;
        let expected_bad = bad_tmb.clone();
        k.tmb = Some(Thumbprint::from_bytes(bad_tmb));
        assert_eq!(
            k.consistent(&reg).unwrap_err().code(),
            ErrorCode::TmbMismatch
        );
        assert_eq!(k.tmb.as_ref().unwrap().as_bytes(), expected_bad.as_slice());

        // Revoke on public-only key (no `prv`) fails and leaves `rvk` untouched.
        let mut pub_only = Key {
            alg: gk.alg.clone(),
            pub_key: gk.pub_key.clone(),
            rvk: Some(Timestamp::new(1).unwrap()),
            ..Key::default()
        };
        assert_eq!(pub_only.revoke(&reg).unwrap_err().code(), ErrorCode::Key);
        assert_eq!(pub_only.rvk, Some(Timestamp::new(1).unwrap()));

        // Revoke works on an already revoked key and updates `rvk` to new revoke `now`.
        let mut revoked = gk.clone();
        revoked.rvk = Some(Timestamp::new(1).unwrap());
        let rvk_coz = revoked.revoke(&reg).unwrap();
        assert!(revoked.is_revoked());
        assert_ne!(revoked.rvk, Some(Timestamp::new(1).unwrap()));
        assert!(gk.verify_coz(&rvk_coz, &reg).unwrap());
    }

    /// Mirrors `TestSignUnknownAlg`.
    #[test]
    fn sign_unknown_alg() {
        let reg = Registry::standard();
        let k = Key {
            alg: Some("BOGUS".into()),
            prv: Some(Zeroizing::new(vec![0u8; 32])),
            ..Key::default()
        };
        assert_eq!(
            k.sign(b"abc", &reg).unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
    }

    /// Revoked keys refuse all signing operations with `ErrorCode::Revoked`
    /// (both wire `Key` and typed `SigningKey<A>`).
    #[test]
    fn revoked_key_refuses_signing() {
        let reg = Registry::standard();
        let mut wire = Key::generate("ES256", &reg).unwrap();
        let rvk_coz = wire.revoke(&reg).unwrap();
        assert!(wire.is_revoked());
        assert!(wire.verify_coz(&rvk_coz, &reg).unwrap());

        let mut pay = Pay::new();
        pay.msg = Some("nope".into());
        pay.now = Some(1_623_132_000);
        assert_eq!(
            wire.sign_pay(&mut pay, &reg).unwrap_err().code(),
            ErrorCode::Revoked
        );
        // `pay.now` was not mutated on error.
        assert_eq!(pay.now, Some(1_623_132_000));
        assert_eq!(
            wire.sign_pay_raw(&pay, &reg).unwrap_err().code(),
            ErrorCode::Revoked
        );
        assert_eq!(
            wire.sign_pay_json(br#"{"msg":"nope"}"#, &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Revoked
        );
        let mut coz = pay.to_coz().unwrap();
        assert_eq!(
            wire.sign_coz(&mut coz, &reg).unwrap_err().code(),
            ErrorCode::Revoked
        );

        // Typed SigningKey<ES256> also blocks signing after revocation.
        let mut sk = SigningKey::<ES256>::generate().unwrap();
        let typed_rvk = sk.revoke().unwrap();
        assert!(sk.is_revoked());
        assert!(sk.verifying_key().verify_coz(&typed_rvk).unwrap());
        assert_eq!(sk.sign(b"cad").unwrap_err().code(), ErrorCode::Revoked);
        assert_eq!(
            sk.sign_pay_raw(&pay).unwrap_err().code(),
            ErrorCode::Revoked
        );
        assert_eq!(
            sk.sign_pay(&mut pay).unwrap_err().code(),
            ErrorCode::Revoked
        );
    }

    /// `sign_pay`, `sign_pay_json`, and `sign_coz` update non-zero `now`,
    /// leave `now == None` / `Some(0)` untouched, and `sign_pay_raw` never
    /// modifies `now`.
    #[test]
    fn sign_pay_now_update_semantics() {
        let reg = Registry::standard();
        let key = Key::generate("ES256", &reg).unwrap();

        // sign_pay_raw keeps fixed non-zero `now`.
        let mut raw_pay = Pay::new();
        raw_pay.now = Some(1_623_132_000);
        let cz_raw = key.sign_pay_raw(&raw_pay, &reg).unwrap();
        let parsed_raw = Pay::from_json_bytes(cz_raw.pay.as_deref().unwrap()).unwrap();
        assert_eq!(parsed_raw.now, Some(1_623_132_000));
        assert!(key.verify_coz(&cz_raw, &reg).unwrap());

        // sign_pay updates non-zero `now` to current time.
        let mut mut_pay = Pay::new();
        mut_pay.now = Some(1);
        let cz_mut = key.sign_pay(&mut mut_pay, &reg).unwrap();
        assert!(mut_pay.now.unwrap() > 1_623_132_000);
        let parsed_mut = Pay::from_json_bytes(cz_mut.pay.as_deref().unwrap()).unwrap();
        assert_eq!(parsed_mut.now, mut_pay.now);
        assert!(key.verify_coz(&cz_mut, &reg).unwrap());

        // sign_pay leaves `now == 0` untouched.
        let mut zero_pay = Pay::new();
        zero_pay.now = Some(0);
        let cz_zero = key.sign_pay(&mut zero_pay, &reg).unwrap();
        assert_eq!(zero_pay.now, Some(0));
        assert_eq!(
            Pay::from_json_bytes(cz_zero.pay.as_deref().unwrap())
                .unwrap()
                .now,
            Some(0)
        );

        // sign_pay_json updates non-zero `now` while preserving raw custom value spellings.
        let cz_json = key
            .sign_pay_json(br#"{"now":1,"f":1.0,"e":1e2,"s":"<&>"}"#, &reg)
            .unwrap();
        let pay_str = std::str::from_utf8(cz_json.pay.as_deref().unwrap()).unwrap();
        assert!(pay_str.contains(r#""f":1.0"#));
        assert!(pay_str.contains(r#""e":1e2"#));
        assert!(pay_str.contains(r#""s":"<&>""#));
        assert!(
            Pay::from_json_bytes(pay_str.as_bytes())
                .unwrap()
                .now
                .unwrap()
                > 1_623_132_000
        );
        assert!(key.verify_coz(&cz_json, &reg).unwrap());

        // sign_coz updates `coz.pay` when `now` is non-zero and populates `coz.sig`.
        let mut cz = Coz {
            pay: Some(br#"{"now":1,"msg":"hi"}"#.to_vec()),
            ..Coz::default()
        };
        key.sign_coz(&mut cz, &reg).unwrap();
        assert!(cz.sig.is_some());
        assert!(
            Pay::from_json_bytes(cz.pay.as_deref().unwrap())
                .unwrap()
                .now
                .unwrap()
                > 1_623_132_000
        );
        assert!(key.verify_coz(&cz, &reg).unwrap());

        // Missing pay in sign_coz / verify_coz -> MISSING_PAY; null pay -> NOT_OBJECT.
        let mut empty_coz = Coz::default();
        assert_eq!(
            key.sign_coz(&mut empty_coz, &reg).unwrap_err().code(),
            ErrorCode::MissingPay
        );
        assert_eq!(
            key.verify_coz(&empty_coz, &reg).unwrap_err().code(),
            ErrorCode::MissingPay
        );
        let null_pay_coz = Coz {
            pay: Some(b"null".to_vec()),
            sig: cz.sig.clone(),
            ..Coz::default()
        };
        assert_eq!(
            key.verify_coz(&null_pay_coz, &reg).unwrap_err().code(),
            ErrorCode::NotObject
        );
    }

    /// Custom large-pub asymmetric algorithm (> 132 B `REVOKE_PUB_MAX`) and
    /// custom symmetric algorithm to test every branch of `revoke()` /
    /// `revoke_with_key()` and symmetric key lifecycle.
    struct TestHash;
    impl HashAlgorithm for TestHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "TEST-LIFE-HSH",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            32,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            coz_rs::Sha256::hash(data)
        }
    }
    impl HmacHashAlgorithm for TestHash {
        fn hmac(key: &[u8], data: &[u8]) -> coz_rs::Result<Vec<u8>> {
            let mut k = [0u8; 64];
            if key.len() > 64 {
                let h = coz_rs::Sha256::hash(key);
                k[..h.len()].copy_from_slice(&h);
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut inner = Vec::with_capacity(64 + data.len());
            for b in k {
                inner.push(b ^ 0x36);
            }
            inner.extend_from_slice(data);
            let inner_hash = coz_rs::Sha256::hash(&inner);
            let mut outer = Vec::with_capacity(64 + inner_hash.len());
            for b in k {
                outer.push(b ^ 0x5c);
            }
            outer.extend_from_slice(&inner_hash);
            Ok(coz_rs::Sha256::hash(&outer))
        }
    }

    struct LargePubAlg;
    impl SigningAlgorithm for LargePubAlg {
        const PARAMS: AlgParams = AlgParams::signing(
            "TEST-LARGE-PUB",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            None,
            "TEST-LIFE-HSH",
            32,
            200, // > REVOKE_PUB_MAX (132)
            32,
            32,
        );

        type Hash = TestHash;

        fn generate<R: rand_core::Rng + rand_core::CryptoRng>(
            rng: &mut R,
        ) -> coz_rs::Result<(Vec<u8>, Vec<u8>)> {
            let mut prv = vec![0u8; 32];
            rng.fill_bytes(&mut prv);
            let pub_k = Self::derive_public(&prv)?;
            Ok((prv, pub_k))
        }

        fn derive_public(prv: &[u8]) -> coz_rs::Result<Vec<u8>> {
            let mut pub_k = Vec::with_capacity(200);
            for i in 0..200usize {
                pub_k.push(prv[i % prv.len()] ^ (i as u8));
            }
            Ok(pub_k)
        }

        fn sign_with_rng<R: rand_core::Rng + rand_core::CryptoRng>(
            prv: &[u8],
            cad: &[u8],
            _rng: &mut R,
        ) -> coz_rs::Result<Vec<u8>> {
            TestHash::hmac(prv, cad)
        }

        fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            if pub_key.len() != 200 {
                return false;
            }
            let prv: Vec<u8> = pub_key[..32]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ (i as u8))
                .collect();
            TestHash::hmac(&prv, cad).map(|s| s == sig).unwrap_or(false)
        }
    }

    struct TestSymAlg;
    impl SymmetricAlgorithm for TestSymAlg {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-HMAC-256",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "TEST-LIFE-HSH",
            32,
            32,
            32,
        );

        type Hash = TestHash;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            TestHash::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            TestHash::hmac(prv, cad).map(|s| s == sig).unwrap_or(false)
        }
    }

    #[test]
    fn revoke_pub_in_pay_threshold_and_revoke_with_key_and_symmetric() {
        let mut reg = Registry::standard();
        reg.register_hmac_hash::<TestHash>().unwrap();
        reg.register_sig::<LargePubAlg>().unwrap();
        reg.register_sym::<TestSymAlg>().unwrap();

        // 1. Classical ES512 (pub == 132 == REVOKE_PUB_MAX) embeds `pub` in `pay`.
        assert_eq!(REVOKE_PUB_MAX, 132);
        let mut es512 = Key::generate("ES512", &reg).unwrap();
        assert_eq!(es512.pub_key.as_ref().unwrap().len(), REVOKE_PUB_MAX);
        let es512_rvk = es512.revoke_with_key(&reg).unwrap();
        let es512_pay = Pay::from_json_bytes(es512_rvk.pay.as_deref().unwrap()).unwrap();
        assert!(es512_pay.has_custom("pub"), "ES512 (132B) must embed pub");
        let embedded = es512_rvk.key.as_ref().unwrap();
        assert_eq!(embedded.alg.as_deref(), Some("ES512"));
        assert_eq!(embedded.pub_key, es512.pub_key);
        assert_eq!(embedded.tmb, es512.tmb);
        assert!(embedded.prv.is_none());
        assert!(embedded.rvk.is_none());
        assert!(embedded.verify_coz(&es512_rvk, &reg).unwrap());

        // 2. Large-pub key (200B > 132B) omits `pub` from `pay`, attaches public-only `coz.key`.
        let mut large = Key::generate("TEST-LARGE-PUB", &reg).unwrap();
        let large_rvk = large.revoke_with_key(&reg).unwrap();
        let large_pay = Pay::from_json_bytes(large_rvk.pay.as_deref().unwrap()).unwrap();
        assert!(
            !large_pay.has_custom("pub"),
            "large pub (>132B) must omit pub from pay"
        );
        let large_embedded = large_rvk.key.as_ref().unwrap();
        assert_eq!(large_embedded.pub_key, large.pub_key);
        assert!(large_embedded.prv.is_none());
        assert!(large_embedded.rvk.is_none());
        assert!(large_embedded.verify_coz(&large_rvk, &reg).unwrap());

        // 3. Symmetric key lifecycle: HMAC thumbprint, pub forbidden, revoke omits `pub` & `prv`.
        let mut sym = Key::generate("TEST-HMAC-256", &reg).unwrap();
        assert!(sym.pub_key.is_none());
        assert_eq!(sym.tmb.as_ref().unwrap().as_bytes().len(), 32);

        // Symmetric key with `pub` set fails Consistent with KEY.
        let mut bad_sym = sym.clone();
        bad_sym.pub_key = Some(vec![1u8; 32]);
        assert_eq!(bad_sym.consistent(&reg).unwrap_err().code(), ErrorCode::Key);

        let sym_coz = sym
            .sign_pay_json(br#"{"alg":"TEST-HMAC-256","msg":"sym"}"#, &reg)
            .unwrap();
        assert!(sym.verify_coz(&sym_coz, &reg).unwrap());

        let sym_rvk = sym.revoke_with_key(&reg).unwrap();
        let sym_pay = Pay::from_json_bytes(sym_rvk.pay.as_deref().unwrap()).unwrap();
        assert!(!sym_pay.has_custom("pub"));
        let sym_embedded = sym_rvk.key.as_ref().unwrap();
        assert_eq!(sym_embedded.alg.as_deref(), Some("TEST-HMAC-256"));
        assert!(sym_embedded.pub_key.is_none());
        assert!(sym_embedded.prv.is_none());
        assert!(sym_embedded.rvk.is_none());
        assert_eq!(sym_embedded.tmb, sym.tmb);
        assert!(sym.verify_coz(&sym_rvk, &reg).unwrap());
    }
}
