//! Coz 1.0 conformance harness backed by the verbatim `Cyphrme/Coz` fixtures
//! (`tests/fixtures/errors.json` and `tests/fixtures/vectors.json`).
//!
//! - `errors_json_matches_error_code_enum` verifies all 16 canonical error
//!   codes and descriptions match `errors.json` in exact order.
//! - `timestamp_and_b64_conformance` checks strict `Timestamp`, `B64`, and
//!   `NonEmptyB64` validation rules and round-trip invariants.
//! - `vectors_json_schema_and_codes_valid` validates that `vectors.json` parses
//!   cleanly and every referenced error code exists in [`ErrorCode`].
//! - `vectors_json_conformance` executes all non-deferred `vectors.json` cases;
//!   it is marked `#[ignore]` as the red conformance baseline until the Coz 1.0
//!   wire parser and algorithm families land.

use std::collections::BTreeMap;

use coz_rs::{B64, ErrorCode, MAX_SAFE_TIMESTAMP, NonEmptyB64, Timestamp, b64};
use proptest::prelude::*;
use serde::Deserialize;
use serde_json::Value;

const ERRORS_JSON: &str = include_str!("fixtures/errors.json");
const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

/// Algorithms intentionally deferred from the initial Coz 1.0 Rust scope.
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
    keys: BTreeMap<String, Value>,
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
    #[serde(default)]
    absent: Vec<String>,
}

/// Outcome produced by running one conformance vector case.
#[derive(Debug, PartialEq, Eq)]
struct CaseOutcome {
    want: String,
    code: String,
    absent: Vec<String>,
}

fn is_deferred_case(case: &VectorCase, keys: &BTreeMap<String, Value>) -> bool {
    if let Some(key_val) = keys.get(&case.key) {
        if let Some(alg) = key_val.get("alg").and_then(Value::as_str) {
            if DEFERRED_ALGS.contains(&alg) {
                return true;
            }
        }
    }
    false
}

/// Execute a single conformance vector case against `coz-rs`.
///
/// Wired to Coz 1.0 `Coz::from_json` / `Coz::meta` / `Key::verify_coz` in
/// later milestones; currently returns an explicit unimplemented outcome so
/// `vectors_json_conformance` demonstrates the red baseline.
fn run_case(case: &VectorCase, _keys: &BTreeMap<String, Value>) -> CaseOutcome {
    let _raw = if !case.coz_b64ut.is_empty() {
        b64::decode(&case.coz_b64ut).expect("fixture coz_b64ut must decode")
    } else {
        case.coz.as_bytes().to_vec()
    };

    CaseOutcome {
        want: String::from("unimplemented"),
        code: String::new(),
        absent: Vec::new(),
    }
}

/// Run all non-deferred cases in `tests/fixtures/vectors.json`, returning
/// `(passed, skipped, failures)`.
fn run_vectors() -> (usize, usize, Vec<String>) {
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mut passed = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();

    for case in &fixture.cases {
        if is_deferred_case(case, &fixture.keys) {
            skipped += 1;
            continue;
        }
        let got = run_case(case, &fixture.keys);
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

    (passed, skipped, failures)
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

#[test]
#[ignore = "red baseline: enabled in N1c/N2f"]
fn vectors_json_conformance() {
    let (passed, skipped, failures) = run_vectors();
    assert!(
        failures.is_empty(),
        "Coz 1.0 conformance: {passed} passed, {skipped} deferred/skipped, {} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
