#![no_main]

use coz_rs::{B64, Error, ErrorCode, NonEmptyB64};
use libfuzzer_sys::fuzz_target;

fn assert_valid_error_code(err: &Error) {
    let code = err.code();
    assert!(
        ErrorCode::ALL.contains(&code) && !code.as_str().is_empty(),
        "error `{err}` returned non-canonical code {code:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    // 1. JSON-level B64 (allows `""`).
    match B64::decode_json_bytes(data) {
        Ok(b64) => {
            let encoded = format!("\"{}\"", b64.encode());
            let round_trip = B64::decode_json_bytes(encoded.as_bytes())
                .expect("marshaled B64 JSON must unmarshal");
            assert_eq!(round_trip, b64, "B64 JSON round-trip mismatch");
        },
        Err(err) => {
            assert_valid_error_code(&err);
            assert!(
                matches!(
                    err.code(),
                    ErrorCode::Type | ErrorCode::Json | ErrorCode::Duplicate
                ),
                "B64 JSON error must map to Type, Json, or Duplicate: {err}"
            );
        },
    }

    // 2. JSON-level NonEmptyB64 (rejects `""` with ErrorCode::Empty).
    match NonEmptyB64::decode_json_bytes(data) {
        Ok(ne) => {
            assert!(!ne.as_bytes().is_empty());
            let encoded = format!("\"{}\"", ne.encode());
            let round_trip = NonEmptyB64::decode_json_bytes(encoded.as_bytes())
                .expect("marshaled NonEmptyB64 JSON must unmarshal");
            assert_eq!(round_trip, ne, "NonEmptyB64 JSON round-trip mismatch");
        },
        Err(err) => {
            assert_valid_error_code(&err);
            assert!(
                matches!(
                    err.code(),
                    ErrorCode::Type | ErrorCode::Empty | ErrorCode::Json | ErrorCode::Duplicate
                ),
                "NonEmptyB64 JSON error must map to Type, Empty, Json, or Duplicate: {err}"
            );
        },
    }

    // 3. Raw b64ut text decoding: accepted inputs must re-encode byte-identically.
    match B64::decode_bytes(data) {
        Ok(b64) => {
            let reencoded = b64.encode();
            assert_eq!(
                reencoded.as_bytes(),
                data,
                "canonical b64ut decode/encode bijectivity violated"
            );
        },
        Err(err) => {
            assert_valid_error_code(&err);
            assert_eq!(err.code(), ErrorCode::Type);
        },
    }

    if let Ok(s) = core::str::from_utf8(data) {
        match B64::decode(s) {
            Ok(b64) => assert_eq!(b64.encode(), s),
            Err(err) => {
                assert_valid_error_code(&err);
                assert_eq!(err.code(), ErrorCode::Type);
            },
        }
        match NonEmptyB64::decode(s) {
            Ok(ne) => assert_eq!(ne.encode(), s),
            Err(err) => {
                assert_valid_error_code(&err);
                assert!(matches!(err.code(), ErrorCode::Type | ErrorCode::Empty));
            },
        }
    }

    // 4. Raw bytes encode -> decode round-trip.
    let raw = B64::new(data.to_vec());
    let encoded = raw.encode();
    let decoded = B64::decode(&encoded).expect("B64::encode output must decode");
    assert_eq!(decoded.as_bytes(), data);

    if !data.is_empty() {
        let ne = NonEmptyB64::decode(&encoded).expect("non-empty B64::encode output must decode");
        assert_eq!(ne.as_bytes(), data);
    }
});
