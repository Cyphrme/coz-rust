#![no_main]

use coz_rs::{ErrorCode, MAX_SAFE_TIMESTAMP, Timestamp};
use libfuzzer_sys::fuzz_target;

fn trim_json_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fuzz_target!(|data: &[u8]| {
    match Timestamp::parse_json_bytes(data) {
        Ok(ts) => {
            assert!(
                ts.as_u64() <= MAX_SAFE_TIMESTAMP,
                "accepted timestamp {} exceeds MAX_SAFE_TIMESTAMP",
                ts.as_u64()
            );
            let trimmed = trim_json_ws(data);
            let serialized =
                serde_json::to_vec(&ts).expect("validated Timestamp serialization must succeed");
            assert_eq!(
                serialized.as_slice(),
                trimmed,
                "Timestamp must re-serialize byte-identically"
            );
            assert_eq!(ts.to_string().as_bytes(), trimmed);

            let reparsed = Timestamp::parse_json_bytes(&serialized)
                .expect("serialized Timestamp must re-parse");
            assert_eq!(reparsed, ts);
            let _ = ts.is_revoke();
        },
        Err(err) => {
            let code = err.code();
            assert!(
                ErrorCode::ALL.contains(&code) && !code.as_str().is_empty(),
                "error `{err}` returned non-canonical code {code:?}"
            );
            assert!(
                matches!(
                    code,
                    ErrorCode::Timestamp | ErrorCode::Json | ErrorCode::Duplicate
                ),
                "Timestamp parse error must map to Timestamp, Json, or Duplicate: {err}"
            );
        },
    }

    if let Ok(ts) = serde_json::from_slice::<Timestamp>(data) {
        assert!(ts.as_u64() <= MAX_SAFE_TIMESTAMP);
        let strict = Timestamp::parse_json_bytes(data)
            .expect("serde-accepted Timestamp input must also pass parse_json_bytes");
        assert_eq!(strict, ts);
        let serialized =
            serde_json::to_vec(&ts).expect("serde-accepted Timestamp must serialize cleanly");
        let reparsed = Timestamp::parse_json_bytes(&serialized)
            .expect("serde-accepted Timestamp must re-parse via parse_json_bytes");
        assert_eq!(reparsed, ts);
    }
});
