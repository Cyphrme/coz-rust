//! Property-based invariant test suite mirroring all 5 Go Coz fuzzers
//! (`FuzzB64`, `FuzzTimestamp`, `FuzzUnmarshal`, `FuzzVerify`, `FuzzSignVerify`)
//! plus `ExternalDigest` and `Meta` invariants across all enabled algorithms.
//!
//! Compiles and passes cleanly under `--no-default-features`, default features,
//! and `--all-features`.

use coz_rs::canon::canon;
use coz_rs::{
    B64, Coz, Error, ErrorCode, ExternalDigest, Key, MAX_SAFE_TIMESTAMP, NonEmptyB64, Pay,
    Registry, Timestamp, b64, parse_digest,
};
use proptest::prelude::*;
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

fn assert_canonical_code(err: &Error) {
    assert!(
        ErrorCode::ALL.contains(&err.code()),
        "error `{err}` has non-canonical code {:?}",
        err.code()
    );
}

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

#[derive(Deserialize)]
struct VectorFixture {
    keys: std::collections::BTreeMap<String, serde_json::Value>,
    cases: Vec<VectorCase>,
}

#[derive(Deserialize)]
struct VectorCase {
    #[serde(default)]
    key: String,
    #[serde(default)]
    coz: String,
    #[serde(default)]
    coz_b64ut: String,
}

struct VectorSeeds {
    singles: Vec<Vec<u8>>,
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
}

fn load_vector_seeds() -> VectorSeeds {
    let fixture: VectorFixture =
        serde_json::from_str(VECTORS_JSON).expect("fixtures/vectors.json must parse");
    let mut singles: Vec<Vec<u8>> = fixture
        .keys
        .values()
        .map(|v| serde_json::to_vec(v).expect("serialize fixture key"))
        .collect();
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for case in &fixture.cases {
        let coz_bytes = if !case.coz_b64ut.is_empty() {
            b64::decode(&case.coz_b64ut).expect("decode fixture coz_b64ut")
        } else {
            case.coz.as_bytes().to_vec()
        };
        singles.push(coz_bytes.clone());
        let key_bytes = fixture
            .keys
            .get(&case.key)
            .map(|v| serde_json::to_vec(v).expect("serialize fixture key"))
            .unwrap_or_else(|| b"{}".to_vec());
        pairs.push((key_bytes, coz_bytes));
    }

    VectorSeeds { singles, pairs }
}

// ============================================================================
// Deterministic test CSPRNG & test-only HS256 / HS512 symmetric algorithms
// ============================================================================

#[cfg(any(
    feature = "ecdsa",
    feature = "es256k",
    feature = "ed25519",
    feature = "ed448",
    feature = "bls12-381",
    feature = "mldsa",
    all(feature = "symmetric", feature = "sha2")
))]
mod crypto_support {
    use coz_rs::Registry;
    use rand_core::{TryCryptoRng, TryRng};

    pub struct DeterministicTestRng(u64);

    impl DeterministicTestRng {
        pub const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_word(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    impl TryRng for DeterministicTestRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.next_word() as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.next_word())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let word = self.next_word().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for DeterministicTestRng {}

    #[cfg(all(feature = "symmetric", feature = "sha2"))]
    pub mod sym {
        use coz_rs::alg::{AlgParams, FamAlg, GenAlg, HmacHashAlgorithm, SymmetricAlgorithm};
        use coz_rs::{Sha256, Sha512};

        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            diff == 0
        }

        pub struct Hs256;

        impl SymmetricAlgorithm for Hs256 {
            const PARAMS: AlgParams = AlgParams::symmetric(
                "HS256",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-256",
                32,
                32,
                32,
            );
            type Hash = Sha256;

            fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
                <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
            }

            fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
                Self::sign(prv, cad).is_ok_and(|expected| ct_eq(&expected, sig))
            }
        }

        pub struct Hs512;

        impl SymmetricAlgorithm for Hs512 {
            const PARAMS: AlgParams = AlgParams::symmetric(
                "HS512",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-512",
                64,
                64,
                64,
            );
            type Hash = Sha512;

            fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
                <Sha512 as HmacHashAlgorithm>::hmac(prv, cad)
            }

            fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
                Self::sign(prv, cad).is_ok_and(|expected| ct_eq(&expected, sig))
            }
        }
    }

    pub fn test_registry() -> Registry {
        #[allow(unused_mut)]
        let mut reg = Registry::standard();
        #[cfg(all(feature = "symmetric", feature = "sha2"))]
        {
            reg.register_sym::<sym::Hs256>().expect("register HS256");
            reg.register_sym::<sym::Hs512>().expect("register HS512");
        }
        reg
    }
}

fn shared_registry() -> Registry {
    #[cfg(any(
        feature = "ecdsa",
        feature = "es256k",
        feature = "ed25519",
        feature = "ed448",
        feature = "bls12-381",
        feature = "mldsa",
        all(feature = "symmetric", feature = "sha2")
    ))]
    {
        crypto_support::test_registry()
    }
    #[cfg(not(any(
        feature = "ecdsa",
        feature = "es256k",
        feature = "ed25519",
        feature = "ed448",
        feature = "bls12-381",
        feature = "mldsa",
        all(feature = "symmetric", feature = "sha2")
    )))]
    {
        Registry::standard()
    }
}

// ============================================================================
// 1. B64 & NonEmptyB64 properties (mirrors Go `FuzzB64`)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn b64_encode_decode_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let encoded = b64::encode(&bytes);
        prop_assert_eq!(encoded.len(), b64::encoded_len(bytes.len()));
        prop_assert!(!encoded.contains('='));
        prop_assert!(!encoded.contains('+'));
        prop_assert!(!encoded.contains('/'));

        let decoded = b64::decode(&encoded).expect("canonical b64ut must decode");
        prop_assert_eq!(&decoded, &bytes);

        let wrapped = B64::decode(&encoded).expect("B64::decode");
        prop_assert_eq!(wrapped.as_bytes(), bytes.as_slice());
        prop_assert_eq!(wrapped.encode(), encoded.as_str());

        let json = format!("\"{encoded}\"");
        let from_json = B64::decode_json_bytes(json.as_bytes()).expect("B64::decode_json_bytes");
        prop_assert_eq!(from_json.as_bytes(), bytes.as_slice());

        if bytes.is_empty() {
            prop_assert_eq!(
                NonEmptyB64::decode(&encoded).unwrap_err().code(),
                ErrorCode::Empty
            );
            prop_assert_eq!(
                NonEmptyB64::decode_json_bytes(json.as_bytes()).unwrap_err().code(),
                ErrorCode::Empty
            );
        } else {
            let ne = NonEmptyB64::decode(&encoded).expect("NonEmptyB64::decode");
            prop_assert_eq!(ne.as_bytes(), bytes.as_slice());
            prop_assert_eq!(ne.encode(), encoded);
            let ne_json = NonEmptyB64::decode_json_bytes(json.as_bytes())
                .expect("NonEmptyB64::decode_json_bytes");
            prop_assert_eq!(ne_json.as_bytes(), bytes.as_slice());
        }
    }

    #[test]
    fn b64_arbitrary_bytes_bijective_and_no_panic(raw in prop::collection::vec(any::<u8>(), 0..128)) {
        // Raw b64ut text decoding: accepted input MUST re-encode byte-identically.
        match B64::decode_bytes(&raw) {
            Ok(decoded) => {
                let reencoded = decoded.encode();
                prop_assert_eq!(reencoded.as_bytes(), raw.as_slice());
            }
            Err(err) => {
                prop_assert_eq!(err.code(), ErrorCode::Type);
            }
        }

        // JSON token decoding: accepted input MUST re-marshal to JSON that decodes identically.
        match B64::decode_json_bytes(&raw) {
            Ok(decoded) => {
                let json = serde_json::to_vec(&decoded).expect("B64 serde serialize");
                let reparsed = B64::decode_json_bytes(&json).expect("re-parse serialized B64");
                prop_assert_eq!(reparsed, decoded);
            }
            Err(err) => {
                prop_assert!(
                    matches!(err.code(), ErrorCode::Type | ErrorCode::Json | ErrorCode::Duplicate),
                    "unexpected B64 JSON error code: {:?}",
                    err.code()
                );
            }
        }

        // NonEmptyB64 raw & JSON decoding: never panics; only Type or Empty on error.
        match NonEmptyB64::decode_bytes(&raw) {
            Ok(ne) => {
                prop_assert!(!ne.is_empty());
                let reencoded = ne.encode();
                prop_assert_eq!(reencoded.as_bytes(), raw.as_slice());
            }
            Err(err) => {
                prop_assert!(
                    matches!(err.code(), ErrorCode::Type | ErrorCode::Empty),
                    "unexpected NonEmptyB64 error code: {:?}",
                    err.code()
                );
            }
        }
        match NonEmptyB64::decode_json_bytes(&raw) {
            Ok(ne) => {
                prop_assert!(!ne.is_empty());
                let json = format!("\"{}\"", ne.encode());
                let reparsed = NonEmptyB64::decode_json_bytes(json.as_bytes()).expect("reparse");
                prop_assert_eq!(reparsed, ne);
            }
            Err(err) => {
                prop_assert!(
                    matches!(
                        err.code(),
                        ErrorCode::Type | ErrorCode::Empty | ErrorCode::Json | ErrorCode::Duplicate
                    ),
                    "unexpected NonEmptyB64 JSON error code: {:?}",
                    err.code()
                );
            }
        }
    }

    #[test]
    fn b64_rejects_non_canonical_trailing_bits_and_padding(
        bytes in prop::collection::vec(any::<u8>(), 1..128),
        bad_suffix in prop::sample::select(vec!["=", "==", "\n", "\r", " ", "+", "/", "!"]),
    ) {
        let canonical = b64::encode(&bytes);

        // Padding, whitespace, CR/LF, and non-URL alphabet characters must be rejected with TYPE.
        let suffixed = format!("{canonical}{bad_suffix}");
        prop_assert_eq!(b64::decode(&suffixed).unwrap_err().code(), ErrorCode::Type);

        // When byte length is not a multiple of 3, flip an unused trailing bit in the last char.
        let rem = bytes.len() % 3;
        if rem != 0 {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut mutated = canonical.into_bytes();
            let last = *mutated.last().expect("non-empty");
            let idx = ALPHABET.iter().position(|&c| c == last).expect("valid b64ut char");
            // rem == 1 => 4 unused low bits (mask 0x0f); rem == 2 => 2 unused low bits (mask 0x03).
            let unused_bit = 1usize; // lowest bit is always unused for rem 1 or 2.
            let non_canonical_idx = idx ^ unused_bit;
            *mutated.last_mut().expect("non-empty") = ALPHABET[non_canonical_idx];
            prop_assert_eq!(
                b64::decode_bytes(&mutated).unwrap_err().code(),
                ErrorCode::Type
            );
            prop_assert_eq!(
                NonEmptyB64::decode_bytes(&mutated).unwrap_err().code(),
                ErrorCode::Type
            );
        }
    }
}

#[test]
fn b64_rejects_non_string_json_and_empty_non_empty_b64() {
    for bad in [
        b"null".as_slice(),
        b"true",
        b"false",
        b"123",
        b"[]",
        b"{}",
        b"\"hOl\"",
        b"\"AA==\"",
        b"\"A\"",
        b"\"+/\"",
        br#""AA\n""#,
        br#""AA\r""#,
        br#""\u0041A""#,
    ] {
        assert_eq!(
            B64::decode_json_bytes(bad).unwrap_err().code(),
            ErrorCode::Type,
            "B64 should reject {:?} with TYPE",
            String::from_utf8_lossy(bad)
        );
        assert_eq!(
            NonEmptyB64::decode_json_bytes(bad).unwrap_err().code(),
            ErrorCode::Type,
            "NonEmptyB64 should reject {:?} with TYPE",
            String::from_utf8_lossy(bad)
        );
    }
    for bad_json in [b"\"AA\n\"".as_slice(), b"\"AA\r\"", b"\"", b"nope", b""] {
        assert_eq!(
            B64::decode_json_bytes(bad_json).unwrap_err().code(),
            ErrorCode::Json,
            "B64 should reject invalid JSON {:?} with JSON",
            String::from_utf8_lossy(bad_json)
        );
        assert_eq!(
            NonEmptyB64::decode_json_bytes(bad_json).unwrap_err().code(),
            ErrorCode::Json,
            "NonEmptyB64 should reject invalid JSON {:?} with JSON",
            String::from_utf8_lossy(bad_json)
        );
    }

    assert_eq!(
        NonEmptyB64::decode("").unwrap_err().code(),
        ErrorCode::Empty
    );
    assert_eq!(
        NonEmptyB64::decode_json_bytes(b"\"\"").unwrap_err().code(),
        ErrorCode::Empty
    );
}

// ============================================================================
// 2. Timestamp properties (mirrors Go `FuzzTimestamp`)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn timestamp_valid_range_round_trips(secs in 0u64..=MAX_SAFE_TIMESTAMP) {
        let ts = Timestamp::from_u64(secs).expect("valid timestamp");
        prop_assert_eq!(ts.as_u64(), secs);
        prop_assert_eq!(ts.as_i64(), secs as i64);
        prop_assert_eq!(ts.is_revoke(), secs > 0);

        let text = ts.to_string();
        let parsed = Timestamp::parse_json_bytes(text.as_bytes()).expect("parse canonical");
        prop_assert_eq!(parsed, ts);
        prop_assert_eq!(parsed.to_string(), text.as_str());

        let json = serde_json::to_vec(&ts).expect("serde serialize");
        prop_assert_eq!(json.as_slice(), text.as_bytes());
        let serde_parsed: Timestamp = serde_json::from_slice(&json).expect("serde deserialize");
        prop_assert_eq!(serde_parsed, ts);
    }

    #[test]
    fn timestamp_arbitrary_bytes_no_panic_and_canonical(
        raw in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..64),
            prop::string::string_regex(r"[ \t\r\n]{0,2}[+-]?[0-9]{0,20}(\.[0-9]{0,4})?([eE][+-]?[0-9]{0,4})?[ \t\r\n]{0,2}")
                .expect("regex")
                .prop_map(String::into_bytes),
        ]
    ) {
        match Timestamp::parse_json_bytes(&raw) {
            Ok(ts) => {
                prop_assert!(ts.as_u64() <= MAX_SAFE_TIMESTAMP);
                let out = ts.to_string();
                prop_assert_eq!(out.as_bytes(), trim_json_ws(&raw));
            }
            Err(err) => {
                prop_assert!(
                    matches!(
                        err.code(),
                        ErrorCode::Timestamp | ErrorCode::Json | ErrorCode::Duplicate
                    ),
                    "unexpected Timestamp JSON error code: {:?}",
                    err.code()
                );
            }
        }
        if let Ok(ts) = serde_json::from_slice::<Timestamp>(&raw) {
            let strict = Timestamp::parse_json_bytes(&raw)
                .expect("serde-accepted Timestamp must also pass parse_json_bytes");
            prop_assert_eq!(strict, ts);
        }
    }

    #[test]
    fn timestamp_rejects_out_of_range_and_non_canonical(
        over in (MAX_SAFE_TIMESTAMP + 1)..=u64::MAX,
        neg in i64::MIN..0i64,
        base in 1u64..=1_000_000u64,
    ) {
        prop_assert_eq!(
            Timestamp::from_u64(over).unwrap_err().code(),
            ErrorCode::Timestamp
        );
        prop_assert_eq!(
            Timestamp::parse_json_bytes(over.to_string().as_bytes()).unwrap_err().code(),
            ErrorCode::Timestamp
        );
        prop_assert_eq!(
            Timestamp::new(neg).unwrap_err().code(),
            ErrorCode::Timestamp
        );
        prop_assert_eq!(
            Timestamp::parse_json_bytes(neg.to_string().as_bytes()).unwrap_err().code(),
            ErrorCode::Timestamp
        );

        for malformed in [
            format!("{base}.0"),
            format!("{base}.5"),
            format!("{base}e2"),
            format!("{base}E0"),
            format!("\"{base}\""),
        ] {
            prop_assert_eq!(
                Timestamp::parse_json_bytes(malformed.as_bytes()).unwrap_err().code(),
                ErrorCode::Timestamp,
                "malformed timestamp `{}` must fail with TIMESTAMP",
                malformed
            );
        }
        for invalid_json in [format!("0{base}"), format!("+{base}")] {
            prop_assert_eq!(
                Timestamp::parse_json_bytes(invalid_json.as_bytes()).unwrap_err().code(),
                ErrorCode::Json,
                "invalid JSON timestamp `{}` must fail with JSON",
                invalid_json
            );
        }
    }
}

#[test]
fn timestamp_rejects_known_edge_cases() {
    for bad in [
        b"-0".as_slice(),
        b"0.0",
        b"1.0",
        b"1e0",
        b"1e2",
        b"9007199254740992",
        b"-1",
        b"null",
        b"true",
        b"false",
        b"\"0\"",
        b"\"\"",
        b"[]",
        b"{}",
    ] {
        assert_eq!(
            Timestamp::parse_json_bytes(bad).unwrap_err().code(),
            ErrorCode::Timestamp,
            "Timestamp should reject {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    for bad_json in [b"00".as_slice(), b"01", b"+0", b"+1", b""] {
        assert_eq!(
            Timestamp::parse_json_bytes(bad_json).unwrap_err().code(),
            ErrorCode::Json,
            "Timestamp should reject invalid JSON {:?}",
            String::from_utf8_lossy(bad_json)
        );
    }
}

// ============================================================================
// 3. Unmarshal properties (mirrors Go `FuzzUnmarshal`: Key, Pay, Coz)
// ============================================================================

fn mutated_seed_strategy(seeds: Vec<Vec<u8>>) -> BoxedStrategy<Vec<u8>> {
    let seed_len = seeds.len().max(1);
    prop_oneof![
        2 => prop::collection::vec(any::<u8>(), 0..256),
        3 => (0usize..seed_len, 0usize..512, any::<u8>(), 0u8..4).prop_map(
            move |(idx, pos, val, mode)| {
                let mut buf = seeds[idx % seed_len].clone();
                if buf.is_empty() {
                    return vec![val];
                }
                let at = pos % buf.len();
                match mode {
                    0 => {} // Exact valid/invalid seed
                    1 => buf[at] ^= val | 1,
                    2 => buf.truncate(at),
                    _ => buf.insert(at, val),
                }
                buf
            }
        ),
    ]
    .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn unmarshal_coz_pay_key_no_panic_and_marshal_stable(
        input in {
            let mut seeds = load_vector_seeds().singles;
            for extra in [
                b"".as_slice(),
                b"null",
                b"[]",
                b"{}",
                br#"{"pay":null}"#,
                br#"{"pay":{},"can":[null]}"#,
                br#"{"pay":{},"key":{"tag":5}}"#,
                br#"{"msg":"hi","now":1623132000,"extra":{"a":1.0,"b":1e2}}"#,
                br#"{"tag":"hello <&>","typ":""}"#,
            ] {
                seeds.push(extra.to_vec());
            }
            mutated_seed_strategy(seeds)
        }
    ) {
        let reg = shared_registry();

        // Coz: marshal -> unmarshal -> marshal stability
        match Coz::from_json_bytes(&input, &reg) {
            Ok(coz) => {
                let out = coz.to_json_bytes().expect("marshal unmarshaled Coz");
                let coz2 = Coz::from_json_bytes(&out, &reg).expect("re-unmarshal Coz");
                let again = coz2.to_json_bytes().expect("re-marshal Coz");
                prop_assert_eq!(out, again);
            }
            Err(err) => assert_canonical_code(&err),
        }

        // Pay: marshal -> unmarshal -> marshal stability
        match Pay::from_json_bytes(&input) {
            Ok(pay) => {
                let out = pay.to_json_bytes().expect("marshal unmarshaled Pay");
                let pay2 = Pay::from_json_bytes(&out).expect("re-unmarshal Pay");
                let again = pay2.to_json_bytes().expect("re-marshal Pay");
                prop_assert_eq!(out, again);
            }
            Err(err) => assert_canonical_code(&err),
        }

        // Key: marshal -> unmarshal -> marshal stability + valid/consistent/refresh_thumbprint
        match Key::from_json_bytes(&input, &reg) {
            Ok(mut key) => {
                let out = key.to_json_bytes().expect("marshal unmarshaled Key");
                let key2 = Key::from_json_bytes(&out, &reg).expect("re-unmarshal Key");
                let again = key2.to_json_bytes().expect("re-marshal Key");
                prop_assert_eq!(out, again);

                let _ = key.valid(&reg);
                if let Err(err) = key.consistent(&reg) {
                    assert_canonical_code(&err);
                }
                if let Err(err) = key.refresh_thumbprint(&reg) {
                    assert_canonical_code(&err);
                    prop_assert!(key.tmb.is_none(), "failed refresh_thumbprint must clear tmb");
                }
            }
            Err(err) => assert_canonical_code(&err),
        }
    }

    #[test]
    fn duplicate_keys_rejected_at_any_depth_and_unicode_escapes(
        key_name in "[a-zA-Z]{2,8}",
        depth in 0usize..4,
        use_unicode_escape in any::<bool>(),
    ) {
        let reg = shared_registry();
        let second_name = if use_unicode_escape {
            let first_byte = key_name.as_bytes()[0];
            format!("\\u{:04x}{}", first_byte, &key_name[1..])
        } else {
            key_name.clone()
        };

        let dup_obj = format!(r#"{{"{key_name}":1,"{second_name}":2}}"#);
        let wrapped = match depth {
            0 => dup_obj,
            1 => format!(r#"{{"nested":{dup_obj}}}"#),
            2 => format!(r#"{{"arr":[1,{dup_obj},3]}}"#),
            _ => format!(r#"{{"a":{{"b":[{dup_obj}]}}}}"#),
        };

        prop_assert_eq!(
            Pay::from_json_bytes(wrapped.as_bytes()).unwrap_err().code(),
            ErrorCode::Duplicate
        );
        prop_assert_eq!(
            Key::from_json_bytes(wrapped.as_bytes(), &reg).unwrap_err().code(),
            ErrorCode::Duplicate
        );
        let coz_json = format!(r#"{{"pay":{wrapped}}}"#);
        prop_assert_eq!(
            Coz::from_json_bytes(coz_json.as_bytes(), &reg).unwrap_err().code(),
            ErrorCode::Duplicate
        );
    }
}

// ============================================================================
// 4. Verify properties (mirrors Go `FuzzVerify`)
// ============================================================================

fn mutated_pair_strategy(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> BoxedStrategy<(Vec<u8>, Vec<u8>)> {
    let n = pairs.len().max(1);
    prop_oneof![
        1 => (
            prop::collection::vec(any::<u8>(), 0..128),
            prop::collection::vec(any::<u8>(), 0..192),
        ),
        3 => (0usize..n, 0usize..512, any::<u8>(), 0u8..4).prop_map(
            move |(idx, pos, val, mode)| {
                let (mut kb, mut cb) = pairs[idx % n].clone();
                match mode {
                    0 => {} // Unmodified seed pair (exercises valid Ok(true) round-trip!)
                    1 if !cb.is_empty() => {
                        let at = pos % cb.len();
                        cb[at] ^= val | 1;
                    }
                    2 if !kb.is_empty() => {
                        let at = pos % kb.len();
                        kb[at] ^= val | 1;
                    }
                    _ if !cb.is_empty() => {
                        cb.truncate(pos % cb.len());
                    }
                    _ => {}
                }
                (kb, cb)
            }
        ),
    ]
    .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn verify_arbitrary_and_mutated_pairs_no_panic_and_round_trips(
        (kb, cb) in {
            let mut pairs = load_vector_seeds().pairs;
            pairs.push((b"{}".to_vec(), b"{}".to_vec()));
            mutated_pair_strategy(pairs)
        }
    ) {
        let reg = shared_registry();

        let key = match Key::from_json_bytes(&kb, &reg) {
            Ok(k) => k,
            Err(err) => {
                assert_canonical_code(&err);
                Key::default()
            }
        };

        let coz = match Coz::from_json_bytes(&cb, &reg) {
            Ok(c) => c,
            Err(err) => {
                assert_canonical_code(&err);
                return Ok(());
            }
        };

        if let Some(ref embedded_key) = coz.key {
            if let Err(err) = embedded_key.verify_coz(&coz, &reg) {
                assert_canonical_code(&err);
            }
        }
        if let Err(err) = coz.meta(&reg) {
            assert_canonical_code(&err);
        }

        let verified = match key.verify_coz(&coz, &reg) {
            Ok(ok) => ok,
            Err(err) => {
                assert_canonical_code(&err);
                return Ok(());
            }
        };

        if verified {
            let out = coz.to_json_bytes().expect("marshal verified Coz");
            let coz2 = Coz::from_json_bytes(&out, &reg).expect("unmarshal marshaled verified Coz");
            prop_assert_eq!(
                key.verify_coz(&coz2, &reg).expect("verify round-tripped Coz"),
                true,
                "verified Coz failed to verify after JSON round-trip"
            );
        }
    }
}

// ============================================================================
// 5. SignVerify properties (mirrors Go `FuzzSignVerify` across ALL enabled algs)
// ============================================================================

#[cfg(any(
    feature = "ecdsa",
    feature = "es256k",
    feature = "ed25519",
    feature = "ed448",
    feature = "bls12-381",
    feature = "mldsa",
    all(feature = "symmetric", feature = "sha2")
))]
mod sign_verify_props {
    use super::crypto_support::DeterministicTestRng;
    use super::*;

    fn fast_algs() -> Vec<&'static str> {
        #[allow(unused_mut)]
        let mut algs = Vec::new();
        #[cfg(feature = "ecdsa")]
        algs.extend_from_slice(&["ES256", "ES384", "ES512"]);
        #[cfg(feature = "es256k")]
        algs.push("ES256k");
        #[cfg(feature = "ed25519")]
        algs.extend_from_slice(&["Ed25519", "Ed25519ph"]);
        #[cfg(feature = "ed448")]
        algs.extend_from_slice(&["Ed448", "Ed448ph"]);
        #[cfg(all(feature = "symmetric", feature = "sha2"))]
        algs.extend_from_slice(&["HS256", "HS512"]);
        algs
    }

    #[cfg(any(feature = "bls12-381", feature = "mldsa"))]
    #[allow(clippy::vec_init_then_push)]
    fn slow_algs() -> Vec<&'static str> {
        let mut algs = Vec::new();
        #[cfg(feature = "bls12-381")]
        algs.push("BLS12-381");
        #[cfg(feature = "mldsa")]
        algs.push("MLDSA65-Ed25519");
        algs
    }

    fn build_structured_payload(
        key: &Key,
        msg: &str,
        include_alg: bool,
        include_tmb: bool,
        now: Option<u64>,
        custom_num: i32,
    ) -> Vec<u8> {
        let mut pay = Pay::new();
        if include_alg {
            pay.alg.clone_from(&key.alg);
        }
        if include_tmb {
            pay.tmb.clone_from(&key.tmb);
        }
        if let Some(n) = now {
            pay.now = Some(n as i64);
        }
        pay.msg = Some(msg.to_string());
        pay.typ = Some("cyphr.me/prop/test".to_string());
        pay.set_custom_value("seq", &custom_num)
            .expect("set custom seq");
        pay.to_json_bytes().expect("serialize Pay")
    }

    fn check_sign_verify_and_tamper(
        key: &Key,
        pay_bytes: &[u8],
        reg: &Registry,
        pos: u16,
        mask: u8,
        seed: u64,
    ) -> std::result::Result<(), TestCaseError> {
        let mut rng = DeterministicTestRng::new(seed);
        let now = Timestamp::from_u64(1_700_000_000).expect("valid ts");
        let coz = match key.sign_pay_json_with_rng(pay_bytes, now, reg, &mut rng) {
            Ok(c) => c,
            Err(err) => {
                assert_canonical_code(&err);
                return Ok(());
            },
        };

        // 1. Signed Coz verifies Ok(true).
        prop_assert_eq!(
            key.verify_coz(&coz, reg)
                .expect("verify freshly signed Coz"),
            true
        );

        // 2. Round-trip via JSON still verifies Ok(true).
        let out = coz.to_json_bytes().expect("serialize Coz");
        let reparsed = Coz::from_json_bytes(&out, reg).expect("reparse Coz");
        prop_assert_eq!(
            key.verify_coz(&reparsed, reg)
                .expect("verify round-tripped Coz"),
            true
        );

        // 3. Meta invariants hold (using key.alg when contextual pay omits pay.alg).
        let alg_name = key.alg.as_deref().expect("key alg");
        let meta = coz
            .meta_with_alg(reg, Some(alg_name))
            .expect("meta_with_alg on signed Coz");
        let pay_raw = coz.pay.as_deref().expect("signed coz has pay");
        prop_assert_eq!(meta.can, canon(pay_raw).expect("canon"));
        prop_assert!(meta.czd.is_some());

        // 4. Single-byte mutation MUST NOT verify if pay or sig changed.
        let effective_mask = if mask == 0 { 1 } else { mask };
        let mut mutated = out.clone();
        let idx = usize::from(pos) % mutated.len();
        mutated[idx] ^= effective_mask;

        if let Ok(m) = Coz::from_json_bytes(&mutated, reg) {
            if let Ok(true) = key.verify_coz(&m, reg) {
                prop_assert!(
                    m.pay == coz.pay && m.sig == coz.sig,
                    "{}: mutated Coz still verified!\norig: {}\nmut:  {}",
                    alg_name,
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&mutated)
                );
            }
        }

        // 5. Public-only key (for asymmetric algs) also verifies Ok(true).
        if !reg.is_symmetric(alg_name) {
            let pub_only = key.public_only(reg);
            prop_assert_eq!(
                pub_only
                    .verify_coz(&reparsed, reg)
                    .expect("public-only verify"),
                true
            );
        }

        Ok(())
    }

    #[test]
    fn fast_algs_sign_verify_and_single_byte_tamper_property() {
        let reg = crypto_support::test_registry();
        let algs = fast_algs();
        if algs.is_empty() {
            return;
        }
        let mut rng = DeterministicTestRng::new(0xC02_FA57);
        let ts = Some(Timestamp::from_u64(1_700_000_000).expect("ts"));
        let keys: Vec<Key> = algs
            .iter()
            .map(|alg| Key::generate_with_rng(alg, ts, &reg, &mut rng).expect("generate key"))
            .collect();

        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(64));
        let strategy = (
            0usize..keys.len(),
            any::<bool>(),
            "\\PC{0,64}",
            any::<bool>(),
            any::<bool>(),
            prop::option::of(0u64..=MAX_SAFE_TIMESTAMP),
            any::<i32>(),
            prop::collection::vec(any::<u8>(), 0..96),
            any::<u16>(),
            1u8..=255u8,
            any::<u64>(),
        );

        runner
            .run(
                &strategy,
                |(
                    alg_idx,
                    use_structured,
                    msg,
                    inc_alg,
                    inc_tmb,
                    now,
                    custom_num,
                    raw_pay,
                    pos,
                    mask,
                    seed,
                )| {
                    let key = &keys[alg_idx];
                    let pay = if use_structured {
                        build_structured_payload(key, &msg, inc_alg, inc_tmb, now, custom_num)
                    } else {
                        raw_pay
                    };
                    check_sign_verify_and_tamper(key, &pay, &reg, pos, mask, seed)
                },
            )
            .expect("fast_algs sign/verify property failed");
    }

    #[cfg(any(feature = "bls12-381", feature = "mldsa"))]
    #[test]
    fn slow_pq_and_pairing_algs_sign_verify_and_tamper_property() {
        let reg = crypto_support::test_registry();
        let algs = slow_algs();
        let mut rng = DeterministicTestRng::new(0xC02_510B);
        let ts = Some(Timestamp::from_u64(1_700_000_000).expect("ts"));
        let keys: Vec<Key> = algs
            .iter()
            .map(|alg| Key::generate_with_rng(alg, ts, &reg, &mut rng).expect("generate key"))
            .collect();

        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
        let strategy = (
            0usize..keys.len(),
            "\\PC{0,48}",
            any::<bool>(),
            any::<bool>(),
            prop::option::of(0u64..=MAX_SAFE_TIMESTAMP),
            any::<i32>(),
            any::<u16>(),
            1u8..=255u8,
            any::<u64>(),
        );

        runner
            .run(
                &strategy,
                |(alg_idx, msg, inc_alg, inc_tmb, now, custom_num, pos, mask, seed)| {
                    let key = &keys[alg_idx];
                    let pay =
                        build_structured_payload(key, &msg, inc_alg, inc_tmb, now, custom_num);
                    check_sign_verify_and_tamper(key, &pay, &reg, pos, mask, seed)
                },
            )
            .expect("slow PQ/pairing sign/verify property failed");
    }

    #[cfg(all(feature = "std", feature = "ecdsa"))]
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn sign_pay_json_os_rng_verifies_and_rejects_tamper(
            msg in "\\PC{0,64}",
            pos in any::<u16>(),
            mask in 1u8..=255u8,
        ) {
            let reg = Registry::standard();
            let key = Key::generate("ES256", &reg).expect("ES256 key");
            let pay = build_structured_payload(&key, &msg, true, true, Some(1_623_132_000), 42);
            let coz = key.sign_pay_json(&pay, &reg).expect("sign_pay_json");
            prop_assert_eq!(key.verify_coz(&coz, &reg).expect("verify"), true);

            let out = coz.to_json_bytes().expect("marshal");
            let mut mutated = out.clone();
            let idx = usize::from(pos) % mutated.len();
            mutated[idx] ^= mask;
            if let Ok(m) = Coz::from_json_bytes(&mutated, &reg) {
                if let Ok(true) = key.verify_coz(&m, &reg) {
                    prop_assert!(m.pay == coz.pay && m.sig == coz.sig);
                }
            }
        }
    }

    #[cfg(all(feature = "symmetric", feature = "sha2"))]
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn symmetric_typed_and_wire_sign_verify_parity(
            use_512 in any::<bool>(),
            msg in "\\PC{0,64}",
            pos in any::<u16>(),
            mask in 1u8..=255u8,
            seed in any::<u64>(),
        ) {
            use coz_rs::SymmetricKey;
            use super::crypto_support::sym::{Hs256, Hs512};

            let reg = crypto_support::test_registry();
            let mut rng = DeterministicTestRng::new(seed);

            if use_512 {
                let sym = SymmetricKey::<Hs512>::generate_with_rng(&mut rng).expect("HS512 key");
                let wire = sym.to_wire_key();
                let pay = build_structured_payload(&wire, &msg, true, true, Some(1_700_000_000), 7);
                let coz = sym.sign_pay_json_raw(&pay).expect("typed sign");
                prop_assert_eq!(sym.verify_coz(&coz).expect("typed verify"), true);
                prop_assert_eq!(wire.verify_coz(&coz, &reg).expect("wire verify"), true);

                let out = coz.to_json_bytes().expect("marshal");
                let mut mutated = out.clone();
                let idx = usize::from(pos) % mutated.len();
                mutated[idx] ^= mask;
                if let Ok(m) = Coz::from_json_bytes(&mutated, &reg) {
                    if let Ok(true) = sym.verify_coz(&m) {
                        prop_assert!(m.pay == coz.pay && m.sig == coz.sig);
                    }
                }
            } else {
                let sym = SymmetricKey::<Hs256>::generate_with_rng(&mut rng).expect("HS256 key");
                let wire = sym.to_wire_key();
                let pay = build_structured_payload(&wire, &msg, true, true, Some(1_700_000_000), 7);
                let coz = sym.sign_pay_json_raw(&pay).expect("typed sign");
                prop_assert_eq!(sym.verify_coz(&coz).expect("typed verify"), true);
                prop_assert_eq!(wire.verify_coz(&coz, &reg).expect("wire verify"), true);

                let out = coz.to_json_bytes().expect("marshal");
                let mut mutated = out.clone();
                let idx = usize::from(pos) % mutated.len();
                mutated[idx] ^= mask;
                if let Ok(m) = Coz::from_json_bytes(&mutated, &reg) {
                    if let Ok(true) = sym.verify_coz(&m) {
                        prop_assert!(m.pay == coz.pay && m.sig == coz.sig);
                    }
                }
            }
        }
    }
}

// ============================================================================
// 6. ExternalDigest & Meta invariants across all enabled hashes
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn external_digest_arbitrary_input_no_panic_and_canonical_errors(
        raw in "\\PC{0,128}",
    ) {
        let reg = shared_registry();
        match parse_digest(&raw) {
            Ok(parsed) => {
                // Display output always re-parses identically through parse_digest.
                let s = parsed.to_string();
                let reparsed = parse_digest(&s)
                    .expect("Display output of parse_digest must re-parse via parse_digest");
                prop_assert_eq!(reparsed, parsed);
            }
            Err(err) => assert_canonical_code(&err),
        }
        match reg.parse_digest(&raw) {
            Ok(parsed) => {
                // Display output always re-parses identically through reg.parse_digest.
                let s = parsed.to_string();
                let reparsed = reg
                    .parse_digest(&s)
                    .expect("Display output of reg.parse_digest must re-parse via reg.parse_digest");
                prop_assert_eq!(reparsed, parsed);
            }
            Err(err) => assert_canonical_code(&err),
        }
    }

    #[test]
    fn external_digest_and_meta_invariants_across_enabled_hashes(
        data in prop::collection::vec(any::<u8>(), 0..256),
        msg in "\\PC{0,64}",
        sig_bytes in prop::option::of(prop::collection::vec(any::<u8>(), 1..96)),
    ) {
        let reg = shared_registry();
        let hash_names: Vec<&str> = reg.hash_names().collect();

        for alg_name in hash_names {
            let h = reg.hash(alg_name).expect("registered hash");
            let digest = h.hash(&data);
            prop_assert_eq!(digest.len(), h.params().hash_size);

            // ExternalDigest labeled (`<alg>:<b64ut>`), prefixed (`coz:<alg>:<b64ut>`), and bare.
            let ne = NonEmptyB64::new(digest).expect("non-empty digest");
            let labeled = ExternalDigest::labeled(alg_name, ne.clone()).expect("labeled digest");
            let labeled_str = labeled.to_string();
            let labeled_prefix = format!("{alg_name}:");
            prop_assert!(labeled_str.starts_with(&labeled_prefix));

            let parsed = parse_digest(&labeled_str).expect("parse_digest labeled");
            prop_assert_eq!(&parsed, &labeled);
            prop_assert_eq!(parsed.alg(), Some(alg_name));
            prop_assert_eq!(parsed.as_bytes(), ne.as_bytes());

            let reg_parsed = reg.parse_digest(&labeled_str).expect("reg.parse_digest labeled");
            prop_assert_eq!(&reg_parsed, &labeled);

            let prefixed_str = labeled.to_prefixed_string().expect("prefixed string");
            let coz_prefix = format!("coz:{alg_name}:");
            prop_assert!(prefixed_str.starts_with(&coz_prefix));
            prop_assert_eq!(&parse_digest(&prefixed_str).expect("parse prefixed"), &labeled);
            prop_assert_eq!(&reg.parse_digest(&prefixed_str).expect("reg parse prefixed"), &labeled);

            let bare = ExternalDigest::bare(ne.clone());
            prop_assert_eq!(parse_digest(&bare.to_string()).expect("parse bare"), bare);

            // Meta invariants with hash algorithm override (`cad`, `czd`, `can`).
            let mut pay = Pay::new();
            pay.msg = Some(msg.clone());
            pay.now = Some(1_623_132_000);
            let pay_bytes = pay.to_json_bytes().expect("serialize pay");

            let mut coz = Coz {
                pay: Some(pay_bytes.clone()),
                sig: sig_bytes
                    .as_ref()
                    .map(|s| NonEmptyB64::new(s.clone()).expect("non-empty sig")),
                ..Coz::default()
            };

            let meta = coz
                .meta_with_alg(&reg, Some(alg_name))
                .expect("meta_with_alg");
            let expected_cad = h.hash(&pay_bytes);
            let expected_can = canon(&pay_bytes).expect("canon");
            prop_assert_eq!(meta.cad.as_bytes(), expected_cad.as_slice());
            prop_assert_eq!(meta.can.as_slice(), expected_can.as_slice());
            prop_assert_eq!(meta.czd.is_some(), coz.sig.is_some());

            coz.apply_meta_with_alg(&reg, Some(alg_name))
                .expect("apply_meta_with_alg");
            prop_assert_eq!(coz.cad.as_ref().map(NonEmptyB64::as_bytes), Some(meta.cad.as_bytes()));
            prop_assert_eq!(coz.can.as_deref(), Some(meta.can.as_slice()));
            prop_assert_eq!(
                coz.czd.as_ref().map(NonEmptyB64::as_bytes),
                meta.czd.as_ref().map(|c| c.as_bytes())
            );
        }
    }
}
