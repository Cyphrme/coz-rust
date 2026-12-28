//! Conformance to the Coz 1.0 README for digest input, duplicate members,
//! `now`/`rvk` range, and Go PR #72 (rejection of legacy wrapped `{"coz":{...}}`).

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{
    Coz, ES256, Error, ErrorCode, Key, NonEmptyB64, Pay, PayBuilder, Registry, SigningKey, canon,
    canonical, canonical_hash, canonical_hash_for_alg, check_unique_members, czd_for_alg,
};
use serde_json::Value;

/// Historical Coz 0.8 Go-signed cozies: `cad` and `czd` are unchanged in Coz 1.0,
/// Ed25519 signatures remain valid, and pre-1.0 ECDSA signatures (signed over raw
/// `cad` rather than `H(cad)`) MUST be rejected (`Ok(false)`) under Coz 1.0.
const GO_SIGNED: &str = include_str!("fixtures/go_signed.jsonl");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn go_signed_vectors_digests_and_coz_1_0_verify_semantics() {
    let reg = Registry::standard();
    let (mut total, mut ed_verified, mut ecdsa_v08_rejected) = (0, 0, 0);
    for line in GO_SIGNED.lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let s = |k: &str| c[k].as_str().unwrap().to_string();
        let (id, alg) = (s("id"), s("alg"));
        let raw = unhex(&s("raw_hex"));
        let sig = Base64UrlUnpadded::decode_vec(&s("sig")).unwrap();
        let pubk = Base64UrlUnpadded::decode_vec(&s("pub")).unwrap();

        let cad = canonical_hash_for_alg(&raw, &alg, None, &reg)
            .unwrap_or_else(|e| panic!("{id}: cad: {e}"));
        assert_eq!(cad.to_b64(), s("cad"), "{id}: cad");
        assert_eq!(
            czd_for_alg(&cad, &sig, &alg, &reg).unwrap().to_b64(),
            s("czd"),
            "{id}: czd"
        );

        let key = Key {
            alg: Some(alg.clone()),
            pub_key: Some(pubk),
            ..Key::default()
        };
        let coz = Coz {
            pay: Some(raw),
            sig: Some(NonEmptyB64::new(sig).unwrap()),
            ..Coz::default()
        };
        let verified = key.verify_coz(&coz, &reg).unwrap();
        if alg == "Ed25519" {
            assert!(verified, "{id}: Ed25519 signature must verify");
            ed_verified += 1;
        } else {
            assert!(
                !verified,
                "{id}: Coz 0.8 {alg} prehash signature must be rejected in Coz 1.0"
            );
            ecdsa_v08_rejected += 1;
        }
        total += 1;
    }
    assert_eq!(total, 33);
    assert!(ed_verified > 0);
    assert!(ecdsa_v08_rejected > 0);
}

#[test]
fn canonical_keeps_value_bytes() {
    let input = br#"{ "n" : 1e2 , "m" : "<\/\u00e9" , "o" : { "z" : 2.50 , "a" : [ 1 , 2 ] } }"#;
    assert_eq!(
        canonical(input, None).unwrap(),
        br#"{"n":1e2,"m":"<\/\u00e9","o":{"z":2.50,"a":[1,2]}}"#
    );
    assert_eq!(
        canonical(input, Some(&["o", "n", "absent"])).unwrap(),
        br#"{"o":{"z":2.50,"a":[1,2]},"n":1e2}"#
    );
}

#[test]
fn duplicates_refused_at_any_depth() {
    let reg = Registry::standard();
    assert!(canonical(br#"{"a":1,"a":2}"#, None).is_err());
    assert!(canonical(br#"{"a":1,"o":{"b":1,"b":2}}"#, None).is_err());
    assert!(canonical(br#"{"a":[{"b":1,"b":2}]}"#, None).is_err());
    assert!(canonical(br#"{"a":1,"a":2}"#, Some(&["a"])).is_err());
    // Same name at different depths is not a duplicate.
    assert!(canonical(br#"{"a":{"a":1}}"#, None).is_ok());
    assert!(serde_json::from_str::<Pay>(r#"{"alg":"ES256","x":1,"x":2}"#).is_err());
    assert!(serde_json::from_str::<Pay>(r#"{"alg":"ES256","o":{"a":1,"a":2}}"#).is_err());
    assert!(serde_json::from_str::<Pay>(r#"{"msg":"a","msg":"b"}"#).is_err());
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{"a":1},"pay":{"a":1},"sig":"AAAA"}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Duplicate
    );
    assert_eq!(
        Coz::from_json_bytes(br#"{"pay":{"a":{"b":1,"b":1}},"sig":"AAAA"}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Duplicate
    );
}

/// Sign `signed_over` for real, then verify `presented`: a refusal must come
/// from the Coz 1.0 rule, not from a bad signature.
fn verify_presented(signed_over: &[u8], presented: &[u8]) -> coz_rs::Result<bool> {
    let key = SigningKey::<ES256>::generate().unwrap();
    let cad = canonical_hash::<ES256>(signed_over, None).unwrap();
    let sig = key.sign(cad.as_bytes()).unwrap();
    let coz = Coz {
        pay: Some(presented.to_vec()),
        sig: Some(NonEmptyB64::new(sig).unwrap()),
        ..Coz::default()
    };
    key.verifying_key().verify_coz(&coz)
}

#[test]
fn verify_refuses_duplicate_pay() {
    let reg = Registry::standard();
    let good = br#"{"alg":"ES256","msg":"b"}"#;
    assert!(verify_presented(good, good).unwrap());
    let dup = br#"{"alg":"ES256","msg":"a","msg":"b"}"#;
    assert_eq!(
        verify_presented(good, dup).unwrap_err().code(),
        ErrorCode::Duplicate
    );
    assert_eq!(
        canonical_hash_for_alg(dup, "ES256", None, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Duplicate
    );
}

#[test]
fn now_rvk_range() {
    let p = |s: &str| serde_json::from_str::<Pay>(s);
    assert!(p(r#"{"now":-1}"#).is_err());
    assert!(p(r#"{"rvk":-1}"#).is_err());
    assert!(p(r#"{"now":9007199254740992}"#).is_err());
    assert!(p(r#"{"rvk":9007199254740992}"#).is_err());
    assert!(p(r#"{"now":1e2}"#).is_err());
    assert!(p(r#"{"now":1.5}"#).is_err());
    assert!(p(r#"{"now":"1"}"#).is_err());
    assert_eq!(
        p(r#"{"now":9007199254740991}"#).unwrap().now,
        Some(9007199254740991)
    );
    assert_eq!(p(r#"{"now":0}"#).unwrap().now, Some(0));
}

#[test]
fn raw_verify_refuses_out_of_range_times() {
    let ok = br#"{"alg":"ES256","now":1,"rvk":9007199254740991}"#;
    assert!(verify_presented(ok, ok).unwrap());
    for raw in [
        &br#"{"alg":"ES256","now":-1}"#[..],
        br#"{"alg":"ES256","now":9007199254740992}"#,
        br#"{"alg":"ES256","rvk":9007199254740992}"#,
        br#"{"alg":"ES256","rvk":1e2}"#,
    ] {
        assert_eq!(
            verify_presented(raw, raw).unwrap_err().code(),
            ErrorCode::Timestamp,
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn signing_refuses_out_of_range_now() {
    let key = SigningKey::<ES256>::generate().unwrap();
    assert_eq!(
        PayBuilder::new().now(-1).sign(&key).unwrap_err().code(),
        ErrorCode::Timestamp
    );
    assert_eq!(
        PayBuilder::new()
            .now(9007199254740992)
            .sign(&key)
            .unwrap_err()
            .code(),
        ErrorCode::Timestamp
    );
    assert_eq!(
        PayBuilder::new()
            .rvk(9007199254740992)
            .sign(&key)
            .unwrap_err()
            .code(),
        ErrorCode::Timestamp
    );
    assert!(PayBuilder::new().now(9007199254740991).sign(&key).is_ok());
}

const WRAPPED: &str = r#"{
  "coz":{
    "pay": {"msg": "Coz is a cryptographic JSON messaging specification.", "alg": "ES256",
      "now": 1623132000, "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg", "typ": "cyphr.me/msg/create"},
    "sig": "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
  }
}"#;

#[test]
fn wrapped_coz_form_is_rejected_as_missing_pay_per_coz_1_0() {
    let reg = Registry::standard();
    let wrapped = Coz::from_json_bytes(WRAPPED.as_bytes(), &reg).unwrap();
    assert!(wrapped.pay.is_none());
    assert_eq!(
        wrapped.meta(&reg).unwrap_err().code(),
        ErrorCode::MissingPay
    );

    let key = SigningKey::<ES256>::generate().unwrap();
    assert_eq!(
        key.verifying_key().verify_coz(&wrapped).unwrap_err().code(),
        ErrorCode::MissingPay
    );

    // Duplicates inside wrapper or top-level are still rejected with DUPLICATE.
    assert_eq!(
        Coz::from_json_bytes(br#"{"coz":{"pay":{}},"coz":{"pay":{}}}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Duplicate
    );
    assert_eq!(
        Coz::from_json_bytes(br#"{"coz":{"pay":{},"pay":{},"sig":"AAAA"}}"#, &reg)
            .unwrap_err()
            .code(),
        ErrorCode::Duplicate
    );
}

#[test]
fn canonical_edge_shapes() {
    assert_eq!(canonical(b" { } ", None).unwrap(), b"{}");
    assert_eq!(
        canonical(br#"{ "ka" : [ ] , "b" : { } , "c" : [ { } , [ ] ] }"#, None).unwrap(),
        br#"{"ka":[],"b":{},"c":[{},[]]}"#
    );
    assert!(canonical(b"[1]", None).is_err());
    assert!(canonical(br#"{"a":1} x"#, None).is_err());
    assert!(canonical(b"{\"a\":\"\xff\"}", None).is_err());
}

#[test]
fn duplicate_member_is_a_typed_error() {
    let dup = |r: coz_rs::Result<()>, name: &str| {
        assert!(
            matches!(&r, Err(Error::DuplicateMember(n)) if n == name),
            "expected DuplicateMember({name}), got {r:?}"
        );
    };
    dup(check_unique_members(br#"{"a":1,"a":2}"#), "a");
    dup(check_unique_members(br#"{"o":{"b":1,"b":2}}"#), "b");
    dup(check_unique_members(br#"{"a":[{"c":1,"c":2}]}"#), "c");
    dup(check_unique_members(br#"{"a":1,"\u0061":2}"#), "a");
    dup(canon(br#"{"a":1,"a":2}"#).map(drop), "a");
    dup(canonical(br#"{"a":1,"a":2}"#, None).map(drop), "a");
    assert!(check_unique_members(br#"{"a":{"a":1}}"#).is_ok());
    assert!(!matches!(
        check_unique_members(b"{"),
        Err(Error::DuplicateMember(_))
    ));
}
