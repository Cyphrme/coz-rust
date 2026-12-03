//! Conformance to the Coz README for digest input, duplicate members,
//! `now`/`rvk` range, and the wrapped coz form.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{CozJson, Pay, canonical, czd_for_alg, canonical_hash_for_alg, verify_json};
use serde_json::Value;

/// Go-signed cozies; each signature is over the README canonical form
/// (README l.222-226) and `cad`/`czd` come from the Go implementation.
const GO_SIGNED: &str = include_str!("fixtures/go_signed.jsonl");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn go_signed_vectors_verify_with_readme_digests() {
    let mut n = 0;
    for line in GO_SIGNED.lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let s = |k: &str| c[k].as_str().unwrap().to_string();
        let (id, alg) = (s("id"), s("alg"));
        let raw = unhex(&s("raw_hex"));
        let sig = Base64UrlUnpadded::decode_vec(&s("sig")).unwrap();
        let pubk = Base64UrlUnpadded::decode_vec(&s("pub")).unwrap();
        assert_eq!(verify_json(&raw, &sig, &alg, &pubk), Some(true), "{id}: verify");
        let cad = canonical_hash_for_alg(&raw, &alg, None).unwrap_or_else(|| panic!("{id}: cad"));
        assert_eq!(cad.to_b64(), s("cad"), "{id}: cad");
        assert_eq!(czd_for_alg(&cad, &sig, &alg).unwrap().to_b64(), s("czd"), "{id}: czd");
        n += 1;
    }
    assert_eq!(n, 33);
}

#[test]
fn canonical_keeps_value_bytes() {
    let input = br#"{ "n" : 1e2 , "m" : "<\/é" , "o" : { "z" : 2.50 , "a" : [ 1 , 2 ] } }"#;
    assert_eq!(
        canonical(input, None).unwrap(),
        br#"{"n":1e2,"m":"<\/é","o":{"z":2.50,"a":[1,2]}}"#
    );
    assert_eq!(
        canonical(input, Some(&["o", "n", "absent"])).unwrap(),
        br#"{"o":{"z":2.50,"a":[1,2]},"n":1e2}"#
    );
}

#[test]
fn duplicates_refused_at_any_depth() {
    assert!(canonical(br#"{"a":1,"a":2}"#, None).is_err());
    assert!(canonical(br#"{"a":1,"o":{"b":1,"b":2}}"#, None).is_err());
    assert!(canonical(br#"{"a":[{"b":1,"b":2}]}"#, None).is_err());
    assert!(canonical(br#"{"a":1,"a":2}"#, Some(&["a"])).is_err());
    // Same name at different depths is not a duplicate.
    assert!(canonical(br#"{"a":{"a":1}}"#, None).is_ok());
    assert!(serde_json::from_str::<Pay>(r#"{"alg":"ES256","x":1,"x":2}"#).is_err());
    assert!(serde_json::from_str::<Pay>(r#"{"alg":"ES256","o":{"a":1,"a":2}}"#).is_err());
    assert!(serde_json::from_str::<Pay>(r#"{"msg":"a","msg":"b"}"#).is_err());
    assert!(serde_json::from_str::<CozJson>(r#"{"pay":{"a":1},"pay":{"a":1},"sig":"AAAA"}"#).is_err());
    assert!(serde_json::from_str::<CozJson>(r#"{"pay":{"a":{"b":1,"b":1}},"sig":"AAAA"}"#).is_err());
}

#[test]
fn verify_refuses_duplicate_pay() {
    let raw = br#"{"alg":"ES256","msg":"a","msg":"b"}"#;
    let pubk = [0u8; 64];
    assert_eq!(verify_json(raw, &[0u8; 64], "ES256", &pubk), Some(false));
    assert!(canonical_hash_for_alg(raw, "ES256", None).is_none());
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
    assert_eq!(p(r#"{"now":9007199254740991}"#).unwrap().now, Some(9007199254740991));
    assert_eq!(p(r#"{"now":0}"#).unwrap().now, Some(0));
}

#[test]
fn raw_verify_refuses_out_of_range_times() {
    let pubk = [0u8; 64];
    for raw in [
        &br#"{"alg":"ES256","now":-1}"#[..],
        br#"{"alg":"ES256","now":9007199254740992}"#,
        br#"{"alg":"ES256","rvk":9007199254740992}"#,
        br#"{"alg":"ES256","rvk":1e2}"#,
    ] {
        assert_eq!(verify_json(raw, &[0u8; 64], "ES256", &pubk), Some(false));
    }
}

#[test]
fn signing_refuses_out_of_range_now() {
    use coz_rs::{ES256, PayBuilder, SigningKey};
    let key = SigningKey::<ES256>::generate();
    assert!(PayBuilder::new().now(-1).sign(&key).is_err());
    assert!(PayBuilder::new().now(9007199254740992).sign(&key).is_err());
    assert!(PayBuilder::new().rvk(9007199254740992).sign(&key).is_err());
    assert!(PayBuilder::new().now(9007199254740991).sign(&key).is_ok());
}

const WRAPPED: &str = r#"{
  "coz":{
    "pay": {"msg": "Coz is a cryptographic JSON messaging specification.", "alg": "ES256",
      "now": 1623132000, "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg", "typ": "cyphr.me/msg/create"},
    "sig": "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg"
  }
}"#;

#[test]
fn wrapped_coz_form_parses() {
    let wrapped: CozJson = serde_json::from_str(WRAPPED).unwrap();
    let plain: CozJson = serde_json::from_str(&format!(
        r#"{{"pay":{},"sig":"{}"}}"#,
        wrapped.pay,
        Base64UrlUnpadded::encode_string(&wrapped.sig)
    ))
    .unwrap();
    assert_eq!(wrapped.pay, plain.pay);
    assert_eq!(wrapped.sig, plain.sig);
    assert_eq!(wrapped.sig.len(), 64);
}

#[test]
fn wrapper_conflicts_and_duplicates_refused() {
    assert!(serde_json::from_str::<CozJson>(r#"{"coz":{"pay":{},"sig":"AAAA"},"sig":"AAAA"}"#).is_err());
    assert!(serde_json::from_str::<CozJson>(r#"{"coz":{"pay":{}},"coz":{"pay":{}}}"#).is_err());
    assert!(serde_json::from_str::<CozJson>(r#"{"coz":{"pay":{},"pay":{},"sig":"AAAA"}}"#).is_err());
    assert!(serde_json::from_str::<CozJson>(r#"{"coz":{"sig":"AAAA"}}"#).is_err());
}
