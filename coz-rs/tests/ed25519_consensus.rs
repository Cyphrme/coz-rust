//! Ed25519 verification by Coz issue #16: cofactored
//! `[8]R = [8]([s]B - [k]A)`, reject `S >= L`, accept non-canonical point
//! encodings and low-order `A` and `R`. Expected values are the Go
//! implementation's outputs on the same inputs.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{compute_thumbprint_for_alg, verify_json};
use serde_json::Value;

const VECTORS: &str = include_str!("fixtures/ed25519_edge.jsonl");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_go_on_edge_vectors() {
    let (mut keys, mut sigs) = (0, 0);
    for line in VECTORS.lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let s = |k: &str| c[k].as_str().unwrap();
        let id = s("id");
        let pubk = Base64UrlUnpadded::decode_vec(s("pub")).unwrap();
        let tmb = compute_thumbprint_for_alg("Ed25519", &pubk).map(|t| t.to_b64());
        assert_eq!(tmb.as_deref(), Some(s("go_tmb")), "{id}: thumbprint");
        keys += 1;
        if c["op"] == "pay_verify" {
            let sig = Base64UrlUnpadded::decode_vec(s("sig")).unwrap();
            let want = s("go_verify") == "true";
            let got = verify_json(&unhex(s("raw_hex")), &sig, "Ed25519", &pubk);
            assert_eq!(got, Some(want), "{id}: verify");
            sigs += 1;
        }
    }
    assert_eq!((keys, sigs), (25, 15));
}
