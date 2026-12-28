//! Ed25519 verification by Coz 1.0 / issue #16 (ZIP-215): cofactored
//! `[8]R = [8]([s]B - [k]A)`, reject `S >= L`, accept non-canonical point
//! encodings and low-order `A` and `R`. Expected values are the Go
//! implementation's outputs on the same inputs.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{Coz, Key, NonEmptyB64, Registry};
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
    let reg = Registry::standard();
    let (mut keys, mut sigs) = (0, 0);
    for line in VECTORS.lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let s = |k: &str| c[k].as_str().unwrap();
        let id = s("id");
        let pubk = Base64UrlUnpadded::decode_vec(s("pub")).unwrap();
        let key = Key {
            alg: Some("Ed25519".into()),
            pub_key: Some(pubk),
            ..Key::default()
        };
        let tmb = key.thumbprint(&reg).unwrap().to_b64();
        assert_eq!(tmb, s("go_tmb"), "{id}: thumbprint");
        keys += 1;
        if c["op"] == "pay_verify" {
            let sig = Base64UrlUnpadded::decode_vec(s("sig")).unwrap();
            let want = s("go_verify") == "true";
            let coz = Coz {
                pay: Some(unhex(s("raw_hex"))),
                sig: Some(NonEmptyB64::new(sig).unwrap()),
                ..Coz::default()
            };
            let got = key.verify_coz(&coz, &reg).unwrap();
            assert_eq!(got, want, "{id}: verify");
            sigs += 1;
        }
    }
    assert_eq!((keys, sigs), (25, 15));
}
