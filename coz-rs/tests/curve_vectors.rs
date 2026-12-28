//! Fixed curve-crate equivalence vectors for ES256, ES384, ES512, and Ed25519.
//!
//! Under Coz 1.0, ECDSA treats `cad` as the message and hashes it (`H(cad)`)
//! before ECDSA signing. Passing `MSG` directly to Coz 1.0 ECDSA produces the
//! exact same `R || S` signature bytes as pre-1.0's `sign_prehash(H(MSG))`,
//! pinning curve-crate stability across upgrades while verifying Coz 1.0's
//! `H(cad)` contract.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{
    ES256, ES384, ES512, Ed25519, Key, Registry, SigAlg, SigningAlgorithm, SigningKey,
    VerifyingKey, sha2::Digest,
};

const MSG: &[u8] = b"Coz curve-bump equivalence vector";

struct Vector {
    alg: SigAlg,
    prv: &'static str,
    pubk: &'static str,
    tmb: &'static str,
    /// Deterministic low-S signature over `H(MSG)` (for ECDSA) / `Sha256(MSG)` (for Ed25519).
    sig: &'static str,
}

const V_ES256: Vector = Vector {
    alg: SigAlg::Es256,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
    pubk: "63LfjZdxZd6ASZUyomhTDNYHd10WDrtYiDL_UYaXZWFHdB4Zq1X-YVIyOGt0Ikt-9freIHgIts0Tcxz1Jz9kAg",
    tmb: "8OGcIkK0qwd0eByQJQDDhcPlBkUvkaUjiD7kDe8245s",
    sig: "jms3P55adaK8SvU3B8PveYLRHvHqWwry8E0BSpWpxrwYfo7iEsb8ZC0ZKfYpFfkJjgrqelaaoL4NxsWcPjHRlA",
};

const V_ES384: Vector = Vector {
    alg: SigAlg::Es384,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENK",
    pubk: "nxtrZDfRW1OwBIcl7fqq_dQJTzSu2AEvyNQQDU6xt9iwRYrnYnYX_zbmBLQthE6aWkzbs8eDgv3ujveOwQrK1KYLg1o-_1yQNmAX_Nxtzc-zsEqhAePgc1ryhF6ecKlt",
    tmb: "WHkuz7TmwAG6qjIIs9o4YON0x1QGH5lWqGwkLBEol3-I3ds4aBZXmICbVfAJzP3N",
    sig: "fIbDcR8LIgi8OhSsMbucTv5lrBDMCQ9qwWjO894238Oi3fiHBCDIZLl2MCOG0nLAKCwDmPiiUNglGZRSG7Lk1ZnwwP0P_V5lVvwl8OuEZyJKe6ecaXRjJaw5-l6uX-Of",
};

const V_ES512: Vector = Vector {
    alg: SigAlg::Es512,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENKUVhfZm10e4KJkJeepayzusHI",
    pubk: "AaM27DTkq_bXeNNkWgfGI6UJHRl1Rh3b49dI613uiw1W4vzkVt7IwX4E3R9JOLE6ArCYIFdjxIdpfW79LyrPZDjgAd6XYCjiBM7JT1N-h7R8scF07goW1MmHngFmamXmz9h11TnywXfcRJ4ADsNUyQhW7dNHNIuBB3C2p5LHthbUf9b7",
    tmb: "TCcznp67z2XfTFzRm6fVIGyf_-SX15v_EeyrZfs3FYSjscqaJSKhEtdWjrsqiW3UT8GT3kYTnNOklmjMdG4YEA",
    sig: "AeKTj4-M7L3rwbXxY9D6FSKCsOO62CLh3Q6VYdENILnFFJiU5KmrIeQOREf8sVOq0kjXlPuh3vEIXZBK0Pzer9vGAIXcrUJ5NEqKUb7mghRjYTNGvh7m20yigWzui0PZ3UXjbOddyOyWsKITDm_cmSa_oNC8gkkKyuVxk_zuvnZVwwpL",
};

const V_ED25519: Vector = Vector {
    alg: SigAlg::Ed25519,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
    pubk: "5AMJmM_VrRcjwWn5VqoLnrhhm1mSvWEsKvQo68efjfA",
    tmb: "8l5mcr9hMCDr6dUUoUerCZcfJyXt4bYC0vYheijXs7ldgcFVzlk1cG7XIeAoXxcH-Ef3XIWzDy6wEWRvW2rcWA",
    sig: "stLDTc3-9JcEzfIbbxVfz8oEWYiY5yPhWIvJh53JUNpjvMEK6Iwt1veRdpGS65tvHRpL_zJCgq9wexpatJJFBQ",
};

/// Deterministic ES512 signature produced by RFC 6979 P-521 over `H(MSG)`.
const ES512_SIG_0_5_0: &str = "AZVLzUOwW1oikG5zjO7pusSzpXSKZl2M1IoiXP0n3Y8yvQozYCZp_H82LfKkOkcRCgWNIuldDryJXitNTNPpYOQ2AKVTqCnK_aWqSPWLCb9jNKFZg0JcIq3Pqpy1T2hmTVIPIegq_n_8_uyUTUKKXUbxgWA4YlOEKBwNLRrGXsDXJX71";

fn b64(s: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(s).unwrap()
}

/// Message passed into Coz 1.0 `SigningAlgorithm::sign`/`verify`:
/// ECDSA hashes its input internally (`H(input)`), so passing `MSG` produces
/// the signature over `H(MSG)`. Ed25519 signs its input directly.
fn input_for(alg: SigAlg) -> Vec<u8> {
    match alg {
        SigAlg::Ed25519 => coz_rs::sha2::Sha256::digest(MSG).to_vec(),
        _ => MSG.to_vec(),
    }
}

fn sign(alg: SigAlg, prv: &[u8], msg: &[u8]) -> Vec<u8> {
    match alg {
        SigAlg::Es256 => SigningKey::<ES256>::from_bytes(prv)
            .unwrap()
            .sign(msg)
            .unwrap(),
        SigAlg::Es384 => SigningKey::<ES384>::from_bytes(prv)
            .unwrap()
            .sign(msg)
            .unwrap(),
        SigAlg::Es512 => SigningKey::<ES512>::from_bytes(prv)
            .unwrap()
            .sign(msg)
            .unwrap(),
        SigAlg::Ed25519 => SigningKey::<Ed25519>::from_bytes(prv)
            .unwrap()
            .sign(msg)
            .unwrap(),
        other => panic!("unexpected alg {other}"),
    }
}

fn verify(alg: SigAlg, pubk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        SigAlg::Es256 => VerifyingKey::<ES256>::from_bytes(pubk)
            .unwrap()
            .verify(msg, sig),
        SigAlg::Es384 => VerifyingKey::<ES384>::from_bytes(pubk)
            .unwrap()
            .verify(msg, sig),
        SigAlg::Es512 => VerifyingKey::<ES512>::from_bytes(pubk)
            .unwrap()
            .verify(msg, sig),
        SigAlg::Ed25519 => VerifyingKey::<Ed25519>::from_bytes(pubk)
            .unwrap()
            .verify(msg, sig),
        other => panic!("unexpected alg {other}"),
    }
}

fn check(v: &Vector) {
    let reg = Registry::standard();
    let alg = v.alg;
    let (prv, pubk, sig) = (b64(v.prv), b64(v.pubk), b64(v.sig));

    assert_eq!(
        reg.sig(alg.name()).unwrap().derive_public(&prv).unwrap(),
        pubk,
        "{alg} pub"
    );

    let key = Key {
        alg: Some(alg.name().into()),
        pub_key: Some(pubk.clone()),
        ..Key::default()
    };
    assert_eq!(key.thumbprint(&reg).unwrap().to_b64(), v.tmb, "{alg} tmb");

    let msg = input_for(alg);
    assert!(
        verify(alg, &pubk, &msg, &sig),
        "{alg} pinned signature must verify"
    );
    let made = sign(alg, &prv, &msg);
    if alg == SigAlg::Es512 {
        assert_eq!(made, b64(ES512_SIG_0_5_0), "ES512 deterministic signature");
        assert_eq!(made, sign(alg, &prv, &msg), "ES512 repeat signing");
    } else {
        assert_eq!(made, sig, "{alg} signature bytes");
    }
}

/// Flip the lowest bit of the last byte.
fn flip(sig: &[u8]) -> Vec<u8> {
    let mut bad = sig.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    bad
}

fn check_bit_flip(v: &Vector) {
    let (pubk, sig) = (b64(v.pubk), b64(v.sig));
    let msg = input_for(v.alg);
    assert!(verify(v.alg, &pubk, &msg, &sig), "baseline");
    assert!(
        !verify(v.alg, &pubk, &msg, &flip(&sig)),
        "{} flipped bit accepted",
        v.alg
    );
}

/// `r || (n - s)`: the high-S twin of a valid low-S signature.
macro_rules! high_s {
    ($curve:ident, $sig:expr) => {{
        let sig = $curve::ecdsa::Signature::from_slice($sig).unwrap();
        let (r, s) = sig.split_scalars();
        $curve::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())
            .unwrap()
            .to_bytes()
            .to_vec()
    }};
}

fn check_high_s(v: &Vector, twin: fn(&[u8]) -> Vec<u8>) {
    let (pubk, sig) = (b64(v.pubk), b64(v.sig));
    let msg = input_for(v.alg);
    let high = twin(&sig);
    assert_ne!(high, sig, "twin must differ");
    assert!(
        !verify(v.alg, &pubk, &msg, &high),
        "{} high-S accepted",
        v.alg
    );
}

#[test]
fn es256_vector() {
    check(&V_ES256);
}
#[test]
fn es384_vector() {
    check(&V_ES384);
}
#[test]
fn es512_vector() {
    check(&V_ES512);
}
#[test]
fn ed25519_vector() {
    check(&V_ED25519);
}

#[test]
fn es256_bit_flip_rejected() {
    check_bit_flip(&V_ES256);
}
#[test]
fn es384_bit_flip_rejected() {
    check_bit_flip(&V_ES384);
}
#[test]
fn es512_bit_flip_rejected() {
    check_bit_flip(&V_ES512);
}
#[test]
fn ed25519_bit_flip_rejected() {
    check_bit_flip(&V_ED25519);
}

#[test]
fn es256_high_s_rejected() {
    check_high_s(&V_ES256, |s| high_s!(p256, s));
}
#[test]
fn es384_high_s_rejected() {
    check_high_s(&V_ES384, |s| high_s!(p384, s));
}
#[test]
fn es512_high_s_rejected() {
    check_high_s(&V_ES512, |s| high_s!(p521, s));
}

/// Coz issue #16 (ECDSA): R or S at 0 or at or above n is rejected.
#[test]
fn es256_r_or_s_at_or_above_n_rejected() {
    let key = SigningKey::<ES256>::generate().unwrap();
    let msg = [7u8; 32];
    let sig = key.sign(&msg).unwrap();
    assert!(key.verifying_key().verify(&msg, &sig));
    assert_eq!(ES256::PARAMS.sig_size, 64);

    let n: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut r_n = sig.clone();
    r_n[..32].copy_from_slice(&n);
    let mut s_n = sig.clone();
    s_n[32..].copy_from_slice(&n);
    let mut r_max = sig.clone();
    r_max[..32].fill(0xff);
    let mut r_zero = sig.clone();
    r_zero[..32].fill(0);
    let mut s_zero = sig;
    s_zero[32..].fill(0);
    for bad in [r_n, s_n, r_max, r_zero, s_zero] {
        assert!(!key.verifying_key().verify(&msg, &bad));
    }
}
