//! Fixed vectors for every algorithm, produced by coz-rs 0.4.1 (p256/p384/
//! p521 0.13). They pin that the key, thumbprint and signature bytes do not
//! change across curve-crate upgrades.
//!
//! ES256, ES384 and Ed25519 signing is deterministic (RFC 6979 for ECDSA), so
//! those signatures are compared byte for byte against 0.4.1 output. coz-rs
//! 0.4.1 signed ES512 with a random nonce (p521 0.13); 0.5.0 is deterministic.
//! The 0.4.1 ES512 signature therefore only has to verify, and the
//! deterministic 0.5.0 signature is pinned separately (`ES512_SIG_0_5_0`).

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{Alg, ES256, ES384, ES512, Ed25519, sha2::Digest, signing_key_from_bytes};

const MSG: &[u8] = b"Coz curve-bump equivalence vector";

struct Vector {
    alg: Alg,
    prv: &'static str,
    pubk: &'static str,
    tmb: &'static str,
    /// Signature produced by coz-rs 0.4.1.
    sig: &'static str,
}

const V_ES256: Vector = Vector {
    alg: Alg::ES256,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
    pubk: "63LfjZdxZd6ASZUyomhTDNYHd10WDrtYiDL_UYaXZWFHdB4Zq1X-YVIyOGt0Ikt-9freIHgIts0Tcxz1Jz9kAg",
    tmb: "8OGcIkK0qwd0eByQJQDDhcPlBkUvkaUjiD7kDe8245s",
    sig: "jms3P55adaK8SvU3B8PveYLRHvHqWwry8E0BSpWpxrwYfo7iEsb8ZC0ZKfYpFfkJjgrqelaaoL4NxsWcPjHRlA",
};

const V_ES384: Vector = Vector {
    alg: Alg::ES384,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENK",
    pubk: "nxtrZDfRW1OwBIcl7fqq_dQJTzSu2AEvyNQQDU6xt9iwRYrnYnYX_zbmBLQthE6aWkzbs8eDgv3ujveOwQrK1KYLg1o-_1yQNmAX_Nxtzc-zsEqhAePgc1ryhF6ecKlt",
    tmb: "WHkuz7TmwAG6qjIIs9o4YON0x1QGH5lWqGwkLBEol3-I3ds4aBZXmICbVfAJzP3N",
    sig: "fIbDcR8LIgi8OhSsMbucTv5lrBDMCQ9qwWjO894238Oi3fiHBCDIZLl2MCOG0nLAKCwDmPiiUNglGZRSG7Lk1ZnwwP0P_V5lVvwl8OuEZyJKe6ecaXRjJaw5-l6uX-Of",
};

const V_ES512: Vector = Vector {
    alg: Alg::ES512,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENKUVhfZm10e4KJkJeepayzusHI",
    pubk: "AaM27DTkq_bXeNNkWgfGI6UJHRl1Rh3b49dI613uiw1W4vzkVt7IwX4E3R9JOLE6ArCYIFdjxIdpfW79LyrPZDjgAd6XYCjiBM7JT1N-h7R8scF07goW1MmHngFmamXmz9h11TnywXfcRJ4ADsNUyQhW7dNHNIuBB3C2p5LHthbUf9b7",
    tmb: "TCcznp67z2XfTFzRm6fVIGyf_-SX15v_EeyrZfs3FYSjscqaJSKhEtdWjrsqiW3UT8GT3kYTnNOklmjMdG4YEA",
    sig: "AeKTj4-M7L3rwbXxY9D6FSKCsOO62CLh3Q6VYdENILnFFJiU5KmrIeQOREf8sVOq0kjXlPuh3vEIXZBK0Pzer9vGAIXcrUJ5NEqKUb7mghRjYTNGvh7m20yigWzui0PZ3UXjbOddyOyWsKITDm_cmSa_oNC8gkkKyuVxk_zuvnZVwwpL",
};

const V_ED25519: Vector = Vector {
    alg: Alg::Ed25519,
    prv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
    pubk: "5AMJmM_VrRcjwWn5VqoLnrhhm1mSvWEsKvQo68efjfA",
    tmb: "8l5mcr9hMCDr6dUUoUerCZcfJyXt4bYC0vYheijXs7ldgcFVzlk1cG7XIeAoXxcH-Ef3XIWzDy6wEWRvW2rcWA",
    sig: "stLDTc3-9JcEzfIbbxVfz8oEWYiY5yPhWIvJh53JUNpjvMEK6Iwt1veRdpGS65tvHRpL_zJCgq9wexpatJJFBQ",
};

/// Deterministic ES512 signature produced by coz-rs 0.5.0 for `V_ES512.prv`.
const ES512_SIG_0_5_0: &str = "AZVLzUOwW1oikG5zjO7pusSzpXSKZl2M1IoiXP0n3Y8yvQozYCZp_H82LfKkOkcRCgWNIuldDryJXitNTNPpYOQ2AKVTqCnK_aWqSPWLCb9jNKFZg0JcIq3Pqpy1T2hmTVIPIegq_n_8_uyUTUKKXUbxgWA4YlOEKBwNLRrGXsDXJX71";

fn b64(s: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(s).unwrap()
}

fn digest_for(alg: Alg) -> Vec<u8> {
    match alg {
        Alg::ES384 => coz_rs::sha2::Sha384::digest(MSG).to_vec(),
        Alg::ES512 => coz_rs::sha2::Sha512::digest(MSG).to_vec(),
        Alg::ES256 | Alg::Ed25519 => coz_rs::sha2::Sha256::digest(MSG).to_vec(),
    }
}

fn sign(alg: Alg, prv: &[u8], msg: &[u8]) -> Vec<u8> {
    match alg {
        Alg::ES256 => signing_key_from_bytes::<ES256>(prv).unwrap().sign(msg),
        Alg::ES384 => signing_key_from_bytes::<ES384>(prv).unwrap().sign(msg),
        Alg::ES512 => signing_key_from_bytes::<ES512>(prv).unwrap().sign(msg),
        Alg::Ed25519 => signing_key_from_bytes::<Ed25519>(prv).unwrap().sign(msg),
    }
}

fn verify(alg: Alg, prv: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        Alg::ES256 => signing_key_from_bytes::<ES256>(prv)
            .unwrap()
            .verifying_key()
            .verify(msg, sig),
        Alg::ES384 => signing_key_from_bytes::<ES384>(prv)
            .unwrap()
            .verifying_key()
            .verify(msg, sig),
        Alg::ES512 => signing_key_from_bytes::<ES512>(prv)
            .unwrap()
            .verifying_key()
            .verify(msg, sig),
        Alg::Ed25519 => signing_key_from_bytes::<Ed25519>(prv)
            .unwrap()
            .verifying_key()
            .verify(msg, sig),
    }
}

fn check(v: &Vector) {
    let alg = v.alg;
    let (prv, pubk, sig) = (b64(v.prv), b64(v.pubk), b64(v.sig));
    assert_eq!(alg.derive_public_key(&prv).unwrap(), pubk, "{alg:?} pub");
    assert_eq!(
        alg.compute_thumbprint(&pubk).unwrap().to_b64(),
        v.tmb,
        "{alg:?} tmb"
    );

    let msg = digest_for(alg);
    assert!(
        verify(alg, &prv, &msg, &sig),
        "{alg:?} 0.4.1 signature must verify"
    );
    let made = sign(alg, &prv, &msg);
    if alg == Alg::ES512 {
        assert_eq!(made, b64(ES512_SIG_0_5_0), "ES512 deterministic signature");
        assert_eq!(made, sign(alg, &prv, &msg), "ES512 repeat signing");
    } else {
        assert_eq!(made, sig, "{alg:?} signature bytes");
    }
}

/// Flip the lowest bit of the last byte.
fn flip(sig: &[u8]) -> Vec<u8> {
    let mut bad = sig.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    bad
}

fn check_bit_flip(v: &Vector) {
    let (prv, sig) = (b64(v.prv), b64(v.sig));
    let msg = digest_for(v.alg);
    assert!(verify(v.alg, &prv, &msg, &sig), "baseline");
    assert!(
        !verify(v.alg, &prv, &msg, &flip(&sig)),
        "{:?} flipped bit accepted",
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
    let (prv, sig) = (b64(v.prv), b64(v.sig));
    let msg = digest_for(v.alg);
    let high = twin(&sig);
    assert_ne!(high, sig, "twin must differ");
    assert!(
        !verify(v.alg, &prv, &msg, &high),
        "{:?} high-S accepted",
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
    use coz_rs::{ES256, SigningKey};
    let key = SigningKey::<ES256>::generate();
    let msg = [7u8; 32];
    let sig = key.sign(&msg);
    assert!(key.verifying_key().verify(&msg, &sig));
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
