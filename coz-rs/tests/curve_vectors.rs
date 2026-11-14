//! Fixed vectors for every algorithm, produced by coz-rs 0.4.1 (p256/p384/
//! p521 0.13). They pin that the key, thumbprint and signature bytes do not
//! change across curve-crate upgrades. ECDSA signing is RFC 6979
//! deterministic for ES256/ES384/Ed25519, so those signatures are compared byte
//! for byte. coz-rs 0.4.1 signed ES512 with a random nonce (p521 0.13), so for
//! ES512 only cross-version verification is pinned.

use base64ct::{Base64UrlUnpadded, Encoding};
use coz_rs::{Alg, ES256, ES384, ES512, Ed25519, sha2::Digest, signing_key_from_bytes};

const MSG: &[u8] = b"Coz curve-bump equivalence vector";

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

fn check(alg: Alg, prv: &str, pubk: &str, tmb: &str, sig: &str) {
    let (prv, pubk, sig) = (b64(prv), b64(pubk), b64(sig));
    assert_eq!(alg.derive_public_key(&prv).unwrap(), pubk, "{alg:?} pub");
    assert_eq!(
        alg.compute_thumbprint(&pubk).unwrap().to_b64(),
        tmb,
        "{alg:?} tmb"
    );

    let msg = digest_for(alg);
    let (made, verified) = match alg {
        Alg::ES256 => {
            let sk = signing_key_from_bytes::<ES256>(&prv).unwrap();
            (sk.sign(&msg), sk.verifying_key().verify(&msg, &sig))
        },
        Alg::ES384 => {
            let sk = signing_key_from_bytes::<ES384>(&prv).unwrap();
            (sk.sign(&msg), sk.verifying_key().verify(&msg, &sig))
        },
        Alg::ES512 => {
            let sk = signing_key_from_bytes::<ES512>(&prv).unwrap();
            (sk.sign(&msg), sk.verifying_key().verify(&msg, &sig))
        },
        Alg::Ed25519 => {
            let sk = signing_key_from_bytes::<Ed25519>(&prv).unwrap();
            (sk.sign(&msg), sk.verifying_key().verify(&msg, &sig))
        },
    };
    assert!(verified, "{alg:?} old signature must verify");
    if alg == Alg::ES512 {
        let vk = signing_key_from_bytes::<ES512>(&prv).unwrap();
        assert!(
            vk.verifying_key().verify(&msg, &made),
            "ES512 fresh signature"
        );
    } else {
        assert_eq!(made, sig, "{alg:?} signature bytes");
    }
}

#[test]
fn es256_vector() {
    check(
        Alg::ES256,
        "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
        "63LfjZdxZd6ASZUyomhTDNYHd10WDrtYiDL_UYaXZWFHdB4Zq1X-YVIyOGt0Ikt-9freIHgIts0Tcxz1Jz9kAg",
        "8OGcIkK0qwd0eByQJQDDhcPlBkUvkaUjiD7kDe8245s",
        "jms3P55adaK8SvU3B8PveYLRHvHqWwry8E0BSpWpxrwYfo7iEsb8ZC0ZKfYpFfkJjgrqelaaoL4NxsWcPjHRlA",
    );
}

#[test]
fn es384_vector() {
    check(
        Alg::ES384,
        "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENK",
        "nxtrZDfRW1OwBIcl7fqq_dQJTzSu2AEvyNQQDU6xt9iwRYrnYnYX_zbmBLQthE6aWkzbs8eDgv3ujveOwQrK1KYLg1o-_1yQNmAX_Nxtzc-zsEqhAePgc1ryhF6ecKlt",
        "WHkuz7TmwAG6qjIIs9o4YON0x1QGH5lWqGwkLBEol3-I3ds4aBZXmICbVfAJzP3N",
        "fIbDcR8LIgi8OhSsMbucTv5lrBDMCQ9qwWjO894238Oi3fiHBCDIZLl2MCOG0nLAKCwDmPiiUNglGZRSG7Lk1ZnwwP0P_V5lVvwl8OuEZyJKe6ecaXRjJaw5-l6uX-Of",
    );
}

#[test]
fn es512_vector() {
    check(
        Alg::ES512,
        "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09rh6O_2_QQLEhkgJy41PENKUVhfZm10e4KJkJeepayzusHI",
        "AaM27DTkq_bXeNNkWgfGI6UJHRl1Rh3b49dI613uiw1W4vzkVt7IwX4E3R9JOLE6ArCYIFdjxIdpfW79LyrPZDjgAd6XYCjiBM7JT1N-h7R8scF07goW1MmHngFmamXmz9h11TnywXfcRJ4ADsNUyQhW7dNHNIuBB3C2p5LHthbUf9b7",
        "TCcznp67z2XfTFzRm6fVIGyf_-SX15v_EeyrZfs3FYSjscqaJSKhEtdWjrsqiW3UT8GT3kYTnNOklmjMdG4YEA",
        "AeKTj4-M7L3rwbXxY9D6FSKCsOO62CLh3Q6VYdENILnFFJiU5KmrIeQOREf8sVOq0kjXlPuh3vEIXZBK0Pzer9vGAIXcrUJ5NEqKUb7mghRjYTNGvh7m20yigWzui0PZ3UXjbOddyOyWsKITDm_cmSa_oNC8gkkKyuVxk_zuvnZVwwpL",
    );
}

#[test]
fn ed25519_vector() {
    check(
        Alg::Ed25519,
        "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
        "5AMJmM_VrRcjwWn5VqoLnrhhm1mSvWEsKvQo68efjfA",
        "8l5mcr9hMCDr6dUUoUerCZcfJyXt4bYC0vYheijXs7ldgcFVzlk1cG7XIeAoXxcH-Ef3XIWzDy6wEWRvW2rcWA",
        "stLDTc3-9JcEzfIbbxVfz8oEWYiY5yPhWIvJh53JUNpjvMEK6Iwt1veRdpGS65tvHRpL_zJCgq9wexpatJJFBQ",
    );
}
