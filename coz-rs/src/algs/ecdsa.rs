//! Built-in Coz 1.0 NIST ECDSA signing algorithms (`ES256`, `ES384`, `ES512`).
//!
//! Under Coz 1.0, `cad` is the message signed by the algorithm, so ECDSA hashes
//! `cad` with the curve's partner hash (`SHA-256`, `SHA-384`, or `SHA-512`)
//! before ECDSA signing and verification. Signatures use fixed-width `R || S`
//! encoding with mandatory low-S canonicalization (`S <= n / 2`).

use alloc::format;
use alloc::vec::Vec;

use p256::elliptic_curve::Generate;
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{AlgParams, HashAlgorithm, SigAlg, SigningAlgorithm};
use crate::algs::hash::{Sha256, Sha384, Sha512};
use crate::error::{Error, Result};

macro_rules! impl_nist_ecdsa {
    ($name:ident, $doc:literal, $sig_alg:expr, $curve:ident, $hash:ty) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name;

        impl SigningAlgorithm for $name {
            const PARAMS: AlgParams = $sig_alg.params();

            type Hash = $hash;

            fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
                let sk = $curve::ecdsa::SigningKey::generate_from_rng(rng);
                let raw_prv = Zeroizing::new(sk.to_bytes());
                let mut prv = Zeroizing::new(Vec::with_capacity(Self::PARAMS.prv_size));
                prv.extend_from_slice(&raw_prv);
                let vk = $curve::ecdsa::VerifyingKey::from(&sk);
                let point = vk.to_sec1_point(false);
                let pub_bytes = point
                    .as_bytes()
                    .get(1..)
                    .ok_or_else(|| {
                        Error::InvalidKey(format!(
                            "{}: unexpected uncompressed SEC1 point encoding",
                            Self::PARAMS.name
                        ))
                    })?
                    .to_vec();
                Ok((prv, pub_bytes))
            }

            fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
                if prv.len() != Self::PARAMS.prv_size {
                    return Err(Error::InvalidKey(format!(
                        "{}: expected {}-byte prv, got {}",
                        Self::PARAMS.name,
                        Self::PARAMS.prv_size,
                        prv.len()
                    )));
                }
                let sk = $curve::ecdsa::SigningKey::from_slice(prv).map_err(|_| {
                    Error::InvalidKey(format!("{}: invalid private scalar", Self::PARAMS.name))
                })?;
                let vk = $curve::ecdsa::VerifyingKey::from(&sk);
                let point = vk.to_sec1_point(false);
                let pub_bytes = point
                    .as_bytes()
                    .get(1..)
                    .ok_or_else(|| {
                        Error::InvalidKey(format!(
                            "{}: unexpected uncompressed SEC1 point encoding",
                            Self::PARAMS.name
                        ))
                    })?
                    .to_vec();
                Ok(pub_bytes)
            }

            fn check_public(pub_key: &[u8]) -> Result<()> {
                if pub_key.len() != Self::PARAMS.pub_size {
                    return Err(Error::InvalidKey(format!(
                        "{}: expected {}-byte pub, got {}",
                        Self::PARAMS.name,
                        Self::PARAMS.pub_size,
                        pub_key.len()
                    )));
                }
                let mut sec1 = Vec::with_capacity(1 + pub_key.len());
                sec1.push(0x04);
                sec1.extend_from_slice(pub_key);
                $curve::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
                    Error::InvalidKey(format!(
                        "{}: public key is not a valid curve point",
                        Self::PARAMS.name
                    ))
                })?;
                Ok(())
            }

            fn check_private(prv: &[u8]) -> Result<()> {
                if prv.len() != Self::PARAMS.prv_size {
                    return Err(Error::InvalidKey(format!(
                        "{}: expected {}-byte prv, got {}",
                        Self::PARAMS.name,
                        Self::PARAMS.prv_size,
                        prv.len()
                    )));
                }
                $curve::ecdsa::SigningKey::from_slice(prv).map_err(|_| {
                    Error::InvalidKey(format!("{}: invalid private scalar", Self::PARAMS.name))
                })?;
                Ok(())
            }

            fn sign_with_rng<R: Rng + CryptoRng>(
                prv: &[u8],
                cad: &[u8],
                _rng: &mut R,
            ) -> Result<Vec<u8>> {
                use $curve::ecdsa::signature::hazmat::PrehashSigner;

                if prv.len() != Self::PARAMS.prv_size {
                    return Err(Error::InvalidKey(format!(
                        "{}: expected {}-byte prv, got {}",
                        Self::PARAMS.name,
                        Self::PARAMS.prv_size,
                        prv.len()
                    )));
                }
                let sk = $curve::ecdsa::SigningKey::from_slice(prv).map_err(|_| {
                    Error::InvalidKey(format!("{}: invalid private scalar", Self::PARAMS.name))
                })?;
                // Coz 1.0: `cad` is the message, so ECDSA signs H(`cad`).
                let hashed = <Self::Hash as HashAlgorithm>::hash(cad);
                let sig: $curve::ecdsa::Signature = sk.sign_prehash(&hashed).map_err(|_| {
                    Error::InvalidKey(format!("{}: signing failed", Self::PARAMS.name))
                })?;
                // Normalize to canonical low-S (`S <= n / 2`).
                Ok(sig.normalize_s().to_bytes().to_vec())
            }

            fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
                use $curve::ecdsa::signature::hazmat::PrehashVerifier;

                if pub_key.len() != Self::PARAMS.pub_size || sig.len() != Self::PARAMS.sig_size {
                    return false;
                }
                let Ok(sig) = $curve::ecdsa::Signature::from_slice(sig) else {
                    return false;
                };
                // Coz 1.0 rejects high-S signatures (`S > n / 2`).
                if sig.normalize_s() != sig {
                    return false;
                }
                let mut sec1 = Vec::with_capacity(1 + pub_key.len());
                sec1.push(0x04);
                sec1.extend_from_slice(pub_key);
                let Ok(vk) = $curve::ecdsa::VerifyingKey::from_sec1_bytes(&sec1) else {
                    return false;
                };
                // Coz 1.0: `cad` is the message, so ECDSA verifies over H(`cad`).
                let hashed = <Self::Hash as HashAlgorithm>::hash(cad);
                vk.verify_prehash(&hashed, &sig).is_ok()
            }
        }
    };
}

impl_nist_ecdsa!(
    ES256,
    "ES256: ECDSA over NIST P-256 with SHA-256 (Coz 1.0).",
    SigAlg::Es256,
    p256,
    Sha256
);

impl_nist_ecdsa!(
    ES384,
    "ES384: ECDSA over NIST P-384 with SHA-384 (Coz 1.0).",
    SigAlg::Es384,
    p384,
    Sha384
);

impl_nist_ecdsa!(
    ES512,
    "ES512: ECDSA over NIST P-521 with SHA-512 (Coz 1.0).",
    SigAlg::Es512,
    p521,
    Sha512
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::convert::Infallible;

    use rand_core::{TryCryptoRng, TryRng};

    use super::*;
    use crate::ErrorCode;
    use crate::b64;

    struct FixedRng(u8);

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
            for byte in dst {
                self.0 = self.0.wrapping_add(1);
                *byte = if self.0 == 0 { 1 } else { self.0 };
            }
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    const GOLDEN_PUB: &str =
        "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g";
    const GOLDEN_PRV: &str = "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA";
    const GOLDEN_CAD: &str = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU";
    const GOLDEN_SIG_1_0: &str =
        "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA";
    const GOLDEN_SIG_0_8: &str =
        "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg";

    #[test]
    fn golden_es256_coz_1_0_verifies_and_0_8_is_rejected() {
        let pub_k = b64::decode(GOLDEN_PUB).unwrap();
        let prv_k = b64::decode(GOLDEN_PRV).unwrap();
        let cad = b64::decode(GOLDEN_CAD).unwrap();
        let sig_1_0 = b64::decode(GOLDEN_SIG_1_0).unwrap();
        let sig_0_8 = b64::decode(GOLDEN_SIG_0_8).unwrap();

        assert_eq!(ES256::derive_public(&prv_k).unwrap(), pub_k);
        assert!(ES256::check_public(&pub_k).is_ok());
        assert!(ES256::check_private(&prv_k).is_ok());

        // Coz 1.0 signature over H(cad) verifies.
        assert!(ES256::verify(&pub_k, &cad, &sig_1_0));
        // Coz 0.8 signature over raw cad MUST NOT verify.
        assert!(!ES256::verify(&pub_k, &cad, &sig_0_8));

        // Fresh deterministic signature over cad verifies under golden pub.
        let mut rng = FixedRng(1);
        let sig = ES256::sign_with_rng(&prv_k, &cad, &mut rng).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(ES256::verify(&pub_k, &cad, &sig));
    }

    #[test]
    fn all_nist_curves_round_trip_and_reject_high_s_and_bad_keys() {
        macro_rules! check_curve {
            ($alg:ty, $curve:ident) => {{
                let mut rng = FixedRng(7);
                let (prv, pub_k) = <$alg>::generate(&mut rng).unwrap();
                assert_eq!(prv.len(), <$alg>::PARAMS.prv_size);
                assert_eq!(pub_k.len(), <$alg>::PARAMS.pub_size);
                assert_eq!(<$alg>::derive_public(&prv).unwrap(), pub_k);
                assert!(<$alg>::check_public(&pub_k).is_ok());
                assert!(<$alg>::check_private(&prv).is_ok());

                let cad = <$alg as SigningAlgorithm>::Hash::hash(br#"{"alg":"test"}"#);
                let sig = <$alg>::sign_with_rng(&prv, &cad, &mut rng).unwrap();
                assert_eq!(sig.len(), <$alg>::PARAMS.sig_size);
                assert!(<$alg>::verify(&pub_k, &cad, &sig));

                // High-S twin must be rejected.
                let parsed = $curve::ecdsa::Signature::from_slice(&sig).unwrap();
                let (r, s) = parsed.split_scalars();
                let high_s = $curve::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())
                    .unwrap()
                    .to_bytes()
                    .to_vec();
                assert_ne!(high_s, sig);
                assert!(!<$alg>::verify(&pub_k, &cad, &high_s));

                // Zero/invalid private & public keys rejected with ErrorCode::Key.
                let zero_prv = vec![0u8; <$alg>::PARAMS.prv_size];
                assert_eq!(
                    <$alg>::check_private(&zero_prv).unwrap_err().code(),
                    ErrorCode::Key
                );
                assert_eq!(
                    <$alg>::derive_public(&zero_prv).unwrap_err().code(),
                    ErrorCode::Key
                );
                let zero_pub = vec![0u8; <$alg>::PARAMS.pub_size];
                assert_eq!(
                    <$alg>::check_public(&zero_pub).unwrap_err().code(),
                    ErrorCode::Key
                );
            }};
        }

        check_curve!(ES256, p256);
        check_curve!(ES384, p384);
        check_curve!(ES512, p521);
    }
}
