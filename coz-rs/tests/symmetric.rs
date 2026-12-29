//! Comprehensive Coz 1.0 symmetric signing conformance and property tests.
//!
//! Covers every case in `Cyphrme/Coz/symmetric_test.go` plus Coz 1.0 edge
//! cases for BOTH the strongly-typed [`SymmetricKey<S>`] API and wire [`Key`]
//! via [`Registry::register_sym`], using realistic downstream `HS256`, `HS512`,
//! and `TEST-HS256` implementations (none of which are registered in
//! [`Registry::standard`]).

#![cfg(feature = "symmetric")]

#[cfg(feature = "sha2")]
mod sha2_suite {
    use coz_rs::alg::{
        AlgParams, AlgUse, Curve, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm,
        MIN_SYM_PRV_SIZE, Registry, SymmetricAlgorithm,
    };
    use coz_rs::coz::{Coz, DEFAULT_MAX_RVK_SIZE, Pay};
    use coz_rs::key::{Key, Thumbprint};
    use coz_rs::symmetric::{SymmetricKey, compute_symmetric_thumbprint};
    use coz_rs::{ErrorCode, NonEmptyB64, Sha256, Sha512, Timestamp, b64};
    use rand_core::{TryCryptoRng, TryRng};

    // ========================================================================
    // Deterministic test CSPRNG
    // ========================================================================

    struct DeterministicTestRng(u64);

    impl DeterministicTestRng {
        const fn new(seed: u64) -> Self {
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

    // ========================================================================
    // Realistic downstream SymmetricAlgorithm implementations (test-only)
    // ========================================================================

    struct Hs256;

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
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    struct Hs512;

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
            <Sha512 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    /// Exact algorithm name and custom taxonomy from `Cyphrme/Coz/symmetric_test.go`.
    struct TestHs256;

    impl SymmetricAlgorithm for TestHs256 {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-HS256",
            GenAlg::Custom("TestHMAC"),
            FamAlg::Custom("TestFam"),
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
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    /// Invalid symmetric algorithm with `prv_size = 15 < MIN_SYM_PRV_SIZE`
    /// (matches `TEST-SHORT` in `Cyphrme/Coz/symmetric_test.go`).
    struct TestShortPrv;

    impl SymmetricAlgorithm for TestShortPrv {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-SHORT",
            GenAlg::Custom("TestHMAC"),
            FamAlg::Custom("TestFam"),
            "SHA-256",
            32,
            15,
            32,
        );
        type Hash = Sha256;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    /// Invalid symmetric algorithm with `sig_size = 0`.
    struct ZeroSigSym;

    impl SymmetricAlgorithm for ZeroSigSym {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-ZEROSIG",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            32,
            32,
            0,
        );
        type Hash = Sha256;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(_prv: &[u8], _cad: &[u8], _sig: &[u8]) -> bool {
            false
        }
    }

    /// Invalid symmetric algorithm with non-zero `pub_size`.
    struct NonZeroPubSym;

    impl SymmetricAlgorithm for NonZeroPubSym {
        const PARAMS: AlgParams = AlgParams {
            pub_size: 32,
            pub_size_b64: 43,
            ..AlgParams::symmetric(
                "TEST-WITHPUB",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-256",
                32,
                32,
                32,
            )
        };
        type Hash = Sha256;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(_prv: &[u8], _cad: &[u8], _sig: &[u8]) -> bool {
            false
        }
    }

    /// Non-HMAC hash for testing registration rejection.
    struct NoHmacHash;

    impl HashAlgorithm for NoHmacHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "TEST-NOHMAC-HASH",
            GenAlg::Custom("TestGen"),
            FamAlg::Custom("TestFam"),
            32,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            Sha256::hash(data)
        }
    }

    impl HmacHashAlgorithm for NoHmacHash {
        fn hmac(key: &[u8], data: &[u8]) -> coz_rs::Result<Vec<u8>> {
            Sha256::hmac(key, data)
        }
    }

    struct NonHmacBackedSym;

    impl SymmetricAlgorithm for NonHmacBackedSym {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-NOHMAC-SYM",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "TEST-NOHMAC-HASH",
            32,
            32,
            32,
        );
        type Hash = NoHmacHash;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    struct QuotedNameSym;

    impl SymmetricAlgorithm for QuotedNameSym {
        const PARAMS: AlgParams = AlgParams::symmetric(
            r#"HS"256\X"#,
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
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    struct Utf8NameSym;

    impl SymmetricAlgorithm for Utf8NameSym {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "HS256-é",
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
            <Sha256 as HmacHashAlgorithm>::verify_hmac(prv, cad, sig)
        }
    }

    macro_rules! def_bad_sym {
        ($ident:ident, $params:expr) => {
            struct $ident;
            impl SymmetricAlgorithm for $ident {
                const PARAMS: AlgParams = $params;
                type Hash = Sha256;

                fn sign(_prv: &[u8], _cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
                    Ok(vec![0u8; 32])
                }

                fn verify(_prv: &[u8], _cad: &[u8], _sig: &[u8]) -> bool {
                    false
                }
            }
        };
    }

    def_bad_sym!(
        EmptyNameSym,
        AlgParams::symmetric("", GenAlg::Hmac, FamAlg::Symmetric, "SHA-256", 32, 32, 32)
    );
    def_bad_sym!(
        ColonNameSym,
        AlgParams::symmetric(
            "HS:256",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            32,
            32,
            32
        )
    );
    def_bad_sym!(
        CozNameSym,
        AlgParams::symmetric(
            "coz",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            32,
            32,
            32
        )
    );
    def_bad_sym!(
        UnknownPrefixSym,
        AlgParams::symmetric(
            "UnknownSym",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            32,
            32,
            32
        )
    );
    def_bad_sym!(
        MismatchedHashNameSym,
        AlgParams::symmetric(
            "HS256-BADHASH",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-512",
            32,
            32,
            32
        )
    );
    def_bad_sym!(
        MismatchedHashSizeSym,
        AlgParams::symmetric(
            "HS256-BADHSIZE",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            64,
            32,
            32
        )
    );
    def_bad_sym!(
        WrongUseSym,
        AlgParams {
            use_kind: AlgUse::Hsh,
            ..AlgParams::symmetric(
                "HS256-BADUSE",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-256",
                32,
                32,
                32
            )
        }
    );
    def_bad_sym!(
        WithCurveSym,
        AlgParams {
            curve: Some(Curve::P256),
            ..AlgParams::symmetric(
                "HS256-CURVE",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-256",
                32,
                32,
                32
            )
        }
    );
    def_bad_sym!(
        BadB64LenSym,
        AlgParams {
            prv_size_b64: 99,
            ..AlgParams::symmetric(
                "HS256-BADB64",
                GenAlg::Hmac,
                FamAlg::Symmetric,
                "SHA-256",
                32,
                32,
                32
            )
        }
    );

    fn registry_with_sym() -> Registry {
        let mut reg = Registry::standard();
        reg.register_sym::<Hs256>().unwrap();
        reg.register_sym::<Hs512>().unwrap();
        reg.register_sym::<TestHs256>().unwrap();
        reg
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // ========================================================================
    // 1. Standard registry contains NO built-in symmetric algorithms
    // ========================================================================

    #[test]
    fn standard_registry_has_no_builtin_symmetric_algs() {
        let reg = Registry::standard();
        assert_eq!(reg.sym_names().count(), 0);
        assert!(!reg.is_symmetric("HS256"));
        assert!(!reg.is_symmetric("HS512"));
        assert!(reg.sym("HS256").is_none());
        assert!(reg.sym("HS512").is_none());
    }

    // ========================================================================
    // 2. Byte-for-byte RFC 2104 / Go thumbprint & full Coz sign vectors
    // ========================================================================

    #[test]
    fn symmetric_thumbprints_match_rfc2104_vectors_byte_for_byte() {
        let reg = registry_with_sym();

        // HS256 with key = 0x0b * 32
        let k256_0b = [0x0bu8; 32];
        let want_256_0b_hex = "55e063e25d48f5dd4af3fc31f85f5afb08a7371328fc52fadf9d5569a23cd61a";
        let want_256_0b_b64 = "VeBj4l1I9d1K8_wx-F9a-winNxMo_FL6351VaaI81ho";

        let tmb_fn = compute_symmetric_thumbprint::<Hs256>(&k256_0b).unwrap();
        assert_eq!(tmb_fn.as_bytes(), decode_hex(want_256_0b_hex).as_slice());
        assert_eq!(tmb_fn.to_b64(), want_256_0b_b64);

        let typed = SymmetricKey::<Hs256>::from_bytes(k256_0b).unwrap();
        assert_eq!(typed.thumbprint(), &tmb_fn);
        assert_eq!(typed.to_wire_key().thumbprint(&reg).unwrap(), tmb_fn);

        // HS256 with key = 0x00..0x1f
        let k256_seq: Vec<u8> = (0u8..32).collect();
        let want_256_seq_hex = "628b2d31b61399fb47f4acb19a1a2c5ad6ebb0a3577fd4fdea7483cb69f19e7b";
        let want_256_seq_b64 = "YostMbYTmftH9KyxmhosWtbrsKNXf9T96nSDy2nxnns";

        let typed_seq = SymmetricKey::<Hs256>::from_bytes(k256_seq.clone()).unwrap();
        assert_eq!(
            typed_seq.thumbprint().as_bytes(),
            decode_hex(want_256_seq_hex).as_slice()
        );
        assert_eq!(typed_seq.thumbprint().to_b64(), want_256_seq_b64);
        assert_eq!(
            typed_seq.to_wire_key().thumbprint(&reg).unwrap().to_b64(),
            want_256_seq_b64
        );

        // HS512 with key = 0x0b * 64
        let k512_0b = [0x0bu8; 64];
        let want_512_0b_hex = "90db9974e1d1a77dc0df2e04fbd3565b5c9e2f53b6f15e26ee61b5c9c537f390c4735d265a2bb6bf9bd30398e69946ce91e822b40dd56eff94c2ed37768a2d84";
        let want_512_0b_b64 = "kNuZdOHRp33A3y4E-9NWW1yeL1O28V4m7mG1ycU385DEc10mWiu2v5vTA5jmmUbOkegitA3Vbv-Uwu03doothA";

        let typed_512 = SymmetricKey::<Hs512>::from_bytes(k512_0b).unwrap();
        assert_eq!(
            typed_512.thumbprint().as_bytes(),
            decode_hex(want_512_0b_hex).as_slice()
        );
        assert_eq!(typed_512.thumbprint().to_b64(), want_512_0b_b64);
        assert_eq!(
            typed_512.to_wire_key().thumbprint(&reg).unwrap().to_b64(),
            want_512_0b_b64
        );

        // TEST-HS256 (exact Go symmetric_test.go alg name) with key = 0x00..0x1f
        let want_test_b64 = "u5lAG4A39jYCYxpMpWnj8ODKLh7r7ZA3vxFfjjq_67k";
        let typed_test = SymmetricKey::<TestHs256>::from_bytes(k256_seq).unwrap();
        assert_eq!(typed_test.thumbprint().to_b64(), want_test_b64);
        assert_eq!(
            typed_test.to_wire_key().thumbprint(&reg).unwrap().to_b64(),
            want_test_b64
        );
    }

    #[test]
    fn thumbprint_json_escapes_alg_name() {
        let mut reg = Registry::standard();
        reg.register_sym::<QuotedNameSym>().unwrap();

        let prv = [0x42u8; 32];
        let expected_input = br#"{"alg":"HS\"256\\X"}"#;
        let expected_mac = <Sha256 as HmacHashAlgorithm>::hmac(&prv, expected_input).unwrap();

        let typed = SymmetricKey::<QuotedNameSym>::from_bytes(prv).unwrap();
        assert_eq!(typed.thumbprint().as_bytes(), expected_mac.as_slice());
        assert_eq!(
            typed.to_wire_key().thumbprint(&reg).unwrap().as_bytes(),
            expected_mac.as_slice()
        );

        // Non-ASCII UTF-8 alg name ("HS256-é"): identical thumbprints & sign/verify parity
        let mut utf8_reg = Registry::standard();
        utf8_reg.register_sym::<Utf8NameSym>().unwrap();
        let utf8_expected =
            <Sha256 as HmacHashAlgorithm>::hmac(&prv, r#"{"alg":"HS256-é"}"#.as_bytes()).unwrap();
        let utf8_typed = SymmetricKey::<Utf8NameSym>::from_bytes(prv).unwrap();
        assert_eq!(utf8_typed.thumbprint().as_bytes(), utf8_expected.as_slice());
        let utf8_wire = utf8_typed.to_wire_key();
        assert_eq!(
            utf8_wire.thumbprint(&utf8_reg).unwrap().as_bytes(),
            utf8_expected.as_slice()
        );
        let mut utf8_pay = Pay::new();
        utf8_pay.alg = Some("HS256-é".into());
        utf8_pay.tmb = Some(utf8_typed.thumbprint().clone());
        let utf8_coz = utf8_typed.sign_pay_raw(&utf8_pay).unwrap();
        assert!(utf8_typed.verify_coz(&utf8_coz).unwrap());
        assert!(utf8_wire.verify_coz(&utf8_coz, &utf8_reg).unwrap());
    }

    #[test]
    fn compute_symmetric_thumbprint_rejects_invalid_alg_names_and_params() {
        let prv = [0x22u8; 32];

        assert_eq!(
            compute_symmetric_thumbprint::<EmptyNameSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::Empty
        );
        assert_eq!(
            compute_symmetric_thumbprint::<ColonNameSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<CozNameSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<UnknownPrefixSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<MismatchedHashNameSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<MismatchedHashSizeSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<WrongUseSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<WithCurveSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<NonZeroPubSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            compute_symmetric_thumbprint::<BadB64LenSym>(&prv)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
    }

    #[test]
    fn full_hs256_sign_vector_matches_independent_rfc2104_computation() {
        let reg = registry_with_sym();
        let prv: Vec<u8> = (0u8..32).collect();
        let typed = SymmetricKey::<Hs256>::from_bytes(prv).unwrap();

        let mut pay = Pay::new();
        pay.alg = Some("HS256".into());
        pay.now = Some(1_623_132_000);
        pay.tmb = Some(typed.thumbprint().clone());
        pay.typ = Some("cyphr.me/msg/create".into());

        let mut coz_typed = typed.sign_pay_raw(&pay).unwrap();
        assert_eq!(
            coz_typed.pay.as_deref().unwrap(),
            br#"{"alg":"HS256","now":1623132000,"tmb":"YostMbYTmftH9KyxmhosWtbrsKNXf9T96nSDy2nxnns","typ":"cyphr.me/msg/create"}"#
        );
        assert_eq!(
            coz_typed.sig.as_ref().unwrap().encode(),
            "AmzU-mFW67vaKJRXkwzHS8xn0n81wvggE4PoxjAG9sU"
        );

        coz_typed.apply_meta(&reg).unwrap();
        assert_eq!(
            coz_typed.cad.as_ref().unwrap().encode(),
            "5IMtzPpGNjviHeq8LA1dM1SWVnN0LCfBk_ciKCqR2uE"
        );
        assert_eq!(
            coz_typed.czd.as_ref().unwrap().encode(),
            "ihs6qxvkZ0OojaDUzlrQulL774-jT4vf8GClTWnnbTs"
        );

        assert!(typed.verify_coz(&coz_typed).unwrap());

        let wire = typed.to_wire_key();
        let mut rng = DeterministicTestRng::new(1);
        let coz_wire = wire.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();
        assert_eq!(coz_wire.pay, coz_typed.pay);
        assert_eq!(coz_wire.sig, coz_typed.sig);
        assert!(wire.verify_coz(&coz_typed, &reg).unwrap());
        assert!(typed.verify_coz(&coz_wire).unwrap());
    }

    // ========================================================================
    // 3. Registry params, registration rejection, and prv < 16 enforcement
    // ========================================================================

    #[test]
    fn registry_params_and_registration_invariants() {
        let mut reg = registry_with_sym();

        // Exact param assertions matching Go `TestSymKey`.
        let p = reg.params("TEST-HS256").unwrap();
        assert!(p.is_symmetric);
        assert_eq!(p.use_kind, AlgUse::Sig);
        assert_eq!(p.pub_size, 0);
        assert_eq!(p.pub_size_b64, 0);
        assert_eq!(p.prv_size, 32);
        assert_eq!(p.sig_size, 32);
        assert_eq!(p.hash, "SHA-256");
        assert_eq!(p.hash_size, 32);
        assert_eq!(p.family, FamAlg::Custom("TestFam"));
        assert_eq!(p.genus, GenAlg::Custom("TestHMAC"));
        assert!(reg.is_symmetric("TEST-HS256"));
        assert!(reg.is_symmetric("HS256"));
        assert!(reg.is_symmetric("HS512"));

        let p512 = reg.params("HS512").unwrap();
        assert!(p512.is_symmetric);
        assert_eq!(p512.pub_size, 0);
        assert_eq!(p512.prv_size, 64);
        assert_eq!(p512.sig_size, 64);
        assert_eq!(p512.hash, "SHA-512");
        assert_eq!(p512.hash_size, 64);

        // prv_size < 16 rejected at registration (`ErrorCode::UnknownAlg`).
        assert_eq!(MIN_SYM_PRV_SIZE, 16);
        assert_eq!(
            reg.register_sym::<TestShortPrv>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Zero sig_size rejected.
        assert_eq!(
            reg.register_sym::<ZeroSigSym>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Non-zero pub_size rejected.
        assert_eq!(
            reg.register_sym::<NonZeroPubSym>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Duplicate registration rejected.
        assert_eq!(
            reg.register_sym::<Hs256>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Unregistered hash rejected.
        let mut empty = Registry::new();
        assert_eq!(
            empty.register_sym::<Hs256>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Hash registered without HMAC support rejected.
        empty.register_hash::<NoHmacHash>().unwrap();
        assert_eq!(
            empty.register_sym::<NonHmacBackedSym>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
    }

    #[test]
    fn short_and_wrong_length_prv_rejected_at_construction() {
        let reg = registry_with_sym();

        for bad_len in [0usize, 1, 15, 16, 31, 33, 64] {
            let prv = vec![0xabu8; bad_len];
            assert_eq!(
                SymmetricKey::<Hs256>::from_bytes(prv.clone())
                    .unwrap_err()
                    .code(),
                ErrorCode::Key,
                "Hs256 must reject prv len {bad_len}"
            );
            assert_eq!(
                compute_symmetric_thumbprint::<Hs256>(&prv)
                    .unwrap_err()
                    .code(),
                ErrorCode::Key,
                "compute_symmetric_thumbprint must reject prv len {bad_len}"
            );
        }

        // Direct runtime defense-in-depth check on < 16 bytes even when matching TestShortPrv's prv_size.
        assert_eq!(
            compute_symmetric_thumbprint::<TestShortPrv>(&[0x11u8; 15])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );

        // HS512 rejects 15-byte and 32-byte keys.
        assert_eq!(
            SymmetricKey::<Hs512>::from_bytes([0x11u8; 15])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            SymmetricKey::<Hs512>::from_bytes([0x11u8; 32])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );

        // Wire Key rejects 15-byte prv everywhere.
        let mut wire = Key {
            alg: Some("HS256".into()),
            prv: Some(vec![0x11u8; 15].into()),
            ..Key::default()
        };
        assert_eq!(wire.thumbprint(&reg).unwrap_err().code(), ErrorCode::Key);
        assert_eq!(wire.consistent(&reg).unwrap_err().code(), ErrorCode::Key);
        let mut rng = DeterministicTestRng::new(2);
        assert_eq!(
            wire.sign_with_rng(b"cad", &reg, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        let short_json = format!(
            r#"{{"alg":"HS256","prv":"{}"}}"#,
            b64::encode(&[0x11u8; 15])
        );
        assert_eq!(
            Key::from_json_bytes(short_json.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }

    // ========================================================================
    // 4. Wire Key `pub` rejection & `Consistent` matrix
    // ========================================================================

    #[test]
    fn wire_key_with_pub_rejected_on_all_symmetric_operations() {
        let reg = registry_with_sym();
        let mut rng = DeterministicTestRng::new(10);
        let valid = Key::generate_with_rng("HS256", None, &reg, &mut rng).unwrap();
        let mut pay = Pay::new();
        pay.alg = Some("HS256".into());
        pay.tmb = valid.tmb.clone();
        let coz = valid.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();

        let mut bad = valid.clone();
        bad.pub_key = Some(vec![1u8]);

        // 1. Thumbprint & refresh_thumbprint (clears tmb on error)
        assert_eq!(bad.thumbprint(&reg).unwrap_err().code(), ErrorCode::Key);
        let mut bad_refresh = bad.clone();
        assert_eq!(
            bad_refresh.refresh_thumbprint(&reg).unwrap_err().code(),
            ErrorCode::Key
        );
        assert!(bad_refresh.tmb.is_none());

        // 2. Consistent (atomic — leaves bad unchanged)
        let snapshot = bad.clone();
        assert_eq!(bad.consistent(&reg).unwrap_err().code(), ErrorCode::Key);
        assert_eq!(bad, snapshot);

        // 3. JSON parse via Key::from_json_bytes
        let bad_json = bad.to_json_bytes().unwrap();
        assert_eq!(
            Key::from_json_bytes(&bad_json, &reg).unwrap_err().code(),
            ErrorCode::Key
        );

        // 4. Embedded in Coz JSON envelope via Coz::from_json_bytes
        let bad_coz_json = format!(
            r#"{{"pay":{{}},"key":{}}}"#,
            core::str::from_utf8(&bad_json).unwrap()
        );
        assert_eq!(
            Coz::from_json_bytes(bad_coz_json.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );

        // 5. Raw Sign & Verify
        assert_eq!(
            bad.sign_with_rng(b"123", &reg, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert!(!bad.verify(b"123", coz.sig.as_ref().unwrap().as_bytes(), &reg));

        // 6. VerifyCoz
        assert_eq!(
            bad.verify_coz(&coz, &reg).unwrap_err().code(),
            ErrorCode::Key
        );

        // 7. Valid self-check
        assert!(!bad.valid(&reg));

        // 8. Lifting into SymmetricKey<Hs256>
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&bad)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }

    #[test]
    fn symmetric_wire_key_consistent_matrix_hs256_and_hs512() {
        let reg = registry_with_sym();
        let mut rng = DeterministicTestRng::new(20);

        for (alg, hash_len) in [("HS256", 32usize), ("HS512", 64usize)] {
            let full = Key::generate_with_rng(alg, None, &reg, &mut rng).unwrap();
            assert!(full.pub_key.is_none());
            assert!(full.valid(&reg));

            // 1. prv + matching tmb -> Ok
            let mut k1 = full.clone();
            k1.consistent(&reg).unwrap();
            assert_eq!(k1.tmb, full.tmb);

            // 2. prv-only -> Ok and populates tmb
            let mut k2 = Key {
                alg: Some(alg.into()),
                prv: full.prv.clone(),
                ..Key::default()
            };
            k2.consistent(&reg).unwrap();
            assert_eq!(k2.tmb, full.tmb);

            // Round-trip JSON for prv-only also populates tmb.
            let prv_only_json = format!(
                r#"{{"alg":"{alg}","prv":"{}"}}"#,
                b64::encode(full.prv.as_deref().unwrap())
            );
            let parsed_prv_only = Key::from_json_bytes(prv_only_json.as_bytes(), &reg).unwrap();
            assert_eq!(parsed_prv_only.tmb, full.tmb);

            // 3. tmb-only with exact hash length -> Ok
            let mut k3 = Key {
                alg: Some(alg.into()),
                tmb: full.tmb.clone(),
                ..Key::default()
            };
            k3.consistent(&reg).unwrap();
            assert!(!k3.valid(&reg));
            let tmb_only_json = k3.to_json_bytes().unwrap();
            let parsed_tmb_only = Key::from_json_bytes(&tmb_only_json, &reg).unwrap();
            assert_eq!(parsed_tmb_only.tmb, full.tmb);

            // 4. tmb-only with wrong hash length -> ErrorCode::Key
            let mut k4 = Key {
                alg: Some(alg.into()),
                tmb: Some(Thumbprint::from_bytes(vec![1u8; hash_len - 1])),
                ..Key::default()
            };
            assert_eq!(k4.consistent(&reg).unwrap_err().code(), ErrorCode::Key);

            // 5. prv + wrong tmb -> ErrorCode::TmbMismatch (atomic: tmb unchanged)
            let wrong_tmb = Thumbprint::from_bytes(vec![0x99u8; hash_len]);
            let mut k5 = full.clone();
            k5.tmb = Some(wrong_tmb.clone());
            assert_eq!(
                k5.consistent(&reg).unwrap_err().code(),
                ErrorCode::TmbMismatch
            );
            assert_eq!(k5.tmb, Some(wrong_tmb));

            // 6. Empty `{alg}` (neither prv nor tmb) -> ErrorCode::Key
            let mut k6 = Key {
                alg: Some(alg.into()),
                ..Key::default()
            };
            assert_eq!(k6.consistent(&reg).unwrap_err().code(), ErrorCode::Key);
            let empty_json = format!(r#"{{"alg":"{alg}"}}"#);
            assert_eq!(
                Key::from_json_bytes(empty_json.as_bytes(), &reg)
                    .unwrap_err()
                    .code(),
                ErrorCode::Key
            );

            // 7. Full key JSON round-trip preserves exact tmb and has no pub
            let json = full.to_json_bytes().unwrap();
            assert!(!json.windows(5).any(|w| w == br#""pub""#));
            let round = Key::from_json_bytes(&json, &reg).unwrap();
            assert_eq!(round, full);
        }
    }

    // ========================================================================
    // 5. SignPay / SignPayRaw / SignPayJSON / SignCoz / VerifyCoz
    // ========================================================================

    #[test]
    fn typed_and_wire_sign_verify_contextual_and_mismatches() {
        let reg = registry_with_sym();
        let mut rng = DeterministicTestRng::new(30);

        macro_rules! check_suite {
            ($alg_ty:ty, $other_alg_name:literal) => {{
                let key = SymmetricKey::<$alg_ty>::generate_with_rng(&mut rng).unwrap();
                let other = SymmetricKey::<$alg_ty>::generate_with_rng(&mut rng).unwrap();
                let wire = key.to_wire_key();
                let other_wire = other.to_wire_key();

                // Full payload with alg + tmb + typ
                let mut pay = Pay::new();
                pay.alg = Some(key.algorithm().into());
                pay.tmb = Some(key.thumbprint().clone());
                pay.typ = Some("cyphr.me/msg/create".into());
                pay.now = Some(1_623_132_000);

                let coz = key.sign_pay_raw(&pay).unwrap();
                assert!(key.verify_coz(&coz).unwrap());
                assert!(wire.verify_coz(&coz, &reg).unwrap());

                // Verify with matching cad and czd populated
                let mut with_meta = coz.clone();
                with_meta.apply_meta(&reg).unwrap();
                assert!(key.verify_coz(&with_meta).unwrap());
                assert!(wire.verify_coz(&with_meta, &reg).unwrap());

                // Wrong key on pay with tmb -> TmbMismatch
                assert_eq!(
                    other.verify_coz(&coz).unwrap_err().code(),
                    ErrorCode::TmbMismatch
                );
                assert_eq!(
                    other_wire.verify_coz(&coz, &reg).unwrap_err().code(),
                    ErrorCode::TmbMismatch
                );

                // Contextual payload (no alg, no tmb)
                let mut ctx_pay = Pay::new();
                ctx_pay.msg = Some("contextual symmetric coz".into());
                let ctx_coz = key.sign_pay_raw(&ctx_pay).unwrap();
                assert!(key.verify_coz(&ctx_coz).unwrap());
                assert!(wire.verify_coz(&ctx_coz, &reg).unwrap());
                // Wrong key on contextual payload -> Ok(false)
                assert!(!other.verify_coz(&ctx_coz).unwrap());
                assert!(!other_wire.verify_coz(&ctx_coz, &reg).unwrap());

                // Tampered signature -> Ok(false)
                let mut tampered = coz.clone();
                let mut sig_bytes = tampered.sig.as_ref().unwrap().as_bytes().to_vec();
                sig_bytes[0] ^= 1;
                tampered.sig = Some(NonEmptyB64::new(sig_bytes).unwrap());
                assert!(!key.verify_coz(&tampered).unwrap());
                assert!(!wire.verify_coz(&tampered, &reg).unwrap());

                // Wrong-length signature -> Ok(false)
                let mut short_sig = coz.clone();
                short_sig.sig = Some(NonEmptyB64::new(vec![1u8; 5]).unwrap());
                assert!(!key.verify_coz(&short_sig).unwrap());
                assert!(!wire.verify_coz(&short_sig, &reg).unwrap());

                // Missing signature -> Ok(false)
                let mut no_sig = coz.clone();
                no_sig.sig = None;
                assert!(!key.verify_coz(&no_sig).unwrap());
                assert!(!wire.verify_coz(&no_sig, &reg).unwrap());

                // Missing pay -> MissingPay
                let empty_coz = Coz::default();
                assert_eq!(
                    key.verify_coz(&empty_coz).unwrap_err().code(),
                    ErrorCode::MissingPay
                );

                // pay.alg mismatch on verify and sign
                let mut bad_alg_pay = Pay::new();
                bad_alg_pay.alg = Some($other_alg_name.into());
                assert_eq!(
                    key.sign_pay_raw(&bad_alg_pay).unwrap_err().code(),
                    ErrorCode::AlgMismatch
                );
                let bad_alg_coz = Coz {
                    pay: Some(bad_alg_pay.to_json_bytes().unwrap()),
                    sig: coz.sig.clone(),
                    ..Coz::default()
                };
                assert_eq!(
                    key.verify_coz(&bad_alg_coz).unwrap_err().code(),
                    ErrorCode::AlgMismatch
                );
                assert_eq!(
                    wire.verify_coz(&bad_alg_coz, &reg).unwrap_err().code(),
                    ErrorCode::AlgMismatch
                );

                // pay.tmb mismatch on sign
                let mut bad_tmb_pay = Pay::new();
                bad_tmb_pay.tmb = Some(other.thumbprint().clone());
                assert_eq!(
                    key.sign_pay_raw(&bad_tmb_pay).unwrap_err().code(),
                    ErrorCode::TmbMismatch
                );

                // cad mismatch on verify
                let mut bad_cad = with_meta.clone();
                bad_cad.cad = Some(NonEmptyB64::new(vec![0xffu8; 32]).unwrap());
                assert_eq!(
                    key.verify_coz(&bad_cad).unwrap_err().code(),
                    ErrorCode::CadMismatch
                );
                assert_eq!(
                    wire.verify_coz(&bad_cad, &reg).unwrap_err().code(),
                    ErrorCode::CadMismatch
                );

                // czd mismatch on verify
                let mut bad_czd = with_meta.clone();
                bad_czd.czd = Some(NonEmptyB64::new(vec![0xeeu8; 32]).unwrap());
                assert_eq!(
                    key.verify_coz(&bad_czd).unwrap_err().code(),
                    ErrorCode::CzdMismatch
                );
                assert_eq!(
                    wire.verify_coz(&bad_czd, &reg).unwrap_err().code(),
                    ErrorCode::CzdMismatch
                );

                // Oversized revoke payload (> DEFAULT_MAX_RVK_SIZE) rejected by signing
                // and by verify_coz unless max_rvk_size == 0.
                let big_msg = "x".repeat(DEFAULT_MAX_RVK_SIZE + 10);
                let mut big_rvk = Pay::new();
                big_rvk.alg = Some(key.algorithm().into());
                big_rvk.rvk = Some(1_700_000_000);
                big_rvk.msg = Some(big_msg);
                assert_eq!(
                    key.sign_pay_raw(&big_rvk).unwrap_err().code(),
                    ErrorCode::RevokeSize
                );
                let big_pay_bytes = big_rvk.to_json_bytes().unwrap();
                let big_cad =
                    <<$alg_ty as SymmetricAlgorithm>::Hash as HashAlgorithm>::hash(&big_pay_bytes);
                let big_sig = key.sign(&big_cad).unwrap();
                let big_coz = Coz {
                    pay: Some(big_pay_bytes),
                    sig: Some(NonEmptyB64::new(big_sig).unwrap()),
                    ..Coz::default()
                };
                assert_eq!(
                    key.verify_coz(&big_coz).unwrap_err().code(),
                    ErrorCode::RevokeSize
                );
                assert!(key.verify_coz_with_max_rvk(&big_coz, 0).unwrap());
            }};
        }

        check_suite!(Hs256, "HS512");
        check_suite!(Hs512, "HS256");
    }

    #[test]
    fn sign_pay_at_and_sign_pay_json_now_semantics_and_raw_preservation() {
        let mut rng = DeterministicTestRng::new(40);
        let key = SymmetricKey::<Hs256>::generate_with_rng(&mut rng).unwrap();
        let ts = Timestamp::new(1_700_000_123).unwrap();

        // 1. Non-zero `pay.now` updated by sign_pay_at
        let mut p1 = Pay::new();
        p1.alg = Some("HS256".into());
        p1.now = Some(100);
        let coz1 = key.sign_pay_at(&mut p1, ts).unwrap();
        assert_eq!(p1.now, Some(1_700_000_123));
        assert!(key.verify_coz(&coz1).unwrap());
        let parsed1 = Pay::from_json_bytes(coz1.pay.as_deref().unwrap()).unwrap();
        assert_eq!(parsed1.now, Some(1_700_000_123));

        // 2. Zero `pay.now` left at 0; `None` left as `None`
        let mut p_zero = Pay::new();
        p_zero.now = Some(0);
        let coz_zero = key.sign_pay_at(&mut p_zero, ts).unwrap();
        assert_eq!(p_zero.now, Some(0));
        assert!(key.verify_coz(&coz_zero).unwrap());

        let mut p_none = Pay::new();
        p_none.msg = Some("no now".into());
        let coz_none = key.sign_pay_at(&mut p_none, ts).unwrap();
        assert_eq!(p_none.now, None);
        assert!(key.verify_coz(&coz_none).unwrap());

        // 3. On error (e.g. alg mismatch), `pay.now` is left unchanged
        let mut p_err = Pay::new();
        p_err.alg = Some("HS512".into());
        p_err.now = Some(42);
        assert_eq!(
            key.sign_pay_at(&mut p_err, ts).unwrap_err().code(),
            ErrorCode::AlgMismatch
        );
        assert_eq!(p_err.now, Some(42));

        // 4. sign_pay_json_raw preserves exact raw spellings AND non-zero `now`
        let raw_json = br#"{"msg":"\u0041","now":555,"sci":1e2,"flt":1.0}"#;
        let coz_raw = key.sign_pay_json_raw(raw_json).unwrap();
        assert_eq!(coz_raw.pay.as_deref().unwrap(), raw_json);
        assert!(key.verify_coz(&coz_raw).unwrap());

        // 5. sign_pay_json_at updates non-zero `now` while preserving custom raw spellings
        let coz_upd = key.sign_pay_json_at(raw_json, ts).unwrap();
        let upd_str = core::str::from_utf8(coz_upd.pay.as_deref().unwrap()).unwrap();
        assert!(upd_str.contains(r#""now":1700000123"#));
        assert!(upd_str.contains(r#""sci":1e2"#));
        assert!(upd_str.contains(r#""flt":1.0"#));
        assert!(key.verify_coz(&coz_upd).unwrap());

        // 6. sign_pay_json_at with absent `now` preserves exact bytes (including `\u0041`)
        let raw_no_now = br#"{"msg":"\u0041","sci":1e2}"#;
        let coz_no_now = key.sign_pay_json_at(raw_no_now, ts).unwrap();
        assert_eq!(coz_no_now.pay.as_deref().unwrap(), raw_no_now);
        assert!(key.verify_coz(&coz_no_now).unwrap());

        // 7. sign_coz_at signs in place
        let mut coz_in_place = Coz {
            pay: Some(raw_json.to_vec()),
            ..Coz::default()
        };
        key.sign_coz_at(&mut coz_in_place, ts).unwrap();
        assert!(coz_in_place.sig.is_some());
        assert!(key.verify_coz(&coz_in_place).unwrap());
    }

    // ========================================================================
    // 6. Revocation (no `pub`, `revoke_with_key`, re-revoke, blocks signing)
    // ========================================================================

    #[test]
    fn symmetric_revocation_typed_and_wire() {
        let reg = registry_with_sym();
        let mut rng = DeterministicTestRng::new(50);

        // --- Typed SymmetricKey<Hs256> ---
        let mut key = SymmetricKey::<Hs256>::generate_with_rng(&mut rng).unwrap();
        assert!(!key.is_revoked());
        assert_eq!(key.rvk(), None);

        // rvk == 0 rejected with ErrorCode::Timestamp; key remains active.
        assert_eq!(
            key.revoke_with_timestamp(Timestamp::ZERO)
                .unwrap_err()
                .code(),
            ErrorCode::Timestamp
        );
        assert!(!key.is_revoked());
        assert_eq!(
            key.mark_revoked(Timestamp::ZERO).unwrap_err().code(),
            ErrorCode::Timestamp
        );

        let ts1 = Timestamp::new(1_700_000_001).unwrap();
        let rvk1 = key.revoke_with_timestamp(ts1).unwrap();
        assert!(key.is_revoked());
        assert_eq!(key.rvk(), Some(ts1));

        // Revoke pay MUST NOT contain "pub".
        let rvk_pay_bytes = rvk1.pay.as_deref().unwrap();
        assert!(!rvk_pay_bytes.windows(5).any(|w| w == br#""pub""#));
        let parsed_rvk = Pay::from_json_bytes(rvk_pay_bytes).unwrap();
        assert_eq!(parsed_rvk.alg.as_deref(), Some("HS256"));
        assert_eq!(parsed_rvk.now, Some(1_700_000_001));
        assert_eq!(parsed_rvk.rvk, Some(1_700_000_001));
        assert_eq!(parsed_rvk.tmb.as_ref(), Some(key.thumbprint()));

        // Fresh holder verifies the revoke Coz, and revoked key itself can still verify.
        let holder = SymmetricKey::<Hs256>::from_bytes(key.private_key_bytes()).unwrap();
        assert!(holder.verify_coz(&rvk1).unwrap());
        assert!(key.verify_coz(&rvk1).unwrap());
        assert!(holder.to_wire_key().verify_coz(&rvk1, &reg).unwrap());

        // Revoked key refuses ALL signing operations with ErrorCode::Revoked.
        assert_eq!(key.sign(b"cad").unwrap_err().code(), ErrorCode::Revoked);
        assert_eq!(
            key.sign_pay_raw(&Pay::new()).unwrap_err().code(),
            ErrorCode::Revoked
        );
        let mut p = Pay::new();
        p.now = Some(99);
        assert_eq!(
            key.sign_pay_at(&mut p, ts1).unwrap_err().code(),
            ErrorCode::Revoked
        );
        assert_eq!(p.now, Some(99));
        assert_eq!(
            key.sign_pay_json_raw(b"{}").unwrap_err().code(),
            ErrorCode::Revoked
        );
        assert_eq!(
            key.sign_pay_json_at(b"{}", ts1).unwrap_err().code(),
            ErrorCode::Revoked
        );

        // Re-revoking an already-revoked key succeeds and attaches alg+tmb only in revoke_with_key_at.
        let ts2 = Timestamp::new(1_700_000_002).unwrap();
        let rvk2 = key.revoke_with_key_at(ts2).unwrap();
        assert_eq!(key.rvk(), Some(ts2));
        assert!(holder.verify_coz(&rvk2).unwrap());

        let embedded = rvk2.key.as_ref().unwrap();
        assert_eq!(embedded.alg.as_deref(), Some("HS256"));
        assert_eq!(embedded.tmb.as_ref(), Some(key.thumbprint()));
        assert!(embedded.pub_key.is_none());
        assert!(embedded.prv.is_none());
        assert!(embedded.rvk.is_none());

        // Serialized revoke_with_key Coz round-trips cleanly through Coz::from_json_bytes.
        let rvk2_json = rvk2.to_json_bytes().unwrap();
        let rvk2_parsed = Coz::from_json_bytes(&rvk2_json, &reg).unwrap();
        assert!(holder.verify_coz(&rvk2_parsed).unwrap());
        assert!(holder.to_wire_key().verify_coz(&rvk2_parsed, &reg).unwrap());

        // --- Wire Key (HS512) ---
        let mut wire = Key::generate_with_rng("HS512", None, &reg, &mut rng).unwrap();
        let wire_rvk1 = wire.revoke_with_rng(ts1, &reg, &mut rng).unwrap();
        assert!(wire.is_revoked());
        assert_eq!(wire.rvk, Some(ts1));
        assert!(
            !wire_rvk1
                .pay
                .as_deref()
                .unwrap()
                .windows(5)
                .any(|w| w == br#""pub""#)
        );
        let wire_holder = Key {
            alg: wire.alg.clone(),
            tmb: wire.tmb.clone(),
            prv: wire.prv.clone(),
            ..Key::default()
        };
        assert!(wire_holder.verify_coz(&wire_rvk1, &reg).unwrap());
        assert_eq!(
            wire.sign_pay_raw_with_rng(&Pay::new(), &reg, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Revoked
        );

        let wire_rvk2 = wire.revoke_with_key_and_rng(ts2, &reg, &mut rng).unwrap();
        assert_eq!(wire.rvk, Some(ts2));
        let wire_emb = wire_rvk2.key.as_ref().unwrap();
        assert_eq!(wire_emb.alg.as_deref(), Some("HS512"));
        assert_eq!(wire_emb.tmb, wire.tmb);
        assert!(wire_emb.pub_key.is_none());
        assert!(wire_emb.prv.is_none());
        assert!(wire_emb.rvk.is_none());
        let wire_rvk2_json = wire_rvk2.to_json_bytes().unwrap();
        let wire_rvk2_parsed = Coz::from_json_bytes(&wire_rvk2_json, &reg).unwrap();
        assert!(wire_holder.verify_coz(&wire_rvk2_parsed, &reg).unwrap());
    }

    // ========================================================================
    // 7. Metadata, wire conversion, and Debug redaction hygiene
    // ========================================================================

    #[test]
    fn metadata_wire_roundtrip_and_debug_redaction() {
        let mut rng = DeterministicTestRng::new(60);
        let mut key = SymmetricKey::<Hs256>::generate_with_rng(&mut rng).unwrap();
        let created = Timestamp::new(1_623_132_000).unwrap();
        key.set_now(Some(created));
        key.set_tag(Some("session mac key".into()));
        key.set_typ(Some("app/hmac".into()));

        assert_eq!(key.now(), Some(created));
        assert_eq!(key.tag(), Some("session mac key"));
        assert_eq!(key.typ(), Some("app/hmac"));

        // Debug redacts prv and never prints encoded private bytes.
        let dbg = format!("{key:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&b64::encode(key.private_key_bytes())));

        // Public wire key contains ONLY alg + tmb.
        let pub_wire = key.to_public_wire_key();
        assert_eq!(pub_wire.alg.as_deref(), Some("HS256"));
        assert_eq!(pub_wire.tmb.as_ref(), Some(key.thumbprint()));
        assert!(pub_wire.pub_key.is_none());
        assert!(pub_wire.prv.is_none());
        assert!(pub_wire.rvk.is_none());
        assert!(pub_wire.now.is_none());

        // Full wire key round-trips cleanly back into SymmetricKey<Hs256>.
        let wire = key.to_wire_key();
        assert!(wire.pub_key.is_none());
        let lifted = SymmetricKey::<Hs256>::from_wire_key(&wire).unwrap();
        assert_eq!(lifted.private_key_bytes(), key.private_key_bytes());
        assert_eq!(lifted.thumbprint(), key.thumbprint());
        assert_eq!(lifted.now(), key.now());
        assert_eq!(lifted.tag(), key.tag());
        assert_eq!(lifted.typ(), key.typ());
        assert_eq!(lifted.rvk(), key.rvk());

        // from_wire_key error cases
        let mut wrong_alg = wire.clone();
        wrong_alg.alg = Some("HS512".into());
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&wrong_alg)
                .unwrap_err()
                .code(),
            ErrorCode::AlgMismatch
        );

        // Asymmetric wire key (ES256 with BOTH pub and prv) returns AlgMismatch, not Key.
        let asym_wire = Key {
            alg: Some("ES256".into()),
            prv: Some(vec![0x11u8; 32].into()),
            pub_key: Some(vec![0x22u8; 64]),
            ..Key::default()
        };
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&asym_wire)
                .unwrap_err()
                .code(),
            ErrorCode::AlgMismatch
        );

        // Same-alg symmetric wire key carrying pub still returns ErrorCode::Key.
        let mut same_alg_with_pub = wire.clone();
        same_alg_with_pub.pub_key = Some(vec![0x01u8]);
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&same_alg_with_pub)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );

        let mut empty_alg = wire.clone();
        empty_alg.alg = Some(String::new());
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&empty_alg)
                .unwrap_err()
                .code(),
            ErrorCode::Empty
        );

        let mut missing_prv = wire.clone();
        missing_prv.prv = None;
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&missing_prv)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );

        let mut bad_tmb = wire.clone();
        bad_tmb.tmb = Some(Thumbprint::from_bytes(vec![0u8; 32]));
        assert_eq!(
            SymmetricKey::<Hs256>::from_wire_key(&bad_tmb)
                .unwrap_err()
                .code(),
            ErrorCode::TmbMismatch
        );
    }

    // ========================================================================
    // 8. `std` convenience methods (`generate`, `sign_pay`, `sign_pay_json`, `revoke`)
    // ========================================================================

    #[cfg(feature = "std")]
    #[test]
    fn std_convenience_methods_work_end_to_end() {
        let reg = registry_with_sym();

        let mut key = SymmetricKey::<Hs256>::generate().unwrap();
        assert!(key.now().is_some_and(|t| t.as_u64() > 1_600_000_000));
        assert_eq!(key.private_key_bytes().len(), 32);

        let mut pay = Pay::new();
        pay.alg = Some("HS256".into());
        pay.tmb = Some(key.thumbprint().clone());
        pay.now = Some(1);
        pay.typ = Some("cyphr.me/msg/create".into());

        let coz = key.sign_pay(&mut pay).unwrap();
        assert!(pay.now.unwrap() > 1_600_000_000);
        assert!(key.verify_coz(&coz).unwrap());

        let coz_json = key
            .sign_pay_json(br#"{"alg":"HS256","now":1,"msg":"hello"}"#)
            .unwrap();
        let parsed = Pay::from_json_bytes(coz_json.pay.as_deref().unwrap()).unwrap();
        assert!(parsed.now.unwrap() > 1_600_000_000);
        assert!(key.verify_coz(&coz_json).unwrap());

        let mut coz_in_place = Coz {
            pay: Some(br#"{"msg":"in-place"}"#.to_vec()),
            ..Coz::default()
        };
        key.sign_coz(&mut coz_in_place).unwrap();
        assert!(key.verify_coz(&coz_in_place).unwrap());

        let rvk = key.revoke_with_key().unwrap();
        assert!(key.is_revoked());
        assert!(rvk.key.as_ref().unwrap().pub_key.is_none());
        assert!(rvk.key.as_ref().unwrap().prv.is_none());
        assert!(key.verify_coz(&rvk).unwrap());
        assert_eq!(
            key.sign_pay(&mut pay).unwrap_err().code(),
            ErrorCode::Revoked
        );

        // Wire Key std conveniences too.
        let mut wire = Key::generate("TEST-HS256", &reg).unwrap();
        assert!(wire.pub_key.is_none());
        assert_eq!(wire.prv.as_deref().unwrap().len(), 32);
        assert!(wire.now.is_some_and(|t| t.as_u64() > 1_600_000_000));

        let mut wpay = Pay::new();
        wpay.alg = Some("TEST-HS256".into());
        wpay.tmb = wire.tmb.clone();
        let wcoz = wire.sign_pay(&mut wpay, &reg).unwrap();
        assert!(wire.verify_coz(&wcoz, &reg).unwrap());

        let wrvk = wire.revoke(&reg).unwrap();
        assert!(wire.is_revoked());
        assert!(wire.verify_coz(&wrvk, &reg).unwrap());
        assert_eq!(
            wire.sign_pay(&mut wpay, &reg).unwrap_err().code(),
            ErrorCode::Revoked
        );
    }

    // ========================================================================
    // 9. Property-based tests (`proptest`)
    // ========================================================================

    #[cfg(feature = "std")]
    mod props {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn hs256_sign_verify_and_bit_flip_invariants(
                prv in prop::array::uniform32(any::<u8>()),
                cad in prop::collection::vec(any::<u8>(), 0..256),
                sig_bit in 0usize..(32 * 8),
                prv_bit in 0usize..(32 * 8),
            ) {
                let key = SymmetricKey::<Hs256>::from_bytes(prv).unwrap();
                let sig = key.sign(&cad).unwrap();
                prop_assert_eq!(sig.len(), 32);
                prop_assert!(key.verify(&cad, &sig));

                // Flipping any bit in sig must fail verification.
                let mut flipped_sig = sig.clone();
                flipped_sig[sig_bit / 8] ^= 1u8 << (sig_bit % 8);
                prop_assert!(!key.verify(&cad, &flipped_sig));

                // Flipping any bit in prv must fail verification and change tmb.
                let mut flipped_prv = prv;
                flipped_prv[prv_bit / 8] ^= 1u8 << (prv_bit % 8);
                let other = SymmetricKey::<Hs256>::from_bytes(flipped_prv).unwrap();
                prop_assert!(!other.verify(&cad, &sig));
                prop_assert_ne!(other.thumbprint(), key.thumbprint());

                // Flipping any bit in non-empty cad must fail verification.
                if !cad.is_empty() {
                    let mut flipped_cad = cad.clone();
                    flipped_cad[0] ^= 1;
                    prop_assert!(!key.verify(&flipped_cad, &sig));
                }
            }

            #[test]
            fn hs512_sign_verify_and_bit_flip_invariants(
                prv_lo in prop::array::uniform32(any::<u8>()),
                prv_hi in prop::array::uniform32(any::<u8>()),
                cad in prop::collection::vec(any::<u8>(), 0..256),
                sig_bit in 0usize..(64 * 8),
                prv_bit in 0usize..(64 * 8),
            ) {
                let mut prv = [0u8; 64];
                prv[..32].copy_from_slice(&prv_lo);
                prv[32..].copy_from_slice(&prv_hi);

                let key = SymmetricKey::<Hs512>::from_bytes(prv).unwrap();
                let sig = key.sign(&cad).unwrap();
                prop_assert_eq!(sig.len(), 64);
                prop_assert!(key.verify(&cad, &sig));

                let mut flipped_sig = sig.clone();
                flipped_sig[sig_bit / 8] ^= 1u8 << (sig_bit % 8);
                prop_assert!(!key.verify(&cad, &flipped_sig));

                let mut flipped_prv = prv;
                flipped_prv[prv_bit / 8] ^= 1u8 << (prv_bit % 8);
                let other = SymmetricKey::<Hs512>::from_bytes(flipped_prv).unwrap();
                prop_assert!(!other.verify(&cad, &sig));
                prop_assert_ne!(other.thumbprint(), key.thumbprint());
            }

            #[test]
            fn thumbprint_determinism_typed_vs_wire(
                prv in prop::array::uniform32(any::<u8>()),
            ) {
                let reg = registry_with_sym();
                let tmb_fn = compute_symmetric_thumbprint::<Hs256>(&prv).unwrap();
                let k1 = SymmetricKey::<Hs256>::from_bytes(prv).unwrap();
                let k2 = SymmetricKey::<Hs256>::from_bytes(prv).unwrap();
                let wire_tmb = k1.to_wire_key().thumbprint(&reg).unwrap();

                prop_assert_eq!(k1.thumbprint(), &tmb_fn);
                prop_assert_eq!(k2.thumbprint(), &tmb_fn);
                prop_assert_eq!(&wire_tmb, &tmb_fn);
                prop_assert_eq!(tmb_fn.as_bytes().len(), 32);
            }

            #[test]
            fn coz_pay_roundtrip_and_sig_bit_flip(
                prv in prop::array::uniform32(any::<u8>()),
                msg in ".*",
                sig_bit in 0usize..(32 * 8),
            ) {
                let reg = registry_with_sym();
                let key = SymmetricKey::<Hs256>::from_bytes(prv).unwrap();
                let wire = key.to_wire_key();

                let mut pay = Pay::new();
                pay.alg = Some("HS256".into());
                pay.tmb = Some(key.thumbprint().clone());
                pay.msg = Some(msg);

                let coz = key.sign_pay_raw(&pay).unwrap();
                prop_assert!(key.verify_coz(&coz).unwrap());
                prop_assert!(wire.verify_coz(&coz, &reg).unwrap());

                let mut bad = coz.clone();
                let mut sig_bytes = bad.sig.as_ref().unwrap().as_bytes().to_vec();
                sig_bytes[sig_bit / 8] ^= 1u8 << (sig_bit % 8);
                bad.sig = Some(NonEmptyB64::new(sig_bytes).unwrap());
                prop_assert!(!key.verify_coz(&bad).unwrap());
                prop_assert!(!wire.verify_coz(&bad, &reg).unwrap());
            }
        }
    }
}
