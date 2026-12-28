//! Golden test vectors from the Coz 1.0 specification (`Cyphrme/Coz`).
//!
//! These tests verify cross-compatibility with the Go reference implementation.

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use crate::alg::{Registry, SigningAlgorithm};
    use crate::algs::ecdsa::{ES256, ES384, ES512};
    use crate::algs::ed25519::Ed25519;
    use crate::b64;
    use crate::canon::{Czd, canonical, canonical_hash};
    use crate::coz::Coz;
    use crate::key::Key;

    // ========================================================================
    // Golden values from Go reference (Coz 1.0 `test/vectors.json` & `key_test.go`)
    // ========================================================================

    /// Golden key public component (X || Y, 64 bytes for ES256)
    const GOLDEN_PUB: &str =
        "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g";

    /// Golden key private component (d, 32 bytes for ES256)
    const GOLDEN_PRV: &str = "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA";

    /// Golden thumbprint (SHA-256 of canonical {"alg":"ES256","pub":"..."})
    const GOLDEN_TMB: &str = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";

    /// Golden canonical digest of GOLDEN_PAY
    const GOLDEN_CAD: &str = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU";

    /// Golden Coz 1.0 signature over H(GOLDEN_CAD)
    const GOLDEN_SIG: &str =
        "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA";

    /// Legacy Coz 0.8 signature over raw GOLDEN_CAD (must NOT verify in Coz 1.0)
    const GOLDEN_SIG_V08: &str =
        "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg";

    /// Golden Coz 1.0 coz digest (`SHA-256({"cad":GOLDEN_CAD,"sig":GOLDEN_SIG})`)
    const GOLDEN_CZD: &str = "pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI";

    /// Golden payload JSON (compact form for hashing)
    const GOLDEN_PAY_COMPACT: &str = r#"{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}"#;

    #[test]
    fn golden_thumbprint_and_key_consistency() {
        let reg = Registry::standard();
        let key_json = format!(
            r#"{{"alg":"ES256","prv":"{GOLDEN_PRV}","pub":"{GOLDEN_PUB}","tmb":"{GOLDEN_TMB}"}}"#
        );
        let key = Key::from_json_bytes(key_json.as_bytes(), &reg).unwrap();
        assert_eq!(key.thumbprint(&reg).unwrap().to_b64(), GOLDEN_TMB);
        assert!(key.valid(&reg));
    }

    #[test]
    fn golden_cad_czd_and_verify_coz_1_0() {
        let reg = Registry::standard();
        let cad = canonical_hash::<ES256>(GOLDEN_PAY_COMPACT.as_bytes(), None).unwrap();
        assert_eq!(cad.to_b64(), GOLDEN_CAD);

        let sig = b64::decode(GOLDEN_SIG).unwrap();
        assert_eq!(sig.len(), 64);
        let czd = Czd::compute::<ES256>(&cad, &sig).unwrap();
        assert_eq!(czd.to_b64(), GOLDEN_CZD);

        let key_json = format!(r#"{{"alg":"ES256","pub":"{GOLDEN_PUB}","tmb":"{GOLDEN_TMB}"}}"#);
        let key = Key::from_json_bytes(key_json.as_bytes(), &reg).unwrap();

        let coz_1_0 = Coz::from_json_bytes(
            format!(r#"{{"pay":{GOLDEN_PAY_COMPACT},"sig":"{GOLDEN_SIG}"}}"#).as_bytes(),
            &reg,
        )
        .unwrap();
        assert!(key.verify_coz(&coz_1_0, &reg).unwrap());

        let coz_0_8 = Coz::from_json_bytes(
            format!(r#"{{"pay":{GOLDEN_PAY_COMPACT},"sig":"{GOLDEN_SIG_V08}"}}"#).as_bytes(),
            &reg,
        )
        .unwrap();
        assert!(!key.verify_coz(&coz_0_8, &reg).unwrap());
    }

    #[test]
    fn golden_pay_canonical_form() {
        let canonical_bytes = canonical(GOLDEN_PAY_COMPACT.as_bytes(), None).unwrap();
        let canonical_str = String::from_utf8(canonical_bytes).unwrap();
        assert!(!canonical_str.contains('\n'));
        assert!(!canonical_str.contains('\t'));
        assert!(canonical_str.starts_with('{'));
        assert!(canonical_str.ends_with('}'));
        assert!(!canonical_str.contains(": "));
        assert!(!canonical_str.contains(" :"));
        assert!(!canonical_str.contains(", "));
        assert!(!canonical_str.contains(" ,"));
    }

    #[test]
    fn canon_orders() {
        assert_eq!(crate::canon::KEY_CANON, &["alg", "pub"]);
        assert_eq!(crate::canon::CZD_CANON, &["cad", "sig"]);
    }

    #[test]
    fn algorithm_sizes_match_spec() {
        assert_eq!(ES256::PARAMS.sig_size, 64);
        assert_eq!(ES256::PARAMS.pub_size, 64);
        assert_eq!(ES256::PARAMS.prv_size, 32);

        assert_eq!(ES384::PARAMS.sig_size, 96);
        assert_eq!(ES384::PARAMS.pub_size, 96);
        assert_eq!(ES384::PARAMS.prv_size, 48);

        assert_eq!(ES512::PARAMS.sig_size, 132);
        assert_eq!(ES512::PARAMS.pub_size, 132);
        assert_eq!(ES512::PARAMS.prv_size, 66);

        assert_eq!(Ed25519::PARAMS.sig_size, 64);
        assert_eq!(Ed25519::PARAMS.pub_size, 32);
        assert_eq!(Ed25519::PARAMS.prv_size, 32);
    }
}
