//! Integration and property tests for all 11 Coz 1.0 hash algorithms,
//! streaming invariance, HMAC parity with Go's `crypto/hmac`, and external
//! digest serialization (`ExternalDigest`, `parse_digest`, `Registry::parse_digest`).

use coz_rs::{
    AlgParams, AnyAlg, ErrorCode, ExternalDigest, FamAlg, GenAlg, HashAlg, HashAlgorithm,
    NonEmptyB64, Registry, SigAlg, parse_digest,
};
use proptest::prelude::*;

#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
fn enabled_hash_algs() -> Vec<HashAlg> {
    let mut out = Vec::new();
    #[cfg(feature = "sha2")]
    out.extend_from_slice(&[
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ]);
    #[cfg(feature = "sha3")]
    out.extend_from_slice(&[
        HashAlg::Sha3_224,
        HashAlg::Sha3_256,
        HashAlg::Sha3_384,
        HashAlg::Sha3_512,
        HashAlg::Shake128,
        HashAlg::Shake256,
    ]);
    #[cfg(feature = "blake3")]
    out.push(HashAlg::Blake3);
    out
}

// ============================================================================
// Standard & official hash test vectors (all 11 Coz 1.0 hashes)
// ============================================================================

#[cfg(feature = "sha2")]
#[test]
fn sha2_official_vectors() {
    let cases = [
        (
            HashAlg::Sha224,
            b"" as &[u8],
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
        ),
        (
            HashAlg::Sha224,
            b"abc",
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        ),
        (
            HashAlg::Sha256,
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            HashAlg::Sha256,
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            HashAlg::Sha384,
            b"",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            HashAlg::Sha384,
            b"abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            HashAlg::Sha512,
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            HashAlg::Sha512,
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
    ];

    let reg = Registry::standard();
    for (alg, msg, want) in cases {
        let got = alg.hash(msg).expect("sha2 enabled");
        assert_eq!(got.len(), alg.digest_size());
        assert_eq!(to_hex(&got), want, "alg={alg}");

        let reg_alg = reg.hash(alg.name()).expect("registered in standard");
        assert_eq!(reg_alg.hash(msg), got);
    }
}

#[cfg(feature = "sha3")]
#[test]
fn sha3_and_shake_official_vectors() {
    let cases = [
        (
            HashAlg::Sha3_224,
            b"" as &[u8],
            "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
        ),
        (
            HashAlg::Sha3_224,
            b"abc",
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
        ),
        (
            HashAlg::Sha3_256,
            b"",
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        (
            HashAlg::Sha3_256,
            b"abc",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            HashAlg::Sha3_384,
            b"",
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
        ),
        (
            HashAlg::Sha3_384,
            b"abc",
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        ),
        (
            HashAlg::Sha3_512,
            b"",
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        (
            HashAlg::Sha3_512,
            b"abc",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
        (
            HashAlg::Shake128,
            b"",
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        ),
        (
            HashAlg::Shake128,
            b"abc",
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ),
        (
            HashAlg::Shake256,
            b"",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        ),
        (
            HashAlg::Shake256,
            b"abc",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ),
    ];

    let reg = Registry::standard();
    for (alg, msg, want) in cases {
        let got = alg.hash(msg).expect("sha3 enabled");
        assert_eq!(got.len(), alg.digest_size());
        assert_eq!(to_hex(&got), want, "alg={alg}");

        let reg_alg = reg.hash(alg.name()).expect("registered in standard");
        assert_eq!(reg_alg.hash(msg), got);
    }
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_official_vectors_from_go_coz() {
    // Official BLAKE3 test vectors from Cyphrme/Coz/alg_test.go (0, 1024, 1025 bytes).
    let vectors = [
        (
            0usize,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
    ];

    let reg = Registry::standard();
    let reg_b3 = reg.hash("BLAKE3").expect("BLAKE3 registered in standard");

    for (n, want) in vectors {
        let msg: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let got = HashAlg::Blake3.hash(&msg).expect("blake3 enabled");
        assert_eq!(got.len(), 32);
        assert_eq!(to_hex(&got), want, "n={n}");
        assert_eq!(reg_b3.hash(&msg), got);
    }

    // Matches Cyphrme/Coz/alg_test.go: TestBLAKE3 ParseDigest round-trip.
    let empty_digest = NonEmptyB64::new(HashAlg::Blake3.hash(b"").unwrap()).unwrap();
    let serialized = format!("BLAKE3:{empty_digest}");
    let parsed = parse_digest(&serialized).expect("BLAKE3 labeled digest");
    assert_eq!(parsed.alg(), Some("BLAKE3"));
    assert_eq!(parsed.digest(), &empty_digest);
}

// ============================================================================
// HMAC vectors cross-checked against Go crypto/hmac (short & >block-size keys)
// ============================================================================

#[cfg(feature = "symmetric")]
#[test]
fn hmac_matches_go_crypto_hmac_vectors() {
    let msg = b"The quick brown fox jumps over the lazy dog";
    let short_key = b"key";
    let long_key = [0xaau8; 200];

    let mut cases: Vec<(HashAlg, &str, &str)> = Vec::new();

    #[cfg(feature = "sha2")]
    cases.extend_from_slice(&[
        (
            HashAlg::Sha224,
            "88ff8b54675d39b8f72322e65ff945c52d96379988ada25639747e69",
            "39750e80d466fe65b4e340150852e25852f3a90dcf2b15d769ff5c64",
        ),
        (
            HashAlg::Sha256,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
            "e24c1343ace9491f26628c464c43e2fc0fe7dfb3651b247779c3df045f276c0b",
        ),
        (
            HashAlg::Sha384,
            "d7f4727e2c0b39ae0f1e40cc96f60242d5b7801841cea6fc592c5d3e1ae50700582a96cf35e1e554995fe4e03381c237",
            "657313ab0abe381e7c7d8a054d8412818e6cb1647ac54b49b257858373c7813de7c0d3fd00861e87237e065d546d6aba",
        ),
        (
            HashAlg::Sha512,
            "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a",
            "813cb7382f5a9335b6a82c8c6caed0fae7f56ac3593155661b86a8f63a2e1d3842fff91f3c219aee2e37b3fffab1eb47d9716d9c57b22231e49abdcd8eb75b9b",
        ),
    ]);

    #[cfg(feature = "sha3")]
    cases.extend_from_slice(&[
        (
            HashAlg::Sha3_224,
            "ff6fa8447ce10fb1efdccfe62caf8b640fe46c4fb1007912bf85100f",
            "ad85b16eaa28b23044568444672ee71e981e65cca215af4440a13a48",
        ),
        (
            HashAlg::Sha3_256,
            "8c6e0683409427f8931711b10ca92a506eb1fafa48fadd66d76126f47ac2c333",
            "3c4712c79c727651f1af98ee5484f2c2ed476de37b15c790ac446ccdb1ad6608",
        ),
        (
            HashAlg::Sha3_384,
            "aa739ad9fcdf9be4a04f06680ade7a1bd1e01a0af64accb04366234cf9f6934a0f8589772f857681fcde8acc256091a2",
            "6f47fc306c88c5ffd5464a6cd3bb4f046e5e26fea7df87d45183ebc3dcff93f4249982110b83abd065d4067fb51f4c56",
        ),
        (
            HashAlg::Sha3_512,
            "237a35049c40b3ef5ddd960b3dc893d8284953b9a4756611b1b61bffcf53edd979f93547db714b06ef0a692062c609b70208ab8d4a280ceee40ed8100f293063",
            "092d7dfdea438b853d0a54221abd25ec7931557ed88f87703ac8c118db84a71d78970c92d7c839db3d9c1a0afeb00e311680d1db39c4a401be94d484af4d1194",
        ),
        (
            HashAlg::Shake128,
            "5c53abb8fb2cf5cf25e2c34e10b817c49fbb5e5fe1e61fbf6db8e1499df6fa84",
            "f425f3fcfced35db095ed2af7403648bb734044b1ae405e4334e487a878c3195",
        ),
        (
            HashAlg::Shake256,
            "b886338feefa10f4f544818989f8586451a8e88b1ac7e9b8fc84a09ed307185f5671090c3214031928ad39b9b14a16be1b2c9c62d24800d4042ea108305cbbaa",
            "a57f40238bd696159802c1c8f4765547c294d3989f6ec3a0d7673b68073145193bbe64d3c3e2227f0117512ae4906628a8a99ee1ff6ce622b2a0daf4083970d1",
        ),
    ]);

    #[cfg(feature = "blake3")]
    cases.push((
        HashAlg::Blake3,
        "3742da5c89b7c0c376c0af2f211bd59f97aeaa282f21dccb0c0308b7703ac959",
        "89574bba2a3cf2caa60104b2db6939c51ec939412c24abbadb2e68523973b111",
    ));

    let reg = Registry::standard();
    for (alg, want_short, want_long) in cases {
        let got_short = alg.hmac(short_key, msg).expect("hmac short");
        let got_long = alg.hmac(&long_key, msg).expect("hmac long");
        assert_eq!(to_hex(&got_short), want_short, "short HMAC for {alg}");
        assert_eq!(to_hex(&got_long), want_long, "long HMAC for {alg}");

        let reg_alg = reg.hash(alg.name()).expect("registered in standard");
        assert!(reg_alg.supports_hmac(), "{alg} should support HMAC");
        assert_eq!(reg_alg.hmac(short_key, msg).unwrap().unwrap(), got_short);
        assert_eq!(reg_alg.hmac(&long_key, msg).unwrap().unwrap(), got_long);
    }
}

// ============================================================================
// Registry::standard() & disabled-feature UnknownAlg checks
// ============================================================================

#[test]
fn standard_registry_matches_active_features() {
    let reg = Registry::standard();

    for alg in HashAlg::ALL {
        let feature_enabled = match alg {
            HashAlg::Sha224 | HashAlg::Sha256 | HashAlg::Sha384 | HashAlg::Sha512 => {
                cfg!(feature = "sha2")
            },
            HashAlg::Sha3_224
            | HashAlg::Sha3_256
            | HashAlg::Sha3_384
            | HashAlg::Sha3_512
            | HashAlg::Shake128
            | HashAlg::Shake256 => cfg!(feature = "sha3"),
            HashAlg::Blake3 => cfg!(feature = "blake3"),
            _ => false,
        };

        if feature_enabled {
            let entry = reg
                .hash(alg.name())
                .unwrap_or_else(|| panic!("expected {alg} in Registry::standard()"));
            assert_eq!(entry.params(), alg.params());
            assert_eq!(entry.supports_hmac(), cfg!(feature = "symmetric"));
            assert!(alg.hash(b"coz").is_ok());
            assert!(alg.new_streamer().is_ok());
            if cfg!(feature = "symmetric") {
                assert!(alg.hmac(b"key", b"coz").is_ok());
            } else {
                assert_eq!(
                    alg.hmac(b"key", b"coz").unwrap_err().code(),
                    ErrorCode::UnknownAlg
                );
            }
        } else {
            assert!(
                reg.hash(alg.name()).is_none(),
                "disabled {alg} should not be in Registry::standard()"
            );
            assert_eq!(alg.hash(b"coz").unwrap_err().code(), ErrorCode::UnknownAlg);
            assert_eq!(
                alg.new_streamer().err().expect("err").code(),
                ErrorCode::UnknownAlg
            );
            assert_eq!(
                alg.hmac(b"key", b"coz").unwrap_err().code(),
                ErrorCode::UnknownAlg
            );
        }
    }
}

// ============================================================================
// Streaming invariance & non-mutating clone/sum_cloned property tests
// ============================================================================

#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
proptest! {
    #[test]
    fn streaming_matches_oneshot_and_clone_does_not_mutate(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..16),
    ) {
        let full: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        let reg = Registry::standard();

        for alg in enabled_hash_algs() {
            let expected_full = alg.hash(&full).expect("enabled");
            let mut streamer = alg.new_streamer().expect("enabled streamer");
            let mut reg_streamer = reg
                .hash(alg.name())
                .expect("registered")
                .new_streamer()
                .expect("streaming supported");

            let mut prefix = Vec::new();
            for chunk in &chunks {
                streamer.update(chunk);
                reg_streamer.update(chunk);
                prefix.extend_from_slice(chunk);

                // Calling sum_cloned() / clone_box().finalize_box() mid-stream must
                // match the exact prefix hash AND leave the running state intact.
                let expected_prefix = alg.hash(&prefix).expect("prefix hash");
                let mid1 = streamer.sum_cloned();
                let mid2 = streamer.clone_box().finalize_box();
                prop_assert_eq!(&mid1, &expected_prefix);
                prop_assert_eq!(&mid2, &expected_prefix);
            }

            let final_digest = streamer.finalize_box();
            let reg_final = reg_streamer.finalize_box();
            prop_assert_eq!(&final_digest, &expected_full);
            prop_assert_eq!(&reg_final, &expected_full);
        }
    }
}

// ============================================================================
// ExternalDigest & parse_digest conformance tests (matching Cyphrme/Coz)
// ============================================================================

const GOLDEN_TMB: &str = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";

#[test]
fn parse_digest_matches_go_example_and_preserves_label() {
    // Matches ExampleParseDigest in Cyphrme/Coz/coz_test.go.
    let bare = parse_digest(GOLDEN_TMB).expect("bare digest");
    assert!(bare.is_bare());
    assert!(!bare.is_labeled());
    assert_eq!(bare.alg(), None);
    assert_eq!(bare.digest().encode(), GOLDEN_TMB);
    assert_eq!(bare.to_string(), GOLDEN_TMB);
    assert_eq!(bare.to_prefixed_string(), None);

    let sha256_str = "SHA-256:oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo";
    let sha256_dig = parse_digest(sha256_str).expect("SHA-256 labeled digest");
    assert!(sha256_dig.is_labeled());
    assert_eq!(sha256_dig.alg(), Some("SHA-256"));
    assert_eq!(
        sha256_dig.digest().encode(),
        "oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo"
    );
    assert_eq!(sha256_dig.to_string(), sha256_str);
    assert_eq!(
        sha256_dig.to_prefixed_string().as_deref(),
        Some("coz:SHA-256:oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo")
    );

    // Original label `"ES256"` MUST NOT be rewritten to `"SHA-256"`.
    let prefixed = format!("coz:ES256:{GOLDEN_TMB}");
    let es256_dig = parse_digest(&prefixed).expect("coz:ES256 prefixed digest");
    assert_eq!(es256_dig.alg(), Some("ES256"));
    assert_eq!(es256_dig.digest().encode(), GOLDEN_TMB);
    assert_eq!(es256_dig.to_string(), format!("ES256:{GOLDEN_TMB}"));
    assert_eq!(
        es256_dig.to_prefixed_string().as_deref(),
        Some(prefixed.as_str())
    );

    // FromStr delegates to parse_digest.
    let via_from_str: ExternalDigest = prefixed.parse().expect("FromStr");
    assert_eq!(via_from_str, es256_dig);
}

#[test]
fn parse_digest_rejects_all_go_test_cases_with_exact_error_codes() {
    // Matches TestParseDigest in Cyphrme/Coz/coz_test.go plus extra edge cases.
    let cases = [
        ("", ErrorCode::Empty),
        ("coz:ES256", ErrorCode::Type),
        ("coz:", ErrorCode::Type),
        ("SHA-512:", ErrorCode::Type),
        (":AAAA", ErrorCode::Type),
        ("coz::AAAA", ErrorCode::Type),
        ("coz:ES256:", ErrorCode::Type),
        (":", ErrorCode::Type),
        ("coz::", ErrorCode::Type),
        ("nope:AAAA", ErrorCode::UnknownAlg),
        // Unknown label must be checked BEFORE b64ut decoding.
        ("nope:!!!", ErrorCode::UnknownAlg),
        ("coz:coz:ES256:AAAA", ErrorCode::UnknownAlg),
        ("SHA-256:!!!", ErrorCode::Type),
        // Non-canonical b64ut trailing bits and padding.
        ("hOl", ErrorCode::Type),
        ("SHA-256:hOl", ErrorCode::Type),
        ("SHA-256:AP8=", ErrorCode::Type),
        ("ES256:AAAA:BBBB", ErrorCode::Type),
        // Unknown sentinels are not valid algs.
        ("UnknownAlg:AAAA", ErrorCode::UnknownAlg),
        ("UnknownSEAlg:AAAA", ErrorCode::UnknownAlg),
        ("UnknownSigAlg:AAAA", ErrorCode::UnknownAlg),
        ("UnknownEncAlg:AAAA", ErrorCode::UnknownAlg),
        ("UnknownHshAlg:AAAA", ErrorCode::UnknownAlg),
    ];

    for (input, want_code) in cases {
        let err = parse_digest(input).expect_err(&format!("parse_digest({input:?}) should fail"));
        assert_eq!(
            err.code(),
            want_code,
            "parse_digest({input:?}) got {:?} ({err}), want {:?}",
            err.code(),
            want_code
        );
    }
}

#[test]
fn registry_parse_digest_supports_custom_algorithms() {
    struct CustomHash;
    impl HashAlgorithm for CustomHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "CUSTOM-HSH",
            GenAlg::Custom("CUSTOM"),
            FamAlg::Custom("CUSTOM"),
            4,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            vec![data.len() as u8; 4]
        }
    }

    let mut reg = Registry::new();
    reg.register_hash::<CustomHash>().expect("register custom");

    let custom_labeled = format!("CUSTOM-HSH:{GOLDEN_TMB}");
    let custom_prefixed = format!("coz:CUSTOM-HSH:{GOLDEN_TMB}");

    // Standalone parse_digest rejects custom algs.
    assert_eq!(
        parse_digest(&custom_labeled).unwrap_err().code(),
        ErrorCode::UnknownAlg
    );

    // Registry::parse_digest accepts custom registered algs (both labeled & coz:-prefixed).
    let d1 = reg.parse_digest(&custom_labeled).expect("custom labeled");
    let d2 = reg.parse_digest(&custom_prefixed).expect("custom prefixed");
    assert_eq!(d1, d2);
    assert_eq!(d1.alg(), Some("CUSTOM-HSH"));
    assert_eq!(d1.digest().encode(), GOLDEN_TMB);

    // Bare digests still work on any registry.
    let bare = reg.parse_digest(GOLDEN_TMB).expect("bare on registry");
    assert_eq!(bare.alg(), None);
    assert_eq!(bare.digest().encode(), GOLDEN_TMB);

    // An empty/minimal registry rejects unregistered built-in algs.
    assert_eq!(
        reg.parse_digest(&format!("SHA-256:{GOLDEN_TMB}"))
            .unwrap_err()
            .code(),
        ErrorCode::UnknownAlg
    );

    // ExternalDigest::labeled rejects reserved names.
    let ne = NonEmptyB64::decode(GOLDEN_TMB).unwrap();
    assert_eq!(
        ExternalDigest::labeled("", ne.clone()).unwrap_err().code(),
        ErrorCode::Empty
    );
    assert_eq!(
        ExternalDigest::labeled("coz", ne.clone())
            .unwrap_err()
            .code(),
        ErrorCode::UnknownAlg
    );
    assert_eq!(
        ExternalDigest::labeled("a:b", ne).unwrap_err().code(),
        ErrorCode::UnknownAlg
    );
}

fn all_builtin_algs() -> Vec<AnyAlg> {
    let mut algs: Vec<AnyAlg> = SigAlg::ALL.iter().copied().map(AnyAlg::Sig).collect();
    algs.extend(HashAlg::ALL.iter().copied().map(AnyAlg::Hash));
    algs
}

proptest! {
    #[test]
    fn parse_digest_round_trips_bare_labeled_and_prefixed(
        raw in prop::collection::vec(any::<u8>(), 1..128),
        alg_idx in 0usize..19,
    ) {
        let algs = all_builtin_algs();
        let alg = algs[alg_idx % algs.len()];
        let ne = NonEmptyB64::new(raw).expect("non-empty");

        // Bare round-trip.
        let bare = ExternalDigest::bare(ne.clone());
        let parsed_bare = parse_digest(&bare.to_string()).expect("bare round-trip");
        prop_assert_eq!(parsed_bare, bare);

        // Labeled `<alg>:<b64ut>` round-trip.
        let labeled = ExternalDigest::labeled(alg.name(), ne.clone()).expect("valid alg");
        let parsed_labeled = parse_digest(&labeled.to_string()).expect("labeled round-trip");
        prop_assert_eq!(&parsed_labeled, &labeled);
        prop_assert_eq!(parsed_labeled.alg(), Some(alg.name()));

        // Prefixed `coz:<alg>:<b64ut>` round-trip.
        let prefixed_str = labeled.to_prefixed_string().expect("labeled has prefixed form");
        let parsed_prefixed = parse_digest(&prefixed_str).expect("prefixed round-trip");
        prop_assert_eq!(&parsed_prefixed, &labeled);
        prop_assert_eq!(parsed_prefixed.as_bytes(), ne.as_bytes());
    }
}
