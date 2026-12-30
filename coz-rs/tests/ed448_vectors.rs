#![cfg(feature = "ed448")]

//! Coz 1.0 `Ed448` and `Ed448ph` conformance, RFC 8032 §7.4–§7.5,
//! `@noble/curves`, cofactored torsion, key lifecycle, and property-based test
//! suite.
//!
//! Compiles and passes under `--no-default-features --features "ed448"` as well
//! as default and `--all-features`.

use std::collections::BTreeMap;
use std::convert::Infallible;

use coz_rs::algs::ed448::{Ed448, Ed448ph};
use coz_rs::{
    AlgUse, Coz, Curve, ErrorCode, FamAlg, GenAlg, Key, Pay, Registry, SigAlg, SigningAlgorithm,
    SigningKey, Timestamp, VerifyingKey, b64,
};
use ed448_goldilocks_plus::{CompressedEdwardsY, EdwardsPoint, Scalar, WideScalarBytes};
use proptest::prelude::*;
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

/// Goldilocks field prime `p = 2^448 - 2^224 - 1` in little-endian `[u8; 56]`.
const ED448_P_LE: [u8; 56] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Curve448 prime-order subgroup order `L` in little-endian `[u8; 56]`.
const ED448_L_LE: [u8; 56] = [
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
];

struct DeterministicRng(u64);

impl DeterministicRng {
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

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let w = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0, "odd hex length");
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

/// Add `L` to a 57-byte little-endian scalar `s` (for testing `S + L` malleability).
fn add_l_le_57(s: &[u8]) -> [u8; 57] {
    assert_eq!(s.len(), 57);
    let mut out = [0u8; 57];
    let mut carry = 0u16;
    for i in 0..56 {
        let sum = u16::from(s[i]) + u16::from(ED448_L_LE[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    let top = u16::from(s[56]) + carry;
    out[56] = top as u8;
    out
}

/// All 4 canonical Curve448 torsion points:
/// - `(0, 1)` (order 1, identity)
/// - `(0, -1)` (order 2, `y = p - 1`)
/// - `(-1, 0)` (order 4, `y = 0, sign = 0`)
/// - `(1, 0)` (order 4, `y = 0, sign = 1`)
fn torsion_points_bytes() -> [(&'static str, [u8; 57]); 4] {
    let mut id = [0u8; 57];
    id[0] = 1;

    let mut o2 = [0xffu8; 57];
    o2[0] = 0xfe;
    o2[28] = 0xfe;
    o2[56] = 0;

    let o4_even = [0u8; 57];

    let mut o4_odd = [0u8; 57];
    o4_odd[56] = 0x80;

    [
        ("identity (0, 1)", id),
        ("order-2 (0, -1)", o2),
        ("order-4 (-1, 0)", o4_even),
        ("order-4 (1, 0)", o4_odd),
    ]
}

fn decode_torsion(bytes: [u8; 57]) -> EdwardsPoint {
    Option::<EdwardsPoint>::from(CompressedEdwardsY(bytes).decompress_unchecked())
        .expect("torsion point must decompress")
}

/// Independent helper implementing RFC 8032 Ed448 / Ed448ph signing with
/// configurable context `ctx` and optional torsion points `t_a`, `t_r` added to
/// `A` and `R` (mirrors `Coz/ed448_test.go:signEd448Torsion`).
fn sign_ed448_custom(
    prv: &[u8; 57],
    msg: &[u8],
    ctx: &[u8],
    t_a: EdwardsPoint,
    t_r: EdwardsPoint,
    ph: bool,
) -> ([u8; 57], [u8; 114]) {
    let mut expanded = [0u8; 114];
    {
        let mut xof = shake::Shake256::default();
        shake::Update::update(&mut xof, prv);
        let mut reader = shake::ExtendableOutput::finalize_xof(xof);
        shake::XofReader::read(&mut reader, &mut expanded);
    }
    expanded[0] &= 0xFC;
    expanded[56] = 0;
    expanded[55] |= 0x80;

    let mut a_wide = [0u8; 114];
    a_wide[..57].copy_from_slice(&expanded[..57]);
    let a = Scalar::from_bytes_mod_order_wide(&WideScalarBytes::from(a_wide));

    let ph_buf: [u8; 64];
    let m: &[u8] = if ph {
        let mut out = [0u8; 64];
        let mut xof = shake::Shake256::default();
        shake::Update::update(&mut xof, msg);
        let mut reader = shake::ExtendableOutput::finalize_xof(xof);
        shake::XofReader::read(&mut reader, &mut out);
        ph_buf = out;
        &ph_buf
    } else {
        msg
    };

    let hash_scalar = |parts: &[&[u8]]| -> Scalar {
        let mut xof = shake::Shake256::default();
        shake::Update::update(&mut xof, b"SigEd448");
        shake::Update::update(&mut xof, &[u8::from(ph), ctx.len() as u8]);
        shake::Update::update(&mut xof, ctx);
        for p in parts {
            shake::Update::update(&mut xof, p);
        }
        let mut out = [0u8; 114];
        let mut reader = shake::ExtendableOutput::finalize_xof(xof);
        shake::XofReader::read(&mut reader, &mut out);
        Scalar::from_bytes_mod_order_wide(&WideScalarBytes::from(out))
    };

    let r = hash_scalar(&[&expanded[57..114], m]);
    let pub_bytes = (EdwardsPoint::GENERATOR * a + t_a).compress().0;
    let r_bytes = (EdwardsPoint::GENERATOR * r + t_r).compress().0;
    let k = hash_scalar(&[&r_bytes, &pub_bytes, m]);
    let s = r + k * a;
    let s_bytes = s.to_bytes_rfc_8032();

    let mut sig = [0u8; 114];
    sig[..57].copy_from_slice(&r_bytes);
    sig[57..114].copy_from_slice(&s_bytes);
    (pub_bytes, sig)
}

struct Ed448Vector {
    name: &'static str,
    prv: &'static str,
    pub_key: &'static str,
    msg: &'static str,
    sig: &'static str,
}

/// All 8 pure Ed448 vectors from RFC 8032 §7.4 (empty context).
const ED448_RFC8032: &[Ed448Vector] = &[
    Ed448Vector {
        name: "Blank",
        prv: "
            6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3
            528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        pub_key: "
            5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778
            edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        msg: "",
        sig: "
            533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f
            2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a
            9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db
            b61149f05a7363268c71d95808ff2e652600",
    },
    Ed448Vector {
        name: "1 octet",
        prv: "
            c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a
            fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
        pub_key: "
            43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086
            6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
        msg: "03",
        sig: "
            26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435
            2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb
            cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f
            f3348ab21aa4adafd1d234441cf807c03a00",
    },
    Ed448Vector {
        name: "11 octets",
        prv: "
            cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffd
            f60500553abc0e05cd02184bdb89c4ccd67e187951267eb328",
        pub_key: "
            dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e3
            65fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400",
        msg: "0c3e544074ec63b0265e0c",
        sig: "
            1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d3
            89dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b05
            1068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5
            028961c9bf8ffd973fe5d5c206492b140e00",
    },
    Ed448Vector {
        name: "12 octets",
        prv: "
            258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d93
            9f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b",
        pub_key: "
            3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc
            24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580",
        msg: "64a65f3cdedcdd66811e2915",
        sig: "
            7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4a
            e90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c96ba457e
            b1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861
            e72003cbae6d6b8b827e4e6c143064ff3c00",
    },
    Ed448Vector {
        name: "13 octets",
        prv: "
            7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b29
            49c1bb60700314611732a6c2fea98eebc0266a11a93970100e",
        pub_key: "
            b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb381
            5c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80",
        msg: "64a65f3cdedcdd66811e2915e7",
        sig: "
            6a12066f55331b6c22acd5d5bfc5d71228fbda80ae8dec26bdd306743c5027cb
            4890810c162c027468675ecf645a83176c0d7323a2ccde2d80efe5a1268e8aca
            1d6fbc194d3f77c44986eb4ab4177919ad8bec33eb47bbb5fc6e28196fd1caf5
            6b4e7e0ba5519234d047155ac727a1053100",
    },
    Ed448Vector {
        name: "64 octets",
        prv: "
            d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bf
            f21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01",
        pub_key: "
            df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a
            39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00",
        msg: "
            bd0f6a3747cd561bdddf4640a332461a4a30a12a434cd0bf40d766d9c6d458e5
            512204a30c17d1f50b5079631f64eb3112182da3005835461113718d1a5ef944",
        sig: "
            554bc2480860b49eab8532d2a533b7d578ef473eeb58c98bb2d0e1ce488a98b1
            8dfde9b9b90775e67f47d4a1c3482058efc9f40d2ca033a0801b63d45b3b722e
            f552bad3b4ccb667da350192b61c508cf7b6b5adadc2c8d9a446ef003fb05cba
            5f30e88e36ec2703b349ca229c2670833900",
    },
    Ed448Vector {
        name: "256 octets",
        prv: "
            2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d3756
            9b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5",
        pub_key: "
            79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9b
            fe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00",
        msg: "
            15777532b0bdd0d1389f636c5f6b9ba734c90af572877e2d272dd078aa1e567c
            fa80e12928bb542330e8409f3174504107ecd5efac61ae7504dabe2a602ede89
            e5cca6257a7c77e27a702b3ae39fc769fc54f2395ae6a1178cab4738e543072f
            c1c177fe71e92e25bf03e4ecb72f47b64d0465aaea4c7fad372536c8ba516a60
            39c3c2a39f0e4d832be432dfa9a706a6e5c7e19f397964ca4258002f7c0541b5
            90316dbc5622b6b2a6fe7a4abffd96105eca76ea7b98816af0748c10df048ce0
            12d901015a51f189f3888145c03650aa23ce894c3bd889e030d565071c59f409
            a9981b51878fd6fc110624dcbcde0bf7a69ccce38fabdf86f3bef6044819de11",
        sig: "
            c650ddbb0601c19ca11439e1640dd931f43c518ea5bea70d3dcde5f4191fe53f
            00cf966546b72bcc7d58be2b9badef28743954e3a44a23f880e8d4f1cfce2d7a
            61452d26da05896f0a50da66a239a8a188b6d825b3305ad77b73fbac0836ecc6
            0987fd08527c1a8e80d5823e65cafe2a3d00",
    },
    Ed448Vector {
        name: "1023 octets",
        prv: "
            872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec
            44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8",
        pub_key: "
            a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799d
            a08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400",
        msg: "
            6ddf802e1aae4986935f7f981ba3f0351d6273c0a0c22c9c0e8339168e675412
            a3debfaf435ed651558007db4384b650fcc07e3b586a27a4f7a00ac8a6fec2cd
            86ae4bf1570c41e6a40c931db27b2faa15a8cedd52cff7362c4e6e23daec0fbc
            3a79b6806e316efcc7b68119bf46bc76a26067a53f296dafdbdc11c77f7777e9
            72660cf4b6a9b369a6665f02e0cc9b6edfad136b4fabe723d2813db3136cfde9
            b6d044322fee2947952e031b73ab5c603349b307bdc27bc6cb8b8bbd7bd32321
            9b8033a581b59eadebb09b3c4f3d2277d4f0343624acc817804728b25ab79717
            2b4c5c21a22f9c7839d64300232eb66e53f31c723fa37fe387c7d3e50bdf9813
            a30e5bb12cf4cd930c40cfb4e1fc622592a49588794494d56d24ea4b40c89fc0
            596cc9ebb961c8cb10adde976a5d602b1c3f85b9b9a001ed3c6a4d3b1437f520
            96cd1956d042a597d561a596ecd3d1735a8d570ea0ec27225a2c4aaff26306d1
            526c1af3ca6d9cf5a2c98f47e1c46db9a33234cfd4d81f2c98538a09ebe76998
            d0d8fd25997c7d255c6d66ece6fa56f11144950f027795e653008f4bd7ca2dee
            85d8e90f3dc315130ce2a00375a318c7c3d97be2c8ce5b6db41a6254ff264fa6
            155baee3b0773c0f497c573f19bb4f4240281f0b1f4f7be857a4e59d416c06b4
            c50fa09e1810ddc6b1467baeac5a3668d11b6ecaa901440016f389f80acc4db9
            77025e7f5924388c7e340a732e554440e76570f8dd71b7d640b3450d1fd5f041
            0a18f9a3494f707c717b79b4bf75c98400b096b21653b5d217cf3565c9597456
            f70703497a078763829bc01bb1cbc8fa04eadc9a6e3f6699587a9e75c94e5bab
            0036e0b2e711392cff0047d0d6b05bd2a588bc109718954259f1d86678a579a3
            120f19cfb2963f177aeb70f2d4844826262e51b80271272068ef5b3856fa8535
            aa2a88b2d41f2a0e2fda7624c2850272ac4a2f561f8f2f7a318bfd5caf969614
            9e4ac824ad3460538fdc25421beec2cc6818162d06bbed0c40a387192349db67
            a118bada6cd5ab0140ee273204f628aad1c135f770279a651e24d8c14d75a605
            9d76b96a6fd857def5e0b354b27ab937a5815d16b5fae407ff18222c6d1ed263
            be68c95f32d908bd895cd76207ae726487567f9a67dad79abec316f683b17f2d
            02bf07e0ac8b5bc6162cf94697b3c27cd1fea49b27f23ba2901871962506520c
            392da8b6ad0d99f7013fbc06c2c17a569500c8a7696481c1cd33e9b14e40b82e
            79a5f5db82571ba97bae3ad3e0479515bb0e2b0f3bfcd1fd33034efc6245eddd
            7ee2086ddae2600d8ca73e214e8c2b0bdb2b047c6a464a562ed77b73d2d841c4
            b34973551257713b753632efba348169abc90a68f42611a40126d7cb21b58695
            568186f7e569d2ff0f9e745d0487dd2eb997cafc5abf9dd102e62ff66cba87",
        sig: "
            e301345a41a39a4d72fff8df69c98075a0cc082b802fc9b2b6bc503f926b65bd
            df7f4c8f1cb49f6396afc8a70abe6d8aef0db478d4c6b2970076c6a0484fe76d
            76b3a97625d79f1ce240e7c576750d295528286f719b413de9ada3e8eb78ed57
            3603ce30d8bb761785dc30dbc320869e1a00",
    },
];

/// `@noble/curves` 2.5.0 pure Ed448 vectors from `Cyphrme/Coz/ed448_test.go`.
const ED448_NOBLE: &[Ed448Vector] = &[
    Ed448Vector {
        name: "empty message",
        prv: "
            ff230bb71b24571046fda6a69e0d8a2cc8a4f13377c468796f017ae9250f8530
            98d9494c928b5661bca8e1fd6ce21127eff1eae71a65effe10",
        pub_key: "
            7d1e98b29c2a8b2e792bb1698d515c56101c14f70ba0afe79698245a36a68e41
            ccd5438bf468d2f7c4db258090f628a58a88bf7b6a7fb0f000",
        msg: "",
        sig: "
            d8a4f13a4a9714c58d6aa0101b21950f1bfa1e358dd299834ea69a189c4df327
            f8dd9f4b10af9c8c9040455b15e076fa909f30d3523347978078530f49d010a6
            e3a67f43b646711fa9e33c1ec47698f6554bcc7203632b43aa6b506d1f62b601
            6a143b2694f977832f80c21c5c02abc71a00",
    },
    Ed448Vector {
        name: "short message",
        prv: "
            d0156a7f16a21bda00e3ee73e833f6cacd754a822ae2bcc1fb547675e669a8db
            c2be2b9817ef540cdd2e19427cc38f7afb09ccb7d09dea8bd8",
        pub_key: "
            d353d435e1515781c5d39238c85ea7ee9f86d4adbc165f3cb342d7273a017903
            67bd370d7f311980500294001363136d3c461c6df18d57c280",
        msg: "636f7a",
        sig: "
            72a4d4f424a2a9c652c0f4cd8efde02f136915b0c9a86548df7175161696e5d2
            42d264c6dc46e4d8b4c058d1f9d18e5fefd1e13c2764d20a00e25b25ea5065a8
            977ca90fe9613b4f866d74dc8853bf0f407b886ef2af39a7a40e1393d1c065d9
            19d1a004416f4cc2f9cb927f14d839d33500",
    },
    Ed448Vector {
        name: "64 byte digest",
        prv: "
            0ca4546900c9a9dc815a92cee8d56c6116181a91d4a11d28e8ccbe9069246876
            7708e3c8f041652c02318a6b85c3f0bcfb8badf596ae849ae1",
        pub_key: "
            6ba3bbe3fd141c73d06d00ea44b35e987ecee9b8451735cda986e5cefb0346e3
            e2a7b6611cf149b17b38553c5557061fa2a812a329571e9000",
        msg: "
            15a1b5167805b101295d4a5a5b1109de01e649c8da96a3eb598dcf40a73e93ec
            097aebe0f5582132d8372d1d48f3ef80039b117e6ff04cd0b84231d06e636d0c",
        sig: "
            42d575992cab5639c4eb7f4d77a404143a40ae4e7956081d617b508a07247dec
            9f0e845084c2074f28f4149370534d587494e7c0ad8a551e006d8ac153bfd5b8
            0d170603f04178795fa0e7a59cfe8b1b8225ef0179bd8ce2cafce672eaeea08f
            70c6237524c338527c0dbcd826a82ed62e00",
    },
];

/// RFC 8032 §7.5 Ed448ph `"abc"` vector (empty context).
const ED448PH_RFC8032: Ed448Vector = Ed448Vector {
    name: "abc",
    prv: "
        833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42
        ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
    pub_key: "
        259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743
        c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
    msg: "616263",
    sig: "
        822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38
        1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd
        433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3
        ad203df7dc7ce360c3cd3696d9d9fab90f00",
};

#[test]
fn ed448_and_ed448ph_params_match_registry_md() {
    for (p, sig_alg, expected_name) in [
        (Ed448::PARAMS, SigAlg::Ed448, "Ed448"),
        (Ed448ph::PARAMS, SigAlg::Ed448ph, "Ed448ph"),
    ] {
        assert_eq!(p, sig_alg.params());
        assert_eq!(p.name, expected_name);
        assert_eq!(p.genus, GenAlg::EdDsa);
        assert_eq!(p.family, FamAlg::Ec);
        assert_eq!(p.use_kind, AlgUse::Sig);
        assert_eq!(p.curve, Some(Curve::Curve448));
        assert_eq!(p.hash, "SHAKE256");
        assert_eq!(p.hash_size, 64);
        assert_eq!(p.hash_size_b64, 86);
        assert_eq!(p.pub_size, 57);
        assert_eq!(p.pub_size_b64, 76);
        assert_eq!(p.prv_size, 57);
        assert_eq!(p.prv_size_b64, 76);
        assert_eq!(p.sig_size, 114);
        assert_eq!(p.sig_size_b64, 152);
        assert!(!p.is_symmetric);
    }
}

fn check_vector<A: SigningAlgorithm>(suite: &str, v: &Ed448Vector, reg: &Registry) {
    let prv = decode_hex(v.prv);
    let pub_key = decode_hex(v.pub_key);
    let msg = decode_hex(v.msg);
    let sig = decode_hex(v.sig);

    assert_eq!(
        A::derive_public(&prv).expect("derive_public"),
        pub_key,
        "{suite}/{}: derived pub mismatch",
        v.name
    );

    let mut rng = DeterministicRng::new(0xE448);
    let got_sig = A::sign_with_rng(&prv, &msg, &mut rng).expect("sign_with_rng");
    assert_eq!(
        got_sig, sig,
        "{suite}/{}: deterministic sig mismatch",
        v.name
    );

    // Typed SigningKey & VerifyingKey round-trip
    let sk = SigningKey::<A>::from_bytes(prv.as_slice()).expect("SigningKey::from_bytes");
    assert_eq!(sk.verifying_key().public_key_bytes(), pub_key.as_slice());
    assert_eq!(sk.sign_with_rng(&msg, &mut rng).expect("typed sign"), sig);
    assert!(sk.verifying_key().verify(&msg, &sig));

    let vk = VerifyingKey::<A>::from_bytes(pub_key.as_slice()).expect("VerifyingKey::from_bytes");
    assert!(vk.verify(&msg, &sig));

    // Wire Key::consistent populates pub and 64-byte tmb from prv
    let mut k = Key {
        alg: Some(A::PARAMS.name.into()),
        prv: Some(Zeroizing::new(prv)),
        ..Key::default()
    };
    k.consistent(reg).expect("Key::consistent");
    assert_eq!(k.pub_key.as_deref(), Some(pub_key.as_slice()));
    assert_eq!(k.tmb.as_ref().expect("tmb").as_bytes().len(), 64);
    assert!(k.valid(reg));
    assert_eq!(
        k.sign_with_rng(&msg, reg, &mut rng).expect("wire sign"),
        sig
    );

    let pk = Key {
        alg: Some(A::PARAMS.name.into()),
        pub_key: Some(pub_key),
        ..Key::default()
    };
    assert!(pk.verify(&msg, &sig, reg));

    // Bit flip in signature rejected
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 1;
    assert!(!pk.verify(&msg, &bad_sig, reg));

    // Bit flip in non-empty message rejected
    if !msg.is_empty() {
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert!(!pk.verify(&bad_msg, &sig, reg));
    }
}

#[test]
fn rfc8032_and_noble_vectors_match_byte_for_byte() {
    let reg = Registry::standard();
    for v in ED448_RFC8032 {
        check_vector::<Ed448>("RFC8032", v, &reg);
    }
    for v in ED448_NOBLE {
        check_vector::<Ed448>("noble", v, &reg);
    }
    check_vector::<Ed448ph>("RFC8032ph", &ED448PH_RFC8032, &reg);
}

#[derive(Deserialize)]
struct VectorsFixture {
    keys: BTreeMap<String, Box<RawValue>>,
    cases: Vec<VectorCase>,
}

#[derive(Deserialize)]
struct VectorCase {
    name: String,
    op: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    coz: String,
    want: String,
}

#[test]
fn vectors_json_ed448_and_ed448ph_cases_pass() {
    let reg = Registry::standard();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mut count = 0usize;
    for case in &fixture.cases {
        if !case.key.starts_with("ed448") {
            continue;
        }
        assert_eq!(case.op, "verify");
        let raw_key = fixture.keys.get(&case.key).expect("fixture key");
        let key = Key::from_json_bytes(raw_key.get().as_bytes(), &reg).expect("parse ed448 key");
        let coz = Coz::from_json_bytes(case.coz.as_bytes(), &reg).expect("parse ed448 coz");
        let got = key
            .verify_coz(&coz, &reg)
            .expect("verify_coz must not error");
        let want = case.want == "valid";
        assert_eq!(got, want, "vectors.json case `{}` mismatch", case.name);
        count += 1;
    }
    assert_eq!(count, 6, "expected 4 Ed448 + 2 Ed448ph fixture cases");
}

#[test]
fn ed448_context_and_cross_alg_rejected() {
    let mut rng = DeterministicRng::new(0xC07E_0001);
    let mut prv = [0u8; 57];
    rng.fill_bytes(&mut prv);
    let msg = b"coz-ed448-domain-separation-test";

    let (pub_pure, sig_pure) = sign_ed448_custom(
        &prv,
        msg,
        b"",
        EdwardsPoint::IDENTITY,
        EdwardsPoint::IDENTITY,
        false,
    );
    let (pub_ph, sig_ph) = sign_ed448_custom(
        &prv,
        msg,
        b"",
        EdwardsPoint::IDENTITY,
        EdwardsPoint::IDENTITY,
        true,
    );
    assert_eq!(pub_pure, pub_ph);

    // Pure matches Ed448::sign_with_rng and verifies only under Ed448
    assert_eq!(Ed448::sign_with_rng(&prv, msg, &mut rng).unwrap(), sig_pure);
    assert!(Ed448::verify(&pub_pure, msg, &sig_pure));
    assert!(!Ed448ph::verify(&pub_pure, msg, &sig_pure));

    // Prehashed matches Ed448ph::sign_with_rng and verifies only under Ed448ph
    assert_eq!(Ed448ph::sign_with_rng(&prv, msg, &mut rng).unwrap(), sig_ph);
    assert!(Ed448ph::verify(&pub_ph, msg, &sig_ph));
    assert!(!Ed448::verify(&pub_ph, msg, &sig_ph));

    // Non-empty context ("ctx") rejected by BOTH Ed448 and Ed448ph
    let (_, sig_pure_ctx) = sign_ed448_custom(
        &prv,
        msg,
        b"ctx",
        EdwardsPoint::IDENTITY,
        EdwardsPoint::IDENTITY,
        false,
    );
    let (_, sig_ph_ctx) = sign_ed448_custom(
        &prv,
        msg,
        b"ctx",
        EdwardsPoint::IDENTITY,
        EdwardsPoint::IDENTITY,
        true,
    );
    assert!(!Ed448::verify(&pub_pure, msg, &sig_pure_ctx));
    assert!(!Ed448ph::verify(&pub_pure, msg, &sig_pure_ctx));
    assert!(!Ed448::verify(&pub_ph, msg, &sig_ph_ctx));
    assert!(!Ed448ph::verify(&pub_ph, msg, &sig_ph_ctx));
}

#[test]
fn ed448_bad_lengths_rejected() {
    let reg = Registry::standard();
    let mut rng = DeterministicRng::new(0xBAD_1E46);
    let now = Timestamp::from_u64(1_700_000_000).unwrap();

    for alg in ["Ed448", "Ed448ph"] {
        let good = Key::generate_with_rng(alg, Some(now), &reg, &mut rng).unwrap();
        let d = [0u8; 64];
        let sig = good.sign_with_rng(&d, &reg, &mut rng).unwrap();

        for n in [0usize, 1, 32, 56, 58, 114] {
            let mut prv = Key {
                alg: Some(alg.into()),
                prv: Some(Zeroizing::new(vec![0u8; n])),
                ..Key::default()
            };
            assert_eq!(
                prv.sign_with_rng(&d, &reg, &mut rng).unwrap_err().code(),
                ErrorCode::Key
            );
            assert!(!prv.valid(&reg));
            let expected_prv_consistent_err = if n == 0 {
                ErrorCode::Key
            } else {
                ErrorCode::KeyInconsistent
            };
            assert_eq!(
                prv.consistent(&reg).unwrap_err().code(),
                expected_prv_consistent_err
            );
            assert_eq!(
                prv.revoke_with_rng(now, &reg, &mut rng).unwrap_err().code(),
                expected_prv_consistent_err
            );

            let mut pub_k = Key {
                alg: Some(alg.into()),
                pub_key: Some(vec![0u8; n]),
                ..Key::default()
            };
            assert!(!pub_k.verify(&d, &sig, &reg));
            assert_eq!(pub_k.consistent(&reg).unwrap_err().code(), ErrorCode::Key);

            // Wrong signature length also fails verify
            assert!(!good.verify(&d, &vec![0u8; n], &reg));
        }

        // JSON unmarshal enforces consistent key lengths
        let bad_json = format!(r#"{{"alg":"{alg}","prv":"{}"}}"#, b64::encode(&[0u8; 32]));
        assert_eq!(
            Key::from_json_bytes(bad_json.as_bytes(), &reg)
                .unwrap_err()
                .code(),
            ErrorCode::KeyInconsistent
        );
    }

    // Typed key constructors also enforce exact 57-byte lengths
    for n in [0usize, 32, 56, 58] {
        assert_eq!(
            SigningKey::<Ed448>::from_bytes(vec![0u8; n])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            VerifyingKey::<Ed448>::from_bytes(vec![0u8; n])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            SigningKey::<Ed448ph>::from_bytes(vec![0u8; n])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            VerifyingKey::<Ed448ph>::from_bytes(vec![0u8; n])
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }
}

#[test]
fn ed448_invalid_pub_and_malleable_s_rejected() {
    let reg = Registry::standard();
    let mut rng = DeterministicRng::new(0x14A1_1D00);
    let now = Timestamp::from_u64(1_700_000_000).unwrap();

    for alg in ["Ed448", "Ed448ph"] {
        let good = Key::generate_with_rng(alg, Some(now), &reg, &mut rng).unwrap();
        let good_pub = good.pub_key.as_ref().unwrap();
        let d = [0x42u8; 64];
        let sig = good.sign_with_rng(&d, &reg, &mut rng).unwrap();

        let pub_y = |y: u8| {
            let mut b = [0u8; 57];
            b[0] = y;
            b
        };
        let mut y_eq_p = [0u8; 57];
        y_eq_p[..56].copy_from_slice(&ED448_P_LE);

        let mut y_eq_p_plus_1 = [0u8; 57];
        y_eq_p_plus_1[28..56].fill(0xff);

        let mut unused_bit = [0u8; 57];
        unused_bit.copy_from_slice(good_pub);
        unused_bit[56] |= 0x01;

        let mut neg_zero_id = [0u8; 57];
        neg_zero_id[0] = 1;
        neg_zero_id[56] = 0x80;

        let mut neg_zero_o2 = [0xffu8; 57];
        neg_zero_o2[0] = 0xfe;
        neg_zero_o2[28] = 0xfe;
        neg_zero_o2[56] = 0x80;

        let invalid_pubs: &[(&str, [u8; 57])] = &[
            ("off curve (y=2)", pub_y(2)),
            ("off curve (y=6)", pub_y(6)),
            ("non-canonical y=p", y_eq_p),
            ("non-canonical y=p+1", y_eq_p_plus_1),
            ("unused bit set in byte 56", unused_bit),
            ("negative zero (0, 1)|0x80", neg_zero_id),
            ("negative zero (0, -1)|0x80", neg_zero_o2),
            ("all 0xff", [0xffu8; 57]),
        ];

        for &(name, bad_pub) in invalid_pubs {
            let mut k = Key {
                alg: Some(alg.into()),
                pub_key: Some(bad_pub.to_vec()),
                ..Key::default()
            };
            assert!(!k.verify(&d, &sig, &reg), "{alg}/{name}: verify accepted");
            assert_eq!(
                k.consistent(&reg).unwrap_err().code(),
                ErrorCode::Key,
                "{alg}/{name}: consistent must reject with ErrorCode::Key"
            );
        }

        // All 4 canonical low-order points are valid curve points and pass consistent.
        for (name, pt) in torsion_points_bytes() {
            let mut k = Key {
                alg: Some(alg.into()),
                pub_key: Some(pt.to_vec()),
                ..Key::default()
            };
            k.consistent(&reg)
                .unwrap_or_else(|e| panic!("{alg}/{name} should pass consistent: {e}"));
        }

        // Malleable signature S + L must be rejected.
        let mut malleable = Vec::with_capacity(114);
        malleable.extend_from_slice(&sig[..57]);
        malleable.extend_from_slice(&add_l_le_57(&sig[57..114]));
        assert!(
            !good.verify(&d, &malleable, &reg),
            "{alg}: S + L was accepted"
        );
    }
}

#[test]
fn ed448_cofactored_low_order_and_s_bounds() {
    let reg = Registry::standard();
    let msg = b"coz";
    let pts = torsion_points_bytes();

    // Every pair of torsion points (A, R) with S = 0 satisfies [4]R = [4]([0]B - [k]A) = O.
    for alg in ["Ed448", "Ed448ph"] {
        for (a_name, a_bytes) in pts {
            let k = Key {
                alg: Some(alg.into()),
                pub_key: Some(a_bytes.to_vec()),
                ..Key::default()
            };
            for (r_name, r_bytes) in pts {
                let mut sig_s_zero = [0u8; 114];
                sig_s_zero[..57].copy_from_slice(&r_bytes);
                assert!(
                    k.verify(msg, &sig_s_zero, &reg),
                    "{alg}: S=0 with A={a_name}, R={r_name} must verify"
                );

                // S = L must be rejected
                let mut sig_s_eq_l = sig_s_zero;
                sig_s_eq_l[57..113].copy_from_slice(&ED448_L_LE);
                assert!(
                    !k.verify(msg, &sig_s_eq_l, &reg),
                    "{alg}: S=L with A={a_name}, R={r_name} must be rejected"
                );

                // S with byte 56 = 1 and byte 55 = 0 must be rejected
                let mut sig_s56_set = sig_s_zero;
                sig_s56_set[113] = 1;
                assert!(
                    !k.verify(msg, &sig_s56_set, &reg),
                    "{alg}: s[56]=1 with A={a_name}, R={r_name} must be rejected"
                );
            }
        }
    }
}

#[test]
fn ed448_non_canonical_r_rejected_end_to_end() {
    let reg = Registry::standard();
    let msg = b"coz";

    let mut identity = [0u8; 57];
    identity[0] = 1;

    // Baseline: canonical identity R with A = identity and S = 0 verifies.
    let mut canonical_sig = [0u8; 114];
    canonical_sig[..57].copy_from_slice(&identity);
    assert!(Ed448::verify(&identity, msg, &canonical_sig));
    assert!(Ed448ph::verify(&identity, msg, &canonical_sig));

    let mut y_eq_p = [0u8; 57];
    y_eq_p[..56].copy_from_slice(&ED448_P_LE);

    let mut y_eq_p_plus_1 = [0u8; 57];
    y_eq_p_plus_1[28..56].fill(0xff);

    let mut unused_bit_0 = identity;
    unused_bit_0[56] = 0x01;

    let mut unused_bit_6 = identity;
    unused_bit_6[56] = 0x40;

    let mut unused_all_low_7 = identity;
    unused_all_low_7[56] = 0x7f;

    let mut neg_zero_id = identity;
    neg_zero_id[56] = 0x80;

    let mut neg_zero_o2 = [0xffu8; 57];
    neg_zero_o2[0] = 0xfe;
    neg_zero_o2[28] = 0xfe;
    neg_zero_o2[56] = 0x80;

    let mut off_curve_y2 = [0u8; 57];
    off_curve_y2[0] = 2;

    let bad_r_cases: &[(&str, [u8; 57])] = &[
        ("y = p", y_eq_p),
        ("y = p + 1", y_eq_p_plus_1),
        ("unused bit 0 in byte 56", unused_bit_0),
        ("unused bit 6 in byte 56", unused_bit_6),
        ("all 7 unused bits in byte 56", unused_all_low_7),
        ("negative zero (0, 1)|0x80", neg_zero_id),
        ("negative zero (0, -1)|0x80", neg_zero_o2),
        ("off-curve y = 2", off_curve_y2),
    ];

    for (alg, direct_verify) in [
        ("Ed448", Ed448::verify as fn(&[u8], &[u8], &[u8]) -> bool),
        (
            "Ed448ph",
            Ed448ph::verify as fn(&[u8], &[u8], &[u8]) -> bool,
        ),
    ] {
        let mut key = Key {
            alg: Some(alg.into()),
            pub_key: Some(identity.to_vec()),
            ..Key::default()
        };
        key.consistent(&reg)
            .expect("identity key must be consistent");

        // Confirm baseline canonical Coz verifies Ok(true).
        let baseline_json = format!(
            r#"{{"pay":{{"alg":"{alg}"}},"sig":"{}"}}"#,
            b64::encode(&canonical_sig)
        );
        let baseline_coz =
            Coz::from_json_bytes(baseline_json.as_bytes(), &reg).expect("parse baseline coz");
        assert!(
            key.verify_coz(&baseline_coz, &reg)
                .expect("verify baseline"),
            "{alg}: baseline canonical R with A=identity, S=0 must verify"
        );

        for &(name, bad_r) in bad_r_cases {
            let mut sig = [0u8; 114];
            sig[..57].copy_from_slice(&bad_r);

            assert!(
                !direct_verify(&identity, msg, &sig),
                "{alg}::verify accepted non-canonical/invalid R ({name})"
            );

            let coz_json = format!(
                r#"{{"pay":{{"alg":"{alg}"}},"sig":"{}"}}"#,
                b64::encode(&sig)
            );
            let coz =
                Coz::from_json_bytes(coz_json.as_bytes(), &reg).expect("parse coz with invalid R");
            assert!(
                !key.verify_coz(&coz, &reg)
                    .expect("verify_coz must return Ok(false), not error"),
                "{alg} Key::verify_coz accepted non-canonical/invalid R ({name})"
            );
        }
    }
}

#[test]
fn ed448_torsion_mixed_order_with_nonzero_s() {
    let reg = Registry::standard();
    let mut prv = [0u8; 57];
    prv[0] = 7;
    let msg = b"coz";
    let wrong_msg = b"xoz";

    let pts = torsion_points_bytes();
    let id = decode_torsion(pts[0].1);
    let o2 = decode_torsion(pts[1].1);
    let o4_even = decode_torsion(pts[2].1);
    let o4_odd = decode_torsion(pts[3].1);

    let torsion_cases: &[(&str, EdwardsPoint, EdwardsPoint)] = &[
        ("honest", id, id),
        ("mixed R (order-2)", id, o2),
        ("mixed A (order-2)", o2, id),
        ("mixed AR (order-2)", o2, o2),
        ("mixed R (order-4 even)", id, o4_even),
        ("mixed A (order-4 even)", o4_even, id),
        ("mixed AR (order-4 even)", o4_even, o4_even),
        ("mixed R (order-4 odd)", id, o4_odd),
        ("mixed A (order-4 odd)", o4_odd, id),
        ("mixed AR (order-4 odd)", o4_odd, o4_odd),
        ("mixed A(o4_odd) R(o2)", o4_odd, o2),
    ];

    for (alg, ph) in [("Ed448", false), ("Ed448ph", true)] {
        for &(name, t_a, t_r) in torsion_cases {
            let (pub_bytes, sig_bytes) = sign_ed448_custom(&prv, msg, b"", t_a, t_r, ph);
            assert_ne!(
                &sig_bytes[57..114],
                &[0u8; 57],
                "{alg}/{name}: expected non-zero S"
            );

            let k = Key {
                alg: Some(alg.into()),
                pub_key: Some(pub_bytes.to_vec()),
                ..Key::default()
            };
            assert!(
                k.verify(msg, &sig_bytes, &reg),
                "{alg}/{name}: cofactored verify rejected valid mixed-order sig"
            );
            assert!(
                !k.verify(wrong_msg, &sig_bytes, &reg),
                "{alg}/{name}: verified wrong message"
            );

            // Malleable S + L must still be rejected even with mixed torsion
            let mut malleable = sig_bytes;
            malleable[57..114].copy_from_slice(&add_l_le_57(&sig_bytes[57..114]));
            assert!(
                !k.verify(msg, &malleable, &reg),
                "{alg}/{name}: accepted S + L"
            );
        }
    }
}

#[test]
fn ed448_key_generation_and_revocation() {
    let reg = Registry::standard();
    let mut rng = DeterministicRng::new(0x5E70_CAFE);
    let now = Timestamp::from_u64(1_700_000_000).unwrap();
    let later = Timestamp::from_u64(1_700_000_010).unwrap();

    for alg in ["Ed448", "Ed448ph"] {
        let mut k = Key::generate_with_rng(alg, Some(now), &reg, &mut rng).unwrap();
        assert_eq!(k.prv.as_ref().unwrap().len(), 57);
        assert_eq!(k.pub_key.as_ref().unwrap().len(), 57);
        assert_eq!(k.tmb.as_ref().unwrap().as_bytes().len(), 64);
        assert!(k.valid(&reg));
        k.consistent(&reg).unwrap();

        let rvk = k.revoke_with_rng(now, &reg, &mut rng).unwrap();
        assert!(k.is_revoked());
        assert_eq!(k.rvk, Some(now));
        assert!(k.verify_coz(&rvk, &reg).unwrap());

        // Classical 57-byte pub (<= 132) embeds "pub" in revoke pay.
        let rvk_pay = Pay::from_json_bytes(rvk.pay.as_deref().unwrap()).unwrap();
        assert!(rvk_pay.has_custom("pub"));
        assert_eq!(rvk_pay.now, Some(now.as_i64()));
        assert_eq!(rvk_pay.rvk, Some(now.as_i64()));

        // Revoked key refuses normal signing.
        let pay = Pay::new();
        assert_eq!(
            k.sign_pay_raw_with_rng(&pay, &reg, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Revoked
        );

        // Re-revoking succeeds and updates rvk.
        let rvk2 = k.revoke_with_key_and_rng(later, &reg, &mut rng).unwrap();
        assert_eq!(k.rvk, Some(later));
        assert!(rvk2.key.is_some());
        assert!(rvk2.key.as_ref().unwrap().verify_coz(&rvk2, &reg).unwrap());
    }

    // Typed SigningKey<Ed448> and SigningKey<Ed448ph> revocation
    let mut sk448 = SigningKey::<Ed448>::generate_with_rng(&mut rng).unwrap();
    let rvk448 = sk448.revoke_with_rng(now, &mut rng).unwrap();
    assert!(sk448.is_revoked());
    assert!(sk448.verifying_key().verify_coz(&rvk448).unwrap());
    assert_eq!(
        sk448.sign_with_rng(b"cad", &mut rng).unwrap_err().code(),
        ErrorCode::Revoked
    );

    let mut sk448ph = SigningKey::<Ed448ph>::generate_with_rng(&mut rng).unwrap();
    let rvk448ph = sk448ph.revoke_with_rng(now, &mut rng).unwrap();
    assert!(sk448ph.is_revoked());
    assert!(sk448ph.verifying_key().verify_coz(&rvk448ph).unwrap());
    assert_eq!(
        sk448ph.sign_with_rng(b"cad", &mut rng).unwrap_err().code(),
        ErrorCode::Revoked
    );
}

#[cfg(feature = "std")]
#[test]
fn ed448_std_os_rng_convenience_round_trip() {
    let mut sk = SigningKey::<Ed448>::generate().unwrap();
    let sig = sk.sign(b"hello ed448").unwrap();
    assert!(sk.verifying_key().verify(b"hello ed448", &sig));
    let rvk = sk.revoke().unwrap();
    assert!(sk.verifying_key().verify_coz(&rvk).unwrap());

    let mut sk_ph = SigningKey::<Ed448ph>::generate().unwrap();
    let sig_ph = sk_ph.sign(b"hello ed448ph").unwrap();
    assert!(sk_ph.verifying_key().verify(b"hello ed448ph", &sig_ph));
    let rvk_ph = sk_ph.revoke().unwrap();
    assert!(sk_ph.verifying_key().verify_coz(&rvk_ph).unwrap());
}

#[test]
fn direct_verify_rejects_short_and_long_sig_and_pub_without_adapter() {
    // Directly invoke `Ed448::verify` / `Ed448ph::verify` (bypassing `SigAdapter`)
    // with a valid 57-byte pub and wrong-length sig (and vice versa) so a length
    // guard mutation (`||` -> `&&`) cannot survive.
    let prv = [0x44u8; 57];
    let pub_key = Ed448::derive_public(&prv).unwrap();
    let mut rng = DeterministicRng::new(0x1234);
    let sig_pure = Ed448::sign_with_rng(&prv, b"len-check", &mut rng).unwrap();
    let sig_ph = Ed448ph::sign_with_rng(&prv, b"len-check", &mut rng).unwrap();

    for bad_sig in [&[][..], &sig_pure[..113], &[0u8; 115][..]] {
        assert!(!Ed448::verify(&pub_key, b"len-check", bad_sig));
        assert!(!Ed448ph::verify(&pub_key, b"len-check", bad_sig));
    }
    for bad_pub in [&[][..], &pub_key[..56], &[0u8; 58][..]] {
        assert!(!Ed448::verify(bad_pub, b"len-check", &sig_pure));
        assert!(!Ed448ph::verify(bad_pub, b"len-check", &sig_ph));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn ed448_and_ed448ph_sign_verify_invariants(
        seed in prop::array::uniform32(any::<u8>()),
        seed_tail in prop::collection::vec(any::<u8>(), 25..=25),
        msg in prop::collection::vec(any::<u8>(), 0..128),
        sig_flip_pos in 0usize..114,
        bit in 0u8..8,
    ) {
        let mut prv = [0u8; 57];
        prv[..32].copy_from_slice(&seed);
        prv[32..57].copy_from_slice(&seed_tail);

        let pub_pure = Ed448::derive_public(&prv).expect("derive_public Ed448");
        let pub_ph = Ed448ph::derive_public(&prv).expect("derive_public Ed448ph");
        prop_assert_eq!(&pub_pure, &pub_ph);
        prop_assert!(Ed448::check_public(&pub_pure).is_ok());
        prop_assert!(Ed448ph::check_public(&pub_ph).is_ok());

        let mut rng = DeterministicRng::new(0x9001);
        let sig_pure = Ed448::sign_with_rng(&prv, &msg, &mut rng).expect("sign Ed448");
        let sig_pure_again = Ed448::sign_with_rng(&prv, &msg, &mut rng).expect("sign Ed448 2");
        prop_assert_eq!(&sig_pure, &sig_pure_again);

        let sig_ph = Ed448ph::sign_with_rng(&prv, &msg, &mut rng).expect("sign Ed448ph");
        let sig_ph_again = Ed448ph::sign_with_rng(&prv, &msg, &mut rng).expect("sign Ed448ph 2");
        prop_assert_eq!(&sig_ph, &sig_ph_again);

        // Self-verify and cross-alg rejection
        prop_assert!(Ed448::verify(&pub_pure, &msg, &sig_pure));
        prop_assert!(Ed448ph::verify(&pub_ph, &msg, &sig_ph));
        prop_assert!(!Ed448ph::verify(&pub_pure, &msg, &sig_pure));
        prop_assert!(!Ed448::verify(&pub_ph, &msg, &sig_ph));

        // Any single-bit flip in signature fails verification
        let mask = 1u8 << bit;
        let mut bad_pure = sig_pure.clone();
        bad_pure[sig_flip_pos] ^= mask;
        prop_assert!(!Ed448::verify(&pub_pure, &msg, &bad_pure));

        let mut bad_ph = sig_ph.clone();
        bad_ph[sig_flip_pos] ^= mask;
        prop_assert!(!Ed448ph::verify(&pub_ph, &msg, &bad_ph));

        // Malleable S + L fails verification
        let mut s_plus_l_pure = sig_pure.clone();
        s_plus_l_pure[57..114].copy_from_slice(&add_l_le_57(&sig_pure[57..114]));
        prop_assert!(!Ed448::verify(&pub_pure, &msg, &s_plus_l_pure));

        let mut s_plus_l_ph = sig_ph.clone();
        s_plus_l_ph[57..114].copy_from_slice(&add_l_le_57(&sig_ph[57..114]));
        prop_assert!(!Ed448ph::verify(&pub_ph, &msg, &s_plus_l_ph));
    }
}
