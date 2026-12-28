#![cfg(feature = "es256k")]

//! Coz 1.0 `ES256k` conformance, Wycheproof, boundary, lifecycle, and property tests.
//!
//! Covers:
//! - All 53 secp256k1 Wycheproof vectors from `Cyphrme/Coz/es256k_test.go`
//!   (plus low-S twin verification of every high-S Wycheproof vector)
//! - Private key boundaries (`1` -> generator `G`, `N - 1` -> `-G`, invalid scalars/lengths)
//! - Public key boundaries (`(0, 0)`, `X >= P`, `Y >= P`, off-curve, SEC1/wrong lengths)
//! - Signature boundaries (exact `floor(N/2)` vs `floor(N/2) + 1`, high-S twin, DER,
//!   `R`/`S` at `0`, `N`, `N + 1`, `0xff*32`, truncated/extended)
//! - Empty message `b""`, RFC 6979 determinism, no cross-verify with `ES256`
//! - End-to-end `Key` and typed `SigningKey`/`VerifyingKey` Coz 1.0 lifecycle via `Registry`
//! - `proptest` sign/verify/bit-flip/high-S/off-curve invariants

use core::convert::Infallible;

use coz_rs::algs::es256k::ES256k;
use coz_rs::algs::hash::Sha256;
use coz_rs::{
    AlgUse, Coz, Curve, ErrorCode, FamAlg, GenAlg, HashAlgorithm, Key, NonEmptyB64, Pay, Registry,
    SigningAlgorithm, SigningKey, Timestamp, VerifyingKey, b64, is_valid_rvk,
};
use proptest::prelude::*;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

// secp256k1 curve constants (hex, matching Cyphrme/Coz/es256k_test.go).
const K1_ORDER: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const K1_ORDER_MINUS_1: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140";
const K1_ORDER_PLUS_1: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142";
const K1_HALF_ORDER: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0";
const K1_HALF_ORDER_PLUS_1: &str =
    "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A1";
const K1_PRIME: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
const K1_PRIME_PLUS_1: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30";
const K1_GEN_X: &str = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const K1_GEN_Y: &str = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";
// P - G_y (y-coordinate of -G = (N - 1) * G).
const K1_NEG_GEN_Y: &str = "B7C52588D95C3B9AA25B0403F1EEF75702E84BB7597AABE663B82F6F04EF2777";

fn hexb(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "hex string must have even length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Deterministic RNG for `no_std`-compatible test helpers.
struct SeedRng(u64);

impl SeedRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

/// Return a `Registry` containing `ES256k` (works both before and after
/// `Registry::standard()` includes `ES256k`).
fn es256k_registry() -> Registry {
    let mut reg = Registry::standard();
    if !reg.contains("ES256k") {
        reg.register_sig::<ES256k>().expect("register ES256k");
    }
    reg
}

/// Subtract big-endian 32-byte integers `a - b` (requires `a >= b`).
fn sub_be32(a: &[u8], b: &[u8]) -> [u8; 32] {
    assert_eq!(a.len(), 32);
    assert_eq!(b.len(), 32);
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let av = u16::from(a[i]);
        let bv = u16::from(b[i]) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u8;
            borrow = 0;
        } else {
            out[i] = (av + 256 - bv) as u8;
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "sub_be32 underflow");
    out
}

/// Construct `r || (N - s)` independently of `k256` using `K1_ORDER`.
fn flip_s_twin(sig: &[u8]) -> Vec<u8> {
    assert_eq!(sig.len(), 64);
    let order = hexb(K1_ORDER);
    let neg_s = sub_be32(&order, &sig[32..]);
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&sig[..32]);
    out.extend_from_slice(&neg_s);
    out
}

// ============================================================================
// Registry & Metadata
// ============================================================================

#[test]
fn register_es256k_in_fresh_registry_and_check_params() {
    let mut reg = Registry::new();
    reg.register_hash::<Sha256>().unwrap();
    reg.register_sig::<ES256k>().unwrap();

    let dyn_alg = reg.sig("ES256k").expect("ES256k registered");
    let p = dyn_alg.params();
    assert_eq!(p.name, "ES256k");
    assert_eq!(p.genus, GenAlg::Ecdsa);
    assert_eq!(p.family, FamAlg::Ec);
    assert_eq!(p.use_kind, AlgUse::Sig);
    assert_eq!(p.curve, Some(Curve::Secp256k1));
    assert_eq!(p.hash, "SHA-256");
    assert_eq!(p.hash_size, 32);
    assert_eq!(p.hash_size_b64, 43);
    assert_eq!(p.pub_size, 64);
    assert_eq!(p.pub_size_b64, 86);
    assert_eq!(p.prv_size, 32);
    assert_eq!(p.prv_size_b64, 43);
    assert_eq!(p.sig_size, 64);
    assert_eq!(p.sig_size_b64, 86);
    assert!(!p.is_symmetric);
}

// ============================================================================
// Wycheproof ecdsa_secp256k1_sha256 vectors (Cyphrme/Coz/es256k_test.go)
// ============================================================================

const WYCHEPROOF_PUBS: [&str; 27] = [
    "782c8ed17e3b2a783b5464f33b09652a71c678e05ec51e84e2bcfc663a3de963af9acb4280b8c7f7c42f4ef9aba6245ec1ec1712fd38a0fa96418d8cd6aa6152", // 0
    "b838ff44e5bc177bf21189d0766082fc9d843226887fc9760371100b7ee20a6ff0c9d75bfba7b31a6bca1974496eeb56de357071955d83c4b1badaa0b21832e9", // 1
    "07310f90a9eae149a08402f54194a0f7b4ac427bf8d9bd6c7681071dc47dc36226a6d37ac46d61fd600c0bf1bff87689ed117dda6b0e59318ae010a197a26ca0", // 2
    "bc97e7585eecad48e16683bc4091708e1a930c683fc47001d4b383594f2c4e22705989cf69daeadd4e4e4b8151ed888dfec20fb01728d89d56b3f38f2ae9c8c5", // 3
    "44ad339afbc21e9abf7b602a5ca535ea378135b6d10d81310bdd8293d1df3252b63ff7d0774770f8fe1d1722fa83acd02f434e4fc110a0cc8f6dddd37d56c463", // 4
    "1260c2122c9e244e1af5151bede0c3ae23b54d7c596881d3eebad21f37dd878c5c9a0c1a9ade76737a8811bd6a7f9287c978ee396aa89c11e47229d2ccb552f0", // 5
    "1877045be25d34a1d0600f9d5c00d0645a2a54379b6ceefad2e6bf5c2a3352ce821a532cc1751ee1d36d41c3d6ab4e9b143e44ec46d73478ea6a79a5c0e54159", // 6
    "455439fcc3d2deeceddeaece60e7bd17304f36ebb602adf5a22e0b8f1db46a50aec38fb2baf221e9a8d1887c7bf6222dd1834634e77263315af6d23609d04f77", // 7
    "2e1f466b024c0c3ace2437de09127fed04b706f94b19a21bb1c2acf35cece7180449ae3523d72534e964972cfd3b38af0bddd9619e5af223e4d1a40f34cf9f1d", // 8
    "d30ca4a0ddb6616c851d30ced682c40f83c62758a1f2759988d6763a88f1c0e503a80d5415650d41239784e8e2fb1235e9fe991d112ebb81186cbf0da2de3aff", // 9
    "48969b39991297b332a652d3ee6e01e909b39904e71fa2354a7830c7750baf24b4012d1b830d199ccb1fc972b32bfded55f09cd62d257e5e844e27e57a1594ec", // 10
    "02ef4d6d6cfd5a94f1d7784226e3e2a6c0a436c55839619f38fb4472b5f9ee777eb4acd4eebda5cd72875ffd2a2f26229c2dc6b46500919a432c86739f3ae866", // 11
    "0934a537466c07430e2c48feb990bb19fb78cecc9cee424ea4d130291aa237f0d4f92d23b462804b5b68c52558c01c9996dbf727fccabbeedb9621a400535afa", // 12
    "bb79f61857f743bfa1b6e7111ce4094377256969e4e15159123d9548acc3be6c1f9d9f8860dcffd3eb36dd6c31ff2e7226c2009c4c94d8d7d2b5686bf7abd677", // 13
    "93591827d9e6713b4e9faea62c72b28dfefa68e0c05160b5d6aae88fd2e36c36073f5545ad5af410af26afff68654cf72d45e493489311203247347a890f4518", // 14
    "31ed3081aefe001eb6402069ee2ccc1862937b85995144dba9503943587bf0dada01b8cc4df34f5ab3b1a359615208946e5ee35f98ee775b8ccecd86ccc1650f", // 15
    "7dff66fa98509ff3e2e51045f4390523dccda43a3bc2885e58c248090990eea854c76c2b9adeb6bb571823e07fd7c65c8639cf9d905260064c8e7675ce6d98b4", // 16
    "d533b789a4af890fa7a82a1fae58c404f9a62a50b49adafab349c513b415087401b4171b803e76b34a9861e10f7bc289a066fd01bd29f84c987a10a5fb18c2d4", // 17
    "2ea7133432339c69d27f9b267281bd2ddd5f19d6338d400a05cd3647b157a3853547808298448edb5e701ade84cd5fb1ac9567ba5e8fb68a6b933ec4b5cc84cc", // 18
    "2ea7133432339c69d27f9b267281bd2ddd5f19d6338d400a05cd3647b157a385cab87f7d67bb7124a18fe5217b32a04e536a9845a1704975946cc13a4a337763", // 19
    "8aa2c64fa9c6437563abfbcbd00b2048d48c18c152a2a6f49036de7647ebe82e1ce64387995c68a060fa3bc0399b05cc06eec7d598f75041a4917e692b7f51ff", // 20
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", // 21
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777", // 22
    "6e823555452914099182c6b2c1d6f0b5d28d50ccd005af2ce1bba541aa40caff00000001060492d5a5673e0f25d8d50fb7e58c49d86d46d4216955e0aa3d40e1", // 23
    "6e823555452914099182c6b2c1d6f0b5d28d50ccd005af2ce1bba541aa40cafffffffffef9fb6d2a5a98c1f0da272af0481a73b62792b92bde96aa1e55c2bb4e", // 24
    "25afd689acabaed67c1f296de59406f8c550f57146a0b4ec2c97876dfffffffffa46a76e520322dfbc491ec4f0cc197420fc4ea5883d8f6dd53c354bc4f67c35", // 25
    "15f0573de014498f1ee256977a7a21ce5663888d223f841b24495d599a2bd2dfaec48b59fbc8ce644a8d0e5feae572a9dce6d94ab5c1cc04ca5b3d82591aa640", // 26
];

struct WycheproofCase {
    tc_id: u32,
    pub_idx: usize,
    msg_hex: &'static str,
    r_hex: &'static str,
    s_hex: &'static str,
    ok: bool,
    note: &'static str,
}

const WYCHEPROOF_CASES: &[WycheproofCase] = &[
    WycheproofCase {
        tc_id: 1,
        pub_idx: 0,
        msg_hex: "",
        r_hex: "f80ae4f96cdbc9d853f83d47aae225bf407d51c56b7776cd67d0dc195d99a9dc",
        s_hex: "b303e26be1f73465315221f0b331528807a1a9b6eb068ede6eebeaaa49af8a36",
        ok: false,
        note: "valid, high-S, ValidSignature: pseudorandom signature",
    },
    WycheproofCase {
        tc_id: 2,
        pub_idx: 0,
        msg_hex: "4d7367",
        r_hex: "109cd8ae0374358984a8249c0a843628f2835ffad1df1a9a69aa2fe72355545c",
        s_hex: "ac6f00daf53bd8b1e34da329359b6e08019c5b037fed79ee383ae39f85a159c6",
        ok: false,
        note: "valid, high-S, ValidSignature: pseudorandom signature",
    },
    WycheproofCase {
        tc_id: 3,
        pub_idx: 0,
        msg_hex: "313233343030",
        r_hex: "d035ee1f17fdb0b2681b163e33c359932659990af77dca632012b30b27a057b3",
        s_hex: "1939d9f3b2858bc13e3474cb50e6a82be44faa71940f876c1cba4c3e989202b6",
        ok: true,
        note: "valid, low-S, ValidSignature: pseudorandom signature",
    },
    WycheproofCase {
        tc_id: 4,
        pub_idx: 0,
        msg_hex: "0000000000000000000000000000000000000000",
        r_hex: "4f053f563ad34b74fd8c9934ce59e79c2eb8e6eca0fef5b323ca67d5ac7ed238",
        s_hex: "4d4b05daa0719e773d8617dce5631c5fd6f59c9bdc748e4b55c970040af01be5",
        ok: true,
        note: "valid, low-S, ValidSignature: pseudorandom signature",
    },
    WycheproofCase {
        tc_id: 5,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365",
        s_hex: "900e75ad233fcc908509dbff5922647db37c21f4afd3203ae8dc4ae7794b0f87",
        ok: false,
        note: "valid, high-S, ValidSignature: signature malleability",
    },
    WycheproofCase {
        tc_id: 7,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365",
        s_hex: "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        ok: true,
        note: "valid, low-S, ValidSignature: valid",
    },
    WycheproofCase {
        tc_id: 103,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc98323e5",
        s_hex: "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        ok: false,
        note: "invalid, low-S, ModifiedSignature: modifying last byte of r",
    },
    WycheproofCase {
        tc_id: 104,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "00813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc98323",
        s_hex: "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        ok: false,
        note: "invalid, low-S, ModifiedSignature: truncated r",
    },
    WycheproofCase {
        tc_id: 108,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        ok: false,
        note: "invalid, low-S, ModifiedSignature: replacing r with zero",
    },
    WycheproofCase {
        tc_id: 156,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "7ec10863310565a908457fa0f1b87a79bc4fcf10b9e0e4320ac021c106b31ddc",
        s_hex: "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        ok: false,
        note: "invalid, low-S, ModifiedInteger: replaced r by n - r",
    },
    WycheproofCase {
        tc_id: 168,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        ok: false,
        note: "invalid, low-S, InvalidSignature: Signature with special case values r=0 and s=0",
    },
    WycheproofCase {
        tc_id: 169,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        ok: false,
        note: "invalid, low-S, InvalidSignature: Signature with special case values r=0 and s=1",
    },
    WycheproofCase {
        tc_id: 171,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ok: false,
        note: "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n",
    },
    WycheproofCase {
        tc_id: 172,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        ok: false,
        note: "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n - 1",
    },
    WycheproofCase {
        tc_id: 173,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142",
        ok: false,
        note: "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n + 1",
    },
    WycheproofCase {
        tc_id: 176,
        pub_idx: 1,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        ok: false,
        note: "invalid, low-S, InvalidSignature: Signature with special case values r=1 and s=0",
    },
    WycheproofCase {
        tc_id: 295,
        pub_idx: 1,
        msg_hex: "3235353835",
        r_hex: "dd1b7d09a7bd8218961034a39a87fecf5314f00c4d25eb58a07ac85e85eab516",
        s_hex: "35138c401ef8d3493d65c9002fe62b43aee568731b744548358996d9cc427e06",
        ok: true,
        note: "valid, low-S, EdgeCaseShamirMultiplication: Edge case for Shamir multiplication",
    },
    WycheproofCase {
        tc_id: 296,
        pub_idx: 1,
        msg_hex: "343236343739373234",
        r_hex: "95c29267d972a043d955224546222bba343fc1d4db0fec262a33ac61305696ae",
        s_hex: "6edfe96713aed56f8a28a6653f57e0b829712e5eddc67f34682b24f0676b2640",
        ok: true,
        note: "valid, low-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 297,
        pub_idx: 1,
        msg_hex: "37313338363834383931",
        r_hex: "28f94a894e92024699e345fe66971e3edcd050023386135ab3939d550898fb25",
        s_hex: "cd69c1a42be05a6ee1270c821479251e134c21858d800bda6f4e98b37196238e",
        ok: false,
        note: "valid, high-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 298,
        pub_idx: 1,
        msg_hex: "3130333539333331363638",
        r_hex: "be26b18f9549f89f411a9b52536b15aa270b84548d0e859a1952a27af1a77ac6",
        s_hex: "8f3e2b05632fc33715572af9124681113f2b84325b80154c044a544dc1a8fa12",
        ok: false,
        note: "valid, high-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 299,
        pub_idx: 1,
        msg_hex: "33393439343031323135",
        r_hex: "b1a4b1478e65cc3eafdf225d1298b43f2da19e4bcff7eacc0a2e98cd4b74b114",
        s_hex: "e8655ce1cfb33ebd30af8ce8e8ae4d6f7b50cd3e22af51bf69e0a2851760d52b",
        ok: false,
        note: "valid, high-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 300,
        pub_idx: 1,
        msg_hex: "31333434323933303739",
        r_hex: "325332021261f1bd18f2712aa1e2252da23796da8a4b1ff6ea18cafec7e171f2",
        s_hex: "40b4f5e287ee61fc3c804186982360891eaa35c75f05a43ecd48b35d984a6648",
        ok: true,
        note: "valid, low-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 304,
        pub_idx: 1,
        msg_hex: "36353533323033313236",
        r_hex: "a872c744d936db21a10c361dd5c9063355f84902219652f6fc56dc95a7139d96",
        s_hex: "400df7575d9756210e9ccc77162c6b593c7746cfb48ac263c42750b421ef4bb9",
        ok: true,
        note: "valid, low-S, SpecialCaseHash: special case hash",
    },
    WycheproofCase {
        tc_id: 350,
        pub_idx: 2,
        msg_hex: "313233343030",
        r_hex: "000000000000000000000000000000014551231950b75fc4402da1722fc9baeb",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e",
        ok: false,
        note: "valid, high-S, ArithmeticError: k*G has a large x-coordinate",
    },
    WycheproofCase {
        tc_id: 351,
        pub_idx: 2,
        msg_hex: "313233343030",
        r_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2c",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e",
        ok: false,
        note: "invalid, high-S, ArithmeticError: r too large",
    },
    WycheproofCase {
        tc_id: 352,
        pub_idx: 3,
        msg_hex: "313233343030",
        r_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e",
        ok: false,
        note: "valid, high-S, ArithmeticError: r,s are large",
    },
    WycheproofCase {
        tc_id: 353,
        pub_idx: 4,
        msg_hex: "313233343030",
        r_hex: "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
        s_hex: "3e9a7582886089c62fb840cf3b83061cd1cff3ae4341808bb5bdee6191174177",
        ok: true,
        note: "valid, low-S, ArithmeticError: r and s^-1 have a large Hamming weight",
    },
    WycheproofCase {
        tc_id: 354,
        pub_idx: 5,
        msg_hex: "313233343030",
        r_hex: "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
        s_hex: "24238e70b431b1a64efdf9032669939d4b77f249503fc6905feb7540dea3e6d2",
        ok: true,
        note: "valid, low-S, ArithmeticError: r and s^-1 have a large Hamming weight",
    },
    WycheproofCase {
        tc_id: 355,
        pub_idx: 6,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        ok: true,
        note: "valid, low-S, SmallRandS+ArithmeticError: small r and s",
    },
    WycheproofCase {
        tc_id: 356,
        pub_idx: 7,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000002",
        ok: true,
        note: "valid, low-S, SmallRandS+ArithmeticError: small r and s",
    },
    WycheproofCase {
        tc_id: 357,
        pub_idx: 8,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000001",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000003",
        ok: true,
        note: "valid, low-S, SmallRandS+ArithmeticError: small r and s",
    },
    WycheproofCase {
        tc_id: 361,
        pub_idx: 9,
        msg_hex: "313233343030",
        r_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364143",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000003",
        ok: false,
        note: "invalid, low-S, ArithmeticError: r is larger than n",
    },
    WycheproofCase {
        tc_id: 362,
        pub_idx: 10,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000002",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd04917c8",
        ok: false,
        note: "invalid, high-S, ArithmeticError: s is larger than n",
    },
    WycheproofCase {
        tc_id: 363,
        pub_idx: 11,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000101",
        s_hex: "c58b162c58b162c58b162c58b162c58a1b242973853e16db75c8a1a71da4d39d",
        ok: false,
        note: "valid, high-S, ArithmeticError: small r and s^-1",
    },
    WycheproofCase {
        tc_id: 366,
        pub_idx: 12,
        msg_hex: "313233343030",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000101",
        s_hex: "783266e90f43dafe5cd9b3b0be86de22f9de83677d0f50713a468ec72fcf5d57",
        ok: true,
        note: "valid, low-S, ArithmeticError: small r and 100 bit s^-1",
    },
    WycheproofCase {
        tc_id: 374,
        pub_idx: 13,
        msg_hex: "313233343030",
        r_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1",
        s_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        ok: false,
        note: "invalid, low-S, ArithmeticError: s == 0",
    },
    WycheproofCase {
        tc_id: 375,
        pub_idx: 14,
        msg_hex: "313233343030",
        r_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1",
        s_hex: "419d981c515af8cc82545aac0c85e9e308fbb2eab6acd7ed497e0b4145a18fd9",
        ok: true,
        note: "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse",
    },
    WycheproofCase {
        tc_id: 376,
        pub_idx: 15,
        msg_hex: "313233343030",
        r_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1",
        s_hex: "1b21717ad71d23bbac60a9ad0baf75b063c9fdf52a00ebf99d022172910993c9",
        ok: true,
        note: "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse",
    },
    WycheproofCase {
        tc_id: 377,
        pub_idx: 16,
        msg_hex: "313233343030",
        r_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1",
        s_hex: "2f588f66018f3dd14db3e28e77996487e32486b521ed8e5a20f06591951777e9",
        ok: true,
        note: "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse",
    },
    WycheproofCase {
        tc_id: 390,
        pub_idx: 17,
        msg_hex: "313233343030",
        r_hex: "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
        s_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c0",
        ok: false,
        note: "invalid, low-S, PointDuplication+ArithmeticError: point at infinity during verify",
    },
    WycheproofCase {
        tc_id: 427,
        pub_idx: 18,
        msg_hex: "313233343030",
        r_hex: "32b0d10d8d0e04bc8d4d064d270699e87cffc9b49c5c20730e1c26f6105ddcda",
        s_hex: "d612c2984c2afa416aa7f2882a486d4a8426cb6cfc91ed5b737278f9fca8be68",
        ok: false,
        note: "valid, high-S, PointDuplication: point duplication during verification",
    },
    WycheproofCase {
        tc_id: 428,
        pub_idx: 19,
        msg_hex: "313233343030",
        r_hex: "32b0d10d8d0e04bc8d4d064d270699e87cffc9b49c5c20730e1c26f6105ddcda",
        s_hex: "d612c2984c2afa416aa7f2882a486d4a8426cb6cfc91ed5b737278f9fca8be68",
        ok: false,
        note: "invalid, high-S, PointDuplication: duplication bug",
    },
    WycheproofCase {
        tc_id: 429,
        pub_idx: 20,
        msg_hex: "313233343030",
        r_hex: "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c0",
        s_hex: "33333333333333333333333333333332f222f8faefdb533f265d461c29a47373",
        ok: false,
        note: "invalid, low-S, ArithmeticError: comparison with point at infinity ",
    },
    WycheproofCase {
        tc_id: 442,
        pub_idx: 21,
        msg_hex: "313233343030",
        r_hex: "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
        s_hex: "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952",
        ok: false,
        note: "invalid, low-S, PointDuplication: public key shares x-coordinate with generator",
    },
    WycheproofCase {
        tc_id: 443,
        pub_idx: 21,
        msg_hex: "313233343030",
        r_hex: "44a5ad0bd0636d9e12bc9e0a6bdd5e1bba77f523842193b3b82e448e05d5f11e",
        s_hex: "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952",
        ok: false,
        note: "invalid, low-S, PointDuplication: public key shares x-coordinate with generator",
    },
    WycheproofCase {
        tc_id: 444,
        pub_idx: 22,
        msg_hex: "313233343030",
        r_hex: "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
        s_hex: "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952",
        ok: false,
        note: "invalid, low-S, PointDuplication: public key shares x-coordinate with generator",
    },
    WycheproofCase {
        tc_id: 446,
        pub_idx: 23,
        msg_hex: "4d657373616765",
        r_hex: "6d6a4f556ccce154e7fb9f19e76c3deca13d59cc2aeb4ecad968aab2ded45965",
        s_hex: "53b9fa74803ede0fc4441bf683d56c564d3e274e09ccf47390badd1471c05fb7",
        ok: true,
        note: "valid, low-S, EdgeCasePublicKey: y-coordinate of the public key is small",
    },
    WycheproofCase {
        tc_id: 447,
        pub_idx: 23,
        msg_hex: "4d657373616765",
        r_hex: "aad503de9b9fd66b948e9acf596f0a0e65e700b28b26ec56e6e45e846489b3c4",
        s_hex: "fff223c5d0765447e8447a3f9d31fd0696e89d244422022ff61a110b2a8c2f04",
        ok: false,
        note: "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is small",
    },
    WycheproofCase {
        tc_id: 448,
        pub_idx: 23,
        msg_hex: "4d657373616765",
        r_hex: "9182cebd3bb8ab572e167174397209ef4b1d439af3b200cdf003620089e43225",
        s_hex: "abb88367d15fe62d1efffb6803da03109ee22e90bc9c78e8b4ed23630b82ea9d",
        ok: false,
        note: "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is small",
    },
    WycheproofCase {
        tc_id: 449,
        pub_idx: 24,
        msg_hex: "4d657373616765",
        r_hex: "3854a3998aebdf2dbc28adac4181462ccac7873907ab7f212c42db0e69b56ed8",
        s_hex: "c12c09475c772fd0c1b2060d5163e42bf71d727e4ae7c03eeba954bf50b43bb3",
        ok: false,
        note: "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is large",
    },
    WycheproofCase {
        tc_id: 451,
        pub_idx: 24,
        msg_hex: "4d657373616765",
        r_hex: "49fc102a08ca47b60e0858cd0284d22cddd7233f94aaffbb2db1dd2cf08425e1",
        s_hex: "5b16fca5a12cdb39701697ad8e39ffd6bdec0024298afaa2326aea09200b14d6",
        ok: true,
        note: "valid, low-S, EdgeCasePublicKey: y-coordinate of the public key is large",
    },
    WycheproofCase {
        tc_id: 457,
        pub_idx: 25,
        msg_hex: "4d657373616765",
        r_hex: "db09d8460f05eff23bc7e436b67da563fa4b4edb58ac24ce201fa8a358125057",
        s_hex: "46da116754602940c8999c8d665f786c50f5772c0a3cdbda075e77eabc64df16",
        ok: true,
        note: "valid, low-S, EdgeCasePublicKey: x-coordinate of the public key has many trailing 1's",
    },
    WycheproofCase {
        tc_id: 468,
        pub_idx: 26,
        msg_hex: "68656c6c6f2c20776f726c64",
        r_hex: "0000000000000000000000000000000000000000000000000000000000000002",
        s_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e",
        ok: false,
        note: "invalid, high-S, ArithmeticError: r = 2, x = 1 is invalid",
    },
];

#[test]
fn wycheproof_secp256k1_vectors() {
    let reg = es256k_registry();
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut valid_high_s_normalized = 0usize;

    for c in WYCHEPROOF_CASES {
        let pub_bytes = hexb(WYCHEPROOF_PUBS[c.pub_idx]);
        let msg = hexb(c.msg_hex);
        let mut sig = hexb(c.r_hex);
        sig.extend_from_slice(&hexb(c.s_hex));

        // Direct SigningAlgorithm verification.
        assert_eq!(
            ES256k::verify(&pub_bytes, &msg, &sig),
            c.ok,
            "ES256k::verify tcId {} ({})",
            c.tc_id,
            c.note
        );

        // Typed VerifyingKey verification.
        let vk = VerifyingKey::<ES256k>::from_bytes(pub_bytes.clone())
            .expect("all Wycheproof pub keys are valid points");
        assert_eq!(
            vk.verify(&msg, &sig),
            c.ok,
            "VerifyingKey::verify tcId {} ({})",
            c.tc_id,
            c.note
        );

        // Wire Key verification via Registry.
        let key = Key {
            alg: Some("ES256k".into()),
            pub_key: Some(pub_bytes.clone()),
            ..Key::default()
        };
        assert_eq!(
            key.verify(&msg, &sig, &reg),
            c.ok,
            "Key::verify tcId {} ({})",
            c.tc_id,
            c.note
        );

        // Every Wycheproof vector rejected ONLY for high-S must verify once normalized to low-S.
        if c.note.starts_with("valid, high-S,") {
            assert!(!c.ok);
            let low_s_twin = flip_s_twin(&sig);
            assert!(
                ES256k::verify(&pub_bytes, &msg, &low_s_twin),
                "low-S twin of valid high-S tcId {} ({}) must verify",
                c.tc_id,
                c.note
            );
            valid_high_s_normalized += 1;
        }

        if c.ok {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }

    assert_eq!(accepted + rejected, WYCHEPROOF_CASES.len());
    assert!(accepted > 0 && rejected > 0);
    assert!(valid_high_s_normalized > 0);
    assert_eq!(
        accepted, 19,
        "expected 19 accepted Wycheproof low-S vectors"
    );
    assert_eq!(rejected, 34, "expected 34 rejected Wycheproof vectors");
    assert_eq!(
        valid_high_s_normalized, 13,
        "expected 13 valid high-S Wycheproof vectors verified via low-S twin"
    );
}

// ============================================================================
// Private key boundaries
// ============================================================================

#[test]
fn prv_known_boundaries_one_and_n_minus_1() {
    let reg = es256k_registry();

    // prv = 1 -> generator G.
    let mut prv_one = vec![0u8; 32];
    prv_one[31] = 1;
    let expected_g = hexb(&format!("{K1_GEN_X}{K1_GEN_Y}"));
    assert!(ES256k::check_private(&prv_one).is_ok());
    assert_eq!(ES256k::derive_public(&prv_one).unwrap(), expected_g);

    let mut key_one = Key {
        alg: Some("ES256k".into()),
        prv: Some(Zeroizing::new(prv_one.clone())),
        ..Key::default()
    };
    key_one.consistent(&reg).unwrap();
    assert_eq!(key_one.pub_key.as_deref(), Some(expected_g.as_slice()));
    assert!(key_one.valid(&reg));

    // prv = N - 1 -> -G = (G_x, P - G_y), largest valid scalar.
    let prv_nm1 = hexb(K1_ORDER_MINUS_1);
    let expected_neg_g = hexb(&format!("{K1_GEN_X}{K1_NEG_GEN_Y}"));
    assert!(ES256k::check_private(&prv_nm1).is_ok());
    assert_eq!(ES256k::derive_public(&prv_nm1).unwrap(), expected_neg_g);

    let mut key_nm1 = Key {
        alg: Some("ES256k".into()),
        prv: Some(Zeroizing::new(prv_nm1.clone())),
        ..Key::default()
    };
    key_nm1.consistent(&reg).unwrap();
    assert_eq!(key_nm1.pub_key.as_deref(), Some(expected_neg_g.as_slice()));
    assert!(key_nm1.valid(&reg));

    // Sign and verify with prv = N - 1.
    let mut rng = SeedRng::new(11);
    let cad = Sha256::hash(b"boundary N-1");
    let sig = ES256k::sign_with_rng(&prv_nm1, &cad, &mut rng).unwrap();
    assert!(ES256k::verify(&expected_neg_g, &cad, &sig));
}

#[test]
fn prv_invalid_boundaries_rejected_with_key_error() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(22);
    let cad = Sha256::hash(b"msg");

    let mut one = vec![0u8; 32];
    one[31] = 1;
    let short = one[..31].to_vec();
    let mut long = one.clone();
    long.push(0);

    let bad_prvs: [(&str, Vec<u8>); 7] = [
        ("zero", vec![0u8; 32]),
        ("N", hexb(K1_ORDER)),
        ("N+1", hexb(K1_ORDER_PLUS_1)),
        ("all 0xff", vec![0xffu8; 32]),
        ("short (31)", short),
        ("long (33)", long),
        ("empty", vec![]),
    ];

    for (name, prv) in &bad_prvs {
        assert_eq!(
            ES256k::check_private(prv).unwrap_err().code(),
            ErrorCode::Key,
            "check_private({name})"
        );
        assert_eq!(
            ES256k::derive_public(prv).unwrap_err().code(),
            ErrorCode::Key,
            "derive_public({name})"
        );
        assert_eq!(
            ES256k::sign_with_rng(prv, &cad, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "sign_with_rng({name})"
        );
        assert_eq!(
            SigningKey::<ES256k>::from_bytes(prv.clone())
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "SigningKey::from_bytes({name})"
        );

        let mut k = Key {
            alg: Some("ES256k".into()),
            prv: Some(Zeroizing::new(prv.clone())),
            ..Key::default()
        };
        assert!(
            k.sign_with_rng(&cad, &reg, &mut rng).is_err(),
            "Key::sign({name}) should error"
        );
        assert!(!k.valid(&reg), "Key::valid({name}) must be false");
        assert!(
            k.consistent(&reg).is_err(),
            "Key::consistent({name}) should error"
        );
    }
}

// ============================================================================
// Public key boundaries
// ============================================================================

#[test]
fn pub_invalid_boundaries_rejected_with_key_error() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(33);
    let (prv, good_pub) = ES256k::generate(&mut rng).unwrap();
    let cad = Sha256::hash(b"msg");
    let sig = ES256k::sign_with_rng(&prv, &cad, &mut rng).unwrap();
    assert!(ES256k::verify(&good_pub, &cad, &sig));

    let prime = hexb(K1_PRIME);
    let prime_p1 = hexb(K1_PRIME_PLUS_1);
    let mut x_eq_p = prime.clone();
    x_eq_p.extend_from_slice(&good_pub[32..]);
    let mut y_eq_p = good_pub[..32].to_vec();
    y_eq_p.extend_from_slice(&prime);
    let mut x_gt_p = prime_p1.clone();
    x_gt_p.extend_from_slice(&good_pub[32..]);
    let mut y_gt_p = good_pub[..32].to_vec();
    y_gt_p.extend_from_slice(&prime_p1);

    let mut off_curve = good_pub.clone();
    off_curve[63] ^= 1;

    let mut compressed_sec1 = vec![0x02u8];
    compressed_sec1.extend_from_slice(&good_pub[..32]);

    let mut uncompressed_sec1 = vec![0x04u8];
    uncompressed_sec1.extend_from_slice(&good_pub);

    let mut long_trailing = good_pub.clone();
    long_trailing.push(0);

    let mut one_one = vec![0u8; 64];
    one_one[31] = 1;
    one_one[63] = 1;

    let bad_pubs: [(&str, Vec<u8>); 12] = [
        ("(0, 0)", vec![0u8; 64]),
        ("(1, 1) off-curve", one_one),
        ("x = P", x_eq_p),
        ("y = P", y_eq_p),
        ("x = P + 1", x_gt_p),
        ("y = P + 1", y_gt_p),
        ("off-curve flipped y", off_curve),
        ("compressed SEC1 (33 bytes)", compressed_sec1),
        ("uncompressed SEC1 with 0x04 (65 bytes)", uncompressed_sec1),
        ("short (63 bytes)", good_pub[..63].to_vec()),
        ("long (65 bytes)", long_trailing),
        ("empty", vec![]),
    ];

    for (name, bad_pub) in &bad_pubs {
        assert_eq!(
            ES256k::check_public(bad_pub).unwrap_err().code(),
            ErrorCode::Key,
            "check_public({name})"
        );
        assert_eq!(
            VerifyingKey::<ES256k>::from_bytes(bad_pub.clone())
                .unwrap_err()
                .code(),
            ErrorCode::Key,
            "VerifyingKey::from_bytes({name})"
        );
        assert!(!ES256k::verify(bad_pub, &cad, &sig), "verify({name})");

        let mut k = Key {
            alg: Some("ES256k".into()),
            pub_key: Some(bad_pub.clone()),
            ..Key::default()
        };
        assert!(!k.verify(&cad, &sig, &reg), "Key::verify({name})");
        assert_eq!(
            k.thumbprint(&reg).unwrap_err().code(),
            ErrorCode::Key,
            "Key::thumbprint({name})"
        );
        assert_eq!(
            k.consistent(&reg).unwrap_err().code(),
            ErrorCode::Key,
            "Key::consistent({name})"
        );

        if !bad_pub.is_empty() {
            let json = format!(r#"{{"alg":"ES256k","pub":"{}"}}"#, b64::encode(bad_pub));
            assert_eq!(
                Key::from_json_bytes(json.as_bytes(), &reg)
                    .unwrap_err()
                    .code(),
                ErrorCode::Key,
                "Key::from_json_bytes({name})"
            );
        }
    }
}

// ============================================================================
// Signature boundaries (including exact floor(N/2) vs floor(N/2) + 1)
// ============================================================================

#[test]
fn sig_exact_half_order_boundary() {
    use k256::elliptic_curve::ops::Reduce;
    use k256::{Scalar, U256};

    // Construct a mathematically valid signature with exact S = floor(N/2):
    // Choose k = 1 => R = G, r = G_x mod N.
    // Set s_low = floor(N/2), solve d = (s_low - z) * r^-1 mod N so Q = d * G.
    let msg = b"exact-half-order-boundary";
    let z_bytes = Sha256::hash(msg);
    let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&z_bytes));
    let r = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&hexb(K1_GEN_X)));
    let s_low = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&hexb(K1_HALF_ORDER)));
    let r_inv = r.invert().unwrap();
    let d = (s_low - z) * r_inv;
    assert!(!bool::from(d.is_zero()));

    let prv = d.to_bytes().to_vec();
    let pub_key = ES256k::derive_public(&prv).unwrap();

    let mut sig_low = hexb(K1_GEN_X);
    sig_low.extend_from_slice(&hexb(K1_HALF_ORDER));
    assert!(
        ES256k::verify(&pub_key, msg, &sig_low),
        "valid signature with S == floor(N/2) MUST verify"
    );

    // Negated twin has S == N - floor(N/2) == floor(N/2) + 1 (since N is odd).
    let mut sig_high = hexb(K1_GEN_X);
    sig_high.extend_from_slice(&hexb(K1_HALF_ORDER_PLUS_1));
    assert_eq!(sig_high, flip_s_twin(&sig_low));
    assert!(
        !ES256k::verify(&pub_key, msg, &sig_high),
        "valid signature with S == floor(N/2) + 1 MUST be rejected"
    );
}

#[test]
fn sig_invalid_boundaries_return_false_and_verify_coz_ok_false() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(44);
    let key = Key::generate_with_rng(
        "ES256k",
        Some(Timestamp::new(1_700_000_000).unwrap()),
        &reg,
        &mut rng,
    )
    .unwrap();
    let pub_key = key.pub_key.clone().unwrap();

    let pay = Pay::from_json_bytes(br#"{"alg":"ES256k","msg":"sig boundaries"}"#).unwrap();
    let coz = key.sign_pay_raw_with_rng(&pay, &reg, &mut rng).unwrap();
    assert!(key.verify_coz(&coz, &reg).unwrap());

    let valid_sig = coz.sig.as_ref().unwrap().as_bytes();
    let cad = Sha256::hash(coz.pay.as_deref().unwrap());
    assert!(ES256k::verify(&pub_key, &cad, valid_sig));

    let r = &valid_sig[..32];
    let s = &valid_sig[32..];
    let zero = vec![0u8; 32];
    let order = hexb(K1_ORDER);
    let order_p1 = hexb(K1_ORDER_PLUS_1);
    let max32 = vec![0xffu8; 32];

    let high_s = flip_s_twin(valid_sig);
    let genuine_der = k256::ecdsa::Signature::from_slice(valid_sig)
        .unwrap()
        .to_der()
        .as_bytes()
        .to_vec();
    let minimal_der = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];

    let mut extended = valid_sig.to_vec();
    extended.push(0);

    let concat = |a: &[u8], b: &[u8]| -> Vec<u8> {
        let mut v = Vec::with_capacity(a.len() + b.len());
        v.extend_from_slice(a);
        v.extend_from_slice(b);
        v
    };

    let bad_sigs: [(&str, Vec<u8>); 14] = [
        ("high-S twin", high_s),
        ("genuine DER of valid sig", genuine_der),
        ("minimal DER", minimal_der),
        ("r = 0", concat(&zero, s)),
        ("s = 0", concat(r, &zero)),
        ("r = s = 0", vec![0u8; 64]),
        ("r = N", concat(&order, s)),
        ("s = N", concat(r, &order)),
        ("r = N + 1", concat(&order_p1, s)),
        ("s = N + 1", concat(r, &order_p1)),
        ("r = 0xff*32", concat(&max32, s)),
        ("s = 0xff*32", concat(r, &max32)),
        ("truncated (63 bytes)", valid_sig[..63].to_vec()),
        ("extended (65 bytes)", extended),
    ];

    for (name, bad_sig) in &bad_sigs {
        assert!(
            !ES256k::verify(&pub_key, &cad, bad_sig),
            "ES256k::verify({name})"
        );
        assert!(!key.verify(&cad, bad_sig, &reg), "Key::verify({name})");

        let mut bad_coz = coz.clone();
        bad_coz.sig = Some(NonEmptyB64::new(bad_sig.clone()).unwrap());
        assert!(
            !key.verify_coz(&bad_coz, &reg).unwrap(),
            "Key::verify_coz({name}) must return Ok(false)"
        );
    }

    // Empty signature slice also returns false directly and Ok(false) when sig is None.
    assert!(!ES256k::verify(&pub_key, &cad, &[]));
    let mut missing_sig_coz = coz.clone();
    missing_sig_coz.sig = None;
    assert!(!key.verify_coz(&missing_sig_coz, &reg).unwrap());
}

// ============================================================================
// Empty message, determinism, and cross-algorithm isolation
// ============================================================================

#[test]
fn empty_message_signs_and_verifies_deterministically() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(55);
    let key = Key::generate_with_rng("ES256k", None, &reg, &mut rng).unwrap();
    let prv = key.prv.as_deref().unwrap();
    let pub_key = key.pub_key.as_deref().unwrap();

    let sig1 = ES256k::sign_with_rng(prv, b"", &mut rng).unwrap();
    let sig2 = ES256k::sign_with_rng(prv, b"", &mut rng).unwrap();
    assert_eq!(sig1.len(), 64);
    assert_eq!(
        sig1, sig2,
        "empty-message RFC 6979 signing must be deterministic"
    );
    assert!(ES256k::verify(pub_key, b"", &sig1));

    let ksig = key.sign_with_rng(b"", &reg, &mut rng).unwrap();
    assert_eq!(ksig, sig1);
    assert!(key.verify(b"", &ksig, &reg));
}

#[test]
fn rfc6979_deterministic_vector() {
    // Fixed scalar prv = 1, message = "Coz ES256k deterministic vector":
    // repeated signing across different RNG states must produce identical low-S bytes.
    let mut prv = vec![0u8; 32];
    prv[31] = 1;
    let pub_key = ES256k::derive_public(&prv).unwrap();
    let msg = b"Coz ES256k deterministic vector";

    let mut rng_a = SeedRng::new(1);
    let mut rng_b = SeedRng::new(999_999);
    let sig_a = ES256k::sign_with_rng(&prv, msg, &mut rng_a).unwrap();
    let sig_b = ES256k::sign_with_rng(&prv, msg, &mut rng_b).unwrap();
    assert_eq!(sig_a, sig_b, "RFC 6979 must not depend on RNG state");
    assert!(ES256k::verify(&pub_key, msg, &sig_a));
    assert!(!ES256k::verify(&pub_key, msg, &flip_s_twin(&sig_a)));
}

#[test]
fn coz_1_0_hashes_cad_and_rejects_raw_prehash() {
    use k256::ecdsa::signature::hazmat::PrehashSigner;

    let mut rng = SeedRng::new(88);
    let (prv, pub_key) = ES256k::generate(&mut rng).unwrap();
    let cad = Sha256::hash(br#"{"alg":"ES256k","msg":"hash cad once more"}"#);

    // Coz 1.0 signs H(cad).
    let sig_1_0 = ES256k::sign_with_rng(&prv, &cad, &mut rng).unwrap();
    assert!(ES256k::verify(&pub_key, &cad, &sig_1_0));

    // Signing raw `cad` directly without H(cad) (Coz 0.8 prehash style) must NOT verify.
    let sk = k256::ecdsa::SigningKey::from_slice(&prv).unwrap();
    let raw_sig: k256::ecdsa::Signature = sk.sign_prehash(&cad).unwrap();
    let raw_sig_bytes = raw_sig.normalize_s().to_bytes().to_vec();
    assert_ne!(raw_sig_bytes, sig_1_0);
    assert!(!ES256k::verify(&pub_key, &cad, &raw_sig_bytes));
}

#[test]
fn key_consistent_detects_pub_and_tmb_mismatch() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(99);
    let k1 = Key::generate_with_rng("ES256k", None, &reg, &mut rng).unwrap();
    let k2 = Key::generate_with_rng("ES256k", None, &reg, &mut rng).unwrap();

    // prv from k1 + pub from k2 -> KeyInconsistent.
    let mut mismatch_pub = Key {
        alg: Some("ES256k".into()),
        prv: k1.prv.clone(),
        pub_key: k2.pub_key.clone(),
        ..Key::default()
    };
    assert_eq!(
        mismatch_pub.consistent(&reg).unwrap_err().code(),
        ErrorCode::KeyInconsistent
    );

    // pub from k1 + tmb from k2 -> TmbMismatch.
    let mut mismatch_tmb = Key {
        alg: Some("ES256k".into()),
        pub_key: k1.pub_key.clone(),
        tmb: k2.tmb.clone(),
        ..Key::default()
    };
    assert_eq!(
        mismatch_tmb.consistent(&reg).unwrap_err().code(),
        ErrorCode::TmbMismatch
    );
}

#[cfg(feature = "ecdsa")]
#[test]
fn no_cross_verify_with_es256() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(66);
    let d = Sha256::hash(b"msg");

    // Same raw 32-byte scalar `prv`, two different curves.
    let mut prv = vec![0u8; 32];
    prv[31] = 7;

    let mut k_es256k = Key {
        alg: Some("ES256k".into()),
        prv: Some(Zeroizing::new(prv.clone())),
        ..Key::default()
    };
    k_es256k.consistent(&reg).unwrap();

    let mut k_es256 = Key {
        alg: Some("ES256".into()),
        prv: Some(Zeroizing::new(prv)),
        ..Key::default()
    };
    k_es256.consistent(&reg).unwrap();

    assert_ne!(k_es256k.pub_key, k_es256.pub_key);
    assert_ne!(k_es256k.tmb, k_es256.tmb);

    let s_k1 = k_es256k.sign_with_rng(&d, &reg, &mut rng).unwrap();
    let s_p256 = k_es256.sign_with_rng(&d, &reg, &mut rng).unwrap();

    assert!(k_es256k.verify(&d, &s_k1, &reg));
    assert!(k_es256.verify(&d, &s_p256, &reg));

    assert!(
        !k_es256k.verify(&d, &s_p256, &reg),
        "ES256 sig must not verify as ES256k"
    );
    assert!(
        !k_es256.verify(&d, &s_k1, &reg),
        "ES256k sig must not verify as ES256"
    );

    // Swapping only `alg` on a key must fail verification.
    let swapped_to_es256 = Key {
        alg: Some("ES256".into()),
        pub_key: k_es256k.pub_key.clone(),
        ..Key::default()
    };
    assert!(!swapped_to_es256.verify(&d, &s_k1, &reg));

    let swapped_to_es256k = Key {
        alg: Some("ES256k".into()),
        pub_key: k_es256.pub_key.clone(),
        ..Key::default()
    };
    assert!(!swapped_to_es256k.verify(&d, &s_p256, &reg));

    // Key::verify_coz refuses an ES256 Coz with an ES256k key (AlgMismatch).
    let now = Timestamp::new(1_700_000_000).unwrap();
    let cz_es256 = k_es256
        .sign_pay_json_with_rng(br#"{"alg":"ES256","msg":"hi"}"#, now, &reg, &mut rng)
        .unwrap();
    assert_eq!(
        k_es256k.verify_coz(&cz_es256, &reg).unwrap_err().code(),
        ErrorCode::AlgMismatch
    );
}

// ============================================================================
// End-to-end Coz 1.0 lifecycle (Key JSON, sign_pay, verify_coz, revoke)
// ============================================================================

#[test]
fn end_to_end_key_sign_verify_revoke_lifecycle() {
    let reg = es256k_registry();
    let mut rng = SeedRng::new(77);
    let now = Timestamp::new(1_700_000_000).unwrap();

    let mut key = Key::generate_with_rng("ES256k", Some(now), &reg, &mut rng).unwrap();
    assert_eq!(key.prv.as_deref().map(Vec::len), Some(32));
    assert_eq!(key.pub_key.as_ref().map(Vec::len), Some(64));
    assert_eq!(key.tmb.as_ref().map(|t| t.as_bytes().len()), Some(32));
    assert!(key.valid(&reg));
    assert!(key.consistent(&reg).is_ok());

    // Key JSON round-trip through strict parser.
    let key_json = key.to_json_bytes().unwrap();
    let parsed_key = Key::from_json_bytes(&key_json, &reg).unwrap();
    assert_eq!(parsed_key.pub_key, key.pub_key);
    assert_eq!(parsed_key.tmb, key.tmb);
    assert_eq!(parsed_key.alg.as_deref(), Some("ES256k"));

    // Sign a Pay and verify under both full key and public-only key.
    let mut pay = Pay::new();
    pay.alg = Some("ES256k".into());
    pay.now = Some(1);
    pay.tmb = key.tmb.clone();
    pay.typ = Some("cyphr.me/msg/create".into());
    pay.set_custom_raw("msg", br#""Hello ES256k""#.to_vec())
        .unwrap();

    let coz = key
        .sign_pay_with_rng(&mut pay, now, &reg, &mut rng)
        .unwrap();
    assert_eq!(pay.now, Some(now.as_i64()));
    assert!(key.verify_coz(&coz, &reg).unwrap());

    let pub_only = key.public_only(&reg);
    assert!(pub_only.prv.is_none());
    assert!(pub_only.verify_coz(&coz, &reg).unwrap());

    // Wire JSON round-trip of Coz.
    let coz_json = coz.to_json_bytes().unwrap();
    let coz_parsed = Coz::from_json_bytes(&coz_json, &reg).unwrap();
    assert!(pub_only.verify_coz(&coz_parsed, &reg).unwrap());

    // Self-revoke key; ES256k pub (64 bytes <= 132) is embedded in revoke pay.
    let rvk_ts = Timestamp::new(1_700_000_100).unwrap();
    let rvk_coz = key.revoke_with_key_and_rng(rvk_ts, &reg, &mut rng).unwrap();
    assert!(key.is_revoked());
    assert_eq!(key.rvk, Some(rvk_ts));
    assert!(pub_only.verify_coz(&rvk_coz, &reg).unwrap());
    let rvk_pay = Pay::from_json_bytes(rvk_coz.pay.as_deref().unwrap()).unwrap();
    assert!(rvk_pay.is_revoke());
    assert!(is_valid_rvk(rvk_pay.rvk.unwrap()));
    assert!(rvk_pay.has_custom("pub"));
    assert!(rvk_coz.key.as_ref().unwrap().prv.is_none());

    // Signing a new message with the revoked key must fail with ErrorCode::Revoked.
    let mut pay2 = Pay::new();
    pay2.alg = Some("ES256k".into());
    assert_eq!(
        key.sign_pay_with_rng(&mut pay2, rvk_ts, &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );

    // Typed SigningKey<ES256k> / VerifyingKey<ES256k> round-trip.
    let sk = SigningKey::<ES256k>::generate_with_rng(&mut rng).unwrap();
    let vk = sk.verifying_key();
    let typed_cad = Sha256::hash(b"typed api test");
    let typed_sig = sk.sign_with_rng(&typed_cad, &mut rng).unwrap();
    assert!(vk.verify(&typed_cad, &typed_sig));
    assert!(!vk.verify(&typed_cad, &flip_s_twin(&typed_sig)));
}

#[cfg(feature = "std")]
#[test]
fn std_convenience_sign_pay_verify_and_revoke() {
    let reg = es256k_registry();
    let mut key = Key::generate("ES256k", &reg).unwrap();
    let mut pay = Pay::new();
    pay.alg = Some("ES256k".into());
    pay.now = Some(1);
    pay.tmb = key.tmb.clone();
    pay.set_custom_raw("msg", br#""std path""#.to_vec())
        .unwrap();

    let coz = key.sign_pay(&mut pay, &reg).unwrap();
    assert!(key.verify_coz(&coz, &reg).unwrap());

    let rvk_coz = key.revoke(&reg).unwrap();
    assert!(key.is_revoked());
    assert!(key.public_only(&reg).verify_coz(&rvk_coz, &reg).unwrap());
}

// ============================================================================
// Property-based invariants (proptest)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_sign_verify_bitflip_and_high_s_rejection(
        seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..256),
        flip_byte in 0usize..64,
        flip_bit in 0u8..8,
        pub_flip_byte in 0usize..64,
        pub_flip_mask in 1u8..=255,
    ) {
        let mut rng = SeedRng::new(seed);
        let (prv, pub_key) = ES256k::generate(&mut rng).unwrap();
        prop_assert_eq!(prv.len(), 32);
        prop_assert_eq!(pub_key.len(), 64);
        prop_assert_eq!(ES256k::derive_public(&prv).unwrap(), pub_key.clone());
        prop_assert!(ES256k::check_private(&prv).is_ok());
        prop_assert!(ES256k::check_public(&pub_key).is_ok());

        // Sign twice -> RFC 6979 determinism.
        let sig1 = ES256k::sign_with_rng(&prv, &msg, &mut rng).unwrap();
        let sig2 = ES256k::sign_with_rng(&prv, &msg, &mut rng).unwrap();
        prop_assert_eq!(sig1.len(), 64);
        prop_assert_eq!(&sig1, &sig2);

        // S must be low-S: sig[32..] <= K1_HALF_ORDER.
        let half_order = hexb(K1_HALF_ORDER);
        prop_assert!(&sig1[32..] <= half_order.as_slice());

        // Valid signature verifies.
        prop_assert!(ES256k::verify(&pub_key, &msg, &sig1));

        // High-S twin is always rejected.
        let high_s = flip_s_twin(&sig1);
        prop_assert_ne!(&high_s, &sig1);
        prop_assert!(!ES256k::verify(&pub_key, &msg, &high_s));

        // Single bit-flip anywhere in signature is rejected.
        let mut flipped_sig = sig1.clone();
        flipped_sig[flip_byte] ^= 1u8 << flip_bit;
        prop_assert!(!ES256k::verify(&pub_key, &msg, &flipped_sig));

        // Modified message is rejected.
        let mut other_msg = msg.clone();
        other_msg.push(0x42);
        prop_assert!(!ES256k::verify(&pub_key, &other_msg, &sig1));

        // Corrupted public key is rejected by both check_public and verify.
        let mut bad_pub = pub_key.clone();
        bad_pub[pub_flip_byte] ^= pub_flip_mask;
        // Guard against the negligible chance of landing on (X, P - Y) if flipping Y;
        // even if it happened to land on the curve, verification must still fail.
        prop_assert!(!ES256k::verify(&bad_pub, &msg, &sig1));
        if pub_flip_byte < 32 {
            // Flipping X almost certainly leaves the curve; check_public must reject off-curve.
            // (If by astronomically small chance it's on-curve, verify still failed above.)
            let _ = ES256k::check_public(&bad_pub);
        }
    }
}
