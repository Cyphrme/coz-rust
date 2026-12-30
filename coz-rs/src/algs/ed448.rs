//! Built-in Coz 1.0 `Ed448` and `Ed448ph` signing algorithms (RFC 8032 signing
//! and cofactored Curve448 verification).
//!
//! Both algorithms share Curve448 key generation/derivation (57-byte seed
//! `prv`, 57-byte compressed Edwards `pub`) and follow Coz 1.0 / RFC 8032
//! verification rules (`Cyphrme/Coz/ed448.go` and `Cyphrme/Coz/registry.md`):
//! - Pure `Ed448` signs `cad` directly with `dom4(0, "")` (`ctx = ""`)
//! - `Ed448ph` signs `PH(cad) = SHAKE256(cad, 64)` with `dom4(1, "")`
//! - Cofactored verification equation `[4]R = [4]([S]B - [k]A)`
//! - Rejects `S >= L` (including any non-zero byte 56) and accepts `S = 0`
//! - Accepts canonical encodings of all low-order points for `A` and `R`
//! - Rejects non-canonical point encodings (`y >= p`, non-zero unused bits in
//!   byte 56, negative zero `x == 0 && sign == 1`, and off-curve points) in
//!   both [`SigningAlgorithm::check_public`] and [`SigningAlgorithm::verify`]

use alloc::format;
use alloc::vec::Vec;

use ed448_goldilocks_plus::{CompressedEdwardsY, EdwardsPoint, Scalar, WideScalarBytes};
use rand_core::{CryptoRng, Rng};
use zeroize::{Zeroize, Zeroizing};

use crate::alg::{AlgParams, SigAlg, SigningAlgorithm};
use crate::algs::hash::Shake256;
use crate::error::{Error, Result};

/// RFC 8032 §5.2 `dom4` domain-separation prefix for `Ed448` and `Ed448ph`.
const ED448_DOM4_PREFIX: &[u8] = b"SigEd448";

/// Ed448 key / compressed point byte length (`57` bytes).
const ED448_PUB_SIZE: usize = SigAlg::Ed448.params().pub_size;

/// Ed448 private seed byte length (`57` bytes).
const ED448_PRV_SIZE: usize = SigAlg::Ed448.params().prv_size;

/// Ed448 signature byte length (`R || S`, `114` bytes).
const ED448_SIG_SIZE: usize = SigAlg::Ed448.params().sig_size;

/// Goldilocks field prime `p = 2^448 - 2^224 - 1` in little-endian `[u8; 56]`.
const ED448_P_LE: [u8; 56] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Curve448 prime-order subgroup order `L` in little-endian `[u8; 56]`:
/// `L = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`
/// (`0x3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3`).
const ED448_L_LE: [u8; 56] = [
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
];

/// Compute `SHAKE256(parts..., out.len())` directly into `out`.
fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = shake::Shake256::default();
    for part in parts {
        shake::Update::update(&mut xof, part);
    }
    let mut reader = shake::ExtendableOutput::finalize_xof(xof);
    shake::XofReader::read(&mut reader, out);
}

/// Compute RFC 8032 `PH(M) = SHAKE256(M, 64)`.
fn shake256_64(msg: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    shake256_into(&[msg], &mut out);
    out
}

/// Strict unsigned little-endian `<` comparison on 56-byte integers.
fn le_lt_56(a: &[u8; 56], b: &[u8; 56]) -> bool {
    let mut i = 56;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Validate exact byte length for a Curve448 key component.
fn check_key_len(alg_name: &str, field: &str, expected: usize, got: usize) -> Result<()> {
    if got != expected {
        return Err(Error::InvalidKey(format!(
            "{alg_name}: expected {expected}-byte {field}, got {got}"
        )));
    }
    Ok(())
}

/// Copy a 57-byte private seed into a [`Zeroizing`] array or return
/// [`Error::InvalidKey`].
fn seed_from_slice(alg_name: &str, prv: &[u8]) -> Result<Zeroizing<[u8; ED448_PRV_SIZE]>> {
    check_key_len(alg_name, "prv", ED448_PRV_SIZE, prv.len())?;
    let mut seed = Zeroizing::new([0u8; ED448_PRV_SIZE]);
    seed.copy_from_slice(prv);
    Ok(seed)
}

/// Drop-safe zeroizing wrapper around [`WideScalarBytes`] so secret scalar
/// reduction inputs are wiped in place without unzeroized stack copies.
struct ZeroizingWide(WideScalarBytes);

impl ZeroizingWide {
    fn new() -> Self {
        Self(WideScalarBytes::default())
    }
}

impl Drop for ZeroizingWide {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Constant-time RFC 8032 §5.2.5 seed expansion.
///
/// Uses [`Scalar::from_bytes_mod_order_wide`] (constant-time wide reduction)
/// rather than `Scalar::from_bytes_mod_order` (which uses `rem_vartime`), and
/// wraps all secret temporaries in [`Zeroizing`].
#[allow(clippy::op_ref)] // Borrow secret scalar `&*a` without copying out of `Zeroizing`.
fn expand_seed(
    seed: &[u8; ED448_PRV_SIZE],
) -> (
    Zeroizing<Scalar>,
    Zeroizing<[u8; ED448_PRV_SIZE]>,
    [u8; ED448_PUB_SIZE],
) {
    let mut expanded = Zeroizing::new([0u8; ED448_SIG_SIZE]);
    shake256_into(&[seed], &mut *expanded);

    // RFC 8032 §5.2.5 clamping on the first 57 bytes:
    // clear two least significant bits, clear all bits of byte 56, set bit 447.
    expanded[0] &= 0xFC;
    expanded[56] = 0;
    expanded[55] |= 0x80;

    let mut a_wide = ZeroizingWide::new();
    a_wide.0[..ED448_PRV_SIZE].copy_from_slice(&expanded[..ED448_PRV_SIZE]);
    let a = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&a_wide.0));

    let mut prefix = Zeroizing::new([0u8; ED448_PRV_SIZE]);
    prefix.copy_from_slice(&expanded[ED448_PRV_SIZE..ED448_SIG_SIZE]);

    let pub_bytes = (&EdwardsPoint::GENERATOR * &*a).compress().0;
    (a, prefix, pub_bytes)
}

/// Exact RFC 8032 §5.2.3 canonical Curve448 point decoder.
///
/// - Enforces exact 57-byte length
/// - Rejects any non-zero unused bits in byte 56 (`bytes[56] & 0x7f != 0`)
/// - Rejects non-canonical `y >= p` (strictly requires `y < 2^448 - 2^224 - 1`)
/// - Decompresses via [`CompressedEdwardsY::decompress_unchecked`] and checks
///   [`EdwardsPoint::is_on_curve`], accepting all 4 low-order torsion points
///   `(0, 1)`, `(0, -1)`, `(-1, 0)`, and `(1, 0)` (unlike `decompress()`, which
///   rejects non-prime-order points)
/// - Rejects negative zero (`x == 0 && sign == 1`) by verifying canonical
///   re-compression equality `pt.compress().0 == arr`
fn decode_point(bytes: &[u8]) -> Option<EdwardsPoint> {
    let arr: [u8; ED448_PUB_SIZE] = bytes.try_into().ok()?;
    if (arr[56] & 0x7f) != 0 {
        return None;
    }
    let y_bytes: [u8; 56] = arr[..56].try_into().ok()?;
    if !le_lt_56(&y_bytes, &ED448_P_LE) {
        return None;
    }
    let pt = Option::<EdwardsPoint>::from(CompressedEdwardsY(arr).decompress_unchecked())?;
    if !bool::from(pt.is_on_curve()) {
        return None;
    }
    // Since `y < p` and `arr[56] & 0x7f == 0`, re-compression matches `arr`
    // iff the sign bit is canonical (in particular rejecting `x == 0, sign == 1`).
    if pt.compress().0 != arr {
        return None;
    }
    Some(pt)
}

/// Exact RFC 8032 §5.2.7 signature scalar decoder enforcing `0 <= S < L`.
///
/// Accepts `S = 0`, rejects `S >= L` and any non-zero byte 56. Never delegates
/// to `ed448_goldilocks_plus::Scalar::from_canonical_bytes`.
fn decode_scalar_lt_l(bytes: &[u8]) -> Option<Scalar> {
    let arr: [u8; ED448_PRV_SIZE] = bytes.try_into().ok()?;
    if arr[56] != 0 {
        return None;
    }
    let low: [u8; 56] = arr[..56].try_into().ok()?;
    if !le_lt_56(&low, &ED448_L_LE) {
        return None;
    }
    let mut wide = [0u8; ED448_SIG_SIZE];
    wide[..56].copy_from_slice(&low);
    Some(Scalar::from_bytes_mod_order_wide(&WideScalarBytes::from(
        wide,
    )))
}

/// Generate a fresh 57-byte Curve448 seed `prv` and 57-byte `pub`.
fn generate_keypair<R: Rng + CryptoRng>(rng: &mut R) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let mut seed = Zeroizing::new([0u8; ED448_PRV_SIZE]);
    rng.fill_bytes(&mut *seed);
    let (_a, _prefix, pub_bytes) = expand_seed(&seed);
    let mut prv = Zeroizing::new(Vec::with_capacity(ED448_PRV_SIZE));
    prv.extend_from_slice(seed.as_slice());
    (prv, pub_bytes.to_vec())
}

/// Derive the 57-byte Curve448 public key from a 57-byte seed `prv`.
fn derive_public_from_seed(alg_name: &str, prv: &[u8]) -> Result<Vec<u8>> {
    let seed = seed_from_slice(alg_name, prv)?;
    let (_a, _prefix, pub_bytes) = expand_seed(&seed);
    Ok(pub_bytes.to_vec())
}

/// Validate a 57-byte Curve448 public key per RFC 8032 §5.2.3 (matches Go
/// `Coz/ed448.go`'s `CheckPub`).
fn check_ed448_public(alg_name: &str, pub_key: &[u8]) -> Result<()> {
    check_key_len(alg_name, "pub", ED448_PUB_SIZE, pub_key.len())?;
    if decode_point(pub_key).is_none() {
        return Err(Error::InvalidKey(format!(
            "{alg_name}: invalid Curve448 public key encoding"
        )));
    }
    Ok(())
}

/// Deterministic RFC 8032 signing for `Ed448` (`ph = false`) and `Ed448ph`
/// (`ph = true`) with an empty context.
#[allow(clippy::op_ref)] // Borrow secret scalars without copying out of `Zeroizing`.
fn sign_ed448(alg_name: &str, prv: &[u8], cad: &[u8], ph: bool) -> Result<Vec<u8>> {
    let seed = seed_from_slice(alg_name, prv)?;
    let (a, prefix, pub_bytes) = expand_seed(&seed);

    let ph_digest: [u8; 64];
    let (phflag, msg): (u8, &[u8]) = if ph {
        ph_digest = shake256_64(cad);
        (1u8, &ph_digest)
    } else {
        (0u8, cad)
    };
    let dom_suffix = [phflag, 0u8]; // F, len(ctx) = 0

    let mut r_wide = ZeroizingWide::new();
    shake256_into(
        &[ED448_DOM4_PREFIX, &dom_suffix, &*prefix, msg],
        r_wide.0.as_mut_slice(),
    );
    let r = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&r_wide.0));
    let r_bytes = (&EdwardsPoint::GENERATOR * &*r).compress().0;

    let mut k_wide = [0u8; ED448_SIG_SIZE];
    shake256_into(
        &[ED448_DOM4_PREFIX, &dom_suffix, &r_bytes, &pub_bytes, msg],
        &mut k_wide,
    );
    let k = Scalar::from_bytes_mod_order_wide(&WideScalarBytes::from(k_wide));

    let ka = Zeroizing::new(&k * &*a);
    let s = &*r + &*ka;
    let s_bytes = s.to_bytes_rfc_8032();

    let mut sig = Vec::with_capacity(ED448_SIG_SIZE);
    sig.extend_from_slice(&r_bytes);
    sig.extend_from_slice(&s_bytes);
    Ok(sig)
}

/// Cofactored RFC 8032 §5.2.7 verification `[4]R = [4]([S]B - [k]A)` for
/// `Ed448` (`ph = false`) and `Ed448ph` (`ph = true`) with an empty context.
fn verify_ed448(pub_key: &[u8], cad: &[u8], sig: &[u8], ph: bool) -> bool {
    if pub_key.len() != ED448_PUB_SIZE || sig.len() != ED448_SIG_SIZE {
        return false;
    }
    let Some(s) = decode_scalar_lt_l(&sig[ED448_PUB_SIZE..ED448_SIG_SIZE]) else {
        return false;
    };
    let Some(a_pt) = decode_point(pub_key) else {
        return false;
    };
    let Some(r_pt) = decode_point(&sig[..ED448_PUB_SIZE]) else {
        return false;
    };

    let ph_digest: [u8; 64];
    let (phflag, msg): (u8, &[u8]) = if ph {
        ph_digest = shake256_64(cad);
        (1u8, &ph_digest)
    } else {
        (0u8, cad)
    };
    let dom_suffix = [phflag, 0u8]; // F, len(ctx) = 0

    let mut k_wide = [0u8; ED448_SIG_SIZE];
    shake256_into(
        &[
            ED448_DOM4_PREFIX,
            &dom_suffix,
            &sig[..ED448_PUB_SIZE],
            pub_key,
            msg,
        ],
        &mut k_wide,
    );
    let k = Scalar::from_bytes_mod_order_wide(&WideScalarBytes::from(k_wide));

    // Clear torsion on A and R before scalar multiplication:
    // `[4]([S]B - [k]A) == [4]([S]B) - [k]([4]A)`.
    let a4 = a_pt.double().double();
    let r4 = r_pt.double().double();
    let lhs4 = (EdwardsPoint::GENERATOR * s).double().double() - (a4 * k);
    lhs4 == r4
}

/// Ed448: pure RFC 8032 EdDSA over Curve448 with SHAKE256, empty context, and
/// cofactored `[4]R = [4]([S]B - [k]A)` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed448;

impl SigningAlgorithm for Ed448 {
    const PARAMS: AlgParams = SigAlg::Ed448.params();

    type Hash = Shake256;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok(generate_keypair(rng))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        derive_public_from_seed(Self::PARAMS.name, prv)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        check_ed448_public(Self::PARAMS.name, pub_key)
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        check_key_len(Self::PARAMS.name, "prv", Self::PARAMS.prv_size, prv.len())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        sign_ed448(Self::PARAMS.name, prv, cad, false)
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        verify_ed448(pub_key, cad, sig, false)
    }
}

/// Ed448ph: RFC 8032 pre-hashed EdDSA over Curve448 with SHAKE256, empty
/// context, and cofactored `[4]R = [4]([S]B - [k]A)` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed448ph;

impl SigningAlgorithm for Ed448ph {
    const PARAMS: AlgParams = SigAlg::Ed448ph.params();

    type Hash = Shake256;

    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        Ok(generate_keypair(rng))
    }

    fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
        derive_public_from_seed(Self::PARAMS.name, prv)
    }

    fn check_public(pub_key: &[u8]) -> Result<()> {
        check_ed448_public(Self::PARAMS.name, pub_key)
    }

    fn check_private(prv: &[u8]) -> Result<()> {
        check_key_len(Self::PARAMS.name, "prv", Self::PARAMS.prv_size, prv.len())
    }

    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], _rng: &mut R) -> Result<Vec<u8>> {
        sign_ed448(Self::PARAMS.name, prv, cad, true)
    }

    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        verify_ed448(pub_key, cad, sig, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_constant_matches_curve_order() {
        let order_le = ed448_goldilocks_plus::ORDER.to_le_bytes();
        assert_eq!(ED448_L_LE.as_slice(), &order_le[..56]);
    }

    #[test]
    fn decode_point_accepts_all_four_torsion_points_and_rejects_negative_zero() {
        // (0, 1): identity (order 1)
        let mut id = [0u8; 57];
        id[0] = 1;
        let pt_id = decode_point(&id).expect("(0, 1) must decode");
        assert_eq!(pt_id, EdwardsPoint::IDENTITY);
        assert_eq!(pt_id.double().double(), EdwardsPoint::IDENTITY);

        // (0, 1) with sign bit 1: negative zero -> MUST reject
        let mut id_neg_zero = id;
        id_neg_zero[56] = 0x80;
        assert!(decode_point(&id_neg_zero).is_none());

        // (0, -1): order 2, y = p - 1
        let mut o2 = [0xffu8; 57];
        o2[0] = 0xfe;
        o2[28] = 0xfe;
        o2[56] = 0x00;
        let pt_o2 = decode_point(&o2).expect("(0, -1) must decode");
        assert_ne!(pt_o2, EdwardsPoint::IDENTITY);
        assert_eq!(pt_o2.double(), EdwardsPoint::IDENTITY);
        assert_eq!(pt_o2.double().double(), EdwardsPoint::IDENTITY);

        // (0, -1) with sign bit 1: negative zero -> MUST reject
        let mut o2_neg_zero = o2;
        o2_neg_zero[56] = 0x80;
        assert!(decode_point(&o2_neg_zero).is_none());

        // (-1, 0): order 4, y = 0, x = p - 1 (even -> sign bit 0)
        let o4_even = [0u8; 57];
        let pt_o4_even = decode_point(&o4_even).expect("(-1, 0) must decode");
        assert_eq!(pt_o4_even.double(), pt_o2);
        assert_eq!(pt_o4_even.double().double(), EdwardsPoint::IDENTITY);

        // (1, 0): order 4, y = 0, x = 1 (odd -> sign bit 1)
        let mut o4_odd = [0u8; 57];
        o4_odd[56] = 0x80;
        let pt_o4_odd = decode_point(&o4_odd).expect("(1, 0) must decode");
        assert_eq!(pt_o4_odd.double(), pt_o2);
        assert_eq!(pt_o4_odd.double().double(), EdwardsPoint::IDENTITY);
        assert_ne!(pt_o4_even, pt_o4_odd);
    }

    #[test]
    fn decode_point_rejects_non_canonical_y_and_unused_bits_and_off_curve() {
        // y = p (non-canonical 0)
        let mut y_eq_p = [0u8; 57];
        y_eq_p[..56].copy_from_slice(&ED448_P_LE);
        assert!(decode_point(&y_eq_p).is_none());

        // y = p + 1 (non-canonical 1)
        let mut y_eq_p_plus_1 = [0u8; 57];
        y_eq_p_plus_1[28..56].fill(0xff);
        assert!(decode_point(&y_eq_p_plus_1).is_none());

        // Non-zero unused bits in byte 56 (bits 0..=6)
        for bit in 0..7u8 {
            let mut bad = [0u8; 57];
            bad[0] = 1;
            bad[56] = 1 << bit;
            assert!(
                decode_point(&bad).is_none(),
                "unused bit {bit} in byte 56 must be rejected"
            );
        }

        // Off-curve y = 2, y = 6, all 0xff
        let mut y2 = [0u8; 57];
        y2[0] = 2;
        assert!(decode_point(&y2).is_none());
        let mut y6 = [0u8; 57];
        y6[0] = 6;
        assert!(decode_point(&y6).is_none());
        assert!(decode_point(&[0xffu8; 57]).is_none());
    }

    #[test]
    fn decode_scalar_lt_l_enforces_strict_bounds() {
        // S = 0 accepted
        assert_eq!(decode_scalar_lt_l(&[0u8; 57]), Some(Scalar::ZERO));

        // S = L - 1 accepted
        let mut l_minus_1 = [0u8; 57];
        l_minus_1[..56].copy_from_slice(&ED448_L_LE);
        l_minus_1[0] -= 1;
        assert_eq!(
            decode_scalar_lt_l(&l_minus_1),
            Some(Scalar::ZERO - Scalar::ONE)
        );

        // S = L rejected
        let mut l_bytes = [0u8; 57];
        l_bytes[..56].copy_from_slice(&ED448_L_LE);
        assert!(decode_scalar_lt_l(&l_bytes).is_none());

        // S = L + 1 rejected
        let mut l_plus_1 = l_bytes;
        l_plus_1[0] += 1;
        assert!(decode_scalar_lt_l(&l_plus_1).is_none());

        // S with byte 56 non-zero AND byte 55 == 0 MUST be rejected
        // (guards against the `|` vs `&` bug in ed448-goldilocks-plus::Scalar::from_canonical_bytes).
        let mut high_byte_only = [0u8; 57];
        high_byte_only[56] = 1;
        assert!(decode_scalar_lt_l(&high_byte_only).is_none());

        // Wrong lengths rejected
        assert!(decode_scalar_lt_l(&[0u8; 56]).is_none());
        assert!(decode_scalar_lt_l(&[0u8; 58]).is_none());
    }
}
