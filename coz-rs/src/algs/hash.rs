//! Built-in Coz 1.0 cryptographic hash algorithms.
//!
//! Implements all 11 normative Coz 1.0 hash algorithms behind Cargo feature
//! gates:
//!
//! - `sha2`: [`Sha224`], [`Sha256`], [`Sha384`], [`Sha512`]
//! - `sha3`: [`Sha3_224`], [`Sha3_256`], [`Sha3_384`], [`Sha3_512`],
//!   [`Shake128`], [`Shake256`]
//! - `blake3`: [`Blake3`]
//!
//! Every enabled hash implements [`HashAlgorithm`] with clone-safe streaming
//! via [`HashStreamer`]. When the `symmetric` feature is enabled, every
//! enabled hash also implements [`HmacHashAlgorithm`].

#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
use alloc::boxed::Box;
#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
use alloc::vec::Vec;

#[cfg(any(feature = "sha2", feature = "sha3"))]
use digest::Digest;
#[cfg(all(feature = "symmetric", any(feature = "sha2", feature = "sha3")))]
use zeroize::Zeroize;
#[cfg(any(
    feature = "blake3",
    all(
        feature = "symmetric",
        any(feature = "sha2", feature = "sha3", feature = "blake3")
    )
))]
use zeroize::Zeroizing;

#[cfg(all(
    feature = "symmetric",
    any(feature = "sha2", feature = "sha3", feature = "blake3")
))]
use crate::alg::HmacHashAlgorithm;
#[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
use crate::alg::{AlgParams, FamAlg, GenAlg, HashAlgorithm, HashStreamer};
#[cfg(all(
    feature = "symmetric",
    any(feature = "sha2", feature = "sha3", feature = "blake3")
))]
use crate::error::Result;

// ============================================================================
// Streaming adapters
// ============================================================================

#[cfg(any(feature = "sha2", feature = "sha3"))]
struct DigestStreamer<D>(D);

#[cfg(any(feature = "sha2", feature = "sha3"))]
impl<D: Digest + Clone + Send + 'static> HashStreamer for DigestStreamer<D> {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize_box(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_vec()
    }

    fn clone_box(&self) -> Box<dyn HashStreamer> {
        Box::new(Self(self.0.clone()))
    }
}

#[cfg(feature = "sha3")]
struct ShakeStreamer<const RATE: usize, const OUT_LEN: usize>(shake::Shake<RATE>);

#[cfg(feature = "sha3")]
impl<const RATE: usize, const OUT_LEN: usize> HashStreamer for ShakeStreamer<RATE, OUT_LEN> {
    fn update(&mut self, data: &[u8]) {
        shake::Update::update(&mut self.0, data);
    }

    fn finalize_box(self: Box<Self>) -> Vec<u8> {
        let mut out = alloc::vec![0u8; OUT_LEN];
        let mut reader = shake::ExtendableOutput::finalize_xof(self.0);
        shake::XofReader::read(&mut reader, &mut out);
        out
    }

    fn clone_box(&self) -> Box<dyn HashStreamer> {
        Box::new(Self(self.0.clone()))
    }
}

#[cfg(feature = "blake3")]
struct Blake3Streamer(Zeroizing<blake3::Hasher>);

#[cfg(feature = "blake3")]
impl HashStreamer for Blake3Streamer {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize_box(self: Box<Self>) -> Vec<u8> {
        let hash = Zeroizing::new(self.0.finalize());
        hash.as_bytes().to_vec()
    }

    fn clone_box(&self) -> Box<dyn HashStreamer> {
        Box::new(Self(Zeroizing::new((*self.0).clone())))
    }
}

// ============================================================================
// RFC 2104 zeroizing HMAC helpers
// ============================================================================

/// Compute RFC 2104 HMAC directly over a stack-allocated [`Digest`] hasher
/// without intermediate heap allocations for key blocks or hash state.
///
/// Used for `SHA-2` and `SHA-3` built-in hashes so all key-derived material
/// (`k_block`, `ipad`, `opad`, inner digest, and `Digest` state) is zeroized
/// on drop.
#[cfg(all(feature = "symmetric", any(feature = "sha2", feature = "sha3")))]
fn rfc2104_hmac_digest<D: Digest, const BLOCK_SIZE: usize, const OUT_SIZE: usize>(
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut k_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let mut hashed = D::digest(key);
        let copy_len = hashed.len().min(BLOCK_SIZE);
        k_block[..copy_len].copy_from_slice(&hashed[..copy_len]);
        hashed.as_mut_slice().zeroize();
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    drop(k_block);

    let mut inner_h = D::new();
    inner_h.update(ipad.as_slice());
    inner_h.update(data);
    let mut inner = Zeroizing::new([0u8; OUT_SIZE]);
    {
        let mut digest = inner_h.finalize();
        inner.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    }
    drop(ipad);

    let mut outer_h = D::new();
    outer_h.update(opad.as_slice());
    outer_h.update(inner.as_slice());
    let out = outer_h.finalize().to_vec();
    drop(inner);
    drop(opad);

    Ok(out)
}

/// Compute RFC 2104 HMAC using a hash's streaming interface and block size.
///
/// Used for `SHAKE128` (block size 168), `SHAKE256` (block size 136), and
/// `BLAKE3` (block size 64), matching Go's `crypto/hmac.New`.
#[cfg(all(feature = "symmetric", any(feature = "sha3", feature = "blake3")))]
fn rfc2104_hmac<H: HashAlgorithm, const BLOCK_SIZE: usize>(
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut k_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Zeroizing::new(match H::new_streamer() {
            Some(mut s) => {
                s.update(key);
                s.finalize_box()
            },
            None => H::hash(key),
        });
        let copy_len = hashed.len().min(BLOCK_SIZE);
        k_block[..copy_len].copy_from_slice(&hashed[..copy_len]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    drop(k_block);

    let inner = Zeroizing::new(match H::new_streamer() {
        Some(mut s) => {
            s.update(ipad.as_slice());
            s.update(data);
            s.finalize_box()
        },
        None => {
            let mut buf = Zeroizing::new(Vec::with_capacity(BLOCK_SIZE + data.len()));
            buf.extend_from_slice(ipad.as_slice());
            buf.extend_from_slice(data);
            H::hash(&buf)
        },
    });
    drop(ipad);

    let outer = match H::new_streamer() {
        Some(mut s) => {
            s.update(opad.as_slice());
            s.update(&inner);
            s.finalize_box()
        },
        None => {
            let mut buf = Zeroizing::new(Vec::with_capacity(BLOCK_SIZE + inner.len()));
            buf.extend_from_slice(opad.as_slice());
            buf.extend_from_slice(&inner);
            H::hash(&buf)
        },
    };
    drop(inner);
    drop(opad);

    Ok(outer)
}

// ============================================================================
// SHA-2 family (feature = "sha2")
// ============================================================================

#[cfg(feature = "sha2")]
macro_rules! impl_sha2_hash {
    ($(#[$meta:meta])* $name:ident, $inner:ty, $wire:literal, $size:literal, $block:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name;

        impl HashAlgorithm for $name {
            const PARAMS: AlgParams = AlgParams::hash($wire, GenAlg::Sha2, FamAlg::Sha, $size);

            fn hash(data: &[u8]) -> Vec<u8> {
                <$inner as Digest>::digest(data).to_vec()
            }

            fn new_streamer() -> Option<Box<dyn HashStreamer>> {
                Some(Box::new(DigestStreamer(<$inner as Digest>::new())))
            }
        }

        #[cfg(feature = "symmetric")]
        impl HmacHashAlgorithm for $name {
            fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
                rfc2104_hmac_digest::<$inner, $block, $size>(key, data)
            }
        }
    };
}

#[cfg(feature = "sha2")]
impl_sha2_hash!(
    /// SHA-224 (`"SHA-224"`, 28-byte digest).
    Sha224,
    sha2::Sha224,
    "SHA-224",
    28,
    64
);

#[cfg(feature = "sha2")]
impl_sha2_hash!(
    /// SHA-256 (`"SHA-256"`, 32-byte digest).
    Sha256,
    sha2::Sha256,
    "SHA-256",
    32,
    64
);

#[cfg(feature = "sha2")]
impl_sha2_hash!(
    /// SHA-384 (`"SHA-384"`, 48-byte digest).
    Sha384,
    sha2::Sha384,
    "SHA-384",
    48,
    128
);

#[cfg(feature = "sha2")]
impl_sha2_hash!(
    /// SHA-512 (`"SHA-512"`, 64-byte digest).
    Sha512,
    sha2::Sha512,
    "SHA-512",
    64,
    128
);

// ============================================================================
// SHA-3 and SHAKE family (feature = "sha3")
// ============================================================================

#[cfg(feature = "sha3")]
macro_rules! impl_sha3_hash {
    ($(#[$meta:meta])* $name:ident, $inner:ty, $wire:literal, $size:literal, $block:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name;

        impl HashAlgorithm for $name {
            const PARAMS: AlgParams = AlgParams::hash($wire, GenAlg::Sha3, FamAlg::Sha, $size);

            fn hash(data: &[u8]) -> Vec<u8> {
                <$inner as Digest>::digest(data).to_vec()
            }

            fn new_streamer() -> Option<Box<dyn HashStreamer>> {
                Some(Box::new(DigestStreamer(<$inner as Digest>::new())))
            }
        }

        #[cfg(feature = "symmetric")]
        impl HmacHashAlgorithm for $name {
            fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
                rfc2104_hmac_digest::<$inner, $block, $size>(key, data)
            }
        }
    };
}

#[cfg(feature = "sha3")]
impl_sha3_hash!(
    /// SHA3-224 (`"SHA3-224"`, 28-byte digest).
    Sha3_224,
    sha3::Sha3_224,
    "SHA3-224",
    28,
    144
);

#[cfg(feature = "sha3")]
impl_sha3_hash!(
    /// SHA3-256 (`"SHA3-256"`, 32-byte digest).
    Sha3_256,
    sha3::Sha3_256,
    "SHA3-256",
    32,
    136
);

#[cfg(feature = "sha3")]
impl_sha3_hash!(
    /// SHA3-384 (`"SHA3-384"`, 48-byte digest).
    Sha3_384,
    sha3::Sha3_384,
    "SHA3-384",
    48,
    104
);

#[cfg(feature = "sha3")]
impl_sha3_hash!(
    /// SHA3-512 (`"SHA3-512"`, 64-byte digest).
    Sha3_512,
    sha3::Sha3_512,
    "SHA3-512",
    64,
    72
);

/// SHAKE128 (`"SHAKE128"`, fixed 32-byte Coz default output).
#[cfg(feature = "sha3")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shake128;

#[cfg(feature = "sha3")]
impl HashAlgorithm for Shake128 {
    const PARAMS: AlgParams = AlgParams::hash("SHAKE128", GenAlg::Sha3, FamAlg::Sha, 32);

    fn hash(data: &[u8]) -> Vec<u8> {
        let mut xof = shake::Shake128::default();
        shake::Update::update(&mut xof, data);
        let mut out = alloc::vec![0u8; 32];
        let mut reader = shake::ExtendableOutput::finalize_xof(xof);
        shake::XofReader::read(&mut reader, &mut out);
        out
    }

    fn new_streamer() -> Option<Box<dyn HashStreamer>> {
        Some(Box::new(ShakeStreamer::<168, 32>(
            shake::Shake128::default(),
        )))
    }
}

#[cfg(all(feature = "sha3", feature = "symmetric"))]
impl HmacHashAlgorithm for Shake128 {
    fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        rfc2104_hmac::<Self, 168>(key, data)
    }
}

/// SHAKE256 (`"SHAKE256"`, fixed 64-byte Coz default output).
#[cfg(feature = "sha3")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shake256;

#[cfg(feature = "sha3")]
impl HashAlgorithm for Shake256 {
    const PARAMS: AlgParams = AlgParams::hash("SHAKE256", GenAlg::Sha3, FamAlg::Sha, 64);

    fn hash(data: &[u8]) -> Vec<u8> {
        let mut xof = shake::Shake256::default();
        shake::Update::update(&mut xof, data);
        let mut out = alloc::vec![0u8; 64];
        let mut reader = shake::ExtendableOutput::finalize_xof(xof);
        shake::XofReader::read(&mut reader, &mut out);
        out
    }

    fn new_streamer() -> Option<Box<dyn HashStreamer>> {
        Some(Box::new(ShakeStreamer::<136, 64>(
            shake::Shake256::default(),
        )))
    }
}

#[cfg(all(feature = "sha3", feature = "symmetric"))]
impl HmacHashAlgorithm for Shake256 {
    fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        rfc2104_hmac::<Self, 136>(key, data)
    }
}

// ============================================================================
// BLAKE3 (feature = "blake3")
// ============================================================================

/// BLAKE3 (`"BLAKE3"`, fixed 32-byte Coz default output).
#[cfg(feature = "blake3")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake3;

#[cfg(feature = "blake3")]
impl HashAlgorithm for Blake3 {
    const PARAMS: AlgParams = AlgParams::hash("BLAKE3", GenAlg::Blake3, FamAlg::Blake, 32);

    fn hash(data: &[u8]) -> Vec<u8> {
        blake3::hash(data).as_bytes().to_vec()
    }

    fn new_streamer() -> Option<Box<dyn HashStreamer>> {
        Some(Box::new(Blake3Streamer(Zeroizing::new(
            blake3::Hasher::new(),
        ))))
    }
}

#[cfg(all(feature = "blake3", feature = "symmetric"))]
impl HmacHashAlgorithm for Blake3 {
    fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        rfc2104_hmac::<Self, 64>(key, data)
    }
}
