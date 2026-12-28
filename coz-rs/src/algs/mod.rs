//! Built-in Coz 1.0 cryptographic algorithm implementations.
//!
//! Algorithm families are organized into disjoint submodules behind matching
//! Cargo feature flags:
//!
//! - [`hash`] (`sha2`, `sha3`, `blake3`): SHA-2, SHA-3, SHAKE, and BLAKE3 hashes
//! - `ecdsa` (`ecdsa`): `ES256`, `ES384`, `ES512`
//! - `es256k` (`es256k`): `ES256k` (secp256k1)
//! - `ed25519` (`ed25519`): `Ed25519` and `Ed25519ph` (ZIP-215 verification)
//! - `ed448` (`ed448`): `Ed448` and `Ed448ph` (RFC 8032 cofactored verification)
//! - `bls12_381` (`bls12-381`): `BLS12-381` minimal-signature-size BLS
//! - `mldsa` (`mldsa`): `MLDSA65-Ed25519` (RFC 10073 post-quantum composite)

#[cfg(feature = "bls12-381")]
pub mod bls12_381;
#[cfg(feature = "ecdsa")]
pub mod ecdsa;
#[cfg(feature = "ed25519")]
pub mod ed25519;
#[cfg(feature = "ed448")]
pub mod ed448;
#[cfg(feature = "es256k")]
pub mod es256k;
pub mod hash;
#[cfg(feature = "mldsa")]
pub mod mldsa;
