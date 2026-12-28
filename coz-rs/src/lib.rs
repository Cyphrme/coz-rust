//! # Coz
//!
//! A Rust implementation of the [Coz](https://github.com/Cyphrme/Coz)
//! cryptographic JSON messaging specification.
//!
//! ## Example
//!
//! ```ignore
//! use coz::{SigningKey, ES256, PayBuilder};
//!
//! let key = SigningKey::<ES256>::generate();
//! let coz = PayBuilder::new()
//!     .msg("Hello, Coz!")
//!     .sign(&key)?;
//! ```

#![no_std]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod alg;
pub mod algs;
pub mod b64;
pub mod canon;
pub mod coz;
pub mod digest;
pub mod error;
#[cfg(all(test, feature = "sha2"))]
mod golden;
pub mod key;
mod raw;
pub mod revoke;
#[cfg(feature = "std")]
mod strict;
pub mod timestamp;

pub use alg::{
    Alg, AlgParams, AlgUse, Algorithm, AnyAlg, Curve, DynCryptoRng, DynHashAlg, DynSigAlg,
    DynSymAlg, ES256, ES384, ES512, Ed25519, FamAlg, GenAlg, HashAlg, HashAlgorithm, HashStreamer,
    HmacHashAlgorithm, MIN_SYM_PRV_SIZE, Registry, SigAlg, SigningAlgorithm, SymmetricAlgorithm,
    b64_encoded_len, validate_alg_name,
};
#[cfg(feature = "blake3")]
pub use algs::hash::Blake3;
#[cfg(feature = "sha3")]
pub use algs::hash::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
#[cfg(feature = "sha2")]
pub use algs::hash::{Sha224, Sha256, Sha384, Sha512};
pub use b64::{B64, NonEmptyB64};
// Re-export crypto primitives for downstream crates
pub use ::digest as digest_traits;
pub use base64ct;
pub use canon::{
    CZD_CANON, Cad, Czd, KEY_CANON, canon, canonical, canonical_hash, canonical_hash_for_alg,
    check_unique_members, czd_for_alg,
};
pub use coz::{Coz, CozJson, Pay, PayBuilder, sign_json, verify_json};
pub use digest::{ExternalDigest, parse_digest};
pub use error::{Error, ErrorCode, Result};
pub use key::{
    KeyPair, SigningKey, Thumbprint, VerifyingKey, compute_thumbprint_for_alg,
    signing_key_from_bytes,
};
pub use revoke::{RVK_MAX_SIZE, is_valid_rvk, revoke, revoke_json, validate_revoke_size};
#[cfg(feature = "sha2")]
pub use sha2;
pub use timestamp::{MAX_SAFE_TIMESTAMP, Timestamp};
