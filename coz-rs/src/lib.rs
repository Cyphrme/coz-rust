//! # Coz
//!
//! A Rust implementation of the [Coz 1.0](https://github.com/Cyphrme/Coz)
//! cryptographic JSON messaging specification (`#![no_std]` + `alloc`,
//! `#![forbid(unsafe_code)]`, MSRV 1.88).
//!
//! ## Overview
//!
//! - **Strongly typed keys** ([`SigningKey`], [`VerifyingKey`], and
//!   `SymmetricKey` behind the `symmetric` feature) enforce algorithm
//!   correctness at compile time, zeroize private key bytes on drop, and track
//!   revocation state.
//! - **Dynamic wire types** ([`Coz`], [`Pay`], [`Key`], [`Meta`]) enforce strict
//!   Coz 1.0 JSON canonicalization, duplicate-member rejection at any depth,
//!   canonical `b64ut` ([`B64`] / [`NonEmptyB64`]), safe integer [`Timestamp`]s
//!   (`0..=2^53 - 1`), and all 16 canonical [`ErrorCode`] values.
//! - **Extensible non-global [`Registry`]** dispatches built-in and
//!   caller-registered [`HashAlgorithm`], [`SigningAlgorithm`], and
//!   [`SymmetricAlgorithm`] implementations without process-global mutable
//!   state.
//!
//! ## Typed Signing and Verification
//!
//! ```
//! # #[cfg(all(feature = "std", feature = "ecdsa"))]
//! # fn main() -> coz_rs::Result<()> {
//! use coz_rs::{ES256, PayBuilder, SigningKey};
//!
//! let key = SigningKey::<ES256>::generate()?;
//! let coz = PayBuilder::new()
//!     .msg("Hello, Coz!")
//!     .typ("example/hello")
//!     .sign(&key)?;
//!
//! assert!(key.verifying_key().verify_coz(&coz)?);
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "std", feature = "ecdsa")))]
//! # fn main() {}
//! ```
//!
//! ## Dynamic Wire Parsing and Verification
//!
//! ```
//! # #[cfg(feature = "ecdsa")]
//! # fn main() -> coz_rs::Result<()> {
//! use coz_rs::{Coz, Key, Registry};
//!
//! let reg = Registry::standard();
//!
//! let key_json = br#"{
//!   "alg": "ES256",
//!   "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
//! }"#;
//! let coz_json = br#"{
//!   "pay": {
//!     "msg": "Coz is a cryptographic JSON messaging specification.",
//!     "alg": "ES256",
//!     "now": 1623132000,
//!     "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
//!     "typ": "cyphr.me/msg/create"
//!   },
//!   "sig": "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
//! }"#;
//!
//! let key = Key::from_json_bytes(key_json, &reg)?;
//! let coz = Coz::from_json_bytes(coz_json, &reg)?;
//! let meta = coz.meta(&reg)?;
//!
//! assert_eq!(meta.can, ["msg", "alg", "now", "tmb", "typ"]);
//! assert!(key.verify_coz(&coz, &reg)?);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ecdsa"))]
//! # fn main() {}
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
#[cfg(all(test, feature = "ecdsa", feature = "ed25519"))]
mod golden;
pub mod key;
mod raw;
pub mod revoke;
#[cfg(feature = "symmetric")]
pub mod symmetric;
pub mod timestamp;

pub use alg::{
    AlgParams, AlgUse, AnyAlg, Curve, DynCryptoRng, DynHashAlg, DynSigAlg, DynSymAlg, FamAlg,
    GenAlg, HashAlg, HashAlgorithm, HashStreamer, HmacHashAlgorithm, MIN_SYM_PRV_SIZE, Registry,
    SigAlg, SigningAlgorithm, SymmetricAlgorithm, b64_encoded_len, validate_alg_name,
};
#[cfg(feature = "bls12-381")]
pub use algs::bls12_381::{BLS_DST, Bls12_381};
#[cfg(feature = "ecdsa")]
pub use algs::ecdsa::{ES256, ES384, ES512};
#[cfg(feature = "ed448")]
pub use algs::ed448::{Ed448, Ed448ph};
#[cfg(feature = "ed25519")]
pub use algs::ed25519::{Ed25519, Ed25519ph};
#[cfg(feature = "es256k")]
pub use algs::es256k::ES256k;
#[cfg(feature = "blake3")]
pub use algs::hash::Blake3;
#[cfg(feature = "sha3")]
pub use algs::hash::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
#[cfg(feature = "sha2")]
pub use algs::hash::{Sha224, Sha256, Sha384, Sha512};
#[cfg(feature = "mldsa")]
pub use algs::mldsa::{Mldsa65Ed25519, Mldsa65Ed25519Signer};
pub use b64::{B64, NonEmptyB64};
// Re-export crypto primitives for downstream crates
pub use ::digest as digest_traits;
pub use base64ct;
pub use canon::{
    CZD_CANON, Cad, Czd, KEY_CANON, canon, canonical, canonical_hash, canonical_hash_for_alg,
    canonical_hash_with_hash, check_json_value, check_unique_members, compact_object, czd_for_alg,
    gen_czd_with_hash,
};
pub use coz::{Coz, DEFAULT_MAX_RVK_SIZE, Meta, Pay, PayBuilder};
pub use digest::{ExternalDigest, parse_digest};
pub use error::{Error, ErrorCode, Result};
pub use key::{Key, SigningKey, Thumbprint, VerifyingKey};
pub use rand_core;
#[cfg(feature = "std")]
pub use revoke::revoke;
pub use revoke::{
    REVOKE_PUB_MAX, RVK_MAX_SIZE, is_valid_rvk, revoke_with_rng, validate_revoke_size,
};
#[cfg(feature = "sha2")]
pub use sha2;
#[cfg(feature = "symmetric")]
pub use symmetric::{SymmetricKey, compute_symmetric_thumbprint};
pub use timestamp::{MAX_SAFE_TIMESTAMP, Timestamp};
pub use zeroize;
