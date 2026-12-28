//! Algorithm definitions for Coz cryptographic operations.
//!
//! This module defines the sealed [`Algorithm`] trait and marker types for
//! each supported algorithm: [`ES256`], [`ES384`], [`ES512`], and [`Ed25519`].

use alloc::vec::Vec;
use core::fmt;

use digest::Digest;
#[cfg(feature = "sha2")]
use sha2::{Sha256, Sha384, Sha512};

// ============================================================================
// Sealed trait pattern - prevents external implementations
// ============================================================================

mod private {
    pub trait Sealed {}
}

// ============================================================================
// Hash Algorithm Enum
// ============================================================================

/// Runtime hash algorithm selector.
///
/// This enum represents the hash algorithms used by Coz signing algorithms.
/// Multiple signing algorithms may map to the same hash algorithm
/// (e.g., ES512 and Ed25519 both use SHA-512).
///
/// # Relationship with [`Algorithm`] trait
///
/// Each [`Algorithm`] implementation defines both:
/// - `type Hasher: Digest` — compile-time hasher type for generic code
/// - `const HASH_ALG: HashAlg` — runtime-accessible hash algorithm identifier
///
/// This ensures the compile-time and runtime representations stay in sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlg {
    /// SHA-256: 32-byte (256-bit) digest.
    Sha256,
    /// SHA-384: 48-byte (384-bit) digest.
    Sha384,
    /// SHA-512: 64-byte (512-bit) digest.
    Sha512,
}

impl HashAlg {
    /// Get the digest size in bytes.
    #[must_use]
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Hash bytes using this algorithm.
    #[cfg(feature = "sha2")]
    #[must_use]
    pub fn hash_bytes(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

impl fmt::Display for HashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256 => write!(f, "SHA-256"),
            Self::Sha384 => write!(f, "SHA-384"),
            Self::Sha512 => write!(f, "SHA-512"),
        }
    }
}

// ============================================================================
// Algorithm trait
// ============================================================================

/// Trait for Coz-supported cryptographic algorithms.
///
/// This trait is sealed and cannot be implemented outside this crate.
/// It provides associated types and constants for each algorithm.
pub trait Algorithm: private::Sealed + Sized + 'static {
    /// Algorithm name as it appears in JSON (e.g., "ES256").
    const NAME: &'static str;

    /// The runtime hash algorithm identifier.
    ///
    /// This must match the `Hasher` type (e.g., if `Hasher = Sha256`,
    /// then `HASH_ALG = HashAlg::Sha256`).
    const HASH_ALG: HashAlg;

    /// Signature size in bytes.
    const SIG_SIZE: usize;

    /// Public key size in bytes.
    const PUB_SIZE: usize;

    /// Private key size in bytes.
    const PRV_SIZE: usize;

    /// The hashing algorithm used for digests (compile-time type).
    type Hasher: Digest + Clone;
}

// ============================================================================
// ECDSA Algorithms
// ============================================================================

/// ES256: ECDSA using P-256 and SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ES256;

impl private::Sealed for ES256 {}

#[cfg(feature = "sha2")]
impl Algorithm for ES256 {
    type Hasher = Sha256;

    const NAME: &'static str = "ES256";
    const HASH_ALG: HashAlg = HashAlg::Sha256;
    // Uncompressed X || Y (without 0x04 prefix)
    const PRV_SIZE: usize = 32;
    const PUB_SIZE: usize = 64;
    const SIG_SIZE: usize = 64;
}

/// ES384: ECDSA using P-384 and SHA-384.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ES384;

impl private::Sealed for ES384 {}

#[cfg(feature = "sha2")]
impl Algorithm for ES384 {
    type Hasher = Sha384;

    const NAME: &'static str = "ES384";
    const HASH_ALG: HashAlg = HashAlg::Sha384;
    const PRV_SIZE: usize = 48;
    const PUB_SIZE: usize = 96;
    const SIG_SIZE: usize = 96;
}

/// ES512: ECDSA using P-521 and SHA-512.
///
/// Note: P-521 uses 66-byte components (521 bits rounded up to 528 bits = 66 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ES512;

impl private::Sealed for ES512 {}

#[cfg(feature = "sha2")]
impl Algorithm for ES512 {
    type Hasher = Sha512;

    const NAME: &'static str = "ES512";
    const HASH_ALG: HashAlg = HashAlg::Sha512;
    // 66 * 2
    const PRV_SIZE: usize = 66;
    // 66 * 2
    const PUB_SIZE: usize = 132;
    const SIG_SIZE: usize = 132;
}

// ============================================================================
// EdDSA Algorithms
// ============================================================================

/// Ed25519: EdDSA using Curve25519.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519;

impl private::Sealed for Ed25519 {}

#[cfg(feature = "sha2")]
impl Algorithm for Ed25519 {
    type Hasher = Sha512;

    const NAME: &'static str = "Ed25519";
    const HASH_ALG: HashAlg = HashAlg::Sha512;
    const PRV_SIZE: usize = 32;
    const PUB_SIZE: usize = 32;
    const SIG_SIZE: usize = 64; // Ed25519 internally uses SHA-512
}

// ============================================================================
// Runtime Algorithm Selector
// ============================================================================

/// Runtime algorithm selector for type-safe dispatch.
///
/// Use this enum when the algorithm is determined at runtime (e.g., from user
/// input or configuration). It provides a single parse point via [`Alg::from_str`]
/// and methods that delegate to the generic [`Algorithm`] implementations.
///
/// # Example
///
/// ```ignore
/// use coz::Alg;
///
/// let alg = Alg::from_str("ES256").expect("valid algorithm");
/// assert_eq!(alg.name(), "ES256");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// ES256: ECDSA using P-256 and SHA-256.
    ES256,
    /// ES384: ECDSA using P-384 and SHA-384.
    ES384,
    /// ES512: ECDSA using P-521 and SHA-512.
    ES512,
    /// Ed25519: EdDSA using Curve25519.
    Ed25519,
}

impl Alg {
    /// Parse algorithm name from string.
    ///
    /// Returns `None` if the algorithm is not recognized.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use coz::Alg;
    ///
    /// assert_eq!(Alg::from_str("ES256"), Some(Alg::ES256));
    /// assert_eq!(Alg::from_str("unknown"), None);
    /// ```
    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "ES256" => Some(Self::ES256),
            "ES384" => Some(Self::ES384),
            "ES512" => Some(Self::ES512),
            "Ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }

    /// Get the algorithm name as a static string.
    ///
    /// This returns the same value as `Algorithm::NAME` for the corresponding type.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::Ed25519 => "Ed25519",
        }
    }

    /// Get the public key size in bytes.
    #[must_use]
    pub const fn pub_size(self) -> usize {
        match self {
            Self::ES256 => 64,
            Self::ES384 => 96,
            Self::ES512 => 132,
            Self::Ed25519 => 32,
        }
    }

    /// Get the private key size in bytes.
    #[must_use]
    pub const fn prv_size(self) -> usize {
        match self {
            Self::ES256 => 32,
            Self::ES384 => 48,
            Self::ES512 => 66,
            Self::Ed25519 => 32,
        }
    }

    /// Get the hash algorithm used by this signing algorithm.
    ///
    /// Multiple signing algorithms may share the same hash algorithm
    /// (e.g., ES512 and Ed25519 both use SHA-512).
    #[must_use]
    pub const fn hash_alg(self) -> HashAlg {
        match self {
            Self::ES256 => HashAlg::Sha256,
            Self::ES384 => HashAlg::Sha384,
            Self::ES512 => HashAlg::Sha512,
            Self::Ed25519 => HashAlg::Sha512,
        }
    }
}

impl fmt::Display for Alg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_names() {
        assert_eq!(ES256::NAME, "ES256");
        assert_eq!(ES384::NAME, "ES384");
        assert_eq!(ES512::NAME, "ES512");
        assert_eq!(Ed25519::NAME, "Ed25519");
    }

    #[test]
    fn es256_sizes() {
        assert_eq!(ES256::SIG_SIZE, 64);
        assert_eq!(ES256::PUB_SIZE, 64);
        assert_eq!(ES256::PRV_SIZE, 32);
    }

    #[test]
    fn es384_sizes() {
        assert_eq!(ES384::SIG_SIZE, 96);
        assert_eq!(ES384::PUB_SIZE, 96);
        assert_eq!(ES384::PRV_SIZE, 48);
    }

    #[test]
    fn es512_sizes() {
        // P-521: 521 bits = 66 bytes per component
        assert_eq!(ES512::SIG_SIZE, 132);
        assert_eq!(ES512::PUB_SIZE, 132);
        assert_eq!(ES512::PRV_SIZE, 66);
    }

    #[test]
    fn ed25519_sizes() {
        assert_eq!(Ed25519::SIG_SIZE, 64);
        assert_eq!(Ed25519::PUB_SIZE, 32);
        assert_eq!(Ed25519::PRV_SIZE, 32);
    }
}
