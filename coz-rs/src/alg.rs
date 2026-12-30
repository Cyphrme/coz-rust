//! Algorithm taxonomy, open cryptographic traits, and extensible [`Registry`].
//!
//! Coz classifies cryptographic algorithms by taxonomic rank (`Family` ->
//! `Genus` -> specific `alg` name) and use (`sig`, `enc`, `hsh`).
//!
//! This module defines:
//! - Metadata types: [`AlgParams`], [`GenAlg`], [`FamAlg`], [`AlgUse`], [`Curve`]
//! - Open algorithm traits: [`HashAlgorithm`], [`HashStreamer`],
//!   [`HmacHashAlgorithm`], [`SigningAlgorithm`], [`SymmetricAlgorithm`]
//! - Object-safe adapters ([`DynCryptoRng`], [`DynHashAlg`], [`DynSigAlg`],
//!   [`DynSymAlg`]) and the non-global [`Registry`] for runtime dispatch and
//!   third-party algorithms
//! - Built-in algorithm enums: [`HashAlg`], [`SigAlg`], and [`AnyAlg`]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::TypeId;
use core::convert::Infallible;
use core::fmt;
use core::marker::PhantomData;
use core::str::FromStr;

use rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Minimum secret key size in bytes for symmetric signing algorithms (128 bits).
///
/// Symmetric keys must be high-entropy CSPRNG outputs; low-entropy passwords
/// are unsuitable.
pub const MIN_SYM_PRV_SIZE: usize = 16;

/// Compute the canonical unpadded `b64ut` length for `byte_len` bytes.
#[must_use]
pub const fn b64_encoded_len(byte_len: usize) -> usize {
    crate::b64::encoded_len(byte_len)
}

/// Validate a Coz algorithm label per the Coz 1.0 specification.
///
/// Rejects:
/// - Empty strings (`ErrorCode::Empty`)
/// - Reserved `Unknown*` sentinels (`ErrorCode::UnknownAlg`)
/// - Names containing `:` (delimiter in `<alg>:<b64ut>`) (`ErrorCode::UnknownAlg`)
/// - `"coz"` (collides with `coz:<alg>:<b64ut>` digest prefix) (`ErrorCode::UnknownAlg`)
pub fn validate_alg_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Empty("alg name must not be empty".into()));
    }
    if name.starts_with("Unknown") || name.contains(':') || name == "coz" {
        return Err(Error::UnknownAlg(format!("reserved alg name `{name}`")));
    }
    Ok(())
}

fn validate_genus_family(name: &str, genus: GenAlg, family: FamAlg) -> Result<()> {
    let g = genus.as_str();
    if g.is_empty() || g.starts_with("Unknown") {
        return Err(Error::UnknownAlg(format!(
            "alg `{name}` must have a valid genus, got `{g}`"
        )));
    }
    let f = family.as_str();
    if f.is_empty() || f.starts_with("Unknown") {
        return Err(Error::UnknownAlg(format!(
            "alg `{name}` must have a valid family, got `{f}`"
        )));
    }
    Ok(())
}

const fn const_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn const_bytes_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    if haystack.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if haystack[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn const_bytes_contains(haystack: &[u8], needle: u8) -> bool {
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i] == needle {
            return true;
        }
        i += 1;
    }
    false
}

const fn assert_valid_alg_name(name: &str) {
    let bytes = name.as_bytes();
    assert!(!bytes.is_empty(), "Coz alg name must not be empty");
    assert!(
        !const_bytes_contains(bytes, b':'),
        "Coz alg name must not contain ':'"
    );
    assert!(
        !const_bytes_eq(bytes, b"coz"),
        "Coz alg name must not be reserved \"coz\""
    );
    assert!(
        !const_bytes_starts_with(bytes, b"Unknown"),
        "Coz alg name must not start with \"Unknown\""
    );
}

const fn assert_valid_genus_family(genus: GenAlg, family: FamAlg) {
    let g = genus.as_str().as_bytes();
    assert!(
        !g.is_empty() && !const_bytes_starts_with(g, b"Unknown"),
        "Coz alg must have a valid non-empty, non-Unknown genus"
    );
    let f = family.as_str().as_bytes();
    assert!(
        !f.is_empty() && !const_bytes_starts_with(f, b"Unknown"),
        "Coz alg must have a valid non-empty, non-Unknown family"
    );
}

/// Compile-time invariant check for an associated [`HashAlgorithm`]'s
/// parameters, matching [`Registry::register_hash`].
pub(crate) const fn assert_valid_hash_params(hash_p: AlgParams) {
    assert_valid_alg_name(hash_p.name);
    assert_valid_genus_family(hash_p.genus, hash_p.family);
    assert!(
        matches!(hash_p.use_kind, AlgUse::Hsh) && !hash_p.is_symmetric,
        "HashAlgorithm requires use_kind == AlgUse::Hsh and is_symmetric == false"
    );
    assert!(
        const_bytes_eq(hash_p.hash.as_bytes(), hash_p.name.as_bytes()),
        "HashAlgorithm requires PARAMS.hash == PARAMS.name"
    );
    assert!(
        hash_p.hash_size > 0 && hash_p.hash_size_b64 == b64_encoded_len(hash_p.hash_size),
        "HashAlgorithm requires positive hash_size and exact hash_size_b64"
    );
    assert!(
        hash_p.pub_size == 0
            && hash_p.pub_size_b64 == 0
            && hash_p.prv_size == 0
            && hash_p.prv_size_b64 == 0
            && hash_p.sig_size == 0
            && hash_p.sig_size_b64 == 0
            && hash_p.curve.is_none(),
        "HashAlgorithm must not declare key, signature, or curve parameters"
    );
}

/// Compile-time invariant check for asymmetric [`SigningAlgorithm`] parameters,
/// matching [`Registry::register_sig`].
pub(crate) const fn assert_valid_sig_params(p: AlgParams, hash_p: AlgParams) {
    assert_valid_alg_name(p.name);
    assert_valid_genus_family(p.genus, p.family);
    assert_valid_hash_params(hash_p);
    assert!(
        matches!(p.use_kind, AlgUse::Sig) && !p.is_symmetric,
        "SigningAlgorithm requires use_kind == AlgUse::Sig and is_symmetric == false"
    );
    assert!(
        !const_bytes_eq(p.family.as_str().as_bytes(), b"SHA"),
        "SigningAlgorithm cannot use hash family \"SHA\""
    );
    assert!(
        const_bytes_eq(p.hash.as_bytes(), hash_p.name.as_bytes()),
        "SigningAlgorithm requires A::PARAMS.hash == A::Hash::PARAMS.name"
    );
    assert!(
        p.hash_size > 0 && p.hash_size == hash_p.hash_size,
        "SigningAlgorithm requires positive hash_size matching A::Hash::PARAMS.hash_size"
    );
    assert!(
        p.pub_size > 0 && p.prv_size > 0 && p.sig_size > 0,
        "SigningAlgorithm requires positive pub_size, prv_size, and sig_size"
    );
    assert!(
        p.hash_size_b64 == b64_encoded_len(p.hash_size)
            && p.pub_size_b64 == b64_encoded_len(p.pub_size)
            && p.prv_size_b64 == b64_encoded_len(p.prv_size)
            && p.sig_size_b64 == b64_encoded_len(p.sig_size),
        "SigningAlgorithm requires exact b64 encoded lengths in A::PARAMS"
    );
}

/// Compile-time invariant check for [`SymmetricAlgorithm`] parameters,
/// matching [`Registry::register_sym`].
#[cfg(feature = "symmetric")]
pub(crate) const fn assert_valid_sym_params(p: AlgParams, hash_p: AlgParams) {
    assert_valid_alg_name(p.name);
    assert_valid_genus_family(p.genus, p.family);
    assert_valid_hash_params(hash_p);
    assert!(
        matches!(p.use_kind, AlgUse::Sig),
        "SymmetricKey requires S::PARAMS.use_kind == AlgUse::Sig"
    );
    assert!(
        p.curve.is_none(),
        "SymmetricKey requires S::PARAMS.curve.is_none()"
    );
    assert!(
        p.is_symmetric && p.pub_size == 0 && p.pub_size_b64 == 0,
        "SymmetricKey requires S::PARAMS.is_symmetric == true and pub_size == 0"
    );
    assert!(
        p.prv_size >= MIN_SYM_PRV_SIZE,
        "SymmetricKey requires S::PARAMS.prv_size >= MIN_SYM_PRV_SIZE (16 bytes)"
    );
    assert!(
        p.sig_size > 0 && p.hash_size > 0,
        "SymmetricKey requires positive sig_size and hash_size"
    );
    assert!(
        const_bytes_eq(p.hash.as_bytes(), hash_p.name.as_bytes()),
        "SymmetricKey requires S::PARAMS.hash == S::Hash::PARAMS.name"
    );
    assert!(
        p.hash_size == hash_p.hash_size,
        "SymmetricKey requires S::PARAMS.hash_size == S::Hash::PARAMS.hash_size"
    );
    assert!(
        p.hash_size_b64 == b64_encoded_len(p.hash_size)
            && p.prv_size_b64 == b64_encoded_len(p.prv_size)
            && p.sig_size_b64 == b64_encoded_len(p.sig_size),
        "SymmetricKey requires exact b64 encoded lengths in S::PARAMS"
    );
}

// ============================================================================
// Metadata types (Family, Genus, Use, Curve, AlgParams)
// ============================================================================

/// Algorithm genus (taxonomic level 1, e.g. `ECDSA`, `EdDSA`, `SHA2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenAlg {
    /// Elliptic Curve Digital Signature Algorithm (`"ECDSA"`).
    Ecdsa,
    /// Edwards-curve Digital Signature Algorithm (`"EdDSA"`).
    EdDsa,
    /// Boneh-Lynn-Shacham signatures (`"BLS"`).
    Bls,
    /// Post-quantum ML-DSA + classical composite signatures (`"CompositeMLDSA"`).
    CompositeMlDsa,
    /// SHA-2 hash family (`"SHA2"`).
    Sha2,
    /// SHA-3 / Keccak hash family (`"SHA3"`).
    Sha3,
    /// BLAKE3 hash (`"BLAKE3"`).
    Blake3,
    /// HMAC symmetric signing (`"HMAC"`).
    Hmac,
    /// Externally defined algorithm genus.
    Custom(&'static str),
}

impl GenAlg {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ecdsa => "ECDSA",
            Self::EdDsa => "EdDSA",
            Self::Bls => "BLS",
            Self::CompositeMlDsa => "CompositeMLDSA",
            Self::Sha2 => "SHA2",
            Self::Sha3 => "SHA3",
            Self::Blake3 => "BLAKE3",
            Self::Hmac => "HMAC",
            Self::Custom(s) => s,
        }
    }
}

impl fmt::Display for GenAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for GenAlg {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Algorithm family (taxonomic level 2, e.g. `EC`, `SHA`, `BLAKE`, `Composite`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FamAlg {
    /// Elliptic-curve cryptography (`"EC"`).
    Ec,
    /// Secure Hash Algorithm family (`"SHA"`).
    Sha,
    /// BLAKE hash family (`"BLAKE"`).
    Blake,
    /// RSA family (`"RSA"`).
    Rsa,
    /// Composite hybrid algorithms (`"Composite"`).
    Composite,
    /// Symmetric signing / MAC algorithms (`"Symmetric"`).
    Symmetric,
    /// Externally defined algorithm family.
    Custom(&'static str),
}

impl FamAlg {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ec => "EC",
            Self::Sha => "SHA",
            Self::Blake => "BLAKE",
            Self::Rsa => "RSA",
            Self::Composite => "Composite",
            Self::Symmetric => "Symmetric",
            Self::Custom(s) => s,
        }
    }
}

impl fmt::Display for FamAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for FamAlg {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Algorithm use category (`"sig"`, `"enc"`, `"hsh"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgUse {
    /// Digital signature or MAC (`"sig"`).
    Sig,
    /// Encryption (`"enc"`).
    Enc,
    /// Cryptographic hash (`"hsh"`).
    Hsh,
}

impl AlgUse {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sig => "sig",
            Self::Enc => "enc",
            Self::Hsh => "hsh",
        }
    }
}

impl fmt::Display for AlgUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlgUse {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "sig" => Ok(Self::Sig),
            "enc" => Ok(Self::Enc),
            "hsh" => Ok(Self::Hsh),
            other => Err(Error::UnknownAlg(format!("unknown alg use `{other}`"))),
        }
    }
}

impl Serialize for AlgUse {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AlgUse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// Elliptic curve identifier for curve-based algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// NIST P-224 (`"P-224"`).
    P224,
    /// NIST P-256 (`"P-256"`).
    P256,
    /// NIST P-384 (`"P-384"`).
    P384,
    /// NIST P-521 (`"P-521"`).
    P521,
    /// secp256k1 (`"secp256k1"`).
    Secp256k1,
    /// Curve25519 (`"Curve25519"`).
    Curve25519,
    /// Curve448 (`"Curve448"`).
    Curve448,
    /// BLS12-381 (`"BLS12-381"`).
    Bls12_381,
    /// Externally defined curve.
    Custom(&'static str),
}

impl Curve {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P224 => "P-224",
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
            Self::Secp256k1 => "secp256k1",
            Self::Curve25519 => "Curve25519",
            Self::Curve448 => "Curve448",
            Self::Bls12_381 => "BLS12-381",
            Self::Custom(s) => s,
        }
    }
}

impl fmt::Display for Curve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Curve {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "P-224" => Ok(Self::P224),
            "P-256" => Ok(Self::P256),
            "P-384" => Ok(Self::P384),
            "P-521" => Ok(Self::P521),
            "secp256k1" => Ok(Self::Secp256k1),
            "Curve25519" => Ok(Self::Curve25519),
            "Curve448" => Ok(Self::Curve448),
            "BLS12-381" => Ok(Self::Bls12_381),
            other => Err(Error::UnknownAlg(format!("unknown curve `{other}`"))),
        }
    }
}

impl Serialize for Curve {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Normative parameters describing a Coz algorithm (matches `registry.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct AlgParams {
    /// Specific algorithm name (e.g. `"ES256"`, `"SHA-256"`).
    pub name: &'static str,
    /// Algorithm genus (e.g. `GenAlg::Ecdsa`, `GenAlg::Sha2`).
    pub genus: GenAlg,
    /// Algorithm family (e.g. `FamAlg::Ec`, `FamAlg::Sha`).
    pub family: FamAlg,
    /// Primary use (`AlgUse::Sig`, `AlgUse::Enc`, or `AlgUse::Hsh`).
    pub use_kind: AlgUse,
    /// Associated hash algorithm name (equals `name` for hash algorithms).
    pub hash: &'static str,
    /// Digest size in bytes.
    pub hash_size: usize,
    /// Digest size in canonical `b64ut` characters.
    pub hash_size_b64: usize,
    /// Public key size in bytes (`0` for hash and symmetric algorithms).
    pub pub_size: usize,
    /// Public key size in canonical `b64ut` characters.
    pub pub_size_b64: usize,
    /// Private key size in bytes (`0` for hash algorithms).
    pub prv_size: usize,
    /// Private key size in canonical `b64ut` characters.
    pub prv_size_b64: usize,
    /// Underlying elliptic curve, if applicable.
    pub curve: Option<Curve>,
    /// Signature size in bytes (`0` for hash algorithms).
    pub sig_size: usize,
    /// Signature size in canonical `b64ut` characters.
    pub sig_size_b64: usize,
    /// Whether this signing algorithm is symmetric (secret in `prv`, no `pub`).
    pub is_symmetric: bool,
}

impl AlgParams {
    /// Construct normative [`AlgParams`] for a hash algorithm.
    #[must_use]
    pub const fn hash(name: &'static str, genus: GenAlg, family: FamAlg, hash_size: usize) -> Self {
        Self {
            name,
            genus,
            family,
            use_kind: AlgUse::Hsh,
            hash: name,
            hash_size,
            hash_size_b64: b64_encoded_len(hash_size),
            pub_size: 0,
            pub_size_b64: 0,
            prv_size: 0,
            prv_size_b64: 0,
            curve: None,
            sig_size: 0,
            sig_size_b64: 0,
            is_symmetric: false,
        }
    }

    /// Construct normative [`AlgParams`] for an asymmetric signing algorithm.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn signing(
        name: &'static str,
        genus: GenAlg,
        family: FamAlg,
        curve: Option<Curve>,
        hash: &'static str,
        hash_size: usize,
        pub_size: usize,
        prv_size: usize,
        sig_size: usize,
    ) -> Self {
        Self {
            name,
            genus,
            family,
            use_kind: AlgUse::Sig,
            hash,
            hash_size,
            hash_size_b64: b64_encoded_len(hash_size),
            pub_size,
            pub_size_b64: b64_encoded_len(pub_size),
            prv_size,
            prv_size_b64: b64_encoded_len(prv_size),
            curve,
            sig_size,
            sig_size_b64: b64_encoded_len(sig_size),
            is_symmetric: false,
        }
    }

    /// Construct normative [`AlgParams`] for a symmetric signing algorithm.
    #[must_use]
    pub const fn symmetric(
        name: &'static str,
        genus: GenAlg,
        family: FamAlg,
        hash: &'static str,
        hash_size: usize,
        prv_size: usize,
        sig_size: usize,
    ) -> Self {
        Self {
            name,
            genus,
            family,
            use_kind: AlgUse::Sig,
            hash,
            hash_size,
            hash_size_b64: b64_encoded_len(hash_size),
            pub_size: 0,
            pub_size_b64: 0,
            prv_size,
            prv_size_b64: b64_encoded_len(prv_size),
            curve: None,
            sig_size,
            sig_size_b64: b64_encoded_len(sig_size),
            is_symmetric: true,
        }
    }
}

// ============================================================================
// Open Coz 1.0 Algorithm Traits
// ============================================================================

/// Object-safe streaming hasher interface.
pub trait HashStreamer: Send {
    /// Feed additional bytes into the running hash state.
    fn update(&mut self, data: &[u8]);

    /// Consume the streamer and return the finalized digest bytes.
    fn finalize_box(self: Box<Self>) -> Vec<u8>;

    /// Clone the current intermediate hash state into an independent streamer.
    fn clone_box(&self) -> Box<dyn HashStreamer>;

    /// Compute the digest of all bytes written so far without mutating or
    /// consuming this streamer.
    ///
    /// Matches Go's `hash.Hash.Sum` contract: subsequent [`update`](Self::update)
    /// calls continue from the exact pre-call state.
    #[must_use]
    fn sum_cloned(&self) -> Vec<u8> {
        self.clone_box().finalize_box()
    }
}

/// Open trait for cryptographic hash algorithms usable with Coz.
pub trait HashAlgorithm: Send + Sync + 'static {
    /// Normative algorithm metadata.
    const PARAMS: AlgParams;

    /// Compute the one-shot digest of `data`.
    fn hash(data: &[u8]) -> Vec<u8>;

    /// Create a streaming hasher, if supported by this hash algorithm.
    #[must_use]
    fn new_streamer() -> Option<Box<dyn HashStreamer>> {
        None
    }
}

/// Open trait for hash algorithms that support HMAC computation (needed for
/// symmetric key thumbprints and HMAC verification).
pub trait HmacHashAlgorithm: HashAlgorithm {
    /// Compute `HMAC(Self, key, data)`.
    fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>>;

    /// Verify `HMAC(Self, key, data)` against `tag` in constant time.
    ///
    /// Returns `false` if HMAC computation fails, lengths differ, or tag bytes
    /// do not match.
    #[must_use]
    fn verify_hmac(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
        let Ok(expected) = Self::hmac(key, data) else {
            return false;
        };
        let expected = Zeroizing::new(expected);
        bool::from(expected.as_slice().ct_eq(tag))
    }
}

/// Open trait for asymmetric Coz signing algorithms.
///
/// Coz checks key and signature lengths against `PARAMS` at the wire boundary,
/// and algorithms also enforce cryptographic key validity in
/// [`SigningAlgorithm::check_public`] and [`SigningAlgorithm::check_private`].
///
/// Signing accepts a [`CryptoRng`] so hedged schemes (such as FIPS 204
/// `MLDSA65-Ed25519`) work cleanly in `#![no_std]` environments; deterministic
/// schemes simply ignore `rng`.
pub trait SigningAlgorithm: Send + Sync + 'static {
    /// Normative algorithm metadata.
    const PARAMS: AlgParams;

    /// Hash algorithm used for `cad`, `czd`, and `tmb`.
    type Hash: HashAlgorithm;

    /// Generate a fresh `(prv, pub)` key pair using `rng`.
    ///
    /// Returns private key bytes wrapped in [`Zeroizing`] so secret material
    /// is wiped on drop by construction.
    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>;

    /// Derive the public key bytes from private key bytes.
    fn derive_public(prv: &[u8]) -> Result<Vec<u8>>;

    /// Validate public key bytes (length and curve/subgroup/encoding rules).
    fn check_public(pub_key: &[u8]) -> Result<()> {
        if pub_key.len() != Self::PARAMS.pub_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte pub, got {}",
                Self::PARAMS.name,
                Self::PARAMS.pub_size,
                pub_key.len()
            )));
        }
        Ok(())
    }

    /// Validate private key bytes (length and scalar/seed rules).
    fn check_private(prv: &[u8]) -> Result<()> {
        if prv.len() != Self::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                Self::PARAMS.name,
                Self::PARAMS.prv_size,
                prv.len()
            )));
        }
        Ok(())
    }

    /// Sign canonical digest `cad` with private key `prv` using `rng`.
    ///
    /// Deterministic algorithms (ECDSA RFC 6979, Ed25519, BLS12-381) may ignore
    /// `rng`; hedged algorithms (e.g. `MLDSA65-Ed25519`) draw randomness from
    /// `rng` without requiring `std`.
    fn sign_with_rng<R: Rng + CryptoRng>(prv: &[u8], cad: &[u8], rng: &mut R) -> Result<Vec<u8>>;

    /// Sign `cad` with `rng`, optionally reusing pre-derived `pub_key`.
    fn sign_with_pub_and_rng<R: Rng + CryptoRng>(
        prv: &[u8],
        _pub_key: &[u8],
        cad: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        Self::sign_with_rng(prv, cad, rng)
    }

    /// Sign canonical digest `cad` with private key `prv` using the OS CSPRNG.
    #[cfg(feature = "std")]
    fn sign(prv: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = Self::sign_with_rng(prv, cad, &mut rng);
        rng.finish(res)
    }

    /// Sign `cad` using the OS CSPRNG, optionally reusing pre-derived `pub_key`.
    #[cfg(feature = "std")]
    fn sign_with_pub(prv: &[u8], pub_key: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = Self::sign_with_pub_and_rng(prv, pub_key, cad, &mut rng);
        rng.finish(res)
    }

    /// Verify signature `sig` over canonical digest `cad` with `pub_key`.
    ///
    /// Invalid signatures return `false` (not an error).
    fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool;
}

/// Open trait for symmetric Coz signing algorithms (e.g. HMAC).
///
/// Symmetric signing algorithms store the shared secret in `prv` (at least
/// [`MIN_SYM_PRV_SIZE`] bytes) and leave `pub` empty.
pub trait SymmetricAlgorithm: Send + Sync + 'static {
    /// Normative algorithm metadata (`is_symmetric == true`, `pub_size == 0`).
    const PARAMS: AlgParams;

    /// HMAC-capable hash algorithm used for `cad`, `czd`, and symmetric `tmb`.
    type Hash: HmacHashAlgorithm;

    /// Generate a fresh high-entropy secret key of `Self::PARAMS.prv_size` bytes.
    ///
    /// Returns key bytes wrapped in [`Zeroizing`] so secret material is wiped
    /// on drop by construction.
    fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<Zeroizing<Vec<u8>>> {
        if Self::PARAMS.prv_size < MIN_SYM_PRV_SIZE {
            return Err(Error::InvalidKey(format!(
                "{}: prv_size must be at least {MIN_SYM_PRV_SIZE} bytes",
                Self::PARAMS.name
            )));
        }
        let mut prv = Zeroizing::new(alloc::vec![0u8; Self::PARAMS.prv_size]);
        rng.fill_bytes(&mut prv);
        Ok(prv)
    }

    /// Sign canonical digest `cad` using secret key `prv`.
    fn sign(prv: &[u8], cad: &[u8]) -> Result<Vec<u8>>;

    /// Verify signature `sig` over `cad` using secret key `prv`.
    ///
    /// Implementations MUST compare authentication tags in constant time
    /// (for example via [`HmacHashAlgorithm::verify_hmac`] or
    /// `subtle::ConstantTimeEq`) to avoid MAC forgery timing side channels.
    fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool;
}

// ============================================================================
// Object-Safe Adapters & Non-Global Registry
// ============================================================================

/// Object-safe cryptographic RNG trait preserving the [`CryptoRng`] marker.
///
/// Implemented automatically for every `T: Rng + CryptoRng`. Non-cryptographic
/// RNGs and arbitrary closures cannot implement this trait.
pub trait DynCryptoRng: Rng + CryptoRng {}

impl<T: Rng + CryptoRng + ?Sized> DynCryptoRng for T {}

/// Internal adapter forwarding `&mut dyn DynCryptoRng` into generic
/// `R: Rng + CryptoRng` bounds without erasing [`CryptoRng`].
struct DynRngAdapter<'a>(&'a mut dyn DynCryptoRng);

impl TryRng for DynRngAdapter<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for DynRngAdapter<'_> {}

/// Non-panicking `std` CSPRNG adapter over [`getrandom::fill`].
///
/// On a healthy OS, every byte comes directly from `getrandom::fill`. If the
/// OS entropy source fails, the first error is latched and deterministic
/// SplitMix64 bytes are returned solely so any internal rejection-sampling loop
/// (including P-521's 66-byte `< order` loop) terminates cleanly; callers MUST
/// call [`FallibleSysRng::finish`] or [`FallibleSysRng::check`] before
/// returning so no fallback output can ever escape.
#[cfg(feature = "std")]
pub(crate) struct FallibleSysRng {
    err: Option<getrandom::Error>,
    fallback_state: u64,
}

#[cfg(feature = "std")]
impl FallibleSysRng {
    pub(crate) const fn new() -> Self {
        Self {
            err: None,
            fallback_state: 0x9e37_79b9_7f4a_7c15,
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        if let Some(err) = self.err {
            return Err(Error::InvalidKey(format!("OS CSPRNG unavailable: {err}")));
        }
        Ok(())
    }

    pub(crate) fn finish<T>(self, res: Result<T>) -> Result<T> {
        if let Some(err) = self.err {
            drop(res);
            return Err(Error::InvalidKey(format!("OS CSPRNG unavailable: {err}")));
        }
        res
    }

    fn next_fallback_u64(&mut self) -> u64 {
        self.fallback_state = self.fallback_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.fallback_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[cfg(feature = "std")]
impl TryRng for FallibleSysRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        if self.err.is_none() {
            match getrandom::fill(dst) {
                Ok(()) => return Ok(()),
                Err(e) => self.err = Some(e),
            }
        }
        for chunk in dst.chunks_mut(8) {
            let word = self.next_fallback_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

#[cfg(feature = "std")]
impl TryCryptoRng for FallibleSysRng {}

/// Object-safe dynamic view of a [`HashAlgorithm`].
pub trait DynHashAlg: Send + Sync {
    /// Concrete [`TypeId`] of the underlying [`HashAlgorithm`] type.
    fn type_id(&self) -> TypeId;

    /// Normative algorithm parameters.
    fn params(&self) -> AlgParams;

    /// Compute the one-shot digest of `data`.
    fn hash(&self, data: &[u8]) -> Vec<u8>;

    /// Create a streaming hasher, if supported.
    fn new_streamer(&self) -> Option<Box<dyn HashStreamer>>;

    /// Return `true` if this hash algorithm supports HMAC computation.
    fn supports_hmac(&self) -> bool;

    /// Compute `HMAC(self, key, data)` if this hash supports HMAC.
    fn hmac(&self, key: &[u8], data: &[u8]) -> Option<Result<Vec<u8>>>;

    /// Verify `HMAC(self, key, data)` against `tag` in constant time if this
    /// hash supports HMAC.
    fn verify_hmac(&self, key: &[u8], data: &[u8], tag: &[u8]) -> Option<bool>;
}

/// Object-safe dynamic view of an asymmetric [`SigningAlgorithm`].
pub trait DynSigAlg: Send + Sync {
    /// Normative algorithm parameters.
    fn params(&self) -> AlgParams;

    /// Generate a fresh `(prv, pub)` key pair using a cryptographic RNG.
    fn generate(&self, rng: &mut dyn DynCryptoRng) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>;

    /// Derive the public key bytes from `prv`.
    fn derive_public(&self, prv: &[u8]) -> Result<Vec<u8>>;

    /// Validate public key bytes.
    fn check_public(&self, pub_key: &[u8]) -> Result<()>;

    /// Validate private key bytes.
    fn check_private(&self, prv: &[u8]) -> Result<()>;

    /// Sign canonical digest `cad` with `prv` using a cryptographic RNG.
    fn sign_with_rng(&self, prv: &[u8], cad: &[u8], rng: &mut dyn DynCryptoRng) -> Result<Vec<u8>>;

    /// Sign `cad` with a cryptographic RNG, reusing pre-derived `pub_key` when
    /// it has the expected length.
    fn sign_with_pub_and_rng(
        &self,
        prv: &[u8],
        pub_key: &[u8],
        cad: &[u8],
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Vec<u8>>;

    /// Sign canonical digest `cad` with `prv` using the OS CSPRNG.
    #[cfg(feature = "std")]
    fn sign(&self, prv: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_with_rng(prv, cad, &mut rng);
        rng.finish(res)
    }

    /// Sign `cad` using the OS CSPRNG, reusing pre-derived `pub_key`.
    #[cfg(feature = "std")]
    fn sign_with_pub(&self, prv: &[u8], pub_key: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_with_pub_and_rng(prv, pub_key, cad, &mut rng);
        rng.finish(res)
    }

    /// Verify signature `sig` over `cad` with `pub_key`.
    fn verify(&self, pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool;
}

/// Object-safe dynamic view of a [`SymmetricAlgorithm`].
pub trait DynSymAlg: Send + Sync {
    /// Normative algorithm parameters.
    fn params(&self) -> AlgParams;

    /// Generate a fresh secret key using a cryptographic RNG.
    fn generate(&self, rng: &mut dyn DynCryptoRng) -> Result<Zeroizing<Vec<u8>>>;

    /// Compute the HMAC used for symmetric key thumbprints.
    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>>;

    /// Sign canonical digest `cad` with secret key `prv`.
    fn sign(&self, prv: &[u8], cad: &[u8]) -> Result<Vec<u8>>;

    /// Verify signature `sig` over `cad` with secret key `prv`.
    fn verify(&self, prv: &[u8], cad: &[u8], sig: &[u8]) -> bool;
}

struct HashAdapter<H: HashAlgorithm>(PhantomData<fn() -> H>);

impl<H: HashAlgorithm> DynHashAlg for HashAdapter<H> {
    fn type_id(&self) -> TypeId {
        TypeId::of::<H>()
    }

    fn params(&self) -> AlgParams {
        H::PARAMS
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        H::hash(data)
    }

    fn new_streamer(&self) -> Option<Box<dyn HashStreamer>> {
        H::new_streamer()
    }

    fn supports_hmac(&self) -> bool {
        false
    }

    fn hmac(&self, _key: &[u8], _data: &[u8]) -> Option<Result<Vec<u8>>> {
        None
    }

    fn verify_hmac(&self, _key: &[u8], _data: &[u8], _tag: &[u8]) -> Option<bool> {
        None
    }
}

struct HmacHashAdapter<H: HmacHashAlgorithm>(PhantomData<fn() -> H>);

impl<H: HmacHashAlgorithm> DynHashAlg for HmacHashAdapter<H> {
    fn type_id(&self) -> TypeId {
        TypeId::of::<H>()
    }

    fn params(&self) -> AlgParams {
        H::PARAMS
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        H::hash(data)
    }

    fn new_streamer(&self) -> Option<Box<dyn HashStreamer>> {
        H::new_streamer()
    }

    fn supports_hmac(&self) -> bool {
        true
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Option<Result<Vec<u8>>> {
        Some(H::hmac(key, data))
    }

    fn verify_hmac(&self, key: &[u8], data: &[u8], tag: &[u8]) -> Option<bool> {
        Some(H::verify_hmac(key, data, tag))
    }
}

struct SigAdapter<A: SigningAlgorithm>(PhantomData<fn() -> A>);

impl<A: SigningAlgorithm> DynSigAlg for SigAdapter<A> {
    fn params(&self) -> AlgParams {
        A::PARAMS
    }

    fn generate(&self, rng: &mut dyn DynCryptoRng) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let mut adapter = DynRngAdapter(rng);
        A::generate(&mut adapter)
    }

    fn derive_public(&self, prv: &[u8]) -> Result<Vec<u8>> {
        if prv.len() != A::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                A::PARAMS.name,
                A::PARAMS.prv_size,
                prv.len()
            )));
        }
        A::derive_public(prv)
    }

    fn check_public(&self, pub_key: &[u8]) -> Result<()> {
        A::check_public(pub_key)
    }

    fn check_private(&self, prv: &[u8]) -> Result<()> {
        A::check_private(prv)
    }

    fn sign_with_rng(&self, prv: &[u8], cad: &[u8], rng: &mut dyn DynCryptoRng) -> Result<Vec<u8>> {
        if prv.len() != A::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                A::PARAMS.name,
                A::PARAMS.prv_size,
                prv.len()
            )));
        }
        let mut adapter = DynRngAdapter(rng);
        A::sign_with_rng(prv, cad, &mut adapter)
    }

    fn sign_with_pub_and_rng(
        &self,
        prv: &[u8],
        pub_key: &[u8],
        cad: &[u8],
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Vec<u8>> {
        if prv.len() != A::PARAMS.prv_size {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv, got {}",
                A::PARAMS.name,
                A::PARAMS.prv_size,
                prv.len()
            )));
        }
        let mut adapter = DynRngAdapter(rng);
        if pub_key.len() != A::PARAMS.pub_size {
            return A::sign_with_rng(prv, cad, &mut adapter);
        }
        A::sign_with_pub_and_rng(prv, pub_key, cad, &mut adapter)
    }

    fn verify(&self, pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        if pub_key.len() != A::PARAMS.pub_size || sig.len() != A::PARAMS.sig_size {
            return false;
        }
        A::verify(pub_key, cad, sig)
    }
}

struct SymAdapter<S: SymmetricAlgorithm>(PhantomData<fn() -> S>);

impl<S: SymmetricAlgorithm> DynSymAlg for SymAdapter<S> {
    fn params(&self) -> AlgParams {
        S::PARAMS
    }

    fn generate(&self, rng: &mut dyn DynCryptoRng) -> Result<Zeroizing<Vec<u8>>> {
        let mut adapter = DynRngAdapter(rng);
        S::generate(&mut adapter)
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if key.len() != S::PARAMS.prv_size || key.len() < MIN_SYM_PRV_SIZE {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv (min {MIN_SYM_PRV_SIZE}), got {}",
                S::PARAMS.name,
                S::PARAMS.prv_size,
                key.len()
            )));
        }
        S::Hash::hmac(key, data)
    }

    fn sign(&self, prv: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
        if prv.len() != S::PARAMS.prv_size || prv.len() < MIN_SYM_PRV_SIZE {
            return Err(Error::InvalidKey(format!(
                "{}: expected {}-byte prv (min {MIN_SYM_PRV_SIZE}), got {}",
                S::PARAMS.name,
                S::PARAMS.prv_size,
                prv.len()
            )));
        }
        S::sign(prv, cad)
    }

    fn verify(&self, prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        if prv.len() != S::PARAMS.prv_size
            || prv.len() < MIN_SYM_PRV_SIZE
            || sig.len() != S::PARAMS.sig_size
        {
            return false;
        }
        S::verify(prv, cad, sig)
    }
}

/// Non-global extensible algorithm registry.
///
/// Unlike Go's process-global `RegisterSigAlg`, `Registry` is an explicit,
/// clonable value so callers and tests can compose custom algorithm sets
/// without global mutable state.
#[derive(Clone, Default)]
pub struct Registry {
    hashes: BTreeMap<String, Arc<dyn DynHashAlg>>,
    sigs: BTreeMap<String, Arc<dyn DynSigAlg>>,
    syms: BTreeMap<String, Arc<dyn DynSymAlg>>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("hashes", &self.hashes.keys().collect::<Vec<_>>())
            .field("sigs", &self.sigs.keys().collect::<Vec<_>>())
            .field("syms", &self.syms.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Registry {
    /// Create an empty registry with no algorithms registered.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry pre-populated with all built-in Coz 1.0 hash and
    /// asymmetric signing algorithms enabled by the active Cargo features.
    ///
    /// Symmetric signing algorithms are intentionally not pre-registered;
    /// register them explicitly via [`Registry::register_sym`].
    #[must_use]
    pub fn standard() -> Self {
        #[allow(unused_mut)]
        let mut reg = Self::new();

        #[cfg(feature = "sha2")]
        {
            reg.register_builtin_hash::<crate::algs::hash::Sha224>();
            reg.register_builtin_hash::<crate::algs::hash::Sha256>();
            reg.register_builtin_hash::<crate::algs::hash::Sha384>();
            reg.register_builtin_hash::<crate::algs::hash::Sha512>();
        }

        #[cfg(feature = "sha3")]
        {
            reg.register_builtin_hash::<crate::algs::hash::Sha3_224>();
            reg.register_builtin_hash::<crate::algs::hash::Sha3_256>();
            reg.register_builtin_hash::<crate::algs::hash::Sha3_384>();
            reg.register_builtin_hash::<crate::algs::hash::Sha3_512>();
            reg.register_builtin_hash::<crate::algs::hash::Shake128>();
            reg.register_builtin_hash::<crate::algs::hash::Shake256>();
        }

        #[cfg(feature = "blake3")]
        {
            reg.register_builtin_hash::<crate::algs::hash::Blake3>();
        }

        #[cfg(feature = "ecdsa")]
        {
            let _ = reg.register_sig::<crate::algs::ecdsa::ES256>();
            let _ = reg.register_sig::<crate::algs::ecdsa::ES384>();
            let _ = reg.register_sig::<crate::algs::ecdsa::ES512>();
        }

        #[cfg(feature = "es256k")]
        {
            let _ = reg.register_sig::<crate::algs::es256k::ES256k>();
        }

        #[cfg(feature = "ed25519")]
        {
            let _ = reg.register_sig::<crate::algs::ed25519::Ed25519>();
            let _ = reg.register_sig::<crate::algs::ed25519::Ed25519ph>();
        }

        #[cfg(feature = "ed448")]
        {
            let _ = reg.register_sig::<crate::algs::ed448::Ed448>();
            let _ = reg.register_sig::<crate::algs::ed448::Ed448ph>();
        }

        #[cfg(feature = "bls12-381")]
        {
            let _ = reg.register_sig::<crate::algs::bls12_381::Bls12_381>();
        }

        #[cfg(feature = "mldsa")]
        {
            let _ = reg.register_sig::<crate::algs::mldsa::Mldsa65Ed25519>();
        }

        reg
    }

    /// Return a lazily initialized, cached reference to [`Registry::standard`].
    ///
    /// Avoids constructing a fresh `Registry` on repeated convenience calls
    /// (such as `serde::Deserialize` for [`Key`](crate::Key) or
    /// [`Coz`](crate::Coz)).
    #[cfg(feature = "std")]
    #[must_use]
    pub fn standard_cached() -> &'static Self {
        static STANDARD: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
        STANDARD.get_or_init(Self::standard)
    }

    pub(crate) fn with_standard<T>(f: impl FnOnce(&Self) -> T) -> T {
        #[cfg(feature = "std")]
        {
            f(Self::standard_cached())
        }
        #[cfg(not(feature = "std"))]
        {
            let reg = Self::standard();
            f(&reg)
        }
    }

    #[cfg(all(
        feature = "symmetric",
        any(feature = "sha2", feature = "sha3", feature = "blake3")
    ))]
    fn register_builtin_hash<H: HmacHashAlgorithm>(&mut self) {
        let _ = self.register_hmac_hash::<H>();
    }

    #[cfg(all(
        not(feature = "symmetric"),
        any(feature = "sha2", feature = "sha3", feature = "blake3")
    ))]
    fn register_builtin_hash<H: HashAlgorithm>(&mut self) {
        let _ = self.register_hash::<H>();
    }

    /// Return `true` if `name` is registered in any category (hash, signing,
    /// or symmetric).
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.hashes.contains_key(name)
            || self.sigs.contains_key(name)
            || self.syms.contains_key(name)
    }

    /// Register a [`HashAlgorithm`].
    ///
    /// Enforces all Coz 1.0 hash registration invariants: valid name, valid
    /// non-empty/non-`Unknown*` genus & family, `use_kind == AlgUse::Hsh`,
    /// `is_symmetric == false`, `hash == name`, positive `hash_size`, exact
    /// `hash_size_b64`, zero key/signature sizes, no curve, and no duplicate
    /// registration across any category.
    pub fn register_hash<H: HashAlgorithm>(&mut self) -> Result<&mut Self> {
        self.register_hash_arc(Arc::new(HashAdapter::<H>(PhantomData)))
    }

    /// Register an HMAC-capable [`HmacHashAlgorithm`].
    pub fn register_hmac_hash<H: HmacHashAlgorithm>(&mut self) -> Result<&mut Self> {
        self.register_hash_arc(Arc::new(HmacHashAdapter::<H>(PhantomData)))
    }

    fn register_hash_arc(&mut self, alg: Arc<dyn DynHashAlg>) -> Result<&mut Self> {
        let p = alg.params();
        validate_alg_name(p.name)?;
        validate_genus_family(p.name, p.genus, p.family)?;
        if p.use_kind != AlgUse::Hsh || p.is_symmetric {
            return Err(Error::UnknownAlg(format!(
                "hash alg `{}` must have use `hsh` and not be symmetric",
                p.name
            )));
        }
        if p.hash != p.name {
            return Err(Error::UnknownAlg(format!(
                "hash alg `{}` has hash `{}`, want itself",
                p.name, p.hash
            )));
        }
        if p.hash_size == 0 || p.hash_size_b64 != b64_encoded_len(p.hash_size) {
            return Err(Error::UnknownAlg(format!(
                "hash alg `{}` has invalid hash_size/hash_size_b64",
                p.name
            )));
        }
        if p.pub_size != 0
            || p.pub_size_b64 != 0
            || p.prv_size != 0
            || p.prv_size_b64 != 0
            || p.sig_size != 0
            || p.sig_size_b64 != 0
            || p.curve.is_some()
        {
            return Err(Error::UnknownAlg(format!(
                "hash alg `{}` must not declare key, signature, or curve parameters",
                p.name
            )));
        }
        if self.contains(p.name) {
            return Err(Error::UnknownAlg(format!(
                "alg `{}` is already registered",
                p.name
            )));
        }
        self.hashes.insert(String::from(p.name), alg);
        Ok(self)
    }

    /// Register an asymmetric [`SigningAlgorithm`].
    ///
    /// Enforces Coz 1.0 registration invariants: valid name/genus/family,
    /// non-`SHA` family, `A::PARAMS.hash == A::Hash::PARAMS.name`, matching
    /// registered hash & `hash_size`, positive key/signature sizes, exact
    /// `*_b64` sizes, and no duplicate name.
    pub fn register_sig<A: SigningAlgorithm>(&mut self) -> Result<&mut Self> {
        let p = A::PARAMS;
        validate_alg_name(p.name)?;
        validate_genus_family(p.name, p.genus, p.family)?;
        if p.use_kind != AlgUse::Sig || p.is_symmetric {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` must be asymmetric `sig`",
                p.name
            )));
        }
        if p.family == FamAlg::Sha || p.family.as_str() == "SHA" {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` cannot use hash family `SHA`",
                p.name
            )));
        }
        if p.hash != A::Hash::PARAMS.name {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` params hash `{}` disagrees with associated Hash `{}`",
                p.name,
                p.hash,
                A::Hash::PARAMS.name
            )));
        }
        let Some(reg_hash) = self.hashes.get(p.hash) else {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` references unregistered hash `{}`",
                p.name, p.hash
            )));
        };
        if reg_hash.type_id() != TypeId::of::<A::Hash>() {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` associated hash type disagrees with registered hash `{}`",
                p.name, p.hash
            )));
        }
        if p.hash_size != reg_hash.params().hash_size || p.hash_size != A::Hash::PARAMS.hash_size {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` hash_size {} disagrees with hash `{}` size {}",
                p.name,
                p.hash_size,
                p.hash,
                reg_hash.params().hash_size
            )));
        }
        if p.pub_size == 0 || p.prv_size == 0 || p.sig_size == 0 {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` must have positive pub_size, prv_size, and sig_size",
                p.name
            )));
        }
        if p.hash_size_b64 != b64_encoded_len(p.hash_size)
            || p.pub_size_b64 != b64_encoded_len(p.pub_size)
            || p.prv_size_b64 != b64_encoded_len(p.prv_size)
            || p.sig_size_b64 != b64_encoded_len(p.sig_size)
        {
            return Err(Error::UnknownAlg(format!(
                "signing alg `{}` has inconsistent b64 sizes",
                p.name
            )));
        }
        if self.contains(p.name) {
            return Err(Error::UnknownAlg(format!(
                "alg `{}` is already registered",
                p.name
            )));
        }
        self.sigs
            .insert(String::from(p.name), Arc::new(SigAdapter::<A>(PhantomData)));
        Ok(self)
    }

    /// Register a [`SymmetricAlgorithm`].
    ///
    /// Enforces Coz 1.0 registration invariants: valid name/genus/family,
    /// `S::PARAMS.hash == S::Hash::PARAMS.name`, registered hash supports
    /// HMAC with matching `hash_size`, `prv_size >= MIN_SYM_PRV_SIZE`,
    /// positive `sig_size`, zero `pub_size`, no curve, exact `*_b64` sizes,
    /// and no duplicate name.
    pub fn register_sym<S: SymmetricAlgorithm>(&mut self) -> Result<&mut Self> {
        let p = S::PARAMS;
        validate_alg_name(p.name)?;
        validate_genus_family(p.name, p.genus, p.family)?;
        if p.use_kind != AlgUse::Sig || !p.is_symmetric {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` must be symmetric `sig`",
                p.name
            )));
        }
        if p.hash != S::Hash::PARAMS.name {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` params hash `{}` disagrees with associated Hash `{}`",
                p.name,
                p.hash,
                S::Hash::PARAMS.name
            )));
        }
        let Some(reg_hash) = self.hashes.get(p.hash) else {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` references unregistered hash `{}`",
                p.name, p.hash
            )));
        };
        if reg_hash.type_id() != TypeId::of::<S::Hash>() {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` associated hash type disagrees with registered hash `{}`",
                p.name, p.hash
            )));
        }
        if !reg_hash.supports_hmac() {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` hash `{}` does not support HMAC",
                p.name, p.hash
            )));
        }
        if p.hash_size != reg_hash.params().hash_size || p.hash_size != S::Hash::PARAMS.hash_size {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` hash_size {} disagrees with hash `{}` size {}",
                p.name,
                p.hash_size,
                p.hash,
                reg_hash.params().hash_size
            )));
        }
        if p.prv_size < MIN_SYM_PRV_SIZE {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` prv_size must be at least {MIN_SYM_PRV_SIZE} bytes",
                p.name
            )));
        }
        if p.sig_size == 0 || p.pub_size != 0 || p.pub_size_b64 != 0 || p.curve.is_some() {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` must have positive sig_size, zero pub_size, and no curve",
                p.name
            )));
        }
        if p.hash_size_b64 != b64_encoded_len(p.hash_size)
            || p.prv_size_b64 != b64_encoded_len(p.prv_size)
            || p.sig_size_b64 != b64_encoded_len(p.sig_size)
        {
            return Err(Error::UnknownAlg(format!(
                "symmetric alg `{}` has inconsistent b64 sizes",
                p.name
            )));
        }
        if self.contains(p.name) {
            return Err(Error::UnknownAlg(format!(
                "alg `{}` is already registered",
                p.name
            )));
        }
        self.syms
            .insert(String::from(p.name), Arc::new(SymAdapter::<S>(PhantomData)));
        Ok(self)
    }

    /// Look up a registered hash algorithm by name.
    #[must_use]
    pub fn hash(&self, name: &str) -> Option<&dyn DynHashAlg> {
        self.hashes.get(name).map(Arc::as_ref)
    }

    /// Look up a registered asymmetric signing algorithm by name.
    #[must_use]
    pub fn sig(&self, name: &str) -> Option<&dyn DynSigAlg> {
        self.sigs.get(name).map(Arc::as_ref)
    }

    /// Look up a registered symmetric signing algorithm by name.
    #[must_use]
    pub fn sym(&self, name: &str) -> Option<&dyn DynSymAlg> {
        self.syms.get(name).map(Arc::as_ref)
    }

    /// Look up normative [`AlgParams`] for any registered algorithm.
    #[must_use]
    pub fn params(&self, name: &str) -> Option<AlgParams> {
        if let Some(a) = self.sigs.get(name) {
            return Some(a.params());
        }
        if let Some(a) = self.syms.get(name) {
            return Some(a.params());
        }
        self.hashes.get(name).map(|a| a.params())
    }

    /// Return `true` if `name` is a registered symmetric signing algorithm.
    #[must_use]
    pub fn is_symmetric(&self, name: &str) -> bool {
        self.syms.contains_key(name)
    }

    /// Iterate over all registered hash algorithm names.
    pub fn hash_names(&self) -> impl Iterator<Item = &str> {
        self.hashes.keys().map(String::as_str)
    }

    /// Iterate over all registered asymmetric signing algorithm names.
    pub fn sig_names(&self) -> impl Iterator<Item = &str> {
        self.sigs.keys().map(String::as_str)
    }

    /// Iterate over all registered symmetric signing algorithm names.
    pub fn sym_names(&self) -> impl Iterator<Item = &str> {
        self.syms.keys().map(String::as_str)
    }

    /// Parse an external Coz digest (`<b64ut>`, `<alg>:<b64ut>`, or
    /// `coz:<alg>:<b64ut>`), validating labels against algorithms registered
    /// in this [`Registry`].
    ///
    /// Unlike [`parse_digest`](crate::parse_digest), which accepts built-in
    /// [`AnyAlg`] names, this method supports custom third-party algorithms
    /// registered in `self` and rejects algorithms absent from `self` with
    /// [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg).
    pub fn parse_digest(&self, s: &str) -> Result<crate::digest::ExternalDigest> {
        crate::digest::parse_digest_with(s, |label| self.contains(label))
    }
}

// ============================================================================
// Built-in HashAlg Enum (all 11 Coz 1.0 hashes)
// ============================================================================

/// Built-in Coz 1.0 hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-224: 28-byte (224-bit) digest.
    Sha224,
    /// SHA-256: 32-byte (256-bit) digest.
    Sha256,
    /// SHA-384: 48-byte (384-bit) digest.
    Sha384,
    /// SHA-512: 64-byte (512-bit) digest.
    Sha512,
    /// SHA3-224: 28-byte (224-bit) digest.
    Sha3_224,
    /// SHA3-256: 32-byte (256-bit) digest.
    Sha3_256,
    /// SHA3-384: 48-byte (384-bit) digest.
    Sha3_384,
    /// SHA3-512: 64-byte (512-bit) digest.
    Sha3_512,
    /// SHAKE128: 32-byte (256-bit) default output.
    Shake128,
    /// SHAKE256: 64-byte (512-bit) default output.
    Shake256,
    /// BLAKE3: 32-byte (256-bit) default output.
    Blake3,
}

impl HashAlg {
    /// All 11 built-in Coz 1.0 hash algorithms in canonical registry order.
    pub const ALL: [Self; 11] = [
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
        Self::Blake3,
    ];

    /// Canonical wire name (e.g. `"SHA-256"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.params().name
    }

    /// Normative [`AlgParams`] matching `registry.md`.
    #[must_use]
    pub const fn params(self) -> AlgParams {
        match self {
            Self::Sha224 => AlgParams::hash("SHA-224", GenAlg::Sha2, FamAlg::Sha, 28),
            Self::Sha256 => AlgParams::hash("SHA-256", GenAlg::Sha2, FamAlg::Sha, 32),
            Self::Sha384 => AlgParams::hash("SHA-384", GenAlg::Sha2, FamAlg::Sha, 48),
            Self::Sha512 => AlgParams::hash("SHA-512", GenAlg::Sha2, FamAlg::Sha, 64),
            Self::Sha3_224 => AlgParams::hash("SHA3-224", GenAlg::Sha3, FamAlg::Sha, 28),
            Self::Sha3_256 => AlgParams::hash("SHA3-256", GenAlg::Sha3, FamAlg::Sha, 32),
            Self::Sha3_384 => AlgParams::hash("SHA3-384", GenAlg::Sha3, FamAlg::Sha, 48),
            Self::Sha3_512 => AlgParams::hash("SHA3-512", GenAlg::Sha3, FamAlg::Sha, 64),
            Self::Shake128 => AlgParams::hash("SHAKE128", GenAlg::Sha3, FamAlg::Sha, 32),
            Self::Shake256 => AlgParams::hash("SHAKE256", GenAlg::Sha3, FamAlg::Sha, 64),
            Self::Blake3 => AlgParams::hash("BLAKE3", GenAlg::Blake3, FamAlg::Blake, 32),
        }
    }

    /// Digest size in bytes.
    #[must_use]
    pub const fn digest_size(self) -> usize {
        self.params().hash_size
    }

    /// Digest size in canonical `b64ut` characters.
    #[must_use]
    pub const fn digest_size_b64(self) -> usize {
        self.params().hash_size_b64
    }

    /// Compute the one-shot digest of `data` using this hash algorithm.
    ///
    /// Returns [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg) only if
    /// the Cargo feature providing this hash family (`sha2`, `sha3`, or
    /// `blake3`) is disabled.
    pub fn hash(self, data: &[u8]) -> Result<Vec<u8>> {
        #[cfg(not(any(feature = "sha2", feature = "sha3", feature = "blake3")))]
        let _ = data;
        match self {
            #[cfg(feature = "sha2")]
            Self::Sha224 => Ok(crate::algs::hash::Sha224::hash(data)),
            #[cfg(feature = "sha2")]
            Self::Sha256 => Ok(crate::algs::hash::Sha256::hash(data)),
            #[cfg(feature = "sha2")]
            Self::Sha384 => Ok(crate::algs::hash::Sha384::hash(data)),
            #[cfg(feature = "sha2")]
            Self::Sha512 => Ok(crate::algs::hash::Sha512::hash(data)),
            #[cfg(not(feature = "sha2"))]
            Self::Sha224 | Self::Sha256 | Self::Sha384 | Self::Sha512 => Err(Error::UnknownAlg(
                format!("hash alg `{}` requires feature `sha2`", self.name()),
            )),

            #[cfg(feature = "sha3")]
            Self::Sha3_224 => Ok(crate::algs::hash::Sha3_224::hash(data)),
            #[cfg(feature = "sha3")]
            Self::Sha3_256 => Ok(crate::algs::hash::Sha3_256::hash(data)),
            #[cfg(feature = "sha3")]
            Self::Sha3_384 => Ok(crate::algs::hash::Sha3_384::hash(data)),
            #[cfg(feature = "sha3")]
            Self::Sha3_512 => Ok(crate::algs::hash::Sha3_512::hash(data)),
            #[cfg(feature = "sha3")]
            Self::Shake128 => Ok(crate::algs::hash::Shake128::hash(data)),
            #[cfg(feature = "sha3")]
            Self::Shake256 => Ok(crate::algs::hash::Shake256::hash(data)),
            #[cfg(not(feature = "sha3"))]
            Self::Sha3_224
            | Self::Sha3_256
            | Self::Sha3_384
            | Self::Sha3_512
            | Self::Shake128
            | Self::Shake256 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `sha3`",
                self.name()
            ))),

            #[cfg(feature = "blake3")]
            Self::Blake3 => Ok(crate::algs::hash::Blake3::hash(data)),
            #[cfg(not(feature = "blake3"))]
            Self::Blake3 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `blake3`",
                self.name()
            ))),
        }
    }

    /// Create a streaming hasher for this hash algorithm.
    ///
    /// Returns [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg) only if
    /// the Cargo feature providing this hash family (`sha2`, `sha3`, or
    /// `blake3`) is disabled.
    pub fn new_streamer(self) -> Result<Box<dyn HashStreamer>> {
        #[cfg(any(feature = "sha2", feature = "sha3", feature = "blake3"))]
        fn streamer_for<H: HashAlgorithm>() -> Result<Box<dyn HashStreamer>> {
            H::new_streamer().ok_or_else(|| {
                Error::UnknownAlg(format!(
                    "hash alg `{}` does not support streaming",
                    H::PARAMS.name
                ))
            })
        }

        match self {
            #[cfg(feature = "sha2")]
            Self::Sha224 => streamer_for::<crate::algs::hash::Sha224>(),
            #[cfg(feature = "sha2")]
            Self::Sha256 => streamer_for::<crate::algs::hash::Sha256>(),
            #[cfg(feature = "sha2")]
            Self::Sha384 => streamer_for::<crate::algs::hash::Sha384>(),
            #[cfg(feature = "sha2")]
            Self::Sha512 => streamer_for::<crate::algs::hash::Sha512>(),
            #[cfg(not(feature = "sha2"))]
            Self::Sha224 | Self::Sha256 | Self::Sha384 | Self::Sha512 => Err(Error::UnknownAlg(
                format!("hash alg `{}` requires feature `sha2`", self.name()),
            )),

            #[cfg(feature = "sha3")]
            Self::Sha3_224 => streamer_for::<crate::algs::hash::Sha3_224>(),
            #[cfg(feature = "sha3")]
            Self::Sha3_256 => streamer_for::<crate::algs::hash::Sha3_256>(),
            #[cfg(feature = "sha3")]
            Self::Sha3_384 => streamer_for::<crate::algs::hash::Sha3_384>(),
            #[cfg(feature = "sha3")]
            Self::Sha3_512 => streamer_for::<crate::algs::hash::Sha3_512>(),
            #[cfg(feature = "sha3")]
            Self::Shake128 => streamer_for::<crate::algs::hash::Shake128>(),
            #[cfg(feature = "sha3")]
            Self::Shake256 => streamer_for::<crate::algs::hash::Shake256>(),
            #[cfg(not(feature = "sha3"))]
            Self::Sha3_224
            | Self::Sha3_256
            | Self::Sha3_384
            | Self::Sha3_512
            | Self::Shake128
            | Self::Shake256 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `sha3`",
                self.name()
            ))),

            #[cfg(feature = "blake3")]
            Self::Blake3 => streamer_for::<crate::algs::hash::Blake3>(),
            #[cfg(not(feature = "blake3"))]
            Self::Blake3 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `blake3`",
                self.name()
            ))),
        }
    }

    /// Compute `HMAC(self, key, data)`.
    ///
    /// Returns [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg) if the
    /// `symmetric` feature or the hash family's Cargo feature is disabled.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        #[cfg(not(all(
            feature = "symmetric",
            any(feature = "sha2", feature = "sha3", feature = "blake3")
        )))]
        let _ = (key, data);

        #[cfg(not(feature = "symmetric"))]
        {
            Err(Error::UnknownAlg(format!(
                "HMAC for `{}` requires feature `symmetric`",
                self.name()
            )))
        }

        #[cfg(feature = "symmetric")]
        match self {
            #[cfg(feature = "sha2")]
            Self::Sha224 => crate::algs::hash::Sha224::hmac(key, data),
            #[cfg(feature = "sha2")]
            Self::Sha256 => crate::algs::hash::Sha256::hmac(key, data),
            #[cfg(feature = "sha2")]
            Self::Sha384 => crate::algs::hash::Sha384::hmac(key, data),
            #[cfg(feature = "sha2")]
            Self::Sha512 => crate::algs::hash::Sha512::hmac(key, data),
            #[cfg(not(feature = "sha2"))]
            Self::Sha224 | Self::Sha256 | Self::Sha384 | Self::Sha512 => Err(Error::UnknownAlg(
                format!("hash alg `{}` requires feature `sha2`", self.name()),
            )),

            #[cfg(feature = "sha3")]
            Self::Sha3_224 => crate::algs::hash::Sha3_224::hmac(key, data),
            #[cfg(feature = "sha3")]
            Self::Sha3_256 => crate::algs::hash::Sha3_256::hmac(key, data),
            #[cfg(feature = "sha3")]
            Self::Sha3_384 => crate::algs::hash::Sha3_384::hmac(key, data),
            #[cfg(feature = "sha3")]
            Self::Sha3_512 => crate::algs::hash::Sha3_512::hmac(key, data),
            #[cfg(feature = "sha3")]
            Self::Shake128 => crate::algs::hash::Shake128::hmac(key, data),
            #[cfg(feature = "sha3")]
            Self::Shake256 => crate::algs::hash::Shake256::hmac(key, data),
            #[cfg(not(feature = "sha3"))]
            Self::Sha3_224
            | Self::Sha3_256
            | Self::Sha3_384
            | Self::Sha3_512
            | Self::Shake128
            | Self::Shake256 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `sha3`",
                self.name()
            ))),

            #[cfg(feature = "blake3")]
            Self::Blake3 => crate::algs::hash::Blake3::hmac(key, data),
            #[cfg(not(feature = "blake3"))]
            Self::Blake3 => Err(Error::UnknownAlg(format!(
                "hash alg `{}` requires feature `blake3`",
                self.name()
            ))),
        }
    }
}

impl fmt::Display for HashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for HashAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        validate_alg_name(s)?;
        match s {
            "SHA-224" => Ok(Self::Sha224),
            "SHA-256" => Ok(Self::Sha256),
            "SHA-384" => Ok(Self::Sha384),
            "SHA-512" => Ok(Self::Sha512),
            "SHA3-224" => Ok(Self::Sha3_224),
            "SHA3-256" => Ok(Self::Sha3_256),
            "SHA3-384" => Ok(Self::Sha3_384),
            "SHA3-512" => Ok(Self::Sha3_512),
            "SHAKE128" => Ok(Self::Shake128),
            "SHAKE256" => Ok(Self::Shake256),
            "BLAKE3" => Ok(Self::Blake3),
            other => Err(Error::UnknownAlg(format!("unknown hash alg `{other}`"))),
        }
    }
}

impl Serialize for HashAlg {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for HashAlg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

// ============================================================================
// Built-in SigAlg & AnyAlg Enums (Coz 1.0)
// ============================================================================

/// Built-in Coz 1.0 signing algorithms implemented by `coz-rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SigAlg {
    /// ECDSA over NIST P-256 with SHA-256.
    Es256,
    /// ECDSA over NIST P-384 with SHA-384.
    Es384,
    /// ECDSA over NIST P-521 with SHA-512.
    Es512,
    /// ECDSA over secp256k1 with SHA-256.
    Es256k,
    /// EdDSA over Curve25519 (pure Ed25519, ZIP-215 verification).
    Ed25519,
    /// Pre-hashed EdDSA over Curve25519 (RFC 8032 Ed25519ph, ZIP-215 verification).
    Ed25519ph,
    /// EdDSA over Curve448 (pure RFC 8032 Ed448, cofactored verification).
    Ed448,
    /// Pre-hashed EdDSA over Curve448 (RFC 8032 Ed448ph, cofactored verification).
    Ed448ph,
    /// Minimal-signature-size BLS over BLS12-381 (NUL ciphersuite).
    Bls12_381,
    /// Post-quantum composite ML-DSA-65 + Ed25519 (RFC 10073).
    Mldsa65Ed25519,
}

impl SigAlg {
    /// All built-in Coz 1.0 signing algorithms in canonical registry order.
    pub const ALL: [Self; 10] = [
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Es256k,
        Self::Ed25519,
        Self::Ed25519ph,
        Self::Ed448,
        Self::Ed448ph,
        Self::Bls12_381,
        Self::Mldsa65Ed25519,
    ];

    /// Canonical wire name (e.g. `"ES256"`, `"BLS12-381"`, `"MLDSA65-Ed25519"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.params().name
    }

    /// Normative [`AlgParams`] matching `registry.md`.
    #[must_use]
    pub const fn params(self) -> AlgParams {
        match self {
            Self::Es256 => AlgParams::signing(
                "ES256",
                GenAlg::Ecdsa,
                FamAlg::Ec,
                Some(Curve::P256),
                "SHA-256",
                32,
                64,
                32,
                64,
            ),
            Self::Es384 => AlgParams::signing(
                "ES384",
                GenAlg::Ecdsa,
                FamAlg::Ec,
                Some(Curve::P384),
                "SHA-384",
                48,
                96,
                48,
                96,
            ),
            Self::Es512 => AlgParams::signing(
                "ES512",
                GenAlg::Ecdsa,
                FamAlg::Ec,
                Some(Curve::P521),
                "SHA-512",
                64,
                132,
                66,
                132,
            ),
            Self::Es256k => AlgParams::signing(
                "ES256k",
                GenAlg::Ecdsa,
                FamAlg::Ec,
                Some(Curve::Secp256k1),
                "SHA-256",
                32,
                64,
                32,
                64,
            ),
            Self::Ed25519 => AlgParams::signing(
                "Ed25519",
                GenAlg::EdDsa,
                FamAlg::Ec,
                Some(Curve::Curve25519),
                "SHA-512",
                64,
                32,
                32,
                64,
            ),
            Self::Ed25519ph => AlgParams::signing(
                "Ed25519ph",
                GenAlg::EdDsa,
                FamAlg::Ec,
                Some(Curve::Curve25519),
                "SHA-512",
                64,
                32,
                32,
                64,
            ),
            Self::Ed448 => AlgParams::signing(
                "Ed448",
                GenAlg::EdDsa,
                FamAlg::Ec,
                Some(Curve::Curve448),
                "SHAKE256",
                64,
                57,
                57,
                114,
            ),
            Self::Ed448ph => AlgParams::signing(
                "Ed448ph",
                GenAlg::EdDsa,
                FamAlg::Ec,
                Some(Curve::Curve448),
                "SHAKE256",
                64,
                57,
                57,
                114,
            ),
            Self::Bls12_381 => AlgParams::signing(
                "BLS12-381",
                GenAlg::Bls,
                FamAlg::Ec,
                Some(Curve::Bls12_381),
                "SHA-256",
                32,
                96,
                32,
                48,
            ),
            Self::Mldsa65Ed25519 => AlgParams::signing(
                "MLDSA65-Ed25519",
                GenAlg::CompositeMlDsa,
                FamAlg::Composite,
                None,
                "SHA-512",
                64,
                1984,
                64,
                3373,
            ),
        }
    }

    /// Associated [`HashAlg`].
    #[must_use]
    pub const fn hash_alg(self) -> HashAlg {
        match self {
            Self::Es256 | Self::Es256k | Self::Bls12_381 => HashAlg::Sha256,
            Self::Es384 => HashAlg::Sha384,
            Self::Es512 | Self::Ed25519 | Self::Ed25519ph | Self::Mldsa65Ed25519 => HashAlg::Sha512,
            Self::Ed448 | Self::Ed448ph => HashAlg::Shake256,
        }
    }

    /// Public key size in bytes.
    #[must_use]
    pub const fn pub_size(self) -> usize {
        self.params().pub_size
    }

    /// Private key size in bytes.
    #[must_use]
    pub const fn prv_size(self) -> usize {
        self.params().prv_size
    }

    /// Signature size in bytes.
    #[must_use]
    pub const fn sig_size(self) -> usize {
        self.params().sig_size
    }

    /// Underlying elliptic curve, if any.
    #[must_use]
    pub const fn curve(self) -> Option<Curve> {
        self.params().curve
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SigAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        validate_alg_name(s)?;
        match s {
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "ES512" => Ok(Self::Es512),
            "ES256k" => Ok(Self::Es256k),
            "Ed25519" => Ok(Self::Ed25519),
            "Ed25519ph" => Ok(Self::Ed25519ph),
            "Ed448" => Ok(Self::Ed448),
            "Ed448ph" => Ok(Self::Ed448ph),
            "BLS12-381" => Ok(Self::Bls12_381),
            "MLDSA65-Ed25519" => Ok(Self::Mldsa65Ed25519),
            other => Err(Error::UnknownAlg(format!("unknown signing alg `{other}`"))),
        }
    }
}

impl Serialize for SigAlg {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for SigAlg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// Any built-in Coz 1.0 algorithm (signing or hashing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AnyAlg {
    /// A built-in signing algorithm.
    Sig(SigAlg),
    /// A built-in hash algorithm.
    Hash(HashAlg),
}

impl AnyAlg {
    /// Canonical wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sig(s) => s.name(),
            Self::Hash(h) => h.name(),
        }
    }

    /// Normative [`AlgParams`].
    #[must_use]
    pub const fn params(self) -> AlgParams {
        match self {
            Self::Sig(s) => s.params(),
            Self::Hash(h) => h.params(),
        }
    }

    /// Primary [`AlgUse`].
    #[must_use]
    pub const fn use_kind(self) -> AlgUse {
        self.params().use_kind
    }

    /// Associated [`HashAlg`] (returns self for hash algorithms).
    #[must_use]
    pub const fn hash_alg(self) -> HashAlg {
        match self {
            Self::Sig(s) => s.hash_alg(),
            Self::Hash(h) => h,
        }
    }
}

impl fmt::Display for AnyAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for AnyAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        validate_alg_name(s)?;
        if let Ok(sig) = SigAlg::from_str(s) {
            return Ok(Self::Sig(sig));
        }
        if let Ok(hsh) = HashAlg::from_str(s) {
            return Ok(Self::Hash(hsh));
        }
        Err(Error::UnknownAlg(format!("unknown alg `{s}`")))
    }
}

impl Serialize for AnyAlg {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for AnyAlg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

impl From<SigAlg> for AnyAlg {
    fn from(s: SigAlg) -> Self {
        Self::Sig(s)
    }
}

impl From<HashAlg> for AnyAlg {
    fn from(h: HashAlg) -> Self {
        Self::Hash(h)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::ErrorCode;

    /// Deterministic test-only CSPRNG implementing `TryRng + TryCryptoRng`.
    struct TestCryptoRng(u8);

    impl TryRng for TestCryptoRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
            for byte in dst {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for TestCryptoRng {}

    struct DummyHash;
    impl HashAlgorithm for DummyHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "TEST-HSH",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            4,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            vec![data.len() as u8; 4]
        }
    }

    impl HmacHashAlgorithm for DummyHash {
        fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            let acc = key
                .iter()
                .chain(data.iter())
                .fold(0u8, |a, &b| a.wrapping_add(b));
            Ok(vec![acc, key.len() as u8, data.len() as u8, acc ^ 0x5a])
        }
    }

    struct NonHmacHash;
    impl HashAlgorithm for NonHmacHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "NO-HMAC-HSH",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            4,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            vec![data.len() as u8; 4]
        }
    }

    impl HmacHashAlgorithm for NonHmacHash {
        fn hmac(_key: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0; 4])
        }
    }

    struct DummySig;
    impl SigningAlgorithm for DummySig {
        const PARAMS: AlgParams = AlgParams::signing(
            "TEST-SIG",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            None,
            "TEST-HSH",
            4,
            8,
            8,
            8,
        );

        type Hash = DummyHash;

        fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            let mut prv = Zeroizing::new(vec![0u8; 8]);
            rng.fill_bytes(&mut prv);
            let pub_k = Self::derive_public(&prv)?;
            Ok((prv, pub_k))
        }

        fn derive_public(prv: &[u8]) -> Result<Vec<u8>> {
            Ok(prv.iter().map(|b| b ^ 0xaa).collect())
        }

        fn sign_with_rng<R: Rng + CryptoRng>(
            prv: &[u8],
            cad: &[u8],
            _rng: &mut R,
        ) -> Result<Vec<u8>> {
            Ok(prv
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ cad.get(i).copied().unwrap_or(0))
                .collect())
        }

        fn verify(pub_key: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            let prv: Vec<u8> = pub_key.iter().map(|b| b ^ 0xaa).collect();
            let mut rng = TestCryptoRng(0);
            Self::sign_with_rng(&prv, cad, &mut rng)
                .map(|s| s == sig)
                .unwrap_or(false)
        }
    }

    struct DummySym;
    impl SymmetricAlgorithm for DummySym {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "TEST-SYM",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "TEST-HSH",
            4,
            32,
            4,
        );

        type Hash = DummyHash;

        fn sign(prv: &[u8], cad: &[u8]) -> Result<Vec<u8>> {
            DummyHash::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            DummyHash::hmac(prv, cad).map(|s| s == sig).unwrap_or(false)
        }
    }

    // Invalid registration fixtures
    struct BadReservedHash;
    impl HashAlgorithm for BadReservedHash {
        const PARAMS: AlgParams =
            AlgParams::hash("coz", GenAlg::Custom("TEST"), FamAlg::Custom("TEST"), 4);

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadColonHash;
    impl HashAlgorithm for BadColonHash {
        const PARAMS: AlgParams =
            AlgParams::hash("foo:bar", GenAlg::Custom("TEST"), FamAlg::Custom("TEST"), 4);

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadUnknownHash;
    impl HashAlgorithm for BadUnknownHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "UnknownAlg",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            4,
        );

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadB64Hash;
    impl HashAlgorithm for BadB64Hash {
        const PARAMS: AlgParams = AlgParams {
            hash_size_b64: 99,
            ..AlgParams::hash("BAD-B64-HSH", GenAlg::Sha2, FamAlg::Sha, 4)
        };

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadNonZeroPubHash;
    impl HashAlgorithm for BadNonZeroPubHash {
        const PARAMS: AlgParams = AlgParams {
            pub_size: 32,
            ..AlgParams::hash("BAD-PUB-HSH", GenAlg::Sha2, FamAlg::Sha, 4)
        };

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadEmptyGenusHash;
    impl HashAlgorithm for BadEmptyGenusHash {
        const PARAMS: AlgParams =
            AlgParams::hash("BAD-GEN-HSH", GenAlg::Custom(""), FamAlg::Sha, 4);

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct BadUnknownFamilyHash;
    impl HashAlgorithm for BadUnknownFamilyHash {
        const PARAMS: AlgParams =
            AlgParams::hash("BAD-FAM-HSH", GenAlg::Sha2, FamAlg::Custom("UnknownFam"), 4);

        fn hash(_: &[u8]) -> Vec<u8> {
            vec![0; 4]
        }
    }

    struct SplitHashSig;
    impl SigningAlgorithm for SplitHashSig {
        const PARAMS: AlgParams = AlgParams::signing(
            "SPLIT-SIG",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            None,
            "NO-HMAC-HSH", // Disagrees with `type Hash = DummyHash` ("TEST-HSH")
            4,
            8,
            8,
            8,
        );

        type Hash = DummyHash;

        fn generate<R: Rng + CryptoRng>(_: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            Ok((Zeroizing::new(vec![0; 8]), vec![0; 8]))
        }

        fn derive_public(_: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn sign_with_rng<R: Rng + CryptoRng>(_: &[u8], _: &[u8], _: &mut R) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    struct CustomShaFamilySig;
    impl SigningAlgorithm for CustomShaFamilySig {
        const PARAMS: AlgParams = AlgParams::signing(
            "BAD-SHA-SIG",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("SHA"),
            None,
            "TEST-HSH",
            4,
            8,
            8,
            8,
        );

        type Hash = DummyHash;

        fn generate<R: Rng + CryptoRng>(_: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            Ok((Zeroizing::new(vec![0; 8]), vec![0; 8]))
        }

        fn derive_public(_: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn sign_with_rng<R: Rng + CryptoRng>(_: &[u8], _: &[u8], _: &mut R) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    struct BadB64Sig;
    impl SigningAlgorithm for BadB64Sig {
        const PARAMS: AlgParams = AlgParams {
            sig_size_b64: 999,
            ..AlgParams::signing(
                "BAD-B64-SIG",
                GenAlg::Custom("TEST"),
                FamAlg::Custom("TEST"),
                None,
                "TEST-HSH",
                4,
                8,
                8,
                8,
            )
        };

        type Hash = DummyHash;

        fn generate<R: Rng + CryptoRng>(_: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            Ok((Zeroizing::new(vec![0; 8]), vec![0; 8]))
        }

        fn derive_public(_: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn sign_with_rng<R: Rng + CryptoRng>(_: &[u8], _: &[u8], _: &mut R) -> Result<Vec<u8>> {
            Ok(vec![0; 8])
        }

        fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    struct SymOnNonHmac;
    impl SymmetricAlgorithm for SymOnNonHmac {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "SYM-NO-HMAC",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "NO-HMAC-HSH",
            4,
            32,
            4,
        );

        type Hash = NonHmacHash;

        fn sign(_: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0; 4])
        }

        fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn name_validation_rules() {
        assert_eq!(validate_alg_name("").unwrap_err().code(), ErrorCode::Empty);
        for bad in [
            "UnknownAlg",
            "UnknownSigAlg",
            "UnknownHshAlg",
            "UnknownAnything",
            "coz",
            "SHA:256",
            ":",
        ] {
            assert_eq!(
                validate_alg_name(bad).unwrap_err().code(),
                ErrorCode::UnknownAlg,
                "bad={bad}"
            );
        }
        for good in ["ES256", "BLS12-381", "MLDSA65-Ed25519", "SHA-256", "BLAKE3"] {
            assert!(validate_alg_name(good).is_ok(), "good={good}");
        }
    }

    #[test]
    fn hash_alg_round_trip_and_params() {
        assert_eq!(HashAlg::ALL.len(), 11);
        for h in HashAlg::ALL {
            let p = h.params();
            assert_eq!(p.use_kind, AlgUse::Hsh);
            assert_eq!(p.hash, p.name);
            assert_eq!(p.hash_size_b64, b64_encoded_len(p.hash_size));
            assert_eq!(p.name.parse::<HashAlg>().unwrap(), h);
            let any = p.name.parse::<AnyAlg>().unwrap();
            assert_eq!(any, AnyAlg::Hash(h));
            let json = serde_json::to_string(&any).unwrap();
            assert_eq!(serde_json::from_str::<AnyAlg>(&json).unwrap(), any);
        }
    }

    #[test]
    fn sig_alg_round_trip_and_params() {
        assert_eq!(SigAlg::ALL.len(), 10);
        for s in SigAlg::ALL {
            let p = s.params();
            assert_eq!(p.use_kind, AlgUse::Sig);
            assert!(!p.is_symmetric);
            assert_eq!(p.hash, s.hash_alg().name());
            assert_eq!(p.hash_size, s.hash_alg().digest_size());
            assert_eq!(p.pub_size_b64, b64_encoded_len(p.pub_size));
            assert_eq!(p.prv_size_b64, b64_encoded_len(p.prv_size));
            assert_eq!(p.sig_size_b64, b64_encoded_len(p.sig_size));
            assert_eq!(p.name.parse::<SigAlg>().unwrap(), s);
            let any = p.name.parse::<AnyAlg>().unwrap();
            assert_eq!(any, AnyAlg::Sig(s));
            let json = serde_json::to_string(&any).unwrap();
            assert_eq!(serde_json::from_str::<AnyAlg>(&json).unwrap(), any);
        }
    }

    #[test]
    fn registry_invariants_and_boundary_guards() {
        let mut reg = Registry::new();

        // Registering sig before its hash must fail.
        assert_eq!(
            reg.register_sig::<DummySig>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        // Reserved names, bad b64 sizes, non-zero pub, empty/Unknown genus/family rejected.
        for err in [
            reg.register_hash::<BadReservedHash>().unwrap_err(),
            reg.register_hash::<BadColonHash>().unwrap_err(),
            reg.register_hash::<BadUnknownHash>().unwrap_err(),
            reg.register_hash::<BadB64Hash>().unwrap_err(),
            reg.register_hash::<BadNonZeroPubHash>().unwrap_err(),
            reg.register_hash::<BadEmptyGenusHash>().unwrap_err(),
            reg.register_hash::<BadUnknownFamilyHash>().unwrap_err(),
        ] {
            assert_eq!(err.code(), ErrorCode::UnknownAlg);
        }

        // Register an HMAC-capable hash and a non-HMAC hash.
        reg.register_hmac_hash::<DummyHash>().unwrap();
        reg.register_hash::<NonHmacHash>().unwrap();

        // Duplicate registration rejected.
        assert_eq!(
            reg.register_hash::<DummyHash>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );

        // Split-hash, custom "SHA" family, bad b64 sig sizes, and missing HMAC rejected.
        assert_eq!(
            reg.register_sig::<SplitHashSig>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            reg.register_sig::<CustomShaFamilySig>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            reg.register_sig::<BadB64Sig>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            reg.register_sym::<SymOnNonHmac>().unwrap_err().code(),
            ErrorCode::UnknownAlg
        );

        reg.register_sig::<DummySig>().unwrap();
        reg.register_sym::<DummySym>().unwrap();

        assert!(reg.contains("TEST-HSH"));
        assert!(reg.contains("TEST-SIG"));
        assert!(reg.contains("TEST-SYM"));
        assert!(reg.is_symmetric("TEST-SYM"));
        assert!(!reg.is_symmetric("TEST-SIG"));

        let h = reg.hash("TEST-HSH").unwrap();
        assert!(h.supports_hmac());
        assert_eq!(h.hash(b"abc"), vec![3, 3, 3, 3]);
        assert_eq!(h.hmac(b"k", b"abc").unwrap().unwrap().len(), 4);
        assert!(!reg.hash("NO-HMAC-HSH").unwrap().supports_hmac());

        let s = reg.sig("TEST-SIG").unwrap();
        let mut rng = TestCryptoRng(1);
        let (prv, pub_k) = s.generate(&mut rng).unwrap();
        let sig = s.sign_with_rng(&prv, b"cad", &mut rng).unwrap();
        assert!(s.verify(&pub_k, b"cad", &sig));
        assert!(!s.verify(&pub_k, b"bad", &sig));

        // Boundary length guards on DynSigAlg.
        assert_eq!(
            s.derive_public(&[0u8; 3]).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            s.sign_with_rng(&[0u8; 3], b"cad", &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            s.sign_with_pub_and_rng(&[0u8; 3], &pub_k, b"cad", &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        // Wrong-length pub_key in sign_with_pub_and_rng falls back cleanly to sign_with_rng.
        let sig_fb = s
            .sign_with_pub_and_rng(&prv, &[0u8; 1], b"cad", &mut rng)
            .unwrap();
        assert_eq!(sig_fb, sig);
        assert!(!s.verify(&[0u8; 3], b"cad", &sig));
        assert!(!s.verify(&pub_k, b"cad", &[0u8; 3]));

        // Boundary length guards on DynSymAlg.
        let sym = reg.sym("TEST-SYM").unwrap();
        let sprv = sym.generate(&mut rng).unwrap();
        let ssig = sym.sign(&sprv, b"cad").unwrap();
        assert!(sym.verify(&sprv, b"cad", &ssig));
        assert!(!sym.verify(&sprv, b"bad", &ssig));
        assert_eq!(
            sym.sign(&[0u8; 8], b"cad").unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            sym.hmac(&[0u8; 8], b"cad").unwrap_err().code(),
            ErrorCode::Key
        );
        assert!(!sym.verify(&[0u8; 8], b"cad", &ssig));
        assert!(!sym.verify(&sprv, b"cad", &[0u8; 1]));
    }

    #[test]
    fn builtin_signing_sizes() {
        assert_eq!(SigAlg::Es256.name(), "ES256");
        assert_eq!(SigAlg::Es256.sig_size(), 64);
        assert_eq!(SigAlg::Es256.pub_size(), 64);
        assert_eq!(SigAlg::Es256.prv_size(), 32);

        assert_eq!(SigAlg::Es384.name(), "ES384");
        assert_eq!(SigAlg::Es384.sig_size(), 96);
        assert_eq!(SigAlg::Es384.pub_size(), 96);
        assert_eq!(SigAlg::Es384.prv_size(), 48);

        assert_eq!(SigAlg::Es512.name(), "ES512");
        assert_eq!(SigAlg::Es512.sig_size(), 132);
        assert_eq!(SigAlg::Es512.pub_size(), 132);
        assert_eq!(SigAlg::Es512.prv_size(), 66);

        assert_eq!(SigAlg::Ed25519.name(), "Ed25519");
        assert_eq!(SigAlg::Ed25519.sig_size(), 64);
        assert_eq!(SigAlg::Ed25519.pub_size(), 32);
        assert_eq!(SigAlg::Ed25519.prv_size(), 32);

        assert_eq!(SigAlg::Ed448.name(), "Ed448");
        assert_eq!(SigAlg::Ed448.sig_size(), 114);
        assert_eq!(SigAlg::Ed448.pub_size(), 57);
        assert_eq!(SigAlg::Ed448.prv_size(), 57);

        assert_eq!(SigAlg::Ed448ph.name(), "Ed448ph");
        assert_eq!(SigAlg::Ed448ph.sig_size(), 114);
        assert_eq!(SigAlg::Ed448ph.pub_size(), 57);
        assert_eq!(SigAlg::Ed448ph.prv_size(), 57);
    }

    #[test]
    fn standard_registry_registers_active_builtin_algs() {
        let reg = Registry::standard();

        let mut expected_hashes: Vec<&str> = Vec::new();
        if cfg!(feature = "sha2") {
            expected_hashes.extend(["SHA-224", "SHA-256", "SHA-384", "SHA-512"]);
        }
        if cfg!(feature = "sha3") {
            expected_hashes.extend([
                "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256",
            ]);
        }
        if cfg!(feature = "blake3") {
            expected_hashes.push("BLAKE3");
        }
        expected_hashes.sort_unstable();

        let mut expected_sigs: Vec<&str> = Vec::new();
        if cfg!(feature = "ecdsa") {
            expected_sigs.extend(["ES256", "ES384", "ES512"]);
        }
        if cfg!(feature = "es256k") {
            expected_sigs.push("ES256k");
        }
        if cfg!(feature = "ed25519") {
            expected_sigs.extend(["Ed25519", "Ed25519ph"]);
        }
        if cfg!(feature = "ed448") {
            expected_sigs.extend(["Ed448", "Ed448ph"]);
        }
        if cfg!(feature = "bls12-381") {
            expected_sigs.push("BLS12-381");
        }
        if cfg!(feature = "mldsa") {
            expected_sigs.push("MLDSA65-Ed25519");
        }
        expected_sigs.sort_unstable();

        let got_hashes: Vec<&str> = reg.hash_names().collect();
        let got_sigs: Vec<&str> = reg.sig_names().collect();
        let got_syms: Vec<&str> = reg.sym_names().collect();

        assert_eq!(got_hashes, expected_hashes);
        assert_eq!(got_sigs, expected_sigs);
        assert!(
            got_syms.is_empty(),
            "Registry::standard() must not pre-register symmetric algorithms"
        );
    }

    #[test]
    #[should_panic(expected = "use_kind == AlgUse::Hsh")]
    fn assert_valid_hash_params_rejects_non_hash_use_kind() {
        let bad = AlgParams {
            name: "NOT-A-HASH",
            genus: GenAlg::Sha2,
            family: FamAlg::Sha,
            use_kind: AlgUse::Sig,
            hash: "NOT-A-HASH",
            hash_size: 32,
            hash_size_b64: 43,
            pub_size: 0,
            pub_size_b64: 0,
            prv_size: 0,
            prv_size_b64: 0,
            sig_size: 0,
            sig_size_b64: 0,
            curve: None,
            is_symmetric: false,
        };
        assert_valid_hash_params(bad);
    }

    #[test]
    #[should_panic(expected = "must not contain ':'")]
    fn assert_valid_hash_params_rejects_invalid_hash_name() {
        let bad = AlgParams {
            name: "BAD:NAME",
            genus: GenAlg::Sha2,
            family: FamAlg::Sha,
            use_kind: AlgUse::Hsh,
            hash: "BAD:NAME",
            hash_size: 32,
            hash_size_b64: 43,
            pub_size: 0,
            pub_size_b64: 0,
            prv_size: 0,
            prv_size_b64: 0,
            sig_size: 0,
            sig_size_b64: 0,
            curve: None,
            is_symmetric: false,
        };
        assert_valid_hash_params(bad);
    }

    #[cfg(feature = "std")]
    #[test]
    fn fallible_sys_rng_fallback_terminates_p521_rejection_loop_and_returns_err() {
        for prefix_len in [0usize, 1, 16, 32, 64] {
            let mut rng = FallibleSysRng {
                err: Some(getrandom::Error::UNSUPPORTED),
                fallback_state: 0x9e37_79b9_7f4a_7c15,
            };
            let mut prefix = alloc::vec![0u8; prefix_len];
            rng.try_fill_bytes(&mut prefix).unwrap();

            // Simulate P-521's 66-byte `< order` rejection loop (`bytes[0] < 2`).
            let mut buf = [0u8; 66];
            let mut draws = 0usize;
            loop {
                draws += 1;
                rng.try_fill_bytes(&mut buf).unwrap();
                if buf[0] < 2 {
                    break;
                }
                assert!(
                    draws < 2048,
                    "fallback RNG failed to terminate P-521 rejection loop after {prefix_len}-byte prefix"
                );
            }

            let res: Result<u8> = rng.finish(Ok(42));
            assert_eq!(res.unwrap_err().code(), crate::ErrorCode::Key);
        }
    }
}
