//! Strongly-typed Coz 1.0 symmetric signing key support (`SymmetricKey<S>`).
//!
//! Unlike asymmetric keys ([`SigningKey`](crate::SigningKey) /
//! [`VerifyingKey`](crate::VerifyingKey)), symmetric signing algorithms sign
//! and verify with the same high-entropy shared secret `prv` and never carry a
//! `pub` field.
//!
//! Per the Coz 1.0 specification:
//! - No symmetric signing algorithms are registered in [`Registry::standard`](crate::Registry::standard);
//!   callers define their own [`SymmetricAlgorithm`] implementations (such as
//!   `HS256` or `HS512`) and either use [`SymmetricKey<S>`] directly or
//!   register them with [`Registry::register_sym`](crate::Registry::register_sym).
//! - Secret keys (`prv`) must be at least [`MIN_SYM_PRV_SIZE`] (`16`) bytes
//!   generated with a CSPRNG; low-entropy secrets such as passwords are
//!   unsuitable.
//! - The canonical symmetric thumbprint is
//!   `tmb = HMAC(prv, {"alg":"<alg>"})` using the algorithm's partner hash.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::alg::{
    AlgUse, HashAlgorithm, HmacHashAlgorithm, MIN_SYM_PRV_SIZE, SymmetricAlgorithm,
    b64_encoded_len, validate_alg_name,
};
use crate::b64::{self, NonEmptyB64};
use crate::coz::{Coz, DEFAULT_MAX_RVK_SIZE, Pay};
use crate::error::{Error, Result};
use crate::key::{Key, Thumbprint};
use crate::raw;
use crate::timestamp::Timestamp;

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

/// Compute the Coz 1.0 symmetric key thumbprint: `HMAC(prv, {"alg":"<alg>"})`.
///
/// Uses `S::Hash::hmac` over the canonical JSON object `{"alg":<quoted_name>}`,
/// escaping `S::PARAMS.name` per RFC 8259.
///
/// # Errors
///
/// - [`ErrorCode::Empty`](crate::ErrorCode::Empty): `S::PARAMS.name` is empty.
/// - [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg): `S::PARAMS.name`
///   is reserved (`"coz"`, `"Unknown*"`, contains `':'`), `S::PARAMS` is not a
///   valid symmetric signing definition consistent with `S::Hash`, or HMAC
///   produced an empty digest.
/// - [`ErrorCode::Key`](crate::ErrorCode::Key): `prv.len() != S::PARAMS.prv_size`
///   or `prv.len() < MIN_SYM_PRV_SIZE`.
pub fn compute_symmetric_thumbprint<S: SymmetricAlgorithm>(prv: &[u8]) -> Result<Thumbprint> {
    let params = S::PARAMS;
    validate_alg_name(params.name)?;
    if params.use_kind != AlgUse::Sig
        || !params.is_symmetric
        || params.pub_size != 0
        || params.pub_size_b64 != 0
        || params.curve.is_some()
    {
        return Err(Error::UnknownAlg(format!(
            "Thumbprint: alg `{}` is not a valid symmetric signing algorithm",
            params.name
        )));
    }
    if params.hash != S::Hash::PARAMS.name
        || params.hash_size == 0
        || params.hash_size != S::Hash::PARAMS.hash_size
    {
        return Err(Error::UnknownAlg(format!(
            "Thumbprint: alg `{}` hash metadata disagrees with associated Hash `{}`",
            params.name,
            S::Hash::PARAMS.name
        )));
    }
    if params.hash_size_b64 != b64_encoded_len(params.hash_size)
        || params.prv_size_b64 != b64_encoded_len(params.prv_size)
        || params.sig_size_b64 != b64_encoded_len(params.sig_size)
    {
        return Err(Error::UnknownAlg(format!(
            "Thumbprint: alg `{}` has inconsistent b64 sizes",
            params.name
        )));
    }
    if prv.len() != params.prv_size {
        return Err(Error::InvalidKey(format!(
            "Thumbprint: incorrect prv length for alg `{}`; expected {}, given {}",
            params.name,
            params.prv_size,
            prv.len()
        )));
    }
    if prv.len() < MIN_SYM_PRV_SIZE {
        return Err(Error::InvalidKey(format!(
            "Thumbprint: symmetric prv must be at least {MIN_SYM_PRV_SIZE} bytes, given {}",
            prv.len()
        )));
    }

    let mut buf = Vec::with_capacity(10 + params.name.len());
    buf.extend_from_slice(br#"{"alg":"#);
    raw::encode_json_string(params.name, &mut buf);
    buf.push(b'}');

    let mac = <S::Hash as HmacHashAlgorithm>::hmac(prv, &buf)?;
    if mac.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "Thumbprint: symmetric alg `{}` produced an empty thumbprint",
            params.name
        )));
    }
    Ok(Thumbprint::from_bytes(mac))
}

/// Strongly-typed Coz 1.0 symmetric signing key for algorithm `S`.
///
/// Compile-time invariants enforced by construction:
/// - `SymmetricKey<S>` has **no `pub` field**, making it impossible to attach
///   a public key to a symmetric key at compile time.
/// - Every constructor enforces compile-time const assertions validating
///   `S::PARAMS` (non-empty valid Coz `alg` name without `':'`, `"coz"`, or
///   `"Unknown*"`; `AlgUse::Sig`; `is_symmetric`; `pub_size == 0`; no curve;
///   `prv_size >= MIN_SYM_PRV_SIZE`; positive `sig_size`/`hash_size`;
///   consistency with `S::Hash::PARAMS`; and exact `*_b64` encoded lengths).
/// - Secret key bytes (`prv`) are wrapped in [`Zeroizing`] and wiped on drop;
///   [`Debug`] redacts `prv`.
///
/// # Examples
///
/// Constructing a valid custom symmetric algorithm succeeds:
///
/// ```
/// use coz_rs::alg::{
///     AlgParams, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm, SymmetricAlgorithm,
/// };
/// use coz_rs::symmetric::SymmetricKey;
///
/// struct DummyHash;
/// impl HashAlgorithm for DummyHash {
///     const PARAMS: AlgParams = AlgParams::hash("DHash", GenAlg::Sha2, FamAlg::Sha, 32);
///     fn hash(_: &[u8]) -> Vec<u8> { vec![0u8; 32] }
/// }
/// impl HmacHashAlgorithm for DummyHash {
///     fn hmac(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
/// }
///
/// struct ValidSym;
/// impl SymmetricAlgorithm for ValidSym {
///     const PARAMS: AlgParams =
///         AlgParams::symmetric("HS-OK", GenAlg::Hmac, FamAlg::Symmetric, "DHash", 32, 32, 32);
///     type Hash = DummyHash;
///     fn sign(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
///     fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool { true }
/// }
///
/// let key = SymmetricKey::<ValidSym>::from_bytes([0x11u8; 32]).unwrap();
/// assert_eq!(key.algorithm(), "HS-OK");
/// ```
///
/// Attempting to construct a [`SymmetricKey`] with `prv_size < 16` fails to
/// compile:
///
/// ```compile_fail
/// use coz_rs::alg::{
///     AlgParams, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm, SymmetricAlgorithm,
/// };
/// use coz_rs::symmetric::SymmetricKey;
///
/// struct DummyHash;
/// impl HashAlgorithm for DummyHash {
///     const PARAMS: AlgParams = AlgParams::hash("DHash", GenAlg::Sha2, FamAlg::Sha, 32);
///     fn hash(_: &[u8]) -> Vec<u8> { vec![0u8; 32] }
/// }
/// impl HmacHashAlgorithm for DummyHash {
///     fn hmac(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
/// }
///
/// struct TooShortPrv;
/// impl SymmetricAlgorithm for TooShortPrv {
///     const PARAMS: AlgParams =
///         AlgParams::symmetric("HS-SHORT", GenAlg::Hmac, FamAlg::Symmetric, "DHash", 32, 15, 32);
///     type Hash = DummyHash;
///     fn sign(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
///     fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool { false }
/// }
///
/// let _ = SymmetricKey::<TooShortPrv>::from_bytes([0u8; 15]);
/// ```
///
/// Attempting to construct a [`SymmetricKey`] whose `alg` name contains `':'`
/// also fails to compile:
///
/// ```compile_fail
/// use coz_rs::alg::{
///     AlgParams, FamAlg, GenAlg, HashAlgorithm, HmacHashAlgorithm, SymmetricAlgorithm,
/// };
/// use coz_rs::symmetric::SymmetricKey;
///
/// struct DummyHash;
/// impl HashAlgorithm for DummyHash {
///     const PARAMS: AlgParams = AlgParams::hash("DHash", GenAlg::Sha2, FamAlg::Sha, 32);
///     fn hash(_: &[u8]) -> Vec<u8> { vec![0u8; 32] }
/// }
/// impl HmacHashAlgorithm for DummyHash {
///     fn hmac(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
/// }
///
/// struct ColonName;
/// impl SymmetricAlgorithm for ColonName {
///     const PARAMS: AlgParams =
///         AlgParams::symmetric("HS:256", GenAlg::Hmac, FamAlg::Symmetric, "DHash", 32, 32, 32);
///     type Hash = DummyHash;
///     fn sign(_: &[u8], _: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![0u8; 32]) }
///     fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool { false }
/// }
///
/// let _ = SymmetricKey::<ColonName>::from_bytes([0u8; 32]);
/// ```
pub struct SymmetricKey<S: SymmetricAlgorithm> {
    prv: Zeroizing<Vec<u8>>,
    tmb: Thumbprint,
    now: Option<Timestamp>,
    rvk: Option<Timestamp>,
    tag: Option<String>,
    typ: Option<String>,
    _marker: PhantomData<fn() -> S>,
}

impl<S: SymmetricAlgorithm> fmt::Debug for SymmetricKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKey")
            .field("alg", &S::PARAMS.name)
            .field("prv", &"[REDACTED]")
            .field("tmb", &self.tmb)
            .field("now", &self.now)
            .field("rvk", &self.rvk)
            .field("tag", &self.tag)
            .field("typ", &self.typ)
            .finish()
    }
}

impl<S: SymmetricAlgorithm> SymmetricKey<S> {
    /// Compile-time invariant check enforced by every constructor.
    const VALID_PARAMS: () = {
        let p = S::PARAMS;
        let name = p.name.as_bytes();
        assert!(!name.is_empty(), "SymmetricKey requires non-empty alg name");
        assert!(
            !const_bytes_contains(name, b':'),
            "SymmetricKey alg name must not contain ':'"
        );
        assert!(
            !const_bytes_eq(name, b"coz"),
            "SymmetricKey alg name must not be reserved \"coz\""
        );
        assert!(
            !const_bytes_starts_with(name, b"Unknown"),
            "SymmetricKey alg name must not start with \"Unknown\""
        );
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
            const_bytes_eq(p.hash.as_bytes(), S::Hash::PARAMS.name.as_bytes()),
            "SymmetricKey requires S::PARAMS.hash == S::Hash::PARAMS.name"
        );
        assert!(
            p.hash_size == S::Hash::PARAMS.hash_size,
            "SymmetricKey requires S::PARAMS.hash_size == S::Hash::PARAMS.hash_size"
        );
        assert!(
            p.hash_size_b64 == b64_encoded_len(p.hash_size)
                && p.prv_size_b64 == b64_encoded_len(p.prv_size)
                && p.sig_size_b64 == b64_encoded_len(p.sig_size),
            "SymmetricKey requires exact b64 encoded lengths in S::PARAMS"
        );
    };

    /// Generate a new random symmetric key using a caller-provided [`CryptoRng`].
    ///
    /// Leaves `now` unset (use [`SymmetricKey::set_now`] or [`SymmetricKey::generate`]
    /// when a creation timestamp is desired).
    pub fn generate_with_rng<R: Rng + CryptoRng>(rng: &mut R) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let prv = Zeroizing::new(S::generate(rng)?);
        let tmb = compute_symmetric_thumbprint::<S>(&prv)?;
        Ok(Self {
            prv,
            tmb,
            now: None,
            rvk: None,
            tag: None,
            typ: None,
            _marker: PhantomData,
        })
    }

    /// Generate a new random symmetric key using the OS CSPRNG and set `now`
    /// to the current UTC Unix timestamp.
    #[cfg(feature = "std")]
    pub fn generate() -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let now = Timestamp::now()?;
        let mut key = Self::generate_with_rng(&mut rng)?;
        key.now = Some(now);
        Ok(key)
    }

    /// Construct a validated [`SymmetricKey`] from raw secret key bytes.
    ///
    /// Validates `prv.len() == S::PARAMS.prv_size` and `prv.len() >= MIN_SYM_PRV_SIZE`,
    /// then computes and caches the canonical symmetric thumbprint
    /// `HMAC(prv, {"alg":"<alg>"})`.
    pub fn from_bytes(prv: impl Into<Vec<u8>>) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let prv = Zeroizing::new(prv.into());
        let tmb = compute_symmetric_thumbprint::<S>(&prv)?;
        Ok(Self {
            prv,
            tmb,
            now: None,
            rvk: None,
            tag: None,
            typ: None,
            _marker: PhantomData,
        })
    }

    /// Lift a wire [`Key`] into a strongly-typed [`SymmetricKey<S>`].
    ///
    /// Rejects any wire key carrying a non-empty `pub_key`
    /// ([`ErrorCode::Key`](crate::ErrorCode::Key)), mismatched `alg`
    /// ([`ErrorCode::AlgMismatch`](crate::ErrorCode::AlgMismatch)), missing or
    /// wrong-length `prv` ([`ErrorCode::Key`](crate::ErrorCode::Key)), or
    /// mismatched `tmb` ([`ErrorCode::TmbMismatch`](crate::ErrorCode::TmbMismatch)).
    /// Preserves `now`, `rvk`, `tag`, and `typ`.
    pub fn from_wire_key(key: &Key) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        if let Some(ref alg) = key.alg {
            if alg.is_empty() {
                return Err(Error::Empty("/alg: must not be empty".into()));
            }
            if alg != S::PARAMS.name {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(S::PARAMS.name),
                    pay_alg: alg.clone(),
                });
            }
        }
        if key.pub_key.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(Error::InvalidKey("symmetric key must not have pub".into()));
        }
        let Some(ref prv) = key.prv else {
            return Err(Error::InvalidKey(format!(
                "{}: symmetric key requires prv",
                S::PARAMS.name
            )));
        };
        let mut sym = Self::from_bytes(prv.as_slice())?;
        if let Some(ref given_tmb) = key.tmb {
            if !given_tmb.as_bytes().is_empty() && *given_tmb != sym.tmb {
                return Err(Error::ThumbprintMismatch {
                    expected: sym.tmb.to_b64(),
                    actual: given_tmb.to_b64(),
                });
            }
        }
        sym.now = key.now;
        sym.rvk = key.rvk;
        sym.tag.clone_from(&key.tag);
        sym.typ.clone_from(&key.typ);
        Ok(sym)
    }

    /// Return the Coz algorithm wire name (e.g. `"HS256"`).
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        S::PARAMS.name
    }

    /// Borrow the cached canonical symmetric [`Thumbprint`].
    pub fn thumbprint(&self) -> &Thumbprint {
        &self.tmb
    }

    /// Borrow the raw secret key bytes (`prv`).
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.prv
    }

    /// Return the optional key creation timestamp (`now`).
    #[must_use]
    pub const fn now(&self) -> Option<Timestamp> {
        self.now
    }

    /// Return the optional revocation timestamp (`rvk`).
    #[must_use]
    pub const fn rvk(&self) -> Option<Timestamp> {
        self.rvk
    }

    /// Return `true` if this key is marked as revoked (`rvk` in `1..=2^53 - 1`).
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.rvk.is_some_and(Timestamp::is_revoke)
    }

    /// Borrow the optional human-readable label (`tag`).
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Borrow the optional application key type (`typ`).
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// Set or clear the creation timestamp (`now`).
    pub fn set_now(&mut self, now: Option<Timestamp>) {
        self.now = now;
    }

    /// Set or clear the human-readable label (`tag`).
    pub fn set_tag(&mut self, tag: Option<String>) {
        self.tag = tag;
    }

    /// Set or clear the application key type (`typ`).
    pub fn set_typ(&mut self, typ: Option<String>) {
        self.typ = typ;
    }

    /// Mark this symmetric key as revoked at timestamp `rvk` (`>= 1`).
    ///
    /// Rejects `rvk == 0` with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn mark_revoked(&mut self, rvk: Timestamp) -> Result<()> {
        if !rvk.is_revoke() {
            return Err(Error::InvalidTimestamp("rvk timestamp must be >= 1".into()));
        }
        self.rvk = Some(rvk);
        Ok(())
    }

    /// Convert to a full wire [`Key`] carrying `alg`, `prv`, `tmb`, and any
    /// set metadata (`now`, `rvk`, `tag`, `typ`), with `pub_key: None`.
    #[must_use]
    pub fn to_wire_key(&self) -> Key {
        Key {
            alg: Some(String::from(S::PARAMS.name)),
            prv: Some(self.prv.clone()),
            now: self.now,
            tag: self.tag.clone(),
            rvk: self.rvk,
            tmb: Some(self.tmb.clone()),
            typ: self.typ.clone(),
            pub_key: None,
        }
    }

    /// Convert to a non-secret wire [`Key`] carrying only `alg` and `tmb`
    /// (`prv: None`, `pub_key: None`, `rvk: None`).
    #[must_use]
    pub fn to_public_wire_key(&self) -> Key {
        Key {
            alg: Some(String::from(S::PARAMS.name)),
            tmb: Some(self.tmb.clone()),
            ..Key::default()
        }
    }

    /// Sign canonical digest `cad` using secret key `prv`.
    ///
    /// Refuses revoked keys with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked).
    pub fn sign(&self, cad: &[u8]) -> Result<Vec<u8>> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        S::sign(&self.prv, cad)
    }

    /// Verify signature `sig` over canonical digest `cad` using secret key `prv`.
    ///
    /// Enforces exact `S::PARAMS.sig_size` length before calling `S::verify`.
    /// Invalid or wrong-length signatures return `false`.
    #[must_use]
    pub fn verify(&self, cad: &[u8], sig: &[u8]) -> bool {
        if sig.len() != S::PARAMS.sig_size {
            return false;
        }
        S::verify(&self.prv, cad, sig)
    }

    fn sign_pay_unchecked_rvk(&self, pay: &Pay, raw_pay: Option<&[u8]>) -> Result<Coz> {
        if let Some(ref pay_alg) = pay.alg {
            if pay_alg != S::PARAMS.name {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(S::PARAMS.name),
                    pay_alg: pay_alg.clone(),
                });
            }
        }
        if let Some(ref pay_tmb) = pay.tmb {
            if *pay_tmb != self.tmb {
                return Err(Error::ThumbprintMismatch {
                    expected: self.tmb.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }

        let compacted = match raw_pay {
            Some(b) => raw::compact_object(b)?,
            None => pay.to_json_bytes()?,
        };
        let cad = <S::Hash as HashAlgorithm>::hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                S::Hash::PARAMS.name
            )));
        }
        let sig = S::sign(&self.prv, &cad)?;
        let sig_b64 = NonEmptyB64::new(sig)?;
        Ok(Coz {
            pay: Some(compacted),
            sig: Some(sig_b64),
            ..Coz::default()
        })
    }

    /// Sign `pay` without modifying `pay.now`.
    ///
    /// Refuses revoked keys with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked),
    /// checks contextual `pay.alg` ([`ErrorCode::AlgMismatch`](crate::ErrorCode::AlgMismatch))
    /// and `pay.tmb` ([`ErrorCode::TmbMismatch`](crate::ErrorCode::TmbMismatch)),
    /// computes `cad = S::Hash::hash(compact_pay)`, and signs `cad`.
    pub fn sign_pay_raw(&self, pay: &Pay) -> Result<Coz> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        self.sign_pay_unchecked_rvk(pay, None)
    }

    /// Sign `pay`, updating `pay.now` to `now` when `pay.now` is present and
    /// non-zero.
    ///
    /// On any error, `pay.now` is left unchanged.
    pub fn sign_pay_at(&self, pay: &mut Pay, now: Timestamp) -> Result<Coz> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        let mut updated = pay.clone();
        if let Some(n) = updated.now {
            let ts = Timestamp::new(n)?;
            if ts.as_u64() != 0 {
                updated.now = Some(now.as_i64());
            }
        }
        let coz = self.sign_pay_unchecked_rvk(&updated, None)?;
        pay.now = updated.now;
        Ok(coz)
    }

    /// Sign `pay`, updating `pay.now` to the current UTC timestamp when
    /// `pay.now` is present and non-zero.
    ///
    /// On any error, `pay.now` is left unchanged.
    #[cfg(feature = "std")]
    pub fn sign_pay(&self, pay: &mut Pay) -> Result<Coz> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        let now = Timestamp::now()?;
        self.sign_pay_at(pay, now)
    }

    /// Sign raw JSON `pay` bytes without modifying `pay.now`.
    ///
    /// Strictly validates `raw_pay` via [`Pay::from_json_bytes`], preserves
    /// exact compacted bytes of all custom fields, and refuses revoked keys
    /// with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked).
    pub fn sign_pay_json_raw(&self, raw_pay: &[u8]) -> Result<Coz> {
        let parsed = Pay::from_json_bytes(raw_pay)?;
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        self.sign_pay_unchecked_rvk(&parsed, Some(raw_pay))
    }

    /// Sign raw JSON `pay` bytes, updating `pay.now` to `now` when present and
    /// non-zero.
    pub fn sign_pay_json_at(&self, raw_pay: &[u8], now: Timestamp) -> Result<Coz> {
        let mut parsed = Pay::from_json_bytes(raw_pay)?;
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        if parsed.now.is_some_and(|n| n != 0) {
            parsed.now = Some(now.as_i64());
            return self.sign_pay_unchecked_rvk(&parsed, None);
        }
        self.sign_pay_unchecked_rvk(&parsed, Some(raw_pay))
    }

    /// Sign raw JSON `pay` bytes, updating `pay.now` to the current UTC
    /// timestamp when present and non-zero.
    #[cfg(feature = "std")]
    pub fn sign_pay_json(&self, raw_pay: &[u8]) -> Result<Coz> {
        let now = Timestamp::now()?;
        self.sign_pay_json_at(raw_pay, now)
    }

    /// Sign `coz.pay` in place (updating `coz.pay` if `now` was non-zero and
    /// setting `coz.sig`) at timestamp `now`.
    pub fn sign_coz_at(&self, coz: &mut Coz, now: Timestamp) -> Result<()> {
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        let signed = self.sign_pay_json_at(pay_bytes, now)?;
        coz.pay = signed.pay;
        coz.sig = signed.sig;
        Ok(())
    }

    /// Sign `coz.pay` in place (updating `coz.pay` if `now` was non-zero and
    /// setting `coz.sig`) at the current UTC timestamp.
    #[cfg(feature = "std")]
    pub fn sign_coz(&self, coz: &mut Coz) -> Result<()> {
        let now = Timestamp::now()?;
        self.sign_coz_at(coz, now)
    }

    /// Cryptographically verify a Coz 1.0 envelope against this symmetric key
    /// using [`DEFAULT_MAX_RVK_SIZE`].
    ///
    /// Follows Coz 1.0's 10-step verification precedence:
    /// - Missing `pay` -> [`ErrorCode::MissingPay`](crate::ErrorCode::MissingPay)
    /// - Strict `Pay` parsing & `MaxRvkSize` validation
    /// - Contextual `pay.alg` -> [`ErrorCode::AlgMismatch`](crate::ErrorCode::AlgMismatch)
    /// - Contextual `pay.tmb` -> [`ErrorCode::TmbMismatch`](crate::ErrorCode::TmbMismatch)
    /// - `coz.cad` mismatch -> [`ErrorCode::CadMismatch`](crate::ErrorCode::CadMismatch)
    /// - `coz.czd` mismatch -> [`ErrorCode::CzdMismatch`](crate::ErrorCode::CzdMismatch)
    /// - Missing, wrong-length, or invalid `coz.sig` -> `Ok(false)`
    pub fn verify_coz(&self, coz: &Coz) -> Result<bool> {
        self.verify_coz_with_max_rvk(coz, DEFAULT_MAX_RVK_SIZE)
    }

    /// Same as [`SymmetricKey::verify_coz`] with an explicit `max_rvk_size`
    /// byte limit (`0` disables the limit).
    pub fn verify_coz_with_max_rvk(&self, coz: &Coz, max_rvk_size: usize) -> Result<bool> {
        // 1. Require `pay`.
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        // 2. Strictly parse standard `pay` fields and enforce `MaxRvkSize`.
        let parsed = Pay::parse_internal(pay_bytes, max_rvk_size, false)?;

        // 3. Check `pay.alg` if present.
        if let Some(ref pay_alg) = parsed.alg {
            if pay_alg != S::PARAMS.name {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(S::PARAMS.name),
                    pay_alg: pay_alg.clone(),
                });
            }
        }

        // 4–6. Compare `pay.tmb` against cached canonical symmetric `tmb`.
        if let Some(ref pay_tmb) = parsed.tmb {
            if *pay_tmb != self.tmb {
                return Err(Error::ThumbprintMismatch {
                    expected: self.tmb.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }

        // 7. Compact `pay` and compute `cad`.
        let compacted = raw::compact_object(pay_bytes)?;
        let cad = <S::Hash as HashAlgorithm>::hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                S::Hash::PARAMS.name
            )));
        }

        // 8. Check `coz.cad` if given.
        if let Some(ref given_cad) = coz.cad {
            if given_cad.as_bytes() != cad.as_slice() {
                return Err(Error::CadMismatch);
            }
        }

        // 9. Check `coz.czd` if given.
        if let Some(ref given_czd) = coz.czd {
            let sig_bytes = coz.sig.as_ref().map_or(&[][..], NonEmptyB64::as_bytes);
            let cad_b64 = b64::encode(&cad);
            let sig_b64 = b64::encode(sig_bytes);
            let mut buf = Vec::with_capacity(20 + cad_b64.len() + sig_b64.len());
            buf.extend_from_slice(br#"{"cad":""#);
            buf.extend_from_slice(cad_b64.as_bytes());
            buf.extend_from_slice(br#"","sig":""#);
            buf.extend_from_slice(sig_b64.as_bytes());
            buf.extend_from_slice(br#""}"#);
            let expected_czd = <S::Hash as HashAlgorithm>::hash(&buf);
            if expected_czd.is_empty() {
                return Err(Error::UnknownAlg(format!(
                    "hash `{}` produced an empty digest",
                    S::Hash::PARAMS.name
                )));
            }
            if given_czd.as_bytes() != expected_czd.as_slice() {
                return Err(Error::CzdMismatch);
            }
        }

        // 10. Cryptographically verify `sig` over `cad`. Missing/bad sig -> Ok(false).
        let Some(sig) = coz.sig.as_ref() else {
            return Ok(false);
        };
        Ok(self.verify(&cad, sig.as_bytes()))
    }

    /// Self-revoke this symmetric key at timestamp `rvk` (`>= 1`).
    ///
    /// Signs a revoke payload `{"alg":...,"now":rvk,"tmb":...,"rvk":rvk}`
    /// **without `pub`**, allows re-revoking an already-revoked key, and
    /// atomically sets `self.rvk = Some(rvk)` on success.
    ///
    /// Rejects `rvk == 0` with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn revoke_with_timestamp(&mut self, rvk: Timestamp) -> Result<Coz> {
        if !rvk.is_revoke() {
            return Err(Error::InvalidTimestamp(
                "revoke timestamp must be >= 1".into(),
            ));
        }
        let mut pay = Pay::new();
        pay.alg = Some(String::from(S::PARAMS.name));
        pay.now = Some(rvk.as_i64());
        pay.rvk = Some(rvk.as_i64());
        pay.tmb = Some(self.tmb.clone());
        let coz = self.sign_pay_unchecked_rvk(&pay, None)?;
        self.rvk = Some(rvk);
        Ok(coz)
    }

    /// Self-revoke this symmetric key at the current UTC timestamp.
    #[cfg(feature = "std")]
    pub fn revoke(&mut self) -> Result<Coz> {
        let rvk = Timestamp::now()?;
        self.revoke_with_timestamp(rvk)
    }

    /// Same as [`SymmetricKey::revoke_with_timestamp`], also attaching a
    /// non-secret wire [`Key`] (`alg` + `tmb` only, NO `pub`, NO `prv`, NO
    /// `rvk`) in `coz.key`.
    pub fn revoke_with_key_at(&mut self, rvk: Timestamp) -> Result<Coz> {
        let mut coz = self.revoke_with_timestamp(rvk)?;
        coz.key = Some(self.to_public_wire_key());
        Ok(coz)
    }

    /// Same as [`SymmetricKey::revoke`], also attaching a non-secret wire
    /// [`Key`] (`alg` + `tmb` only) in `coz.key`.
    #[cfg(feature = "std")]
    pub fn revoke_with_key(&mut self) -> Result<Coz> {
        let rvk = Timestamp::now()?;
        self.revoke_with_key_at(rvk)
    }
}
