//! Coz 1.0 key types, lifecycle validation, signing, verification, and revocation.
//!
//! This module provides:
//! - [`Thumbprint`]: canonical key thumbprint (`H({"alg":"...","pub":"..."})` for
//!   asymmetric keys; `HMAC(prv, {"alg":"..."})` for symmetric keys)
//! - [`Key`]: wire-level Coz 1.0 key with strict JSON parsing
//!   ([`Key::from_json_bytes`]), atomic consistency checks ([`Key::consistent`]),
//!   full Coz 1.0 verification ([`Key::verify_coz`]), payload signing
//!   ([`Key::sign_pay`], [`Key::sign_pay_raw`], [`Key::sign_pay_json`],
//!   [`Key::sign_coz`]), and revocation ([`Key::revoke`], [`Key::revoke_with_key`])
//! - [`SigningKey`] & [`VerifyingKey`]: strongly typed compile-time keys
//!   parameterized over any [`SigningAlgorithm`], with zeroized private key
//!   bytes and built-in revocation tracking

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use rand_core::{CryptoRng, Rng};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(feature = "std")]
use crate::alg::FallibleSysRng;
use crate::alg::{
    DynCryptoRng, DynHashAlg, DynSigAlg, DynSymAlg, HashAlgorithm, MIN_SYM_PRV_SIZE, Registry,
    SigningAlgorithm,
};
use crate::b64::{self, NonEmptyB64};
use crate::canon::{gen_czd_with_hash, resolve_hash_alg};
use crate::coz::{Coz, DEFAULT_MAX_RVK_SIZE, Pay, with_pointer};
use crate::error::{Error, Result};
use crate::raw;
use crate::revoke::{REVOKE_PUB_MAX, validate_revoke_size};
use crate::timestamp::Timestamp;

/// Fixed public constant signed during [`Key::valid`] self-checks (matches
/// `Cyphrme/Coz/key.go`).
const VALID_TEST_MSG: &[u8] =
    b"7AtyaCHO2BAG06z0W1tOQlZFWbhxGgqej4k9-HWP3DE-zshRbrE-69DIfgY704_FDYez7h_rEI1WQVKhv5Hd5Q";

/// Deterministic stateful non-zero RNG (SplitMix64 counter stream) used
/// *exclusively* for [`Key::valid`] and [`Key::consistent`] self-checks over
/// the fixed public constant `VALID_TEST_MSG`. Never used for key generation
/// or user signing, eliminating OS RNG syscalls and panic paths during
/// untrusted wire deserialization.
struct SelfTestRng {
    state: u64,
}

impl SelfTestRng {
    const fn new() -> Self {
        Self {
            state: 0x9e37_79b9_7f4a_7c15,
        }
    }

    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for SelfTestRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SelfTestRng {}

// ============================================================================
// Thumbprint
// ============================================================================

/// A Coz key thumbprint (`tmb`).
///
/// For asymmetric keys, `tmb` is the digest of canonical
/// `{"alg":"<alg>","pub":"<b64ut(pub)>"}` under the algorithm's partner hash.
/// For symmetric keys, `tmb` is `HMAC(prv, {"alg":"<alg>"})` under the
/// algorithm's partner hash.
///
/// Note that `serde::Deserialize` delegates to [`NonEmptyB64`], where JSON
/// deserializers unescape string escapes such as `\u0041` before visiting
/// `&str`. Wire-level Coz parsing via [`Key::from_json_bytes`] and
/// [`Pay::from_json_bytes`] validates raw JSON tokens directly and rejects
/// escaped `b64ut` strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[must_use = "thumbprints are unique key identifiers and should not be discarded"]
pub struct Thumbprint(#[serde(with = "crate::b64::non_empty")] Vec<u8>);

impl Thumbprint {
    /// Create a thumbprint from raw digest bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Compare two thumbprints in constant time using [`subtle::ConstantTimeEq`].
    ///
    /// Recommended whenever comparing symmetric key thumbprints (`HMAC` tags).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }

    /// Borrow the raw bytes of the thumbprint.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the raw bytes of the thumbprint.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Convert to a validated [`NonEmptyB64`].
    pub fn to_non_empty_b64(&self) -> Result<NonEmptyB64> {
        NonEmptyB64::new(self.0.clone())
    }

    /// Encode as canonical unpadded `b64ut`.
    #[must_use]
    pub fn to_b64(&self) -> String {
        b64::encode(&self.0)
    }
}

impl fmt::Display for Thumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64())
    }
}

impl AsRef<[u8]> for Thumbprint {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Build canonical `{"alg":"<alg>","pub":"<b64ut>"}` and hash it with `hash`.
fn asymmetric_thumbprint_bytes(
    hash: &dyn DynHashAlg,
    alg: &str,
    pub_key: &[u8],
) -> Result<Vec<u8>> {
    let pub_b64 = b64::encode(pub_key);
    let mut buf = Vec::with_capacity(20 + alg.len() + pub_b64.len());
    buf.extend_from_slice(br#"{"alg":"#);
    raw::encode_json_string(alg, &mut buf);
    buf.extend_from_slice(br#","pub":""#);
    buf.extend_from_slice(pub_b64.as_bytes());
    buf.extend_from_slice(br#""}"#);
    let digest = hash.hash(&buf);
    if digest.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "hash `{}` produced an empty digest",
            hash.params().name
        )));
    }
    Ok(digest)
}

/// Build canonical `{"alg":"<alg>","pub":"<b64ut>"}` and hash it with `A::Hash`.
fn typed_asymmetric_thumbprint<A: SigningAlgorithm>(pub_key: &[u8]) -> Result<Thumbprint> {
    let pub_b64 = b64::encode(pub_key);
    let alg = A::PARAMS.name;
    let mut buf = Vec::with_capacity(20 + alg.len() + pub_b64.len());
    buf.extend_from_slice(br#"{"alg":"#);
    raw::encode_json_string(alg, &mut buf);
    buf.extend_from_slice(br#","pub":""#);
    buf.extend_from_slice(pub_b64.as_bytes());
    buf.extend_from_slice(br#""}"#);
    let digest = <A::Hash as HashAlgorithm>::hash(&buf);
    if digest.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "hash `{}` produced an empty digest",
            A::Hash::PARAMS.name
        )));
    }
    Ok(Thumbprint::from_bytes(digest))
}

/// Compute symmetric thumbprint: `HMAC(prv, {"alg":"<alg>"})`.
fn symmetric_thumbprint_bytes(
    sym: &dyn DynSymAlg,
    alg: &str,
    prv: &[u8],
    pub_key: Option<&[u8]>,
    fn_name: &str,
) -> Result<Thumbprint> {
    if pub_key.is_some_and(|p| !p.is_empty()) {
        return Err(Error::InvalidKey(format!(
            "{fn_name}: symmetric key must not have pub"
        )));
    }
    let params = sym.params();
    if prv.len() != params.prv_size {
        return Err(Error::InvalidKey(format!(
            "{fn_name}: incorrect prv length for alg `{alg}`; expected {}, given {}",
            params.prv_size,
            prv.len()
        )));
    }
    if prv.len() < MIN_SYM_PRV_SIZE {
        return Err(Error::InvalidKey(format!(
            "{fn_name}: symmetric prv must be at least {MIN_SYM_PRV_SIZE} bytes, given {}",
            prv.len()
        )));
    }
    let mut buf = Vec::with_capacity(10 + alg.len());
    buf.extend_from_slice(br#"{"alg":"#);
    raw::encode_json_string(alg, &mut buf);
    buf.push(b'}');
    let mac = sym.hmac(prv, &buf)?;
    if mac.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "{fn_name}: symmetric alg `{alg}` produced an empty thumbprint"
        )));
    }
    Ok(Thumbprint::from_bytes(mac))
}

// ============================================================================
// Wire Coz 1.0 Key
// ============================================================================

/// Wire-level Coz 1.0 key.
///
/// Standard Coz key fields in canonical serialization order:
/// `alg`, `prv`, `now`, `tag`, `rvk`, `tmb`, `typ`, `pub`.
///
/// Private key bytes are wrapped in [`Zeroizing`] and wiped on drop; [`Debug`]
/// redacts `prv`; [`PartialEq`] compares `prv` in constant time via
/// [`subtle::ConstantTimeEq`].
#[derive(Clone, Default, Eq)]
pub struct Key {
    /// Specific key algorithm (e.g. `"ES256"`, `"Ed25519"`).
    pub alg: Option<String>,
    /// Private key bytes (zeroized on drop).
    pub prv: Option<Zeroizing<Vec<u8>>>,
    /// Unix timestamp of key creation (`0..=2^53 - 1`).
    pub now: Option<Timestamp>,
    /// Human-readable, non-programmatic label (empty `""` allowed).
    pub tag: Option<String>,
    /// Unix timestamp of key revocation (`0` = active; `1..=2^53 - 1` = revoked).
    pub rvk: Option<Timestamp>,
    /// Key thumbprint (`b64ut` bytes).
    pub tmb: Option<Thumbprint>,
    /// Application-defined key type (empty `""` allowed).
    pub typ: Option<String>,
    /// Public key bytes (absent for symmetric keys).
    pub pub_key: Option<Vec<u8>>,
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        let prv_eq = match (&self.prv, &other.prv) {
            (Some(a), Some(b)) => bool::from(a.as_slice().ct_eq(b.as_slice())),
            (None, None) => true,
            _ => false,
        };
        let tmb_eq = match (&self.tmb, &other.tmb) {
            (Some(a), Some(b)) => a.ct_eq(b),
            (None, None) => true,
            _ => false,
        };
        self.alg == other.alg
            && prv_eq
            && self.now == other.now
            && self.tag == other.tag
            && self.rvk == other.rvk
            && tmb_eq
            && self.typ == other.typ
            && self.pub_key == other.pub_key
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("alg", &self.alg)
            .field("prv", &self.prv.as_ref().map(|_| "[REDACTED]"))
            .field("now", &self.now)
            .field("tag", &self.tag)
            .field("rvk", &self.rvk)
            .field("tmb", &self.tmb)
            .field("typ", &self.typ)
            .field("pub_key", &self.pub_key.as_ref().map(|p| b64::encode(p)))
            .finish()
    }
}

impl Serialize for Key {
    /// Serializes a Coz 1.0 [`Key`] via `serde`.
    ///
    /// Note that generic `serde` serializers (such as `serde_json::to_vec`) do
    /// not zeroize their output buffers on drop. When serializing private keys,
    /// prefer [`Key::to_json_bytes`], which pre-sizes and returns a
    /// [`Zeroizing<Vec<u8>>`] directly.
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut count = 0usize;
        if self.alg.is_some() {
            count += 1;
        }
        if self.prv.is_some() {
            count += 1;
        }
        if self.now.is_some() {
            count += 1;
        }
        if self.tag.is_some() {
            count += 1;
        }
        if self.rvk.is_some() {
            count += 1;
        }
        if self.tmb.is_some() {
            count += 1;
        }
        if self.typ.is_some() {
            count += 1;
        }
        if self.pub_key.is_some() {
            count += 1;
        }

        let mut map = serializer.serialize_map(Some(count))?;
        if let Some(ref alg) = self.alg {
            if alg.is_empty() {
                return Err(serde::ser::Error::custom(Error::Empty(
                    "/alg: must not be empty".into(),
                )));
            }
            map.serialize_entry("alg", alg)?;
        }
        if let Some(ref prv) = self.prv {
            if prv.is_empty() {
                return Err(serde::ser::Error::custom(Error::Empty(
                    "/prv: must not be empty".into(),
                )));
            }
            let encoded = Zeroizing::new(b64::encode(prv));
            map.serialize_entry("prv", encoded.as_str())?;
        }
        if let Some(now) = self.now {
            map.serialize_entry("now", &now)?;
        }
        if let Some(ref tag) = self.tag {
            map.serialize_entry("tag", tag)?;
        }
        if let Some(rvk) = self.rvk {
            map.serialize_entry("rvk", &rvk)?;
        }
        if let Some(ref tmb) = self.tmb {
            let ne = tmb.to_non_empty_b64().map_err(serde::ser::Error::custom)?;
            map.serialize_entry("tmb", &ne.encode())?;
        }
        if let Some(ref typ) = self.typ {
            map.serialize_entry("typ", typ)?;
        }
        if let Some(ref pub_key) = self.pub_key {
            let ne = NonEmptyB64::new(pub_key.clone()).map_err(serde::ser::Error::custom)?;
            map.serialize_entry("pub", &ne.encode())?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Key {
    /// Strictly deserializes a Coz 1.0 `Key` JSON object using
    /// [`Registry::standard`] (cached via `OnceLock` when `std` is enabled).
    ///
    /// Note that `serde::Deserialize` buffers the raw JSON through
    /// `Box<RawValue>`, which is not zeroized on drop. For private keys
    /// containing `"prv"`, prefer [`Key::from_json_bytes`] over a
    /// caller-managed zeroizing buffer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        Registry::with_standard(|reg| Key::from_json_bytes(raw.get().as_bytes(), reg))
            .map_err(serde::de::Error::custom)
    }
}

impl Key {
    /// Create a new empty key.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a new Coz 1.0 key for `alg` using a caller-provided [`DynCryptoRng`].
    ///
    /// Supports both asymmetric (`registry.sig(alg)`) and symmetric
    /// (`registry.sym(alg)`) algorithms. Computes and sets `tmb`.
    pub fn generate_with_rng(
        alg: &str,
        now: Option<Timestamp>,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Self> {
        if let Some(sym) = registry.sym(alg) {
            let prv = sym.generate(rng)?;
            let mut key = Self {
                alg: Some(String::from(alg)),
                prv: Some(prv),
                now,
                ..Self::default()
            };
            let _ = key.refresh_thumbprint(registry)?;
            return Ok(key);
        }
        let Some(sig) = registry.sig(alg) else {
            return Err(Error::UnknownAlg(format!(
                "generate: unsupported alg `{alg}`"
            )));
        };
        let (prv, pub_bytes) = sig.generate(rng)?;
        let mut key = Self {
            alg: Some(String::from(alg)),
            prv: Some(prv),
            now,
            pub_key: Some(pub_bytes),
            ..Self::default()
        };
        let _ = key.refresh_thumbprint(registry)?;
        Ok(key)
    }

    /// Generate a new Coz 1.0 key for `alg` using the OS CSPRNG and current
    /// UTC timestamp.
    #[cfg(feature = "std")]
    pub fn generate(alg: &str, registry: &Registry) -> Result<Self> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let res = Self::generate_with_rng(alg, Some(now), registry, &mut rng);
        rng.finish(res)
    }

    /// Strictly parse a Coz 1.0 `Key` JSON object against `registry`.
    ///
    /// - Non-object (`null`, `[]`, `5`, `"x"`, `true`) -> [`ErrorCode::NotObject`](crate::ErrorCode::NotObject)
    /// - Invalid JSON/UTF-8, lone surrogate, or trailing data -> [`ErrorCode::Json`](crate::ErrorCode::Json)
    /// - Duplicate member name at any depth -> [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate)
    /// - Strict `docs/field_validation.md` checks on all standard fields
    /// - Scans member spans in place without copying `"prv"` into temporary
    ///   heap buffers, and decodes `"prv"` directly into [`Zeroizing<Vec<u8>>`]
    /// - When `key.alg` is present, runs [`Key::consistent`] atomically (sets
    ///   `tmb` and derives `pub` from `prv` when applicable)
    /// - When `key.alg` is absent, performs type/format checks only
    pub fn from_json_bytes(input: &[u8], registry: &Registry) -> Result<Self> {
        let spans = raw::member_spans(input)?;
        let mut key = Self::default();

        for m in spans {
            let raw_slice = input
                .get(m.raw_range)
                .ok_or_else(|| Error::Canonicalization("invalid member range".into()))?;
            match m.name.as_str() {
                "alg" => {
                    let s =
                        raw::decode_json_string(raw_slice).map_err(|e| with_pointer("/alg", e))?;
                    if s.is_empty() {
                        return Err(Error::Empty("/alg: must not be empty".into()));
                    }
                    key.alg = Some(s);
                },
                "prv" => {
                    let prv = b64::decode_json_bytes_zeroizing_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/prv", e))?;
                    key.prv = Some(prv);
                },
                "now" => {
                    let ts = Timestamp::parse_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/now", e))?;
                    key.now = Some(ts);
                },
                "tag" => {
                    let s =
                        raw::decode_json_string(raw_slice).map_err(|e| with_pointer("/tag", e))?;
                    key.tag = Some(s);
                },
                "rvk" => {
                    let ts = Timestamp::parse_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/rvk", e))?;
                    key.rvk = Some(ts);
                },
                "tmb" => {
                    let ne = NonEmptyB64::decode_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/tmb", e))?;
                    key.tmb = Some(Thumbprint::from_bytes(ne.into_bytes()));
                },
                "typ" => {
                    let s =
                        raw::decode_json_string(raw_slice).map_err(|e| with_pointer("/typ", e))?;
                    key.typ = Some(s);
                },
                "pub" => {
                    let ne = NonEmptyB64::decode_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/pub", e))?;
                    key.pub_key = Some(ne.into_bytes());
                },
                _ => {},
            }
        }

        if key.alg.is_some() {
            key.consistent(registry)?;
        }
        Ok(key)
    }

    /// Convenience wrapper parsing a JSON string against [`Registry::standard`]
    /// (cached via `OnceLock` when `std` is enabled).
    pub fn from_json(input: &str) -> Result<Self> {
        Registry::with_standard(|reg| Self::from_json_bytes(input.as_bytes(), reg))
    }

    /// Atomically replace `self` with a key parsed from `input` against
    /// `registry`. On any error, `self` is left completely unchanged.
    pub fn unmarshal_into(&mut self, input: &[u8], registry: &Registry) -> Result<()> {
        let parsed = Self::from_json_bytes(input, registry)?;
        *self = parsed;
        Ok(())
    }

    /// Serialize this key to compact Coz 1.0 JSON bytes in canonical Go `Key`
    /// struct order (`alg`, `prv`, `now`, `tag`, `rvk`, `tmb`, `typ`, `pub`),
    /// without HTML-escaping `<`, `>`, or `&`.
    ///
    /// Pre-sizes the output buffer to the exact serialized byte length and
    /// returns [`Zeroizing<Vec<u8>>`] so `b64ut(prv)` never triggers heap
    /// reallocations and is wiped on drop.
    pub fn to_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(ref alg) = self.alg {
            if alg.is_empty() {
                return Err(Error::Empty("/alg: must not be empty".into()));
            }
        }
        let encoded_prv = match self.prv.as_ref() {
            Some(prv) => {
                if prv.is_empty() {
                    return Err(Error::Empty("/prv: must not be empty".into()));
                }
                Some(Zeroizing::new(b64::encode(prv)))
            },
            None => None,
        };
        let now_str = self.now.map(|n| format!("{n}"));
        let rvk_str = self.rvk.map(|r| format!("{r}"));
        let tmb_str = match self.tmb.as_ref() {
            Some(tmb) => Some(tmb.to_non_empty_b64()?.encode()),
            None => None,
        };
        let pub_str = match self.pub_key.as_ref() {
            Some(pub_key) => Some(NonEmptyB64::new(pub_key.clone())?.encode()),
            None => None,
        };

        // Pre-compute exact serialized size so the output Vec never reallocates
        // after writing `prv`.
        let mut cap = 2usize; // `{}`
        let mut field_count = 0usize;
        let mut add_field = |val_len: usize| {
            if field_count > 0 {
                cap += 1; // `,`
            }
            field_count += 1;
            cap += 5 + 1 + val_len; // `"xxx":val` (all 8 Key names are 3 ASCII chars)
        };

        if let Some(ref alg) = self.alg {
            add_field(raw::encoded_json_string_len(alg));
        }
        if let Some(ref prv) = encoded_prv {
            add_field(raw::encoded_json_string_len(prv.as_str()));
        }
        if let Some(ref now) = now_str {
            add_field(now.len());
        }
        if let Some(ref tag) = self.tag {
            add_field(raw::encoded_json_string_len(tag));
        }
        if let Some(ref rvk) = rvk_str {
            add_field(rvk.len());
        }
        if let Some(ref tmb) = tmb_str {
            add_field(raw::encoded_json_string_len(tmb));
        }
        if let Some(ref typ) = self.typ {
            add_field(raw::encoded_json_string_len(typ));
        }
        if let Some(ref pub_s) = pub_str {
            add_field(raw::encoded_json_string_len(pub_s));
        }

        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        out.push(b'{');
        let mut first = true;

        let mut write_key = |out: &mut Vec<u8>, name: &str| {
            if !first {
                out.push(b',');
            }
            first = false;
            raw::encode_json_string(name, out);
            out.push(b':');
        };

        if let Some(ref alg) = self.alg {
            write_key(&mut out, "alg");
            raw::encode_json_string(alg, &mut out);
        }
        if let Some(ref prv) = encoded_prv {
            write_key(&mut out, "prv");
            raw::encode_json_string(prv.as_str(), &mut out);
        }
        if let Some(ref now) = now_str {
            write_key(&mut out, "now");
            out.extend_from_slice(now.as_bytes());
        }
        if let Some(ref tag) = self.tag {
            write_key(&mut out, "tag");
            raw::encode_json_string(tag, &mut out);
        }
        if let Some(ref rvk) = rvk_str {
            write_key(&mut out, "rvk");
            out.extend_from_slice(rvk.as_bytes());
        }
        if let Some(ref tmb) = tmb_str {
            write_key(&mut out, "tmb");
            raw::encode_json_string(tmb, &mut out);
        }
        if let Some(ref typ) = self.typ {
            write_key(&mut out, "typ");
            raw::encode_json_string(typ, &mut out);
        }
        if let Some(ref pub_s) = pub_str {
            write_key(&mut out, "pub");
            raw::encode_json_string(pub_s, &mut out);
        }

        out.push(b'}');
        Ok(out)
    }

    /// Return `true` if this key is marked as revoked (`rvk` in `1..=2^53 - 1`).
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.rvk.is_some_and(Timestamp::is_revoke)
    }

    /// Return a public-only copy of this key (`alg`, `pub` for asymmetric keys,
    /// `tmb` — never `prv` or `rvk`).
    #[must_use]
    pub fn public_only(&self, registry: &Registry) -> Self {
        let is_sym = self
            .alg
            .as_deref()
            .is_some_and(|a| registry.is_symmetric(a));
        Self {
            alg: self.alg.clone(),
            pub_key: if is_sym { None } else { self.pub_key.clone() },
            tmb: self.tmb.clone(),
            ..Self::default()
        }
    }

    /// Compute the canonical [`Thumbprint`] for this key without mutating `self`.
    ///
    /// Validates `alg`, key length, and cryptographic public-key rules
    /// (`check_public` for asymmetric keys, HMAC prerequisites for symmetric keys).
    pub fn thumbprint(&self, registry: &Registry) -> Result<Thumbprint> {
        let Some(alg_name) = self.alg.as_deref().filter(|a| !a.is_empty()) else {
            return Err(Error::UnknownAlg("Thumbprint: alg must be set".into()));
        };
        if let Some(sym) = registry.sym(alg_name) {
            let prv = self.prv.as_deref().map(Vec::as_slice).unwrap_or(&[]);
            return symmetric_thumbprint_bytes(
                sym,
                alg_name,
                prv,
                self.pub_key.as_deref(),
                "Thumbprint",
            );
        }
        let Some(sig) = registry.sig(alg_name) else {
            return Err(Error::UnknownAlg(format!(
                "Thumbprint: unsupported alg `{alg_name}`"
            )));
        };
        let pub_bytes = self.pub_key.as_deref().unwrap_or(&[]);
        let params = sig.params();
        if pub_bytes.len() != params.pub_size {
            return Err(Error::InvalidKey(format!(
                "Thumbprint: incorrect pub length for alg `{alg_name}`; expected {}, given {}",
                params.pub_size,
                pub_bytes.len()
            )));
        }
        sig.check_public(pub_bytes)
            .map_err(|e| Error::InvalidKey(format!("Thumbprint: {e}")))?;
        let hash = resolve_hash_alg(registry, alg_name)?;
        let digest = asymmetric_thumbprint_bytes(hash, alg_name, pub_bytes)?;
        Ok(Thumbprint::from_bytes(digest))
    }

    /// Recompute `self.tmb` from `self.pub_key` (or `self.prv` for symmetric keys).
    ///
    /// On error, clears `self.tmb = None` so an unverified thumbprint is never
    /// retained (matching Go `Key.Thumbprint()`).
    pub fn refresh_thumbprint(&mut self, registry: &Registry) -> Result<Thumbprint> {
        match self.thumbprint(registry) {
            Ok(tmb) => {
                self.tmb = Some(tmb.clone());
                Ok(tmb)
            },
            Err(err) => {
                self.tmb = None;
                Err(err)
            },
        }
    }

    /// Cryptographically validate a private key by signing a fixed test message
    /// and verifying the signature, using a caller-provided [`DynCryptoRng`].
    ///
    /// Evaluates key material validity even if `self.rvk` is set (so revoked
    /// keys remain verifiable for consistency); always returns `false` for
    /// public-only keys.
    #[must_use]
    pub fn valid_with_rng(&self, registry: &Registry, rng: &mut dyn DynCryptoRng) -> bool {
        let Some(alg_name) = self.alg.as_deref().filter(|a| !a.is_empty()) else {
            return false;
        };
        let Ok(hash) = resolve_hash_alg(registry, alg_name) else {
            return false;
        };
        let digest = hash.hash(VALID_TEST_MSG);
        if digest.is_empty() {
            return false;
        }
        let Ok(sig) = self.sign_with_rng_unchecked_rvk(&digest, registry, rng) else {
            return false;
        };
        self.verify(&digest, &sig, registry)
    }

    /// Cryptographically validate a private key by signing a fixed test message
    /// and verifying the signature.
    ///
    /// Always returns `false` for public-only keys.
    #[must_use]
    pub fn valid(&self, registry: &Registry) -> bool {
        let mut rng = SelfTestRng::new();
        self.valid_with_rng(registry, &mut rng)
    }

    /// Verify internal consistency of all present key fields against `registry`
    /// and populate `pub_key` (from `prv`) and `tmb` (from `pub_key` or symmetric
    /// `prv`) atomically.
    ///
    /// Matches `Cyphrme/Coz/key.go:Consistent` precedence exactly:
    /// 1. `alg` missing -> `ErrorCode::Key`; unknown `alg` -> `ErrorCode::UnknownAlg`
    ///    (checked before any size or presence check)
    /// 2. Symmetric algorithms delegate to symmetric consistency (`pub` forbidden,
    ///    HMAC thumbprint verified/set)
    /// 3. Asymmetric algorithms require at least one of `[pub, tmb, prv]`:
    ///    `prv` -> derive & check `pub` + `valid` (`ErrorCode::KeyInconsistent`),
    ///    `pub` -> check length & `check_public` (`ErrorCode::Key`) + verify/set
    ///    `tmb` (`ErrorCode::TmbMismatch`),
    ///    `tmb`-only -> check length against partner hash size (`ErrorCode::Key`)
    /// 4. Atomic: on any error, `self` is left completely unchanged.
    pub fn consistent(&mut self, registry: &Registry) -> Result<()> {
        let mut rng = SelfTestRng::new();
        self.consistent_with_rng(registry, &mut rng)
    }

    /// Same as [`Key::consistent`], using an explicit [`DynCryptoRng`] for the
    /// private-key self-check.
    pub fn consistent_with_rng(
        &mut self,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<()> {
        let Some(alg_name) = self.alg.clone().filter(|a| !a.is_empty()) else {
            return Err(Error::InvalidKey("Consistent: alg must be set".into()));
        };

        // Check `alg` in registry BEFORE any size/presence checks.
        if let Some(sym) = registry.sym(&alg_name) {
            return self.sym_consistent(sym, &alg_name);
        }
        let Some(sig) = registry.sig(&alg_name) else {
            return Err(Error::UnknownAlg(format!(
                "Consistent: unsupported alg `{alg_name}`"
            )));
        };

        let has_prv = self.prv.as_deref().is_some_and(|p| !p.is_empty());
        let has_pub = self.pub_key.as_deref().is_some_and(|p| !p.is_empty());
        let has_tmb = self.tmb.as_ref().is_some_and(|t| !t.as_bytes().is_empty());

        if !has_tmb && !has_pub && !has_prv {
            return Err(Error::InvalidKey(
                "Consistent: at least one of [pub, tmb, prv] must be set".into(),
            ));
        }

        // Work on locals so `self` is never mutated on error.
        let mut pub_local = self.pub_key.clone().filter(|p| !p.is_empty());
        let mut tmb_local = self.tmb.clone().filter(|t| !t.as_bytes().is_empty());
        let params = sig.params();

        // 1. If `prv` is set: derive `pub`, compare with given `pub`, and run `valid`.
        if let Some(prv) = self.prv.as_deref().filter(|p| !p.is_empty()) {
            let derived = calc_pub(sig, prv)
                .ok_or_else(|| Error::KeyInconsistent("Consistent: invalid prv".into()))?;
            if let Some(ref given_pub) = pub_local {
                if *given_pub != derived {
                    return Err(Error::KeyInconsistent(format!(
                        "Consistent: incorrect pub for prv; expected {}, given {}",
                        b64::encode(&derived),
                        b64::encode(given_pub)
                    )));
                }
            }
            pub_local = Some(derived.clone());

            let hash = resolve_hash_alg(registry, &alg_name)?;
            let test_digest = hash.hash(VALID_TEST_MSG);
            if test_digest.is_empty() {
                return Err(Error::KeyInconsistent("Consistent: key is invalid".into()));
            }
            let test_sig = sig
                .sign_with_rng(prv, &test_digest, rng)
                .map_err(|_| Error::KeyInconsistent("Consistent: key is invalid".into()))?;
            if !sig.verify(&derived, &test_digest, &test_sig) {
                return Err(Error::KeyInconsistent("Consistent: key is invalid".into()));
            }
        }

        // 2. If `pub` is set: check length & curve/point validity, derive & check `tmb`.
        if let Some(ref pub_bytes) = pub_local {
            if pub_bytes.len() != params.pub_size {
                return Err(Error::InvalidKey(format!(
                    "Consistent: incorrect pub length for alg `{alg_name}`; expected {}, given {}",
                    params.pub_size,
                    pub_bytes.len()
                )));
            }
            sig.check_public(pub_bytes)
                .map_err(|e| Error::InvalidKey(format!("Consistent: {e}")))?;

            let hash = resolve_hash_alg(registry, &alg_name)?;
            let calc_tmb =
                Thumbprint::from_bytes(asymmetric_thumbprint_bytes(hash, &alg_name, pub_bytes)?);
            if let Some(ref given_tmb) = tmb_local {
                if *given_tmb != calc_tmb {
                    return Err(Error::ThumbprintMismatch {
                        expected: calc_tmb.to_b64(),
                        actual: given_tmb.to_b64(),
                    });
                }
            }
            tmb_local = Some(calc_tmb);
        }

        // 3. `tmb`-only (or final sanity check): length must match partner hash size.
        let tmb_len = tmb_local.as_ref().map_or(0, |t| t.as_bytes().len());
        if tmb_len != params.hash_size {
            return Err(Error::InvalidKey(format!(
                "Consistent: incorrect tmb length for alg `{alg_name}`; expected {}, given {tmb_len}",
                params.hash_size
            )));
        }

        // Commit atomically.
        self.pub_key = pub_local;
        self.tmb = tmb_local;
        Ok(())
    }

    fn sym_consistent(&mut self, sym: &dyn DynSymAlg, alg_name: &str) -> Result<()> {
        if self.pub_key.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(Error::InvalidKey(
                "Consistent: symmetric key must not have pub".into(),
            ));
        }
        let prv = self.prv.as_deref().filter(|p| !p.is_empty());
        let given_tmb = self.tmb.as_ref().filter(|t| !t.as_bytes().is_empty());
        if prv.is_none() && given_tmb.is_none() {
            return Err(Error::InvalidKey(
                "Consistent: at least one of [tmb, prv] must be set".into(),
            ));
        }
        if let Some(prv_bytes) = prv {
            let calc_tmb =
                symmetric_thumbprint_bytes(sym, alg_name, prv_bytes, None, "Consistent")?;
            if let Some(given) = given_tmb {
                if !given.ct_eq(&calc_tmb) {
                    return Err(Error::ThumbprintMismatch {
                        expected: calc_tmb.to_b64(),
                        actual: given.to_b64(),
                    });
                }
            }
            self.tmb = Some(calc_tmb);
            return Ok(());
        }
        let expected_len = sym.params().hash_size;
        let actual_len = given_tmb.map_or(0, |t| t.as_bytes().len());
        if actual_len != expected_len {
            return Err(Error::InvalidKey(format!(
                "Consistent: incorrect tmb length for alg `{alg_name}`; expected {expected_len}, given {actual_len}"
            )));
        }
        Ok(())
    }

    fn sign_with_rng_unchecked_rvk(
        &self,
        digest: &[u8],
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Vec<u8>> {
        let Some(alg_name) = self.alg.as_deref().filter(|a| !a.is_empty()) else {
            return Err(Error::UnknownAlg("Sign: alg must be set".into()));
        };
        if let Some(sym) = registry.sym(alg_name) {
            if self.pub_key.as_deref().is_some_and(|p| !p.is_empty()) {
                return Err(Error::InvalidKey(
                    "Sign: symmetric key must not have pub".into(),
                ));
            }
            let prv = self.prv.as_deref().map(Vec::as_slice).unwrap_or(&[]);
            let params = sym.params();
            if prv.len() != params.prv_size {
                return Err(Error::InvalidKey(format!(
                    "Sign: incorrect prv length for alg `{alg_name}`; expected {}, given {}",
                    params.prv_size,
                    prv.len()
                )));
            }
            return sym.sign(prv, digest);
        }
        let Some(sig) = registry.sig(alg_name) else {
            return Err(Error::UnknownAlg(format!(
                "Sign: unsupported alg `{alg_name}`"
            )));
        };
        let prv = self.prv.as_deref().map(Vec::as_slice).unwrap_or(&[]);
        let params = sig.params();
        if prv.len() != params.prv_size {
            return Err(Error::InvalidKey(format!(
                "Sign: incorrect prv length for alg `{alg_name}`; expected {}, given {}",
                params.prv_size,
                prv.len()
            )));
        }
        sig.check_private(prv)?;
        // Never forward unvalidated mutable `self.pub_key` into
        // `sign_with_pub_and_rng`; that optimization is reserved for
        // invariant-bound `SigningKey<A>`.
        sig.sign_with_rng(prv, digest, rng)
    }

    /// Raw low-level sign of `digest` (`cad`) using `rng` and `registry`.
    ///
    /// Refuses with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked) if this
    /// key is marked revoked (`rvk >= 1`). Use [`Key::sign_pay`],
    /// [`Key::sign_pay_raw`], [`Key::sign_pay_json`], or [`Key::sign_coz`]
    /// for full Coz payload signing.
    pub fn sign_with_rng(
        &self,
        digest: &[u8],
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Vec<u8>> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        self.sign_with_rng_unchecked_rvk(digest, registry, rng)
    }

    /// Raw low-level sign of `digest` (`cad`) using the OS CSPRNG.
    ///
    /// Refuses with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked) if this
    /// key is marked revoked (`rvk >= 1`).
    #[cfg(feature = "std")]
    pub fn sign(&self, digest: &[u8], registry: &Registry) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_with_rng(digest, registry, &mut rng);
        rng.finish(res)
    }

    /// Raw low-level verification of `sig` over `digest` (`cad`).
    ///
    /// Does not check Coz envelope fields; use [`Key::verify_coz`] for full Coz
    /// 1.0 verification.
    #[must_use]
    pub fn verify(&self, digest: &[u8], sig: &[u8], registry: &Registry) -> bool {
        let Some(alg_name) = self.alg.as_deref().filter(|a| !a.is_empty()) else {
            return false;
        };
        if let Some(sym) = registry.sym(alg_name) {
            if self.pub_key.as_deref().is_some_and(|p| !p.is_empty()) {
                return false;
            }
            let Some(prv) = self.prv.as_deref() else {
                return false;
            };
            return sym.verify(prv, digest, sig);
        }
        let Some(sig_alg) = registry.sig(alg_name) else {
            return false;
        };
        let Some(pub_bytes) = self.pub_key.as_deref() else {
            return false;
        };
        sig_alg.verify(pub_bytes, digest, sig)
    }

    /// Cryptographically verify a Coz 1.0 message using [`DEFAULT_MAX_RVK_SIZE`].
    ///
    /// Follows `Cyphrme/Coz/key.go:VerifyCoz` 10-step precedence:
    /// - Returns `Ok(true)` if the message and signature are valid.
    /// - Returns `Ok(false)` if the signature is missing, wrong length,
    ///   tampered, high-S, Coz 0.8 prehash, or fails cryptographic verification.
    /// - Returns `Err(e)` with exact [`ErrorCode`](crate::ErrorCode) for all
    ///   structural, field-validation, key, mismatch, and revoke-size errors.
    pub fn verify_coz(&self, coz: &Coz, registry: &Registry) -> Result<bool> {
        self.verify_coz_with_max_rvk(coz, registry, DEFAULT_MAX_RVK_SIZE)
    }

    /// Same as [`Key::verify_coz`] with an explicit `max_rvk_size` byte limit
    /// (`0` disables the limit).
    pub fn verify_coz_with_max_rvk(
        &self,
        coz: &Coz,
        registry: &Registry,
        max_rvk_size: usize,
    ) -> Result<bool> {
        // 1. Require `pay`.
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        // 2. Strictly parse standard `pay` fields (enforcing field validation,
        //    duplicates, UTF-8, timestamps, and `MaxRvkSize`).
        let parsed = Pay::parse_internal(pay_bytes, max_rvk_size, false)?;

        // 3. Check `pay.alg` against `self.alg` when `pay.alg` is set.
        if let Some(ref pay_alg) = parsed.alg {
            if self.alg.as_deref() != Some(pay_alg.as_str()) {
                return Err(Error::AlgorithmMismatch {
                    key_alg: self.alg.clone().unwrap_or_default(),
                    pay_alg: pay_alg.clone(),
                });
            }
        }

        // 4. Compute canonical `tmb` from `self.pub_key` (or `self.prv` for symmetric keys).
        let tmb = self.thumbprint(registry)?;

        // 5. Reject hand-built keys claiming another key's `tmb`.
        if let Some(ref key_tmb) = self.tmb {
            if !key_tmb.as_bytes().is_empty() && !key_tmb.ct_eq(&tmb) {
                return Err(Error::ThumbprintMismatch {
                    expected: tmb.to_b64(),
                    actual: key_tmb.to_b64(),
                });
            }
        }

        // 6. Check `pay.tmb` against computed `tmb` when `pay.tmb` is set.
        if let Some(ref pay_tmb) = parsed.tmb {
            if !pay_tmb.ct_eq(&tmb) {
                return Err(Error::ThumbprintMismatch {
                    expected: tmb.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }

        // 7. Compact `pay` and compute `cad` using `self.alg`'s partner hash.
        let compacted = raw::compact_object(pay_bytes)?;
        let alg_name = self
            .alg
            .as_deref()
            .ok_or_else(|| Error::UnknownAlg("VerifyCoz: alg must be set".into()))?;
        let hash = resolve_hash_alg(registry, alg_name)?;
        let cad = hash.hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                hash.params().name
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
            let Some(sig) = coz.sig.as_ref() else {
                return Err(Error::CzdMismatch);
            };
            let expected_czd = gen_czd_with_hash(hash, &cad, sig.as_bytes())?;
            if given_czd.as_bytes() != expected_czd.as_bytes() {
                return Err(Error::CzdMismatch);
            }
        }

        // 10. Cryptographically verify `sig` over `cad`. Missing/short/bad sig -> Ok(false).
        let Some(sig) = coz.sig.as_ref() else {
            return Ok(false);
        };
        Ok(self.verify(&cad, sig.as_bytes(), registry))
    }

    fn sign_pay_internal(
        &self,
        pay: &Pay,
        raw_pay: Option<&[u8]>,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
        // Revoked keys refuse signing (`ErrorCode::Revoked`).
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        // Contextual `pay.alg`: if present, must match `self.alg`.
        if let Some(ref pay_alg) = pay.alg {
            if self.alg.as_deref() != Some(pay_alg.as_str()) {
                return Err(Error::AlgorithmMismatch {
                    key_alg: self.alg.clone().unwrap_or_default(),
                    pay_alg: pay_alg.clone(),
                });
            }
        }
        // Contextual `pay.tmb`: if present, verify against `self.tmb` or derive
        // from `self.pub_key` / symmetric `self.prv` when `self.tmb` is unset (Go PR #191).
        if let Some(ref pay_tmb) = pay.tmb {
            let tmb = match self.tmb.as_ref().filter(|t| !t.as_bytes().is_empty()) {
                Some(t) => t.clone(),
                None => self.thumbprint(registry)?,
            };
            if !tmb.ct_eq(pay_tmb) {
                return Err(Error::ThumbprintMismatch {
                    expected: tmb.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }

        let compacted = match raw_pay {
            Some(b) => raw::compact_object(b)?,
            None => pay.to_json_bytes()?,
        };
        validate_revoke_size(pay, compacted.len())?;

        let alg_name = self
            .alg
            .as_deref()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| Error::UnknownAlg("SignPay: alg must be set".into()))?;
        let hash = resolve_hash_alg(registry, alg_name)?;
        let cad = hash.hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                hash.params().name
            )));
        }
        let sig = self.sign_with_rng(&cad, registry, rng)?;
        let sig_b64 = NonEmptyB64::new(sig)?;

        Ok(Coz {
            pay: Some(compacted),
            sig: Some(sig_b64),
            ..Coz::default()
        })
    }

    /// Sign `pay` without modifying `pay.now`, using a caller-provided [`DynCryptoRng`].
    pub fn sign_pay_raw_with_rng(
        &self,
        pay: &Pay,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
        self.sign_pay_internal(pay, None, registry, rng)
    }

    /// Sign `pay` without modifying `pay.now`, using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_pay_raw(&self, pay: &Pay, registry: &Registry) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_pay_raw_with_rng(pay, registry, &mut rng);
        rng.finish(res)
    }

    /// Sign `pay`, updating `pay.now` to `now` when `pay.now` is present and
    /// non-zero, using a caller-provided [`DynCryptoRng`].
    pub fn sign_pay_with_rng(
        &self,
        pay: &mut Pay,
        now: Timestamp,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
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
        let coz = self.sign_pay_internal(&updated, None, registry, rng)?;
        pay.now = updated.now;
        Ok(coz)
    }

    /// Sign `pay`, updating `pay.now` to the current Unix timestamp when
    /// `pay.now` is present and non-zero, using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_pay(&self, pay: &mut Pay, registry: &Registry) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev_now = pay.now;
        let res = self.sign_pay_with_rng(pay, now, registry, &mut rng);
        if let Err(err) = rng.check() {
            pay.now = prev_now;
            return Err(err);
        }
        res
    }

    /// Sign raw `pay_json`, updating `pay.now` to `now` when present and non-zero,
    /// using a caller-provided [`DynCryptoRng`].
    pub fn sign_pay_json_with_rng(
        &self,
        pay_json: &[u8],
        now: Timestamp,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
        let mut parsed = Pay::from_json_bytes(pay_json)?;
        if parsed.now.is_some_and(|n| n != 0) {
            parsed.now = Some(now.as_i64());
            return self.sign_pay_internal(&parsed, None, registry, rng);
        }
        self.sign_pay_internal(&parsed, Some(pay_json), registry, rng)
    }

    /// Sign raw `pay_json`, updating `pay.now` to the current Unix timestamp when
    /// present and non-zero, using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_pay_json(&self, pay_json: &[u8], registry: &Registry) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let res = self.sign_pay_json_with_rng(pay_json, now, registry, &mut rng);
        rng.finish(res)
    }

    /// Sign `coz.pay` in place (updating `coz.pay` if `now` was non-zero,
    /// setting `coz.sig`, and clearing stale `can`, `cad`, and `czd`), using a
    /// caller-provided [`DynCryptoRng`].
    pub fn sign_coz_with_rng(
        &self,
        coz: &mut Coz,
        now: Timestamp,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<()> {
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        let signed = self.sign_pay_json_with_rng(pay_bytes, now, registry, rng)?;
        coz.pay = signed.pay;
        coz.sig = signed.sig;
        coz.can = None;
        coz.cad = None;
        coz.czd = None;
        Ok(())
    }

    /// Sign `coz.pay` in place (updating `coz.pay` if `now` was non-zero,
    /// setting `coz.sig`, and clearing stale `can`, `cad`, and `czd`), using
    /// the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_coz(&self, coz: &mut Coz, registry: &Registry) -> Result<()> {
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let signed = self.sign_pay_json_with_rng(pay_bytes, now, registry, &mut rng);
        let signed = rng.finish(signed)?;
        coz.pay = signed.pay;
        coz.sig = signed.sig;
        coz.can = None;
        coz.cad = None;
        coz.czd = None;
        Ok(())
    }

    /// Self-revoke this key at timestamp `now` (`>= 1`), returning a signed
    /// revoke [`Coz`] and setting `self.rvk = Some(now)` atomically on success.
    ///
    /// - Embeds `"pub"` in `pay` iff the key is asymmetric and
    ///   `pub_key.len() <= REVOKE_PUB_MAX` (`132` bytes).
    /// - Signs with a non-revoked copy so re-revoking an already revoked key
    ///   succeeds and updates `self.rvk`.
    /// - Atomic: leaves `self` (`pub_key`, `tmb`, `rvk`) untouched on any error.
    pub fn revoke_with_rng(
        &mut self,
        now: Timestamp,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
        if !now.is_revoke() {
            return Err(Error::InvalidTimestamp(
                "revoke timestamp must be >= 1".into(),
            ));
        }
        let mut copy = self.clone();
        copy.consistent_with_rng(registry, rng)?;

        let mut pay = Pay::new();
        pay.alg = copy.alg.clone();
        pay.now = Some(now.as_i64());
        pay.rvk = Some(now.as_i64());
        pay.tmb = copy.tmb.clone();

        let is_sym = copy
            .alg
            .as_deref()
            .is_some_and(|a| registry.is_symmetric(a));
        if !is_sym {
            if let Some(ref pub_bytes) = copy.pub_key {
                if pub_bytes.len() <= REVOKE_PUB_MAX {
                    let mut encoded = Vec::with_capacity(b64::encoded_len(pub_bytes.len()) + 2);
                    raw::encode_json_string(&b64::encode(pub_bytes), &mut encoded);
                    pay.set_custom_raw("pub", encoded)?;
                }
            }
        }

        // Clear `rvk` on the copy so re-revoking works and `self` is never
        // mutated if signing fails (e.g. missing `prv`).
        copy.rvk = None;
        let coz = copy.sign_pay_raw_with_rng(&pay, registry, rng)?;
        self.pub_key = copy.pub_key;
        self.tmb = copy.tmb;
        self.rvk = Some(now);
        Ok(coz)
    }

    /// Self-revoke this key at the current UTC timestamp using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn revoke(&mut self, registry: &Registry) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev = (self.pub_key.clone(), self.tmb.clone(), self.rvk);
        let res = self.revoke_with_rng(now, registry, &mut rng);
        if let Err(err) = rng.check() {
            (self.pub_key, self.tmb, self.rvk) = prev;
            return Err(err);
        }
        res
    }

    /// Same as [`Key::revoke_with_rng`], also attaching a public-only [`Key`]
    /// (`alg`, `pub` for asymmetric keys, `tmb` — never `prv` or `rvk`) in
    /// `coz.key`.
    pub fn revoke_with_key_and_rng(
        &mut self,
        now: Timestamp,
        registry: &Registry,
        rng: &mut dyn DynCryptoRng,
    ) -> Result<Coz> {
        let mut coz = self.revoke_with_rng(now, registry, rng)?;
        coz.key = Some(self.public_only(registry));
        Ok(coz)
    }

    /// Same as [`Key::revoke`], also attaching a public-only [`Key`] in `coz.key`.
    #[cfg(feature = "std")]
    pub fn revoke_with_key(&mut self, registry: &Registry) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev = (self.pub_key.clone(), self.tmb.clone(), self.rvk);
        let res = self.revoke_with_key_and_rng(now, registry, &mut rng);
        if let Err(err) = rng.check() {
            (self.pub_key, self.tmb, self.rvk) = prev;
            return Err(err);
        }
        res
    }
}

fn calc_pub(sig: &dyn DynSigAlg, prv: &[u8]) -> Option<Vec<u8>> {
    if prv.len() != sig.params().prv_size {
        return None;
    }
    sig.check_private(prv).ok()?;
    let pub_bytes = sig.derive_public(prv).ok()?;
    if pub_bytes.is_empty() {
        return None;
    }
    Some(pub_bytes)
}

// ============================================================================
// Strongly Typed VerifyingKey<A> & SigningKey<A>
// ============================================================================

/// Strongly typed Coz 1.0 verifying (public) key for algorithm `A`.
pub struct VerifyingKey<A: SigningAlgorithm> {
    pub_bytes: Vec<u8>,
    thumbprint: Thumbprint,
    _marker: PhantomData<fn() -> A>,
}

impl<A: SigningAlgorithm> Clone for VerifyingKey<A> {
    fn clone(&self) -> Self {
        Self {
            pub_bytes: self.pub_bytes.clone(),
            thumbprint: self.thumbprint.clone(),
            _marker: PhantomData,
        }
    }
}

impl<A: SigningAlgorithm> fmt::Debug for VerifyingKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("alg", &A::PARAMS.name)
            .field("tmb", &self.thumbprint)
            .field("pub", &b64::encode(&self.pub_bytes))
            .finish()
    }
}

impl<A: SigningAlgorithm> PartialEq for VerifyingKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.pub_bytes == other.pub_bytes && self.thumbprint == other.thumbprint
    }
}

impl<A: SigningAlgorithm> Eq for VerifyingKey<A> {}

impl<A: SigningAlgorithm> VerifyingKey<A> {
    /// Compile-time invariant check enforced by every constructor.
    const VALID_PARAMS: () = crate::alg::assert_valid_sig_params(A::PARAMS, A::Hash::PARAMS);

    /// Construct a validated [`VerifyingKey`] from raw public key bytes.
    ///
    /// Runs `A::check_public` and computes the cached [`Thumbprint`].
    pub fn from_bytes(pub_bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let pub_bytes = pub_bytes.into();
        A::check_public(&pub_bytes)?;
        let thumbprint = typed_asymmetric_thumbprint::<A>(&pub_bytes)?;
        Ok(Self {
            pub_bytes,
            thumbprint,
            _marker: PhantomData,
        })
    }

    /// Borrow the raw public key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }

    /// Borrow the cached key [`Thumbprint`].
    pub fn thumbprint(&self) -> &Thumbprint {
        &self.thumbprint
    }

    /// Return the Coz algorithm wire name (e.g. `"ES256"`).
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        A::PARAMS.name
    }

    /// Verify `sig` over canonical digest `cad`.
    #[must_use]
    pub fn verify(&self, cad: &[u8], sig: &[u8]) -> bool {
        if sig.len() != A::PARAMS.sig_size {
            return false;
        }
        A::verify(&self.pub_bytes, cad, sig)
    }

    /// Convert to a public-only wire [`Key`].
    #[must_use]
    pub fn to_wire_key(&self) -> Key {
        Key {
            alg: Some(String::from(A::PARAMS.name)),
            pub_key: Some(self.pub_bytes.clone()),
            tmb: Some(self.thumbprint.clone()),
            ..Key::default()
        }
    }

    /// Cryptographically verify a Coz 1.0 envelope against this key without
    /// requiring a [`Registry`].
    pub fn verify_coz(&self, coz: &Coz) -> Result<bool> {
        self.verify_coz_with_max_rvk(coz, DEFAULT_MAX_RVK_SIZE)
    }

    /// Same as [`VerifyingKey::verify_coz`] with an explicit `max_rvk_size`
    /// byte limit (`0` disables the limit).
    pub fn verify_coz_with_max_rvk(&self, coz: &Coz, max_rvk_size: usize) -> Result<bool> {
        let Some(pay_bytes) = coz.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        let parsed = Pay::parse_internal(pay_bytes, max_rvk_size, false)?;

        if let Some(ref pay_alg) = parsed.alg {
            if pay_alg != A::PARAMS.name {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(A::PARAMS.name),
                    pay_alg: pay_alg.clone(),
                });
            }
        }
        if let Some(ref pay_tmb) = parsed.tmb {
            if *pay_tmb != self.thumbprint {
                return Err(Error::ThumbprintMismatch {
                    expected: self.thumbprint.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }

        let compacted = raw::compact_object(pay_bytes)?;
        let cad = <A::Hash as HashAlgorithm>::hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                A::Hash::PARAMS.name
            )));
        }
        if let Some(ref given_cad) = coz.cad {
            if given_cad.as_bytes() != cad.as_slice() {
                return Err(Error::CadMismatch);
            }
        }
        if let Some(ref given_czd) = coz.czd {
            let Some(sig) = coz.sig.as_ref() else {
                return Err(Error::CzdMismatch);
            };
            let cad_b64 = b64::encode(&cad);
            let sig_b64 = sig.encode();
            let mut buf = Vec::with_capacity(20 + cad_b64.len() + sig_b64.len());
            buf.extend_from_slice(br#"{"cad":""#);
            buf.extend_from_slice(cad_b64.as_bytes());
            buf.extend_from_slice(br#"","sig":""#);
            buf.extend_from_slice(sig_b64.as_bytes());
            buf.extend_from_slice(br#""}"#);
            let expected_czd = <A::Hash as HashAlgorithm>::hash(&buf);
            if expected_czd.is_empty() {
                return Err(Error::UnknownAlg(format!(
                    "hash `{}` produced an empty digest",
                    A::Hash::PARAMS.name
                )));
            }
            if given_czd.as_bytes() != expected_czd.as_slice() {
                return Err(Error::CzdMismatch);
            }
        }

        let Some(sig) = coz.sig.as_ref() else {
            return Ok(false);
        };
        Ok(self.verify(&cad, sig.as_bytes()))
    }
}

/// Strongly typed Coz 1.0 signing (private) key for algorithm `A`.
///
/// Private key bytes are held in [`Zeroizing`] and wiped on drop. Once marked
/// revoked (via [`SigningKey::revoke`] or [`SigningKey::mark_revoked`]),
/// signing operations return [`ErrorCode::Revoked`](crate::ErrorCode::Revoked).
///
/// Every constructor enforces compile-time `VALID_PARAMS` assertions matching
/// [`Registry::register_sig`] (valid non-empty Coz `alg` name, valid genus and
/// non-`SHA` family, `AlgUse::Sig`, `!is_symmetric`, partner hash consistency,
/// positive key/signature/hash sizes, and exact `*_b64` encoded lengths).
///
/// # Examples
///
/// Constructing a valid custom [`SigningAlgorithm`] succeeds:
///
/// ```
/// use coz_rs::alg::{AlgParams, FamAlg, GenAlg, HashAlgorithm, SigningAlgorithm};
/// use coz_rs::rand_core::{CryptoRng, Rng};
/// use coz_rs::SigningKey;
/// use coz_rs::zeroize::Zeroizing;
///
/// struct DummyHash;
/// impl HashAlgorithm for DummyHash {
///     const PARAMS: AlgParams = AlgParams::hash("DHash", GenAlg::Sha2, FamAlg::Sha, 32);
///     fn hash(_: &[u8]) -> Vec<u8> { vec![0x42u8; 32] }
/// }
///
/// struct ValidSig;
/// impl SigningAlgorithm for ValidSig {
///     const PARAMS: AlgParams = AlgParams::signing(
///         "SIG-OK",
///         GenAlg::Custom("TEST"),
///         FamAlg::Custom("TEST"),
///         None,
///         "DHash",
///         32,
///         32,
///         32,
///         64,
///     );
///     type Hash = DummyHash;
///     fn generate<R: Rng + CryptoRng>(
///         _rng: &mut R,
///     ) -> coz_rs::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
///         Ok((Zeroizing::new(vec![1u8; 32]), vec![2u8; 32]))
///     }
///     fn derive_public(_prv: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![2u8; 32]) }
///     fn sign_with_rng<R: Rng + CryptoRng>(_: &[u8], _: &[u8], _: &mut R) -> coz_rs::Result<Vec<u8>> {
///         Ok(vec![3u8; 64])
///     }
///     fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool { true }
/// }
///
/// let key = SigningKey::<ValidSig>::from_bytes([1u8; 32]).unwrap();
/// assert_eq!(key.algorithm(), "SIG-OK");
/// ```
///
/// Attempting to construct a [`SigningKey`] for an invalid algorithm (such as
/// a name containing `':'`) fails to compile:
///
/// ```compile_fail
/// use coz_rs::alg::{AlgParams, FamAlg, GenAlg, HashAlgorithm, SigningAlgorithm};
/// use coz_rs::rand_core::{CryptoRng, Rng};
/// use coz_rs::SigningKey;
/// use coz_rs::zeroize::Zeroizing;
///
/// struct DummyHash;
/// impl HashAlgorithm for DummyHash {
///     const PARAMS: AlgParams = AlgParams::hash("DHash", GenAlg::Sha2, FamAlg::Sha, 32);
///     fn hash(_: &[u8]) -> Vec<u8> { vec![0x42u8; 32] }
/// }
///
/// struct BadNameSig;
/// impl SigningAlgorithm for BadNameSig {
///     const PARAMS: AlgParams = AlgParams::signing(
///         "BAD:NAME",
///         GenAlg::Custom("TEST"),
///         FamAlg::Custom("TEST"),
///         None,
///         "DHash",
///         32,
///         32,
///         32,
///         64,
///     );
///     type Hash = DummyHash;
///     fn generate<R: Rng + CryptoRng>(
///         _rng: &mut R,
///     ) -> coz_rs::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
///         Ok((Zeroizing::new(vec![1u8; 32]), vec![2u8; 32]))
///     }
///     fn derive_public(_prv: &[u8]) -> coz_rs::Result<Vec<u8>> { Ok(vec![2u8; 32]) }
///     fn sign_with_rng<R: Rng + CryptoRng>(_: &[u8], _: &[u8], _: &mut R) -> coz_rs::Result<Vec<u8>> {
///         Ok(vec![3u8; 64])
///     }
///     fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool { false }
/// }
///
/// let _ = SigningKey::<BadNameSig>::from_bytes([1u8; 32]);
/// ```
pub struct SigningKey<A: SigningAlgorithm> {
    prv_bytes: Zeroizing<Vec<u8>>,
    verifying_key: VerifyingKey<A>,
    rvk: Option<Timestamp>,
}

impl<A: SigningAlgorithm> fmt::Debug for SigningKey<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &A::PARAMS.name)
            .field("prv", &"[REDACTED]")
            .field("verifying_key", &self.verifying_key)
            .field("rvk", &self.rvk)
            .finish()
    }
}

impl<A: SigningAlgorithm> SigningKey<A> {
    /// Compile-time invariant check enforced by every constructor.
    const VALID_PARAMS: () = crate::alg::assert_valid_sig_params(A::PARAMS, A::Hash::PARAMS);

    /// Generate a new random signing key using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn generate() -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let mut rng = FallibleSysRng::new();
        let res = Self::generate_with_rng(&mut rng);
        rng.finish(res)
    }

    /// Generate a new random signing key using a custom [`CryptoRng`].
    pub fn generate_with_rng<R: Rng + CryptoRng>(rng: &mut R) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let (prv_bytes, pub_bytes) = A::generate(rng)?;
        let verifying_key = VerifyingKey::<A>::from_bytes(pub_bytes)?;
        Ok(Self {
            prv_bytes,
            verifying_key,
            rvk: None,
        })
    }

    /// Reconstruct a [`SigningKey`] from raw private key bytes, deriving and
    /// validating the public key and thumbprint.
    pub fn from_bytes(prv_bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let () = Self::VALID_PARAMS;
        let prv_bytes = Zeroizing::new(prv_bytes.into());
        A::check_private(&prv_bytes)?;
        let pub_bytes = A::derive_public(&prv_bytes)?;
        let verifying_key = VerifyingKey::<A>::from_bytes(pub_bytes)?;
        Ok(Self {
            prv_bytes,
            verifying_key,
            rvk: None,
        })
    }

    /// Borrow the corresponding [`VerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey<A> {
        &self.verifying_key
    }

    /// Borrow the cached [`Thumbprint`].
    pub fn thumbprint(&self) -> &Thumbprint {
        self.verifying_key.thumbprint()
    }

    /// Return the Coz algorithm wire name.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        A::PARAMS.name
    }

    /// Borrow the raw private key bytes.
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.prv_bytes
    }

    /// Return the revocation timestamp, if revoked.
    #[must_use]
    pub const fn rvk(&self) -> Option<Timestamp> {
        self.rvk
    }

    /// Return `true` if this signing key is revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.rvk.is_some_and(Timestamp::is_revoke)
    }

    /// Mark this signing key as revoked at timestamp `rvk` (`>= 1`).
    pub fn mark_revoked(&mut self, rvk: Timestamp) -> Result<()> {
        if !rvk.is_revoke() {
            return Err(Error::InvalidTimestamp("rvk timestamp must be >= 1".into()));
        }
        self.rvk = Some(rvk);
        Ok(())
    }

    #[cfg(feature = "std")]
    pub(crate) fn restore_rvk(&mut self, rvk: Option<Timestamp>) {
        self.rvk = rvk;
    }

    /// Convert to a wire [`Key`] (carrying `alg`, `prv`, `rvk`, `tmb`, `pub`).
    #[must_use]
    pub fn to_wire_key(&self) -> Key {
        Key {
            alg: Some(String::from(A::PARAMS.name)),
            prv: Some(self.prv_bytes.clone()),
            rvk: self.rvk,
            tmb: Some(self.verifying_key.thumbprint.clone()),
            pub_key: Some(self.verifying_key.pub_bytes.clone()),
            ..Key::default()
        }
    }

    /// Sign canonical digest `cad` using `rng`.
    ///
    /// Refuses with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked) if this
    /// key has been revoked.
    pub fn sign_with_rng<R: Rng + CryptoRng>(&self, cad: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        A::sign_with_pub_and_rng(&self.prv_bytes, &self.verifying_key.pub_bytes, cad, rng)
    }

    /// Sign canonical digest `cad` using the OS CSPRNG.
    ///
    /// Refuses with [`ErrorCode::Revoked`](crate::ErrorCode::Revoked) if this
    /// key has been revoked.
    #[cfg(feature = "std")]
    pub fn sign(&self, cad: &[u8]) -> Result<Vec<u8>> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_with_rng(cad, &mut rng);
        rng.finish(res)
    }

    /// Sign `pay` without modifying `pay.now`, using `rng`.
    pub fn sign_pay_raw_with_rng<R: Rng + CryptoRng>(&self, pay: &Pay, rng: &mut R) -> Result<Coz> {
        if self.is_revoked() {
            return Err(Error::Revoked);
        }
        self.sign_pay_unchecked_rvk(pay, rng)
    }

    /// Sign `pay` without modifying `pay.now`, using the OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_pay_raw(&self, pay: &Pay) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let res = self.sign_pay_raw_with_rng(pay, &mut rng);
        rng.finish(res)
    }

    /// Sign `pay`, updating `pay.now` to `now` when non-zero, using `rng`.
    pub fn sign_pay_with_rng<R: Rng + CryptoRng>(
        &self,
        pay: &mut Pay,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Coz> {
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
        let coz = self.sign_pay_unchecked_rvk(&updated, rng)?;
        pay.now = updated.now;
        Ok(coz)
    }

    /// Sign `pay`, updating `pay.now` to current time when non-zero, using the
    /// OS CSPRNG.
    #[cfg(feature = "std")]
    pub fn sign_pay(&self, pay: &mut Pay) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev_now = pay.now;
        let res = self.sign_pay_with_rng(pay, now, &mut rng);
        if let Err(err) = rng.check() {
            pay.now = prev_now;
            return Err(err);
        }
        res
    }

    fn sign_pay_unchecked_rvk<R: Rng + CryptoRng>(&self, pay: &Pay, rng: &mut R) -> Result<Coz> {
        if let Some(ref pay_alg) = pay.alg {
            if pay_alg != A::PARAMS.name {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(A::PARAMS.name),
                    pay_alg: pay_alg.clone(),
                });
            }
        }
        if let Some(ref pay_tmb) = pay.tmb {
            if !pay_tmb.ct_eq(&self.verifying_key.thumbprint) {
                return Err(Error::ThumbprintMismatch {
                    expected: self.verifying_key.thumbprint.to_b64(),
                    actual: pay_tmb.to_b64(),
                });
            }
        }
        let compacted = pay.to_json_bytes()?;
        validate_revoke_size(pay, compacted.len())?;
        let cad = <A::Hash as HashAlgorithm>::hash(&compacted);
        if cad.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                A::Hash::PARAMS.name
            )));
        }
        let sig =
            A::sign_with_pub_and_rng(&self.prv_bytes, &self.verifying_key.pub_bytes, &cad, rng)?;
        let sig_b64 = NonEmptyB64::new(sig)?;
        Ok(Coz {
            pay: Some(compacted),
            sig: Some(sig_b64),
            ..Coz::default()
        })
    }

    /// Self-revoke this signing key at timestamp `now` (`>= 1`), setting
    /// `self.rvk = Some(now)` atomically on success.
    ///
    /// Embeds `"pub"` in `pay` iff `pub.len() <= REVOKE_PUB_MAX` (`132` bytes).
    /// Re-revoking an already revoked key succeeds and updates `self.rvk`.
    pub fn revoke_with_rng<R: Rng + CryptoRng>(
        &mut self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Coz> {
        if !now.is_revoke() {
            return Err(Error::InvalidTimestamp(
                "revoke timestamp must be >= 1".into(),
            ));
        }
        let mut pay = Pay::new();
        pay.alg = Some(String::from(A::PARAMS.name));
        pay.now = Some(now.as_i64());
        pay.rvk = Some(now.as_i64());
        pay.tmb = Some(self.verifying_key.thumbprint.clone());
        if self.verifying_key.pub_bytes.len() <= REVOKE_PUB_MAX {
            let mut encoded =
                Vec::with_capacity(b64::encoded_len(self.verifying_key.pub_bytes.len()) + 2);
            raw::encode_json_string(&b64::encode(&self.verifying_key.pub_bytes), &mut encoded);
            pay.set_custom_raw("pub", encoded)?;
        }
        let coz = self.sign_pay_unchecked_rvk(&pay, rng)?;
        self.rvk = Some(now);
        Ok(coz)
    }

    /// Self-revoke this signing key at the current UTC timestamp using the OS
    /// CSPRNG.
    #[cfg(feature = "std")]
    pub fn revoke(&mut self) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev_rvk = self.rvk;
        let res = self.revoke_with_rng(now, &mut rng);
        if let Err(err) = rng.check() {
            self.rvk = prev_rvk;
            return Err(err);
        }
        res
    }

    /// Same as [`SigningKey::revoke_with_rng`], also attaching a public-only
    /// wire [`Key`] in `coz.key`.
    pub fn revoke_with_key_and_rng<R: Rng + CryptoRng>(
        &mut self,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Coz> {
        let mut coz = self.revoke_with_rng(now, rng)?;
        coz.key = Some(self.verifying_key.to_wire_key());
        Ok(coz)
    }

    /// Same as [`SigningKey::revoke`], also attaching a public-only wire [`Key`]
    /// in `coz.key`.
    #[cfg(feature = "std")]
    pub fn revoke_with_key(&mut self) -> Result<Coz> {
        let mut rng = FallibleSysRng::new();
        let now = Timestamp::now()?;
        let prev_rvk = self.rvk;
        let res = self.revoke_with_key_and_rng(now, &mut rng);
        if let Err(err) = rng.check() {
            self.rvk = prev_rvk;
            return Err(err);
        }
        res
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod thumbprint_serde_tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    #[test]
    fn thumbprint_serde_rejects_empty() {
        let err = serde_json::from_str::<Thumbprint>(r#""""#).unwrap_err();
        assert!(
            err.to_string().contains("empty"),
            "unexpected Thumbprint error: {err}"
        );
        assert!(serde_json::to_string(&Thumbprint::from_bytes(vec![])).is_err());

        let tmb: Thumbprint = serde_json::from_str(r#""AA""#).unwrap();
        assert_eq!(tmb.as_bytes(), &[0]);
        assert_eq!(serde_json::to_string(&tmb).unwrap(), r#""AA""#);
    }

    struct TestRng(u64);
    impl rand_core::TryRng for TestRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            self.0 = self.0.wrapping_add(1);
            Ok(self.0 as u32)
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            self.0 = self.0.wrapping_add(1);
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
            for b in dst {
                self.0 = self.0.wrapping_add(1);
                *b = self.0 as u8;
            }
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for TestRng {}

    /// Hash returning non-empty digest for thumbprint input (`"pub"`), but empty
    /// digest for payload (`cad`) or `czd` input depending on `EMPTY_ON_CZD`.
    struct EmptyDigestHash<const EMPTY_ON_CZD: bool>;
    impl<const EMPTY_ON_CZD: bool> HashAlgorithm for EmptyDigestHash<EMPTY_ON_CZD> {
        const PARAMS: crate::alg::AlgParams = crate::alg::AlgParams::hash(
            "EMPTY-HSH",
            crate::alg::GenAlg::Custom("TEST"),
            crate::alg::FamAlg::Custom("TEST"),
            4,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            let is_tmb = data.windows(5).any(|w| w == br#""pub""#);
            let is_czd = data.windows(5).any(|w| w == br#""cad""#);
            if is_tmb {
                return vec![0x11, 0x22, 0x33, 0x44];
            }
            if EMPTY_ON_CZD {
                if is_czd {
                    return Vec::new();
                }
                return vec![0xaa, 0xbb, 0xcc, 0xdd];
            }
            Vec::new()
        }
    }

    struct EmptyDigestSig<const EMPTY_ON_CZD: bool>;
    impl<const EMPTY_ON_CZD: bool> SigningAlgorithm for EmptyDigestSig<EMPTY_ON_CZD> {
        const PARAMS: crate::alg::AlgParams = crate::alg::AlgParams::signing(
            "EMPTY-SIG",
            crate::alg::GenAlg::Custom("TEST"),
            crate::alg::FamAlg::Custom("TEST"),
            None,
            "EMPTY-HSH",
            4,
            4,
            4,
            4,
        );
        type Hash = EmptyDigestHash<EMPTY_ON_CZD>;

        fn generate<R: Rng + CryptoRng>(_rng: &mut R) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            Ok((Zeroizing::new(vec![1; 4]), vec![2; 4]))
        }
        fn derive_public(_prv: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![2; 4])
        }
        fn sign_with_rng<R: Rng + CryptoRng>(
            _prv: &[u8],
            _cad: &[u8],
            _rng: &mut R,
        ) -> Result<Vec<u8>> {
            Ok(vec![3; 4])
        }
        fn verify(_pub_key: &[u8], _cad: &[u8], _sig: &[u8]) -> bool {
            true
        }
    }

    #[test]
    fn empty_digest_guards_return_unknown_alg() {
        use crate::ErrorCode;

        let mut rng = TestRng(7);

        // 1. Empty `cad` rejected by SigningKey, VerifyingKey, and wire Key.
        let sk = SigningKey::<EmptyDigestSig<false>>::from_bytes([1u8; 4]).unwrap();
        let vk = sk.verifying_key();
        let mut pay = Pay::new();
        pay.alg = Some("EMPTY-SIG".into());
        pay.msg = Some("hi".into());

        assert_eq!(
            sk.sign_pay_raw_with_rng(&pay, &mut rng).unwrap_err().code(),
            ErrorCode::UnknownAlg
        );

        let coz = Coz {
            pay: Some(pay.to_json_bytes().unwrap()),
            sig: Some(NonEmptyB64::new(vec![3; 4]).unwrap()),
            ..Coz::default()
        };
        assert_eq!(
            vk.verify_coz(&coz).unwrap_err().code(),
            ErrorCode::UnknownAlg
        );

        let mut reg = Registry::new();
        reg.register_hash::<EmptyDigestHash<false>>().unwrap();
        reg.register_sig::<EmptyDigestSig<false>>().unwrap();
        let wire_key = sk.to_wire_key();
        assert_eq!(
            wire_key
                .sign_pay_raw_with_rng(&pay, &reg, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            wire_key.verify_coz(&coz, &reg).unwrap_err().code(),
            ErrorCode::UnknownAlg
        );

        // 2. Empty `czd` rejected by VerifyingKey::verify_coz_with_max_rvk.
        let sk2 = SigningKey::<EmptyDigestSig<true>>::from_bytes([1u8; 4]).unwrap();
        let mut coz_with_czd = sk2.sign_pay_raw_with_rng(&pay, &mut rng).unwrap();
        coz_with_czd.czd = Some(NonEmptyB64::new(vec![0x99; 4]).unwrap());
        assert_eq!(
            sk2.verifying_key()
                .verify_coz(&coz_with_czd)
                .unwrap_err()
                .code(),
            ErrorCode::UnknownAlg
        );
    }
}

#[cfg(all(test, feature = "std", feature = "ecdsa", feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use crate::algs::ecdsa::{ES256, ES384, ES512};
    use crate::algs::ed25519::Ed25519;

    #[test]
    fn typed_keys_generate_sign_verify_and_revoke() {
        macro_rules! check_typed {
            ($alg:ty, $tmb_len:expr, $sig_len:expr) => {{
                let mut key = SigningKey::<$alg>::generate().unwrap();
                assert_eq!(key.algorithm(), <$alg>::PARAMS.name);
                assert_eq!(key.thumbprint().as_bytes().len(), $tmb_len);

                let cad = <$alg as SigningAlgorithm>::Hash::hash(b"test pay");
                let sig = key.sign(&cad).unwrap();
                assert_eq!(sig.len(), $sig_len);
                assert!(key.verifying_key().verify(&cad, &sig));

                // Tampered sig fails verification.
                let mut bad = sig.clone();
                bad[0] ^= 0xff;
                assert!(!key.verifying_key().verify(&cad, &bad));

                // Revoking marks key revoked and blocks future signing with ErrorCode::Revoked.
                let rvk_coz = key.revoke_with_key().unwrap();
                assert!(key.is_revoked());
                assert!(key.verifying_key().verify_coz(&rvk_coz).unwrap());
                let embedded = rvk_coz.key.as_ref().unwrap();
                assert!(embedded.prv.is_none());
                assert!(embedded.rvk.is_none());
                assert_eq!(key.sign(&cad).unwrap_err().code(), ErrorCode::Revoked);
            }};
        }

        check_typed!(ES256, 32, 64);
        check_typed!(ES384, 48, 96);
        check_typed!(ES512, 64, 132);
        check_typed!(Ed25519, 64, 64);
    }

    #[test]
    fn thumbprint_format() {
        let key = SigningKey::<ES256>::generate().unwrap();
        let tmb = key.thumbprint().to_b64();
        assert_eq!(tmb.len(), 43);
        assert!(!tmb.contains('='));
        assert!(!tmb.contains('+'));
        assert!(!tmb.contains('/'));
    }

    #[test]
    fn wire_key_debug_redacts_private_material() {
        let reg = Registry::standard();
        let key = Key::generate("ES256", &reg).unwrap();
        let dbg = format!("{key:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&b64::encode(key.prv.as_deref().unwrap())));
    }
}
