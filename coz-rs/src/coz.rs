//! Coz message types (`#![no_std]` + `alloc`).
//!
//! This module provides:
//! - [`Pay`]: Coz payload with strict Coz 1.0 wire parsing
//!   ([`Pay::from_json_bytes`], [`Pay::from_json_bytes_with_max_rvk`]),
//!   byte-preserving `#![no_std]` custom field storage, and round-trip field
//!   order preservation ([`Pay::to_json_bytes`], Go PR #196).
//! - [`WireCoz`] and [`Meta`]: Coz 1.0 wire envelope parser and metadata
//!   calculator ([`WireCoz::from_json_bytes`], [`WireCoz::meta`],
//!   [`WireCoz::meta_with_alg`]), enforcing all rules in
//!   `docs/field_validation.md`, Go PR #72, and `MaxRvkSize`.
//! - Legacy pre-1.0 types ([`PayBuilder`], [`Coz`], [`CozJson`], [`sign_json`],
//!   [`verify_json`]), retained while downstream callers migrate.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::marker::PhantomData;

use base64ct::{Base64UrlUnpadded, Encoding};
#[cfg(feature = "std")]
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::alg::{Algorithm, AnyAlg, DynHashAlg, Registry};
use crate::b64::{self, NonEmptyB64};
use crate::canon::{Cad, Czd, canonical_hash, canonical_hash_with_hash, gen_czd_with_hash};
use crate::error::{Error, Result};
use crate::key::{SigningKey, Thumbprint, VerifyingKey};
use crate::raw;
#[cfg(feature = "std")]
use crate::strict::StrictMap;
use crate::timestamp::Timestamp;

/// Default maximum byte length for a revoke payload (`rvk > 0`), matching
/// Coz 1.0's `MaxRvkSize = 2048`. Pass `0` to disable the limit.
pub const DEFAULT_MAX_RVK_SIZE: usize = 2048;

#[cfg(feature = "std")]
type ExtraMap = IndexMap<String, Value>;
#[cfg(not(feature = "std"))]
type ExtraMap = alloc::collections::BTreeMap<String, Value>;

#[cfg(not(feature = "std"))]
struct StrictValue(Value);

#[cfg(not(feature = "std"))]
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        use alloc::borrow::ToOwned;
        use core::fmt;

        use serde::de::{self, MapAccess, SeqAccess, Visitor};
        use serde_json::{Map, Number};

        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> core::result::Result<Self::Value, E> {
                Number::from_f64(v)
                    .map(|n| StrictValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }

            fn visit_str<E>(self, v: &str) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v)))
            }

            fn visit_unit<E>(self) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_none<E>(self) -> core::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictValue(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(StrictValue(Value::Array(out)))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some((k, StrictValue(v))) = map.next_entry::<String, StrictValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate field `{k}`")));
                    }
                    out.insert(k, v);
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(not(feature = "std"))]
struct StrictMap(ExtraMap);

#[cfg(not(feature = "std"))]
impl<'de> Deserialize<'de> for StrictMap {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        use core::fmt;

        use serde::de::{self, MapAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictMap;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                let mut out = ExtraMap::new();
                while let Some((k, StrictValue(v))) = map.next_entry::<String, StrictValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate field `{k}`")));
                    }
                    out.insert(k, v);
                }
                Ok(StrictMap(out))
            }
        }
        d.deserialize_map(V)
    }
}

#[cfg(feature = "std")]
fn map_remove(m: &mut ExtraMap, key: &str) -> Option<Value> {
    m.shift_remove(key)
}

#[cfg(not(feature = "std"))]
fn map_remove(m: &mut ExtraMap, key: &str) -> Option<Value> {
    m.remove(key)
}

// ============================================================================
// Pay - Payload
// ============================================================================

/// Standard Coz 1.0 payload (`pay`) with order-preserving custom fields.
///
/// Standard fields appear in Coz's canonical struct order (`alg`, `now`,
/// `tmb`, `typ`, `rvk`, `msg`, `dig`). When parsed via [`Pay::from_json_bytes`],
/// the original field order is recorded in [`Pay::can`] and untouched custom
/// fields retain their exact compacted JSON bytes (preserving big integers,
/// float/exponent spellings, Unicode escapes, and nested member order).
///
/// Calling [`Pay::to_json_bytes`] preserves the original order of surviving
/// fields and appends any fields added after parsing (Go PR #196), without
/// HTML-escaping `<`, `>`, or `&`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Pay {
    /// Algorithm name (e.g., `"ES256"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,

    /// Unix timestamp of signature (`0..=2^53 - 1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<i64>,

    /// Key thumbprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tmb: Option<Thumbprint>,

    /// Application-defined type (empty `""` allowed and distinct from `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,

    /// Revocation timestamp (`0` is not revoked; `1..=2^53 - 1` revokes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rvk: Option<i64>,

    /// Message content (empty `""` allowed and distinct from `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg: Option<String>,

    /// Bare `b64ut` digest of external content.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "option_b64")]
    pub dig: Option<Vec<u8>>,

    /// Additional custom fields populated via legacy `serde` / [`PayBuilder`].
    #[serde(flatten)]
    pub extra: ExtraMap,

    /// Order-preserving raw compacted JSON bytes for custom fields (`#![no_std]`).
    #[serde(skip)]
    raw_custom: Vec<(String, Vec<u8>)>,

    /// Original top-level field order recorded by [`Pay::from_json_bytes`].
    #[serde(skip)]
    can: Option<Vec<String>>,
}

/// Helper for optional b64 fields.
mod option_b64 {
    use alloc::vec::Vec;

    use base64ct::{Base64UrlUnpadded, Encoding};
    use serde::Serializer;

    pub fn serialize<S: Serializer>(
        opt: &Option<Vec<u8>>,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_str(&Base64UrlUnpadded::encode_string(bytes)),
            None => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for Pay {
    /// Refuses duplicate members at any depth and `now`/`rvk` outside
    /// `0..=2^53 - 1` or not an integer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;

        let StrictMap(mut m) = StrictMap::deserialize(deserializer)?;

        fn take<T: serde::de::DeserializeOwned, E: serde::de::Error>(
            m: &mut ExtraMap,
            name: &str,
        ) -> core::result::Result<Option<T>, E> {
            match map_remove(m, name) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => serde_json::from_value(v)
                    .map(Some)
                    .map_err(|e| E::custom(format!("field `{name}`: {e}"))),
            }
        }
        fn time<E: serde::de::Error>(
            m: &mut ExtraMap,
            name: &str,
        ) -> core::result::Result<Option<i64>, E> {
            let Some(n) = take::<i64, E>(m, name)? else {
                return Ok(None);
            };
            raw::check_time(name, n.to_string().as_bytes()).map_err(E::custom)?;
            Ok(Some(n))
        }

        let dig = take::<String, D::Error>(&mut m, "dig")?
            .map(|s| Base64UrlUnpadded::decode_vec(&s).map_err(D::Error::custom))
            .transpose()?;
        Ok(Pay {
            alg: take(&mut m, "alg")?,
            now: time(&mut m, "now")?,
            tmb: take(&mut m, "tmb")?,
            typ: take(&mut m, "typ")?,
            rvk: time(&mut m, "rvk")?,
            msg: take(&mut m, "msg")?,
            dig,
            extra: m,
            raw_custom: Vec::new(),
            can: None,
        })
    }
}

impl Pay {
    /// Create a new empty payload.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if this payload represents an active revocation
    /// (`1..=MAX_SAFE_TIMESTAMP`).
    #[must_use]
    pub fn is_revoke(&self) -> bool {
        self.rvk
            .is_some_and(|r| Timestamp::new(r).is_ok_and(Timestamp::is_revoke))
    }

    /// Return `now` as a validated [`Timestamp`], if set.
    pub fn now_timestamp(&self) -> Result<Option<Timestamp>> {
        self.now.map(Timestamp::new).transpose()
    }

    /// Return `rvk` as a validated [`Timestamp`], if set.
    pub fn rvk_timestamp(&self) -> Result<Option<Timestamp>> {
        self.rvk.map(Timestamp::new).transpose()
    }

    /// Return the top-level field order recorded when parsed via
    /// [`Pay::from_json_bytes`], if any.
    #[must_use]
    pub fn can(&self) -> Option<&[String]> {
        self.can.as_deref()
    }

    /// Override or clear the recorded field order used by
    /// [`Pay::to_json_bytes`].
    pub fn set_can(&mut self, can: Option<Vec<String>>) {
        self.can = can;
    }

    /// Borrow the order-preserving raw custom fields captured from JSON or
    /// added via [`Pay::set_custom_raw`].
    #[must_use]
    pub fn custom_fields(&self) -> &[(String, Vec<u8>)] {
        &self.raw_custom
    }

    /// Look up the raw compacted JSON bytes of a custom field by name.
    #[must_use]
    pub fn custom_field(&self, name: &str) -> Option<&[u8]> {
        self.raw_custom
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_slice())
    }

    /// Insert or update a custom field with raw JSON value bytes.
    ///
    /// Validates and compacts `raw_json` (enforcing UTF-8, RFC 8259 syntax,
    /// no lone surrogates, and no nested duplicates) while preserving exact
    /// value spellings.
    pub fn set_custom_raw(&mut self, name: impl Into<String>, raw_json: Vec<u8>) -> Result<()> {
        let compacted = raw::compact_value(&raw_json)?;
        let name = name.into();
        if let Some((_, existing)) = self.raw_custom.iter_mut().find(|(k, _)| *k == name) {
            *existing = compacted;
        } else {
            self.raw_custom.push((name, compacted));
        }
        Ok(())
    }

    /// Serialize `value` to compact JSON and insert/update it as a custom
    /// field.
    pub fn set_custom_value<T: Serialize>(
        &mut self,
        name: impl Into<String>,
        value: &T,
    ) -> Result<()> {
        let raw_json = serde_json::to_vec(value)?;
        self.set_custom_raw(name, raw_json)
    }

    /// Remove a custom field by name (from raw custom storage and legacy
    /// `extra`).
    pub fn remove_custom(&mut self, name: &str) -> Option<Vec<u8>> {
        let _ = map_remove(&mut self.extra, name);
        let pos = self.raw_custom.iter().position(|(k, _)| k == name)?;
        Some(self.raw_custom.remove(pos).1)
    }

    /// Remove all custom fields (both raw custom storage and legacy `extra`).
    pub fn clear_custom(&mut self) {
        self.raw_custom.clear();
        self.extra.clear();
    }

    /// Strictly parse a Coz 1.0 `pay` JSON object using [`DEFAULT_MAX_RVK_SIZE`]
    /// (`2048` bytes).
    ///
    /// Enforces all Coz 1.0 `pay` field validation rules:
    /// - Empty input `b""` -> [`ErrorCode::MissingPay`](crate::ErrorCode::MissingPay)
    /// - Non-object (`null`, `[]`, `1`, `"x"`, `true`) ->
    ///   [`ErrorCode::NotObject`](crate::ErrorCode::NotObject)
    /// - Invalid JSON/UTF-8, lone surrogates, or trailing data ->
    ///   [`ErrorCode::Json`](crate::ErrorCode::Json)
    /// - Duplicate member names at any depth (including Unicode escapes) ->
    ///   [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate)
    /// - Standard fields validated strictly in appearance order (`alg`, `tmb`,
    ///   `dig`, `typ`, `msg`, `now`, `rvk`)
    /// - Does **not** require `alg` to be registered or present
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        Self::from_json_bytes_with_max_rvk(input, DEFAULT_MAX_RVK_SIZE)
    }

    /// Strictly parse a Coz 1.0 `pay` JSON object with an explicit
    /// `max_rvk_size` byte limit (`0` disables the limit).
    pub fn from_json_bytes_with_max_rvk(input: &[u8], max_rvk_size: usize) -> Result<Self> {
        Self::parse_internal(input, max_rvk_size, true)
    }

    fn parse_internal(input: &[u8], max_rvk_size: usize, keep_custom: bool) -> Result<Self> {
        if input.is_empty() {
            return Err(Error::MissingPay);
        }
        let members = raw::members(input)?;
        let mut pay = Self::new();
        let mut names = Vec::with_capacity(members.len());

        for m in members {
            names.push(m.name.clone());
            match m.name.as_str() {
                "alg" => {
                    let s =
                        raw::decode_json_string(&m.value).map_err(|e| with_pointer("/alg", e))?;
                    if s.is_empty() {
                        return Err(Error::Empty("/alg: must not be empty".into()));
                    }
                    pay.alg = Some(s);
                },
                "now" => {
                    let ts = Timestamp::parse_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/now", e))?;
                    pay.now = Some(ts.as_i64());
                },
                "tmb" => {
                    let ne = NonEmptyB64::decode_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/tmb", e))?;
                    pay.tmb = Some(Thumbprint::from_bytes(ne.into_bytes()));
                },
                "typ" => {
                    let s =
                        raw::decode_json_string(&m.value).map_err(|e| with_pointer("/typ", e))?;
                    pay.typ = Some(s);
                },
                "rvk" => {
                    let ts = Timestamp::parse_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/rvk", e))?;
                    if ts.is_revoke() && max_rvk_size > 0 && input.len() > max_rvk_size {
                        return Err(Error::RevokeTooLarge {
                            size: input.len(),
                            max: max_rvk_size,
                        });
                    }
                    pay.rvk = Some(ts.as_i64());
                },
                "msg" => {
                    let s =
                        raw::decode_json_string(&m.value).map_err(|e| with_pointer("/msg", e))?;
                    pay.msg = Some(s);
                },
                "dig" => {
                    let ne = NonEmptyB64::decode_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/dig", e))?;
                    pay.dig = Some(ne.into_bytes());
                },
                _ => {
                    if keep_custom {
                        pay.raw_custom.push((m.name, m.value));
                    }
                },
            }
        }

        pay.can = Some(names);
        Ok(pay)
    }

    /// Serialize this payload to strict compact Coz 1.0 JSON bytes.
    ///
    /// - Emits `<`, `>`, and `&` literally (never HTML-escaped).
    /// - Preserves original field order from [`Pay::can`] for surviving fields
    ///   and appends fields added after unmarshal (standard fields in
    ///   `alg, now, tmb, typ, rvk, msg, dig` order, then added custom fields),
    ///   matching Go PR #196.
    /// - Rejects duplicate names across standard and custom fields with
    ///   [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate).
    /// - Rejects empty `alg`/`tmb`/`dig` with
    ///   [`ErrorCode::Empty`](crate::ErrorCode::Empty) and invalid timestamps
    ///   with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen = BTreeSet::new();

        let mut push_unique = |name: String, raw_val: Vec<u8>| -> Result<()> {
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateMember(name));
            }
            entries.push((name, raw_val));
            Ok(())
        };

        // Standard fields in exact Coz 1.0 Pay struct order:
        // alg, now, tmb, typ, rvk, msg, dig.
        if let Some(ref alg) = self.alg {
            if alg.is_empty() {
                return Err(Error::Empty("/alg: must not be empty".into()));
            }
            let mut v = Vec::with_capacity(alg.len() + 2);
            raw::encode_json_string(alg, &mut v);
            push_unique(String::from("alg"), v)?;
        }
        if let Some(now) = self.now {
            let ts = Timestamp::new(now)?;
            push_unique(String::from("now"), ts.to_string().into_bytes())?;
        }
        if let Some(ref tmb) = self.tmb {
            let ne = NonEmptyB64::new(tmb.as_bytes().to_vec())?;
            let encoded = ne.encode();
            let mut v = Vec::with_capacity(encoded.len() + 2);
            raw::encode_json_string(&encoded, &mut v);
            push_unique(String::from("tmb"), v)?;
        }
        if let Some(ref typ) = self.typ {
            let mut v = Vec::with_capacity(typ.len() + 2);
            raw::encode_json_string(typ, &mut v);
            push_unique(String::from("typ"), v)?;
        }
        if let Some(rvk) = self.rvk {
            let ts = Timestamp::new(rvk)?;
            push_unique(String::from("rvk"), ts.to_string().into_bytes())?;
        }
        if let Some(ref msg) = self.msg {
            let mut v = Vec::with_capacity(msg.len() + 2);
            raw::encode_json_string(msg, &mut v);
            push_unique(String::from("msg"), v)?;
        }
        if let Some(ref dig) = self.dig {
            let ne = NonEmptyB64::new(dig.clone())?;
            let encoded = ne.encode();
            let mut v = Vec::with_capacity(encoded.len() + 2);
            raw::encode_json_string(&encoded, &mut v);
            push_unique(String::from("dig"), v)?;
        }

        // Order-preserving raw custom fields (validating each raw JSON value).
        for (name, raw_val) in &self.raw_custom {
            let compacted = raw::compact_value(raw_val)?;
            push_unique(name.clone(), compacted)?;
        }

        // Legacy `extra` custom fields, if any were inserted via PayBuilder or `.extra`.
        for (name, val) in &self.extra {
            let serialized = serde_json::to_vec(val)?;
            let compacted = raw::compact_value(&serialized)?;
            push_unique(name.clone(), compacted)?;
        }

        let ordered: Vec<&(String, Vec<u8>)> = if let Some(ref can) = self.can {
            let mut result = Vec::with_capacity(entries.len());
            let mut emitted = BTreeSet::new();
            for k in can {
                if let Some(entry) = entries.iter().find(|(name, _)| name == k) {
                    if emitted.insert(entry.0.as_str()) {
                        result.push(entry);
                    }
                }
            }
            for entry in &entries {
                if !emitted.contains(entry.0.as_str()) {
                    result.push(entry);
                }
            }
            result
        } else {
            entries.iter().collect()
        };

        let mut out = Vec::new();
        out.push(b'{');
        for (idx, (name, raw_val)) in ordered.into_iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            raw::encode_json_string(name, &mut out);
            out.push(b':');
            out.extend_from_slice(raw_val);
        }
        out.push(b'}');
        Ok(out)
    }

    /// Wrap this payload into a [`WireCoz`] with only `pay` populated.
    pub fn to_wire_coz(&self) -> Result<WireCoz> {
        Ok(WireCoz {
            pay: Some(self.to_json_bytes()?),
            ..WireCoz::default()
        })
    }
}

fn join_pointer(ptr: &str, msg: &str) -> String {
    if msg.starts_with('/') {
        format!("{ptr}{msg}")
    } else {
        format!("{ptr}: {msg}")
    }
}

fn with_pointer(ptr: &str, err: Error) -> Error {
    match err {
        Error::Type(msg) => Error::Type(join_pointer(ptr, &msg)),
        Error::Empty(msg) => Error::Empty(join_pointer(ptr, &msg)),
        Error::InvalidTimestamp(msg) => Error::InvalidTimestamp(join_pointer(ptr, &msg)),
        other => other,
    }
}

// ============================================================================
// WireCoz & Meta - Coz 1.0 Wire Envelope & Metadata
// ============================================================================

/// Computed Coz 1.0 metadata produced by [`WireCoz::meta`] or
/// [`WireCoz::meta_with_alg`].
#[derive(Debug, Clone)]
pub struct Meta {
    /// Top-level field names of `pay` in order of appearance.
    pub can: Vec<String>,
    /// Canonical digest (`cad`) of compacted `pay`.
    pub cad: Cad,
    /// Coz digest (`czd`) of `{"cad":...,"sig":...}`, present if and only if
    /// `sig` was set on the [`WireCoz`].
    pub czd: Option<Czd>,
    /// Standard Coz fields parsed from `pay`.
    pub parsed: Pay,
}

/// Coz 1.0 wire envelope (`{"pay":...,"key":...,"can":...,"cad":...,"sig":...,"czd":...}`).
///
/// Enforces all Coz 1.0 wire-level validation rules (`docs/field_validation.md`,
/// Go PR #72 rejecting wrapped `{"coz":{...}}` as missing `pay`, case-sensitive
/// field names, strict UTF-8 / no lone surrogates / no duplicates at any depth,
/// and strict `b64ut` / `Timestamp` validation).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireCoz {
    /// Raw JSON object bytes of `pay` (preserving exact input bytes for
    /// `MaxRvkSize` checks and canonical digest computation).
    pub pay: Option<Vec<u8>>,
    /// Raw compacted JSON object bytes of embedded `key`, if present.
    pub key: Option<Vec<u8>>,
    /// Top-level field names of `pay`, if present.
    pub can: Option<Vec<String>>,
    /// Canonical digest of `pay`, if present.
    pub cad: Option<NonEmptyB64>,
    /// Signature over `cad`, if present.
    pub sig: Option<NonEmptyB64>,
    /// Coz digest of `{"cad":...,"sig":...}`, if present.
    pub czd: Option<NonEmptyB64>,
}

/// Validate standard field types, emptiness, and timestamps of an embedded
/// Coz 1.0 `key` JSON object per `docs/field_validation.md`.
///
/// Cryptographic consistency checks (unknown `alg`, key lengths, point
/// validity, thumbprint agreement) run separately when `key.alg` is resolved
/// against a [`Registry`].
pub fn validate_wire_key_fields(raw_key: &[u8]) -> Result<()> {
    let members = raw::members(raw_key)?;
    for m in members {
        match m.name.as_str() {
            "alg" => {
                let s =
                    raw::decode_json_string(&m.value).map_err(|e| with_pointer("/key/alg", e))?;
                if s.is_empty() {
                    return Err(Error::Empty("/key/alg: must not be empty".into()));
                }
            },
            "pub" => {
                NonEmptyB64::decode_json_bytes(&m.value)
                    .map_err(|e| with_pointer("/key/pub", e))?;
            },
            "prv" => {
                NonEmptyB64::decode_json_bytes(&m.value)
                    .map_err(|e| with_pointer("/key/prv", e))?;
            },
            "tmb" => {
                NonEmptyB64::decode_json_bytes(&m.value)
                    .map_err(|e| with_pointer("/key/tmb", e))?;
            },
            "tag" => {
                raw::decode_json_string(&m.value).map_err(|e| with_pointer("/key/tag", e))?;
            },
            "typ" => {
                raw::decode_json_string(&m.value).map_err(|e| with_pointer("/key/typ", e))?;
            },
            "now" => {
                Timestamp::parse_json_bytes(&m.value).map_err(|e| with_pointer("/key/now", e))?;
            },
            "rvk" => {
                Timestamp::parse_json_bytes(&m.value).map_err(|e| with_pointer("/key/rvk", e))?;
            },
            _ => {},
        }
    }
    Ok(())
}

impl WireCoz {
    /// Strictly parse a Coz 1.0 wire envelope from JSON bytes.
    ///
    /// - Non-object top-level JSON (`null`, `[]`, `5`, `"x"`, `true`) ->
    ///   [`ErrorCode::NotObject`](crate::ErrorCode::NotObject)
    /// - Invalid UTF-8, syntax error, lone surrogate, empty input, or trailing
    ///   data -> [`ErrorCode::Json`](crate::ErrorCode::Json)
    /// - Duplicate member name at any depth ->
    ///   [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate)
    /// - Unknown top-level fields (including `"coz"` wrapper per Go PR #72,
    ///   or wrong-case `"Pay"`/`"SIG"`) are ignored at unmarshal time
    /// - `pay` non-object (`null`, `"x"`, `5`, `[]`, `true`) ->
    ///   [`ErrorCode::NotObject`](crate::ErrorCode::NotObject)
    /// - `can` `null`, non-array, or element not a string ->
    ///   [`ErrorCode::Type`](crate::ErrorCode::Type) (`[]` accepted)
    /// - `cad`, `sig`, `czd`: `NonEmptyB64` (`Type` / `Empty`; missing allowed)
    /// - `key`: `null` -> `Type`, non-object -> `NotObject`, object ->
    ///   validated via [`validate_wire_key_fields`]
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        let members = raw::members(input)?;
        let mut coz = Self::default();
        let mut pay_not_object = false;

        for m in members {
            match m.name.as_str() {
                "pay" => {
                    if m.value.first() != Some(&b'{') {
                        pay_not_object = true;
                    } else {
                        let raw_slice = input
                            .get(m.raw_range)
                            .ok_or_else(|| Error::Canonicalization("invalid pay range".into()))?;
                        coz.pay = Some(raw_slice.to_vec());
                    }
                },
                "key" => {
                    if m.value == b"null" {
                        return Err(Error::Type("/key: must not be null".into()));
                    }
                    if m.value.first() != Some(&b'{') {
                        return Err(Error::NotObject("/key: must be an object".into()));
                    }
                    validate_wire_key_fields(&m.value)?;
                    coz.key = Some(m.value);
                },
                "can" => {
                    let can = raw::decode_json_string_array(&m.value)
                        .map_err(|e| with_pointer("/can", e))?;
                    coz.can = Some(can);
                },
                "cad" => {
                    let cad = NonEmptyB64::decode_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/cad", e))?;
                    coz.cad = Some(cad);
                },
                "sig" => {
                    let sig = NonEmptyB64::decode_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/sig", e))?;
                    coz.sig = Some(sig);
                },
                "czd" => {
                    let czd = NonEmptyB64::decode_json_bytes(&m.value)
                        .map_err(|e| with_pointer("/czd", e))?;
                    coz.czd = Some(czd);
                },
                // Unknown top-level fields (including `"coz"` wrapper per PR #72
                // and wrong-case `"Pay"`/`"SIG"`) are ignored at unmarshal time.
                _ => {},
            }
        }

        if pay_not_object {
            return Err(Error::NotObject("/pay: must be an object".into()));
        }

        Ok(coz)
    }

    /// Serialize this wire envelope to compact Coz 1.0 JSON bytes in canonical
    /// `Coz` field order (`pay`, `key`, `can`, `cad`, `sig`, `czd`), without
    /// escaping `<`, `>`, or `&`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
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

        if let Some(ref pay) = self.pay {
            let compacted = raw::compact_object(pay)?;
            write_key(&mut out, "pay");
            out.extend_from_slice(&compacted);
        }
        if let Some(ref key) = self.key {
            validate_wire_key_fields(key)?;
            let compacted = raw::compact_object(key)?;
            write_key(&mut out, "key");
            out.extend_from_slice(&compacted);
        }
        if let Some(ref can) = self.can {
            write_key(&mut out, "can");
            out.push(b'[');
            for (idx, item) in can.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                raw::encode_json_string(item, &mut out);
            }
            out.push(b']');
        }
        if let Some(ref cad) = self.cad {
            write_key(&mut out, "cad");
            raw::encode_json_string(&cad.encode(), &mut out);
        }
        if let Some(ref sig) = self.sig {
            write_key(&mut out, "sig");
            raw::encode_json_string(&sig.encode(), &mut out);
        }
        if let Some(ref czd) = self.czd {
            write_key(&mut out, "czd");
            raw::encode_json_string(&czd.encode(), &mut out);
        }

        out.push(b'}');
        Ok(out)
    }

    /// Compute Coz 1.0 metadata (`can`, `cad`, optional `czd`, and `parsed`
    /// standard `pay` fields) using `pay.alg` and `registry`.
    ///
    /// Performs no cryptographic signature verification and never mutates
    /// `self.key`.
    pub fn meta(&self, registry: &Registry) -> Result<Meta> {
        self.meta_with_alg(registry, None)
    }

    /// Compute Coz 1.0 metadata for contextual cozies where `alg` may be
    /// supplied externally via `alg_override`.
    ///
    /// - Missing `pay` -> [`ErrorCode::MissingPay`](crate::ErrorCode::MissingPay)
    /// - Both `pay.alg` and `alg_override` present and differing ->
    ///   [`ErrorCode::AlgMismatch`](crate::ErrorCode::AlgMismatch)
    /// - Neither present, or unknown/unregistered algorithm ->
    ///   [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg)
    /// - Supports both signing algorithms (using their partner hash) and hash
    ///   algorithms (using themselves)
    /// - Computes `czd` if and only if `self.sig` is `Some`
    pub fn meta_with_alg(&self, registry: &Registry, alg_override: Option<&str>) -> Result<Meta> {
        self.meta_with_alg_and_max_rvk(registry, alg_override, DEFAULT_MAX_RVK_SIZE)
    }

    /// Compute Coz 1.0 metadata with an explicit `max_rvk_size` byte limit
    /// (`0` disables the limit).
    pub fn meta_with_alg_and_max_rvk(
        &self,
        registry: &Registry,
        alg_override: Option<&str>,
        max_rvk_size: usize,
    ) -> Result<Meta> {
        let Some(pay_bytes) = self.pay.as_deref() else {
            return Err(Error::MissingPay);
        };
        let parsed = Pay::parse_internal(pay_bytes, max_rvk_size, false)?;

        let effective_alg = match (parsed.alg.as_deref(), alg_override) {
            (Some(pay_a), Some(ovr_a)) if !ovr_a.is_empty() && pay_a != ovr_a => {
                return Err(Error::AlgorithmMismatch {
                    key_alg: String::from(ovr_a),
                    pay_alg: String::from(pay_a),
                });
            },
            (Some(pay_a), _) => pay_a,
            (None, Some(ovr_a)) if !ovr_a.is_empty() => ovr_a,
            (None, _) => {
                return Err(Error::UnknownAlg(String::from(
                    "pay.alg or alg parameter must be set",
                )));
            },
        };

        let hash_alg = resolve_hash_alg(registry, effective_alg)?;
        let cad = canonical_hash_with_hash(hash_alg, pay_bytes, None)?;
        let can = parsed.can().map(|c| c.to_vec()).unwrap_or_default();
        let czd = match self.sig.as_ref() {
            Some(sig) => Some(gen_czd_with_hash(hash_alg, cad.as_bytes(), sig.as_bytes())?),
            None => None,
        };

        Ok(Meta {
            can,
            cad,
            czd,
            parsed,
        })
    }

    /// Compute metadata via [`WireCoz::meta`] and populate `self.can`,
    /// `self.cad`, and `self.czd` in place (clearing `self.czd` when `sig` is
    /// absent and never modifying `self.key`).
    pub fn apply_meta(&mut self, registry: &Registry) -> Result<Pay> {
        self.apply_meta_with_alg(registry, None)
    }

    /// Compute metadata via [`WireCoz::meta_with_alg`] and populate `self.can`,
    /// `self.cad`, and `self.czd` in place (clearing `self.czd` when `sig` is
    /// absent and never modifying `self.key`).
    pub fn apply_meta_with_alg(
        &mut self,
        registry: &Registry,
        alg_override: Option<&str>,
    ) -> Result<Pay> {
        let meta = self.meta_with_alg(registry, alg_override)?;
        let cad = meta.cad.to_non_empty_b64()?;
        let czd = meta.czd.as_ref().map(Czd::to_non_empty_b64).transpose()?;
        self.can = Some(meta.can);
        self.cad = Some(cad);
        self.czd = czd;
        Ok(meta.parsed)
    }
}

/// Resolve the [`DynHashAlg`] corresponding to `alg_name` (either a signing
/// algorithm's partner hash or a hash algorithm itself) using `registry` and
/// built-in [`AnyAlg`] metadata.
fn resolve_hash_alg<'a>(registry: &'a Registry, alg_name: &str) -> Result<&'a dyn DynHashAlg> {
    if let Some(params) = registry.params(alg_name) {
        if let Some(hash) = registry.hash(params.hash) {
            return Ok(hash);
        }
    }
    if let Ok(any) = alg_name.parse::<AnyAlg>() {
        if let Some(hash) = registry.hash(any.hash_alg().name()) {
            return Ok(hash);
        }
    }
    Err(Error::UnknownAlg(format!("unknown alg `{alg_name}`")))
}

// ============================================================================
// PayBuilder
// ============================================================================

/// Builder for constructing [`Pay`] payloads.
///
/// # Example
///
/// ```ignore
/// let pay = PayBuilder::new()
///     .msg("Hello, Coz!")
///     .typ("example/hello")
///     .build();
/// ```
#[derive(Debug, Default)]
#[must_use = "builders do nothing unless you call .build() or .sign()"]
pub struct PayBuilder {
    pay: Pay,
}

impl PayBuilder {
    /// Create a new builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the message content.
    pub fn msg(mut self, msg: impl Into<String>) -> Self {
        self.pay.msg = Some(msg.into());
        self
    }

    /// Set the type.
    pub fn typ(mut self, typ: impl Into<String>) -> Self {
        self.pay.typ = Some(typ.into());
        self
    }

    /// Set the algorithm.
    pub fn alg(mut self, alg: impl Into<String>) -> Self {
        self.pay.alg = Some(alg.into());
        self
    }

    /// Set the timestamp.
    pub fn now(mut self, now: i64) -> Self {
        self.pay.now = Some(now);
        self
    }

    /// Set the thumbprint.
    pub fn tmb(mut self, tmb: Thumbprint) -> Self {
        self.pay.tmb = Some(tmb);
        self
    }

    /// Set the external content digest.
    pub fn dig(mut self, dig: Vec<u8>) -> Self {
        self.pay.dig = Some(dig);
        self
    }

    /// Set the revocation timestamp.
    pub fn rvk(mut self, rvk: i64) -> Self {
        self.pay.rvk = Some(rvk);
        self
    }

    /// Set a custom field.
    pub fn field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.pay.extra.insert(key.into(), value);
        self
    }

    /// Build the payload.
    pub fn build(self) -> Pay {
        self.pay
    }

    /// Build and sign the payload, returning a [`Coz`] message.
    pub fn sign<A>(mut self, key: &SigningKey<A>) -> Result<Coz<A>>
    where
        A: Algorithm + crate::key::ops::KeyOps,
    {
        // Set standard fields from key
        self.pay.alg = Some(A::NAME.to_string());
        self.pay.tmb = Some(key.thumbprint().clone());

        Coz::sign(self.pay, key)
    }
}

// ============================================================================
// Coz - Signed Message (legacy pre-1.0 typed wrapper)
// ============================================================================

/// A signed Coz message.
///
/// Contains the payload, signature, and computed digests.
#[must_use = "signed messages should not be discarded"]
pub struct Coz<A: Algorithm> {
    /// The payload.
    pub pay: Pay,

    /// Signature over the canonical digest.
    sig: Vec<u8>,

    /// Canonical digest of pay.
    cad: Cad,

    /// Coz digest of {cad, sig}.
    czd: Czd,

    /// Phantom for algorithm.
    _marker: PhantomData<A>,
}

impl<A> Coz<A>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    /// Sign a payload and create a Coz message.
    pub fn sign(pay: Pay, key: &SigningKey<A>) -> Result<Self> {
        for (name, v) in [("now", pay.now), ("rvk", pay.rvk)] {
            if let Some(v) = v {
                raw::check_time(name, v.to_string().as_bytes())?;
            }
        }
        // Serialize pay to JSON
        let pay_json = serde_json::to_vec(&pay)?;

        // Compute canonical digest
        let cad = canonical_hash::<A>(&pay_json, None)?;

        // Sign the cad
        let sig = key.sign(cad.as_bytes());

        // Compute czd
        let czd = Czd::compute::<A>(&cad, &sig);

        Ok(Self {
            pay,
            sig,
            cad,
            czd,
            _marker: PhantomData,
        })
    }

    /// Verify the signature.
    pub fn verify(&self, key: &VerifyingKey<A>) -> bool {
        key.verify(self.cad.as_bytes(), &self.sig)
    }

    /// Get the signature bytes.
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// Get the canonical digest.
    pub fn cad(&self) -> &Cad {
        &self.cad
    }

    /// Get the coz digest.
    pub fn czd(&self) -> &Czd {
        &self.czd
    }

    /// Get the algorithm name.
    pub fn algorithm(&self) -> &'static str {
        A::NAME
    }
}

// ============================================================================
// Serialization for Coz
// ============================================================================

/// Algorithm-agnostic JSON representation of a Coz message (legacy pre-1.0).
///
/// # Example
///
/// ```ignore
/// use coz::CozJson;
///
/// // Deserialize from JSON
/// let coz: CozJson = serde_json::from_str(json)?;
///
/// // Access fields
/// let sig_bytes = coz.sig();
/// let pay_value = coz.pay();
/// ```
#[derive(Debug, Clone, Serialize)]
pub struct CozJson {
    /// The payload as a raw JSON value.
    pub pay: Value,
    /// The signature bytes (base64url-encoded in JSON).
    #[serde(with = "crate::b64")]
    pub sig: Vec<u8>,
}

impl<'de> Deserialize<'de> for CozJson {
    /// Accepts the plain form `{"pay":..,"sig":..}` and the legacy wrapped form
    /// `{"coz":{"pay":..,"sig":..}}`, refusing duplicate members at any depth.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;

        let StrictMap(mut top) = StrictMap::deserialize(deserializer)?;
        let mut m = match map_remove(&mut top, "coz") {
            None => top,
            Some(Value::Object(inner)) => {
                if top.contains_key("pay") || top.contains_key("sig") {
                    return Err(D::Error::custom(
                        "`coz` wrapper beside top-level `pay` or `sig`",
                    ));
                }
                inner.into_iter().collect::<ExtraMap>()
            },
            Some(_) => return Err(D::Error::custom("`coz` must be an object")),
        };
        let pay = map_remove(&mut m, "pay").ok_or_else(|| D::Error::missing_field("pay"))?;
        let sig = match map_remove(&mut m, "sig") {
            Some(Value::String(s)) => b64::decode(&s).map_err(D::Error::custom)?,
            Some(_) => return Err(D::Error::custom("`sig` must be a string")),
            None => return Err(D::Error::missing_field("sig")),
        };
        Ok(CozJson { pay, sig })
    }
}

impl<A: Algorithm + crate::key::ops::KeyOps> Serialize for Coz<A> {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let pay_value = serde_json::to_value(&self.pay).map_err(serde::ser::Error::custom)?;
        let json = CozJson {
            pay: pay_value,
            sig: self.sig.clone(),
        };
        json.serialize(serializer)
    }
}

// ============================================================================
// Runtime verification
// ============================================================================

/// Verify a Coz message signature from JSON components.
///
/// This function enables verification without needing compile-time algorithm types.
/// Returns `None` for unknown algorithms.
///
/// # Arguments
///
/// * `pay_json` - The raw JSON bytes of the pay object
/// * `sig` - The signature bytes
/// * `alg` - The algorithm name (e.g., "ES256", "Ed25519")
/// * `pub_bytes` - The public key bytes
///
/// # Example
///
/// ```ignore
/// let valid = verify_json(pay_json, &sig, "ES256", &pub_bytes);
/// ```
pub fn verify_json(pay_json: &[u8], sig: &[u8], alg: &str, pub_bytes: &[u8]) -> Option<bool> {
    match alg {
        #[cfg(feature = "ecdsa")]
        "ES256" => Some(verify_with_alg::<crate::alg::ES256>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ecdsa")]
        "ES384" => Some(verify_with_alg::<crate::alg::ES384>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ecdsa")]
        "ES512" => Some(verify_with_alg::<crate::alg::ES512>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ed25519")]
        "Ed25519" => Some(verify_with_alg::<crate::alg::Ed25519>(
            pay_json, sig, pub_bytes,
        )),
        _ => {
            let _ = (pay_json, sig, pub_bytes);
            None
        },
    }
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn verify_with_alg<A>(pay_json: &[u8], sig: &[u8], pub_bytes: &[u8]) -> bool
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    // Compute canonical hash of pay
    let Ok(cad) = checked_cad::<A>(pay_json) else {
        return false;
    };

    // Create verifying key from pub bytes and verify
    let Some(vk) = create_verifying_key::<A>(pub_bytes) else {
        return false;
    };

    vk.verify(cad.as_bytes(), sig)
}

/// Canonical digest of a raw pay, after the Coz `now`/`rvk` range rule.
#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn checked_cad<A: Algorithm>(pay_json: &[u8]) -> Result<Cad> {
    raw::check_pay_times(&raw::members(pay_json)?)?;
    canonical_hash::<A>(pay_json, None)
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn create_verifying_key<A>(pub_bytes: &[u8]) -> Option<VerifyingKey<A>>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    crate::key::verifying_key_from_bytes::<A>(pub_bytes)
}

/// Sign a payload and return the signature bytes and cad.
///
/// This function enables signing without needing compile-time algorithm types.
/// Returns `None` for unknown algorithms or signing failures.
///
/// # Arguments
///
/// * `pay_json` - The raw JSON bytes of the pay object
/// * `alg` - The algorithm name (e.g., "ES256", "Ed25519")
/// * `prv_bytes` - The private key bytes
/// * `pub_bytes` - The public key bytes (needed for cad computation)
///
/// # Returns
///
/// A tuple of (signature_bytes, cad_bytes) on success.
pub fn sign_json(
    pay_json: &[u8],
    alg: &str,
    prv_bytes: &[u8],
    pub_bytes: &[u8],
) -> Option<(Vec<u8>, Cad)> {
    match alg {
        #[cfg(feature = "ecdsa")]
        "ES256" => sign_with_alg::<crate::alg::ES256>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ecdsa")]
        "ES384" => sign_with_alg::<crate::alg::ES384>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ecdsa")]
        "ES512" => sign_with_alg::<crate::alg::ES512>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ed25519")]
        "Ed25519" => sign_with_alg::<crate::alg::Ed25519>(pay_json, prv_bytes, pub_bytes),
        _ => {
            let _ = (pay_json, prv_bytes, pub_bytes);
            None
        },
    }
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn sign_with_alg<A>(pay_json: &[u8], prv_bytes: &[u8], _pub_bytes: &[u8]) -> Option<(Vec<u8>, Cad)>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    // Compute canonical hash of pay
    let cad = checked_cad::<A>(pay_json).ok()?;

    // Create signing key from private bytes and sign
    let sk = crate::key::signing_key_from_bytes::<A>(prv_bytes)?;
    let sig = sk.sign(cad.as_bytes());

    Some((sig, cad))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, feature = "std", feature = "ecdsa"))]
mod tests {
    use super::*;
    use crate::alg::ES256;

    #[test]
    fn pay_builder_basic() {
        let pay = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .build();

        assert_eq!(pay.msg, Some("Hello, Coz!".to_string()));
        assert_eq!(pay.typ, Some("example/hello".to_string()));
    }

    #[test]
    fn pay_serialize() {
        let pay = PayBuilder::new().msg("test").alg("ES256").build();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"msg\":\"test\""));
        assert!(json.contains("\"alg\":\"ES256\""));
    }

    #[test]
    fn pay_custom_fields() {
        let pay = PayBuilder::new()
            .msg("test")
            .field("custom", Value::String("value".to_string()))
            .build();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"custom\":\"value\""));
    }

    #[test]
    fn coz_sign_and_verify() {
        let key = SigningKey::<ES256>::generate();
        let coz = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .sign(&key)
            .unwrap();

        assert!(coz.verify(key.verifying_key()));
        assert_eq!(coz.algorithm(), "ES256");
        assert_eq!(coz.sig().len(), 64);
        assert_eq!(coz.cad().as_bytes().len(), 32);
        assert_eq!(coz.czd().as_bytes().len(), 32);
    }

    #[test]
    fn coz_verify_wrong_key_fails() {
        let key1 = SigningKey::<ES256>::generate();
        let key2 = SigningKey::<ES256>::generate();

        let coz = PayBuilder::new().msg("test").sign(&key1).unwrap();

        assert!(!coz.verify(key2.verifying_key()));
    }

    #[test]
    fn coz_serialize() {
        let key = SigningKey::<ES256>::generate();
        let coz = PayBuilder::new().msg("test").sign(&key).unwrap();

        let json = serde_json::to_string(&coz).unwrap();
        assert!(json.contains("\"pay\":"));
        assert!(json.contains("\"sig\":"));
    }

    #[test]
    fn pay_is_revoke() {
        let mut pay = Pay::new();
        assert!(!pay.is_revoke());

        pay.rvk = Some(1623132000);
        assert!(pay.is_revoke());

        pay.rvk = Some(0);
        assert!(!pay.is_revoke());
    }

    #[test]
    fn unicode_in_message() {
        let key = SigningKey::<ES256>::generate();

        // Test various Unicode content
        let messages = [
            "Hello, 世界!",  // Chinese
            "Привет мир",    // Russian
            "مرحبا بالعالم", // Arabic
            "🔐🔑✅",        // Emoji
            "Ñoño señor",    // Spanish diacritics
            "日本語テスト",  // Japanese
        ];

        for msg in messages {
            let coz = PayBuilder::new().msg(msg).sign(&key).unwrap();

            assert!(coz.verify(key.verifying_key()));
            assert_eq!(coz.pay.msg, Some(msg.to_string()));
        }
    }

    #[test]
    fn nested_json_in_extra_fields() {
        let key = SigningKey::<ES256>::generate();

        // Build with nested JSON structure
        let nested = serde_json::json!({
            "user": {
                "name": "Alice",
                "roles": ["admin", "user"],
                "metadata": {
                    "created": 1623132000,
                    "active": true
                }
            }
        });

        let coz = PayBuilder::new()
            .msg("test")
            .field("data", nested.clone())
            .sign(&key)
            .unwrap();

        assert!(coz.verify(key.verifying_key()));
        assert_eq!(coz.pay.extra.get("data"), Some(&nested));
    }

    #[test]
    fn timestamp_boundary_values() {
        let pay_zero = PayBuilder::new().now(0).build();
        assert_eq!(pay_zero.now, Some(0));

        let pay_one = PayBuilder::new().now(1).build();
        assert_eq!(pay_one.now, Some(1));

        // MAX_SAFE_INTEGER (2^53 - 1)
        let max_safe = 9007199254740991_i64;
        let pay_max = PayBuilder::new().now(max_safe).build();
        assert_eq!(pay_max.now, Some(max_safe));

        // Negative timestamps
        let pay_neg = PayBuilder::new().now(-1).build();
        assert_eq!(pay_neg.now, Some(-1));
    }
}
