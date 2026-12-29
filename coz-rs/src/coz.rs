//! Coz 1.0 message types (`#![no_std]` + `alloc`).
//!
//! This module provides:
//! - [`Pay`] & [`PayBuilder`]: Coz payload with strict Coz 1.0 wire parsing
//!   ([`Pay::from_json_bytes`], [`Pay::from_json_bytes_with_max_rvk`]),
//!   byte-preserving `#![no_std]` custom field storage, and round-trip field
//!   order preservation ([`Pay::to_json_bytes`], Go PR #196).
//! - [`Coz`] & [`Meta`]: Coz 1.0 wire envelope parser, serializer, and metadata
//!   calculator ([`Coz::from_json_bytes`], [`Coz::to_json_bytes`], [`Coz::meta`],
//!   [`Coz::meta_with_alg`]), enforcing all rules in `docs/field_validation.md`,
//!   Go PR #72, embedded `Key::consistent`, and `DEFAULT_MAX_RVK_SIZE`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rand_core::{CryptoRng, Rng};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use crate::alg::{Registry, SigningAlgorithm};
use crate::b64::NonEmptyB64;
use crate::canon::{Cad, Czd, canonical_hash_with_hash, gen_czd_with_hash, resolve_hash_alg};
use crate::error::{Error, Result};
use crate::key::{Key, SigningKey, Thumbprint};
use crate::raw;
use crate::timestamp::Timestamp;

/// Default maximum byte length for a revoke payload (`rvk > 0`), matching
/// Coz 1.0's `MaxRvkSize = 2048`. Pass `0` to disable the limit.
pub const DEFAULT_MAX_RVK_SIZE: usize = 2048;

/// Return `true` if `name` is one of the seven standard Coz 1.0 `pay` fields.
///
/// Standard fields must be set through their typed fields on [`Pay`] so
/// signing policies (such as revocation checks, `alg`/`tmb` matching, and
/// timestamp validation) cannot be bypassed via custom-field shadowing.
#[must_use]
const fn is_standard_pay_field(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        b"alg" | b"now" | b"tmb" | b"typ" | b"rvk" | b"msg" | b"dig"
    )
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pay {
    /// Algorithm name (e.g., `"ES256"`).
    pub alg: Option<String>,

    /// Unix timestamp of signature (`0..=2^53 - 1`).
    pub now: Option<i64>,

    /// Key thumbprint.
    pub tmb: Option<Thumbprint>,

    /// Application-defined type (empty `""` allowed and distinct from `None`).
    pub typ: Option<String>,

    /// Revocation timestamp (`0` is not revoked; `1..=2^53 - 1` revokes).
    pub rvk: Option<i64>,

    /// Message content (empty `""` allowed and distinct from `None`).
    pub msg: Option<String>,

    /// Bare `b64ut` digest of external content.
    pub dig: Option<Vec<u8>>,

    /// Order-preserving raw compacted JSON bytes for custom fields (`#![no_std]`).
    raw_custom: Vec<(String, Vec<u8>)>,

    /// `O(log N)` index mapping custom field names to their slot in `raw_custom`.
    custom_index: BTreeMap<String, usize>,

    /// Original top-level field order recorded by [`Pay::from_json_bytes`].
    can: Option<Vec<String>>,
}

impl Serialize for Pay {
    /// Serializes `Pay` with the exact field order, raw custom values,
    /// unescaped HTML characters, and strict validation of [`Pay::to_json_bytes`].
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let entries = self.ordered_entries().map_err(serde::ser::Error::custom)?;
        let mut map = serializer.serialize_map(Some(entries.len()))?;
        for (name, raw_val) in &entries {
            let raw_str = core::str::from_utf8(raw_val).map_err(serde::ser::Error::custom)?;
            let raw_box =
                RawValue::from_string(String::from(raw_str)).map_err(serde::ser::Error::custom)?;
            map.serialize_entry(name, &raw_box)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Pay {
    /// Strictly deserializes a Coz 1.0 `pay` JSON object via
    /// [`Pay::from_json_bytes`].
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        Pay::from_json_bytes(raw.get().as_bytes()).map_err(serde::de::Error::custom)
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

    /// Return `true` if a custom field with `name` is present.
    #[must_use]
    pub fn has_custom(&self, name: &str) -> bool {
        self.custom_index.contains_key(name)
    }

    /// Look up the raw compacted JSON bytes of a custom field by name.
    #[must_use]
    pub fn custom_field(&self, name: &str) -> Option<&[u8]> {
        self.custom_index
            .get(name)
            .and_then(|&idx| self.raw_custom.get(idx))
            .map(|(_, v)| v.as_slice())
    }

    /// Insert or update a custom field with raw JSON value bytes.
    ///
    /// Validates and compacts `raw_json` (enforcing UTF-8, RFC 8259 syntax,
    /// no lone surrogates, and no nested duplicates) while preserving exact
    /// value spellings. Rejects the seven reserved standard Coz `pay` field
    /// names (`alg`, `now`, `tmb`, `typ`, `rvk`, `msg`, `dig`) with
    /// [`ErrorCode::Type`](crate::ErrorCode::Type) so typed signing and
    /// revocation checks cannot be bypassed via custom-field shadowing.
    pub fn set_custom_raw(&mut self, name: impl Into<String>, raw_json: Vec<u8>) -> Result<()> {
        let name = name.into();
        if is_standard_pay_field(&name) {
            return Err(Error::Type(format!(
                "/{name}: standard Coz pay field cannot be set as a custom field"
            )));
        }
        let compacted = raw::compact_value(&raw_json)?;
        if let Some(&idx) = self.custom_index.get(&name) {
            if let Some((_, existing)) = self.raw_custom.get_mut(idx) {
                *existing = compacted;
                return Ok(());
            }
        }
        let idx = self.raw_custom.len();
        self.raw_custom.push((name.clone(), compacted));
        self.custom_index.insert(name, idx);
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

    /// Remove a custom field by name, returning its raw compacted JSON bytes.
    pub fn remove_custom(&mut self, name: &str) -> Option<Vec<u8>> {
        let pos = self.custom_index.remove(name)?;
        let (_, val) = self.raw_custom.remove(pos);
        for (idx, (k, _)) in self.raw_custom.iter().enumerate().skip(pos) {
            self.custom_index.insert(k.clone(), idx);
        }
        Some(val)
    }

    /// Remove all custom fields.
    pub fn clear_custom(&mut self) {
        self.raw_custom.clear();
        self.custom_index.clear();
    }

    /// Strictly parse a Coz 1.0 `pay` JSON object using [`DEFAULT_MAX_RVK_SIZE`]
    /// (`2048` bytes).
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        Self::from_json_bytes_with_max_rvk(input, DEFAULT_MAX_RVK_SIZE)
    }

    /// Strictly parse a Coz 1.0 `pay` JSON object with an explicit
    /// `max_rvk_size` byte limit (`0` disables the limit).
    pub fn from_json_bytes_with_max_rvk(input: &[u8], max_rvk_size: usize) -> Result<Self> {
        Self::parse_internal(input, max_rvk_size, true)
    }

    pub(crate) fn parse_internal(
        input: &[u8],
        max_rvk_size: usize,
        keep_custom: bool,
    ) -> Result<Self> {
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
                    let ts = Timestamp::parse_json_bytes_prevalidated(&m.value)
                        .map_err(|e| with_pointer("/now", e))?;
                    pay.now = Some(ts.as_i64());
                },
                "tmb" => {
                    let ne = NonEmptyB64::decode_json_bytes_prevalidated(&m.value)
                        .map_err(|e| with_pointer("/tmb", e))?;
                    pay.tmb = Some(Thumbprint::from_bytes(ne.into_bytes()));
                },
                "typ" => {
                    let s =
                        raw::decode_json_string(&m.value).map_err(|e| with_pointer("/typ", e))?;
                    pay.typ = Some(s);
                },
                "rvk" => {
                    let ts = Timestamp::parse_json_bytes_prevalidated(&m.value)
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
                    let ne = NonEmptyB64::decode_json_bytes_prevalidated(&m.value)
                        .map_err(|e| with_pointer("/dig", e))?;
                    pay.dig = Some(ne.into_bytes());
                },
                _ => {
                    if keep_custom {
                        let idx = pay.raw_custom.len();
                        pay.custom_index.insert(m.name.clone(), idx);
                        pay.raw_custom.push((m.name, m.value));
                    }
                },
            }
        }

        pay.can = Some(names);
        Ok(pay)
    }

    /// Build validated, duplicate-checked `(name, compacted_json_value)`
    /// entries in Coz 1.0 serialization order (surviving `can` fields first,
    /// followed by newly added standard fields in `alg, now, tmb, typ, rvk,
    /// msg, dig` order and newly added custom fields).
    fn ordered_entries(&self) -> Result<Vec<(String, Vec<u8>)>> {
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

        // Order-preserving raw custom fields (defense-in-depth standard-field
        // rejection + raw JSON value validation).
        for (name, raw_val) in &self.raw_custom {
            if is_standard_pay_field(name) {
                return Err(Error::Type(format!(
                    "/{name}: standard Coz pay field cannot be set as a custom field"
                )));
            }
            let compacted = raw::compact_value(raw_val)?;
            push_unique(name.clone(), compacted)?;
        }

        let Some(ref can) = self.can else {
            return Ok(entries);
        };

        let mut order = Vec::with_capacity(entries.len());
        let mut used = alloc::vec![false; entries.len()];
        {
            let index: BTreeMap<&str, usize> = entries
                .iter()
                .enumerate()
                .map(|(idx, (name, _))| (name.as_str(), idx))
                .collect();
            for k in can {
                if let Some(&idx) = index.get(k.as_str())
                    && !used[idx]
                {
                    used[idx] = true;
                    order.push(idx);
                }
            }
        }
        for (idx, &was_used) in used.iter().enumerate() {
            if !was_used {
                order.push(idx);
            }
        }

        let mut slots: Vec<Option<(String, Vec<u8>)>> = entries.into_iter().map(Some).collect();
        let mut ordered = Vec::with_capacity(slots.len());
        for idx in order {
            if let Some(entry) = slots[idx].take() {
                ordered.push(entry);
            }
        }
        Ok(ordered)
    }

    /// Serialize this payload to strict compact Coz 1.0 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let ordered = self.ordered_entries()?;
        let mut out = Vec::new();
        out.push(b'{');
        for (idx, (name, raw_val)) in ordered.iter().enumerate() {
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

    /// Wrap this payload into a [`Coz`] with only `pay` populated.
    pub fn to_coz(&self) -> Result<Coz> {
        Ok(Coz {
            pay: Some(self.to_json_bytes()?),
            ..Coz::default()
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

pub(crate) fn with_pointer(ptr: &str, err: Error) -> Error {
    match err {
        Error::Type(msg) => Error::Type(join_pointer(ptr, &msg)),
        Error::Empty(msg) => Error::Empty(join_pointer(ptr, &msg)),
        Error::InvalidTimestamp(msg) => Error::InvalidTimestamp(join_pointer(ptr, &msg)),
        other => other,
    }
}

// ============================================================================
// Coz & Meta - Coz 1.0 Wire Envelope & Metadata
// ============================================================================

/// Computed Coz 1.0 metadata produced by [`Coz::meta`] or [`Coz::meta_with_alg`].
#[derive(Debug, Clone)]
pub struct Meta {
    /// Top-level field names of `pay` in order of appearance.
    pub can: Vec<String>,
    /// Canonical digest (`cad`) of compacted `pay`.
    pub cad: Cad,
    /// Coz digest (`czd`) of `{"cad":...,"sig":...}`, present if and only if
    /// `sig` was set on the [`Coz`].
    pub czd: Option<Czd>,
    /// Standard Coz fields parsed from `pay`.
    pub parsed: Pay,
}

/// Coz 1.0 wire envelope (`{"pay":...,"key":...,"can":...,"cad":...,"sig":...,"czd":...}`).
///
/// Enforces all Coz 1.0 wire-level validation rules (`docs/field_validation.md`,
/// Go PR #72 rejecting wrapped `{"coz":{...}}` as missing `pay`, case-sensitive
/// field names, strict UTF-8 / no lone surrogates / no duplicates at any depth,
/// strict `b64ut` / `Timestamp` validation, and embedded [`Key::from_json_bytes`]
/// consistency validation).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[must_use = "Coz messages should not be discarded"]
pub struct Coz {
    /// Raw JSON object bytes of `pay` (preserving exact input bytes for
    /// `MaxRvkSize` checks and canonical digest computation).
    pub pay: Option<Vec<u8>>,
    /// Embedded Coz [`Key`], if present.
    pub key: Option<Key>,
    /// Top-level field names of `pay`, if present.
    pub can: Option<Vec<String>>,
    /// Canonical digest of `pay`, if present.
    pub cad: Option<NonEmptyB64>,
    /// Signature over `cad`, if present.
    pub sig: Option<NonEmptyB64>,
    /// Coz digest of `{"cad":...,"sig":...}`, if present.
    pub czd: Option<NonEmptyB64>,
}

impl Serialize for Coz {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut count = 0usize;
        if self.pay.is_some() {
            count += 1;
        }
        if self.key.is_some() {
            count += 1;
        }
        if self.can.is_some() {
            count += 1;
        }
        if self.cad.is_some() {
            count += 1;
        }
        if self.sig.is_some() {
            count += 1;
        }
        if self.czd.is_some() {
            count += 1;
        }

        let mut map = serializer.serialize_map(Some(count))?;
        if let Some(ref pay) = self.pay {
            let compacted = raw::compact_object(pay).map_err(serde::ser::Error::custom)?;
            let raw_str = core::str::from_utf8(&compacted).map_err(serde::ser::Error::custom)?;
            let raw_box =
                RawValue::from_string(String::from(raw_str)).map_err(serde::ser::Error::custom)?;
            map.serialize_entry("pay", &raw_box)?;
        }
        if let Some(ref key) = self.key {
            map.serialize_entry("key", key)?;
        }
        if let Some(ref can) = self.can {
            map.serialize_entry("can", can)?;
        }
        if let Some(ref cad) = self.cad {
            map.serialize_entry("cad", &cad.encode())?;
        }
        if let Some(ref sig) = self.sig {
            map.serialize_entry("sig", &sig.encode())?;
        }
        if let Some(ref czd) = self.czd {
            map.serialize_entry("czd", &czd.encode())?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Coz {
    /// Strictly deserializes a Coz 1.0 envelope against [`Registry::standard`]
    /// (cached via `OnceLock` when `std` is enabled).
    ///
    /// Note that `serde::Deserialize` buffers the raw JSON through
    /// `Box<RawValue>`, which is not zeroized on drop. For envelopes carrying
    /// an embedded private key (`key.prv`), prefer [`Coz::from_json_bytes`]
    /// directly over a caller-managed zeroizing input slice.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        Registry::with_standard(|reg| Coz::from_json_bytes(raw.get().as_bytes(), reg))
            .map_err(serde::de::Error::custom)
    }
}

impl Coz {
    /// Strictly parse a Coz 1.0 wire envelope from JSON bytes against `registry`.
    ///
    /// - Non-object top-level JSON (`null`, `[]`, `5`, `"x"`, `true`) ->
    ///   [`ErrorCode::NotObject`](crate::ErrorCode::NotObject)
    /// - Invalid JSON/UTF-8, syntax error, lone surrogate, empty input, or trailing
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
    ///   parsed and validated via [`Key::from_json_bytes`] against `registry`
    ///   after cheap envelope fields (`pay`, `can`, `cad`, `sig`, `czd`) pass
    ///   validation
    pub fn from_json_bytes(input: &[u8], registry: &Registry) -> Result<Self> {
        let spans = raw::member_spans(input)?;
        let mut coz = Self::default();
        let mut pay_not_object = false;
        let mut key_slice: Option<&[u8]> = None;

        for m in spans {
            let raw_slice = input
                .get(m.raw_range)
                .ok_or_else(|| Error::Canonicalization("invalid member range".into()))?;
            match m.name.as_str() {
                "pay" => {
                    if raw_slice.first() != Some(&b'{') {
                        pay_not_object = true;
                    } else {
                        coz.pay = Some(raw_slice.to_vec());
                    }
                },
                "key" => {
                    if raw_slice == b"null" {
                        return Err(Error::Type("/key: must not be null".into()));
                    }
                    if raw_slice.first() != Some(&b'{') {
                        return Err(Error::NotObject("/key: must be an object".into()));
                    }
                    // Defer cryptographic key consistency checks until cheap
                    // envelope fields (especially `pay`) pass validation.
                    key_slice = Some(raw_slice);
                },
                "can" => {
                    let can = raw::decode_json_string_array(raw_slice)
                        .map_err(|e| with_pointer("/can", e))?;
                    coz.can = Some(can);
                },
                "cad" => {
                    let cad = NonEmptyB64::decode_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/cad", e))?;
                    coz.cad = Some(cad);
                },
                "sig" => {
                    let sig = NonEmptyB64::decode_json_bytes_prevalidated(raw_slice)
                        .map_err(|e| with_pointer("/sig", e))?;
                    coz.sig = Some(sig);
                },
                "czd" => {
                    let czd = NonEmptyB64::decode_json_bytes_prevalidated(raw_slice)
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

        if let Some(raw_key) = key_slice {
            let parsed_key =
                Key::from_json_bytes(raw_key, registry).map_err(|e| with_pointer("/key", e))?;
            coz.key = Some(parsed_key);
        }

        Ok(coz)
    }

    /// Convenience wrapper parsing a JSON string against [`Registry::standard`]
    /// (cached via `OnceLock` when `std` is enabled).
    pub fn from_json(input: &str) -> Result<Self> {
        Registry::with_standard(|reg| Self::from_json_bytes(input.as_bytes(), reg))
    }

    /// Serialize this wire envelope to compact Coz 1.0 JSON bytes in canonical
    /// `Coz` field order (`pay`, `key`, `can`, `cad`, `sig`, `czd`), without
    /// escaping `<`, `>`, or `&`.
    ///
    /// Pre-sizes the output buffer to the exact serialized length and keeps it
    /// wrapped in [`Zeroizing`] while building so serializing an envelope with
    /// an embedded private `key.prv` never reallocates unzeroized copies on the
    /// heap. If `self.key` carries private material, callers should wrap the
    /// returned buffer in [`Zeroizing`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let pay_compacted = match self.pay.as_deref() {
            Some(pay) => Some(raw::compact_object(pay)?),
            None => None,
        };
        let key_bytes = match self.key.as_ref() {
            Some(key) => Some(Zeroizing::new(key.to_json_bytes()?)),
            None => None,
        };
        let cad_b64 = self.cad.as_ref().map(NonEmptyB64::encode);
        let sig_b64 = self.sig.as_ref().map(NonEmptyB64::encode);
        let czd_b64 = self.czd.as_ref().map(NonEmptyB64::encode);

        // Compute exact capacity so the output Vec never reallocates after
        // writing an embedded `key` that may contain `prv`.
        let mut cap = 2usize; // `{}`
        let mut field_count = 0usize;
        let mut add_field = |key_len: usize, val_len: usize| {
            if field_count > 0 {
                cap += 1; // `,`
            }
            field_count += 1;
            cap += key_len + 1 + val_len; // `"name":val`
        };

        if let Some(ref compacted) = pay_compacted {
            add_field(5, compacted.len()); // `"pay"`
        }
        if let Some(ref key_buf) = key_bytes {
            add_field(5, key_buf.len()); // `"key"`
        }
        if let Some(ref can) = self.can {
            let mut can_len = 2usize; // `[]`
            for (idx, item) in can.iter().enumerate() {
                if idx > 0 {
                    can_len += 1;
                }
                can_len += raw::encoded_json_string_len(item);
            }
            add_field(5, can_len); // `"can"`
        }
        if let Some(ref cad) = cad_b64 {
            add_field(5, raw::encoded_json_string_len(cad)); // `"cad"`
        }
        if let Some(ref sig) = sig_b64 {
            add_field(5, raw::encoded_json_string_len(sig)); // `"sig"`
        }
        if let Some(ref czd) = czd_b64 {
            add_field(5, raw::encoded_json_string_len(czd)); // `"czd"`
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

        if let Some(ref compacted) = pay_compacted {
            write_key(&mut out, "pay");
            out.extend_from_slice(compacted);
        }
        if let Some(ref key_buf) = key_bytes {
            write_key(&mut out, "key");
            out.extend_from_slice(key_buf);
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
        if let Some(ref cad) = cad_b64 {
            write_key(&mut out, "cad");
            raw::encode_json_string(cad, &mut out);
        }
        if let Some(ref sig) = sig_b64 {
            write_key(&mut out, "sig");
            raw::encode_json_string(sig, &mut out);
        }
        if let Some(ref czd) = czd_b64 {
            write_key(&mut out, "czd");
            raw::encode_json_string(czd, &mut out);
        }

        out.push(b'}');
        Ok(core::mem::take(&mut *out))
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

    /// Compute metadata via [`Coz::meta`] and populate `self.can`,
    /// `self.cad`, and `self.czd` in place (never modifying `self.key`).
    ///
    /// If `self.cad` or `self.czd` is already populated, validates it against
    /// the computed digest and fails atomically with
    /// [`ErrorCode::CadMismatch`](crate::ErrorCode::CadMismatch) or
    /// [`ErrorCode::CzdMismatch`](crate::ErrorCode::CzdMismatch) on mismatch
    /// (including when `self.czd` is set without `self.sig`).
    pub fn apply_meta(&mut self, registry: &Registry) -> Result<Pay> {
        self.apply_meta_with_alg(registry, None)
    }

    /// Compute metadata via [`Coz::meta_with_alg`] and populate `self.can`,
    /// `self.cad`, and `self.czd` in place (never modifying `self.key`).
    ///
    /// Validates any pre-populated `self.cad` or `self.czd` before mutating
    /// `self`, failing with [`ErrorCode::CadMismatch`](crate::ErrorCode::CadMismatch)
    /// or [`ErrorCode::CzdMismatch`](crate::ErrorCode::CzdMismatch) on mismatch.
    pub fn apply_meta_with_alg(
        &mut self,
        registry: &Registry,
        alg_override: Option<&str>,
    ) -> Result<Pay> {
        let meta = self.meta_with_alg(registry, alg_override)?;
        let cad = meta.cad.to_non_empty_b64()?;
        let czd = meta.czd.as_ref().map(Czd::to_non_empty_b64).transpose()?;

        if let Some(ref given_cad) = self.cad {
            if given_cad.as_bytes() != cad.as_bytes() {
                return Err(Error::CadMismatch);
            }
        }
        if let Some(ref given_czd) = self.czd {
            match czd.as_ref() {
                Some(expected_czd) if given_czd.as_bytes() == expected_czd.as_bytes() => {},
                _ => return Err(Error::CzdMismatch),
            }
        }

        self.can = Some(meta.can);
        self.cad = Some(cad);
        self.czd = czd;
        Ok(meta.parsed)
    }
}

// ============================================================================
// PayBuilder
// ============================================================================

/// Builder for constructing [`Pay`] payloads.
#[derive(Debug, Default)]
#[must_use = "builders do nothing unless you call .build() or .sign()"]
pub struct PayBuilder {
    pay: Pay,
    err: Option<Error>,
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
    ///
    /// Any validation error (such as excessive JSON nesting depth) is recorded
    /// and returned by [`PayBuilder::build`], [`PayBuilder::sign`], or
    /// [`PayBuilder::sign_with_rng`].
    pub fn field(mut self, key: impl Into<String>, value: Value) -> Self {
        if self.err.is_none() {
            if let Err(err) = self.pay.set_custom_value(key, &value) {
                self.err = Some(err);
            }
        }
        self
    }

    /// Set a custom field from any [`Serialize`] value, returning any
    /// validation error immediately.
    pub fn try_field<T: Serialize>(mut self, key: impl Into<String>, value: &T) -> Result<Self> {
        if let Some(err) = self.err.take() {
            return Err(err);
        }
        self.pay.set_custom_value(key, value)?;
        Ok(self)
    }

    /// Build the payload, surfacing any custom-field validation error recorded
    /// by [`PayBuilder::field`].
    pub fn build(self) -> Result<Pay> {
        if let Some(err) = self.err {
            return Err(err);
        }
        Ok(self.pay)
    }

    /// Build and sign the payload with `key` using `rng`, populating `alg` and
    /// `tmb` from `key` when unset (and enforcing mismatch errors if explicitly
    /// set to conflicting values).
    pub fn sign_with_rng<A: SigningAlgorithm, R: Rng + CryptoRng>(
        mut self,
        key: &SigningKey<A>,
        rng: &mut R,
    ) -> Result<Coz> {
        if let Some(err) = self.err {
            return Err(err);
        }
        if self.pay.alg.is_none() {
            self.pay.alg = Some(String::from(A::PARAMS.name));
        }
        if self.pay.tmb.is_none() {
            self.pay.tmb = Some(key.thumbprint().clone());
        }
        key.sign_pay_raw_with_rng(&self.pay, rng)
    }

    /// Build and sign the payload with `key` using the OS CSPRNG, populating
    /// `alg` and `tmb` from `key` when unset (and enforcing mismatch errors if
    /// explicitly set to conflicting values).
    #[cfg(feature = "std")]
    pub fn sign<A: SigningAlgorithm>(mut self, key: &SigningKey<A>) -> Result<Coz> {
        if let Some(err) = self.err {
            return Err(err);
        }
        if self.pay.alg.is_none() {
            self.pay.alg = Some(String::from(A::PARAMS.name));
        }
        if self.pay.tmb.is_none() {
            self.pay.tmb = Some(key.thumbprint().clone());
        }
        key.sign_pay_raw(&self.pay)
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(all(test, feature = "std", feature = "ecdsa"))]
mod tests {
    use super::*;
    use crate::algs::ecdsa::ES256;

    #[test]
    fn pay_builder_basic() {
        let pay = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .build()
            .unwrap();

        assert_eq!(pay.msg, Some("Hello, Coz!".to_string()));
        assert_eq!(pay.typ, Some("example/hello".to_string()));
    }

    #[test]
    fn pay_serialize() {
        let pay = PayBuilder::new().msg("test").alg("ES256").build().unwrap();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"msg\":\"test\""));
        assert!(json.contains("\"alg\":\"ES256\""));
    }

    #[test]
    fn pay_custom_fields() {
        let pay = PayBuilder::new()
            .msg("test")
            .field("custom", Value::String("value".to_string()))
            .build()
            .unwrap();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"custom\":\"value\""));
    }

    #[test]
    fn pay_builder_field_surfaces_validation_errors() {
        // Nesting beyond MAX_JSON_DEPTH (128) must NOT be silently dropped.
        let mut deep = Value::Null;
        for _ in 0..140 {
            deep = Value::Array(alloc::vec![deep]);
        }

        let err = PayBuilder::new()
            .msg("hello")
            .field("deep", deep.clone())
            .build()
            .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::Json);

        let key = SigningKey::<ES256>::generate().unwrap();
        let sign_err = PayBuilder::new()
            .msg("hello")
            .field("deep", deep.clone())
            .sign(&key)
            .unwrap_err();
        assert_eq!(sign_err.code(), crate::ErrorCode::Json);

        let try_err = PayBuilder::new()
            .msg("hello")
            .try_field("deep", &deep)
            .unwrap_err();
        assert_eq!(try_err.code(), crate::ErrorCode::Json);
    }

    #[test]
    fn coz_sign_and_verify() {
        let reg = Registry::standard();
        let key = SigningKey::<ES256>::generate().unwrap();
        let mut coz = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .sign(&key)
            .unwrap();

        assert!(key.verifying_key().verify_coz(&coz).unwrap());
        coz.apply_meta(&reg).unwrap();
        assert_eq!(coz.sig.as_ref().unwrap().as_bytes().len(), 64);
        assert_eq!(coz.cad.as_ref().unwrap().as_bytes().len(), 32);
        assert_eq!(coz.czd.as_ref().unwrap().as_bytes().len(), 32);
    }

    #[test]
    fn coz_verify_wrong_key_fails() {
        let key1 = SigningKey::<ES256>::generate().unwrap();
        let key2 = SigningKey::<ES256>::generate().unwrap();

        let coz = PayBuilder::new().msg("test").sign(&key1).unwrap();
        // `pay.tmb` belongs to `key1`, so `key2` rejects with TmbMismatch.
        assert_eq!(
            key2.verifying_key().verify_coz(&coz).unwrap_err().code(),
            crate::ErrorCode::TmbMismatch
        );

        // Contextual pay without `tmb` returns Ok(false) under `key2`.
        let mut pay = Pay::new();
        pay.alg = Some("ES256".into());
        pay.msg = Some("test".into());
        let ctx_coz = key1.sign_pay_raw(&pay).unwrap();
        assert!(!key2.verifying_key().verify_coz(&ctx_coz).unwrap());
    }

    #[test]
    fn coz_serialize() {
        let key = SigningKey::<ES256>::generate().unwrap();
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
        let key = SigningKey::<ES256>::generate().unwrap();

        let messages = [
            "Hello, 世界!",
            "Привет мир",
            "مرحبا بالعالم",
            "🔐🔑✅",
            "Ñoño señor",
            "日本語テスト",
        ];

        for msg in messages {
            let coz = PayBuilder::new().msg(msg).sign(&key).unwrap();
            assert!(key.verifying_key().verify_coz(&coz).unwrap());
            let parsed = Pay::from_json_bytes(coz.pay.as_deref().unwrap()).unwrap();
            assert_eq!(parsed.msg.as_deref(), Some(msg));
        }
    }

    #[test]
    fn nested_json_in_extra_fields() {
        let key = SigningKey::<ES256>::generate().unwrap();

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

        assert!(key.verifying_key().verify_coz(&coz).unwrap());
        let parsed = Pay::from_json_bytes(coz.pay.as_deref().unwrap()).unwrap();
        assert!(parsed.has_custom("data"));
        let decoded: Value = serde_json::from_slice(parsed.custom_field("data").unwrap()).unwrap();
        assert_eq!(decoded, nested);
    }

    #[test]
    fn timestamp_boundary_values() {
        let pay_zero = PayBuilder::new().now(0).build().unwrap();
        assert_eq!(pay_zero.now, Some(0));

        let pay_one = PayBuilder::new().now(1).build().unwrap();
        assert_eq!(pay_one.now, Some(1));

        let max_safe = 9_007_199_254_740_991_i64;
        let pay_max = PayBuilder::new().now(max_safe).build().unwrap();
        assert_eq!(pay_max.now, Some(max_safe));

        let pay_neg = PayBuilder::new().now(-1).build().unwrap();
        assert_eq!(pay_neg.now, Some(-1));
    }
}

#[cfg(test)]
mod ordering_tests {
    use super::*;

    #[test]
    fn ordered_entries_large_payload_preserves_order_and_appends_new_fields() {
        let mut json = String::from("{");
        for i in (0..2000).rev() {
            if i != 1999 {
                json.push(',');
            }
            json.push_str(&format!("\"k{i:04}\":{i}"));
        }
        json.push_str(",\"msg\":\"orig\"}");

        let mut pay = Pay::from_json_bytes(json.as_bytes()).unwrap();
        pay.msg = None; // drop one original field
        pay.typ = Some(String::from("added")); // add one standard field
        pay.set_custom_raw("z_new", b"42".to_vec()).unwrap();

        let remarshaled = pay.to_json_bytes().unwrap();
        let remarshaled_str = core::str::from_utf8(&remarshaled).unwrap();

        // Exact surviving order (k1999 .. k0000), dropped msg omitted, newly
        // added standard field ("typ") then custom field ("z_new") appended.
        let mut expected = String::from("{");
        for i in (0..2000).rev() {
            if i != 1999 {
                expected.push(',');
            }
            expected.push_str(&format!("\"k{i:04}\":{i}"));
        }
        expected.push_str(",\"typ\":\"added\",\"z_new\":42}");
        assert_eq!(remarshaled_str, expected);
    }
}
