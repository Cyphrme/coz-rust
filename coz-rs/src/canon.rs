//! JSON canonicalization and digest computation for Coz 1.0 (`#![no_std]` + `alloc`).
//!
//! This module provides functions for extracting field order ([`canon`]),
//! generating byte-preserving canonical JSON ([`canonical`]), validating raw
//! JSON values ([`check_json_value`], [`check_unique_members`]), and computing
//! canonical digests ([`Cad`]) and Coz digests ([`Czd`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};

use crate::alg::{DynHashAlg, HashAlgorithm, Registry, SigningAlgorithm};
use crate::b64::{self, NonEmptyB64};
use crate::error::{Error, Result};
use crate::raw;

// ============================================================================
// Constants
// ============================================================================

/// Canon for key thumbprint: `["alg", "pub"]`.
pub const KEY_CANON: &[&str] = &["alg", "pub"];

/// Canon for `czd`: `["cad", "sig"]`.
pub const CZD_CANON: &[&str] = &["cad", "sig"];

// ============================================================================
// Cad - Canonical Digest
// ============================================================================

/// Canonical digest of the payload (`cad`).
///
/// This is the hash of the canonical JSON form of `pay`.
///
/// Note that `serde::Deserialize` delegates to [`NonEmptyB64`], where JSON
/// deserializers unescape string escapes such as `\u0041` before visiting
/// `&str`. Wire-level Coz parsing via [`Coz::from_json_bytes`](crate::Coz::from_json_bytes)
/// validates raw JSON tokens directly and rejects escaped `b64ut` strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "canonical digests should not be discarded"]
pub struct Cad(#[serde(with = "crate::b64::non_empty")] Vec<u8>);

impl Cad {
    /// Create from raw digest bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the raw digest bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the underlying digest bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Convert to a validated [`NonEmptyB64`].
    pub fn to_non_empty_b64(&self) -> Result<NonEmptyB64> {
        NonEmptyB64::new(self.0.clone())
    }

    /// Encode as a canonical `b64ut` string.
    pub fn to_b64(&self) -> String {
        b64::encode(&self.0)
    }
}

impl fmt::Display for Cad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64())
    }
}

impl AsRef<[u8]> for Cad {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// ============================================================================
// Czd - Coz Digest
// ============================================================================

/// Coz digest (`czd`) — hash of canonical `{"cad":"...","sig":"..."}`.
///
/// Note that `serde::Deserialize` delegates to [`NonEmptyB64`], where JSON
/// deserializers unescape string escapes such as `\u0041` before visiting
/// `&str`. Wire-level Coz parsing via [`Coz::from_json_bytes`](crate::Coz::from_json_bytes)
/// validates raw JSON tokens directly and rejects escaped `b64ut` strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "coz digests should not be discarded"]
pub struct Czd(#[serde(with = "crate::b64::non_empty")] Vec<u8>);

impl Czd {
    /// Create from raw digest bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the raw digest bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the underlying digest bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Convert to a validated [`NonEmptyB64`].
    pub fn to_non_empty_b64(&self) -> Result<NonEmptyB64> {
        NonEmptyB64::new(self.0.clone())
    }

    /// Encode as a canonical `b64ut` string.
    pub fn to_b64(&self) -> String {
        b64::encode(&self.0)
    }

    /// Compute `czd` from `cad` and signature bytes using a compile-time
    /// [`SigningAlgorithm`].
    ///
    /// Rejects empty `cad` or `sig` with [`ErrorCode::Empty`](crate::ErrorCode::Empty).
    pub fn compute<A: SigningAlgorithm>(cad: &Cad, sig: &[u8]) -> Result<Self> {
        if cad.as_bytes().is_empty() {
            return Err(Error::Empty("czd: cad must not be empty".into()));
        }
        if sig.is_empty() {
            return Err(Error::Empty("czd: sig must not be empty".into()));
        }
        let cad_b64 = cad.to_b64();
        let sig_b64 = b64::encode(sig);
        let mut buf = Vec::with_capacity(20 + cad_b64.len() + sig_b64.len());
        buf.extend_from_slice(br#"{"cad":""#);
        buf.extend_from_slice(cad_b64.as_bytes());
        buf.extend_from_slice(br#"","sig":""#);
        buf.extend_from_slice(sig_b64.as_bytes());
        buf.extend_from_slice(br#""}"#);
        let digest = <A::Hash as HashAlgorithm>::hash(&buf);
        if digest.is_empty() {
            return Err(Error::UnknownAlg(format!(
                "hash `{}` produced an empty digest",
                A::Hash::PARAMS.name
            )));
        }
        Ok(Self::from_bytes(digest))
    }

    /// Compute `czd` from `cad` and signature bytes using any Coz 1.0
    /// [`DynHashAlg`].
    pub fn compute_with_hash(hash: &dyn DynHashAlg, cad: &Cad, sig: &[u8]) -> Result<Self> {
        gen_czd_with_hash(hash, cad.as_bytes(), sig)
    }
}

impl fmt::Display for Czd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64())
    }
}

impl AsRef<[u8]> for Czd {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// ============================================================================
// Canon functions
// ============================================================================

/// Validate any JSON value for strict Coz 1.0 syntax: valid UTF-8, RFC 8259
/// grammar, no lone UTF-16 surrogates, no duplicate member names at any depth,
/// and no trailing data.
pub fn check_json_value(json: &[u8]) -> Result<()> {
    raw::check_json_value(json)
}

/// Check that a JSON object repeats no member name at any depth, by decoded
/// name (`"a"` and `"\u0061"` are the same name).
///
/// # Errors
///
/// - [`Error::DuplicateMember`] (`ErrorCode::Duplicate`): a member name repeats
///   within one object at any depth
/// - [`Error::NotObject`] (`ErrorCode::NotObject`): `json` is valid JSON but
///   not an object
/// - [`Error::Canonicalization`] (`ErrorCode::Json`): invalid UTF-8, syntax
///   error, lone surrogate, or trailing data
pub fn check_unique_members(json: &[u8]) -> Result<()> {
    raw::compact_object(json).map(drop)
}

/// Validate and compact a JSON object, removing only insignificant whitespace
/// while preserving all value bytes verbatim.
pub fn compact_object(input: &[u8]) -> Result<Vec<u8>> {
    raw::compact_object(input)
}

/// Extract the top-level field names (`can`) from a JSON object in order of
/// appearance, with JSON string escapes decoded.
///
/// Only extracts top-level fields (no recursion). Duplicate member names at
/// any depth fail with [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate),
/// non-object JSON fails with [`ErrorCode::NotObject`](crate::ErrorCode::NotObject),
/// and invalid UTF-8/JSON fails with [`ErrorCode::Json`](crate::ErrorCode::Json).
pub fn canon(json: &[u8]) -> Result<Vec<String>> {
    Ok(raw::member_spans(json)?
        .into_iter()
        .map(|m| m.name)
        .collect())
}

/// Generate the canonical form of a JSON object.
///
/// Applies Coz's three canonicalization steps only: omit fields not in
/// `fields`, order fields by `fields`, and omit insignificant whitespace.
/// Member values keep their exact bytes as received (number spellings, string
/// escapes, nested member order).
///
/// If `fields` is `None`, every field is kept in order of appearance. If
/// `fields` is `Some`, only those fields are included, in the given order;
/// a name listed twice is emitted once. Duplicate member names in the input
/// at any depth fail with [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate).
pub fn canonical(input: &[u8], fields: Option<&[&str]>) -> Result<Vec<u8>> {
    let Some(list) = fields else {
        return raw::compact_object(input);
    };
    let members = raw::members(input)?;
    let by_name: BTreeMap<&str, &raw::Member> =
        members.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut seen = BTreeSet::new();
    let selected: Vec<&raw::Member> = list
        .iter()
        .filter(|f| seen.insert(**f))
        .filter_map(|f| by_name.get(*f).copied())
        .collect();
    let mut out = vec![b'{'];
    for (n, m) in selected.into_iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&m.key);
        out.push(b':');
        out.extend_from_slice(&m.value);
    }
    out.push(b'}');
    Ok(out)
}

/// Compute the canonical hash (`cad`) of a JSON object using any Coz 1.0
/// [`DynHashAlg`].
pub fn canonical_hash_with_hash(
    hash: &dyn DynHashAlg,
    input: &[u8],
    fields: Option<&[&str]>,
) -> Result<Cad> {
    let canonical_bytes = canonical(input, fields)?;
    let digest = hash.hash(&canonical_bytes);
    if digest.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "hash `{}` produced an empty digest",
            hash.params().name
        )));
    }
    Ok(Cad::from_bytes(digest))
}

/// Compute `czd` (hash of canonical `{"cad":"<b64ut>","sig":"<b64ut>"}`)
/// using any Coz 1.0 [`DynHashAlg`].
///
/// Rejects empty `cad` or `sig` with [`ErrorCode::Empty`](crate::ErrorCode::Empty).
pub fn gen_czd_with_hash(hash: &dyn DynHashAlg, cad: &[u8], sig: &[u8]) -> Result<Czd> {
    if cad.is_empty() {
        return Err(Error::Empty("czd: cad must not be empty".into()));
    }
    if sig.is_empty() {
        return Err(Error::Empty("czd: sig must not be empty".into()));
    }
    let cad_b64 = b64::encode(cad);
    let sig_b64 = b64::encode(sig);
    let mut buf = Vec::with_capacity(20 + cad_b64.len() + sig_b64.len());
    buf.extend_from_slice(br#"{"cad":""#);
    buf.extend_from_slice(cad_b64.as_bytes());
    buf.extend_from_slice(br#"","sig":""#);
    buf.extend_from_slice(sig_b64.as_bytes());
    buf.extend_from_slice(br#""}"#);
    let digest = hash.hash(&buf);
    if digest.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "hash `{}` produced an empty digest",
            hash.params().name
        )));
    }
    Ok(Czd::from_bytes(digest))
}

/// Compute the canonical hash of JSON using a compile-time [`SigningAlgorithm`].
pub fn canonical_hash<A: SigningAlgorithm>(input: &[u8], fields: Option<&[&str]>) -> Result<Cad> {
    let canonical_bytes = canonical(input, fields)?;
    let digest = <A::Hash as HashAlgorithm>::hash(&canonical_bytes);
    if digest.is_empty() {
        return Err(Error::UnknownAlg(format!(
            "hash `{}` produced an empty digest",
            A::Hash::PARAMS.name
        )));
    }
    Ok(Cad::from_bytes(digest))
}

/// Resolve the [`DynHashAlg`] for `alg` (either a signing/symmetric algorithm's
/// partner hash or a hash algorithm itself) strictly through `registry`.
pub(crate) fn resolve_hash_alg<'a>(
    registry: &'a Registry,
    alg: &str,
) -> Result<&'a dyn DynHashAlg> {
    if let Some(params) = registry.params(alg) {
        if let Some(hash) = registry.hash(params.hash) {
            return Ok(hash);
        }
    }
    Err(Error::UnknownAlg(format!("unknown alg `{alg}`")))
}

/// Compute the canonical hash with runtime algorithm dispatch through `registry`.
pub fn canonical_hash_for_alg(
    input: &[u8],
    alg: &str,
    fields: Option<&[&str]>,
    registry: &Registry,
) -> Result<Cad> {
    let hash = resolve_hash_alg(registry, alg)?;
    canonical_hash_with_hash(hash, input, fields)
}

/// Compute `czd` with runtime algorithm dispatch through `registry`.
pub fn czd_for_alg(cad: &Cad, sig: &[u8], alg: &str, registry: &Registry) -> Result<Czd> {
    let hash = resolve_hash_alg(registry, alg)?;
    gen_czd_with_hash(hash, cad.as_bytes(), sig)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::ErrorCode;
    use crate::alg::{AlgParams, FamAlg, GenAlg, HashAlgorithm, Registry};
    #[cfg(feature = "ecdsa")]
    use crate::algs::ecdsa::ES256;

    struct DummyHash;
    impl HashAlgorithm for DummyHash {
        const PARAMS: AlgParams = AlgParams::hash(
            "TEST-HSH",
            GenAlg::Custom("TEST"),
            FamAlg::Custom("TEST"),
            4,
        );

        fn hash(data: &[u8]) -> Vec<u8> {
            let mut acc = [0u8; 4];
            for (i, &b) in data.iter().enumerate() {
                acc[i % 4] = acc[i % 4].wrapping_add(b);
            }
            acc.to_vec()
        }
    }

    #[test]
    fn canon_extracts_field_order_and_unescapes_names() {
        let json = br#"{"z":1,"alg":"ES256","a":{"y":1,"b":2},"\u00e9":1}"#;
        let fields = canon(json).unwrap();
        assert_eq!(fields, vec!["z", "alg", "a", "é"]);
    }

    #[test]
    fn canon_non_object_and_empty_error_codes() {
        for raw in [b"null".as_slice(), b"[]", b"1", b"\"a\"", b"true"] {
            assert_eq!(canon(raw).unwrap_err().code(), ErrorCode::NotObject);
            assert_eq!(
                canonical(raw, None).unwrap_err().code(),
                ErrorCode::NotObject
            );
            assert_eq!(
                canonical(raw, Some(&["a"])).unwrap_err().code(),
                ErrorCode::NotObject
            );
        }
        for raw in [b"".as_slice(), b" "] {
            assert_eq!(canon(raw).unwrap_err().code(), ErrorCode::Json);
            assert_eq!(canonical(raw, None).unwrap_err().code(), ErrorCode::Json);
        }
    }

    #[test]
    fn canonical_compact_only() {
        let json = br#"{ "a" : 1 , "b" : 2 }"#;
        let result = canonical(json, None).unwrap();
        assert_eq!(result, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn canonical_with_fields() {
        let json = br#"{"c":3,"a":1,"b":2}"#;
        let result = canonical(json, Some(&["a", "b"])).unwrap();
        assert_eq!(result, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn canonical_reorders_fields_and_dedups_list() {
        let json = br#"{"z":26,"a":1,"m":13}"#;
        let result = canonical(json, Some(&["a", "m", "a", "z"])).unwrap();
        assert_eq!(result, br#"{"a":1,"m":13,"z":26}"#);
    }

    #[test]
    fn canonical_missing_field_omitted() {
        let json = br#"{"a":1,"b":2}"#;
        let result = canonical(json, Some(&["a", "c", "b"])).unwrap();
        assert_eq!(result, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn canonical_hash_and_czd_with_dyn_hash() {
        let mut reg = Registry::new();
        reg.register_hash::<DummyHash>().unwrap();
        let h = reg.hash("TEST-HSH").unwrap();

        let cad = canonical_hash_with_hash(h, br#"{ "a" : 1 }"#, None).unwrap();
        assert_eq!(cad.as_bytes(), DummyHash::hash(br#"{"a":1}"#).as_slice());

        let sig = b"sigbytes";
        let czd = gen_czd_with_hash(h, cad.as_bytes(), sig).unwrap();
        let czd2 = Czd::compute_with_hash(h, &cad, sig).unwrap();
        assert_eq!(czd, czd2);
        let expected_input = format!(
            r#"{{"cad":"{}","sig":"{}"}}"#,
            cad.to_b64(),
            b64::encode(sig)
        );
        assert_eq!(
            czd.as_bytes(),
            DummyHash::hash(expected_input.as_bytes()).as_slice()
        );
    }

    #[cfg(feature = "ecdsa")]
    #[test]
    fn canonical_hash_es256() {
        let json = br#"{"msg":"test","alg":"ES256"}"#;
        let cad = canonical_hash::<ES256>(json, None).unwrap();
        assert_eq!(cad.as_bytes().len(), 32);
    }

    #[test]
    fn cad_to_b64() {
        let cad = Cad::from_bytes(vec![0; 32]);
        let b64 = cad.to_b64();
        assert_eq!(b64.len(), 43);
        assert!(!b64.contains('='));
    }

    #[cfg(feature = "ecdsa")]
    #[test]
    fn czd_compute() {
        let cad = Cad::from_bytes(vec![0; 32]);
        let sig = vec![0; 64];
        let czd = Czd::compute::<ES256>(&cad, &sig).unwrap();
        assert_eq!(czd.as_bytes().len(), 32);
    }

    #[test]
    fn golden_key_canon() {
        assert_eq!(KEY_CANON, &["alg", "pub"]);
    }

    #[test]
    fn golden_czd_canon() {
        assert_eq!(CZD_CANON, &["cad", "sig"]);
    }

    #[test]
    fn cad_and_czd_serde_reject_empty() {
        let cad_err = serde_json::from_str::<Cad>(r#""""#).unwrap_err();
        assert!(
            cad_err.to_string().contains("empty"),
            "unexpected Cad error: {cad_err}"
        );
        let czd_err = serde_json::from_str::<Czd>(r#""""#).unwrap_err();
        assert!(
            czd_err.to_string().contains("empty"),
            "unexpected Czd error: {czd_err}"
        );
        assert!(serde_json::to_string(&Cad::from_bytes(vec![])).is_err());
        assert!(serde_json::to_string(&Czd::from_bytes(vec![])).is_err());

        let cad: Cad = serde_json::from_str(r#""AA""#).unwrap();
        assert_eq!(cad.as_bytes(), &[0]);
        assert_eq!(serde_json::to_string(&cad).unwrap(), r#""AA""#);

        let czd: Czd = serde_json::from_str(r#""AP8""#).unwrap();
        assert_eq!(czd.as_bytes(), &[0, 255]);
        assert_eq!(serde_json::to_string(&czd).unwrap(), r#""AP8""#);
    }
}
