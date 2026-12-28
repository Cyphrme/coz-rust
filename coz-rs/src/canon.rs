//! JSON canonicalization for Coz.
//!
//! This module provides functions for extracting field order, generating
//! canonical JSON forms, and computing canonical digests.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use digest::Digest;
use serde::{Deserialize, Serialize};
#[cfg(feature = "sha2")]
use sha2::Sha256;

use crate::alg::Algorithm;
use crate::error::Result;
use crate::raw;

// ============================================================================
// Constants
// ============================================================================

/// Canon for key thumbprint: `["alg", "pub"]`
pub const KEY_CANON: &[&str] = &["alg", "pub"];

/// Canon for czd: `["cad", "sig"]`
pub const CZD_CANON: &[&str] = &["cad", "sig"];

// ============================================================================
// Cad - Canonical Digest
// ============================================================================

/// Canonical digest of the payload.
///
/// This is the hash of the canonical JSON form of `pay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "canonical digests should not be discarded"]
pub struct Cad(#[serde(with = "crate::b64")] Vec<u8>);

impl Cad {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode as b64ut string.
    pub fn to_b64(&self) -> String {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(&self.0)
    }
}

impl fmt::Display for Cad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_b64())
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

/// Coz digest - hash of canonical `{"cad":"...","sig":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "coz digests should not be discarded"]
pub struct Czd(#[serde(with = "crate::b64")] Vec<u8>);

impl Czd {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode as b64ut string.
    pub fn to_b64(&self) -> String {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(&self.0)
    }

    /// Compute czd from cad and signature bytes.
    pub fn compute<A: Algorithm>(cad: &Cad, sig: &[u8]) -> Self {
        use base64ct::{Base64UrlUnpadded, Encoding};

        let cad_b64 = cad.to_b64();
        let sig_b64 = Base64UrlUnpadded::encode_string(sig);
        let canonical = format!(r#"{{"cad":"{cad_b64}","sig":"{sig_b64}"}}"#);

        let hash = <A::Hasher>::digest(canonical.as_bytes());
        Self::from_bytes(hash.to_vec())
    }
}

impl fmt::Display for Czd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_b64())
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

/// Check that a JSON object repeats no member name at any depth, by the
/// decoded name (`"a"` and `"\u0061"` are one name).
///
/// This is the scan `canon`, `canonical` and `canonical_hash` apply, exposed
/// so a caller that must classify the refusal gets it typed.
///
/// # Errors
///
/// - [`Error::DuplicateMember`]: a member name repeats within one object
/// - [`Error::Canonicalization`] or [`Error::Json`]: `json` is not a JSON
///   object
pub fn check_unique_members(json: &[u8]) -> Result<()> {
    raw::members(json).map(drop)
}

/// Extract the field names (canon) from JSON in order of appearance.
///
/// Only extracts top-level fields, no recursion. Duplicate member names, at
/// any depth, are an [`Error::DuplicateMember`] (README, duplicate field
/// names).
pub fn canon(json: &[u8]) -> Result<Vec<String>> {
    Ok(raw::members(json)?.into_iter().map(|m| m.name).collect())
}

/// Generate the canonical form of JSON.
///
/// The README's steps, and only these: omit fields not in canon, order fields
/// by canon, omit insignificant whitespace. Member values keep their bytes as
/// received (number spelling, string escapes, nested member order).
///
/// If `fields` is `None`, every field is kept in order of appearance. If
/// `fields` is `Some`, only those fields are included, in the given order;
/// a name listed twice is emitted once. Duplicate member names in the input,
/// at any depth, are an [`Error::DuplicateMember`].
pub fn canonical(input: &[u8], fields: Option<&[&str]>) -> Result<Vec<u8>> {
    let members = raw::members(input)?;
    let selected: Vec<&raw::Member> = match fields {
        None => members.iter().collect(),
        Some(list) => {
            let mut seen = BTreeSet::new();
            list.iter()
                .filter(|f| seen.insert(**f))
                .filter_map(|f| members.iter().find(|m| m.name == *f))
                .collect()
        },
    };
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

/// Compute the canonical hash of JSON.
///
/// Uses the algorithm's associated hasher.
pub fn canonical_hash<A: Algorithm>(input: &[u8], fields: Option<&[&str]>) -> Result<Cad> {
    let canonical_bytes = canonical(input, fields)?;
    let hash = <A::Hasher>::digest(&canonical_bytes);
    Ok(Cad::from_bytes(hash.to_vec()))
}

/// Compute the canonical hash with runtime algorithm dispatch.
///
/// Returns `None` for unknown algorithms.
pub fn canonical_hash_for_alg(input: &[u8], alg: &str, fields: Option<&[&str]>) -> Option<Cad> {
    #[cfg(feature = "sha2")]
    {
        use crate::alg::{ES256, ES384, ES512, Ed25519};

        match alg {
            "ES256" => canonical_hash::<ES256>(input, fields).ok(),
            "ES384" => canonical_hash::<ES384>(input, fields).ok(),
            "ES512" => canonical_hash::<ES512>(input, fields).ok(),
            "Ed25519" => canonical_hash::<Ed25519>(input, fields).ok(),
            _ => None,
        }
    }
    #[cfg(not(feature = "sha2"))]
    {
        let _ = (input, alg, fields);
        None
    }
}

/// Compute czd with runtime algorithm dispatch.
///
/// Returns `None` for unknown algorithms.
pub fn czd_for_alg(cad: &Cad, sig: &[u8], alg: &str) -> Option<Czd> {
    #[cfg(feature = "sha2")]
    {
        use crate::alg::{ES256, ES384, ES512, Ed25519};

        match alg {
            "ES256" => Some(Czd::compute::<ES256>(cad, sig)),
            "ES384" => Some(Czd::compute::<ES384>(cad, sig)),
            "ES512" => Some(Czd::compute::<ES512>(cad, sig)),
            "Ed25519" => Some(Czd::compute::<Ed25519>(cad, sig)),
            _ => None,
        }
    }
    #[cfg(not(feature = "sha2"))]
    {
        let _ = (cad, sig, alg);
        None
    }
}

/// Compute a hash using SHA-256 (for thumbprints).
#[cfg(feature = "sha2")]
pub fn hash_sha256(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "sha2")]
    use crate::alg::ES256;

    #[test]
    fn canon_extracts_field_order() {
        let json = br#"{"msg":"hello","alg":"ES256","tmb":"abc"}"#;
        let fields = canon(json).unwrap();
        assert_eq!(fields, vec!["msg", "alg", "tmb"]);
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
        // Only a and b in that order
        assert_eq!(result, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn canonical_reorders_fields() {
        let json = br#"{"z":26,"a":1,"m":13}"#;
        let result = canonical(json, Some(&["a", "m", "z"])).unwrap();
        assert_eq!(result, br#"{"a":1,"m":13,"z":26}"#);
    }

    #[test]
    fn canonical_missing_field_omitted() {
        let json = br#"{"a":1,"b":2}"#;
        let result = canonical(json, Some(&["a", "c", "b"])).unwrap();
        // c is missing, so only a and b
        assert_eq!(result, br#"{"a":1,"b":2}"#);
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn canonical_hash_es256() {
        let json = br#"{"msg":"test","alg":"ES256"}"#;
        let cad = canonical_hash::<ES256>(json, None).unwrap();
        assert_eq!(cad.as_bytes().len(), 32); // SHA-256
    }

    #[test]
    fn cad_to_b64() {
        let cad = Cad::from_bytes(vec![0; 32]);
        let b64 = cad.to_b64();
        assert_eq!(b64.len(), 43); // 32 bytes in b64ut
        assert!(!b64.contains('='));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn czd_compute() {
        let cad = Cad::from_bytes(vec![0; 32]);
        let sig = vec![0; 64];
        let czd = Czd::compute::<ES256>(&cad, &sig);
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
}
