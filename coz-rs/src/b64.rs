//! Strict canonical RFC 4648 URL-safe base64 with truncated padding (`b64ut`).
//!
//! Coz represents all binary wire values (keys, digests, signatures,
//! thumbprints) using canonical `b64ut`:
//!
//! - URL-safe alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`)
//! - No `=` padding
//! - Zeroed trailing unused bits (non-canonical encodings like `"hOl"` are
//!   rejected)
//! - No whitespace, CR, LF, or skipped characters
//!
//! This module provides two validated types:
//!
//! - [`B64`]: allows empty bytes (`""`), intended for custom application structs.
//! - [`NonEmptyB64`]: rejects empty bytes (`""`) with
//!   [`ErrorCode::Empty`](crate::ErrorCode::Empty),
//!   enforcing Coz 1.0's non-empty rule for standard binary fields (`cad`,
//!   `sig`, `czd`, `tmb`, `dig`, `pub`, `prv`).
//!
//! It also exposes `serde` field helpers (`#[serde(with = "crate::b64")]`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Deref;
use core::str::FromStr;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Return the canonical unpadded `b64ut` string length for `byte_len` bytes,
/// returning `None` if the encoded length would overflow `usize`.
///
/// Overflow-safe across the full `usize` domain on both 32-bit and 64-bit
/// targets.
#[must_use]
pub const fn checked_encoded_len(byte_len: usize) -> Option<usize> {
    let Some(full) = (byte_len / 3).checked_mul(4) else {
        return None;
    };
    let rem = match byte_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full.checked_add(rem)
}

/// Return the canonical unpadded `b64ut` string length for `byte_len` bytes.
///
/// Computes `ceil(4 * byte_len / 3)`. Callers must ensure
/// `byte_len <= (usize::MAX / 4) * 3 + 2` (equivalently `checked_encoded_len(byte_len).is_some()`);
/// for untrusted lengths, prefer [`checked_encoded_len`].
#[must_use]
pub const fn encoded_len(byte_len: usize) -> usize {
    (byte_len / 3) * 4
        + match byte_len % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

/// Encode bytes as a canonical `b64ut` string.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Strictly decode canonical `b64ut` bytes into raw bytes.
///
/// Rejects padding (`=`), standard base64 characters (`+`, `/`), non-canonical
/// trailing bits, whitespace/CR/LF, and invalid lengths with
/// [`ErrorCode::Type`](crate::ErrorCode::Type).
pub fn decode_bytes(src: &[u8]) -> Result<Vec<u8>> {
    let decoded = Base64UrlUnpadded::decode_vec(
        core::str::from_utf8(src)
            .map_err(|_| Error::Type("invalid b64ut: non-UTF-8 bytes".into()))?,
    )
    .map_err(|e| Error::Type(format!("invalid b64ut: {e}")))?;

    // Guard against any hypothetical skipped bytes: canonical b64ut must always
    // have exact length `encoded_len(decoded.len())`.
    if encoded_len(decoded.len()) != src.len() {
        return Err(Error::Type("invalid b64ut: non-canonical length".into()));
    }
    Ok(decoded)
}

/// Strictly decode a canonical `b64ut` string into raw bytes.
pub fn decode(s: &str) -> Result<Vec<u8>> {
    decode_bytes(s.as_bytes())
}

/// Strictly decode canonical `b64ut` ASCII bytes directly into a
/// [`Zeroizing<Vec<u8>>`] buffer.
///
/// Unlike [`decode_bytes`], writes decoded bytes directly into a pre-sized
/// zeroizing buffer via [`Base64UrlUnpadded::decode`] so malformed inputs
/// (such as non-canonical trailing bits or `=` padding) wipe any partially
/// decoded secret bytes on drop instead of leaving them on the heap.
pub fn decode_bytes_zeroizing(src: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let s = core::str::from_utf8(src)
        .map_err(|_| Error::Type("invalid b64ut: non-UTF-8 bytes".into()))?;
    let max_len = (s.len() / 4) * 3 + ((s.len() % 4) * 3) / 4;
    let mut buf = Zeroizing::new(alloc::vec![0u8; max_len]);
    let decoded_len = Base64UrlUnpadded::decode(s, &mut buf)
        .map_err(|e| Error::Type(format!("invalid b64ut: {e}")))?
        .len();
    buf.truncate(decoded_len);
    if encoded_len(buf.len()) != src.len() {
        return Err(Error::Type("invalid b64ut: non-canonical length".into()));
    }
    Ok(buf)
}

/// Strictly decode a raw JSON string token containing non-empty canonical
/// `b64ut` directly into a [`Zeroizing<Vec<u8>>`] buffer.
///
/// Intended for secret wire fields such as `key.prv`. Validates strict JSON
/// syntax first (`ErrorCode::Json` / `ErrorCode::Duplicate`), then rejects
/// non-string tokens or invalid `b64ut` with `ErrorCode::Type` and `""` with
/// `ErrorCode::Empty` while wiping any partially decoded bytes on error.
pub fn decode_json_bytes_zeroizing(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crate::raw::check_json_value(raw)?;
    decode_json_bytes_zeroizing_prevalidated(raw)
}

pub(crate) fn decode_json_bytes_zeroizing_prevalidated(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let trimmed = trim_json_ws(raw);
    if trimmed.len() < 2 || trimmed.first() != Some(&b'"') || trimmed.last() != Some(&b'"') {
        return Err(Error::Type("must be a JSON string".into()));
    }
    let decoded = decode_bytes_zeroizing(&trimmed[1..trimmed.len() - 1])?;
    if decoded.is_empty() {
        return Err(Error::Empty("b64ut field must not be empty".into()));
    }
    Ok(decoded)
}

fn trim_json_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Canonical `b64ut` byte buffer (empty allowed).
///
/// Encodes as `""` when empty and `"AA"` for `[0u8]`. Intended for custom
/// application structs; Coz standard binary wire fields use [`NonEmptyB64`].
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct B64(Vec<u8>);

impl B64 {
    /// Wrap raw bytes in a [`B64`].
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Strictly decode a canonical `b64ut` string (empty `""` allowed).
    pub fn decode(s: &str) -> Result<Self> {
        decode(s).map(Self)
    }

    /// Strictly decode canonical `b64ut` ASCII bytes (empty allowed).
    pub fn decode_bytes(src: &[u8]) -> Result<Self> {
        decode_bytes(src).map(Self)
    }

    /// Decode a raw JSON value token as a [`B64`].
    ///
    /// Validates strict Coz 1.0 JSON syntax first
    /// ([`ErrorCode::Json`](crate::ErrorCode::Json) /
    /// [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate)), then rejects
    /// non-string JSON tokens (`null`, numbers, booleans, objects, arrays),
    /// JSON-escaped strings (`"\u0041A"`), and invalid `b64ut` with
    /// [`ErrorCode::Type`](crate::ErrorCode::Type).
    pub fn decode_json_bytes(raw: &[u8]) -> Result<Self> {
        crate::raw::check_json_value(raw)?;
        Self::decode_json_bytes_prevalidated(raw)
    }

    pub(crate) fn decode_json_bytes_prevalidated(raw: &[u8]) -> Result<Self> {
        let trimmed = trim_json_ws(raw);
        if trimmed.len() < 2 || trimmed.first() != Some(&b'"') || trimmed.last() != Some(&b'"') {
            return Err(Error::Type("must be a JSON string".into()));
        }
        Self::decode_bytes(&trimmed[1..trimmed.len() - 1])
    }

    /// Encode as a canonical `b64ut` string.
    #[must_use]
    pub fn encode(&self) -> String {
        encode(&self.0)
    }

    /// Borrow the underlying raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the underlying `Vec<u8>`.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Return the number of raw bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` if the byte buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Convert into [`NonEmptyB64`], failing with [`ErrorCode::Empty`](crate::ErrorCode::Empty)
    /// if empty.
    pub fn into_non_empty(self) -> Result<NonEmptyB64> {
        NonEmptyB64::new(self.0)
    }
}

impl Deref for B64 {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for B64 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for B64 {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&[u8]> for B64 {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl From<B64> for Vec<u8> {
    fn from(b64: B64) -> Self {
        b64.0
    }
}

impl From<NonEmptyB64> for B64 {
    fn from(b64: NonEmptyB64) -> Self {
        Self(b64.0)
    }
}

impl fmt::Display for B64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for B64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("B64").field(&self.encode()).finish()
    }
}

impl FromStr for B64 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode(s)
    }
}

impl Serialize for B64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for B64 {
    /// Deserializes a canonical `b64ut` JSON string via `serde`.
    ///
    /// Note that `serde` JSON deserializers unescape string escapes such as
    /// `\u0041` before visiting `&str`. Wire-level Coz parsing should call
    /// [`B64::decode_json_bytes`] on raw JSON tokens to forbid non-canonical
    /// escaped encodings.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct B64Visitor;

        impl de::Visitor<'_> for B64Visitor {
            type Value = B64;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a canonical b64ut string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Self::Value, E> {
                B64::decode(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(B64Visitor)
    }
}

/// Non-empty canonical `b64ut` byte buffer.
///
/// Guarantees `!self.as_bytes().is_empty()` at construction time. Used for Coz
/// standard binary fields (`cad`, `sig`, `czd`, `tmb`, `dig`, `pub`, `prv`)
/// where a present empty string `""` must fail with
/// [`ErrorCode::Empty`](crate::ErrorCode::Empty) while invalid `b64ut` or
/// non-string JSON values fail with [`ErrorCode::Type`](crate::ErrorCode::Type).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonEmptyB64(Vec<u8>);

impl NonEmptyB64 {
    /// Wrap non-empty raw bytes, rejecting empty slices with
    /// [`ErrorCode::Empty`](crate::ErrorCode::Empty).
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::Empty("b64ut field must not be empty".into()));
        }
        Ok(Self(bytes))
    }

    /// Strictly decode a non-empty canonical `b64ut` string.
    ///
    /// Empty `""` returns [`ErrorCode::Empty`](crate::ErrorCode::Empty);
    /// invalid `b64ut` returns [`ErrorCode::Type`](crate::ErrorCode::Type).
    pub fn decode(s: &str) -> Result<Self> {
        Self::decode_bytes(s.as_bytes())
    }

    /// Strictly decode non-empty canonical `b64ut` ASCII bytes.
    pub fn decode_bytes(src: &[u8]) -> Result<Self> {
        let decoded = decode_bytes(src)?;
        Self::new(decoded)
    }

    /// Decode a raw JSON value token as a [`NonEmptyB64`].
    ///
    /// Validates strict Coz 1.0 JSON syntax first
    /// ([`ErrorCode::Json`](crate::ErrorCode::Json) /
    /// [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate)), then rejects
    /// non-string tokens (`null`, numbers, etc.), JSON-escaped strings
    /// (`"\u0041A"`), and invalid `b64ut` with
    /// [`ErrorCode::Type`](crate::ErrorCode::Type), and `""` with
    /// [`ErrorCode::Empty`](crate::ErrorCode::Empty).
    pub fn decode_json_bytes(raw: &[u8]) -> Result<Self> {
        crate::raw::check_json_value(raw)?;
        Self::decode_json_bytes_prevalidated(raw)
    }

    pub(crate) fn decode_json_bytes_prevalidated(raw: &[u8]) -> Result<Self> {
        let b64 = B64::decode_json_bytes_prevalidated(raw)?;
        b64.into_non_empty()
    }

    /// Encode as a canonical `b64ut` string.
    #[must_use]
    pub fn encode(&self) -> String {
        encode(&self.0)
    }

    /// Borrow the underlying raw bytes (guaranteed non-empty).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the underlying `Vec<u8>`.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Convert into [`B64`].
    #[must_use]
    pub fn into_b64(self) -> B64 {
        B64(self.0)
    }

    /// Return the number of raw bytes (always `>= 1`).
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Deref for NonEmptyB64 {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for NonEmptyB64 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for NonEmptyB64 {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self> {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for NonEmptyB64 {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::new(bytes.to_vec())
    }
}

impl TryFrom<B64> for NonEmptyB64 {
    type Error = Error;

    fn try_from(b64: B64) -> Result<Self> {
        b64.into_non_empty()
    }
}

impl From<NonEmptyB64> for Vec<u8> {
    fn from(b64: NonEmptyB64) -> Self {
        b64.0
    }
}

impl fmt::Display for NonEmptyB64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for NonEmptyB64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NonEmptyB64").field(&self.encode()).finish()
    }
}

impl FromStr for NonEmptyB64 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode(s)
    }
}

impl Serialize for NonEmptyB64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for NonEmptyB64 {
    /// Deserializes a non-empty canonical `b64ut` JSON string via `serde`.
    ///
    /// Note that `serde` JSON deserializers unescape string escapes such as
    /// `\u0041` before visiting `&str`. Wire-level Coz parsing should call
    /// [`NonEmptyB64::decode_json_bytes`] on raw JSON tokens to forbid
    /// non-canonical escaped encodings.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct NonEmptyB64Visitor;

        impl de::Visitor<'_> for NonEmptyB64Visitor {
            type Value = NonEmptyB64;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-empty canonical b64ut string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Self::Value, E> {
                NonEmptyB64::decode(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(NonEmptyB64Visitor)
    }
}

/// Serialize bytes as a canonical `b64ut` string (for `#[serde(with = "crate::b64")]`).
pub fn serialize<S: Serializer>(
    bytes: &[u8],
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&encode(bytes))
}

/// Deserialize a canonical `b64ut` string to bytes (for `#[serde(with = "crate::b64")]`).
pub fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Vec<u8>, D::Error> {
    B64::deserialize(deserializer).map(B64::into_bytes)
}

/// Serde field helper enforcing non-empty canonical `b64ut` (`NonEmptyB64`).
///
/// Rejects empty `""` on deserialization (and empty byte slices on
/// serialization) with [`ErrorCode::Empty`](crate::ErrorCode::Empty).
pub(crate) mod non_empty {
    use alloc::vec::Vec;

    use serde::{Deserialize, Deserializer, Serializer};

    use super::{NonEmptyB64, encode};
    use crate::error::Error;

    pub fn serialize<S: Serializer>(
        bytes: &[u8],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        if bytes.is_empty() {
            return Err(serde::ser::Error::custom(Error::Empty(
                "b64ut field must not be empty".into(),
            )));
        }
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Vec<u8>, D::Error> {
        NonEmptyB64::deserialize(deserializer).map(NonEmptyB64::into_bytes)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::ErrorCode;

    /// Simple wrapper for testing serde with b64
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct TestBytes(#[serde(with = "crate::b64")] Vec<u8>);

    /// Struct wrapper to test JSON object serialization (like Go's B64Struct)
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct B64Struct {
        #[serde(rename = "B", with = "crate::b64")]
        b: Vec<u8>,
    }

    // ===== Basic round-trip tests =====

    #[test]
    fn round_trip_empty() {
        // B64 of empty/nil is ""
        let original = TestBytes(vec![]);
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#""""#);
        let decoded: TestBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);

        let b = B64::decode("").unwrap();
        assert!(b.is_empty());
        assert_eq!(b.encode(), "");
    }

    #[test]
    fn round_trip_single_zero() {
        // B64 of [0] is "AA" (not empty!)
        let original = TestBytes(vec![0]);
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#""AA""#);
        let decoded: TestBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);

        let ne = NonEmptyB64::decode("AA").unwrap();
        assert_eq!(ne.as_bytes(), &[0]);
        assert_eq!(ne.encode(), "AA");
    }

    #[test]
    fn round_trip_0x00_0xff() {
        // From Go: [0, 255] encodes to "AP8"
        let original = TestBytes(vec![0, 255]);
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#""AP8""#);
        let decoded: TestBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn round_trip_bytes() {
        let original = TestBytes(vec![0xde, 0xad, 0xbe, 0xef]);
        let json = serde_json::to_string(&original).unwrap();
        // URL-safe: uses - instead of +
        assert_eq!(json, r#""3q2-7w""#);
        let decoded: TestBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn url_safe_alphabet() {
        let bytes = vec![0xfb, 0xff, 0xbf];
        let encoded = encode(&bytes);
        assert!(!encoded.contains('+'), "should use - not +");
        assert!(!encoded.contains('/'), "should use _ not /");
    }

    #[test]
    fn encoded_len_matches_registry_table() {
        for (raw, b64) in [
            (0, 0),
            (1, 2),
            (2, 3),
            (3, 4),
            (28, 38),
            (32, 43),
            (48, 64),
            (56, 75),
            (57, 76),
            (64, 86),
            (66, 88),
            (96, 128),
            (114, 152),
            (132, 176),
            (1984, 2646),
            (3373, 4498),
        ] {
            assert_eq!(encoded_len(raw), b64, "byte_len={raw}");
        }
    }

    // ===== JSON struct tests =====

    #[test]
    fn json_struct_round_trip() {
        let original = B64Struct { b: vec![0, 255] };
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#"{"B":"AP8"}"#);
        let decoded: B64Struct = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn json_struct_unmarshal() {
        let json = r#"{"B":"AP8"}"#;
        let decoded: B64Struct = serde_json::from_str(json).unwrap();
        assert_eq!(decoded.b, vec![0, 255]);
    }

    // ===== Strict error code tests =====

    #[test]
    fn non_empty_rejects_empty_with_empty_code() {
        assert_eq!(
            NonEmptyB64::decode("").unwrap_err().code(),
            ErrorCode::Empty
        );
        assert_eq!(
            NonEmptyB64::decode_json_bytes(br#""""#).unwrap_err().code(),
            ErrorCode::Empty
        );
        assert_eq!(
            NonEmptyB64::new(vec![]).unwrap_err().code(),
            ErrorCode::Empty
        );
        assert!(serde_json::from_str::<NonEmptyB64>(r#""""#).is_err());
    }

    #[test]
    fn rejects_non_string_json_with_type_code_and_invalid_json_with_json_code() {
        for raw in ["null", "5", "true", "false", "{}", "[]", r#""\u0041A""#] {
            assert_eq!(
                B64::decode_json_bytes(raw.as_bytes()).unwrap_err().code(),
                ErrorCode::Type,
                "B64 raw={raw}"
            );
            assert_eq!(
                NonEmptyB64::decode_json_bytes(raw.as_bytes())
                    .unwrap_err()
                    .code(),
                ErrorCode::Type,
                "NonEmptyB64 raw={raw}"
            );
            assert_eq!(
                decode_json_bytes_zeroizing(raw.as_bytes())
                    .unwrap_err()
                    .code(),
                ErrorCode::Type,
                "zeroizing raw={raw}"
            );
        }
        for raw in ["null", "5", "true", "false", "{}", "[]", "\""] {
            assert!(serde_json::from_str::<B64>(raw).is_err());
            assert!(serde_json::from_str::<NonEmptyB64>(raw).is_err());
        }
        for bad_json in ["", "   ", "\"", "nope", "null 1", r#""AA" 1"#, "\"AA\n\""] {
            assert_eq!(
                B64::decode_json_bytes(bad_json.as_bytes())
                    .unwrap_err()
                    .code(),
                ErrorCode::Json,
                "B64 bad_json={bad_json:?}"
            );
            assert_eq!(
                NonEmptyB64::decode_json_bytes(bad_json.as_bytes())
                    .unwrap_err()
                    .code(),
                ErrorCode::Json,
                "NonEmptyB64 bad_json={bad_json:?}"
            );
            assert_eq!(
                decode_json_bytes_zeroizing(bad_json.as_bytes())
                    .unwrap_err()
                    .code(),
                ErrorCode::Json,
                "zeroizing bad_json={bad_json:?}"
            );
        }
        assert_eq!(
            B64::decode_json_bytes(br#"{"a":1,"a":2}"#)
                .unwrap_err()
                .code(),
            ErrorCode::Duplicate
        );
        assert_eq!(
            decode_json_bytes_zeroizing(br#""""#).unwrap_err().code(),
            ErrorCode::Empty
        );
        assert_eq!(
            decode_json_bytes_zeroizing(br#""AP8""#).unwrap().as_slice(),
            &[0, 255]
        );
    }

    #[test]
    fn checked_encoded_len_overflow_boundary() {
        let max_valid = (usize::MAX / 4) * 3 + 2;
        assert_eq!(checked_encoded_len(0), Some(0));
        assert_eq!(checked_encoded_len(max_valid), Some(usize::MAX));
        assert_eq!(checked_encoded_len(max_valid + 1), None);
        assert_eq!(checked_encoded_len(usize::MAX), None);
    }

    #[test]
    fn decode_invalid_base64() {
        for bad in [
            "not valid!!!",
            "x",
            "AP8=",
            "AA==",
            "+/+/",
            "hOl",
            "AB",
            "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqh",
            "AA\n",
            "AA\r",
            "A\nA",
            "A\r\nA",
            "AA ",
            " AA",
        ] {
            assert_eq!(
                B64::decode(bad).unwrap_err().code(),
                ErrorCode::Type,
                "bad={bad:?}"
            );
            assert_eq!(
                NonEmptyB64::decode(bad).unwrap_err().code(),
                ErrorCode::Type,
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn decode_non_canonical_rejected() {
        assert!(B64::decode("hOk").is_ok());
        assert_eq!(B64::decode("hOl").unwrap_err().code(), ErrorCode::Type);
    }

    #[test]
    fn decode_with_padding_rejected() {
        let result: core::result::Result<TestBytes, _> = serde_json::from_str(r#""AP8=""#);
        assert!(result.is_err(), "padding should be rejected");
    }

    #[test]
    fn decode_standard_base64_rejected() {
        let result: core::result::Result<TestBytes, _> = serde_json::from_str(r#""+/+/""#);
        assert!(
            result.is_err(),
            "standard base64 alphabet should be rejected"
        );
    }

    // ===== Golden values from Coz spec =====

    #[test]
    fn golden_thumbprint() {
        let tmb_b64 = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg";
        let tmb = NonEmptyB64::decode(tmb_b64).unwrap();
        assert_eq!(tmb.len(), 32);
        assert_eq!(tmb.encode(), tmb_b64);
    }

    #[test]
    fn golden_signature() {
        let sig_b64 = "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg";
        let sig = NonEmptyB64::decode(sig_b64).unwrap();
        assert_eq!(sig.len(), 64);
        assert_eq!(sig.encode(), sig_b64);
    }

    #[test]
    fn golden_public_key() {
        let pub_b64 = "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g";
        let pk = NonEmptyB64::decode(pub_b64).unwrap();
        assert_eq!(pk.len(), 64);
        assert_eq!(pk.encode(), pub_b64);
    }

    #[test]
    fn golden_cad() {
        let cad_b64 = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU";
        let cad = NonEmptyB64::decode(cad_b64).unwrap();
        assert_eq!(cad.len(), 32);
        assert_eq!(cad.encode(), cad_b64);
    }

    #[test]
    fn golden_czd() {
        let czd_b64 = "xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo";
        let czd = NonEmptyB64::decode(czd_b64).unwrap();
        assert_eq!(czd.len(), 32);
        assert_eq!(czd.encode(), czd_b64);
    }
}
