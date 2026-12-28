//! Validated Coz 1.0 Unix timestamps (`now` and `rvk`).
//!
//! Coz represents timestamps as non-negative UTC Unix time in seconds bounded
//! by `2^53 - 1` (`9_007_199_254_740_991`), the largest integer representable
//! exactly in IEEE 754 doubles (JavaScript `Number.MAX_SAFE_INTEGER`).
//!
//! Canonical JSON parsing rejects `-0`, negative numbers, floats (`1.0`),
//! scientific notation (`1e2`), leading zeros (`01`), explicit `+` signs,
//! `null`, strings, and out-of-range values with
//! [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::error::{Error, Result};

/// Maximum valid Coz timestamp: `2^53 - 1` (`9_007_199_254_740_991`).
pub const MAX_SAFE_TIMESTAMP: u64 = 9_007_199_254_740_991;

/// A validated Coz Unix timestamp in seconds (`0..=9_007_199_254_740_991`).
///
/// Construction enforces the Coz 1.0 range invariant so any `Timestamp` value
/// is guaranteed valid without re-checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Unix epoch (`0`).
    pub const ZERO: Self = Self(0);

    /// Largest representable Coz timestamp (`2^53 - 1`).
    pub const MAX: Self = Self(MAX_SAFE_TIMESTAMP);

    /// Construct a `Timestamp` from a signed integer, rejecting negative or
    /// out-of-range values with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn new(secs: i64) -> Result<Self> {
        if secs < 0 {
            return Err(Error::InvalidTimestamp(format!(
                "must be between 0 and {MAX_SAFE_TIMESTAMP} inclusive; given {secs}"
            )));
        }
        Self::from_u64(secs as u64)
    }

    /// Construct a `Timestamp` from an unsigned integer, rejecting values above
    /// [`MAX_SAFE_TIMESTAMP`] with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn from_u64(secs: u64) -> Result<Self> {
        if secs > MAX_SAFE_TIMESTAMP {
            return Err(Error::InvalidTimestamp(format!(
                "must be between 0 and {MAX_SAFE_TIMESTAMP} inclusive; given {secs}"
            )));
        }
        Ok(Self(secs))
    }

    /// Const-friendly constructor returning `None` if `secs > MAX_SAFE_TIMESTAMP`.
    #[must_use]
    pub const fn try_from_u64(secs: u64) -> Option<Self> {
        if secs <= MAX_SAFE_TIMESTAMP {
            Some(Self(secs))
        } else {
            None
        }
    }

    /// Return the current UTC Unix time in seconds as a [`Timestamp`].
    #[cfg(feature = "std")]
    pub fn now() -> Result<Self> {
        use std::time::{SystemTime, UNIX_EPOCH};

        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::InvalidTimestamp(format!("system clock before Unix epoch: {e}")))?;
        Self::from_u64(dur.as_secs())
    }

    /// Return the timestamp as `u64` seconds since the Unix epoch.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Return the timestamp as `i64` seconds since the Unix epoch.
    ///
    /// Always non-negative because `MAX_SAFE_TIMESTAMP < i64::MAX`.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0 as i64
    }

    /// Return `true` if this timestamp represents an active revocation (`> 0`).
    ///
    /// In Coz 1.0, `rvk == 0` is not revoked; any `rvk` in `1..=MAX_SAFE_TIMESTAMP`
    /// revokes the key.
    #[must_use]
    pub const fn is_revoke(self) -> bool {
        self.0 > 0
    }

    /// Convert this timestamp into a [`std::time::SystemTime`], returning
    /// `None` if the platform's `SystemTime` range cannot represent it.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn to_system_time(self) -> Option<std::time::SystemTime> {
        use std::time::{Duration, UNIX_EPOCH};

        UNIX_EPOCH.checked_add(Duration::from_secs(self.0))
    }

    /// Parse a strict canonical JSON integer token into a [`Timestamp`].
    ///
    /// Accepts only `"0"` or `[1-9][0-9]*` (after trimming optional JSON
    /// whitespace ` `, `\t`, `\n`, `\r`) with value `<= MAX_SAFE_TIMESTAMP`.
    /// Rejects `-0`, `-1`, `1.0`, `1e2`, `01`, `+1`, `null`, strings, and
    /// out-of-range integers with [`ErrorCode::Timestamp`](crate::ErrorCode::Timestamp).
    pub fn parse_json_bytes(raw: &[u8]) -> Result<Self> {
        let trimmed = trim_json_ws(raw);
        if trimmed.is_empty() {
            return Err(Error::InvalidTimestamp("must be an integer".into()));
        }
        if trimmed == b"0" {
            return Ok(Self::ZERO);
        }
        // Reject leading zero (`01`, `00`), minus (`-0`, `-1`), plus (`+1`),
        // quotes, `null`, floats (`1.0`), exponents (`1e2`), etc.
        let (&first, rest) = trimmed
            .split_first()
            .ok_or_else(|| Error::InvalidTimestamp("must be an integer".into()))?;
        if !matches!(first, b'1'..=b'9') || !rest.iter().all(u8::is_ascii_digit) {
            return Err(Error::InvalidTimestamp(format!(
                "must be a canonical non-negative integer; given {}",
                core::str::from_utf8(trimmed).unwrap_or("<non-utf8>")
            )));
        }
        let s = core::str::from_utf8(trimmed)
            .map_err(|_| Error::InvalidTimestamp("must be an integer".into()))?;
        let val = s.parse::<u64>().map_err(|_| {
            Error::InvalidTimestamp(format!(
                "must be between 0 and {MAX_SAFE_TIMESTAMP} inclusive; given {s}"
            ))
        })?;
        Self::from_u64(val)
    }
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

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for Timestamp {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_json_bytes(s.as_bytes())
    }
}

impl TryFrom<i64> for Timestamp {
    type Error = Error;

    fn try_from(value: i64) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<u64> for Timestamp {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self> {
        Self::from_u64(value)
    }
}

impl From<Timestamp> for u64 {
    fn from(ts: Timestamp) -> Self {
        ts.0
    }
}

impl From<Timestamp> for i64 {
    fn from(ts: Timestamp) -> Self {
        ts.0 as i64
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    /// Strictly deserializes canonical non-negative integers in `0..=2^53 - 1`.
    ///
    /// Note that `serde_json` dispatches `-0` via `visit_i64` or `visit_f64`,
    /// `1.0` and `1e2` via `visit_f64`, and `null` via `visit_unit`. Accepting
    /// only `visit_u64` (plus `visit_map` for `serde_json`'s
    /// `arbitrary_precision` number wrapper) rejects all non-canonical forms
    /// cleanly.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct TimestampVisitor;

        impl<'de> de::Visitor<'de> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a canonical non-negative integer in 0..={MAX_SAFE_TIMESTAMP}"
                )
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> core::result::Result<Self::Value, E> {
                Timestamp::from_u64(v).map_err(E::custom)
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                const NUMBER_TOKEN: &str = "$serde_json::private::Number";

                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom(
                        "expected a canonical non-negative integer",
                    ));
                };
                if key != NUMBER_TOKEN {
                    return Err(de::Error::custom(
                        "expected a canonical non-negative integer",
                    ));
                }
                let raw = map.next_value::<String>()?;
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(
                        "expected a canonical non-negative integer",
                    ));
                }
                Timestamp::parse_json_bytes(raw.as_bytes()).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(TimestampVisitor)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::ErrorCode;

    #[test]
    fn boundary_values() {
        assert_eq!(Timestamp::new(0).unwrap().as_u64(), 0);
        assert!(!Timestamp::ZERO.is_revoke());
        assert!(Timestamp::new(1).unwrap().is_revoke());
        assert_eq!(
            Timestamp::new(MAX_SAFE_TIMESTAMP as i64).unwrap(),
            Timestamp::MAX
        );
        assert_eq!(Timestamp::new(-1).unwrap_err().code(), ErrorCode::Timestamp);
        assert_eq!(
            Timestamp::from_u64(MAX_SAFE_TIMESTAMP + 1)
                .unwrap_err()
                .code(),
            ErrorCode::Timestamp
        );
    }

    #[test]
    fn parse_json_bytes_accepts_canonical() {
        for (raw, want) in [
            ("0", 0u64),
            (" 0 ", 0),
            ("1", 1),
            ("1623132000", 1_623_132_000),
            ("9007199254740991", MAX_SAFE_TIMESTAMP),
        ] {
            let ts = Timestamp::parse_json_bytes(raw.as_bytes()).unwrap();
            assert_eq!(ts.as_u64(), want);
            assert_eq!(ts.to_string(), raw.trim());
        }
    }

    #[test]
    fn parse_json_bytes_rejects_non_canonical() {
        for bad in [
            "",
            "   ",
            "-0",
            "-1",
            "+0",
            "+1",
            "00",
            "01",
            "0123",
            "1.0",
            "1.5",
            "1e2",
            "1E2",
            "0e0",
            "9007199254740992",
            "99999999999999999999999",
            "null",
            "true",
            "false",
            r#""1""#,
            "{}",
            "[]",
        ] {
            let err = Timestamp::parse_json_bytes(bad.as_bytes()).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Timestamp, "input: {bad}");
        }
    }

    #[test]
    fn serde_json_strict_round_trip_and_rejections() {
        for (json, want) in [
            ("0", 0u64),
            ("1", 1),
            ("1623132000", 1_623_132_000),
            ("9007199254740991", MAX_SAFE_TIMESTAMP),
        ] {
            let ts: Timestamp = serde_json::from_str(json).unwrap();
            assert_eq!(ts.as_u64(), want);
            assert_eq!(serde_json::to_string(&ts).unwrap(), json);
        }

        for bad in [
            "-0",
            "-1",
            "1.0",
            "1.5",
            "1e2",
            "1E2",
            "01",
            "+1",
            "9007199254740992",
            "null",
            "true",
            r#""1""#,
            "{}",
            "[]",
        ] {
            let res: core::result::Result<Timestamp, _> = serde_json::from_str(bad);
            assert!(res.is_err(), "serde_json must reject {bad}");
        }
    }

    #[test]
    fn arbitrary_precision_map_representation() {
        // Simulates `serde_json`'s `arbitrary_precision` number encoding.
        let ok_zero: Timestamp =
            serde_json::from_str(r#"{"$serde_json::private::Number":"0"}"#).unwrap();
        assert_eq!(ok_zero, Timestamp::ZERO);

        let ok_max: Timestamp =
            serde_json::from_str(r#"{"$serde_json::private::Number":"9007199254740991"}"#).unwrap();
        assert_eq!(ok_max, Timestamp::MAX);

        for bad in [
            r#"{"$serde_json::private::Number":"-0"}"#,
            r#"{"$serde_json::private::Number":"1.0"}"#,
            r#"{"$serde_json::private::Number":"1e2"}"#,
            r#"{"$serde_json::private::Number":"01"}"#,
            r#"{"$serde_json::private::Number":"9007199254740992"}"#,
            r#"{"$serde_json::private::Number":"1","extra":2}"#,
            r#"{"other":"1"}"#,
            r#"{}"#,
        ] {
            assert!(
                serde_json::from_str::<Timestamp>(bad).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn now_and_to_system_time() {
        use std::time::UNIX_EPOCH;

        let now = Timestamp::now().unwrap();
        assert!(now.as_u64() > 1_600_000_000);
        assert!(now.is_revoke());
        assert_eq!(Timestamp::ZERO.to_system_time(), Some(UNIX_EPOCH));
        assert!(now.to_system_time().is_some());
        // Never panics even at MAX (returns Some or None depending on platform).
        let _ = Timestamp::MAX.to_system_time();
    }
}
