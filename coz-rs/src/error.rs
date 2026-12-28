//! Error types and canonical Coz 1.0 error codes.
//!
//! Coz 1.0 defines 16 canonical error codes (matching `test/errors.json` in
//! `Cyphrme/Coz`). Every [`enum@Error`] produced by `coz-rs` maps cleanly to one of
//! these [`ErrorCode`] values via [`Error::code`].
//!
//! A signature that fails cryptographic verification is **not** an error in
//! Coz 1.0 (verification returns `Ok(false)`), so no error code covers invalid
//! signatures.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// Canonical Coz 1.0 error codes, matching `test/errors.json` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ErrorCode {
    /// `JSON` — Invalid JSON or UTF-8, or trailing data.
    Json,
    /// `DUPLICATE` — Duplicate JSON name at any depth.
    Duplicate,
    /// `NOT_OBJECT` — A value that must be a JSON object.
    NotObject,
    /// `MISSING_PAY` — No pay.
    MissingPay,
    /// `TYPE` — Incorrectly typed field, or invalid b64ut.
    Type,
    /// `EMPTY` — Empty field that must not be empty.
    Empty,
    /// `TIMESTAMP` — `now` or `rvk` out of range or not an integer.
    Timestamp,
    /// `UNKNOWN_ALG` — Unknown, unsupported, or absent alg.
    UnknownAlg,
    /// `ALG_MISMATCH` — Key, pay, or parameter algs differ.
    AlgMismatch,
    /// `TMB_MISMATCH` — `tmb` is not the thumbprint of `pub`.
    TmbMismatch,
    /// `CAD_MISMATCH` — `cad` is not the digest of `pay`.
    CadMismatch,
    /// `CZD_MISMATCH` — `czd` is not the digest of `cad` and `sig`.
    CzdMismatch,
    /// `KEY_INCONSISTENT` — Key fields disagree, e.g. `pub` is not `prv`'s.
    KeyInconsistent,
    /// `KEY` — Missing or malformed key material.
    Key,
    /// `REVOKE_SIZE` — Revoke `pay` larger than `MaxRvkSize`.
    RevokeSize,
    /// `REVOKED` — Signing with a revoked key.
    Revoked,
}

impl ErrorCode {
    /// All 16 canonical error codes in exact `test/errors.json` order.
    pub const ALL: [Self; 16] = [
        Self::Json,
        Self::Duplicate,
        Self::NotObject,
        Self::MissingPay,
        Self::Type,
        Self::Empty,
        Self::Timestamp,
        Self::UnknownAlg,
        Self::AlgMismatch,
        Self::TmbMismatch,
        Self::CadMismatch,
        Self::CzdMismatch,
        Self::KeyInconsistent,
        Self::Key,
        Self::RevokeSize,
        Self::Revoked,
    ];

    /// Canonical wire string for this error code (e.g. `"MISSING_PAY"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Duplicate => "DUPLICATE",
            Self::NotObject => "NOT_OBJECT",
            Self::MissingPay => "MISSING_PAY",
            Self::Type => "TYPE",
            Self::Empty => "EMPTY",
            Self::Timestamp => "TIMESTAMP",
            Self::UnknownAlg => "UNKNOWN_ALG",
            Self::AlgMismatch => "ALG_MISMATCH",
            Self::TmbMismatch => "TMB_MISMATCH",
            Self::CadMismatch => "CAD_MISMATCH",
            Self::CzdMismatch => "CZD_MISMATCH",
            Self::KeyInconsistent => "KEY_INCONSISTENT",
            Self::Key => "KEY",
            Self::RevokeSize => "REVOKE_SIZE",
            Self::Revoked => "REVOKED",
        }
    }

    /// Canonical human-readable description from `test/errors.json`.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Json => "Invalid JSON or UTF-8, or trailing data.",
            Self::Duplicate => "Duplicate JSON name at any depth.",
            Self::NotObject => "A value that must be a JSON object.",
            Self::MissingPay => "No pay.",
            Self::Type => "Incorrectly typed field, or invalid b64ut.",
            Self::Empty => "Empty field that must not be empty.",
            Self::Timestamp => "now or rvk out of range or not an integer.",
            Self::UnknownAlg => "Unknown, unsupported, or absent alg.",
            Self::AlgMismatch => "Key, pay, or parameter algs differ.",
            Self::TmbMismatch => "tmb is not the thumbprint of pub.",
            Self::CadMismatch => "cad is not the digest of pay.",
            Self::CzdMismatch => "czd is not the digest of cad and sig.",
            Self::KeyInconsistent => "Key fields disagree, e.g. pub is not prv's.",
            Self::Key => "Missing or malformed key material.",
            Self::RevokeSize => "Revoke pay larger than MaxRvkSize.",
            Self::Revoked => "Signing with a revoked key.",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown [`ErrorCode`] string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown Coz error code: {0}")]
pub struct ParseErrorCodeError(String);

impl FromStr for ErrorCode {
    type Err = ParseErrorCodeError;

    fn from_str(s: &str) -> core::result::Result<Self, Self::Err> {
        match s {
            "JSON" => Ok(Self::Json),
            "DUPLICATE" => Ok(Self::Duplicate),
            "NOT_OBJECT" => Ok(Self::NotObject),
            "MISSING_PAY" => Ok(Self::MissingPay),
            "TYPE" => Ok(Self::Type),
            "EMPTY" => Ok(Self::Empty),
            "TIMESTAMP" => Ok(Self::Timestamp),
            "UNKNOWN_ALG" => Ok(Self::UnknownAlg),
            "ALG_MISMATCH" => Ok(Self::AlgMismatch),
            "TMB_MISMATCH" => Ok(Self::TmbMismatch),
            "CAD_MISMATCH" => Ok(Self::CadMismatch),
            "CZD_MISMATCH" => Ok(Self::CzdMismatch),
            "KEY_INCONSISTENT" => Ok(Self::KeyInconsistent),
            "KEY" => Ok(Self::Key),
            "REVOKE_SIZE" => Ok(Self::RevokeSize),
            "REVOKED" => Ok(Self::Revoked),
            other => Err(ParseErrorCodeError(String::from(other))),
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// The main error type for Coz operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Base64 decoding failed.
    #[error("invalid base64: {0}")]
    Base64(#[from] base64ct::Error),

    /// JSON serialization or deserialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A JSON object repeats a member name at any depth.
    #[error("duplicate member `{0}`")]
    DuplicateMember(String),

    /// A value that must be a JSON object was another JSON type.
    #[error("expected JSON object: {0}")]
    NotObject(String),

    /// Required `pay` field is absent from a Coz message.
    #[error("missing `pay`")]
    MissingPay,

    /// Incorrectly typed field or invalid canonical `b64ut`.
    #[error("type error: {0}")]
    Type(String),

    /// A present field that must not be empty was empty (`""`).
    #[error("empty field: {0}")]
    Empty(String),

    /// Invalid timestamp value (`now` or `rvk`).
    #[error("invalid timestamp: {0}")]
    InvalidTimestamp(String),

    /// Unknown, unsupported, or absent algorithm.
    #[error("unknown algorithm: {0}")]
    UnknownAlg(String),

    /// Algorithm mismatch between key, payload, or parameters.
    #[error("algorithm mismatch: key uses {key_alg}, payload specifies {pay_alg}")]
    AlgorithmMismatch {
        /// Algorithm from the key or parameter.
        key_alg: String,
        /// Algorithm from the payload or conflicting field.
        pay_alg: String,
    },

    /// Thumbprint mismatch (`tmb` is not the thumbprint of `pub`).
    #[error("thumbprint mismatch: expected {expected}, got {actual}")]
    ThumbprintMismatch {
        /// Expected thumbprint.
        expected: String,
        /// Actual thumbprint.
        actual: String,
    },

    /// Provided `cad` does not match the canonical digest of `pay`.
    #[error("cad does not match digest of pay")]
    CadMismatch,

    /// Provided `czd` does not match the digest of `cad` and `sig`.
    #[error("czd does not match digest of cad and sig")]
    CzdMismatch,

    /// Key fields disagree (e.g. `pub` does not match `prv`).
    #[error("inconsistent key: {0}")]
    KeyInconsistent(String),

    /// Missing or malformed key material.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// Revoke payload exceeds maximum size.
    #[error("revoke payload size {size} exceeds maximum {max}")]
    RevokeTooLarge {
        /// Actual size of the payload.
        size: usize,
        /// Maximum allowed size.
        max: usize,
    },

    /// Attempted to sign with a revoked key.
    #[error("signing with a revoked key")]
    Revoked,

    /// Signature verification failed (legacy pre-1.0 variant).
    #[error("signature verification failed")]
    SignatureVerification,

    /// Invalid signature format or encoding.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Missing required field (legacy pre-1.0 variant).
    #[error("missing required field: {0}")]
    MissingField(&'static str),

    /// Canonicalization or JSON syntax/UTF-8 error.
    #[error("canonicalization error: {0}")]
    Canonicalization(String),

    /// Explicit error carrying a canonical [`ErrorCode`] and message.
    #[error("{code}: {message}")]
    Coded {
        /// Canonical Coz 1.0 error code.
        code: ErrorCode,
        /// Diagnostic message describing the failure.
        message: String,
    },
}

impl Error {
    /// Construct an error with an explicit canonical [`ErrorCode`] and message.
    #[must_use]
    pub fn coded(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
        }
    }

    /// Return the canonical Coz 1.0 [`ErrorCode`] for this error.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Json(_) | Self::Canonicalization(_) => ErrorCode::Json,
            Self::DuplicateMember(_) => ErrorCode::Duplicate,
            Self::NotObject(_) => ErrorCode::NotObject,
            Self::MissingPay => ErrorCode::MissingPay,
            Self::MissingField("pay") => ErrorCode::MissingPay,
            Self::MissingField("alg") => ErrorCode::UnknownAlg,
            Self::MissingField("pub" | "prv") => ErrorCode::Key,
            Self::MissingField(_)
            | Self::Base64(_)
            | Self::Type(_)
            | Self::InvalidSignature(_)
            | Self::SignatureVerification => ErrorCode::Type,
            Self::Empty(_) => ErrorCode::Empty,
            Self::InvalidTimestamp(_) => ErrorCode::Timestamp,
            Self::UnknownAlg(_) => ErrorCode::UnknownAlg,
            Self::AlgorithmMismatch { .. } => ErrorCode::AlgMismatch,
            Self::ThumbprintMismatch { .. } => ErrorCode::TmbMismatch,
            Self::CadMismatch => ErrorCode::CadMismatch,
            Self::CzdMismatch => ErrorCode::CzdMismatch,
            Self::KeyInconsistent(_) => ErrorCode::KeyInconsistent,
            Self::InvalidKey(_) => ErrorCode::Key,
            Self::RevokeTooLarge { .. } => ErrorCode::RevokeSize,
            Self::Revoked => ErrorCode::Revoked,
            Self::Coded { code, .. } => *code,
        }
    }
}

/// Result type alias for Coz operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn error_code_count_and_round_trip() {
        assert_eq!(ErrorCode::ALL.len(), 16);
        for code in ErrorCode::ALL {
            let s = code.as_str();
            assert_eq!(code.to_string(), s);
            assert_eq!(s.parse::<ErrorCode>().unwrap(), code);
            assert!(!code.message().is_empty());

            let json = serde_json::to_string(&code).unwrap();
            let decoded: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, code);
        }
    }

    #[test]
    fn unknown_error_code_rejected() {
        assert!("NO_SUCH_CODE".parse::<ErrorCode>().is_err());
        assert!("".parse::<ErrorCode>().is_err());
        assert!("json".parse::<ErrorCode>().is_err());
    }

    #[test]
    fn every_error_code_maps_from_error() {
        for code in ErrorCode::ALL {
            let err = Error::coded(code, "detail");
            assert_eq!(err.code(), code);
        }
        assert_eq!(
            Error::DuplicateMember(String::from("a")).code(),
            ErrorCode::Duplicate
        );
        assert_eq!(
            Error::NotObject(String::from("x")).code(),
            ErrorCode::NotObject
        );
        assert_eq!(Error::MissingPay.code(), ErrorCode::MissingPay);
        assert_eq!(Error::Type(String::from("x")).code(), ErrorCode::Type);
        assert_eq!(Error::Empty(String::from("x")).code(), ErrorCode::Empty);
        assert_eq!(
            Error::InvalidTimestamp(String::from("x")).code(),
            ErrorCode::Timestamp
        );
        assert_eq!(
            Error::UnknownAlg(String::from("x")).code(),
            ErrorCode::UnknownAlg
        );
        assert_eq!(
            Error::AlgorithmMismatch {
                key_alg: String::from("ES256"),
                pay_alg: String::from("ES384"),
            }
            .code(),
            ErrorCode::AlgMismatch
        );
        assert_eq!(
            Error::ThumbprintMismatch {
                expected: String::from("a"),
                actual: String::from("b"),
            }
            .code(),
            ErrorCode::TmbMismatch
        );
        assert_eq!(Error::CadMismatch.code(), ErrorCode::CadMismatch);
        assert_eq!(Error::CzdMismatch.code(), ErrorCode::CzdMismatch);
        assert_eq!(
            Error::KeyInconsistent(String::from("x")).code(),
            ErrorCode::KeyInconsistent
        );
        assert_eq!(Error::InvalidKey(String::from("x")).code(), ErrorCode::Key);
        assert_eq!(
            Error::RevokeTooLarge {
                size: 2049,
                max: 2048,
            }
            .code(),
            ErrorCode::RevokeSize
        );
        assert_eq!(Error::Revoked.code(), ErrorCode::Revoked);
    }
}
